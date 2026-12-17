/* Tests for the table of helper processes the IPC tracker keeps (kis_ipc_child_table in
 * kis_ipc_child.h): when a child counts as live, which handler a reaped child hands back, a
 * child reaped before its handlers were set, detached and failed launches, an owner whose child
 * was reaped and whose PID went to a newer child, and the table under a lock from several
 * threads (run it under the tsan flavor too).
 *
 *   make test/ipc_child/child_table_test && test/ipc_child/child_table_test
 */

#include "config.h"

#include <array>
#include <atomic>
#include <cstdio>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "kis_ipc_child.h"

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

using table_t = kis_ipc_child_table;
using pick = table_t::pick;

// Handlers that record what they were called with
struct calls {
    std::vector<std::string> close_texts;
    std::vector<std::string> exit_texts;

    table_t::handler_t close_h() { return [this](const std::string& t) { close_texts.push_back(t); }; }
    table_t::handler_t exit_h() { return [this](const std::string& t) { exit_texts.push_back(t); }; }
};

// An add that must succeed: the id its owner keeps
static kis_ipc_child_id add_ok(table_t& t, pid_t pid) {
    const auto id = t.add(pid);
    CHECK(id.has_value());
    CHECK(id.has_value() && id->pid == pid && id->gen != 0);
    return id.value_or(kis_ipc_child_id{});
}

static void test_add() {
    table_t t;

    const auto a = add_ok(t, 100);
    CHECK(t.live(a));
    CHECK(!t.add(100).has_value());
    CHECK(!t.live(kis_ipc_child_id{101, a.gen}));
    CHECK(t.size() == 1);
    CHECK(t.live_count() == 1);

    // Generation 0 and a generation the table never gave out match nothing
    CHECK(!t.live(kis_ipc_child_id{100, 0}));
    CHECK(!t.live(kis_ipc_child_id{100, a.gen + 1}));

    // Every add gets its own generation
    const auto b = add_ok(t, 101);
    CHECK(b.gen != a.gen);
}

static void test_reaped_with_handlers() {
    table_t t;
    calls c;

    const auto a = add_ok(t, 100);
    CHECK(!t.set_handlers(a, c.close_h(), c.exit_h()).has_value());

    auto r = t.reaped(100, "Process exited with status 3", pick::exit_handler);
    CHECK(r.has_value());
    if (r.has_value()) {
        r->first(r->second);
        CHECK(c.exit_texts == std::vector<std::string>{"Process exited with status 3"});
        CHECK(c.close_texts.empty());
    }

    CHECK(!t.live(a));
    CHECK(t.size() == 0);

    // Reaped twice, or a PID that isn't ours
    CHECK(!t.reaped(100, "x", pick::exit_handler).has_value());
    CHECK(!t.reaped(999, "x", pick::exit_handler).has_value());
}

static void test_reaped_before_handlers() {
    table_t t;
    calls c;

    const auto a = add_ok(t, 100);
    CHECK(!t.reaped(100, "Process killed by signal 9 (Killed)", pick::exit_handler).has_value());

    // Reaped: no longer live, so never signalled, but kept for its owner
    CHECK(!t.live(a));
    CHECK(t.size() == 1);
    CHECK(t.live_count() == 0);
    CHECK(t.live_pids().empty());

    auto text = t.set_handlers(a, c.close_h(), c.exit_h());
    CHECK(text == std::optional<std::string>("Process killed by signal 9 (Killed)"));
    CHECK(t.size() == 0);
    CHECK(c.exit_texts.empty());
}

static void test_detach() {
    table_t t;
    calls c;

    const auto a = add_ok(t, 100);
    t.set_handlers(a, c.close_h(), c.exit_h());
    t.detach(a);

    // Still a live child until reaped: signalled by its io's destructor, reaped silently
    CHECK(t.live(a));
    CHECK(t.close_handlers().empty());
    CHECK(!t.reaped(100, "Process exited with status 0", pick::exit_handler).has_value());
    CHECK(t.size() == 0);
    CHECK(c.exit_texts.empty());

    // Handlers can't come back after a detach
    const auto b = add_ok(t, 101);
    t.detach(b);
    CHECK(!t.set_handlers(b, c.close_h(), c.exit_h()).has_value());
    CHECK(!t.reaped(101, "x", pick::exit_handler).has_value());
    CHECK(t.size() == 0);
}

// L6: a launch that fails after the fork detaches its child; nothing is left in the table once
// the child is reaped, in either order
static void test_failed_launch() {
    table_t t;

    const auto a = add_ok(t, 100);
    t.detach(a);
    CHECK(!t.reaped(100, "Process killed by signal 9 (Killed)", pick::exit_handler).has_value());
    CHECK(t.size() == 0);

    const auto b = add_ok(t, 101);
    CHECK(!t.reaped(101, "Process exited with status 255", pick::exit_handler).has_value());
    t.detach(b);
    CHECK(t.size() == 0);
}

// L6: a reaped entry nobody claimed doesn't block a new child that gets the same PID
static void test_add_over_stale() {
    table_t t;
    calls c;

    const auto a = add_ok(t, 100);
    CHECK(!t.reaped(100, "Process exited with status 1", pick::exit_handler).has_value());
    CHECK(!t.live(a));

    const auto b = add_ok(t, 100);
    CHECK(b.gen != a.gen);
    CHECK(t.live(b));
    CHECK(t.size() == 1);

    // The new child has no old exit text waiting for it
    CHECK(!t.set_handlers(b, c.close_h(), c.exit_h()).has_value());
    CHECK(t.live(b));
}

// T-423: the owner of a reaped child keeps its id; once the PID comes back as a newer child,
// none of the old owner's calls reach the new one
static void test_reused_pid_owner() {
    table_t t;
    calls old_c, new_c;

    const auto a = add_ok(t, 100);
    CHECK(!t.set_handlers(a, old_c.close_h(), old_c.exit_h()).has_value());
    auto r = t.reaped(100, "Process exited with status 0", pick::exit_handler);
    CHECK(r.has_value());
    CHECK(t.size() == 0);

    const auto b = add_ok(t, 100);
    CHECK(!t.set_handlers(b, new_c.close_h(), new_c.exit_h()).has_value());

    // The old io's close, exit poll and failed-launch cleanup
    CHECK(!t.terminate(a, 2000, 0));
    CHECK(t.terminating_count() == 0);
    CHECK(!t.next_deadline().has_value());
    t.detach(a);
    CHECK(!t.live(a));
    t.remove(a);
    CHECK(!t.set_handlers(a, old_c.close_h(), old_c.exit_h()).has_value());

    // The new child is untouched: live, attached, its own handlers
    CHECK(t.live(b));
    CHECK(t.size() == 1);
    CHECK(t.close_handlers().size() == 1);

    r = t.reaped(100, "Process exited with status 7", pick::exit_handler);
    CHECK(r.has_value());
    if (r.has_value())
        r->first(r->second);
    CHECK(new_c.exit_texts == std::vector<std::string>{"Process exited with status 7"});
    CHECK(old_c.exit_texts.empty());
    CHECK(old_c.close_texts.empty());
}

// T-423: an owner that never set its handlers (its child reaped first and its kept text replaced
// by a newer child with the PID) can't claim the newer child's handlers or exit text
static void test_reused_pid_before_handlers() {
    table_t t;
    calls old_c, new_c;

    const auto a = add_ok(t, 100);
    CHECK(!t.reaped(100, "Process exited with status 1", pick::exit_handler).has_value());

    const auto b = add_ok(t, 100);

    // The old owner's late set_handlers neither attaches to the new child nor gets text
    CHECK(!t.set_handlers(a, old_c.close_h(), old_c.exit_h()).has_value());
    CHECK(t.close_handlers().empty());

    // The new child, reaped before its own handlers, keeps its text for its owner only
    CHECK(!t.reaped(100, "Process exited with status 2", pick::exit_handler).has_value());
    CHECK(!t.set_handlers(a, old_c.close_h(), old_c.exit_h()).has_value());
    CHECK(t.size() == 1);
    CHECK(t.set_handlers(b, new_c.close_h(), new_c.exit_h()) ==
            std::optional<std::string>("Process exited with status 2"));
    CHECK(t.size() == 0);
    CHECK(old_c.exit_texts.empty());
}

// T-397: the handler a shutdown takes for a reaped child is the one it calls
static void test_shutdown_close_handlers() {
    table_t t;
    calls a, b;

    const auto ia = add_ok(t, 100);
    const auto ib = add_ok(t, 101);
    add_ok(t, 102);
    t.set_handlers(ia, a.close_h(), a.exit_h());
    t.set_handlers(ib, b.close_h(), b.exit_h());

    // 102 has no handlers; only the attached ones are closed
    CHECK(t.close_handlers().size() == 2);
    CHECK(t.live_pids().size() == 3);

    auto r = t.reaped(100, "Process exited with status 0", pick::close_handler);
    CHECK(r.has_value());
    if (r.has_value()) {
        r->first("Shutting down all IPC...");
        CHECK(a.close_texts == std::vector<std::string>{"Shutting down all IPC..."});
        CHECK(a.exit_texts.empty());
    }

    for (auto& h : t.close_handlers())
        h("Shutting down all IPC connections");
    CHECK(b.close_texts == std::vector<std::string>{"Shutting down all IPC connections"});

    CHECK(t.live_count() == 2);
    t.reaped(101, "x", pick::close_handler);
    t.reaped(102, "x", pick::close_handler);
    CHECK(t.live_count() == 0);
}

static void test_remove() {
    table_t t;

    const auto a = add_ok(t, 100);
    t.remove(a);
    CHECK(!t.live(a));
    CHECK(t.size() == 0);
    t.remove(a);
}

// The tracker's use: one mutex around every call, a reaper, launches and closes at once.  The
// closer holds ids that go stale as the launcher reuses PIDs
static void test_threads() {
    table_t t;
    std::mutex m;
    std::atomic<int> exits{0};
    std::atomic<bool> stop{false};
    constexpr int n = 20000;
    constexpr pid_t max_pid = 64;
    // Under m: the id each PID was last launched with
    std::array<kis_ipc_child_id, max_pid + 1> ids{};

    std::thread reaper([&]() {
        while (!stop) {
            for (pid_t p = 1; p <= max_pid; p++) {
                std::optional<std::pair<table_t::handler_t, std::string>> r;
                {
                    std::lock_guard<std::mutex> lk(m);
                    if (t.live(ids[p]))
                        r = t.reaped(p, "Process exited with status 0", pick::exit_handler);
                }
                if (r.has_value())
                    r->first(r->second);
            }
        }
    });

    std::thread closer([&]() {
        std::array<kis_ipc_child_id, max_pid + 1> seen{};

        while (!stop) {
            for (pid_t p = 1; p <= max_pid; p += 2) {
                std::lock_guard<std::mutex> lk(m);
                // Alternate the current id and the one seen a round ago, maybe stale by now
                t.detach(seen[p]);
                seen[p] = ids[p];
                t.terminate(seen[p], 2000, 0);
            }
        }
    });

    for (int i = 0; i < n; i++) {
        const pid_t p = 1 + (i % max_pid);
        std::optional<std::string> early;
        {
            std::lock_guard<std::mutex> lk(m);
            const auto id = t.add(p);
            if (!id.has_value())
                continue;
            ids[p] = *id;
            early = t.set_handlers(*id, nullptr, [&](const std::string&) { exits++; });
        }
        if (early.has_value())
            exits++;
    }

    stop = true;
    reaper.join();
    closer.join();

    CHECK(exits.load() >= 0);
    std::lock_guard<std::mutex> lk(m);
    CHECK(t.size() <= static_cast<size_t>(max_pid));
}

int main() {
    test_add();
    test_reaped_with_handlers();
    test_reaped_before_handlers();
    test_detach();
    test_failed_launch();
    test_add_over_stale();
    test_reused_pid_owner();
    test_reused_pid_before_handlers();
    test_shutdown_close_handlers();
    test_remove();
    test_threads();

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    printf("ipc child table tests passed\n");
    return 0;
}
