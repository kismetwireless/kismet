/* Tests for the table of helper processes the IPC tracker keeps (kis_ipc_child_table in
 * kis_ipc_child.h): when a child counts as live, which handler a reaped child hands back, a
 * child reaped before its handlers were set, detached and failed launches, and the table under a
 * lock from several threads (run it under the tsan flavor too).
 *
 *   make test/ipc_child/child_table_test && test/ipc_child/child_table_test
 */

#include "config.h"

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

static void test_add() {
    table_t t;

    CHECK(t.add(100));
    CHECK(t.live(100));
    CHECK(!t.add(100));
    CHECK(!t.live(101));
    CHECK(t.size() == 1);
    CHECK(t.live_count() == 1);
}

static void test_reaped_with_handlers() {
    table_t t;
    calls c;

    CHECK(t.add(100));
    CHECK(!t.set_handlers(100, c.close_h(), c.exit_h()).has_value());

    auto r = t.reaped(100, "Process exited with status 3", pick::exit_handler);
    CHECK(r.has_value());
    if (r.has_value()) {
        r->first(r->second);
        CHECK(c.exit_texts == std::vector<std::string>{"Process exited with status 3"});
        CHECK(c.close_texts.empty());
    }

    CHECK(!t.live(100));
    CHECK(t.size() == 0);

    // Reaped twice, or a PID that isn't ours
    CHECK(!t.reaped(100, "x", pick::exit_handler).has_value());
    CHECK(!t.reaped(999, "x", pick::exit_handler).has_value());
}

static void test_reaped_before_handlers() {
    table_t t;
    calls c;

    CHECK(t.add(100));
    CHECK(!t.reaped(100, "Process killed by signal 9 (Killed)", pick::exit_handler).has_value());

    // Reaped: no longer live, so never signalled, but kept for its owner
    CHECK(!t.live(100));
    CHECK(t.size() == 1);
    CHECK(t.live_count() == 0);
    CHECK(t.live_pids().empty());

    auto text = t.set_handlers(100, c.close_h(), c.exit_h());
    CHECK(text == std::optional<std::string>("Process killed by signal 9 (Killed)"));
    CHECK(t.size() == 0);
    CHECK(c.exit_texts.empty());
}

static void test_detach() {
    table_t t;
    calls c;

    CHECK(t.add(100));
    t.set_handlers(100, c.close_h(), c.exit_h());
    t.detach(100);

    // Still a live child until reaped: signalled by its io's destructor, reaped silently
    CHECK(t.live(100));
    CHECK(t.close_handlers().empty());
    CHECK(!t.reaped(100, "Process exited with status 0", pick::exit_handler).has_value());
    CHECK(t.size() == 0);
    CHECK(c.exit_texts.empty());

    // Handlers can't come back after a detach
    CHECK(t.add(101));
    t.detach(101);
    CHECK(!t.set_handlers(101, c.close_h(), c.exit_h()).has_value());
    CHECK(!t.reaped(101, "x", pick::exit_handler).has_value());
    CHECK(t.size() == 0);
}

// L6: a launch that fails after the fork detaches its child; nothing is left in the table once
// the child is reaped, in either order
static void test_failed_launch() {
    table_t t;

    CHECK(t.add(100));
    t.detach(100);
    CHECK(!t.reaped(100, "Process killed by signal 9 (Killed)", pick::exit_handler).has_value());
    CHECK(t.size() == 0);

    CHECK(t.add(101));
    CHECK(!t.reaped(101, "Process exited with status 255", pick::exit_handler).has_value());
    t.detach(101);
    CHECK(t.size() == 0);
}

// L6: a reaped entry nobody claimed doesn't block a new child that gets the same PID
static void test_add_over_stale() {
    table_t t;
    calls c;

    CHECK(t.add(100));
    CHECK(!t.reaped(100, "Process exited with status 1", pick::exit_handler).has_value());
    CHECK(!t.live(100));

    CHECK(t.add(100));
    CHECK(t.live(100));
    CHECK(t.size() == 1);

    // The new child has no old exit text waiting for it
    CHECK(!t.set_handlers(100, c.close_h(), c.exit_h()).has_value());
    CHECK(t.live(100));
}

// T-397: the handler a shutdown takes for a reaped child is the one it calls
static void test_shutdown_close_handlers() {
    table_t t;
    calls a, b;

    CHECK(t.add(100));
    CHECK(t.add(101));
    CHECK(t.add(102));
    t.set_handlers(100, a.close_h(), a.exit_h());
    t.set_handlers(101, b.close_h(), b.exit_h());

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

    CHECK(t.add(100));
    t.remove(100);
    CHECK(!t.live(100));
    CHECK(t.size() == 0);
    t.remove(100);
}

// The tracker's use: one mutex around every call, a reaper, launches and closes at once
static void test_threads() {
    table_t t;
    std::mutex m;
    std::atomic<int> exits{0};
    std::atomic<bool> stop{false};
    constexpr int n = 20000;

    std::thread reaper([&]() {
        while (!stop) {
            for (pid_t p = 1; p <= 64; p++) {
                std::optional<std::pair<table_t::handler_t, std::string>> r;
                {
                    std::lock_guard<std::mutex> lk(m);
                    if (t.live(p))
                        r = t.reaped(p, "Process exited with status 0", pick::exit_handler);
                }
                if (r.has_value())
                    r->first(r->second);
            }
        }
    });

    std::thread closer([&]() {
        while (!stop) {
            for (pid_t p = 1; p <= 64; p += 2) {
                std::lock_guard<std::mutex> lk(m);
                t.detach(p);
            }
        }
    });

    for (int i = 0; i < n; i++) {
        const pid_t p = 1 + (i % 64);
        std::optional<std::string> early;
        {
            std::lock_guard<std::mutex> lk(m);
            if (!t.add(p))
                continue;
            early = t.set_handlers(p, nullptr, [&](const std::string&) { exits++; });
        }
        if (early.has_value())
            exits++;
    }

    stop = true;
    reaper.join();
    closer.join();

    CHECK(exits.load() >= 0);
    std::lock_guard<std::mutex> lk(m);
    CHECK(t.size() <= 64);
}

int main() {
    test_add();
    test_reaped_with_handlers();
    test_reaped_before_handlers();
    test_detach();
    test_failed_launch();
    test_add_over_stale();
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
