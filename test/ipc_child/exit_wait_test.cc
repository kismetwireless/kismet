/* Tests for waiting on closed helpers to be gone (kis_ipc_exit_waiters in kis_ipc_child.h): a
 * wait on a child that isn't live, a wait due when the child is reaped or its PID taken over, a
 * wait due margin_ms past the kill deadline when the child never goes away, the fallback before
 * the child is terminating and how a later terminate moves it, each handler handed back once, the
 * cap, bounded deadlines and a clock that goes backwards.
 *
 *   make test/ipc_child/exit_wait_test && test/ipc_child/exit_wait_test
 */

#include "config.h"

#include <cstdio>
#include <limits>
#include <string>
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
using waiters_t = kis_ipc_exit_waiters;
using pick = table_t::pick;

constexpr int64_t margin = 500;
constexpr int64_t fallback = 2500;
constexpr int64_t grace = 2000;

static kis_ipc_child_id add_ok(table_t& t, pid_t pid) {
    const auto id = t.add(pid);
    CHECK(id.has_value());
    return id.value_or(kis_ipc_child_id{});
}

// Calls every handler, returns how many there were
static size_t run(std::vector<waiters_t::handler_t> hs) {
    for (auto& h : hs)
        h();
    return hs.size();
}

static void test_not_live() {
    table_t t;
    waiters_t w;
    int called = 0;

    // Never tracked, generation 0, and a failed launch
    CHECK(!w.add(t, kis_ipc_child_id{100, 1}, [&]() { called++; }, margin, fallback, 0));
    CHECK(!w.add(t, kis_ipc_child_id{100, 0}, [&]() { called++; }, margin, fallback, 0));
    CHECK(!w.add(t, kis_ipc_child_id{-1, 0}, [&]() { called++; }, margin, fallback, 0));

    // Reaped, with its text kept for handlers never set
    const auto a = add_ok(t, 100);
    t.reaped(100, "Process exited with status 0", pick::exit_handler);
    CHECK(!t.live(a));
    CHECK(!w.add(t, a, [&]() { called++; }, margin, fallback, 0));

    // A null handler is never kept
    const auto b = add_ok(t, 101);
    CHECK(!w.add(t, b, nullptr, margin, fallback, 0));

    CHECK(w.size() == 0);
    CHECK(run(w.due(t, 100000)) == 0);
    CHECK(called == 0);
}

static void test_reaped() {
    table_t t;
    waiters_t w;
    int called = 0;

    const auto a = add_ok(t, 100);
    t.terminate(a, grace, 1000);
    CHECK(w.add(t, a, [&]() { called++; }, margin, fallback, 1000));
    CHECK(w.size() == 1);

    // Still running: not due before its deadline
    CHECK(run(w.due(t, 1200)) == 0);
    CHECK(w.next_deadline(t) == std::optional<int64_t>(1000 + grace + margin));

    // A detached (terminating) child is erased when reaped: due at once
    CHECK(!t.reaped(100, "Process exited with status 0", pick::exit_handler).has_value());
    CHECK(!t.live(a));
    CHECK(run(w.due(t, 1300)) == 1);
    CHECK(called == 1);

    // Handed back once
    CHECK(w.size() == 0);
    CHECK(run(w.due(t, 1400)) == 0);
    CHECK(!w.next_deadline(t).has_value());
    CHECK(called == 1);
}

static void test_reaped_attached() {
    table_t t;
    waiters_t w;
    int called = 0;

    // Reaped with handlers set: the entry is gone and the owner's exit handler gets the text
    const auto a = add_ok(t, 100);
    t.set_handlers(a, [](const std::string&) { }, [](const std::string&) { });
    CHECK(w.add(t, a, [&]() { called++; }, margin, fallback, 0));
    CHECK(t.reaped(100, "Process exited with status 2", pick::exit_handler).has_value());
    CHECK(run(w.due(t, 1)) == 1);
    CHECK(called == 1);
}

static void test_removed_and_reused() {
    table_t t;
    waiters_t w;
    int called_a = 0, called_b = 0;

    // reap_now reaps a child directly and removes it
    const auto a = add_ok(t, 100);
    CHECK(w.add(t, a, [&]() { called_a++; }, margin, fallback, 0));
    t.remove(a);

    // ... and its PID goes to a newer child, which the old wait must not follow
    const auto b = add_ok(t, 100);
    CHECK(b.gen != a.gen);
    CHECK(w.add(t, b, [&]() { called_b++; }, margin, fallback, 0));

    CHECK(run(w.due(t, 10)) == 1);
    CHECK(called_a == 1);
    CHECK(called_b == 0);
    CHECK(w.size() == 1);

    t.remove(b);
    CHECK(run(w.due(t, 20)) == 1);
    CHECK(called_b == 1);
}

// A child that never goes away (stuck in the kernel, or not ours to signal): due margin_ms past
// its kill deadline, not before
static void test_kill_deadline() {
    table_t t;
    waiters_t w;
    int called = 0;

    const auto a = add_ok(t, 100);
    CHECK(t.terminate(a, grace, 1000));
    CHECK(t.kill_deadline(a) == std::optional<int64_t>(1000 + grace));

    CHECK(w.add(t, a, [&]() { called++; }, margin, fallback, 1100));

    // The kill deadline counts, not the fallback from when the wait began
    CHECK(w.next_deadline(t) == std::optional<int64_t>(1000 + grace + margin));
    CHECK(run(w.due(t, 1000 + grace)) == 0);
    CHECK(run(w.due(t, 1000 + grace + margin - 1)) == 0);
    CHECK(run(w.due(t, 1000 + grace + margin)) == 1);
    CHECK(called == 1);
    CHECK(t.live(a));

    // EPERM: no more signals, but the wait still ends at the deadline
    const auto b = add_ok(t, 101);
    CHECK(t.terminate(b, grace, 5000));
    t.give_up(101);
    CHECK(w.add(t, b, [&]() { called++; }, margin, fallback, 5000));
    CHECK(run(w.due(t, 5000 + grace + margin - 1)) == 0);
    CHECK(run(w.due(t, 5000 + grace + margin)) == 1);
    CHECK(called == 2);
}

// The wait began before the close reached the helper (the close is queued on its strand)
static void test_fallback() {
    table_t t;
    waiters_t w;
    int called = 0;

    const auto a = add_ok(t, 100);
    CHECK(!t.kill_deadline(a).has_value());
    CHECK(w.add(t, a, [&]() { called++; }, margin, fallback, 1000));
    CHECK(w.next_deadline(t) == std::optional<int64_t>(1000 + fallback));

    // Never terminated: due at the fallback
    CHECK(run(w.due(t, 1000 + fallback - 1)) == 0);
    CHECK(run(w.due(t, 1000 + fallback)) == 1);
    CHECK(called == 1);

    // Terminated later than expected: the kill deadline replaces the fallback, even past it
    const auto b = add_ok(t, 101);
    CHECK(w.add(t, b, [&]() { called++; }, margin, fallback, 10000));
    CHECK(t.terminate(b, grace, 10800));
    CHECK(w.next_deadline(t) == std::optional<int64_t>(10800 + grace + margin));
    CHECK(run(w.due(t, 10000 + fallback)) == 0);
    CHECK(run(w.due(t, 10800 + grace + margin)) == 1);
    CHECK(called == 2);

    // ... and earlier: the kill deadline, before the fallback
    const auto c = add_ok(t, 102);
    CHECK(w.add(t, c, [&]() { called++; }, margin, fallback, 20000));
    CHECK(t.terminate(c, 0, 20000));
    CHECK(w.next_deadline(t) == std::optional<int64_t>(20000 + margin));
    CHECK(run(w.due(t, 20000 + margin)) == 1);
    CHECK(called == 3);
}

static void test_several() {
    table_t t;
    waiters_t w;
    std::vector<int> order;

    const auto a = add_ok(t, 100);
    const auto b = add_ok(t, 101);
    t.terminate(a, grace, 0);
    t.terminate(b, 1000, 0);

    // Two waits on one child, one on another
    CHECK(w.add(t, a, [&]() { order.push_back(1); }, margin, fallback, 0));
    CHECK(w.add(t, a, [&]() { order.push_back(2); }, margin, fallback, 0));
    CHECK(w.add(t, b, [&]() { order.push_back(3); }, margin, fallback, 0));

    CHECK(w.next_deadline(t) == std::optional<int64_t>(1000 + margin));
    CHECK(run(w.due(t, 1000 + margin)) == 1);
    CHECK(order == std::vector<int>{3});

    t.reaped(100, "Process exited with status 0", pick::exit_handler);
    CHECK(run(w.due(t, 1600)) == 2);
    CHECK((order == std::vector<int>{3, 1, 2}));
    CHECK(w.size() == 0);
}

static void test_cap() {
    table_t t;
    waiters_t w;

    const auto a = add_ok(t, 100);

    for (size_t i = 0; i < waiters_t::max_waiters; i++)
        CHECK(w.add(t, a, []() { }, margin, fallback, 0));

    CHECK(w.size() == waiters_t::max_waiters);
    CHECK(!w.add(t, a, []() { }, margin, fallback, 0));
    CHECK(w.size() == waiters_t::max_waiters);

    t.remove(a);
    CHECK(run(w.due(t, 0)) == waiters_t::max_waiters);
    CHECK(w.size() == 0);
}

static void test_bounds() {
    table_t t;
    waiters_t w;
    constexpr auto big = std::numeric_limits<int64_t>::max();
    constexpr auto max_grace = table_t::max_grace_ms;

    // Margins and fallbacks are cut to the table's longest grace; negative ones count as 0
    const auto a = add_ok(t, 100);
    CHECK(w.add(t, a, []() { }, big, big, 1000));
    CHECK(w.next_deadline(t) == std::optional<int64_t>(1000 + max_grace));
    t.terminate(a, big, 1000);
    CHECK(w.next_deadline(t) == std::optional<int64_t>(1000 + max_grace + max_grace));

    table_t t2;
    waiters_t w2;
    const auto b = add_ok(t2, 100);
    CHECK(w2.add(t2, b, []() { }, -5, -5, 3000));
    CHECK(w2.next_deadline(t2) == std::optional<int64_t>(3000));
    t2.terminate(b, 0, 3000);
    CHECK(w2.next_deadline(t2) == std::optional<int64_t>(3000));
    CHECK(run(w2.due(t2, 3000)) == 1);
}

static void test_clock_backwards() {
    table_t t;
    waiters_t w;
    int called = 0;

    const auto a = add_ok(t, 100);
    CHECK(w.add(t, a, [&]() { called++; }, margin, fallback, 10000));

    // A clock that goes back to 0 counts as no time passed: the fallback isn't moved earlier
    // and a later wait doesn't start before the first
    CHECK(run(w.due(t, 0)) == 0);
    const auto b = add_ok(t, 101);
    CHECK(w.add(t, b, [&]() { called++; }, margin, fallback, 5));
    CHECK(w.next_deadline(t) == std::optional<int64_t>(10000 + fallback));
    CHECK(run(w.due(t, 10000 + fallback - 1)) == 0);
    CHECK(run(w.due(t, 10000 + fallback)) == 2);
    CHECK(called == 2);
}

int main() {
    test_not_live();
    test_reaped();
    test_reaped_attached();
    test_removed_and_reused();
    test_kill_deadline();
    test_fallback();
    test_several();
    test_cap();
    test_bounds();
    test_clock_backwards();

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    printf("ipc exit wait tests passed\n");
    return 0;
}
