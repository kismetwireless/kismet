/* Tests for closing helpers in the IPC child table (kis_ipc_child_table::terminate and friends in
 * kis_ipc_child.h): a closed helper gets SIGTERM term_lead_ms before its kill deadline and SIGKILL
 * at it, each once; a second terminate never moves the deadlines; terminate_all reaches every live
 * child; a reaped child is never signalled; a close from the owner of a reaped child never reaches
 * a newer child with its PID; a clock going backwards counts as no time passed.
 *
 *   make test/ipc_child/terminate_test && test/ipc_child/terminate_test
 */

#include "config.h"

#include <signal.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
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
using pick = table_t::pick;

constexpr int64_t grace = 2000;
constexpr int64_t lead = table_t::term_lead_ms;

static std::vector<table_t::due_signal> sorted(std::vector<table_t::due_signal> v) {
    std::sort(v.begin(), v.end(), [](const auto& a, const auto& b) { return a.pid < b.pid; });
    return v;
}

static bool is(const std::vector<table_t::due_signal>& v, size_t i, pid_t pid, int sig) {
    return i < v.size() && v[i].pid == pid && v[i].sig == sig;
}

// An add that must succeed: the id its owner keeps
static kis_ipc_child_id add_ok(table_t& t, pid_t pid, std::string label = {}) {
    const auto id = t.add(pid, std::move(label));
    CHECK(id.has_value());
    return id.value_or(kis_ipc_child_id{});
}

static void test_terminate_live() {
    table_t t;
    const auto a = add_ok(t, 100, "kismet_cap_test");
    CHECK(t.terminating_count() == 0);
    CHECK(!t.next_deadline().has_value());

    CHECK(t.terminate(a, grace, 1000));
    CHECK(t.terminating_count() == 1);
    CHECK(t.live(a));
    CHECK(t.next_deadline() == 1000 + grace - lead);
    CHECK(t.last_kill_at() == 1000 + grace);

    // Nothing due before the term deadline
    CHECK(t.due_signals(1000).empty());
    CHECK(t.due_signals(1000 + grace - lead - 1).empty());

    auto d = t.due_signals(1000 + grace - lead);
    CHECK(d.size() == 1);
    CHECK(is(d, 0, 100, SIGTERM));
    CHECK(d.size() == 1 && d[0].label == "kismet_cap_test");
    CHECK(t.next_deadline() == 1000 + grace);

    // Once each
    CHECK(t.due_signals(1000 + grace - 1).empty());

    d = t.due_signals(1000 + grace);
    CHECK(d.size() == 1);
    CHECK(is(d, 0, 100, SIGKILL));
    CHECK(!t.next_deadline().has_value());
    CHECK(t.due_signals(1000 + grace + 5000).empty());

    // Still terminating until reaped; then gone with no handler
    CHECK(t.terminating_count() == 1);
    CHECK(t.last_kill_at() == 1000 + grace);
    CHECK(!t.reaped(100, "Process killed by signal 9", pick::exit_handler).has_value());
    CHECK(t.size() == 0);
    CHECK(t.terminating_count() == 0);
    CHECK(!t.last_kill_at().has_value());
}

static void test_terminate_not_live() {
    table_t t;

    // Unknown
    CHECK(!t.terminate(kis_ipc_child_id{200, 1}, grace, 0));
    CHECK(t.size() == 0);

    // Reaped before its handlers were set: exit text kept, not live
    const auto a = add_ok(t, 201);
    CHECK(!t.reaped(201, "Process exited with status 1", pick::exit_handler).has_value());
    CHECK(!t.terminate(a, grace, 0));
    CHECK(t.terminating_count() == 0);
    CHECK(t.due_signals(1000000).empty());

    // ...and its kept text dropped, as detach does: nobody will claim it now
    CHECK(t.size() == 0);
    CHECK(!t.set_handlers(a, nullptr, nullptr).has_value());
}

static void test_terminate_twice_keeps_deadline() {
    table_t t;
    const auto a = add_ok(t, 300);
    CHECK(t.terminate(a, grace, 1000));
    CHECK(!t.terminate(a, grace, 1500));
    CHECK(!t.terminate(a, 10, 1600));
    CHECK(!t.terminate(a, 100000, 1700));
    CHECK(t.last_kill_at() == 1000 + grace);
    CHECK(t.next_deadline() == 1000 + grace - lead);
    CHECK(t.terminating_count() == 1);
}

static void test_terminate_detaches() {
    table_t t;
    int calls = 0;
    const auto a = add_ok(t, 400);
    CHECK(!t.set_handlers(a, [&](const std::string&) { calls++; },
                [&](const std::string&) { calls++; }).has_value());
    CHECK(t.close_handlers().size() == 1);

    CHECK(t.terminate(a, grace, 0));
    CHECK(t.close_handlers().empty());

    // A late set_handlers doesn't attach it again
    CHECK(!t.set_handlers(a, [&](const std::string&) { calls++; }, nullptr).has_value());
    CHECK(!t.reaped(400, "Process exited with status 0", pick::exit_handler).has_value());
    CHECK(calls == 0);
    CHECK(t.size() == 0);
}

static void test_kill_due_skips_term() {
    table_t t;
    const auto a = add_ok(t, 500);
    CHECK(t.terminate(a, grace, 0));

    // The first pass after the kill deadline sends only SIGKILL
    auto d = t.due_signals(grace + 10);
    CHECK(d.size() == 1);
    CHECK(is(d, 0, 500, SIGKILL));
    CHECK(t.due_signals(grace + 20).empty());
}

static void test_zero_and_short_grace() {
    table_t t;
    const auto a = add_ok(t, 600);
    const auto b = add_ok(t, 601);

    CHECK(t.terminate(a, 0, 100));
    CHECK(t.next_deadline() == 100);
    auto d = t.due_signals(100);
    CHECK(d.size() == 1);
    CHECK(is(d, 0, 600, SIGKILL));

    // Shorter than the lead: SIGTERM at once, SIGKILL at the grace
    CHECK(t.terminate(b, lead / 2, 100));
    d = t.due_signals(100);
    CHECK(d.size() == 1);
    CHECK(is(d, 0, 601, SIGTERM));
    CHECK(t.next_deadline() == 100 + lead / 2);

    // A negative grace counts as 0
    const auto c = add_ok(t, 602);
    CHECK(t.terminate(c, -50, 200));
    CHECK(t.last_kill_at() == 100 + lead / 2);
    d = sorted(t.due_signals(100 + lead / 2));
    CHECK(d.size() == 2);
    CHECK(is(d, 0, 601, SIGKILL));
    CHECK(is(d, 1, 602, SIGKILL));

    // A huge grace is capped, not overflowed
    const auto e = add_ok(t, 603);
    CHECK(t.terminate(e, INT64_MAX, 1000));
    CHECK(t.last_kill_at() == 1000 + table_t::max_grace_ms);
}

static void test_reaped_before_deadline() {
    table_t t;
    const auto a = add_ok(t, 700);
    CHECK(t.terminate(a, grace, 0));
    CHECK(!t.reaped(700, "Process exited with status 0", pick::exit_handler).has_value());

    // Never signalled once reaped, even if its PID comes back as another child
    CHECK(t.due_signals(grace * 10).empty());
    const auto b = add_ok(t, 700);
    CHECK(t.terminating_count() == 0);
    CHECK(t.due_signals(grace * 10).empty());
    CHECK(t.live(b));
    CHECK(!t.live(a));
}

// T-423: the old io's close comes after its helper was reaped and the PID went to a new helper;
// the new helper is neither detached nor scheduled for SIGTERM/SIGKILL, and its exit still
// reaches its own handler
static void test_terminate_old_id() {
    table_t t;
    int old_exits = 0;
    int new_exits = 0;

    const auto a = add_ok(t, 750, "old");
    CHECK(!t.set_handlers(a, nullptr, [&](const std::string&) { old_exits++; }).has_value());
    auto r = t.reaped(750, "Process exited with status 0", pick::exit_handler);
    CHECK(r.has_value());

    const auto b = add_ok(t, 750, "new");
    CHECK(!t.set_handlers(b, nullptr, [&](const std::string&) { new_exits++; }).has_value());

    CHECK(!t.terminate(a, grace, 0));
    CHECK(t.terminating_count() == 0);
    CHECK(!t.next_deadline().has_value());
    CHECK(t.due_signals(grace * 10).empty());

    // terminate_all at exit still reaches the new one, under its own label
    CHECK(t.terminate_all(grace, grace * 10) == 1);
    auto d = t.due_signals(grace * 11);
    CHECK(d.size() == 1 && d[0].pid == 750 && d[0].label == "new");

    // A fresh child with the PID, then the old close again: untouched
    CHECK(!t.reaped(750, "Process killed by signal 9", pick::exit_handler).has_value());
    const auto c = add_ok(t, 750, "newer");
    CHECK(!t.set_handlers(c, nullptr, [&](const std::string&) { new_exits++; }).has_value());
    CHECK(!t.terminate(a, grace, grace * 12));
    CHECK(!t.terminate(b, grace, grace * 12));
    CHECK(t.terminating_count() == 0);

    r = t.reaped(750, "Process exited with status 3", pick::exit_handler);
    CHECK(r.has_value());
    if (r.has_value())
        r->first(r->second);
    CHECK(new_exits == 1);
    CHECK(old_exits == 0);
}

static void test_next_deadline_many() {
    table_t t;
    const auto a = add_ok(t, 800);
    const auto b = add_ok(t, 801);
    const auto c = add_ok(t, 802);

    CHECK(t.terminate(c, 5000, 0));
    CHECK(t.terminate(b, grace, 300));
    CHECK(t.terminate(a, grace, 1000));

    CHECK(t.next_deadline() == 300 + grace - lead);
    CHECK(t.last_kill_at() == 5000);

    auto d = t.due_signals(300 + grace - lead);
    CHECK(d.size() == 1);
    CHECK(is(d, 0, 801, SIGTERM));
    CHECK(t.next_deadline() == 300 + grace);

    d = t.due_signals(300 + grace);
    CHECK(d.size() == 1);
    CHECK(is(d, 0, 801, SIGKILL));
    CHECK(t.next_deadline() == 1000 + grace - lead);

    d = t.due_signals(1000 + grace - lead);
    CHECK(d.size() == 1);
    CHECK(is(d, 0, 800, SIGTERM));
    CHECK(t.next_deadline() == 1000 + grace);

    CHECK(!t.reaped(801, "x", pick::exit_handler).has_value());
    CHECK(t.terminating_count() == 2);
    CHECK(t.last_kill_at() == 5000);
}

static void test_terminate_all() {
    table_t t;
    const auto a = add_ok(t, 900, "a");
    add_ok(t, 901, "b");
    add_ok(t, 902, "c");
    add_ok(t, 903);
    CHECK(!t.reaped(903, "Process exited with status 0", pick::exit_handler).has_value());

    // Already terminating keeps its deadline
    CHECK(t.terminate(a, grace, 0));

    CHECK(t.terminate_all(grace, 1000) == 2);
    CHECK(t.terminating_count() == 3);
    CHECK(t.last_kill_at() == 1000 + grace);
    CHECK(t.close_handlers().empty());

    // Idempotent
    CHECK(t.terminate_all(grace, 1500) == 0);
    CHECK(t.last_kill_at() == 1000 + grace);

    auto d = sorted(t.due_signals(1000 + grace));
    CHECK(d.size() == 3);
    CHECK(is(d, 0, 900, SIGKILL));
    CHECK(is(d, 1, 901, SIGKILL));
    CHECK(is(d, 2, 902, SIGKILL));
    CHECK(d.size() == 3 && d[1].label == "b");

    // The reaped-unclaimed entry was never signalled
    for (const auto& s : d)
        CHECK(s.pid != 903);
}

// A child that can't be signalled (EPERM) gets no further signals, but still counts until reaped
static void test_give_up() {
    table_t t;
    const auto a = add_ok(t, 1100);
    const auto b = add_ok(t, 1101);
    CHECK(t.terminate(a, grace, 0));
    CHECK(t.terminate(b, grace, 0));

    auto d = sorted(t.due_signals(grace - lead));
    CHECK(d.size() == 2);
    CHECK(is(d, 0, 1100, SIGTERM));

    t.give_up(1100);
    CHECK(t.next_deadline() == grace);

    d = t.due_signals(grace);
    CHECK(d.size() == 1);
    CHECK(is(d, 0, 1101, SIGKILL));
    CHECK(t.due_signals(grace * 10).empty());
    CHECK(t.terminating_count() == 2);

    // Unknown and not terminating: no effect
    t.give_up(1199);
    const auto c = add_ok(t, 1102);
    t.give_up(1102);
    CHECK(t.terminate(c, grace, grace * 10));
    CHECK(t.due_signals(grace * 20).size() == 1);

    CHECK(!t.reaped(1100, "x", pick::exit_handler).has_value());
    CHECK(t.terminating_count() == 2);
}

static void test_clock_backwards() {
    table_t t;
    const auto a = add_ok(t, 1000);
    CHECK(t.terminate(a, grace, 10000));

    // Going back counts as no time passed: still not due
    CHECK(t.due_signals(5000).empty());
    CHECK(t.due_signals(10000 + grace - lead - 1).empty());
    CHECK(t.due_signals(0).empty());

    auto d = t.due_signals(10000 + grace - lead);
    CHECK(is(d, 0, 1000, SIGTERM));

    // A terminate with a clock behind the last one starts from the last seen time
    const auto b = add_ok(t, 1001);
    CHECK(t.terminate(b, grace, 50));
    CHECK(t.last_kill_at() == 10000 + grace - lead + grace);
}

int main() {
    test_terminate_live();
    test_terminate_not_live();
    test_terminate_twice_keeps_deadline();
    test_terminate_detaches();
    test_kill_due_skips_term();
    test_zero_and_short_grace();
    test_reaped_before_deadline();
    test_terminate_old_id();
    test_next_deadline_many();
    test_terminate_all();
    test_give_up();
    test_clock_backwards();

    if (failures) {
        fprintf(stderr, "terminate_test: %d failure(s)\n", failures);
        return 1;
    }

    printf("terminate_test: ok\n");
    return 0;
}
