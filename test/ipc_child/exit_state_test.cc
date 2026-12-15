/* Tests for how a local helper's end is reported on its connection (kis_ipc_exit_state in
 * kis_ipc_child.h): the stream ending before or after the exit, the polls for the exit status,
 * the deadline after the exit, and a clock going backwards.
 *
 *   make test/ipc_child/exit_state_test && test/ipc_child/exit_state_test
 */

#include "config.h"

#include <cstdio>
#include <optional>
#include <string>

#include "kis_ipc_child.h"

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

using state_t = kis_ipc_exit_state;
using what = state_t::what;

constexpr int64_t t0 = 1000000;
const std::string eof = "IPC connection closed";
const std::string st3 = "Process exited with status 3";
const std::string sig9 = "Process killed by signal 9 (Killed)";

static bool is_arm(const state_t::action& a, int64_t ms) {
    return a.act == what::arm && a.ms == ms;
}

static bool is_close(const state_t::action& a, const std::string& transport) {
    return a.act == what::close && a.transport == transport;
}

static bool is_none(const state_t::action& a) {
    return a.act == what::none;
}

// The usual order: the stream ends and the child is already a zombie
static void test_eof_reaped_at_once() {
    state_t s;
    CHECK(is_close(s.stream_end(eof, st3, t0), st3));
    CHECK(s.closed());
    CHECK(!s.stream_end_pending());
    CHECK(is_none(s.exited(st3, 0, t0 + 1)));
    CHECK(is_none(s.tick(0, false, std::nullopt, t0 + 2)));
}

static void test_eof_reaped_on_poll() {
    for (unsigned int found = 1; found <= state_t::polls; found++) {
        state_t s;
        CHECK(is_arm(s.stream_end(eof, std::nullopt, t0), state_t::poll_ms));
        CHECK(s.stream_end_pending());

        for (unsigned int p = 1; p < found; p++)
            CHECK(is_arm(s.tick(0, false, std::nullopt, t0 + p * state_t::poll_ms), state_t::poll_ms));

        CHECK(is_close(s.tick(0, false, sig9, t0 + found * state_t::poll_ms), sig9));
        CHECK(s.closed());
    }
}

// The helper closed its pipe and is still running: the transport, after every poll
static void test_eof_never_reaped() {
    state_t s;
    CHECK(is_arm(s.stream_end(eof, std::nullopt, t0), state_t::poll_ms));

    for (unsigned int p = 1; p < state_t::polls; p++)
        CHECK(is_arm(s.tick(0, false, std::nullopt, t0 + p * state_t::poll_ms), state_t::poll_ms));

    CHECK(is_close(s.tick(0, false, std::nullopt, t0 + state_t::polls * state_t::poll_ms), eof));

    // Its exit later changes nothing
    CHECK(is_none(s.exited(st3, 0, t0 + 5000)));
}

static void test_eof_then_notice() {
    state_t s;
    CHECK(is_arm(s.stream_end(eof, std::nullopt, t0), state_t::poll_ms));
    CHECK(is_close(s.exited(st3, 0, t0 + 5), st3));
    CHECK(is_none(s.tick(0, false, std::nullopt, t0 + 20)));

    // A second stream end is ignored
    CHECK(is_none(s.stream_end("IPC connection error: x", std::nullopt, t0 + 30)));
}

static void test_notice_then_eof() {
    state_t s;
    CHECK(is_arm(s.exited(st3, 100, t0), state_t::tick_ms));
    CHECK(!s.stream_end_pending());
    CHECK(is_close(s.stream_end(eof, std::nullopt, t0 + 300), st3));

    // A second notice is ignored
    state_t s2;
    CHECK(is_arm(s2.exited(st3, 0, t0), state_t::tick_ms));
    CHECK(is_none(s2.exited(sig9, 0, t0 + 10)));
    CHECK(is_close(s2.stream_end(eof, std::nullopt, t0 + 20), st3));
}

// Exit seen, the pipe held open by someone else with nothing more read
static void test_idle_deadline() {
    state_t s;
    CHECK(is_arm(s.exited(st3, 100, t0), state_t::tick_ms));

    for (int64_t t = state_t::tick_ms; t < state_t::idle_ms; t += state_t::tick_ms)
        CHECK(is_arm(s.tick(100, false, std::nullopt, t0 + t), state_t::tick_ms));

    CHECK(is_arm(s.tick(100, false, std::nullopt, t0 + state_t::idle_ms - 1), state_t::tick_ms));
    CHECK(is_close(s.tick(100, false, std::nullopt, t0 + state_t::idle_ms), st3));
}

static void test_progress_extends() {
    state_t s;
    CHECK(is_arm(s.exited(st3, 0, t0), state_t::tick_ms));

    // Frames keep coming 4 s apart: never idle for 5 s
    CHECK(is_arm(s.tick(10, false, std::nullopt, t0 + 4000), state_t::tick_ms));
    CHECK(is_arm(s.tick(20, false, std::nullopt, t0 + 8000), state_t::tick_ms));
    CHECK(is_arm(s.tick(20, false, std::nullopt, t0 + 12000), state_t::tick_ms));
    CHECK(is_close(s.tick(20, false, std::nullopt, t0 + 13000), st3));
}

static void test_backlog_extends() {
    state_t s;
    CHECK(is_arm(s.exited(st3, 0, t0), state_t::tick_ms));

    // Held back by the packet backlog: not idle, until the maximum
    for (int64_t t = state_t::tick_ms; t < state_t::max_ms; t += state_t::tick_ms)
        CHECK(is_arm(s.tick(0, true, std::nullopt, t0 + t), state_t::tick_ms));

    CHECK(is_close(s.tick(0, true, std::nullopt, t0 + state_t::max_ms), st3));
}

static void test_max_with_progress() {
    state_t s;
    CHECK(is_arm(s.exited(st3, 0, t0), state_t::tick_ms));

    uint64_t bytes = 0;
    for (int64_t t = state_t::tick_ms; t < state_t::max_ms; t += state_t::tick_ms)
        CHECK(is_arm(s.tick(bytes += 100, false, std::nullopt, t0 + t), state_t::tick_ms));

    CHECK(is_close(s.tick(bytes += 100, false, std::nullopt, t0 + state_t::max_ms), st3));
}

// A clock that goes backwards counts as no time passed
static void test_clock_backwards() {
    state_t s;
    CHECK(is_arm(s.exited(st3, 0, t0), state_t::tick_ms));
    CHECK(is_arm(s.tick(0, false, std::nullopt, t0 - 100000), state_t::tick_ms));
    CHECK(is_arm(s.tick(0, false, std::nullopt, t0 + state_t::idle_ms - 1), state_t::tick_ms));
    CHECK(is_close(s.tick(0, false, std::nullopt, t0 + state_t::idle_ms), st3));

    state_t e;
    CHECK(is_arm(e.stream_end(eof, std::nullopt, t0), state_t::poll_ms));
    CHECK(is_arm(e.tick(0, false, std::nullopt, 0), state_t::poll_ms));
}

// A tick with nothing pending (a stale timer) does nothing
static void test_spurious_tick() {
    state_t s;
    CHECK(is_none(s.tick(0, false, std::nullopt, t0)));
    CHECK(!s.closed());
}

int main() {
    test_eof_reaped_at_once();
    test_eof_reaped_on_poll();
    test_eof_never_reaped();
    test_eof_then_notice();
    test_notice_then_eof();
    test_idle_deadline();
    test_progress_extends();
    test_backlog_extends();
    test_max_with_progress();
    test_clock_backwards();
    test_spurious_tick();

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    printf("ipc exit state tests passed\n");
    return 0;
}
