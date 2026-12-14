/* Tests for the per-connection record of a capture tool's v3 ERRORs (kis_helper_error_slot in
 * kis_external_policy.h): the close reason window, what is kept, which lines are due, and the
 * same calls from several threads (run it under the tsan flavor too).
 *
 *   make test/external_error/error_slot_test && test/external_error/error_slot_test
 */

#include "config.h"

#include <atomic>
#include <cstdio>
#include <string>
#include <thread>

#include "kis_external_policy.h"

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

using slot_t = kis_helper_error_slot;

constexpr int64_t t0 = 1000000;
const std::string eof = "IPC connection closed";

static void test_window() {
    slot_t s;

    CHECK(s.close_reason(eof, t0) == eof);
    CHECK(!s.reason_logged(eof));

    CHECK(s.receive("decoder exited", true, t0).due == std::optional<uint64_t>(0));
    CHECK(s.close_reason(eof, t0) == "decoder exited (IPC connection closed)");
    CHECK(s.close_reason(eof, t0 + slot_t::window_ms) == "decoder exited (IPC connection closed)");
    CHECK(s.reason_logged("decoder exited (IPC connection closed)"));
    CHECK(!s.reason_logged(eof));

    CHECK(s.close_reason(eof, t0 + slot_t::window_ms + 1) == eof);
    CHECK(!s.reason_logged("decoder exited (IPC connection closed)"));

    // A clock that went backwards doesn't count
    CHECK(s.close_reason(eof, t0 - 1) == eof);
}

// linux_wifi sends the cause, then "no longer appears to be up": the second is the diagnosis
static void test_last_wins() {
    slot_t s;
    s.receive("failed to set channel", true, t0);
    s.receive("interface no longer appears to be up", true, t0 + 5);
    CHECK(s.close_reason(eof, t0 + 10) == "interface no longer appears to be up (IPC connection closed)");
}

// The framework's hop thread notice during a close never replaces the error before it
static void test_closing_notice() {
    slot_t s;
    s.receive("capture thread failed", true, t0);
    s.receive(slot_t::closing_notice, true, t0 + 1);
    CHECK(s.close_reason(eof, t0 + 2) == "capture thread failed (IPC connection closed)");

    slot_t alone;
    alone.receive(slot_t::closing_notice, false, t0);
    CHECK(alone.close_reason(eof, t0 + 1) == std::string(slot_t::closing_notice) + " (IPC connection closed)");
}

// No text: the line says so, nothing is kept
static void test_empty_text() {
    slot_t s;
    CHECK(s.receive("", true, t0).due == std::optional<uint64_t>(0));
    CHECK(s.close_reason(eof, t0 + 1) == eof);

    // and an earlier one stays
    s.receive("real reason", true, t0 + 2);
    s.receive("", true, t0 + 3);
    CHECK(s.close_reason(eof, t0 + 4) == "real reason (IPC connection closed)");

    // the placeholder has its own repeat gate key
    slot_t g;
    CHECK(g.receive("", true, t0).due);
    CHECK(!g.receive("", true, t0 + 1000).due);
}

// Probing, listing or a requested close: kept for the reason, never logged
static void test_record_only() {
    slot_t s;
    CHECK(!s.receive("decoder exited", false, t0).due);
    CHECK(s.close_reason(eof, t0 + 1) == "decoder exited (IPC connection closed)");
    CHECK(!s.reason_logged("decoder exited (IPC connection closed)"));

    // a gate it never reached logs the same text later
    CHECK(s.receive("decoder exited", true, t0 + 2).due == std::optional<uint64_t>(0));
}

// cell_diag, cell_at and wired send an ERROR MESSAGE, then the ERROR with the same text
static void test_message_dedupe() {
    slot_t s;
    s.note_error_message("bring-up failed", t0);
    CHECK(!s.receive("bring-up failed", true, t0 + 3).due);
    CHECK(s.close_reason(eof, t0 + 4) == "bring-up failed (IPC connection closed)");
    // counted as logged: the MESSAGE carried it
    CHECK(s.reason_logged("bring-up failed (IPC connection closed)"));

    // another text, or the same one out of the window, gets its line
    slot_t d;
    d.note_error_message("one thing", t0);
    CHECK(d.receive("another thing", true, t0 + 1).due);
    slot_t late;
    late.note_error_message("x", t0);
    CHECK(late.receive("x", true, t0 + slot_t::window_ms + 1).due);
}

// A local source: one line per text a minute, five lines a minute in all
static void test_local_gates() {
    slot_t s;
    CHECK(s.receive("same", true, t0).due == std::optional<uint64_t>(0));
    CHECK(!s.receive("same", true, t0 + 1000).due);
    CHECK(!s.receive("same", true, t0 + 59000).due);
    CHECK(s.receive("same", true, t0 + 60000).due == std::optional<uint64_t>(2));

    slot_t f;
    int lines = 0;
    for (int i = 0; i < 10000; i++)
        if (f.receive(i % 2 ? "even" + std::to_string(i) : "odd" + std::to_string(i), true, t0 + i).due)
            lines++;
    CHECK(lines == static_cast<int>(slot_t::line_burst));

    // the next minute's first line counts what was held back
    const auto next = f.receive("later", true, t0 + slot_t::line_interval_s * 1000 + 1000);
    CHECK(next.due == std::optional<uint64_t>(10000 - slot_t::line_burst));
}

// A remote: the registry gates the line, then line_due limits it
static void test_remote() {
    slot_t s;
    s.reset("uuid:5:abcde");
    const auto r = s.receive("remote error", true, t0);
    CHECK(r.due == std::optional<uint64_t>(0) && r.repeat_key == "uuid:5:abcde");
    CHECK(s.close_reason("websocket connection closed", t0 + 1) == "remote error (websocket connection closed)");

    for (uint64_t i = 0; i < slot_t::line_burst; i++)
        CHECK(s.line_due(0, t0 / 1000));
    CHECK(!s.line_due(0, t0 / 1000));
    CHECK(s.line_due(3, t0 / 1000 + slot_t::line_interval_s) == std::optional<uint64_t>(4));

    // The registry keeps a kind of its own, apart from handle_error's line
    kis_repeat_log_registry reg;
    CHECK(reg.due("k", kis_repeat_gate_kind::helper_error, "x", 100) == std::optional<uint64_t>(0));
    CHECK(!reg.due("k", kis_repeat_gate_kind::helper_error, "x", 101));
    CHECK(reg.due("k", kis_repeat_gate_kind::error_line, "x", 101) == std::optional<uint64_t>(0));
}

// A new connection forgets the text, the message and the reason; the gates go on
static void test_reset() {
    slot_t s;
    s.note_error_message("m", t0);
    s.receive("old helper", true, t0);
    const auto old_reason = s.close_reason(eof, t0 + 1);
    s.reset({});
    CHECK(s.close_reason(eof, t0 + 2) == eof);
    CHECK(!s.reason_logged(old_reason));
    // the repeat gate still holds the same text back; the message is gone
    CHECK(!s.receive("old helper", true, t0 + 3).due);
    CHECK(s.receive("m", true, t0 + 4).due);
    CHECK(s.receive("x", true, t0 + 5).repeat_key.empty());

    s.opened(t0 / 1000);
}

// The io strand, a websocket request thread and the reaper at once
static void test_threads() {
    slot_t s;
    std::atomic<bool> stop{false};
    std::atomic<uint64_t> lines{0};

    std::thread rx([&]() {
        for (int i = 0; i < 20000; i++)
            if (s.receive(i % 3 ? "a" : "b", i % 5 != 0, t0 + i).due)
                lines++;
        stop = true;
    });

    std::thread closer([&]() {
        int64_t t = t0;
        while (!stop) {
            const auto r = s.close_reason(eof, t++);
            s.reason_logged(r);
        }
    });

    std::thread conn([&]() {
        int64_t t = t0;
        while (!stop) {
            s.note_error_message("a", t);
            s.reset(t % 2 ? "key" : "");
            s.opened(t / 1000);
            s.line_due(0, t / 1000);
            t++;
        }
    });

    rx.join();
    closer.join();
    conn.join();

    CHECK(lines > 0);
}

int main() {
    test_window();
    test_last_wins();
    test_closing_notice();
    test_empty_text();
    test_record_only();
    test_message_dedupe();
    test_local_gates();
    test_remote();
    test_reset();
    test_threads();

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    printf("external error slot tests passed\n");
    return 0;
}
