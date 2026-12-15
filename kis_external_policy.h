/*
    This file is part of Kismet

    Kismet is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

    Kismet is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with Kismet; if not, write to the Free Software
    Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
*/

#ifndef __KIS_EXTERNAL_POLICY_H__
#define __KIS_EXTERNAL_POLICY_H__

#include "config.h"

#include <array>
#include <atomic>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <stdint.h>
#include <string>
#include <string_view>

// Which external protocol commands a peer may use, and the checks on what an external
// plugin hands the web server.  No server dependencies, so it can be tested on its own.

// Web route, web login and eventbus commands, which only external plugins Kismet launches
// itself may send; the command name, or empty for any other command
std::string_view kis_external_v3_server_api_cmd(uint16_t command);
bool kis_external_v2_server_api_cmd(std::string_view command);

// What a remote capture connection may send before its NEWSOURCE
bool kis_external_v3_remote_handshake_cmd(uint16_t command);
bool kis_external_v2_remote_handshake_cmd(std::string_view command);

// Rate limit for one kind of log line a peer can trigger: at most burst lines per interval,
// whichever thread asks.  Lines held back are counted and the count goes with the next line
// logged; each is counted once, though one racing a logged line may land in the next count,
// and threads racing a new interval may log a line or two past the burst.
class kis_log_limiter {
public:
    explicit constexpr kis_log_limiter(int64_t interval_s, uint64_t burst = 1) noexcept :
        interval_s_{interval_s},
        burst_{burst},
        used_{burst} { }

    kis_log_limiter(const kis_log_limiter&) = delete;
    kis_log_limiter& operator=(const kis_log_limiter&) = delete;

    // When this line may be logged, how many were held back since the last one; nullopt when
    // it is held back too.  The second form reads the monotonic clock.
    std::optional<uint64_t> due(int64_t now_s);
    std::optional<uint64_t> due();

    // The same for a line a caller's own gate let through after holding back also_held of its
    // own: they are in the count when it is due, and counted with it when it is held back
    std::optional<uint64_t> due_after_held(uint64_t also_held, int64_t now_s);
    std::optional<uint64_t> due_after_held(uint64_t also_held);

private:
    const int64_t interval_s_;
    const uint64_t burst_;
    // Start of the current interval, 0 before the first line, and the lines asked for in it;
    // used_ starts full, so a thread racing the first line can't pass before it's counted
    std::atomic<int64_t> window_s_{0};
    std::atomic<uint64_t> used_;
    std::atomic<uint64_t> held_{0};
};

// " (N similar suppressed)" for a line that follows N held back ones, or empty for none
std::string kis_log_suppressed_note(uint64_t suppressed);

// Whether a source that opened stayed up for stable_s, asked at its next failure; an open
// counts for the first failure after it only, and a clock that went backwards counts as up.
// Not thread safe: the owner serializes calls (a datasource holds its ext_mutex).
class kis_open_window {
public:
    static constexpr int64_t default_stable_s = 60;

    explicit constexpr kis_open_window(int64_t stable_s = default_stable_s) noexcept :
        stable_s_{stable_s} { }

    // The source opened at now_s
    constexpr void opened(int64_t now_s) noexcept {
        pending_ = true;
        opened_s_ = now_s;
    }
    void opened();

    // A failure at now_s: true when it follows an open that lasted stable_s
    constexpr bool stayed_up(int64_t now_s) noexcept {
        if (!pending_)
            return false;

        pending_ = false;

        return now_s < opened_s_ || now_s - opened_s_ >= stable_s_;
    }
    bool stayed_up();

private:
    int64_t stable_s_;
    bool pending_{false};
    int64_t opened_s_{0};
};

constexpr unsigned int kis_source_retry_min_delay_s = 5;
constexpr unsigned int kis_source_retry_max_delay_cap_s = 3600;

// Seconds before re-opening a source after its Nth error in a row.  By default a fixed
// 5 seconds; with kismet.sources.retry_max_delay (max_s) set above 5, the wait starts at 5
// and doubles per failure up to max_s, so a source that can't be opened isn't retried every
// 5 seconds for as long as Kismet runs.
constexpr unsigned int kis_source_retry_delay_s(unsigned int failures, unsigned int max_s) {
    // Capped here too, so the doubling can't wrap
    if (max_s > kis_source_retry_max_delay_cap_s)
        max_s = kis_source_retry_max_delay_cap_s;

    unsigned int delay = kis_source_retry_min_delay_s;

    for (unsigned int i = 1; i < failures && delay < max_s; i++)
        delay *= 2;

    if (delay > max_s)
        delay = max_s;

    return delay > kis_source_retry_min_delay_s ? delay : kis_source_retry_min_delay_s;
}

static_assert(kis_source_retry_delay_s(0, 5) == 5 && kis_source_retry_delay_s(1, 5) == 5 &&
        kis_source_retry_delay_s(100, 5) == 5 && kis_source_retry_delay_s(100, 0) == 5);
static_assert(kis_source_retry_delay_s(1, 60) == 5 && kis_source_retry_delay_s(2, 60) == 10 &&
        kis_source_retry_delay_s(4, 60) == 40 && kis_source_retry_delay_s(5, 60) == 60 &&
        kis_source_retry_delay_s(0xFFFFFFFF, 60) == 60);
static_assert(kis_source_retry_delay_s(2, 7) == 7 && kis_source_retry_delay_s(10, 3600) == 2560 &&
        kis_source_retry_delay_s(11, 3600) == 3600 &&
        kis_source_retry_delay_s(0xFFFFFFFF, 0xFFFFFFFF) == 3600);

// Repeats of one source's error, such as a busy or unplugged device the server keeps trying
// to open: a reason other than the last one logged is logged at once, the same reason at most
// once per interval, with the count held back since.  After opened(), the next reason is
// logged at once if the source stayed up for stable_s, so a source that flaps doesn't log
// every failure.  Reasons are compared by their first max_reason_len bytes and their length.
// Not thread safe: the owner serializes calls (a datasource holds its ext_mutex).
class kis_repeat_log_gate {
public:
    static constexpr int64_t default_interval_s = 60;
    static constexpr int64_t default_stable_s = kis_open_window::default_stable_s;
    static constexpr size_t max_reason_len = 256;

    explicit constexpr kis_repeat_log_gate(int64_t interval_s = default_interval_s,
            int64_t stable_s = default_stable_s) noexcept :
        interval_s_{interval_s},
        open_{stable_s} { }

    // When this reason may be logged, how many were held back since the last line; nullopt
    // when it is held back.  A clock that went backwards counts as due.  The second form
    // reads the monotonic clock.
    std::optional<uint64_t> due(std::string_view reason, int64_t now_s);
    std::optional<uint64_t> due(std::string_view reason);

    // The source opened at now_s
    void opened(int64_t now_s);
    void opened();

    // Forget the last reason
    void reset();

    // Nothing held back and the interval since the last line has passed: a fresh gate would
    // decide every later reason the same way
    bool idle(int64_t now_s) const;

private:
    bool same(std::string_view reason) const;

    int64_t interval_s_;

    bool have_reason_{false};
    int64_t last_s_{0};
    uint64_t held_{0};
    size_t reason_len_{0};
    std::array<char, max_reason_len> reason_{};

    kis_open_window open_;
};

// The lines a datasource gates by repeat: handle_error's line, handle_source_error's line and
// SOURCEERROR alert, the tracker's "could not connect remote source" line, the line for an
// ERROR a capture tool sends, and the warning for a definition with strays
// (config_definition_stray_message)
enum class kis_repeat_gate_kind : uint8_t {
    error_line = 0, source_error = 1, connect_error = 2, helper_error = 3, definition_warning = 4
};

// Repeat gates for remote sources, kept across reconnects.  Until an open succeeds, every
// connect of a remote capture is a new source object, so per-object gates never see a repeat;
// these are found by kis_remote_repeat_key instead.  An open of a key with no errors adds
// nothing.  Bounded: at most max_entries; adding one first drops entries that can't hold
// anything back (idle) or held a count for held_expire_s, then the one used longest ago if
// still full.  Keys compare by their first max_key_len bytes.  An ordered map, so keys a
// remote picks can't be chosen to collide.  Not thread safe: the owner serializes calls.
class kis_repeat_log_registry {
public:
    static constexpr size_t default_max_entries = 256;
    static constexpr size_t max_key_len = 256;
    static constexpr int64_t held_expire_s = 3600;

    explicit kis_repeat_log_registry(size_t max_entries = default_max_entries,
            int64_t interval_s = kis_repeat_log_gate::default_interval_s,
            int64_t stable_s = kis_repeat_log_gate::default_stable_s) :
        max_entries_{max_entries > 0 ? max_entries : 1},
        interval_s_{interval_s},
        stable_s_{stable_s} { }

    // kis_repeat_log_gate::due on that key's gate of this kind
    std::optional<uint64_t> due(std::string_view key, kis_repeat_gate_kind kind, std::string_view reason,
            int64_t now_s);
    std::optional<uint64_t> due(std::string_view key, kis_repeat_gate_kind kind, std::string_view reason);

    // The source with that key opened at now_s
    void opened(std::string_view key, int64_t now_s);
    void opened(std::string_view key);

    size_t size() const { return entries_.size(); }

private:
    static constexpr size_t gate_kinds = 5;
    static_assert(static_cast<size_t>(kis_repeat_gate_kind::definition_warning) + 1 == gate_kinds);

    struct entry {
        std::array<kis_repeat_log_gate, gate_kinds> gates;
        int64_t touched_s;
    };

    entry& find_or_add(std::string_view key, int64_t now_s);
    bool expired(const entry& e, int64_t now_s) const;

    size_t max_entries_;
    int64_t interval_s_;
    int64_t stable_s_;
    std::map<std::string, entry, std::less<>> entries_;
};

// The key a remote source's repeat gates are kept under across its reconnects: "uuid:", the
// UUID it announced and its peer address (UUIDs can collide across hosts), or, without one,
// its source type, capture interface and peer address
// (not the definition, whose options may hold secrets and change between connects; not the
// peer's port, which changes on every connect).  Each part is length-prefixed and capped, so
// one part can't pose as another and the key fits kis_repeat_log_registry::max_key_len.
std::string kis_remote_repeat_key(std::string_view uuid, std::string_view type, std::string_view interface,
        std::string_view peer);

// The v3 ERRORs a capture tool sent on one connection.  Tools send one before they exit, but
// some also send one and keep running (a failed channel set), so an ERROR changes nothing by
// itself: its text is kept as the reason for a close that follows within window_ms, and gets
// a line, gated by repeat and limited per source.  Thread safe: the datasource's io strand,
// a websocket request thread and the helper reaper all reach it.  Its mutex is a leaf; nothing
// is taken or logged under it.
class kis_helper_error_slot {
public:
    static constexpr int64_t window_ms = 10000;

    // Lines per source after the repeat gate, so a tool alternating texts can't flood
    static constexpr int64_t line_interval_s = 60;
    static constexpr uint64_t line_burst = 5;

    // The line for an ERROR without text; nothing is kept for it
    static constexpr std::string_view no_text = "[no reason given by the capture tool]";

    // What the capture framework sends when a close stops it starting a hop thread; it never
    // replaces the error kept before it
    static constexpr std::string_view closing_notice = "source is closing, not starting a channel hopping thread";

    struct receipt {
        // A line is due, with the count held back before it; nullopt when it isn't
        std::optional<uint64_t> due;
        // A remote's repeat key: the caller gates the line by it, then calls line_due
        std::string repeat_key;
    };

    // A new connection: the kept error, message and close reason are dropped; the repeat gate
    // and line limit go on.  repeat_key is a remote's kis_remote_repeat_key, empty when local.
    void reset(std::string_view repeat_key);

    // The source opened at now_s; for its repeat gate, as kis_repeat_log_gate::opened
    void opened(int64_t now_s);

    // The tool logged text as an ERROR-level MESSAGE; an ERROR with that text in the window
    // adds no line of its own
    void note_error_message(std::string_view text, int64_t now_ms);

    // An ERROR at now_ms with cleaned text, empty if it gave none.  The text is kept (the last
    // one wins) unless it is empty, or the closing notice while another is kept.  With in_log
    // false (probing, listing, a requested close) it is only kept.  Otherwise it counts as
    // logged, and the line is due unless it repeats the ERROR MESSAGE in the window; for a
    // local source, also unless the repeat gate or the line limit holds it back.
    receipt receive(std::string_view text, bool in_log, int64_t now_ms);

    // The line limit for a remote's line that its registry gate let through with held
    std::optional<uint64_t> line_due(uint64_t held, int64_t now_s);

    // The reason a connection that closed with transport at now_ms closed: "text (transport)"
    // with the kept text when it is at most window_ms old (a clock that went backwards
    // doesn't count), else transport
    std::string close_reason(std::string_view transport, int64_t now_ms);

    // reason is the last close_reason built from a kept text, and that text counted as logged
    bool reason_logged(std::string_view reason);

private:
    static bool in_window(int64_t then_ms, int64_t now_ms) {
        return now_ms >= then_ms && now_ms - then_ms <= window_ms;
    }

    std::mutex mutex_;

    std::string repeat_key_;

    bool have_text_{false};
    std::string text_;
    int64_t text_ms_{0};
    bool text_logged_{false};

    bool have_message_{false};
    std::string message_;
    int64_t message_ms_{0};

    std::string last_reason_;
    bool last_reason_logged_{false};

    kis_repeat_log_gate gate_;
    kis_log_limiter line_limit_{line_interval_s, line_burst};
};

constexpr size_t kis_external_max_routes = 64;
constexpr size_t kis_external_max_route_len = 256;
constexpr size_t kis_external_max_event_subs = 256;
constexpr size_t kis_external_max_headers = 32;
constexpr size_t kis_external_max_header_name_len = 64;
constexpr size_t kis_external_max_header_value_len = 4096;

// Why a plugin route can't be registered, or empty when it can.  Routes are literal paths:
// '/' then [A-Za-z0-9/_.~-], no empty or dot-led segments, no regex or :param syntax
std::string external_route_problem(std::string_view path);

// GET, POST, PUT or DELETE
bool external_route_verb_ok(std::string_view verb);

// The route pattern the web server compiles for a checked literal path; '.' is the only
// regex metacharacter the path charset allows
std::string external_route_pattern(std::string_view path);

// Who registered a plugin route: one per external interface, never reused
uint64_t next_external_route_owner();

// Why a route can't be added on a path a plugin route already uses, or empty when it can.  A
// path belongs to the plugin that registered it first, which may add each other verb once
std::string external_route_clash(uint64_t owner, std::string_view verb,
        uint64_t existing_owner, std::string_view existing_verb);

// Why a plugin response header can't be sent, or empty when it can: an RFC 7230 token name
// that isn't a framing or connection header, and a value without control characters
std::string external_header_problem(std::string_view name, std::string_view value);

#endif
