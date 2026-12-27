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

#ifndef __REGEX_FILTER_H__
#define __REGEX_FILTER_H__

// Regexes from REST filter requests and config rules, compiled and matched under the shared
// limits in regex_limits.h.  Errors are regex_error with fixed text that never repeats the
// pattern.

#include "config.h"

#include <stdint.h>

#include <atomic>
#include <chrono>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "nlohmann/json.hpp"
#include "regex_limits.h"

#ifdef HAVE_LIBPCRE1
#include <pcre.h>
#endif

namespace kis_regex {

namespace error_text {
    constexpr const char *not_pairs = "regex must be a list of [field, regex] pairs";
    constexpr const char *too_many_pairs = "too many regex pairs";
    constexpr const char *field_too_long = "regex field is longer than 1024 bytes";
    constexpr const char *too_long = "regex is longer than 4096 bytes";
    constexpr const char *too_deep = "regex nests groups more than 32 deep";
    constexpr const char *invalid = "regex is not a valid pattern";
    constexpr const char *too_slow = "regex filter took longer than 10 seconds";
    constexpr const char *no_pcre = "Kismet was not compiled with PCRE support";
}

static_assert(max_pattern_len == 4096 && max_nesting == 32 && max_field_path_len == 1024 &&
        max_filter_time == std::chrono::seconds{10}, "update the error texts");

class regex_error : public std::runtime_error {
public:
    explicit regex_error(const char *text) :
        std::runtime_error{text} { }
};

using filter_pair = std::pair<std::string, std::string>;

// The [field, regex] pairs of a request's "regex" value: a list of at most max_filter_pairs
// pairs of strings, each field at most max_field_path_len bytes, else regex_error
std::vector<filter_pair> filter_pairs(const nlohmann::json& j);

// The same count and field checks for pairs from elsewhere
void check_filter_pairs(const std::vector<filter_pair>& pairs);

// The field path, or regex_error when it's over max_field_path_len
const std::string& checked_field(const std::string& field);

// An upper bound on how deep a pattern nests groups.  Escapes, \Q..\E quotes, classes,
// (?#) comments and verb names are skipped; after a construct whose extent depends on
// options or on details of the library (an x-mode '#' comment, escape arguments holding
// syntax characters, callout strings, extended classes) every later '(' counts as an open
// and no ')' as a close, so the result never falls below the real depth.
uint32_t paren_depth_bound(std::string_view pattern);

enum class match_result : uint8_t {
    match,
    no_match,
    limit,
};

// Per-request scratch shared by every regex of one request on one thread.  PCRE2 10.41 and
// later keep the heap frames of the last match in the match data, so one block per
// request bounds what a request holds to one heap limit.
class match_scratch {
public:
    match_scratch();
    ~match_scratch();

    match_scratch(const match_scratch&) = delete;
    match_scratch& operator=(const match_scratch&) = delete;

private:
    friend class bounded_regex;
#ifdef HAVE_LIBPCRE2
    pcre2_match_data *md = nullptr;
#endif
};

// One compiled pattern.  Throws regex_error when the pattern is too long, nests too deep,
// holds a NUL or doesn't compile.
class bounded_regex {
public:
    explicit bounded_regex(std::string_view pattern);
    ~bounded_regex();

    bounded_regex(const bounded_regex&) = delete;
    bounded_regex& operator=(const bounded_regex&) = delete;

    bounded_regex(bounded_regex&& o) noexcept;
    bounded_regex& operator=(bounded_regex&& o) noexcept;

    match_result match(std::string_view subject, match_scratch& scratch) const;

    // PCRE1 recursion limit for this library's frame size
    static uint32_t pcre1_depth();

private:
    void release() noexcept;

#if defined(HAVE_LIBPCRE2)
    pcre2_code *re = nullptr;
    pcre2_match_context *mctx = nullptr;
#elif defined(HAVE_LIBPCRE1)
    pcre *re = nullptr;
    pcre_extra *study = nullptr;
    pcre_extra extra{};
#endif
};

// One device's match time budget.  start() for each device, end_match() after every match
// call that didn't match: the device's first call starts its clock (the first match is
// bounded by the limits) and every 4th after checks it.  It returns false once the device's
// later matches have taken more than the ceiling of both wall and thread CPU time (time the
// thread spends descheduled, under a CPU quota or on a busy host, isn't charged to the
// device); the caller then treats the device as not matching.  Never throws, since the
// device rules JIT calls it from native frames.
class device_budget {
public:
    using clock = std::chrono::steady_clock;

    explicit device_budget(std::chrono::nanoseconds in_ceiling = max_device_match_time) noexcept :
        ceiling{in_ceiling} { }

    void start() noexcept {
        device_calls = 0;
        cpu_base_set = false;
    }

    // Whether the next end_match() reads the clock
    bool due() const noexcept {
        return device_calls == 0 || (device_calls & device_check_mask) == 0;
    }

    [[nodiscard]] bool end_match() noexcept {
        if (!due()) {
            device_calls++;
            return true;
        }

        return end_match(clock::now());
    }

    // end_match() with the clock read by the caller, when due()
    [[nodiscard]] bool end_match(clock::time_point now) noexcept {
        const auto n = device_calls++;

        if (n == 0) {
            device_start = now;
            if (now - cpu_ref_wall > cpu_ref_max_age)
                set_cpu_ref(now);
        } else if (now - device_start > ceiling && device_cpu_over(now)) {
            return false;
        }

        return true;
    }

    // Reads the thread's CPU clock as of a steady clock reading taken just before
    void set_cpu_ref(clock::time_point now) noexcept;

private:
    static constexpr uint32_t device_check_mask = 3;
    static constexpr std::chrono::milliseconds cpu_ref_max_age{5};

    // Whether the device's matches have used more than the ceiling of thread CPU
    bool device_cpu_over(clock::time_point now) noexcept;

    std::chrono::nanoseconds ceiling;
    clock::time_point device_start{};
    uint32_t device_calls = 0;

    // The last thread CPU reading and the steady time just before it; cpu_base is an upper
    // bound on the thread's CPU time when the device's clock started
    clock::time_point cpu_ref_wall{};
    std::chrono::nanoseconds cpu_ref{0};
    std::chrono::nanoseconds cpu_base{0};
    bool cpu_ref_valid = false;
    bool cpu_base_set = false;
};

// Request and per-device time budgets.  tick() once per device (or SSID group): it reads the
// clock on the first call and every 16th after, and throws once the request deadline has
// passed.  end_match() as device_budget's, and it throws once the deadline has passed.
class deadline_ticker {
public:
    using clock = std::chrono::steady_clock;

    explicit deadline_ticker(clock::time_point in_deadline = clock::time_point::max()) :
        deadline{in_deadline} { }

    void tick() {
        budget.start();

        if ((count++ & tick_mask) == 0) {
            const auto now = clock::now();
            if (now > deadline)
                throw regex_error(error_text::too_slow);
            budget.set_cpu_ref(now);
        }
    }

    [[nodiscard]] bool end_match() {
        if (!budget.due())
            return budget.end_match();

        const auto now = clock::now();

        if (now > deadline)
            throw regex_error(error_text::too_slow);

        return budget.end_match(now);
    }

private:
    static constexpr uint32_t tick_mask = 15;

    clock::time_point deadline;
    uint32_t count = 0;
    device_budget budget;
};

// Entries that filters skipped because matching them hit a limit, for one log line at most
// every skip_log_interval.  note() counts skips; take() returns the number to log (every skip
// since the last line) or 0, and add() is both.  Shared by request and packet threads; the
// counts need no ordering, so they're relaxed.
class skip_log {
public:
    using clock = std::chrono::steady_clock;

    void note(size_t n) noexcept {
        if (n != 0)
            pending.fetch_add(n, std::memory_order_relaxed);
    }

    size_t take(clock::time_point now = clock::now()) noexcept;

    size_t add(size_t n, clock::time_point now = clock::now());

private:
    static constexpr int64_t never = INT64_MIN;

    std::atomic<size_t> pending{0};
    std::atomic<int64_t> last_ns{never};
};

// The process-wide logs for device and SSID group filters
skip_log& device_skip_log();
skip_log& ssid_skip_log();

// The pattern of a config rule (alerts.apspoof.rule, alerts.ssidcanary.rule), compiled as
// bounded_regex compiles it; throws regex_error the same way.  Empty in a build without PCRE,
// where those rules load and never match.
std::optional<bounded_regex> config_regex(std::string_view pattern);

// Whether config_regex() takes the pattern
bool pattern_valid(std::string_view pattern);

// Packet text (an SSID) against a config pattern, with a match scratch kept per thread.  True
// only on a match; a limit hit, or no memory for the scratch, is noted in skips and reads as
// no match.
bool match_packet_text(const bounded_regex& re, std::string_view subject, skip_log& skips) noexcept;

}

#endif
