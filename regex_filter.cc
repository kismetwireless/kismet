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

#include "config.h"

#include <limits.h>
#include <time.h>

#include <algorithm>
#include <memory>
#include <new>
#include <string>
#include <utility>

#include "regex_filter.h"

namespace kis_regex {

namespace {
    constexpr size_t npos = std::string_view::npos;

    constexpr bool is_alnum(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
    }

    constexpr bool is_upper(char c) {
        return c >= 'A' && c <= 'Z';
    }

    constexpr bool is_digit(char c) {
        return c >= '0' && c <= '9';
    }

    bool at(std::string_view p, size_t i, char c) {
        return i < p.size() && p[i] == c;
    }

    // Returned by class_end when the class's extent can't be known exactly
    constexpr size_t unsure = npos - 1;

    // The argument of an escape such as \x{..}, \p{..} or \k<..> that starts at p[i]; the index
    // after its closer, or unsure when it holds one of the given syntax characters or doesn't
    // close.  An argument made only of other characters parses the same whether the library
    // takes it as an argument or as literals.
    size_t escape_arg_end(std::string_view p, size_t i, std::string_view syntax) {
        const char closer = p[i] == '{' ? '}' : p[i] == '<' ? '>' : '\'';

        for (size_t j = i + 1; j < p.size(); j++) {
            if (p[j] == closer)
                return j + 1;
            if (syntax.find(p[j]) != npos)
                return unsure;
        }

        return unsure;
    }

    // check_posix_syntax() of PCRE1 and PCRE2: p[i] is a '[' inside a class followed by ':',
    // '.' or '='; the index of the item's closing ']', or npos when it isn't a POSIX item
    size_t posix_item_end(std::string_view p, size_t i) {
        const char term = p[i + 1];

        for (size_t j = i + 2; j < p.size(); j++) {
            if (p[j] == '\\' && (at(p, j + 1, ']') || at(p, j + 1, '\\')))
                j++;
            else if ((p[j] == '[' && at(p, j + 1, term)) || p[j] == ']')
                return npos;
            else if (p[j] == term && at(p, j + 1, ']'))
                return j + 1;
        }

        return npos;
    }

    // Where the class prefix (^, \E, \Q\E and, in PCRE2 extended-more mode, spaces and tabs)
    // ends, starting after the '['
    size_t class_prefix_end(std::string_view p, size_t j, bool skip_space) {
        bool negate = false;

        while (j < p.size()) {
            if (p[j] == '\\' && at(p, j + 1, 'E'))
                j += 2;
            else if (p[j] == '\\' && p.substr(j + 1, 3) == "Q\\E")
                j += 4;
            else if (skip_space && (p[j] == ' ' || p[j] == '\t'))
                j++;
            else if (!negate && p[j] == '^') {
                negate = true;
                j++;
            } else
                break;
        }

        return j;
    }

    // p[i] is a '[' that starts a class; the index of its closing ']', npos when it doesn't
    // close, or unsure
    size_t class_end(std::string_view p, size_t i) {
        // A ']' first in the class is a literal.  (?xx) also skips spaces and tabs before it,
        // which a scan can't see; when that changes which ']' is first, give up.
        const auto plain = class_prefix_end(p, i + 1, false);
        const auto xx = class_prefix_end(p, i + 1, true);
        const bool plain_lit = at(p, plain, ']');
        const bool xx_lit = at(p, xx, ']');

        if (plain_lit != xx_lit || (plain_lit && plain != xx))
            return unsure;

        size_t j = plain_lit ? plain + 1 : plain;

        while (j < p.size()) {
            const char c = p[j];

            if (c == ']')
                return j;

            if (c == '\\') {
                const auto n = j + 1 < p.size() ? p[j + 1] : '\0';

                if (n == 'Q') {
                    const auto e = p.find("\\E", j + 2);
                    if (e == npos)
                        return npos;
                    j = e + 2;
                } else if (n == 'c') {
                    j += 3;
                } else if (is_alnum(n) && at(p, j + 2, '{')) {
                    j = escape_arg_end(p, j + 2, "\\[]");
                    if (j == unsure)
                        return unsure;
                } else {
                    j += 2;
                }
                continue;
            }

            if (c == '[' && (at(p, j + 1, ':') || at(p, j + 1, '.') || at(p, j + 1, '='))) {
                const auto e = posix_item_end(p, j);
                j = e == npos ? j + 1 : e + 1;
                continue;
            }

            j++;
        }

        return npos;
    }

    uint32_t saturate(size_t v) {
        return v > UINT32_MAX ? UINT32_MAX : (uint32_t) v;
    }
}

std::vector<filter_pair> filter_pairs(const nlohmann::json& j) {
    if (!j.is_array())
        throw regex_error(error_text::not_pairs);

    if (j.size() > max_filter_pairs)
        throw regex_error(error_text::too_many_pairs);

    std::vector<filter_pair> ret;
    ret.reserve(j.size());

    for (const auto& p : j) {
        if (!p.is_array() || p.size() != 2 || !p[0].is_string() || !p[1].is_string())
            throw regex_error(error_text::not_pairs);

        ret.emplace_back(p[0].get<std::string>(), p[1].get<std::string>());
    }

    check_filter_pairs(ret);

    return ret;
}

void check_filter_pairs(const std::vector<filter_pair>& pairs) {
    if (pairs.size() > max_filter_pairs)
        throw regex_error(error_text::too_many_pairs);

    for (const auto& p : pairs)
        checked_field(p.first);
}

const std::string& checked_field(const std::string& field) {
    if (field.size() > max_field_path_len)
        throw regex_error(error_text::field_too_long);
    return field;
}

uint32_t paren_depth_bound(std::string_view p) {
    size_t depth = 0;
    size_t max_depth = 0;
    size_t i = 0;

    // From here on every '(' opens and no ')' closes
    const auto conservative = [&]() {
        return saturate(std::max(max_depth, depth + (size_t) std::count(p.begin() + i, p.end(), '(')));
    };

    while (i < p.size()) {
        const char c = p[i];

        if (c == '\\') {
            const auto n = i + 1 < p.size() ? p[i + 1] : '\0';

            if (n == 'Q') {
                const auto e = p.find("\\E", i + 2);
                if (e == npos)
                    break;
                i = e + 2;
            } else if (n == 'c') {
                i += 3;
            } else if (is_alnum(n) && (at(p, i + 2, '{') || at(p, i + 2, '<') || at(p, i + 2, '\''))) {
                const auto e = escape_arg_end(p, i + 2, "\\()[]#");
                if (e == unsure)
                    return conservative();
                i = e;
            } else {
                i += 2;
            }
            continue;
        }

        if (c == '[') {
            const auto e = class_end(p, i);
            if (e == unsure)
                return conservative();
            if (e == npos)
                break;
            i = e + 1;
            continue;
        }

        // An x-mode comment runs to the end of the line, and nothing in it is syntax; the
        // scan doesn't track x mode
        if (c == '#')
            return conservative();

        if (c == '(') {
            if (at(p, i + 1, '?') && at(p, i + 2, '#')) {
                const auto e = p.find(')', i + 3);
                if (e == npos)
                    break;
                i = e + 1;
                continue;
            }

            // A verb, (*NAME) or (*NAME:arg) or (*:arg), runs to the first ')'.  Lower case
            // names such as (*atomic: are groups.
            if (at(p, i + 1, '*') && i + 2 < p.size() && (is_upper(p[i + 2]) || p[i + 2] == ':')) {
                const auto e = p.find(')', i + 2);
                if (e == npos)
                    break;
                i = e + 1;
                continue;
            }

            // A callout string or an extended class can hold any syntax character
            if (at(p, i + 1, '?') &&
                    ((at(p, i + 2, 'C') && i + 3 < p.size() && !is_digit(p[i + 3]) && p[i + 3] != ')') ||
                     at(p, i + 2, '[')))
                return conservative();

            depth++;
            max_depth = std::max(max_depth, depth);
            i++;
            continue;
        }

        if (c == ')') {
            if (depth > 0)
                depth--;
            i++;
            continue;
        }

        i++;
    }

    return saturate(max_depth);
}

match_scratch::match_scratch() {
#ifdef HAVE_LIBPCRE2
    // Captures aren't used; a match with more groups than the vector holds still returns >= 0
    md = pcre2_match_data_create(1, nullptr);
    if (md == nullptr)
        throw std::bad_alloc();
#endif
}

match_scratch::~match_scratch() {
#ifdef HAVE_LIBPCRE2
    if (md != nullptr)
        pcre2_match_data_free(md);
#endif
}

uint32_t bounded_regex::pcre1_depth() {
#ifdef HAVE_LIBPCRE1
    // The size of one match() frame; a probe call returns it negated
    static const uint32_t depth = []() {
        constexpr int default_frame = 1024;
        constexpr size_t min_depth = 16;

        int frame = -pcre_exec(nullptr, nullptr, nullptr, -999, -999, 0, nullptr, 0);
        if (frame < 64)
            frame = default_frame;

        return (uint32_t) std::clamp<size_t>(pcre1_stack_budget / (size_t) frame, min_depth, depth_limit);
    }();

    return depth;
#else
    return depth_limit;
#endif
}

bounded_regex::bounded_regex(std::string_view pattern) {
#if defined(HAVE_LIBPCRE1) || defined(HAVE_LIBPCRE2)
    if (pattern.size() > max_pattern_len)
        throw regex_error(error_text::too_long);

    // Master cut a pattern at a NUL; refuse it instead
    if (pattern.find('\0') != npos)
        throw regex_error(error_text::invalid);
#endif

#if defined(HAVE_LIBPCRE2)
    // The compile context's parens nest limit refuses deep nesting while parsing
    auto cctx = new_compile_context();
    if (cctx == nullptr)
        throw std::bad_alloc();

    int errnum;
    PCRE2_SIZE erroff;

    re = pcre2_compile((PCRE2_SPTR8) pattern.data(), pattern.size(), 0, &errnum, &erroff, cctx);
    pcre2_compile_context_free(cctx);

    if (re == nullptr) {
        if (errnum == PCRE2_ERROR_PARENTHESES_NEST_TOO_DEEP)
            throw regex_error(error_text::too_deep);
        throw regex_error(error_text::invalid);
    }

    mctx = new_match_context();
    if (mctx == nullptr) {
        release();
        throw std::bad_alloc();
    }
#elif defined(HAVE_LIBPCRE1)
    // PCRE1 has no nest limit, and its compile recurses per group
    if (paren_depth_bound(pattern) > max_nesting)
        throw regex_error(error_text::too_deep);

    const std::string terminated{pattern};
    const char *error = nullptr;
    int erroff;

    re = pcre_compile(terminated.c_str(), 0, &error, &erroff, nullptr);
    if (re == nullptr)
        throw regex_error(error_text::invalid);

    error = nullptr;
    study = pcre_study(re, 0, &error);
    if (error != nullptr) {
        release();
        throw regex_error(error_text::invalid);
    }

    // A copy of the study block (which stays owned by study) with the limits set; this
    // needs no PCRE_STUDY_EXTRA_NEEDED, which is from 8.32
    if (study != nullptr)
        extra = *study;
    extra.flags |= PCRE_EXTRA_MATCH_LIMIT | PCRE_EXTRA_MATCH_LIMIT_RECURSION;
    extra.match_limit = match_limit;
    extra.match_limit_recursion = pcre1_depth();
#else
    (void) pattern;
    throw regex_error(error_text::no_pcre);
#endif
}

bounded_regex::~bounded_regex() {
    release();
}

void bounded_regex::release() noexcept {
#if defined(HAVE_LIBPCRE2)
    if (mctx != nullptr)
        pcre2_match_context_free(mctx);
    if (re != nullptr)
        pcre2_code_free(re);
    mctx = nullptr;
    re = nullptr;
#elif defined(HAVE_LIBPCRE1)
    if (study != nullptr)
        pcre_free_study(study);
    if (re != nullptr)
        pcre_free(re);
    study = nullptr;
    re = nullptr;
    extra = pcre_extra{};
#endif
}

bounded_regex::bounded_regex(bounded_regex&& o) noexcept {
    *this = std::move(o);
}

bounded_regex& bounded_regex::operator=(bounded_regex&& o) noexcept {
    if (this == &o)
        return *this;

    release();

#if defined(HAVE_LIBPCRE2)
    re = std::exchange(o.re, nullptr);
    mctx = std::exchange(o.mctx, nullptr);
#elif defined(HAVE_LIBPCRE1)
    re = std::exchange(o.re, nullptr);
    study = std::exchange(o.study, nullptr);
    extra = std::exchange(o.extra, pcre_extra{});
#endif

    return *this;
}

match_result bounded_regex::match(std::string_view subject, match_scratch& scratch) const {
#if defined(HAVE_LIBPCRE2)
    if (re == nullptr)
        return match_result::no_match;

    // A default string_view has no data pointer, which PCRE2 refuses even at length 0
    const char *data = subject.data() != nullptr ? subject.data() : "";

    const auto rc = pcre2_match(re, (PCRE2_SPTR8) data, subject.size(), 0, 0, scratch.md, mctx);

    if (rc >= 0)
        return match_result::match;

    switch (rc) {
        case PCRE2_ERROR_MATCHLIMIT:
        case PCRE2_ERROR_DEPTHLIMIT:
        case PCRE2_ERROR_HEAPLIMIT:
        case PCRE2_ERROR_NOMEMORY:
            return match_result::limit;
        default:
            return match_result::no_match;
    }
#elif defined(HAVE_LIBPCRE1)
    (void) scratch;

    if (re == nullptr)
        return match_result::no_match;

    // pcre_exec takes an int length
    if (subject.size() > INT_MAX)
        return match_result::limit;

    constexpr int ovector_ints = 30;
    int ovector[ovector_ints];

    const char *data = subject.data() != nullptr ? subject.data() : "";

    const auto rc = pcre_exec(re, &extra, data, (int) subject.size(), 0, 0, ovector, ovector_ints);

    if (rc >= 0)
        return match_result::match;

    switch (rc) {
        case PCRE_ERROR_MATCHLIMIT:
        case PCRE_ERROR_RECURSIONLIMIT:
        case PCRE_ERROR_NOMEMORY:
            return match_result::limit;
        default:
            return match_result::no_match;
    }
#else
    (void) subject;
    (void) scratch;
    return match_result::no_match;
#endif
}

void device_budget::set_cpu_ref(clock::time_point now) noexcept {
    struct timespec ts;

    cpu_ref_valid = clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts) == 0;

    if (cpu_ref_valid) {
        cpu_ref = std::chrono::seconds{ts.tv_sec} + std::chrono::nanoseconds{ts.tv_nsec};
        cpu_ref_wall = now;
    }
}

bool device_budget::device_cpu_over(clock::time_point now) noexcept {
    // A thread's CPU clock advances no faster than the steady clock, so the CPU time at the
    // device's start is at most the last reading plus the wall time since it
    if (!cpu_base_set && cpu_ref_valid) {
        cpu_base = cpu_ref + std::max<std::chrono::nanoseconds>(device_start - cpu_ref_wall, std::chrono::nanoseconds{0});
        cpu_base_set = true;
    }

    // Without a CPU clock, charge wall time
    if (!cpu_base_set)
        return true;

    set_cpu_ref(now);

    if (!cpu_ref_valid)
        return true;

    return cpu_ref - cpu_base > ceiling;
}

size_t skip_log::add(size_t n, clock::time_point now) {
    if (n == 0)
        return 0;

    note(n);
    return take(now);
}

size_t skip_log::take(clock::time_point now) noexcept {
    if (pending.load(std::memory_order_relaxed) == 0)
        return 0;

    const int64_t now_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(now.time_since_epoch()).count();
    const int64_t interval_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(skip_log_interval).count();

    auto last = last_ns.load(std::memory_order_relaxed);
    if (last != never && now_ns - last < interval_ns)
        return 0;

    // One thread wins the line; the others' counts go into the next one
    if (!last_ns.compare_exchange_strong(last, now_ns, std::memory_order_relaxed))
        return 0;

    return pending.exchange(0, std::memory_order_relaxed);
}

skip_log& device_skip_log() {
    static skip_log log;
    return log;
}

skip_log& ssid_skip_log() {
    static skip_log log;
    return log;
}

std::optional<bounded_regex> config_regex(std::string_view pattern) {
#if defined(HAVE_LIBPCRE1) || defined(HAVE_LIBPCRE2)
    return std::optional<bounded_regex>{std::in_place, pattern};
#else
    (void) pattern;
    return std::nullopt;
#endif
}

bool pattern_valid(std::string_view pattern) {
    try {
        (void) config_regex(pattern);
        return true;
    } catch (const regex_error&) {
        return false;
    }
}

bool match_packet_text(const bounded_regex& re, std::string_view subject, skip_log& skips) noexcept {
    thread_local std::unique_ptr<match_scratch> scratch;

    if (scratch == nullptr) {
        try {
            scratch = std::make_unique<match_scratch>();
        } catch (const std::bad_alloc&) {
            skips.note(1);
            return false;
        }
    }

    const auto r = re.match(subject, *scratch);

    if (r == match_result::limit) {
        // A new scratch for the next match, so a packet thread doesn't keep the heap frames
        // of a limit hit
        scratch.reset();
        skips.note(1);
        return false;
    }

    return r == match_result::match;
}

}
