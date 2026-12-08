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

#ifndef __UTIL_H__
#define __UTIL_H__

#include "config.h"

#include <stdio.h>
#ifdef HAVE_STDINT_H
#include <stdint.h>
#endif
#ifdef HAVE_INTTYPES_H
#include <inttypes.h>
#endif
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <stdlib.h>
#include <pwd.h>
#include <ctype.h>
#include <math.h>
#include <string.h>

#include <array>
#include <atomic>
#include <charconv>
#include <string>
#include <map>
#include <vector>
#include <list>
#include <sstream>
#include <iomanip>
#include <stdexcept>
#include <functional>
#include <thread>
#include <mutex>
#include <condition_variable>
#include <chrono>
#include <sstream>
#include <future>
#include <exception>
#include <optional>
#include <string_view>
#include <limits>
#include <memory>
#include <type_traits>
#include <utility>

#include <sys/time.h>

#include <pthread.h> 

#include "fmt.h"

#include "multi_constexpr.h"

#include "nlohmann/json.hpp"

// Forward-define formatters for a bunch of json features we use throughout kismet
// template <>struct fmt::formatter<nlohmann::json::array_t> : fmt::ostream_formatter {};
// template <>struct fmt::formatter<nlohmann::json::string_t> : fmt::ostream_formatter {};
// template <>struct fmt::formatter<nlohmann::json::number_float_t> : fmt::ostream_formatter {};
// template <>struct fmt::formatter<nlohmann::json::number_integer_t> : fmt::ostream_formatter {};
// template <>struct fmt::formatter<nlohmann::json::number_unsigned_t> : fmt::ostream_formatter {};

// Munge a string to printable - printable assumed to be either a UTF8 string, or 
// a pure ascii string if we can't confirm that it's UTF8
std::string munge_to_printable(const std::string& in_str) noexcept;
std::string munge_to_printable(const char *begin, size_t len) noexcept;

// Text for logs and display, from at most the first max_len bytes cut back to a character
// boundary ("..." appended when cut): valid UTF-8 is kept, controls and hidden code points
// become \uXXXX and invalid bytes \xNN.  Quotes and backslashes are left as they are for
// the output encoder (JSON, kismetdb) to escape.
std::string munge_to_display(std::string_view in_str, size_t max_len);

// A device ipdata IPv4 address (first octet in the top byte, on every host) as dotted text
// in buf; the view points into buf
std::string_view ipv4_text(uint32_t addr, std::array<char, 16>& buf);

std::string str_lower(const std::string& in_str);
std::string str_upper(const std::string& in_str);
std::string str_strip(const std::string& in_str);

std::string multi_replace_all(const std::string& in, const std::string& match, const std::string& repl);

// Natural order compare (2_foo < 10_foo); digit runs are compared by length then
// digits so long numbers can't overflow, and ties fall back to byte order
constexpr int natural_compare(std::string_view a, std::string_view b) {
    auto is_digit = [](char c) { return c >= '0' && c <= '9'; };
    size_t ai = 0, bi = 0;

    while (ai < a.size() && bi < b.size()) {
        if (is_digit(a[ai]) && is_digit(b[bi])) {
            while (ai < a.size() && a[ai] == '0')
                ai++;
            while (bi < b.size() && b[bi] == '0')
                bi++;

            const auto as = ai, bs = bi;

            while (ai < a.size() && is_digit(a[ai]))
                ai++;
            while (bi < b.size() && is_digit(b[bi]))
                bi++;

            if (ai - as != bi - bs)
                return (ai - as) < (bi - bs) ? -1 : 1;

            for (size_t i = 0; i < ai - as; i++) {
                if (a[as + i] != b[bs + i])
                    return a[as + i] < b[bs + i] ? -1 : 1;
            }

            continue;
        }

        if (a[ai] != b[bi])
            return static_cast<unsigned char>(a[ai]) < static_cast<unsigned char>(b[bi]) ? -1 : 1;

        ai++;
        bi++;
    }

    if (ai < a.size())
        return 1;
    if (bi < b.size())
        return -1;

    const auto r = a.compare(b);
    return r < 0 ? -1 : (r > 0 ? 1 : 0);
}

static_assert(natural_compare("1_foo", "2_foo") < 0);
static_assert(natural_compare("2_foo", "10_foo") < 0);
static_assert(natural_compare("10_foo", "11_foo") < 0);
static_assert(natural_compare("11_foo", "2_foo") > 0);
static_assert(natural_compare("a2", "a10") < 0);
static_assert(natural_compare("abc", "abd") < 0);
static_assert(natural_compare("a", "a1") < 0);
static_assert(natural_compare("01_a", "1_a") < 0);
static_assert(natural_compare("1_a", "01_a") > 0);
static_assert(natural_compare("10_foo", "10_foo") == 0);
static_assert(natural_compare("99999999999999999999999_a", "100000000000000000000000_a") < 0);

std::string uint8_to_hex_str(uint8_t *in_buf, int in_buflen);

template<class t> 
std::string n_to_string(t in_n, int in_precision = 0, int in_hex = 0) {
    std::ostringstream osstr;

    if (in_hex)
        osstr << std::hex;

    if (in_precision)
        osstr << std::setprecision(in_precision) << std::fixed;

    osstr << in_n;

    return osstr.str();
}

int subtract_timeval(struct timeval *in_tv1, struct timeval *in_tv2,
        struct timeval *out_tv);

// Generic options pair
struct opt_pair {
    std::string opt;
    std::string val;
	int quoted;
};

// Generic option handlers
std::string fetch_opt(const std::string& in_key, std::vector<opt_pair> *in_vec, 
        const std::string& d_value = "");

int fetch_opt_bool(const std::string& in_key, std::vector<opt_pair> *in_vec, int dvalue);
std::vector<std::string> fetch_opt_vec(const std::string& in_key, std::vector<opt_pair> *in_vec);

std::string fetch_opt(const std::string& in_key, const std::vector<opt_pair>& in_vec,
        const std::string& d_value = "");
std::vector<std::string> fetch_opt_vec(const std::string& in_key, const std::vector<opt_pair>& in_vec);

// Quick fetch of strings from a map of options
std::string fetch_opt(const std::string& in_key, const std::map<std::string, std::string>& in_map, 
        std::string dvalue = "");
int fetch_opt_bool(const std::string& in_key, const std::map<std::string, std::string>& in_map, 
        int dvalue = 0);

int string_to_opts(const std::string& in_line, const std::string& in_sep, std::vector<opt_pair> *in_vec);
void append_to_opts(const std::string& opt, const std::string& val, std::vector<opt_pair> *in_vec);
void replace_all_opts(const std::string& opt, const std::string& val, std::vector<opt_pair> *in_vec);

// Parse all of s, apart from surrounding whitespace, as a T or throw std::runtime_error.
// Integers allow one leading '+' and, in base 16, a 0x prefix; '-' on an unsigned type,
// trailing text and out-of-range values are errors.  Other types use their operator>>.
template<typename T>
T string_to_n(std::string_view s, int base = 10) {
    constexpr std::string_view ws{" \t\r\n\v\f"};
    const auto first = s.find_first_not_of(ws);
    const auto trimmed = first == std::string_view::npos ? std::string_view{} :
        s.substr(first, s.find_last_not_of(ws) - first + 1);

    if constexpr (std::is_integral_v<T> && !std::is_same_v<T, bool> &&
            !std::is_same_v<T, char> && !std::is_same_v<T, signed char> &&
            !std::is_same_v<T, unsigned char>) {
        auto v = trimmed;
        bool prefixed = false;

        if (v.starts_with('+')) {
            v.remove_prefix(1);
            prefixed = true;
        }

        if (base == 16 && (v.starts_with("0x") || v.starts_with("0X"))) {
            v.remove_prefix(2);
            prefixed = true;
        }

        T t{};
        const auto [end, ec] = std::from_chars(v.data(), v.data() + v.size(), t, base);

        if (!v.empty() && !(prefixed && v.starts_with('-')) && ec == std::errc{} &&
                end == v.data() + v.size())
            return t;
    } else {
        std::istringstream ss{std::string{trimmed}};
        T t;

        if (base == 16)
            ss >> std::hex;

        if (ss >> t) {
            ss >> std::ws;
            if (ss.eof())
                return t;
        }
    }

    throw std::runtime_error(fmt::format("unable to parse string value '{}' as {}", s,
                typeid(T).name()));
}

template<typename T>
T string_to_n_dfl(std::string_view s, T dvalue) {
    try {
        return string_to_n<T>(s);
    } catch (const std::exception& e) {
        return dvalue;
    }
}

// First element of a page of results; saturates so a hostile page or length can't wrap
constexpr unsigned int page_window_start(unsigned int page, unsigned int len) {
    auto start = static_cast<uint64_t>(page) * len;

    if (start > std::numeric_limits<unsigned int>::max())
        return std::numeric_limits<unsigned int>::max();

    return static_cast<unsigned int>(start);
}

// String compare, 1 true 0 false -1 unknown, or default value as provided
int string_to_bool(const std::string& s, int dvalue = -1);

// String to integer.  Throws exception if not an integer!
int string_to_int(const std::string& s);
unsigned int string_to_uint(const std::string& s);

// Append to a string, with a delimiter if applicable
std::string string_append(const std::string& s, const std::string& a, const std::string& d = " ");

int x_to_i(char x);
int hex_to_uchar(unsigned char *in_hex, unsigned char *in_chr);

std::vector<std::string> str_tokenize(const std::string& in_str, const std::string& in_split, 
        int return_partial = 1);
std::string str_join(const std::vector<std::string>& in_content, const std::string& in_delim, 
        bool in_first = false);

// 'smart' tokenizeing with start/end positions
struct smart_word_token {
    std::string word;
    size_t begin;
    size_t end;

    smart_word_token& operator= (const smart_word_token& op) {
        word = op.word;
        begin = op.begin;
        end = op.end;
        return *this;
    }
};

std::vector<smart_word_token> base_str_tokenize(const std::string& in_str, 
        const std::string& in_split, const std::string& in_quote);

// Simplified quoted string tokenizer, expects " ' to start at the beginning
// of the token, no abc"def ghi"
std::vector<std::string> quote_str_tokenize(const std::string& in_str, const std::string& in_split);

// Smart tokenizer that uses zero-copy string views.  Empty fields are kept, including
// a trailing one ("a," gives "a" and ""); an empty input gives no fields, and an empty
// in_split returns the whole input as one field.  A field may be wrapped in in_quote;
// a missing closing quote or text after it other than in_split throws runtime_error.
std::vector<std::string_view> base_sv_tokenize(const std::string_view& in_str,
        const std::string& in_split, const std::string& in_quote);

std::vector<std::string_view> quote_sv_tokenize(const std::string_view& in_str,
        const std::string& in_split);

std::string in_line_wrap(const std::string& in_txt, unsigned int in_hdr_len, unsigned int in_max_len);
std::vector<std::string> line_wrap(const std::string& in_txt, unsigned int in_hdr_len, unsigned int in_maxlen);

#ifdef SYS_LINUX
int fetch_sys_loadavg(uint8_t *in_avgmaj, uint8_t *in_avgmin);
#endif

// Adler-32 incremental checksum, performs a non-contiguous checksum over 
// multiple records.
// Caller must set s1 and s2 to 0 for the initial call and provide them for
// subsequent calls.
uint32_t adler32_append_checksum(const void *in_buf, size_t in_len, uint32_t cs);
uint32_t adler32_checksum(const void *in_buf, size_t in_len);
uint32_t adler32_checksum(const std::string& in_buf);

// 802.11 FCS polynomial
#define IEEE_802_3_CRC32_POLY	0xEDB88320

#define LAT_CONVERSION_FACTOR 10000000
#define LON_CONVERSION_FACTOR 10000000
#define ALT_CONVERSION_FACTOR 1000

/* PPI-Geolocation tag conversion routines. (from lib_ppi_geotag)
 * Floating point numbers are stored on disk in a handful of fixed-point formats (fixedX_Y)
 * designed to preserve the appropriate amount of precision vs range. These functions convert
 * the fixedX_Y fixed point values into 'native' doubles for displaying.
 * Documentation on these formats can be found in the PPI-GEOLOCATION specification
 */
double fixed3_7_to_double(u_int32_t in);
double fixed3_6_to_double(u_int32_t in);
double fixed6_4_to_double(u_int32_t in);

u_int32_t double_to_fixed3_7(double in);
u_int32_t double_to_fixed3_6(double in);
u_int32_t double_to_fixed6_4(double in);

/*
 * Some values are encoded as 32-bit unsigned nano-second counters.
 * Usually we want to display these values as doubles.
 */
double    ns_to_double(u_int32_t in);
u_int32_t double_to_ns(double in);

// Utility class for doing conditional thread locking; allows one thread to wait
// indefinitely and another thread to easily unlock it
template<class t>
class conditional_locker {
public:
    conditional_locker() : 
        locked(false) { }

    conditional_locker(t in_data) :
        locked(false),
        data(in_data) { }

    ~conditional_locker() {
        unlock();
    }

    // Lock the conditional, does not block the caller
    void lock() {
        std::lock_guard<std::mutex> lk(m);
        locked = true;
    }

    // Block this thread until another thread calls us and unlocks us, return
    // whatever value we were unlocked with
    t block_until() {
        std::unique_lock<std::mutex> lk(m);
        cv.wait(lk, [this](){ return !locked; });
        return data;
    }

    // Block for a given number of milliseconds, returning false if it did not
    // successfully unlock
    bool block_for_ms(const std::chrono::milliseconds& rel_time) {
        std::unique_lock<std::mutex> lk(m);
        return cv.wait_for(lk, rel_time, [this](){ return !locked; });
    }

    // Unlock the conditional, unblocking whatever thread was blocked
    // waiting for us, and passing whatever data we'd like to pass
    void unlock(t in_data) {
        {
            std::lock_guard<std::mutex> lk(m);

            locked = false;
            data = in_data;
        }
        cv.notify_all();
    }

    void unlock() {
        {
            std::lock_guard<std::mutex> lk(m);

            locked = false;
        }

        cv.notify_all();
    }

    void unlock_one(t in_data) {
        {
            std::lock_guard<std::mutex> lk(m);

            locked = false;
            data = in_data;
        }
        cv.notify_one();
    }

    void unlock_one() {
        {
            std::lock_guard<std::mutex> lk(m);

            locked = false;
        }

        cv.notify_one();
    }

protected:
    std::mutex m;
    std::condition_variable cv;
    bool locked;
    t data;
};

// Basic override of a stream buf to allow us to operate purely from memory
struct membuf : public std::streambuf {
    membuf(const char *begin, const char *end) : begin(begin), end(end) {
        this->setg(const_cast<char *>(begin), const_cast<char *>(begin), const_cast<char *>(end));
    }

    virtual pos_type seekoff(off_type off, std::ios_base::seekdir dir,
            std::ios_base::openmode which = std::ios_base::in) override {
        if (dir == std::ios_base::cur)
            gbump(off);
        else if (dir == std::ios_base::end)
            setg(const_cast<char *>(begin), const_cast<char *>(end+off), const_cast<char *>(end));
        else if (dir == std::ios_base::beg)
            setg(const_cast<char *>(begin), const_cast<char *>(begin+off), const_cast<char *>(end));

        return gptr() - eback();
    }

    virtual pos_type seekpos(std::streampos pos, std::ios_base::openmode mode) override {
        return seekoff(pos - pos_type(off_type(0)), std::ios_base::beg, mode);
    }

    const char *begin, *end;
};

// Local copy of strerror_r because glibc did such an amazingly poor job of it
std::string kis_strerror_r(int errnum);

// Replace a file with data and the given mode, via a uniquely named temp file beside it,
// synced and renamed over it, then the directory synced; a crash never leaves half a file,
// and nothing planted at the temp path is followed or truncated.  False and err on failure
bool write_file_atomic(const std::string& path, const std::string& data, mode_t mode,
        std::string& err);

// write_file_atomic, readable only by the user
bool write_private_file(const std::string& path, const std::string& data, std::string& err);

// realpath() as a string, or nullopt when the path can't be resolved (errno is set)
std::optional<std::string> realpath_string(const std::string& path);

double ts_to_double(struct timeval ts);
double ts_now_to_double();

// Flexible method to convert a hex string to a binary string; accepts
// both upper and lower case hex, and prepends '0' to the first byte if 
// an odd number of bytes in the original string
std::string hex_to_bytes(const std::string& in);
size_t hex_to_bytes(const std::string_view& in, uint8_t *buf_begin, size_t buf_len);

void thread_set_process_name(const std::string& name);

// Without blocking or reading anything, whether the peer of a connected socket has
// closed it, reset it, or shut down its sending side; data waiting to be read (such as
// a pipelined request) doesn't count as closed
bool socket_peer_closed(int fd);

// Closure promise; executes a function as it leaves scope
class closure_promise {
public:
    closure_promise(std::function<void (void)> promise) :
        promise{promise} {}

    ~closure_promise() {
        promise();
    }
protected:
    std::function<void (void)> promise;
};

// A callback that runs once when an event fires, on whichever side comes second: fire()
// runs the callback already set, and set() after fire() runs its callback at once.  The
// callback always runs outside the lock.
class closure_once {
public:
    // Store cb, or run it now when fire() already happened or run_now is set.  Replaces a
    // callback set earlier and not yet run.
    void set(std::function<void ()> cb, bool run_now = false) {
        {
            std::lock_guard<std::mutex> lk(mutex_);

            if (!fired_ && !run_now) {
                cb_ = std::move(cb);
                return;
            }
        }

        if (cb)
            cb();
    }

    // Run the stored callback, if any; every later set() runs its own at once
    void fire() {
        std::function<void ()> cb;

        {
            std::lock_guard<std::mutex> lk(mutex_);
            fired_ = true;
            cb = std::exchange(cb_, nullptr);
        }

        if (cb)
            cb();
    }

protected:
    std::mutex mutex_;
    bool fired_{false};
    std::function<void ()> cb_;
};

// Basic constant-time string compare for passwords and session keys
struct constant_time_string_compare_ne {
    bool operator()(const std::string& a, const std::string& b) const {
        bool r = true;

        if (a.length() != b.length())
            r = false;

        for (size_t x = 0; x < a.length() && x < b.length(); x++) {
            if (a[x] != b[x])
                r = false;
        }

        return r == false;
    }

    bool operator()(const std::string_view& a, const std::string_view& b) const {
        bool r = true;

        if (a.length() != b.length())
            r = false;

        for (size_t x = 0; x < a.length() && x < b.length(); x++) {
            if (a[x] != b[x])
                r = false;
        }

        return r == false;
    }

};

bool is_valid_utf8(const char *subject, size_t length);
bool is_valid_utf8(const std::string& subject);

// Well-formed UTF-8 with no C0 controls and no hidden code points (kis_l3::hidden_codepoint:
// DEL, C1, bidi and zero-width marks...)
bool is_printable_utf8(std::string_view subject);

bool iequals(const std::string& a, const std::string& b);
uint64_t human_to_freq_khz(const std::string&);

template <class S, class D>
void string_vector_merge(S *source, D *destination,
        std::function<bool (const std::string& a, const std::string& b)> merge_fn) {
    // checked against everything merged so far, so duplicates in the source are dropped too
    for (const auto& si : *source) {
        bool merge = true;
        for (const auto& sd : *destination) {
            merge = merge_fn(si, sd);

            if (!merge) {
                break;
            }
        }

        if (merge) {
            destination->push_back(si);
        }
    }
}

template <class S, class D>
void string_vector_merge(const S& source, D *destination,
        std::function<bool (const std::string& a, const std::string& b)> merge_fn) {
    for (const auto& si : source) {
        bool merge = true;
        for (const auto& sd : *destination) {
            merge = merge_fn(si, sd);

            if (!merge) {
                break;
            }
        }

        if (merge) {
            destination->push_back(si);
        }
    }
}

template <class S, class D>
void string_vector_merge(S& source, D *destination,
        std::function<bool (const std::string& a, const std::string& b)> merge_fn) {
    return string_vector_merge<S, D>(&source, destination, merge_fn);
}

// highly inefficient inline filtering without recreating the object; removes every destination
// element where match_fn(filter entry, element) is true (unlike string_vector_merge)
template <class D, class S>
void string_vector_inline_filter(D *destination, S *filter,
        std::function<bool (const std::string& a, const std::string& b)> match_fn) {
    if (filter->size() == 0) {
        return;
    }

    for (const auto& fi : *filter) {
        for (size_t i = 0; i < destination->size(); ) {
            if (match_fn(fi, *(destination->begin() + i)))
                destination->erase(destination->begin() + i);
            else
                i++;
        }
    }
}

template <class D, class S>
void string_vector_inline_filter(D *destination, const S& filter,
        std::function<bool (const std::string& a, const std::string& b)> match_fn) {

    if (filter.size() == 0) {
        return;
    }

    for (const auto& fi : filter) {
        for (size_t i = 0; i < destination->size(); ) {
            if (match_fn(fi, *(destination->begin() + i)))
                destination->erase(destination->begin() + i);
            else
                i++;
        }
    }
}

template <class D, class S>
void string_vector_inline_filter(D& destination, S *filter,
        std::function<bool (const std::string& a, const std::string& b)> match_fn) {
    return string_vector_inline_filter<D, S>(&destination, filter, match_fn);
}

// an inefficient regex compare that has to compile the regex each time; only call from
// queries that aren't high load
bool regex_string_compare(const std::string& restr, const std::string& content);

// The regex compiles (and, with PCRE1, studies) as regex_string_compare compiles it; always
// true in a build without PCRE, where nothing is compiled or matched
bool regex_valid(const std::string& restr);

// A regex compiled once, as regex_string_compare compiles it, then matched from any thread
// without locking: the compiled pattern is only read and the match data is per thread.
// Throws std::runtime_error if the regex doesn't compile.  Without PCRE nothing is compiled
// and nothing matches, as in regex_string_compare.
class compiled_regex {
public:
    explicit compiled_regex(const std::string& restr);
    ~compiled_regex();

    compiled_regex(const compiled_regex&) = delete;
    compiled_regex& operator=(const compiled_regex&) = delete;
    compiled_regex(compiled_regex&&) noexcept;
    compiled_regex& operator=(compiled_regex&&) noexcept;

    bool match(std::string_view content) const;

private:
    struct pattern;
    std::unique_ptr<pattern> re;
};

template <typename E>
constexpr auto to_underlying(E e) noexcept {
    return static_cast<std::underlying_type_t<E>>(e);
}

#endif

