/* Tests for the REST regex filter limits (regex_filter.h): pattern, pair and field caps,
 * the group nesting bound, limit hits on catastrophic and heap-heavy patterns, the request
 * deadline and the per-device budget, config patterns matched on packet text from many threads,
 * the shipped uav.match patterns, and equivalence with an unlimited match on ordinary patterns.
 * Builds against PCRE2 or PCRE1, whichever config.h names.
 *
 *   make test/regex_filter/bounded_regex_test && test/regex_filter/bounded_regex_test [confdir]
 *   tools/unit.sh <tree> test/regex_filter/bounded_regex_test.cc regex_filter.cc -- <tree>/conf
 */

#include "config.h"

#include <pthread.h>
#include <sys/resource.h>

#ifdef __GLIBC__
#include <malloc.h>
#endif

#include <time.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "regex_filter.h"

using namespace kis_regex;

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

/* The error text bounded_regex gives for a pattern, or "" when it compiles */
static std::string compile_error(std::string_view p) {
    try {
        bounded_regex re{p};
        return "";
    } catch (const regex_error& e) {
        return e.what();
    }
}

static match_result match_one(std::string_view p, std::string_view subject) {
    bounded_regex re{p};
    match_scratch scratch;
    return re.match(subject, scratch);
}

static std::string nested(size_t depth, std::string_view open = "(") {
    std::string s;
    for (size_t i = 0; i < depth; i++)
        s += open;
    s += "a";
    for (size_t i = 0; i < depth; i++)
        s += ")";
    return s;
}

static std::string heap_pattern() {
    std::string p = "(a";
    for (int i = 0; i < 1000; i++)
        p += "()";
    return p + ")*$";
}

static long peak_rss_kib() {
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
#ifdef __APPLE__
    /* Bytes on macOS, KiB on Linux */
    return ru.ru_maxrss / 1024;
#else
    return ru.ru_maxrss;
#endif
}

#if defined(HAVE_LIBPCRE2) || defined(HAVE_LIBPCRE1)

/* Runs first so the peak RSS isn't hidden by an earlier test */
static void test_heap_limit() {
    const auto before = peak_rss_kib();
    const std::string subject = std::string(20000, 'a') + "!";
    const auto t0 = std::chrono::steady_clock::now();
    CHECK(match_one(heap_pattern(), subject) == match_result::limit);
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    const auto grew = peak_rss_kib() - before;
    printf("heap pattern: limit in %lld ms, peak RSS +%ld KiB\n", (long long) ms, grew);
    CHECK(grew < 64 * 1024);
}

/* 32 pairs sharing one scratch keep at most one match's heap frames */
static void test_shared_scratch_retained() {
#ifdef __GLIBC__
    const std::string subject = std::string(20000, 'a') + "!";
    std::vector<bounded_regex> res;
    for (size_t i = 0; i < max_filter_pairs; i++)
        res.emplace_back(heap_pattern());

    const auto used = []() {
        const auto m = mallinfo2();
        return m.uordblks + m.hblkhd;
    };

    match_scratch scratch;
    const auto base = used();
    for (const auto& re : res)
        CHECK(re.match(subject, scratch) == match_result::limit);
    const double mib = (double) (used() - base) / (1024.0 * 1024.0);
    printf("32 heap pairs, one scratch: %.1f MiB retained\n", mib);
    CHECK(mib < 32.0);
#endif
}

static void test_pattern_caps() {
    CHECK(compile_error(std::string(max_pattern_len - 1, 'a')) == "");
    CHECK(compile_error(std::string(max_pattern_len, 'a')) == "");
    CHECK(compile_error(std::string(max_pattern_len + 1, 'a')) == error_text::too_long);
    CHECK(compile_error("") == "");
    CHECK(match_one("", "anything") == match_result::match);
    CHECK(compile_error(std::string("a\0b", 3)) == error_text::invalid);
    CHECK(compile_error("(") == error_text::invalid);
    CHECK(compile_error("[a") == error_text::invalid);
    CHECK(compile_error("a{2,1}") == error_text::invalid);
}

static void test_nesting() {
    CHECK(compile_error(nested(max_nesting)) == "");
    CHECK(compile_error(nested(max_nesting + 1)) == error_text::too_deep);
    CHECK(compile_error(nested(max_nesting, "(?:")) == "");
    CHECK(compile_error(nested(max_nesting + 1, "(?:")) == error_text::too_deep);
    CHECK(compile_error(nested(200)) == error_text::too_deep);
    CHECK(compile_error(nested(max_nesting + 1, "(?=")) == error_text::too_deep);
    CHECK(match_one(nested(max_nesting), "xa") == match_result::match);

#ifdef HAVE_LIBPCRE2
    /* PCRE2 counts real nesting while parsing; the PCRE1 scan gives up at a '#' */
    std::string flat = "#";
    for (size_t i = 0; i <= max_nesting; i++)
        flat += "(a)";
    CHECK(compile_error(flat) == "");
    CHECK(compile_error("#" + nested(max_nesting + 1)) == error_text::too_deep);
#endif
}

/* PCRE1's recursion limit leaves room for a field matched one character per group */
static void test_recursion_room() {
    const std::string field = std::string(100, 'a') + std::string(100, '-');
    CHECK(match_one("^(\\w|-)+$", field) == match_result::match);
}

struct bound_case {
    std::string pattern;
    uint32_t min;
    uint32_t max;
};

/* paren_depth_bound on constructs it skips exactly, and lower bounds on constructs where it
 * has to give up and count every '(' */
static void test_depth_bound() {
    const std::string p40(40, '(');
    const std::string c40(40, ')');
    const std::vector<bound_case> cases = {
        {"", 0, 0},
        {"abc", 0, 0},
        {"(a)(b)(c)", 1, 1},
        {"((a)(b))", 2, 2},
        {nested(32), 32, 32},
        {"\\(\\(\\(\\(", 0, 0},
        {"[(][(][(]", 0, 0},
        {"[^(]+", 0, 0},
        {"[]((((]", 0, 0},
        {"[^]((((]", 0, 0},
        {"[\\]((((]", 0, 0},
        {"[\\E]((((]", 0, 0},
        {"[\\Q\\E]((((]", 0, 0},
        {"[[:alpha:]((((]", 0, 0},
        {"[[:alpha(((]", 0, 0},
        {"[\\Q]((((\\E]", 0, 0},
        {"\\Q((((\\E", 0, 0},
        {"\\Q((((", 0, 0},
        {"(?#((((()", 0, 0},
        {"(*MARK:((((()", 0, 0},
        {"(*:(((()", 0, 0},
        {"(*UTF)(a)", 1, 1},
        {"(*atomic:(a))", 2, 2},
        {"(?C1)(a)", 1, 1},
        {"\\d{2}(a)", 1, 1},
        {"\\x{41}(a)", 1, 1},
        {"\\p{L}(a)", 1, 1},
        {"(?<n>a)\\k<n>", 1, 1},
        {"))))(a)", 1, 1},
        /* Undercount attempts: each needs a bound of at least the real depth */
        {p40 + "\\c)\\c)\\c)" + "a" + c40, 40, 40},
        {"(?#[)" + p40 + "a" + c40, 40, 40},
        {"(?#\\Q)" + p40 + "a" + c40, 40, 40},
        {"(*MARK:\\Q)" + p40 + "a" + c40, 40, 40},
        {"(*MARK:[)" + p40 + "a" + c40, 40, 40},
        {"(?x)" + p40 + "#)))))\n" + "a" + c40, 40, UINT32_MAX},
        {"(?x)#[\n" + p40 + "a" + c40, 40, UINT32_MAX},
        {"(?xx)[ ])))]" + p40 + "a" + c40, 40, UINT32_MAX},
        {p40 + "\\x{)))}" + "a" + c40, 40, UINT32_MAX},
        {p40 + "[\\x{]}]" + "a" + c40, 40, UINT32_MAX},
        {"(?C\"\\Q\")" + p40 + "a" + c40, 40, UINT32_MAX},
        {"(?C\")))\")" + p40 + "a" + c40, 40, UINT32_MAX},
        {"(?[ [a] ])" + p40 + "a" + c40, 40, UINT32_MAX},
        {"\\s<(\\w+)>", 1, UINT32_MAX},
    };

    for (const auto& c : cases) {
        const auto b = paren_depth_bound(c.pattern);
        if (b < c.min || b > c.max) {
            fprintf(stderr, "paren_depth_bound(\"%s\") = %u, wanted %u..%u\n", c.pattern.c_str(), b, c.min, c.max);
            failures++;
        }
    }

#ifdef HAVE_LIBPCRE2
    /* PCRE2's own count, through its nest limit: the bound is never below it */
    for (const auto& c : cases) {
        const auto b = paren_depth_bound(c.pattern);
        if (b >= 250)
            continue;
        auto cctx = pcre2_compile_context_create(nullptr);
        pcre2_set_parens_nest_limit(cctx, b);
        int en;
        PCRE2_SIZE eo;
        auto re = pcre2_compile((PCRE2_SPTR8) c.pattern.data(), c.pattern.size(), 0, &en, &eo, cctx);
        pcre2_compile_context_free(cctx);
        if (re != nullptr)
            pcre2_code_free(re);
        else if (en == PCRE2_ERROR_PARENTHESES_NEST_TOO_DEEP) {
            fprintf(stderr, "PCRE2 nests \"%s\" deeper than the bound %u\n", c.pattern.c_str(), b);
            failures++;
        }
    }
#endif
}

static void test_limits() {
    const std::string subject = std::string(30, 'a') + "!";

    auto t0 = std::chrono::steady_clock::now();
    CHECK(match_one("(a|aa)+$", subject) == match_result::limit);
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    printf("(a|aa)+$ on 31 chars: limit in %lld ms\n", (long long) ms);
    CHECK(ms < 50);

    /* An inline limit can only lower the caller's */
    CHECK(match_one("(*LIMIT_MATCH=1000000000)(a|aa)+$", subject) == match_result::limit);
#if defined(HAVE_LIBPCRE2)
    CHECK(match_one("(*LIMIT_MATCH=1000000000)(*LIMIT_DEPTH=1000000000)(*LIMIT_HEAP=1000000000)(a|aa)+$", subject) ==
            match_result::limit);
#else
    CHECK(match_one("(*LIMIT_MATCH=1000000000)(*LIMIT_RECURSION=1000000000)(a|aa)+$", subject) == match_result::limit);
    CHECK(match_one("(*LIMIT_RECURSION=1000000000)(a|b)*c", std::string(20000, 'a')) == match_result::limit);
#endif

    /* Recursion per character: a limit on PCRE1, heap frames on PCRE2; never a crash */
    const auto r = match_one("(a|b)*c", std::string(20000, 'a'));
    CHECK(r == match_result::limit || r == match_result::no_match);
#if defined(HAVE_LIBPCRE1)
    CHECK(r == match_result::limit);
    printf("pcre1 depth limit %u\n", bounded_regex::pcre1_depth());
    CHECK(bounded_regex::pcre1_depth() >= 16 && bounded_regex::pcre1_depth() <= depth_limit);
#endif
}

struct stack_job {
    bool ok = false;
};

static void *small_stack_run(void *arg) {
    auto job = static_cast<stack_job *>(arg);
    try {
        bounded_regex deep{nested(max_nesting)};
        bounded_regex rec{"(a|b)*c"};
        match_scratch scratch;
        const std::string subject(20000, 'a');
        job->ok = deep.match("a", scratch) == match_result::match &&
            rec.match(subject, scratch) != match_result::match &&
            compile_error(nested(200)) == error_text::too_deep;
    } catch (...) {
        job->ok = false;
    }
    return nullptr;
}

/* Compiling and matching stay inside a small thread stack: 128 KiB (a musl thread) on PCRE2,
 * and on PCRE1, which recurses on the stack, its budget plus room for the caller */
static void test_small_stack() {
#ifdef HAVE_LIBPCRE2
    constexpr size_t stack = 128 * 1024;
#else
    constexpr size_t stack = pcre1_stack_budget + 256 * 1024;
#endif
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, stack);
    stack_job job;
    pthread_t t;
    CHECK(pthread_create(&t, &attr, small_stack_run, &job) == 0);
    pthread_join(t, nullptr);
    pthread_attr_destroy(&attr);
    CHECK(job.ok);
}

static void test_match_semantics() {
    /* More groups than the one-pair vector holds still match */
    CHECK(match_one("(a)(b)(c)(d)", "xabcd") == match_result::match);
    CHECK(match_one("^abc$", "abcd") == match_result::no_match);
    /* A NUL in the subject, as in a byte array field */
    CHECK(match_one("\\x00", std::string("a\0b", 3)) == match_result::match);
    CHECK(match_one("a\\x00b", std::string("a\0b", 3)) == match_result::match);
    CHECK(match_one("^a$", std::string("a\0", 2)) == match_result::no_match);
    CHECK(match_one("^$", std::string_view{}) == match_result::match);

    bounded_regex a{"^foo"};
    bounded_regex b{std::move(a)};
    match_scratch scratch;
    CHECK(b.match("foobar", scratch) == match_result::match);
    CHECK(a.match("foobar", scratch) == match_result::no_match);
    bounded_regex c{"bar$"};
    c = std::move(b);
    CHECK(c.match("foobar", scratch) == match_result::match);
    CHECK(c.match("xfoo", scratch) == match_result::no_match);
}

#ifdef HAVE_LIBPCRE2
static bool reference_match(const std::string& p, const std::string& s) {
    int en;
    PCRE2_SIZE eo;
    auto re = pcre2_compile((PCRE2_SPTR8) p.data(), p.size(), 0, &en, &eo, nullptr);
    if (re == nullptr)
        return false;
    auto md = pcre2_match_data_create_from_pattern(re, nullptr);
    const bool m = pcre2_match(re, (PCRE2_SPTR8) s.data(), s.size(), 0, 0, md, nullptr) >= 0;
    pcre2_match_data_free(md);
    pcre2_code_free(re);
    return m;
}
#else
static bool reference_match(const std::string& p, const std::string& s) {
    const char *err;
    int eo;
    auto re = pcre_compile(p.c_str(), 0, &err, &eo, nullptr);
    if (re == nullptr)
        return false;
    int ov[128];
    const bool m = pcre_exec(re, nullptr, s.data(), (int) s.size(), 0, 0, ov, 128) >= 0;
    pcre_free(re);
    return m;
}
#endif

/* Ordinary patterns match exactly as an unlimited match does */
static void test_equivalence() {
    const std::vector<std::string> patterns = {
        ".*", "^Wi-Fi", "(?i)PARAM", "^02:00:00", "[0-9]{2}$", "^(free|open) ?wi-?fi$", "nomatch-xyz",
        "(?i:linksys)", "^$", "^.{32}$", "a\\.b", "[[:digit:]]{3}", "\\x{41}", "(a|b)+c", "^\\s",
        "\\bguest\\b", "x*", "(?=foo)", "^[^\\x00-\\x1f]+$", "\\Q.*\\E",
    };

    std::vector<std::string> subjects = {
        "", "foo", "Foo", "FOO", "foobar", "barfoo", "LinkSys-5G", "a.b", "axb", "a\nb",
        "123", "12", std::string("a\0b", 3), "Free WiFi", "open wi-fi", "abababc", " leading",
        "the guest net", "guestnet", ".*", "\xe2\x98\xba", std::string(32, 'x'), std::string(33, 'x'),
        "\x01\x02\x7f", "\xff\xfe", "Wi-Fi param", "02:00:00:00:4e:01", "AA", "Q", "x.*y",
    };
    for (int i = 0; subjects.size() < 50; i++)
        subjects.push_back("dev-" + std::to_string(i * 7) + (i % 3 == 0 ? " param" : ""));

    size_t n = 0;
    match_scratch scratch;
    for (const auto& p : patterns) {
        bounded_regex re{p};
        for (const auto& s : subjects) {
            const bool got = re.match(s, scratch) == match_result::match;
            if (got != reference_match(p, s)) {
                fprintf(stderr, "equivalence: \"%s\" differs on a %zu-byte subject\n", p.c_str(), s.size());
                failures++;
            }
            n++;
        }
    }
    printf("equivalence: %zu pattern/subject pairs\n", n);
}

#endif

static std::chrono::nanoseconds thread_cpu() {
    struct timespec ts;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts);
    return std::chrono::seconds{ts.tv_sec} + std::chrono::nanoseconds{ts.tv_nsec};
}

/* The index of the first of up to max end_match() calls that says the device is over its
 * ceiling, or -1 */
static int calls_until_over(deadline_ticker& t, int max) {
    for (int i = 0; i < max; i++)
        if (!t.end_match())
            return i;
    return -1;
}

/* Spin until this thread has used d of CPU */
static void burn_cpu(std::chrono::nanoseconds d) {
    const auto end = thread_cpu() + d;
    while (thread_cpu() < end) { }
}

static void test_ticker() {
    using clock = deadline_ticker::clock;

    deadline_ticker past{clock::now() - std::chrono::seconds{1}};
    bool threw = false;
    try {
        past.tick();
    } catch (const regex_error& e) {
        threw = std::string(e.what()) == error_text::too_slow;
    }
    CHECK(threw);

    deadline_ticker never;
    bool any = false;
    for (int i = 0; i < 1000; i++) {
        try {
            never.tick();
        } catch (const regex_error&) {
            any = true;
        }
    }
    CHECK(!any);

    /* A deadline that passes mid-request is seen within 16 ticks */
    deadline_ticker soon{clock::now() + std::chrono::milliseconds{5}};
    soon.tick();
    const auto end = clock::now() + std::chrono::milliseconds{10};
    while (clock::now() < end) { }
    int ticks = 0;
    try {
        for (; ticks < 100; ticks++)
            soon.tick();
    } catch (const regex_error&) {
    }
    CHECK(ticks < 16);

    /* The per-device ceiling: a device's matches together, not each match; checked every
     * 4th call after the first */
    deadline_ticker dev;
    dev.tick();
    CHECK(dev.end_match());
    burn_cpu(max_device_match_time + std::chrono::milliseconds{5});
    CHECK(calls_until_over(dev, 16) == 3);

    /* The next device starts its own clock */
    dev.tick();
    CHECK(calls_until_over(dev, 32) == -1);

    /* Time off the CPU isn't charged to the device; CPU time after it is */
    deadline_ticker idle;
    idle.tick();
    CHECK(idle.end_match());
    std::this_thread::sleep_for(max_device_match_time + std::chrono::milliseconds{20});
    CHECK(calls_until_over(idle, 16) == -1);
    burn_cpu(max_device_match_time + std::chrono::milliseconds{5});
    CHECK(calls_until_over(idle, 16) >= 0);

    /* Devices off the CPU since the last CPU reading (as under a CPU quota) don't let a later
     * busy device run past the ceiling */
    deadline_ticker quota;
    quota.tick();
    CHECK(quota.end_match());
    for (int d = 1; d < 15; d++) {
        quota.tick();
        CHECK(quota.end_match());
        std::this_thread::sleep_for(std::chrono::milliseconds{45});
        CHECK(calls_until_over(quota, 4) == -1);
    }
    quota.tick();
    CHECK(quota.end_match());
    const auto c0 = thread_cpu();
    bool quota_over = false;
    while (!quota_over && thread_cpu() - c0 < std::chrono::seconds{2})
        quota_over = !quota.end_match();
    const auto quota_used = std::chrono::duration_cast<std::chrono::milliseconds>(thread_cpu() - c0);
    printf("off-CPU devices then a busy one: stopped after %lld ms CPU\n", (long long) quota_used.count());
    CHECK(quota_over);
    CHECK(quota_used < 2 * max_device_match_time);

    /* Only the request deadline throws */
    deadline_ticker late{clock::now() + std::chrono::milliseconds{20}};
    late.tick();
    CHECK(late.end_match());
    burn_cpu(max_device_match_time + std::chrono::milliseconds{5});
    bool late_text = false;
    try {
        for (int i = 0; i < 16; i++)
            (void) late.end_match();
    } catch (const regex_error& e) {
        late_text = std::string(e.what()) == error_text::too_slow;
    }
    CHECK(late_text);

    deadline_ticker gone{clock::now() - std::chrono::seconds{1}};
    bool slow_text = false;
    try {
        (void) gone.end_match();
    } catch (const regex_error& e) {
        slow_text = std::string(e.what()) == error_text::too_slow;
    }
    CHECK(slow_text);
}

#if defined(HAVE_LIBPCRE2) || defined(HAVE_LIBPCRE1)
/* 32 pairs that each run just under the match limit on a long name, as a worker matches one
 * device: the ceiling stops them well before the 32 finish */
static void test_device_ceiling() {
    const std::string name = std::string(20000, 'a') + "!";
    match_scratch scratch;

    int k = 1;
    for (; k < 40; k++) {
        bounded_regex re{"^(a|aa){1," + std::to_string(k + 1) + "}b"};
        if (re.match(name, scratch) == match_result::limit)
            break;
    }
    const std::string pattern = "^(a|aa){1," + std::to_string(k) + "}b";
    std::vector<bounded_regex> res;
    for (int i = 0; i < 32; i++)
        res.emplace_back(pattern);

    deadline_ticker t;
    t.tick();
    /* Thread CPU time, so a loaded host can't stretch it */
    const auto t0 = thread_cpu();
    std::chrono::nanoseconds first{};
    size_t done = 0;
    bool expensive = false;
    for (const auto& re : res) {
        CHECK(re.match(name, scratch) == match_result::no_match);
        if (done == 0)
            first = thread_cpu() - t0;
        done++;
        if (!t.end_match()) {
            expensive = true;
            break;
        }
    }
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(thread_cpu() - t0).count();
    const auto first_ms = std::chrono::duration_cast<std::chrono::milliseconds>(first).count();
    printf("device ceiling: %s, stopped after %zu of 32 in %lld ms CPU (first match %lld ms)\n", pattern.c_str(),
            done, (long long) ms, (long long) first_ms);
    /* PCRE1's recursion limit keeps each of these matches short */
#ifdef HAVE_LIBPCRE2
    CHECK(expensive);
#endif
    CHECK(expensive || done == res.size());
    /* The clock is checked every 4th call after the first, so up to 5 matches past the
     * ceiling; twice that for timing noise */
    CHECK(ms < max_device_match_time.count() + 2 * 5 * (first_ms + 1));
}
#endif

/* One line per interval, carrying every skip since the last line */
static void test_skip_log() {
    skip_log log;
    const auto t0 = skip_log::clock::now();
    CHECK(log.add(0, t0) == 0);
    CHECK(log.add(3, t0) == 3);
    CHECK(log.add(2, t0 + std::chrono::seconds{1}) == 0);
    CHECK(log.add(4, t0 + skip_log_interval - std::chrono::seconds{1}) == 0);
    CHECK(log.add(1, t0 + skip_log_interval) == 7);
    CHECK(log.add(0, t0 + 3 * skip_log_interval) == 0);
    CHECK(log.add(5, t0 + 3 * skip_log_interval) == 5);

    /* Counted on packet threads, taken by a timer */
    skip_log timed;
    CHECK(timed.take(t0) == 0);
    timed.note(0);
    CHECK(timed.take(t0) == 0);
    timed.note(2);
    timed.note(3);
    CHECK(timed.take(t0) == 5);
    CHECK(timed.take(t0) == 0);
    timed.note(1);
    CHECK(timed.take(t0 + std::chrono::seconds{10}) == 0);
    timed.note(1);
    CHECK(timed.take(t0 + skip_log_interval - std::chrono::seconds{1}) == 0);
    CHECK(timed.take(t0 + skip_log_interval) == 2);
    /* A quiet interval doesn't hold back the next skip */
    timed.note(4);
    CHECK(timed.take(t0 + 5 * skip_log_interval) == 4);
}

/* The per-device budget on its own, as device rules use it */
static void test_device_budget() {
    /* A zero ceiling is over at the first clock check after the first call */
    device_budget zero{std::chrono::nanoseconds{0}};
    zero.start();
    CHECK(zero.due());
    CHECK(zero.end_match());
    burn_cpu(std::chrono::milliseconds{1});
    CHECK(!zero.due());
    int over = -1;
    for (int i = 0; i < 16 && over < 0; i++)
        if (!zero.end_match())
            over = i;
    CHECK(over == 3);

    /* A new device starts over */
    zero.start();
    CHECK(zero.end_match());

    /* The default ceiling isn't reached by a cheap device */
    device_budget cheap;
    cheap.start();
    bool cheap_over = false;
    for (int i = 0; i < 1000; i++)
        cheap_over |= !cheap.end_match();
    CHECK(!cheap_over);

    /* Over it once the device has used the ceiling of CPU */
    device_budget busy;
    busy.start();
    CHECK(busy.end_match());
    burn_cpu(max_device_match_time + std::chrono::milliseconds{5});
    bool busy_over = false;
    for (int i = 0; i < 4; i++)
        busy_over |= !busy.end_match();
    CHECK(busy_over);
}

#if defined(HAVE_LIBPCRE2) || defined(HAVE_LIBPCRE1)
/* Config patterns on packet text: a limit hit reads as no match and is noted; a match or a miss
 * isn't noted, and the thread's scratch works again after a limit hit */
static void test_packet_text() {
    const std::string hostile = std::string(30, 'a') + "!";
    const bounded_regex costly{"^(a|aa)+$"};
    const bounded_regex plain{"^Corp"};
    skip_log skips;
    const auto t0 = skip_log::clock::now();

    CHECK(!match_packet_text(costly, hostile, skips));
    CHECK(skips.take(t0) == 1);
    CHECK(match_packet_text(costly, "aaaa", skips));
    CHECK(match_packet_text(plain, "Corp WiFi", skips));
    CHECK(!match_packet_text(plain, "Guest", skips));
    CHECK(!match_packet_text(plain, "", skips));
    CHECK(!match_packet_text(plain, std::string_view{}, skips));
    CHECK(!match_packet_text(costly, hostile, skips));
    CHECK(!match_packet_text(costly, hostile, skips));
    CHECK(match_packet_text(plain, "Corp", skips));
    CHECK(skips.take(t0 + skip_log_interval) == 2);

    /* More groups than the match data holds still match */
    std::string groups, subject;
    for (int i = 0; i < 60; i++) {
        groups += "(a)";
        subject += "a";
    }
    const bounded_regex many{groups};
    CHECK(match_packet_text(many, subject, skips));
    CHECK(!match_packet_text(many, subject.substr(1), skips));

    /* One set of patterns matched from 8 threads at once, as packet threads do, with limit hits
     * between ordinary matches */
    constexpr unsigned int n_threads = 8;
    constexpr unsigned int rounds = 300;
    skip_log shared;
    std::atomic<unsigned int> bad{0};
    std::vector<std::thread> threads;

    for (unsigned int t = 0; t < n_threads; t++) {
        threads.emplace_back([&, t]() {
            for (unsigned int r = 0; r < rounds; r++) {
                if (!match_packet_text(plain, "Corp " + std::to_string(r + t), shared))
                    bad++;
                if (match_packet_text(plain, "Guest", shared))
                    bad++;
                if (!match_packet_text(costly, "aa", shared))
                    bad++;
                if ((r & 15) == 0 && match_packet_text(costly, hostile, shared))
                    bad++;
            }
        });
    }

    for (auto& t : threads)
        t.join();

    CHECK(bad == 0);
    CHECK(shared.take(t0) == n_threads * ((rounds + 15) / 16));
}

/* A config file's uav.match ssid patterns */
static std::vector<std::string> uav_patterns(const std::string& path) {
    std::vector<std::string> r;
    FILE *f = fopen(path.c_str(), "r");
    if (f == nullptr)
        return r;

    char line[4096];
    while (fgets(line, sizeof(line), f) != nullptr) {
        const std::string_view l{line};
        if (l.substr(0, 10) != "uav.match=")
            continue;
        const auto s = l.find("ssid=\"");
        if (s == std::string_view::npos)
            continue;
        const auto e = l.find('"', s + 6);
        if (e != std::string_view::npos)
            r.emplace_back(l.substr(s + 6, e - s - 6));
    }

    fclose(f);
    return r;
}

/* Every shipped uav.match ssid compiles under the limits and matches a name it's written for */
static void test_shipped_patterns(const std::string& confdir) {
    const auto uav = uav_patterns(confdir + "/kismet_uav.conf");
    printf("shipped uav.match ssid patterns: %zu\n", uav.size());
    CHECK(uav.size() >= 30);
    for (const auto& p : uav) {
        if (!pattern_valid(p))
            fprintf(stderr, "shipped uav.match ssid doesn't compile: %s\n", p.c_str());
        CHECK(pattern_valid(p));
    }

    skip_log skips;
    const bounded_regex tello{"^TELLO.*"};
    CHECK(match_packet_text(tello, "TELLO-0A0B0C", skips));
    CHECK(skips.take() == 0);
}
#endif

static std::string pairs_error(const nlohmann::json& j) {
    try {
        filter_pairs(j);
        return "";
    } catch (const regex_error& e) {
        return e.what();
    }
}

static void test_pairs() {
    using nlohmann::json;

    CHECK(pairs_error(json::array()) == "");
    CHECK(filter_pairs(json::array()).empty());
    CHECK(pairs_error(json::parse(R"([["kismet.device.base.name", "^a"]])")) == "");
    CHECK(filter_pairs(json::parse(R"([["f", "r"]])")).at(0) == filter_pair("f", "r"));

    CHECK(pairs_error(json()) == error_text::not_pairs);
    CHECK(pairs_error(json("x")) == error_text::not_pairs);
    CHECK(pairs_error(json::object()) == error_text::not_pairs);
    CHECK(pairs_error(json::parse(R"([["f"]])")) == error_text::not_pairs);
    CHECK(pairs_error(json::parse(R"([["f", "r", "x"]])")) == error_text::not_pairs);
    CHECK(pairs_error(json::parse(R"([[1, "r"]])")) == error_text::not_pairs);
    CHECK(pairs_error(json::parse(R"([["f", null]])")) == error_text::not_pairs);
    CHECK(pairs_error(json::parse(R"(["f", "r"])")) == error_text::not_pairs);
    CHECK(pairs_error(json::parse(R"([{"f": "r"}])")) == error_text::not_pairs);

    json max = json::array();
    for (size_t i = 0; i < max_filter_pairs; i++)
        max.push_back(json::array({"f", "r"}));
    CHECK(pairs_error(max) == "");
    max.push_back(json::array({"f", "r"}));
    CHECK(pairs_error(max) == error_text::too_many_pairs);

    CHECK(pairs_error(json::array({json::array({std::string(max_field_path_len, 'f'), "r"})})) == "");
    CHECK(pairs_error(json::array({json::array({std::string(max_field_path_len + 1, 'f'), "r"})})) ==
            error_text::field_too_long);

    std::vector<filter_pair> v(max_filter_pairs + 1, filter_pair("f", "r"));
    bool threw = false;
    try {
        check_filter_pairs(v);
    } catch (const regex_error& e) {
        threw = std::string(e.what()) == error_text::too_many_pairs;
    }
    CHECK(threw);
}

/* Fixed texts are short single lines that can't carry the request */
static void test_texts() {
    for (const char *t : { error_text::not_pairs, error_text::too_many_pairs, error_text::field_too_long,
            error_text::too_long, error_text::too_deep, error_text::invalid,
            error_text::too_slow, error_text::no_pcre }) {
        CHECK(strlen(t) > 0 && strlen(t) < 100);
        CHECK(strchr(t, '\n') == nullptr);
    }
}

int main(int argc, char *argv[]) {
    setvbuf(stdout, nullptr, _IOLBF, 0);

    std::string confdir;
    if (argc > 1) {
        confdir = argv[1];
    } else {
        const std::string f{__FILE__};
        const auto slash = f.rfind('/');
        confdir = (slash == std::string::npos ? std::string{"."} : f.substr(0, slash)) + "/../../conf";
    }
    (void) confdir;

#if defined(HAVE_LIBPCRE2) || defined(HAVE_LIBPCRE1)
#if defined(HAVE_LIBPCRE2)
    printf("bounded_regex_test: PCRE2\n");
#else
    printf("bounded_regex_test: PCRE1\n");
#endif
    test_heap_limit();
    test_shared_scratch_retained();
    test_pattern_caps();
    test_nesting();
    test_recursion_room();
    test_depth_bound();
    test_limits();
    test_small_stack();
    test_match_semantics();
    test_equivalence();
    test_device_ceiling();
    test_packet_text();
    test_shipped_patterns(confdir);
#else
    printf("bounded_regex_test: no PCRE\n");
    CHECK(compile_error("a") == error_text::no_pcre);
    /* Config rules load and never match */
    CHECK(pattern_valid("(") && !config_regex("a").has_value());
#endif
    test_ticker();
    test_skip_log();
    test_device_budget();
    test_pairs();
    test_texts();

    if (failures != 0) {
        printf("bounded_regex_test: %d failures\n", failures);
        return 1;
    }

    printf("bounded_regex_test: PASS\n");
    return 0;
}
