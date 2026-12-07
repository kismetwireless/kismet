/* Tests for compiled_regex: a regex compiled once matches as regex_string_compare does, from
 * many threads at once.  --bench N times both over N SSIDs and 8 canary rules.  Built with
 * KIS_UNIT_FUZZ it is a libFuzzer harness comparing the two on "<regex>\n<subject>" inputs.
 *
 *   make test/util_regex/compiled_regex_test && test/util_regex/compiled_regex_test
 */

#include "config.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "util.h"

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

static bool compiles(const std::string& r) {
    try {
        compiled_regex re{r};
        return true;
    } catch (const std::runtime_error&) {
        return false;
    }
}

#if defined(HAVE_LIBPCRE1) || defined(HAVE_LIBPCRE2)
static const std::vector<std::string> patterns = {
    "foo", "^foo$", "(?i)FOO", "(?i:linksys)", "^$", ".*", "^.{32}$", "^.{33}$",
    "a\\.b", "a.b", "[[:digit:]]{3}", "\\x{41}", "^(free|open) ?wi-?fi$", "(a|b)+c",
    "^\\s", "\\bguest\\b", "x*", "(?=foo)", "^[^\\x00-\\x1f]+$", "\\Q.*\\E",
};

static const std::vector<std::string> subjects = {
    "", "foo", "Foo", "FOO", "foobar", "barfoo", "LinkSys-5G", "a.b", "axb", "a\nb",
    "123", "12", std::string("a\0b", 3), std::string("foo\0", 4), "Free WiFi", "open wi-fi",
    "abababc", " leading", "the guest net", "guestnet", ".*", "\xe2\x98\xba",
    std::string(32, 'x'), std::string(33, 'x'), std::string(255, 'a'), "\x01\x02\x7f",
    "\xff\xfe", "\xc0\x80",
};

/* Every pattern and subject, compiled once, against regex_string_compare compiling each time */
static void test_oracle() {
    for (const auto& p : patterns) {
        CHECK(regex_valid(p));
        compiled_regex re{p};

        for (const auto& s : subjects) {
            const bool want = regex_string_compare(p, s);
            const bool got = re.match(s);

            if (want != got)
                fprintf(stderr, "mismatch: /%s/ on %zu bytes: want %d got %d\n",
                        p.c_str(), s.size(), want, got);
            CHECK(want == got);
        }
    }
}

static void test_known() {
    CHECK(compiled_regex("(?i:linksys)").match("my LINKSYS ap"));
    CHECK(!compiled_regex("^linksys$").match("linksys2"));
    CHECK(compiled_regex("^$").match(""));
    CHECK(compiled_regex("^$").match(std::string_view{}));
    CHECK(!compiled_regex("x").match(std::string_view{}));
    CHECK(compiled_regex("a.b").match(std::string_view("a\0b", 3)));
    /* The view's length bounds the subject; nothing past it is read */
    CHECK(compiled_regex("^ab$").match(std::string_view("abc", 2)));
    CHECK(!compiled_regex("c").match(std::string_view("abc", 2)));
}

static void test_invalid() {
    for (const auto& r : {"(", "[", "a{2,1}", "\\", "(?<", "*a", "(?P<n>a)(?P<n>b)"}) {
        CHECK(!regex_valid(r));
        CHECK(!compiles(r));
    }

    bool threw = false;

    try {
        compiled_regex re{"("};
    } catch (const std::runtime_error& e) {
        threw = true;
        CHECK(std::string(e.what()).find("could not parse PCRE regex") == 0);
    }

    CHECK(threw);
}

/* More groups than the match data holds still count as a match */
static void test_many_groups() {
    std::string p, s;

    for (unsigned int i = 0; i < 60; i++) {
        p += "(a)";
        s += "a";
    }

    compiled_regex re{p};
    CHECK(re.match(s));
    CHECK(!re.match(s.substr(1)));
#if defined(HAVE_LIBPCRE2)
    CHECK(regex_string_compare(p, s));
#endif
}

/* Patterns moved as a vector grows keep matching */
static void test_moves() {
    std::vector<compiled_regex> v;

    /* fmt rather than "n" + to_string, which gcc 12 -O3 flags with a false -Wrestrict */
    for (unsigned int i = 0; i < 100; i++)
        v.emplace_back(fmt::format("^n{}$", i));

    for (unsigned int i = 0; i < 100; i++) {
        CHECK(v[i].match(fmt::format("n{}", i)));
        CHECK(!v[i].match(fmt::format("n{}", i + 100)));
    }

    compiled_regex a{"^a$"};
    compiled_regex b{"^b$"};
    b = std::move(a);
    CHECK(b.match("a"));
    CHECK(!b.match("b"));
}

/* One shared set of patterns matched from several threads, as packet threads do */
static void test_threads() {
    constexpr unsigned int n_threads = 8;
    constexpr unsigned int rounds = 2000;

    std::vector<compiled_regex> res;
    for (const auto& p : patterns)
        res.emplace_back(p);

    std::vector<std::vector<bool>> want(patterns.size());
    for (size_t i = 0; i < patterns.size(); i++)
        for (const auto& s : subjects)
            want[i].push_back(res[i].match(s));

    std::atomic<unsigned int> bad{0};
    std::vector<std::thread> threads;

    for (unsigned int t = 0; t < n_threads; t++) {
        threads.emplace_back([&res, &want, &bad, t]() {
            for (unsigned int r = 0; r < rounds; r++) {
                size_t i = (r + t) % res.size();
                for (size_t s = 0; s < subjects.size(); s++)
                    if (res[i].match(subjects[s]) != want[i][s])
                        bad++;
            }
        });
    }

    for (auto& t : threads)
        t.join();

    CHECK(bad == 0);
}

static void bench(unsigned int n) {
    const std::vector<std::string> canaries = {
        "^canary-[0-9]{4}$", "(?i)honeypot", "^corp-guest$", "trap.*net", "(?i:^lure)",
        "^x{8,}$", "bait[0-9]+", "^decoy$",
    };

    std::vector<std::string> ssids;
    for (unsigned int i = 0; i < 64; i++)
        ssids.push_back(i % 16 == 0 ? "canary-" + std::to_string(1000 + i) : "Example-Net-" + std::to_string(i * 7919));

    std::vector<compiled_regex> res;
    for (const auto& c : canaries)
        res.emplace_back(c);

    using clk = std::chrono::steady_clock;
    unsigned long hits_a = 0, hits_b = 0;

    auto t0 = clk::now();
    for (unsigned int i = 0; i < n; i++)
        for (const auto& c : canaries)
            hits_a += regex_string_compare(c, ssids[i % ssids.size()]);
    auto t1 = clk::now();
    for (unsigned int i = 0; i < n; i++)
        for (const auto& r : res)
            hits_b += r.match(ssids[i % ssids.size()]);
    auto t2 = clk::now();

    const double a = std::chrono::duration<double, std::nano>(t1 - t0).count() / n;
    const double b = std::chrono::duration<double, std::nano>(t2 - t1).count() / n;

    printf("bench: %u SSIDs x %zu canaries: regex_string_compare %.0f ns/SSID, compiled_regex %.0f ns/SSID "
            "(%.1fx), hits %lu/%lu\n", n, canaries.size(), a, b, a / b, hits_a, hits_b);
    CHECK(hits_a == hits_b);
}
#endif

#ifdef KIS_UNIT_FUZZ
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    const std::string_view in(reinterpret_cast<const char *>(data), size);
    const auto nl = in.find('\n');

    if (nl == std::string_view::npos)
        return 0;

    const std::string p(in.substr(0, nl));
    const std::string s(in.substr(nl + 1));

    if (!regex_valid(p)) {
        if (compiles(p))
            abort();
        return 0;
    }

    compiled_regex re{p};
    const bool got = re.match(s);
    const bool want = regex_string_compare(p, s);

#if defined(HAVE_LIBPCRE1)
    /* regex_string_compare misses matches whose groups don't fit its offset vector */
    if (want && !got)
        abort();
#else
    if (got != want)
        abort();
#endif

    return 0;
}
#else
int main(int argc, char **argv) {
#if defined(HAVE_LIBPCRE1) || defined(HAVE_LIBPCRE2)
    if (argc == 3 && strcmp(argv[1], "--bench") == 0) {
        bench(static_cast<unsigned int>(strtoul(argv[2], nullptr, 10)));
        return failures == 0 ? 0 : 1;
    }

    test_oracle();
    test_known();
    test_invalid();
    test_many_groups();
    test_moves();
    test_threads();
#else
    (void) argc;
    (void) argv;
    /* Without PCRE, as regex_string_compare: everything compiles and nothing matches */
    CHECK(compiles("("));
    CHECK(!compiled_regex(".*").match("x"));
    CHECK(!regex_string_compare(".*", "x"));
#endif

    if (failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    printf("compiled_regex: all tests passed\n");
    return 0;
}
#endif
