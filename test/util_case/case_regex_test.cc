/* Tests for str_lower and str_upper on bytes >= 0x80, and for the regex compile error
 * text from regex_string_compare.
 *
 *   make test/util_case/case_regex_test && test/util_case/case_regex_test
 */

#include "config.h"

#include <clocale>
#include <cstdio>
#include <stdexcept>
#include <string>

#include "util.h"

// Calls to tolower/toupper with an argument outside EOF and 0..255 (ctype_probe.cc)
extern int ctype_probe_bad_args;

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

static void test_case_ascii() {
    CHECK(str_lower("") == "");
    CHECK(str_upper("") == "");
    CHECK(str_lower("MiXeD 123_.-@[`{") == "mixed 123_.-@[`{");
    CHECK(str_upper("MiXeD 123_.-@[`{") == "MIXED 123_.-@[`{");
    CHECK(str_lower(std::string("A\0B", 3)) == std::string("a\0b", 3));
    CHECK(str_upper(std::string("a\0b", 3)) == std::string("A\0B", 3));
}

static void test_case_high_bytes() {
    // Every byte >= 0x80 is left alone in the C locale, and passed to the C library as
    // 0x80..0xff, not as a negative char
    for (int b = 0x80; b <= 0xff; b++) {
        const std::string s(1, static_cast<char>(b));

        CHECK(str_lower(s) == s);
        CHECK(str_upper(s) == s);
    }

    CHECK(str_lower("CAF\xc3\x89_\xff") == "caf\xc3\x89_\xff");
    CHECK(str_upper("caf\xc3\xa9_\x80") == "CAF\xc3\xa9_\x80");

    CHECK(ctype_probe_bad_args == 0);
}

#if defined(HAVE_LIBPCRE1) || defined(HAVE_LIBPCRE2)
static std::string regex_error(const std::string& re) {
    try {
        regex_string_compare(re, "x");
    } catch (const std::runtime_error& e) {
        return e.what();
    }

    return "";
}

static bool ends_with(const std::string& s, const std::string& tail) {
    return s.length() >= tail.length() && s.compare(s.length() - tail.length(), tail.length(), tail) == 0;
}

static void test_regex_error() {
    const std::string prefix = "could not parse PCRE regex: ";

    CHECK(regex_string_compare("^a.c$", "abc"));
    CHECK(!regex_string_compare("^a.c$", "abd"));

    // The library's message first, then the offset of the error in the pattern
    const auto e = regex_error("(abc");
    CHECK(e.compare(0, prefix.length(), prefix) == 0);
    CHECK(ends_with(e, " at 4"));
    CHECK(e.length() > prefix.length() + 5);
    CHECK(e.find_first_not_of("0123456789", prefix.length()) == prefix.length());

#if defined(HAVE_LIBPCRE2)
    CHECK(e == prefix + "missing closing parenthesis at 4");
    CHECK(regex_error("[z-a]") == prefix + "range out of order in character class at 3");
#endif
}
#endif

int main() {
    if (setlocale(LC_ALL, "C") == nullptr) {
        fprintf(stderr, "could not set the C locale\n");
        return 1;
    }

    test_case_ascii();
    test_case_high_bytes();

#if defined(HAVE_LIBPCRE1) || defined(HAVE_LIBPCRE2)
    test_regex_error();
#else
    fprintf(stderr, "no PCRE support, regex error checks skipped\n");
#endif

    if (failures) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }

    return 0;
}
