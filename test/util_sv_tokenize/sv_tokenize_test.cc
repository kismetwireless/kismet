/* Tests for base_sv_tokenize: the quoted path writes nothing to stdout, and the cases it
 * handles today split as expected.
 *
 *   make test/util_sv_tokenize/sv_tokenize_test && test/util_sv_tokenize/sv_tokenize_test
 */

#include "config.h"

#include <cstdio>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include <unistd.h>

#include "util.h"

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

static bool same(const std::vector<std::string_view>& got, const std::vector<std::string>& want) {
    if (got.size() != want.size())
        return false;

    for (size_t i = 0; i < got.size(); i++) {
        if (got[i] != want[i])
            return false;
    }

    return true;
}

/* Tokenize with stdout pointed at a temp file; returns the bytes written to stdout */
static long tokenize_quiet(const std::string_view& in, const std::string& split,
        const std::string& quote, std::vector<std::string_view>& out) {
    FILE *cap = tmpfile();
    if (cap == nullptr)
        return -1;

    fflush(stdout);
    int saved = dup(STDOUT_FILENO);
    if (saved < 0 || dup2(fileno(cap), STDOUT_FILENO) < 0) {
        if (saved >= 0)
            close(saved);
        fclose(cap);
        return -1;
    }

    try {
        out = base_sv_tokenize(in, split, quote);
    } catch (const std::exception&) {
        out.clear();
    }

    fflush(stdout);
    dup2(saved, STDOUT_FILENO);
    close(saved);

    fseek(cap, 0, SEEK_END);
    long written = ftell(cap);
    fclose(cap);

    return written;
}

static void test_quoted_quiet() {
    std::vector<std::string_view> toks;

    CHECK(tokenize_quiet("\"ab\"", ",", "\"", toks) == 0);
    CHECK(same(toks, {"ab"}));

    CHECK(tokenize_quiet("\"ab\",\"c,d\"", ",", "\"", toks) == 0);
    CHECK(same(toks, {"ab", "c,d"}));

    CHECK(tokenize_quiet("\"\"", ",", "\"", toks) == 0);
    CHECK(same(toks, {""}));
}

static void test_unquoted() {
    std::vector<std::string_view> toks;

    CHECK(tokenize_quiet("a,b,c", ",", "", toks) == 0);
    CHECK(same(toks, {"a", "b", "c"}));

    CHECK(tokenize_quiet("a", ",", "", toks) == 0);
    CHECK(same(toks, {"a"}));

    CHECK(tokenize_quiet("", ",", "", toks) == 0);
    CHECK(toks.empty());
}

static void test_errors() {
    {
        bool threw = false;
        try {
            base_sv_tokenize("\"ab", ",", "\"");
        } catch (const std::runtime_error&) {
            threw = true;
        }
        CHECK(threw);
    }

    {
        bool threw = false;
        try {
            base_sv_tokenize("\"ab\"x,c", ",", "\"");
        } catch (const std::runtime_error&) {
            threw = true;
        }
        CHECK(threw);
    }
}

int main() {
    test_quoted_quiet();
    test_unquoted();
    test_errors();

    if (failures != 0) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }

    printf("sv_tokenize: all tests passed\n");
    return 0;
}
