/* Tests for base_sv_tokenize: field splitting, quoted fields, error paths, and that it
 * writes nothing to stdout.
 *
 *   make test/util_sv_tokenize/sv_tokenize_test && test/util_sv_tokenize/sv_tokenize_test
 */

#include "config.h"

#include <cstdio>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include <sys/wait.h>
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

/* Tokenize with stdout pointed at a temp file; returns the bytes written to stdout and
 * sets threw when the tokenizer threw */
static long tokenize_quiet(const std::string_view& in, const std::string& split,
        const std::string& quote, std::vector<std::string_view>& out, bool& threw) {
    threw = false;
    out.clear();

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
    } catch (const std::runtime_error&) {
        threw = true;
    }

    fflush(stdout);
    dup2(saved, STDOUT_FILENO);
    close(saved);

    fseek(cap, 0, SEEK_END);
    long written = ftell(cap);
    fclose(cap);

    return written;
}

/* Tokenizes quietly and expects no throw and the given tokens */
static bool splits_to(const std::string_view& in, const std::string& split, const std::string& quote,
        const std::vector<std::string>& want) {
    std::vector<std::string_view> toks;
    bool threw;

    if (tokenize_quiet(in, split, quote, toks, threw) != 0 || threw)
        return false;

    return same(toks, want);
}

/* Tokenizes quietly and expects a throw */
static bool rejects(const std::string_view& in, const std::string& split, const std::string& quote) {
    std::vector<std::string_view> toks;
    bool threw;

    return tokenize_quiet(in, split, quote, toks, threw) == 0 && threw;
}

static void test_quoted() {
    CHECK(splits_to("\"ab\"", ",", "\"", {"ab"}));
    CHECK(splits_to("\"ab\",\"c,d\"", ",", "\"", {"ab", "c,d"}));
    CHECK(splits_to("\"\"", ",", "\"", {""}));

    /* an unquoted field after a quoted one */
    CHECK(splits_to("\"ab\",c", ",", "\"", {"ab", "c"}));
    CHECK(splits_to("\"ab\",c,d", ",", "\"", {"ab", "c", "d"}));
    CHECK(splits_to("a,\"b,c\",d", ",", "\"", {"a", "b,c", "d"}));
    CHECK(splits_to("\"ab\",\"\",c", ",", "\"", {"ab", "", "c"}));
}

static void test_unquoted() {
    CHECK(splits_to("a,b,c", ",", "", {"a", "b", "c"}));
    CHECK(splits_to("a", ",", "", {"a"}));
    CHECK(splits_to("", ",", "", {}));
}

static void test_empty_fields() {
    CHECK(splits_to(",a", ",", "", {"", "a"}));
    CHECK(splits_to("a,", ",", "", {"a", ""}));
    CHECK(splits_to(",", ",", "", {"", ""}));
    CHECK(splits_to("a,,b", ",", "", {"a", "", "b"}));
    CHECK(splits_to(",,", ",", "", {"", "", ""}));
    CHECK(splits_to("\"ab\",", ",", "\"", {"ab", ""}));

    /* key lines as phy_meshcore, phy_meshtastic and phy_802154 read them: name,key */
    CHECK(splits_to("name,", ",", "", {"name", ""}));
    CHECK(splits_to(",key", ",", "", {"", "key"}));
    CHECK(splits_to("name,key,", ",", "", {"name", "key", ""}));

    /* a lorapipe line with no payload keeps its 10th field, empty */
    std::vector<std::string_view> toks;
    bool threw;
    CHECK(tokenize_quiet("906.875,250,11,5,2b,1715770553,RXLOG,-31.00,5.75,", ",", "", toks, threw) == 0);
    CHECK(!threw && toks.size() == 10 && toks[9].empty());
    CHECK(tokenize_quiet("906.875,250,11,5,2b,1715770553,RXLOG,-31.00,5.75,FFFF", ",", "", toks, threw) == 0);
    CHECK(!threw && toks.size() == 10 && toks[9] == "FFFF");
}

static void test_multichar() {
    CHECK(splits_to("a::b", "::", "", {"a", "b"}));
    CHECK(splits_to("a::b::", "::", "", {"a", "b", ""}));
    CHECK(splits_to("::a", "::", "", {"", "a"}));
    CHECK(splits_to("''ab'',c", ",", "''", {"ab", "c"}));
    CHECK(splits_to("''a,b''::c", "::", "''", {"a,b", "c"}));
}

/* An empty separator doesn't split: the whole input is one token.  Runs in a child with
 * an alarm so a looping tokenizer fails the test instead of hanging it. */
static void test_empty_split() {
    fflush(stdout);
    fflush(stderr);

    pid_t pid = fork();
    if (pid < 0) {
        CHECK(pid >= 0);
        return;
    }

    if (pid == 0) {
        alarm(2);
        bool ok = splits_to("a,b", "", "", {"a,b"}) &&
            splits_to("a", "", "", {"a"}) &&
            splits_to("\"a\",b", "", "\"", {"\"a\",b"}) &&
            splits_to("", "", "", {});
        _exit(ok ? 0 : 1);
    }

    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

/* Malformed quoting throws, and writes nothing to stdout either */
static void test_errors() {
    CHECK(rejects("\"ab", ",", "\""));
    CHECK(rejects("\"ab\"x,c", ",", "\""));
    CHECK(rejects("a,\"b", ",", "\""));
    CHECK(rejects("\"ab\":c", "::", "\""));
    CHECK(rejects("''ab'", ",", "''"));
}

int main() {
    test_quoted();
    test_unquoted();
    test_empty_fields();
    test_multichar();
    test_empty_split();
    test_errors();

    if (failures != 0) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }

    printf("sv_tokenize: all tests passed\n");
    return 0;
}
