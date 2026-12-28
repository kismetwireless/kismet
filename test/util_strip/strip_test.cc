/* Tests for str_strip, which every config, device rules list, BSSID list and cell setting
 * reader uses on its lines and values: a CRLF line strips to the same value as its LF copy,
 * a value of only whitespace strips to "", and one-character values strip too.  Then the
 * readers' own parsing on CRLF text: source and GPS options with uuid= last, BSSID lists.
 * Seeded random strings check the result against its definition and against the old
 * implementation wherever the old one was right.
 *
 *   tools/unit.sh <tree> test/util_strip/strip_test.cc --src util.cc uuid.cc macaddr.cc
 */

#include "config.h"

#include <cstdio>
#include <random>
#include <string>
#include <vector>

#include "phy_80211_bssid_list.h"
#include "util.h"
#include "uuid.h"

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

static std::string shown(const std::string& s) {
    std::string r;
    for (const auto c : s) {
        if (c == '\r')
            r += "\\r";
        else if (c == '\n')
            r += "\\n";
        else if (c == '\t')
            r += "\\t";
        else
            r += c;
    }
    return r;
}

#define CHECK_STRIP(in, want) do { \
    const auto got_ = str_strip(in); \
    if (got_ != (want)) { \
        fprintf(stderr, "%s:%d: str_strip(\"%s\") is \"%s\", not \"%s\"\n", __FILE__, __LINE__, \
                shown(in).c_str(), shown(got_).c_str(), shown(want).c_str()); \
        failures++; \
    } \
} while (0)

// str_strip before CRLF support, for the equivalence check
static std::string old_strip(const std::string& in_str) {
    size_t start = 0;
    size_t end = in_str.length();

    if (in_str[0] == '\n')
        return "";

    for (size_t x = 0; x < in_str.length(); x++) {
        if (in_str[x] != ' ' && in_str[x] != '\t') {
            start = x;
            break;
        }
    }
    for (size_t x = in_str.length(); x > 1; ) {
        x--;
        if (in_str[x] != ' ' && in_str[x] != '\t' && in_str[x] != '\n') {
            end = x;
            break;
        }
    }

    return in_str.substr(start, end - start + 1);
}

static void test_table() {
    CHECK_STRIP("", "");
    CHECK_STRIP(" ", "");
    CHECK_STRIP("\t", "");
    CHECK_STRIP("\r", "");
    CHECK_STRIP("\n", "");
    CHECK_STRIP("\r\n", "");
    CHECK_STRIP(" \r\n", "");
    CHECK_STRIP(" \t \t", "");
    CHECK_STRIP("x", "x");
    CHECK_STRIP("x ", "x");
    CHECK_STRIP("x\t", "x");
    CHECK_STRIP("x\n", "x");
    CHECK_STRIP("x\r", "x");
    CHECK_STRIP("x\r\n", "x");
    CHECK_STRIP("x \r\n", "x");
    CHECK_STRIP("x\r\r\n", "x");
    CHECK_STRIP(" x", "x");
    CHECK_STRIP("\tx\t", "x");
    CHECK_STRIP("  key = value \r\n", "key = value");
    CHECK_STRIP("a b", "a b");
    CHECK_STRIP("a\rb\r\n", "a\rb");
    CHECK_STRIP("value\n", "value");
    // Unchanged: a line starting with a newline is empty, and a leading \r is kept
    CHECK_STRIP("\nvalue", "");
    CHECK_STRIP("\rvalue", "\rvalue");
}

// The config reader's split of one source line, with uuid= last, on a CRLF line
static std::string source_uuid(const std::string& in_line) {
    const auto line = str_strip(in_line);
    const auto colon = line.find(':');
    if (colon == std::string::npos)
        return "";

    std::vector<opt_pair> opts;
    string_to_opts(line.substr(colon + 1), ",", &opts);

    std::string u;
    for (const auto& o : opts) {
        if (o.opt == "uuid")
            u = o.val;
    }
    return u;
}

static void test_readers() {
    constexpr auto u1 = "AAAAAAAA-0000-0000-0000-00000000A001";

    for (const auto& l : {"source=wlan0:name=a,uuid=AAAAAAAA-0000-0000-0000-00000000A001",
            "gps=serial:device=/dev/ttyACM0,name=g,uuid=AAAAAAAA-0000-0000-0000-00000000A001"}) {
        const std::string lf = std::string{l} + "\n";
        const std::string crlf = std::string{l} + "\r\n";
        CHECK(source_uuid(lf) == u1);
        CHECK(source_uuid(crlf) == u1);
        CHECK(!uuid(source_uuid(crlf)).error);
        CHECK(source_uuid(std::string{l} + " \t\r\n") == u1);
    }

    // A config value split into key and value the way the config and cell setting readers do
    const std::string setting = " key = value \r";
    const auto eq = setting.find('=');
    CHECK(str_strip(setting.substr(0, eq)) == "key");
    CHECK(str_strip(setting.substr(eq + 1)) == "value");

    // BSSID lists: CRLF text, and blank entries, read as the LF copy
    const std::vector<std::string> lf{"02:00:00:00:4B:01, 02:00:00:00:4B:02", "06:00:00:00:00:00/FF:FF:FF:00:00:00"};
    const std::vector<std::string> crlf{"02:00:00:00:4B:01, 02:00:00:00:4B:02\r", "06:00:00:00:00:00/FF:FF:FF:00:00:00 \r\n"};
    const auto a = dot11_bssid_list::parse(lf, 256);
    const auto b = dot11_bssid_list::parse(crlf, 256);
    CHECK(a.macs.size() == 3 && a.invalid.empty());
    CHECK(b.macs.size() == 3 && b.invalid.empty());
    for (const auto& m : a.macs)
        CHECK(dot11_bssid_list::listed(b.macs, m));

    const auto blank = dot11_bssid_list::parse({"", " ", "\r", ",", " , ,\t,\r", "x,\r\n"}, 256);
    CHECK(blank.macs.empty() && !blank.truncated);
    CHECK(blank.invalid.size() == 1 && blank.invalid[0] == "x");
}

static bool lead_blank(char c) {
    return c == ' ' || c == '\t';
}

static bool trail_blank(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static void test_random() {
    constexpr char alphabet[] = {'a', 'b', ' ', '\t', '\r', '\n'};
    constexpr int rounds = 200000;
    std::mt19937 rng(0x595);
    std::uniform_int_distribution<int> len(0, 8);
    std::uniform_int_distribution<int> pick(0, sizeof(alphabet) - 1);
    int compared = 0;

    for (int i = 0; i < rounds; i++) {
        std::string s;
        const int n = len(rng);
        for (int j = 0; j < n; j++)
            s += alphabet[pick(rng)];

        const auto r = str_strip(s);
        bool ok = true;

        if (s.empty() || s[0] == '\n') {
            ok = r.empty();
        } else {
            const auto first = s.find_first_not_of(" \t");
            const auto last = s.find_last_not_of(" \t\r\n");
            if (first == std::string::npos || last == std::string::npos || last < first)
                ok = r.empty();
            else
                ok = r == s.substr(first, last - first + 1) && !lead_blank(r.front()) && !trail_blank(r.back());
        }

        // The old one was right on lines with no \r whose last kept character isn't the first
        const auto old_last = s.find_last_not_of(" \t\n");
        if (!s.empty() && s[0] != '\n' && s.find('\r') == std::string::npos && old_last != std::string::npos &&
                old_last > 0 && old_last >= s.find_first_not_of(" \t")) {
            compared++;
            ok = ok && r == old_strip(s);
        }

        if (!ok) {
            fprintf(stderr, "str_strip(\"%s\") is \"%s\" (old \"%s\")\n", shown(s).c_str(), shown(r).c_str(),
                    shown(old_strip(s)).c_str());
            failures++;
            if (failures > 10)
                return;
        }
    }

    CHECK(compared > rounds / 10);
}

int main() {
    test_table();
    test_readers();
    test_random();

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    printf("util_strip: all tests passed\n");
    return 0;
}
