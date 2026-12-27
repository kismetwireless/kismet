/* libFuzzer harness for the APSPOOF and SSIDCANARY rule readers (alert_config).
 *
 * The input as config lines (one per '\n'; the first byte of each picks the root, a one-line
 * value, a group option, a bare or a valued root line, and its load position), assembled with
 * the real row and resolved, checked on every input:
 *
 *  - no message, the assembler's or the resolver's, holds a '@' (no rule name shown, label,
 *    option or file may hold one, so any '@' in a message came from a value);
 *  - the assembler reports a group it leaves out only as fatal (both roots are reject_fatal);
 *  - each rule name appears once in any case, every ssid compiles, and an APSPOOF rule has at
 *    least one MAC and no bad one;
 *  - with one-line values only, the rules are master's readers' rules (rule_oracle.h), the regex
 *    checked for canaries too, keeping the last rule of each name at its own position.
 *
 * Built without KIS_UNIT_FUZZ it runs seeded random inputs instead, for the normal, asan
 * and ubsan flavors.
 */

#include "config.h"

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <iterator>
#include <random>
#include <set>
#include <string>
#include <vector>

#include "alert_config.h"
#include "config_definition.h"
#include "config_names.h"
#include "regex_filter.h"
#include "rule_oracle.h"
#include "util.h"

namespace {

void fail(const char *what, const std::string& s) {
    fprintf(stderr, "rule_fuzz: %s (%zu bytes)\n", what, s.size());
    abort();
}

const std::string spoof{"alerts.apspoof.rule"};
const std::string canary{"alerts.ssidcanary.rule"};

std::string ascii_lower(std::string s) {
    for (auto& c : s) {
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c - 'A' + 'a');
    }

    return s;
}

// The last rule of each name (any case), each where it stands
std::vector<rule_oracle::rule> last_of_each(const std::vector<rule_oracle::rule>& in_rules) {
    std::vector<rule_oracle::rule> r;

    for (size_t i = 0; i < in_rules.size(); i++) {
        bool later = false;

        for (size_t j = i + 1; j < in_rules.size() && !later; j++)
            later = ascii_lower(in_rules[j].name) == ascii_lower(in_rules[i].name);

        if (!later)
            r.push_back(in_rules[i]);
    }

    return r;
}

// Master's canary reader keeping every rule (not the first of each name) and checking the regex
std::vector<rule_oracle::rule> canary_all(const std::vector<std::string>& in_lines) {
    std::vector<rule_oracle::rule> r;

    for (const auto& l : in_lines) {
        for (auto& x : rule_oracle::read_canary({l})) {
            if (kis_regex::pattern_valid(x.ssid))
                r.push_back(std::move(x));
        }
    }

    return r;
}

bool same_macs(const std::vector<mac_addr>& a, const std::vector<mac_addr>& b) {
    if (a.size() != b.size())
        return false;

    for (size_t i = 0; i < a.size(); i++) {
        if (a[i].longmac != b[i].longmac || a[i].maskbits != b[i].maskbits || a[i].length() != b[i].length())
            return false;
    }

    return true;
}

void run_resolve(const std::string& in) {
    for (const auto& root : {spoof, canary}) {
        const auto row = config_group_root_index(root);

        if (!row)
            fail("a rule root isn't a group root", in);

        std::vector<config_definition_entry> entries;
        std::vector<std::string> one_line;
        bool only_lines = true;
        size_t pos = 0;
        int lineno = 0;

        while (pos < in.size()) {
            auto nl = in.find('\n', pos);
            if (nl == std::string::npos)
                nl = in.size();

            const auto l = in.substr(pos, nl - pos);
            pos = nl + 1;
            lineno++;

            if (l.empty())
                continue;

            // First byte: the kind (low 2 bits) and the load position (the rest)
            const auto b = static_cast<uint8_t>(l[0]);
            const auto text = l.substr(1);
            config_definition_entry e;
            e.where = {"f.conf", lineno};
            e.seq = 1 + (b >> 2);

            const auto eq = text.find('=');
            const auto key = text.substr(0, eq);
            const auto value = eq == std::string::npos ? std::string{} : text.substr(eq + 1);

            switch (b & 3) {
                case 0:
                    e.key = root;
                    e.key_as_written = root;
                    e.value = text;
                    one_line.push_back(text);
                    break;
                case 1:
                    e.key = str_lower(root + "." + key);
                    e.key_as_written = root + "." + key;
                    e.value = value;
                    only_lines = false;
                    break;
                case 2:
                    e.key = str_lower(root + "." + text);
                    e.key_as_written = root + "." + text;
                    e.value = text;
                    e.bare = true;
                    only_lines = false;
                    break;
                default:
                    e.key = str_lower(root + "." + key);
                    e.key_as_written = root + "." + key;
                    e.value = value;
                    e.overlong = value.size() > 40;
                    only_lines = false;
                    break;
            }

            entries.push_back(std::move(e));
        }

        // One-line values keep their load order only when their positions do
        std::vector<uint64_t> seqs;
        for (const auto& e : entries)
            seqs.push_back(e.seq);
        const bool ordered = std::is_sorted(seqs.begin(), seqs.end()) &&
            std::adjacent_find(seqs.begin(), seqs.end()) == seqs.end();

        const auto defs = assemble_config_definitions(root, std::move(entries), 160, config_group_roots[*row]);
        const auto set = resolve_alert_ssid_rules(root, defs.definitions, root == spoof);

        for (const auto& m : defs.errors) {
            if (m.find('@') != std::string::npos)
                fail("an assembler message holds a value", in);
            if (m.find("set more than once") == std::string::npos)
                fail("a group left out as an error", in);
        }

        for (const auto& m : defs.fatal) {
            if (m.find('@') != std::string::npos)
                fail("an assembler fatal message holds a value", in);
        }

        for (const auto& m : set.errors) {
            if (m.find('@') != std::string::npos)
                fail("a message holds a value", in);
        }

        std::set<std::string> names;

        for (const auto& r : set.rules) {
            if (!names.insert(ascii_lower(r.name)).second)
                fail("a name twice", in);

            if (r.ssid.empty() || !kis_regex::pattern_valid(r.ssid))
                fail("an ssid that doesn't compile", in);

            if (root == spoof && r.validmacs.empty())
                fail("an APSPOOF rule with no MAC", in);

            for (const auto& m : r.validmacs) {
                if (m.error())
                    fail("a bad MAC kept", in);
            }

            if (root == canary && !r.validmacs.empty())
                fail("a canary with MACs", in);
        }

        if (!only_lines || !ordered)
            continue;

        const auto want = last_of_each(root == spoof ? rule_oracle::read_apspoof(one_line) : canary_all(one_line));

        if (want.size() != set.rules.size())
            fail("one-line rules read differently from master", in);

        for (size_t i = 0; i < want.size(); i++) {
            if (want[i].name != set.rules[i].name || want[i].ssid != set.rules[i].ssid ||
                    !same_macs(want[i].macs, set.rules[i].validmacs))
                fail("one-line rules read differently from master", in);
        }
    }
}

}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    const std::string in(reinterpret_cast<const char *>(data), size);
    run_resolve(in);
    return 0;
}

#ifndef KIS_UNIT_FUZZ
int main(int argc, char **argv) {
    unsigned long runs = 50000;

    if (argc > 1) {
        char *end = nullptr;
        errno = 0;
        runs = std::strtoul(argv[1], &end, 10);

        if (end == argv[1] || *end != '\0' || errno == ERANGE || argv[1][0] == '-') {
            fprintf(stderr, "usage: %s [runs]\n", argv[0]);
            return 1;
        }
    }

    std::mt19937 rng(279);
    std::string buf;

    static const char pool[] = "ssidvalidmacs=,,::..\n\n@ \"02:00:01/ff()[]^$*Foo";

    for (unsigned long i = 0; i < runs; i++) {
        buf.resize(rng() % 96);
        for (auto& b : buf)
            b = rng() % 8 == 0 ? static_cast<char>(rng()) : pool[rng() % (sizeof(pool) - 1)];
        LLVMFuzzerTestOneInput(reinterpret_cast<const uint8_t *>(buf.data()), buf.size());
    }

    // Line sets that mostly form rules and groups, so the resolver sees winners, duplicates and
    // rules left out as well as broken lines
    static const char *names[] = {"foo1", "Foo1", "x", "corp_net", "9x", "a b", "a.b", "", "\xc3\xa9"};
    static const char *options[] = {".ssid", ".validmacs", ".validmac", ".name", "", ".x.y"};
    static const char *values[] = {"^Foo$", "(?i:foo)", "(", "@", "a{1,3}", "02:00:00:00:00:01",
        "02:00:00:00:00:01,02:00:00:00:00:02", "02:00:00:00:00:00/ff:ff:ff:00:00:00", "zz@", "", "a:b", "Corp Guest"};
    static const char *lines[] = {"Foo1:ssid=Foo,validmacs=02:00:00:00:00:01", "foo1:ssid=\"a,b\",validmacs=\"02:00:00:00:00:01\"",
        "X:ssid=(@", "X:ssid=x", "Y:validmacs=02:00:00:00:00:01", "no colon@", ":ssid=a,validmacs=02:00:00:00:00:01",
        "Z:ssid=z,validmacs=bad@"};
    std::string text;

    for (unsigned long i = 0; i < runs; i++) {
        text.clear();

        for (unsigned n = rng() % 12; n > 0; n--) {
            const auto kind = rng() % 4;
            text += static_cast<char>((rng() % 64) << 2 | kind);

            if (kind == 0) {
                text += lines[rng() % std::size(lines)];
            } else if (kind == 2) {
                text += names[rng() % std::size(names)];
            } else {
                text += names[rng() % std::size(names)];
                text += options[rng() % std::size(options)];
                text += '=';
                text += values[rng() % std::size(values)];
            }

            text += '\n';
        }

        run_resolve(text);
    }

    // One-line rules only, in load order, so the master comparison runs on every set
    for (unsigned long i = 0; i < runs; i++) {
        text.clear();
        unsigned seq = 0;

        for (unsigned n = rng() % 10; n > 0 && seq < 63; n--) {
            seq += 1 + rng() % 4;
            if (seq > 63)
                break;
            text += static_cast<char>(seq << 2);
            text += lines[rng() % std::size(lines)];
            text += '\n';
        }

        run_resolve(text);
    }

    printf("rule_fuzz: %lu inputs, %lu line sets, %lu one-line sets\n", runs, runs, runs);
    return 0;
}
#endif
