/* APSPOOF and SSIDCANARY rules (alert_config): one-line rules read as master's readers read
 * them, groups read as the one-line rule they spell, and the rules between them: per rule name
 * (any case) the latest valid definition wins and stands at its own position, a rule with a
 * missing or bad value is left out and replaces nothing, a canary regex that doesn't compile is
 * left out at load, a group line that can't be read is fatal, and no message holds a value.
 *
 *   tools/unit.sh <tree> test/alert_config/rule_test.cc alert_config.cc config_definition.cc util.cc regex_filter.cc
 *   make test/alert_config/rule_test && test/alert_config/rule_test [kismet_alerts.conf]
 */

#include "config.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <map>
#include <random>
#include <string>
#include <utility>
#include <vector>

#include "alert_config.h"
#include "config_definition.h"
#include "config_names.h"
#include "regex_filter.h"
#include "rule_oracle.h"
#include "util.h"

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

#define CHECK_IN(c, in) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed for '%s'\n", __FILE__, __LINE__, #c, \
                std::string{in}.size() > 160 ? "(long)" : std::string{in}.c_str()); \
        failures++; \
    } \
} while (0)

using vec = std::vector<std::string>;

static constexpr size_t line_len = 8192;
static const std::string spoof{"alerts.apspoof.rule"};
static const std::string canary{"alerts.ssidcanary.rule"};

static const std::string bad_regex_text{
    "the ssid isn't a valid regular expression within the regex limits (4096 bytes, groups nested 32 deep)"};

// In every value of the message tests; no rule name, label, option name or file holds a '@'
static const std::string marker{"v@lue"};

static bool contains(const std::string& s, const std::string& what) {
    return s.find(what) != std::string::npos;
}

// A config line, at a load position (its seq and line number)
struct at {
    std::string line;
    uint64_t seq;
};

// Config lines as the parser stores them (key lowercased; a bare line's value is its label as
// written), in the file t.conf
static std::vector<config_definition_entry> parse(const std::string& in_root, const std::vector<at>& in_lines) {
    std::vector<config_definition_entry> r;

    for (const auto& [l, seq] : in_lines) {
        config_definition_entry e;
        const auto eq = l.find('=');

        if (eq == std::string::npos) {
            e.key = str_lower(l);
            e.value = l.substr(std::min(l.size(), in_root.size() + 1));
            e.bare = true;
        } else {
            e.key = str_lower(l.substr(0, eq));
            e.value = l.substr(eq + 1);
        }

        e.key_as_written = l.substr(0, std::min(eq, l.size()));
        e.where = {"t.conf", static_cast<int>(seq)};
        e.seq = seq;
        r.push_back(e);
    }

    return r;
}

static std::vector<at> in_order(const vec& in_lines) {
    std::vector<at> r;
    uint64_t seq = 1;

    for (const auto& l : in_lines)
        r.push_back({l, seq++});

    return r;
}

static const config_group_root& row(const std::string& in_root) {
    const auto i = config_group_root_index(in_root);

    if (!i) {
        fprintf(stderr, "FAIL %s isn't a group root\n", in_root.c_str());
        exit(1);
    }

    return config_group_roots[*i];
}

struct resolved {
    alert_ssid_rule_set set;
    // The assembler's messages, then the resolver's
    std::string messages;
    // The assembler's fatal messages; the phy still reads the rest, and Kismet stops after
    std::string fatal;
};

static bool need_macs(const std::string& in_root) {
    return in_root == spoof;
}

static resolved resolve_at(const std::string& in_root, const std::vector<at>& in_lines) {
    auto defs = assemble_config_definitions(in_root, parse(in_root, in_lines), line_len, row(in_root));
    resolved r;

    for (const auto& e : defs.errors)
        r.messages += e + "\n";

    for (const auto& e : defs.fatal)
        r.fatal += e + "\n";

    r.set = resolve_alert_ssid_rules(in_root, defs.definitions, need_macs(in_root));

    for (const auto& e : r.set.errors)
        r.messages += e + "\n";

    return r;
}

static resolved resolve(const std::string& in_root, const vec& in_lines) {
    return resolve_at(in_root, in_order(in_lines));
}

// One-line values, as root=value lines
static vec one_line(const std::string& in_root, const vec& in_values) {
    vec r;

    for (const auto& v : in_values)
        r.push_back(in_root + "=" + v);

    return r;
}

static bool same_mac(const mac_addr& a, const mac_addr& b) {
    return a.longmac == b.longmac && a.maskbits == b.maskbits && a.length() == b.length();
}

static bool same_macs(const std::vector<mac_addr>& a, const std::vector<mac_addr>& b) {
    if (a.size() != b.size())
        return false;

    for (size_t i = 0; i < a.size(); i++) {
        if (!same_mac(a[i], b[i]))
            return false;
    }

    return true;
}

static bool same_rules(const std::vector<alert_ssid_rule>& a, const std::vector<alert_ssid_rule>& b) {
    if (a.size() != b.size())
        return false;

    for (size_t i = 0; i < a.size(); i++) {
        if (a[i].name != b[i].name || a[i].ssid != b[i].ssid || !same_macs(a[i].validmacs, b[i].validmacs))
            return false;
    }

    return true;
}

static bool same_as_oracle(const std::vector<alert_ssid_rule>& in_new, const std::vector<rule_oracle::rule>& in_old) {
    if (in_new.size() != in_old.size())
        return false;

    for (size_t i = 0; i < in_new.size(); i++) {
        if (in_new[i].name != in_old[i].name || in_new[i].ssid != in_old[i].ssid ||
                !same_macs(in_new[i].validmacs, in_old[i].macs))
            return false;
    }

    return true;
}

static vec names_of(const resolved& in_r) {
    vec r;

    for (const auto& x : in_r.set.rules)
        r.push_back(x.name);

    return r;
}

static const alert_ssid_rule *find(const resolved& in_r, const std::string& in_name) {
    for (const auto& x : in_r.set.rules) {
        if (x.name == in_name)
            return &x;
    }

    return nullptr;
}

// The active lines of in_root in a conf file, one-line and grouped, as written
static vec shipped_file_lines(const std::string& in_path, const std::string& in_root) {
    std::ifstream f(in_path);
    vec r;
    std::string l;

    while (std::getline(f, l)) {
        if (l.compare(0, in_root.size() + 1, in_root + "=") == 0 || l.compare(0, in_root.size() + 1, in_root + ".") == 0)
            r.push_back(l);
    }

    return r;
}

// The shipped rules as one-line values: as written, and each group rebuilt in its order, named by
// its root line's value or else its label, every option value quoted (none holds a '"')
static vec shipped_lines(const vec& in_file_lines, const std::string& in_root) {
    vec r;
    vec labels;
    std::map<std::string, std::string> names;
    std::map<std::string, std::vector<std::pair<std::string, std::string>>> options;

    for (const auto& l : in_file_lines) {
        if (l.compare(0, in_root.size() + 1, in_root + "=") == 0) {
            r.push_back(l.substr(in_root.size() + 1));
            continue;
        }

        const auto eq = l.find('=');
        const auto key = l.substr(in_root.size() + 1, eq == std::string::npos ? std::string::npos : eq - in_root.size() - 1);
        const auto value = eq == std::string::npos ? std::string{} : l.substr(eq + 1);
        const auto dot = key.find('.');
        const auto label = str_lower(key.substr(0, dot));

        if (names.find(label) == names.end() && options.find(label) == options.end())
            labels.push_back(label);

        CHECK_IN(value.find('"') == std::string::npos, l);

        if (dot == std::string::npos) {
            names[label] = value;
            continue;
        }

        options[label].push_back({str_lower(key.substr(dot + 1)), value});

        // An implicit group is named by its label as written
        names.try_emplace(label, key.substr(0, dot));
    }

    for (const auto& label : labels) {
        std::string l = names[label] + ":";

        for (const auto& [opt, val] : options[label])
            l += fmt::format("{}{}=\"{}\"", l.back() == ':' ? "" : ",", opt, val);

        r.push_back(l);
    }

    return r;
}

// The shipped file's own lines resolve with no message to the rules their one-line forms read as,
// in the same order
static void test_shipped_file(const std::string& in_root, const vec& in_file_lines, const vec& in_shipped) {
    const auto f = resolve(in_root, in_file_lines);
    const auto o = resolve(in_root, one_line(in_root, in_shipped));

    CHECK_IN(f.messages.empty() && f.fatal.empty(), in_root);
    CHECK_IN(!f.set.rules.empty(), in_root);
    CHECK_IN(f.set.rules.size() == in_shipped.size(), in_root);
    CHECK_IN(same_rules(f.set.rules, o.set.rules), in_root);
}

// One-line rules with every shape the readers handle; names are unique, so master's readers and
// the resolver must agree exactly
static const vec corpus{
    "Foo1:ssid=\"Foobar\",validmacs=\"02:00:00:00:00:01,02:00:00:00:00:02\"",
    "Foo2:ssid=\"(?i:foobar)\",validmacs=\"02:00:00:00:00:01\"",
    "NoColon ssid=x,validmacs=02:00:00:00:00:01",
    "E1:ssid=,validmacs=02:00:00:00:00:01",
    "E2:ssid=a",
    "E3:ssid=a,validmacs=",
    "E4:ssid=a,validmacs=\"02:00:00:00:00:01,zz\"",
    "E5:ssid=\"a{1,3}:b\",validmacs=\"02:00:00:00:00:01\"",
    "E6:SSID=a,validmacs=02:00:00:00:00:01",
    "E7:ssid=a,ssid=b,validmacs=02:00:00:00:00:01",
    "E8:ssid=x,validmacs=02:00:00:00:00:00/ff:ff:ff:00:00:00",
    ":ssid=x,validmacs=02:00:00:00:00:01",
    "E9 :ssid= spaced ,validmacs= 02:00:00:00:00:01",
    "E10:ssid=a,validmacs=02:00:00:00:00:01/00:00:00:00:00:00",
    "E11:ssid=\"a\",validmacs=\"02:00:00:00:00:01\",extra=1",
    "E12:ssid=a:b:c,validmacs=02:00:00:00:00:01",
    "E13:validmacs=02:00:00:00:00:01,ssid=last",
    "E14:ssid=^Corp WiFi$,validmacs=02:00:00:00:00:01",
    "E15:ssid=a,validmacs=\"02:00:00:00:00:01,02:00:00:00:00:01\"",
    "E16",
    "E17:",
    "E18:ssid=\"with \"\"quotes\",validmacs=02:00:00:00:00:01",
};

// Valid regexes only; the canary readers differ on a bad one
static const vec bad_regex{
    "R1:ssid=(unclosed,validmacs=02:00:00:00:00:01",
    "R2:ssid=a[,validmacs=02:00:00:00:00:01",
    "R3:ssid=*a,validmacs=02:00:00:00:00:01",
};

static void test_old_vs_new(const vec& in_spoof, const vec& in_canary) {
    CHECK(in_spoof.size() == 2 && in_canary.size() == 2);

    // Master's readers on the corpus, the shipped rules, and both with a bad regex
    for (const auto& c : {corpus, in_spoof, in_canary, bad_regex}) {
        const auto s = resolve(spoof, one_line(spoof, c));
        CHECK(s.fatal.empty());
        CHECK_IN(same_as_oracle(s.set.rules, rule_oracle::read_apspoof(c)), c[0]);

        // The canary reader never checked a regex; now one that doesn't compile is left out
        const auto n = resolve(canary, one_line(canary, c));
        auto old = rule_oracle::read_canary(c);
        std::erase_if(old, [](const rule_oracle::rule& r) { return !kis_regex::pattern_valid(r.ssid); });
        CHECK_IN(same_as_oracle(n.set.rules, old), c[0]);
    }

    // The corpus isn't all rejects
    CHECK(resolve(spoof, one_line(spoof, corpus)).set.rules.size() >= 8);

    // The shipped rules
    CHECK((names_of(resolve(spoof, one_line(spoof, in_spoof))) == vec{"Foo1", "Foo2"}));
    CHECK((names_of(resolve(canary, one_line(canary, in_canary))) == vec{"FooCanary", "FooCanart2"}));

    // A bad canary regex: the old reader kept it (and threw in the packet path), now it's left out
    for (const auto& b : bad_regex) {
        CHECK_IN(rule_oracle::read_canary({b}).size() == 1, b);
        const auto n = resolve(canary, one_line(canary, {b}));
        CHECK_IN(n.set.rules.empty(), b);
        CHECK_IN(contains(n.messages, ": the ssid isn't a valid regular expression within the regex limits (4096 bytes, groups nested 32 deep) (t.conf:1)"), b);
    }

    // Seeded random rules from the characters the grammar uses, each with its own name
    std::mt19937 rng(279);
    const std::string alphabet{"ssidvalidmacsSSID==,,::\"\"0123456789abcdefABCDEF/ ()[]{}*?^$.\\"};
    std::uniform_int_distribution<size_t> len(0, 48);
    std::uniform_int_distribution<size_t> pick(0, alphabet.size() - 1);
    std::uniform_int_distribution<int> shape(0, 3);
    const vec stems{"ssid=", "validmacs=", ",ssid=", ",validmacs=02:00:00:00:00:01", ",validmacs=\"02:00:00:00:00:0"};

    for (int i = 0; i < 20000; i++) {
        std::string t;
        const auto n = len(rng);

        for (size_t j = 0; j < n; j++) {
            if (shape(rng) == 0)
                t += stems[pick(rng) % stems.size()];
            else
                t += alphabet[pick(rng)];
        }

        const auto l = fmt::format("N{}{}{}", i, shape(rng) == 0 ? "" : ":", t);
        const auto a = resolve(spoof, one_line(spoof, {l}));
        CHECK_IN(same_as_oracle(a.set.rules, rule_oracle::read_apspoof({l})), l);

        auto old = rule_oracle::read_canary({l});
        std::erase_if(old, [](const rule_oracle::rule& r) { return !kis_regex::pattern_valid(r.ssid); });
        CHECK_IN(same_as_oracle(resolve(canary, one_line(canary, {l})).set.rules, old), l);
    }
}

// The group lines that spell a one-line rule: an implicit group when the name is a label, else a
// valued root; options the root doesn't allow and empty values are left out (the one-line rule
// ignores the first and fails on the second the same way)
static vec group_of(const std::string& in_root, const std::string& in_line, const std::string& in_label) {
    const auto d = config_definition::from_line(in_line);
    vec r;

    // The label as written names an implicit group
    std::string label = d.header();

    if (!config_group_label_valid(str_lower(label))) {
        label = in_label;
        r.push_back(fmt::format("{}.{}={}", in_root, label, d.header()));
    }

    for (const auto& e : d.elements()) {
        if (!row(in_root).allows_option(e.opt) || e.val.empty())
            continue;
        r.push_back(fmt::format("{}.{}.{}={}", in_root, label, e.opt, e.val));
    }

    return r;
}

static void test_group_equals_line(const vec& in_spoof, const vec& in_canary) {
    vec generated{
        "G1:ssid=\"^a{1,3}b$\",validmacs=\"02:00:00:00:00:01,02:00:00:00:00:02\"",
        "G2:ssid=\"x:y\",validmacs=02:00:00:00:00:00/ff:ff:ff:00:00:00",
        "G3:ssid=\"with space\",validmacs=02:00:00:00:00:01",
        "Corp Guest:ssid=\"(?i:guest)\",validmacs=02:00:00:00:00:01",
        "1x:ssid=\"a,b\",validmacs=02:00:00:00:00:01",
        "G_4-x:ssid=x,validmacs=02:00:00:00:00:01",
    };

    for (const auto& [root, shipped] : {std::pair{spoof, in_spoof}, std::pair{canary, in_canary}}) {
        vec all = shipped;
        all.insert(all.end(), generated.begin(), generated.end());

        for (size_t i = 0; i < all.size(); i++) {
            const auto l = all[i];
            const auto one = resolve(root, one_line(root, {l}));
            const auto grp = resolve(root, group_of(root, l, fmt::format("g{}", i)));
            CHECK_IN(grp.fatal.empty(), l);
            CHECK_IN(one.set.rules.size() == 1, l);
            CHECK_IN(same_rules(one.set.rules, grp.set.rules), l);
            CHECK_IN(grp.messages.empty(), grp.messages);
        }

        // Each corpus rule as a group reads as its one-line rule: kept or left out alike
        for (size_t i = 0; i < corpus.size(); i++) {
            const auto one = resolve(root, one_line(root, {corpus[i]}));
            const auto grp = resolve(root, group_of(root, corpus[i], fmt::format("c{}", i)));

            // A one-line rule with no ':', or an empty name, has no group spelling
            if (!contains(corpus[i], ":") || corpus[i][0] == ':')
                continue;

            // A repeated ssid: the one-line rule uses the first, the group the last
            if (config_definition::from_line(corpus[i]).all("ssid").size() > 1) {
                CHECK_IN(one.set.rules.size() == 1 && grp.set.rules.size() == 1 && one.set.rules[0].ssid == "a" &&
                        grp.set.rules[0].ssid == "b", corpus[i]);
                continue;
            }

            CHECK_IN(same_rules(one.set.rules, grp.set.rules), corpus[i]);
        }
    }

    // The label's spelling names the rule; the values are taken whole, quotes or not
    const auto r = resolve(spoof, {"alerts.apspoof.rule.CorpNet.ssid=^Corp, Inc$",
            "alerts.apspoof.rule.corpnet.validmacs=02:00:00:00:00:01,02:00:00:00:00:02"});
    CHECK(r.set.rules.size() == 1 && r.set.rules[0].name == "CorpNet" && r.set.rules[0].ssid == "^Corp, Inc$");
    CHECK(r.set.rules.size() == 1 && r.set.rules[0].validmacs.size() == 2 && r.set.rules[0].line == 1);
}

// Per rule name, any case, the latest valid definition wins, at its own position
static void test_latest_wins() {
    const std::string foo1 = "alerts.apspoof.rule=Foo1:ssid=one,validmacs=02:00:00:00:00:01";
    const std::string foo2 = "alerts.apspoof.rule=Foo2:ssid=two,validmacs=02:00:00:00:00:01";
    const vec group{"alerts.apspoof.rule.foo1.ssid=grp", "alerts.apspoof.rule.foo1.validmacs=02:00:00:00:00:03"};

    // A group after the one-line rule replaces it, quietly, and stands after Foo2
    {
        vec l{foo1, foo2};
        l.insert(l.end(), group.begin(), group.end());
        const auto r = resolve(spoof, l);
        CHECK((names_of(r) == vec{"Foo2", "foo1"}));
        CHECK(find(r, "foo1") && find(r, "foo1")->ssid == "grp" && find(r, "foo1")->line == 3);
        CHECK(r.messages.empty() && r.fatal.empty());
    }

    // A one-line rule after the group replaces it
    {
        vec l = group;
        l.push_back(foo2);
        l.push_back(foo1);
        const auto r = resolve(spoof, l);
        CHECK((names_of(r) == vec{"Foo2", "Foo1"}));
        CHECK(find(r, "Foo1") && find(r, "Foo1")->ssid == "one");
        CHECK(r.messages.empty());
    }

    // Repeated one-line rules: the last wins (master kept both), with one message
    {
        const vec l{foo1, foo2, "alerts.apspoof.rule=FOO1:ssid=again,validmacs=02:00:00:00:00:01"};
        CHECK(rule_oracle::read_apspoof({"Foo1:ssid=one,validmacs=02:00:00:00:00:01",
                    "FOO1:ssid=again,validmacs=02:00:00:00:00:01"}).size() == 2);
        const auto r = resolve(spoof, l);
        CHECK((names_of(r) == vec{"Foo2", "FOO1"}));
        CHECK_IN(r.messages == "Duplicate alerts.apspoof.rule for FOO1, using the last one of each (t.conf:1, "
                "t.conf:3)\n", r.messages);
    }

    // A group replaces every one-line rule of its name; the repeated one-line rules are reported
    {
        vec l{foo1, "alerts.apspoof.rule=foo1:ssid=x,validmacs=02:00:00:00:00:01"};
        l.insert(l.end(), group.begin(), group.end());
        const auto r = resolve(spoof, l);
        CHECK((names_of(r) == vec{"foo1"}) && r.set.rules[0].ssid == "grp");
        CHECK(contains(r.messages, "Duplicate alerts.apspoof.rule for foo1, using the last one of each (t.conf:1, "
                    "t.conf:2, t.conf:3)"));
    }

    // Two groups naming one rule through valued roots: the later wins, reported
    {
        const vec l{"alerts.apspoof.rule.a=Corp", "alerts.apspoof.rule.a.ssid=a", "alerts.apspoof.rule.a.validmacs=02:00:00:00:00:01",
            "alerts.apspoof.rule.b=CORP", "alerts.apspoof.rule.b.ssid=b", "alerts.apspoof.rule.b.validmacs=02:00:00:00:00:01"};
        const auto r = resolve(spoof, l);
        CHECK((names_of(r) == vec{"CORP"}) && r.set.rules[0].ssid == "b");
        CHECK_IN(r.messages == "Duplicate alerts.apspoof.rule for CORP, using the last one of each (t.conf:1, "
                "t.conf:4)\n", r.messages);
    }

    // Canaries: the last of a name wins (master kept the first), any case
    {
        const vec l{"alerts.ssidcanary.rule=C1:ssid=one", "alerts.ssidcanary.rule=C2:ssid=two",
            "alerts.ssidcanary.rule=c1:ssid=three", "alerts.ssidcanary.rule.C2.ssid=grp"};
        const auto r = resolve(canary, l);
        CHECK((names_of(r) == vec{"c1", "C2"}));
        CHECK(find(r, "c1") && find(r, "c1")->ssid == "three" && find(r, "C2") && find(r, "C2")->ssid == "grp");
        CHECK(contains(r.messages, "Duplicate alerts.ssidcanary.rule for c1,"));
        CHECK(!contains(r.messages, "for C2"));
    }

    // Position (Q11): a group with no root line stands at its first option in load order, so an
    // override of that option moves it to its next one; a root line fixes it
    {
        const std::vector<at> base{{"alerts.apspoof.rule.foo.ssid=a", 10}, {"alerts.apspoof.rule.foo.validmacs=02:00:00:00:00:01", 11},
            {"alerts.apspoof.rule=Bar:ssid=b,validmacs=02:00:00:00:00:01", 12}};
        CHECK((names_of(resolve_at(spoof, base)) == vec{"foo", "Bar"}));

        // The site file replaced foo.ssid (now at 100): foo stands at its validmacs, still before Bar
        const std::vector<at> one{{"alerts.apspoof.rule.foo.validmacs=02:00:00:00:00:01", 11},
            {"alerts.apspoof.rule=Bar:ssid=b,validmacs=02:00:00:00:00:01", 12}, {"alerts.apspoof.rule.foo.ssid=site", 100}};
        const auto r1 = resolve_at(spoof, one);
        CHECK((names_of(r1) == vec{"foo", "Bar"}) && find(r1, "foo")->ssid == "site" && find(r1, "foo")->line == 11);

        // Both replaced: foo stands at 100, after Bar
        const std::vector<at> both{{"alerts.apspoof.rule=Bar:ssid=b,validmacs=02:00:00:00:00:01", 12},
            {"alerts.apspoof.rule.foo.ssid=site", 100}, {"alerts.apspoof.rule.foo.validmacs=02:00:00:00:00:02", 101}};
        CHECK((names_of(resolve_at(spoof, both)) == vec{"Bar", "foo"}));

        // A root line written after its options: the group stands at the root line
        const std::vector<at> rooted{{"alerts.apspoof.rule.foo.ssid=a", 1}, {"alerts.apspoof.rule.foo.validmacs=02:00:00:00:00:01", 2},
            {"alerts.apspoof.rule=Bar:ssid=b,validmacs=02:00:00:00:00:01", 3}, {"alerts.apspoof.rule.foo", 4}};
        CHECK((names_of(resolve_at(spoof, rooted)) == vec{"Bar", "foo"}));

        // A group whose last line is later wins, even when it starts before the one-line rule, and
        // stands where it starts
        const std::vector<at> span{{"alerts.apspoof.rule.foo.ssid=grp", 1},
            {"alerts.apspoof.rule=foo:ssid=line,validmacs=02:00:00:00:00:01", 2},
            {"alerts.apspoof.rule.foo.validmacs=02:00:00:00:00:01", 3}};
        const auto rs = resolve_at(spoof, span);
        CHECK((names_of(rs) == vec{"foo"}) && rs.set.rules[0].ssid == "grp" && rs.set.rules[0].line == 1);
    }
}

// A rule left out replaces nothing; a group line that can't be read is fatal
static void test_left_out() {
    const std::string foo1 = "alerts.apspoof.rule=Foo1:ssid=one,validmacs=02:00:00:00:00:01";

    const std::vector<std::pair<vec, std::string>> spoof_cases{
        {{"alerts.apspoof.rule.foo1.ssid=grp"}, "Ignoring alerts.apspoof.rule foo1: no validmacs (t.conf:2)"},
        {{"alerts.apspoof.rule.foo1.validmacs=02:00:00:00:00:01"}, "Ignoring alerts.apspoof.rule foo1: no ssid (t.conf:2)"},
        {{"alerts.apspoof.rule.foo1.ssid=(", "alerts.apspoof.rule.foo1.validmacs=02:00:00:00:00:01"},
            "Ignoring alerts.apspoof.rule foo1: the ssid isn't a valid regular expression within the regex limits (4096 bytes, groups nested 32 deep) (t.conf:2)"},
        {{"alerts.apspoof.rule.foo1.ssid=a", "alerts.apspoof.rule.foo1.validmacs=02:00:00:00:00:01,nope"},
            "Ignoring alerts.apspoof.rule foo1: validmacs holds a bad MAC address (t.conf:2)"},
        {{"alerts.apspoof.rule.foo1"}, "Ignoring alerts.apspoof.rule foo1: no ssid (t.conf:2)"},
        {{"alerts.apspoof.rule=Foo1:ssid=(,validmacs=02:00:00:00:00:01"},
            "Ignoring alerts.apspoof.rule Foo1: the ssid isn't a valid regular expression within the regex limits (4096 bytes, groups nested 32 deep) (t.conf:2)"},
        {{"alerts.apspoof.rule=Foo1 ssid=x"}, "Ignoring alerts.apspoof.rule 1 rule: no ':' after the rule name (t.conf:2)"},
    };

    for (const auto& [later, msg] : spoof_cases) {
        vec l{foo1};
        l.insert(l.end(), later.begin(), later.end());
        const auto r = resolve(spoof, l);
        CHECK_IN(r.fatal.empty(), msg);
        CHECK_IN(r.set.rules.size() == 1 && r.set.rules[0].ssid == "one", msg);
        CHECK_IN(r.messages == msg + "\n", r.messages);
    }

    // The same for canaries
    {
        const auto r = resolve(canary, {"alerts.ssidcanary.rule=C1:ssid=one", "alerts.ssidcanary.rule.c1.ssid=(x"});
        CHECK(r.set.rules.size() == 1 && r.set.rules[0].ssid == "one");
        CHECK_IN(r.messages == "Ignoring alerts.ssidcanary.rule c1: the ssid isn't a valid regular expression within the regex limits (4096 bytes, groups nested 32 deep) (t.conf:2)\n",
                r.messages);

        // validmacs isn't a canary option: one-line ignores it, a group can't set it
        const auto o = resolve(canary, {"alerts.ssidcanary.rule=C2:ssid=a,validmacs=junk"});
        CHECK(o.set.rules.size() == 1 && o.set.rules[0].validmacs.empty() && o.messages.empty());
    }

    // Group lines the assembler can't read are fatal (like alerts.rate); the one-line rule is
    // kept for the rest of startup, but Kismet stops
    const std::vector<std::pair<std::string, vec>> fatal_cases{
        {spoof, {"alerts.apspoof.rule.foo1.validmac=02:00:00:00:00:01", "alerts.apspoof.rule.foo1.ssid=" + marker}},
        {spoof, {"alerts.apspoof.rule.foo1.ssid="}},
        {spoof, {"alerts.apspoof.rule.1foo.ssid=" + marker}},
        {spoof, {"alerts.apspoof.rule.foo1=Bad:Name", "alerts.apspoof.rule.foo1.ssid=" + marker}},
        {canary, {"alerts.ssidcanary.rule.c1.validmacs=" + marker, "alerts.ssidcanary.rule.c1.ssid=" + marker}},
        {canary, {"alerts.ssidcanary.rule.c1.ssid.x=" + marker}},
    };

    for (const auto& [root, lines] : fatal_cases) {
        const auto r = resolve(root, lines);
        CHECK_IN(!r.fatal.empty(), lines[0]);
        CHECK_IN(!contains(r.fatal, marker) && !contains(r.messages, marker), r.fatal + r.messages);
    }
}

// A group that sets ssid or validmacs more than once uses the last value and checks them all;
// one-line rules keep the first, as master's readers did
static void test_repeated_options() {
    const std::string twice_spoof{"alerts.apspoof.rule group sets ssid or validmacs more than once, using the last: "};
    const std::string twice_canary{"alerts.ssidcanary.rule group sets ssid more than once, using the last: "};

    {
        const auto r = resolve(spoof, {"alerts.apspoof.rule.corp.ssid=OLD",
                "alerts.apspoof.rule.corp.validmacs=02:00:00:00:00:01", "alerts.apspoof.rule.corp.ssid=NEW"});
        CHECK(r.set.rules.size() == 1 && r.set.rules[0].ssid == "NEW");
        CHECK_IN(r.messages == twice_spoof + "corp (t.conf:1)\n", r.messages);
    }

    {
        const auto r = resolve(canary, {"alerts.ssidcanary.rule.g.ssid=OLD", "alerts.ssidcanary.rule.g.ssid=NEW"});
        CHECK(r.set.rules.size() == 1 && r.set.rules[0].ssid == "NEW");
        CHECK_IN(r.messages == twice_canary + "g (t.conf:1)\n", r.messages);
    }

    {
        const auto r = resolve(spoof, {"alerts.apspoof.rule.corp.ssid=x",
                "alerts.apspoof.rule.corp.validmacs=02:00:00:00:00:01,02:00:00:00:00:03",
                "alerts.apspoof.rule.corp.validmacs=02:00:00:00:00:02"});
        CHECK(r.set.rules.size() == 1 && r.set.rules[0].validmacs.size() == 1 &&
                same_mac(r.set.rules[0].validmacs[0], mac_addr("02:00:00:00:00:02")));
        CHECK_IN(r.messages == twice_spoof + "corp (t.conf:1)\n", r.messages);
    }

    // A bad value in any repeat leaves the rule out, which replaces nothing; only that is reported
    const std::string foo = "alerts.apspoof.rule=corp:ssid=one,validmacs=02:00:00:00:00:01";
    const std::string mac = "alerts.apspoof.rule.corp.validmacs=02:00:00:00:00:01";
    const std::vector<std::pair<vec, std::string>> spoof_cases{
        {{"alerts.apspoof.rule.corp.ssid=ok", "alerts.apspoof.rule.corp.ssid=(" + marker, mac}, bad_regex_text},
        {{"alerts.apspoof.rule.corp.ssid=(" + marker, "alerts.apspoof.rule.corp.ssid=ok", mac}, bad_regex_text},
        {{"alerts.apspoof.rule.corp.ssid=ok", "alerts.apspoof.rule.corp.validmacs=" + marker, mac}, "validmacs holds a bad MAC address"},
        {{"alerts.apspoof.rule.corp.ssid=ok", mac, "alerts.apspoof.rule.corp.validmacs=02:00:00:00:00:01,zz"},
            "validmacs holds a bad MAC address"},
    };

    for (const auto& [later, why] : spoof_cases) {
        vec l{foo};
        l.insert(l.end(), later.begin(), later.end());
        const auto r = resolve(spoof, l);
        CHECK_IN(r.fatal.empty(), why);
        CHECK_IN(r.set.rules.size() == 1 && r.set.rules[0].ssid == "one", why);
        CHECK_IN(r.messages == "Ignoring alerts.apspoof.rule corp: " + why + " (t.conf:2)\n", r.messages);
    }

    for (const auto& l : {vec{"alerts.ssidcanary.rule.g.ssid=ok", "alerts.ssidcanary.rule.g.ssid=(bad"},
            vec{"alerts.ssidcanary.rule.g.ssid=(bad", "alerts.ssidcanary.rule.g.ssid=ok"}}) {
        const auto r = resolve(canary, l);
        CHECK_IN(r.set.rules.empty(), l[0]);
        CHECK_IN(r.messages == "Ignoring alerts.ssidcanary.rule g: the ssid isn't a valid regular expression within the regex limits (4096 bytes, groups nested 32 deep) (t.conf:1)\n",
                r.messages);
    }

    // One-line rules: the first value, the rest unchecked, nothing reported
    {
        const auto s = resolve(spoof, {"alerts.apspoof.rule=L:ssid=a,ssid=(,validmacs=02:00:00:00:00:01,validmacs=zz"});
        CHECK(s.set.rules.size() == 1 && s.set.rules[0].ssid == "a" && s.set.rules[0].validmacs.size() == 1);
        CHECK_IN(s.messages.empty(), s.messages);

        const auto c = resolve(canary, {"alerts.ssidcanary.rule=L:ssid=a,ssid=("});
        CHECK(c.set.rules.size() == 1 && c.set.rules[0].ssid == "a");
        CHECK_IN(c.messages.empty(), c.messages);
    }

    // Many groups: one message per root, no values, capped names and places
    vec many;

    for (int i = 0; i < 1000; i++) {
        many.push_back(fmt::format("alerts.apspoof.rule.g{}.ssid={}", i, marker));
        many.push_back(fmt::format("alerts.apspoof.rule.g{}.ssid={}2", i, marker));
        many.push_back(fmt::format("alerts.apspoof.rule.g{}.validmacs=02:00:00:00:00:01", i));
    }

    const auto m = resolve(spoof, many);
    CHECK(m.set.rules.size() == 1000 && m.set.errors.size() == 1);
    CHECK(!contains(m.messages, marker));
    CHECK_IN(contains(m.messages, "alerts.apspoof.rule groups set ssid or validmacs more than once, using the last: g0, "),
            m.messages);
    CHECK_IN(contains(m.messages, "and 990 more ("), m.messages);
    CHECK(m.messages.size() < 600);
}

// No message holds a value; many bad rules give one message per kind
static void test_messages() {
    const vec bad{
        "alerts.apspoof.rule=" + marker + " no colon",
        "alerts.apspoof.rule=Ok1:validmacs=" + marker,
        "alerts.apspoof.rule=Ok2:ssid=" + marker,
        "alerts.apspoof.rule=Ok3:ssid=" + marker + ",validmacs=" + marker,
        "alerts.apspoof.rule=Ok4:ssid=(" + marker + ",validmacs=02:00:00:00:00:01",
        "alerts.apspoof.rule=Corp Guest:ssid=" + marker,
        "alerts.apspoof.rule=Dup:ssid=" + marker + ",validmacs=02:00:00:00:00:01",
        "alerts.apspoof.rule=dup:ssid=" + marker + "2,validmacs=02:00:00:00:00:01",
        "alerts.apspoof.rule.g.ssid=(" + marker,
        "alerts.apspoof.rule.g.validmacs=02:00:00:00:00:01",
    };

    const auto r = resolve(spoof, bad);
    CHECK(!contains(r.messages, marker));
    CHECK(!contains(r.messages, "Corp Guest"));
    CHECK(contains(r.messages, "Ignoring alerts.apspoof.rule Ok1: no ssid (t.conf:2)"));
    CHECK(contains(r.messages, "Ignoring alerts.apspoof.rule Ok2, and 1 more: no validmacs (t.conf:3, t.conf:6)"));
    CHECK(contains(r.messages, "Ignoring alerts.apspoof.rule Ok3: validmacs holds a bad MAC address (t.conf:4)"));
    CHECK(contains(r.messages, "Ignoring alerts.apspoof.rule Ok4, g: the ssid isn't a valid regular expression within the regex limits (4096 bytes, groups nested 32 deep) (t.conf:5, t.conf:9)"));
    CHECK(contains(r.messages, "Ignoring alerts.apspoof.rule 1 rule: no ':' after the rule name (t.conf:1)"));
    CHECK(contains(r.messages, "Duplicate alerts.apspoof.rule for dup, using the last one of each (t.conf:7, t.conf:8)"));

    // 10,000 bad rules of each kind: one message per kind, 10 names and 10 places
    vec many;

    for (int i = 0; i < 10000; i++) {
        many.push_back(fmt::format("alerts.apspoof.rule=N{}:validmacs={}", i, marker));
        many.push_back(fmt::format("alerts.apspoof.rule=S{}:ssid=({},validmacs=02:00:00:00:00:01", i, marker));
        many.push_back(fmt::format("alerts.apspoof.rule=D:ssid={},validmacs=02:00:00:00:00:01", marker));
    }

    const auto m = resolve(spoof, many);
    CHECK(m.set.rules.size() == 1);
    CHECK(!contains(m.messages, marker));

    size_t count = 0;

    for (const auto& e : m.set.errors) {
        count++;
        CHECK_IN(e.size() < 600, e);
    }

    CHECK(count == 3);
    CHECK(contains(m.messages, "N9, and 9990 more: no ssid ("));
    CHECK(contains(m.messages, "and 9990 more)"));
    CHECK(contains(m.messages, "Duplicate alerts.apspoof.rule for D, using the last one of each ("));
}

// A pattern over the regex limits is left out at load, for both roots; one at them is kept
static void test_regex_limits() {
    const auto nested = [](size_t depth) {
        return std::string(depth, '(') + "a" + std::string(depth, ')');
    };

    const std::vector<std::pair<std::string, bool>> cases{
        {nested(kis_regex::max_nesting), true},
        {nested(kis_regex::max_nesting + 1), false},
        {std::string(kis_regex::max_pattern_len, 'a'), true},
        {std::string(kis_regex::max_pattern_len + 1, 'a'), false},
    };

    for (const auto& [p, kept] : cases) {
        for (const auto& root : {spoof, canary}) {
            const auto r = resolve(root, one_line(root, {"L1:ssid=" + p + ",validmacs=02:00:00:00:00:01"}));
            CHECK_IN(r.set.rules.size() == (kept ? 1u : 0u), root + " " + std::to_string(p.size()));
            CHECK_IN(kept || contains(r.messages, ": the ssid isn't a valid regular expression within the "
                        "regex limits (4096 bytes, groups nested 32 deep) (t.conf:1)"), root);
            if (kept && !r.set.rules.empty())
                CHECK_IN(r.set.rules[0].ssid == p, root);
        }
    }
}

static std::string default_conf() {
    std::string f{__FILE__};
    auto slash = f.rfind('/');
    return (slash == std::string::npos ? std::string{"."} : f.substr(0, slash)) + "/../../conf/kismet_alerts.conf";
}

int main(int argc, char *argv[]) {
#if !defined(HAVE_LIBPCRE1) && !defined(HAVE_LIBPCRE2)
    // Without PCRE no regex is checked or matched, and the regex cases can't hold
    (void) argc;
    (void) argv;
    printf("alert_config rules: not run, built without PCRE\n");
    return 0;
#endif

    const std::string path = argc > 1 ? argv[1] : default_conf();
    const auto file_spoof = shipped_file_lines(path, spoof);
    const auto file_canary = shipped_file_lines(path, canary);
    const auto shipped_spoof = shipped_lines(file_spoof, spoof);
    const auto shipped_canary = shipped_lines(file_canary, canary);

    CHECK(!kis_regex::pattern_valid("(") && kis_regex::pattern_valid("(?i:foobar)"));

    test_shipped_file(spoof, file_spoof, shipped_spoof);
    test_shipped_file(canary, file_canary, shipped_canary);

    test_old_vs_new(shipped_spoof, shipped_canary);
    test_group_equals_line(shipped_spoof, shipped_canary);
    test_latest_wins();
    test_left_out();
    test_repeated_options();
    test_messages();
    test_regex_limits();

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    printf("alert_config rules: all tests passed (%zu + %zu shipped rules)\n", shipped_spoof.size(), shipped_canary.size());
    return 0;
}
