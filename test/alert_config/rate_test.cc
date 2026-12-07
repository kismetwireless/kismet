/* Alert rates (alert_config): the parsers against master's alertracker parsers on a corpus and
 * seeded random lines, every shipped rate read as a group, and the rules between one-line rates
 * and groups: the latest definition of an alert wins, a group fills what it leaves out from the
 * latest one-line rate or the defaults; a group line that can't be read, a valued root that isn't
 * an alert name, a value that doesn't parse and a burst unit longer than the limit's are all
 * fatal; and no message holds a value.
 *
 *   tools/unit.sh <tree> test/alert_config/rate_test.cc alert_config.cc config_definition.cc util.cc
 *   make test/alert_config/rate_test && test/alert_config/rate_test [kismet_alerts.conf]
 */

#include "config.h"

#include <algorithm>
#include <climits>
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
#include "rate_oracle.h"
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
                std::string{in}.size() > 120 ? "(long)" : std::string{in}.c_str()); \
        failures++; \
    } \
} while (0)

using vec = std::vector<std::string>;

static constexpr size_t line_len = 8192;
static const std::string root{"alerts.rate"};

// In every value of the message tests; no alert name, label, option name or file holds a '@'
static const std::string marker{"v@lue"};

static bool contains(const std::string& s, const std::string& what) {
    return s.find(what) != std::string::npos;
}

static bool same_rate(const alert_rate& a, const alert_rate& b) {
    return a.unit == b.unit && a.count == b.count;
}

static bool same_line(const alert_rate_line& a, const alert_rate_line& b) {
    return a.name == b.name && same_rate(a.limit, b.limit) && same_rate(a.burst, b.burst);
}

// A config line, at a load position (its seq and line number)
struct at {
    std::string line;
    uint64_t seq;
};

// Config lines as the parser stores them (key lowercased; a bare line's value is its label as
// written), in the file t.conf
static std::vector<config_definition_entry> parse(const std::vector<at>& in_lines) {
    std::vector<config_definition_entry> r;

    for (const auto& [l, seq] : in_lines) {
        config_definition_entry e;
        const auto eq = l.find('=');

        if (eq == std::string::npos) {
            e.key = str_lower(l);
            e.value = l.substr(std::min(l.size(), root.size() + 1));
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

static const config_group_root& rate_row() {
    static const auto i = config_group_root_index(root);

    if (!i) {
        fprintf(stderr, "FAIL alerts.rate isn't a group root\n");
        exit(1);
    }

    return config_group_roots[*i];
}

struct resolved {
    alert_rate_set set;
    // The assembler's own messages, then the resolver's
    std::string messages;
    // What stops Kismet: the assembler's fatal messages, else the resolver's (the tracker
    // resolves nothing after an assembler one)
    std::string fatal;
};

static resolved resolve_at(const std::vector<at>& in_lines) {
    auto defs = assemble_config_definitions(root, parse(in_lines), line_len, rate_row());
    resolved r;

    for (const auto& e : defs.errors)
        r.messages += e + "\n";

    if (!defs.fatal.empty()) {
        for (const auto& e : defs.fatal)
            r.fatal += e + "\n";
        r.messages += r.fatal;
        return r;
    }

    r.set = resolve_alert_rates(defs.definitions);

    for (const auto& e : r.set.errors)
        r.messages += e + "\n";
    r.fatal = r.set.fatal;
    r.messages += r.set.fatal;

    return r;
}

static resolved resolve(const vec& in_lines) {
    return resolve_at(in_order(in_lines));
}

static const alert_rate_config *find(const alert_rate_set& in_set, const std::string& in_name) {
    for (const auto& r : in_set.rates) {
        if (r.rate.name == in_name)
            return &r;
    }

    return nullptr;
}

static alert_rate_line line_of(const std::string& in_line) {
    alert_rate_line r;
    CHECK_IN(parse_alert_rate_line(in_line, r) == alert_rate_line_error::none, in_line);
    return r;
}

// The rate in_name resolved to equals in_line read alone
static bool resolves_to(const resolved& in_r, const std::string& in_name, const std::string& in_line) {
    const auto f = find(in_r.set, in_name);
    return f != nullptr && same_line(f->rate, line_of(in_line));
}

// A digit run too long for an int: master's sscanf read it with undefined behavior
static bool overflows(const std::string& in_text) {
    size_t run = 0;

    for (const auto c : in_text) {
        run = (c >= '0' && c <= '9') ? run + 1 : 0;
        if (run >= 10)
            return true;
    }

    return false;
}

// The old and new rate parsers agree on in_text (fed lowercased to the old one, as its callers did)
static void check_rate_text(const std::string& in_text) {
    const auto n = parse_alert_rate(in_text);

    alert_rate o;
    const bool old_ok = rate_oracle::parse_rate_unit(str_lower(in_text), &o.unit, &o.count) == 1;

    if (overflows(in_text)) {
        // Rejected past INT_MAX; in range, still the same value
        if (n)
            CHECK_IN(n->count <= INT_MAX, in_text);
        return;
    }

    CHECK_IN(old_ok == n.has_value(), in_text);

    if (old_ok && n)
        CHECK_IN(same_rate(o, *n), in_text);
}

static void check_line_text(const std::string& in_line) {
    alert_rate_line n;
    const auto e = parse_alert_rate_line(in_line, n);

    alert_rate_line o;
    const bool old_ok = rate_oracle::parse_line(in_line, o);

    if (overflows(in_line))
        return;

    CHECK_IN(old_ok == (e == alert_rate_line_error::none), in_line);

    if (old_ok && e == alert_rate_line_error::none)
        CHECK_IN(same_line(o, n), in_line);
}

// The active alerts.rate lines of a conf file, one-line and grouped, as written
static vec shipped_file_lines(const std::string& in_path) {
    std::ifstream f(in_path);
    vec r;
    std::string l;

    while (std::getline(f, l)) {
        if (l.compare(0, root.size() + 1, root + "=") == 0 || l.compare(0, root.size() + 1, root + ".") == 0)
            r.push_back(l);
    }

    return r;
}

// The shipped rates as NAME,limit,burst: one-line values as written, and each group rebuilt from
// its limit and burst, named by its root line's value or else its label
static vec shipped_lines(const vec& in_file_lines) {
    vec r;
    vec labels;
    std::map<std::string, std::map<std::string, std::string>> groups;

    for (const auto& l : in_file_lines) {
        if (l.compare(0, root.size() + 1, root + "=") == 0) {
            r.push_back(l.substr(root.size() + 1));
            continue;
        }

        const auto eq = l.find('=');
        const auto key = str_lower(l.substr(root.size() + 1, eq == std::string::npos ? std::string::npos : eq - root.size() - 1));
        const auto value = eq == std::string::npos ? std::string{} : l.substr(eq + 1);
        const auto dot = key.find('.');
        const auto label = key.substr(0, dot);
        const auto field = dot == std::string::npos ? std::string{"name"} : key.substr(dot + 1);

        if (groups.find(label) == groups.end())
            labels.push_back(label);

        CHECK_IN(groups[label].find(field) == groups[label].end(), l);
        groups[label][field] = value;
    }

    for (const auto& label : labels) {
        auto& g = groups[label];
        CHECK_IN(g.find("limit") != g.end() && g.find("burst") != g.end(), label);

        const auto name = g.find("name") != g.end() ? g["name"] : str_upper(label);
        r.push_back(name + "," + g["limit"] + "," + g["burst"]);
    }

    return r;
}

// The shipped file's own lines resolve with no message to one rate per alert, each the rate its
// rebuilt one-line form reads as
static void test_shipped_file(const vec& in_file_lines, const vec& in_shipped) {
    const auto r = resolve(in_file_lines);

    CHECK(r.messages.empty());
    CHECK(r.set.rates.size() >= 60);
    CHECK(r.set.rates.size() == in_shipped.size());

    for (const auto& l : in_shipped) {
        const auto f = str_tokenize(l, ",");
        CHECK_IN(!f.empty() && resolves_to(r, str_upper(f[0]), l), l);
    }
}

static void test_parsers(const vec& in_shipped) {
    const vec rates{
        "10", "10/", "/min", "10/min/x", " 10/min", "+10", "-1", "-0", "10x/min", "0x10", "010", "", " ", "+",
        "-", "\t7/sec", "1 /sec", "1/ sec", "1/sec ", "5/Sec", "5/SECOND", "5/MiN", "5/minute", "5/hr", "5/HOUR",
        "5/Day", "5/days", "5/s", "5/m", "5/h", "5/d", "0/min", "0", "2147483647", "2147483647/day", "-2147483648",
        "2147483648", "4294967306", "4294967306/sec", "99999999999999999999", "-99999999999999999999", "1e3",
        "1.5/min", "//", "/", "1//min", "\xc3\xa9/min", "1/\xc3\xa9", "1/sec\xff",
    };

    for (const auto& r : rates)
        check_rate_text(r);

    // Past INT_MAX: rejected, where master's sscanf was undefined (glibc wrapped 4294967306 to 10)
    for (const auto r : {"2147483648", "4294967306", "4294967306/sec", "99999999999999999999", "-99999999999999999999"})
        CHECK_IN(!parse_alert_rate(r), r);

    CHECK(parse_alert_rate("2147483647").has_value() && parse_alert_rate("2147483647")->count == 2147483647);

    // The quirks kept: a trailing '/' is per minute, trailing text after the number is ignored
    CHECK(parse_alert_rate("10/").has_value() && parse_alert_rate("10/")->unit == sat_minute);
    CHECK(parse_alert_rate("10x/min").has_value() && parse_alert_rate("10x/min")->count == 10);
    CHECK(!parse_alert_rate("/min") && !parse_alert_rate("10/min/x") && !parse_alert_rate(""));

    const vec lines{
        "A,1,2", "A,1,2,", "A,1/min,", ",,", ",,,", "A,1", "A,1,2,3", "", "a,10/MIN,1/Sec", " a , 10/min , 1/sec",
        "A,,1", "A,1,", ",1,1", "A,-1,1", "A,1,-1", "A,1,1/fortnight", "A,1/fortnight,1", "my.alert,1/hr,1/min",
        "\xc3\xa9t\xc3\xa9,1,1", "A,4294967306,1", "A,1,2147483648", "A;1;2",
    };

    for (const auto& l : lines)
        check_line_text(l);

    CHECK(in_shipped.size() >= 60);

    for (const auto& l : in_shipped)
        check_line_text(l);

    // Seeded random text from the characters the grammar uses
    std::mt19937 rng(279);
    const std::string alphabet{"0123456789//,,-+ xXsecSECminhrdayAPm.\t"};
    std::uniform_int_distribution<size_t> len(0, 24);
    std::uniform_int_distribution<size_t> pick(0, alphabet.size() - 1);

    for (int i = 0; i < 200000; i++) {
        std::string t;
        const auto n = len(rng);

        for (size_t j = 0; j < n; j++)
            t += alphabet[pick(rng)];

        check_rate_text(t);
        check_line_text(t);
    }

    // The defaults an alert with no rate gets are what their text reads as
    const auto dl = parse_alert_rate(std::string{alert_default_limit_text});
    const auto db = parse_alert_rate(std::string{alert_default_burst_text});
    CHECK(dl && same_rate(*dl, alert_default_limit) && dl->count == 10 && dl->unit == sat_minute);
    CHECK(db && same_rate(*db, alert_default_burst) && db->count == 1 && db->unit == sat_second);

    CHECK(alert_time_unit_conv[sat_second] == 1 && alert_time_unit_conv[sat_minute] == 60 &&
            alert_time_unit_conv[sat_hour] == 3600 && alert_time_unit_conv[sat_day] == 86400);
}

// The alerts.rate row: groups need no root line, add no name=, set only limit and burst, and a
// group line that can't be read is fatal
static void test_row() {
    const auto& r = rate_row();
    CHECK(r.name == root);
    CHECK(!r.label_names);
    CHECK(r.implicit_root);
    CHECK(r.reject_fatal);
    CHECK(r.allows_option("limit") && r.allows_option("burst"));
    CHECK(!r.allows_option("limt") && !r.allows_option("name") && !r.allows_option("throttle"));
}

// Every shipped rate, written as a group, resolves to the same rate, and so does the whole file
static void test_group_equals_line(const vec& in_shipped) {
    vec one_line;
    vec grouped;
    vec grouped_mixed_case;

    for (const auto& l : in_shipped) {
        const auto f = str_tokenize(l, ",");
        CHECK_IN(f.size() == 3, l);

        if (f.size() != 3)
            continue;

        const auto label = str_lower(f[0]);
        const auto single = resolve({"alerts.rate=" + l});
        const auto group = resolve({"alerts.rate." + label + ".limit=" + f[1], "alerts.rate." + label + ".burst=" + f[2]});

        CHECK_IN(single.messages.empty() && group.messages.empty(), l);
        CHECK_IN(single.set.rates.size() == 1 && group.set.rates.size() == 1, l);
        CHECK_IN(resolves_to(group, f[0], l), l);
        CHECK_IN(resolves_to(single, f[0], l), l);

        one_line.push_back("alerts.rate=" + l);
        grouped.push_back("alerts.rate." + label + ".burst=" + f[2]);
        grouped.push_back("alerts.rate." + label + ".limit=" + f[1]);

        // The label in any case names the same alert
        auto mixed = label;
        if (!mixed.empty())
            mixed[0] = static_cast<char>(mixed[0] - 'a' + 'A');
        grouped_mixed_case.push_back("Alerts.Rate." + mixed + ".LIMIT=" + f[1]);
        grouped_mixed_case.push_back("alerts.rate." + label + ".burst=" + f[2]);
    }

    const auto a = resolve(one_line);
    const auto b = resolve(grouped);
    const auto c = resolve(grouped_mixed_case);

    CHECK(a.messages.empty() && b.messages.empty() && c.messages.empty());
    CHECK(a.set.rates.size() == in_shipped.size());
    CHECK(b.set.rates.size() == a.set.rates.size() && c.set.rates.size() == a.set.rates.size());

    for (const auto& r : a.set.rates) {
        const auto rb = find(b.set, r.rate.name);
        const auto rc = find(c.set, r.rate.name);
        CHECK_IN(rb != nullptr && same_line(rb->rate, r.rate), r.rate.name);
        CHECK_IN(rc != nullptr && same_line(rc->rate, r.rate), r.rate.name);
    }

    // The old first-wins reader agrees with the one-line set
    std::map<std::string, alert_rate_line> old;
    CHECK(rate_oracle::read_rates(in_shipped, old));
    CHECK(old.size() == a.set.rates.size());

    for (const auto& r : a.set.rates) {
        const auto o = old.find(r.rate.name);
        CHECK_IN(o != old.end() && same_line(o->second, r.rate), r.rate.name);
    }
}

// Q2: the definition of an alert with the latest line wins, whichever form either is.  Q3: a
// winning group takes what it leaves out from the latest one-line rate, else the default.
static void test_latest_wins() {
    const auto base = "alerts.rate=APSPOOF,5/hr,3/min";

    // A group after the one-line rate (the site file case), filling burst from it
    {
        const auto r = resolve({base, "alerts.rate=OTHER,7/min,1/sec", "alerts.rate.apspoof.limit=20/min"});
        CHECK(r.messages.empty());
        CHECK(r.set.rates.size() == 2);
        CHECK(resolves_to(r, "APSPOOF", "APSPOOF,20/min,3/min"));
        CHECK(resolves_to(r, "OTHER", "OTHER,7/min,1/sec"));

        // Both off from a group
        const auto off = resolve({base, "alerts.rate.apspoof.burst=0/sec", "alerts.rate.apspoof.limit=0/min"});
        CHECK(resolves_to(off, "APSPOOF", "APSPOOF,0/min,0/sec"));
    }

    // A one-line rate after a group wins whole
    {
        const auto r = resolve({"alerts.rate.apspoof.limit=20/min", base});
        CHECK(r.messages.empty());
        CHECK(r.set.rates.size() == 1 && resolves_to(r, "APSPOOF", "APSPOOF,5/hr,3/min"));
    }

    // A group whose root comes first but whose latest line comes after the one-line rate wins,
    // and fills from that one-line rate even though it's after the group's root
    {
        const auto r = resolve({"alerts.rate.apspoof", base, "alerts.rate.apspoof.burst=2/sec"});
        CHECK(r.messages.empty());
        CHECK(resolves_to(r, "APSPOOF", "APSPOOF,5/hr,2/sec"));
        CHECK(r.set.rates.size() == 1 && r.set.rates[0].line == 1);
    }

    // The fill comes from the latest one-line rate, by its own line; repeated one-line rates are
    // reported once
    {
        const auto r = resolve({"alerts.rate=APSPOOF,1/min,1/sec", "alerts.rate=APSPOOF,2/hr,2/min",
                "alerts.rate.apspoof.limit=9/day"});
        CHECK(resolves_to(r, "APSPOOF", "APSPOOF,9/day,2/min"));
        CHECK(r.set.errors.size() == 1 && contains(r.messages, "Duplicate alerts.rate for APSPOOF, using the last one"));
        CHECK(contains(r.messages, "t.conf:1, t.conf:2, t.conf:3"));
    }

    // Load order is by seq, not by the order lines are handed over (an override file's group
    // read before the base file's line in the vector)
    {
        const auto r = resolve_at({{"alerts.rate.apspoof.limit=20/min", 900}, {base, 10}});
        CHECK(resolves_to(r, "APSPOOF", "APSPOOF,20/min,3/min"));
    }

    // No one-line rate: the defaults fill, for any name, the code-defined ones included
    {
        const auto r = resolve({"alerts.rate.apspoof.limit=20/min", "alerts.rate.rootuser.burst=5/sec",
                "alerts.rate.sourceerror"});
        CHECK(r.messages.empty());
        CHECK(resolves_to(r, "APSPOOF", "APSPOOF,20/min,1/sec"));
        CHECK(resolves_to(r, "ROOTUSER", "ROOTUSER,10/min,5/sec"));
        CHECK(resolves_to(r, "SOURCEERROR", "SOURCEERROR,10/min,1/sec"));

        // In load order of the winners
        CHECK(r.set.rates.size() == 3 && r.set.rates[0].rate.name == "APSPOOF" && r.set.rates[2].rate.name == "SOURCEERROR");
    }

    // One-line += after the shipped line now wins (it lost to the first before)
    {
        const auto r = resolve({base, "alerts.rate=APSPOOF,20/min,2/sec"});
        CHECK(resolves_to(r, "APSPOOF", "APSPOOF,20/min,2/sec"));
        CHECK(r.set.errors.size() == 1 && contains(r.messages, "Duplicate alerts.rate for APSPOOF"));
    }

    // Names are compared uppercased, as the one-line reader always did
    {
        const auto r = resolve({"alerts.rate=apspoof,1/min,1/sec", "alerts.rate.ApSpoof.burst=4/sec"});
        CHECK(r.messages.empty());
        CHECK(r.set.rates.size() == 1 && resolves_to(r, "APSPOOF", "APSPOOF,1/min,4/sec"));
    }

    // Two groups naming one alert (valued roots): the later wins, reported once, no value shown
    {
        const auto r = resolve({"alerts.rate=APSPOOF,7/hr,7/min", "alerts.rate.a=APSPOOF", "alerts.rate.a.limit=1/min",
                "alerts.rate.b=apspoof", "alerts.rate.b.burst=3/sec"});
        CHECK(resolves_to(r, "APSPOOF", "APSPOOF,7/hr,3/sec"));
        CHECK(r.set.errors.size() == 1 && contains(r.messages, "Duplicate alerts.rate for APSPOOF"));
    }

    // Labels differing in case are one group, so nothing is repeated
    {
        const auto r = resolve({"alerts.rate.ApSpoof.limit=1/min", "alerts.rate.APSPOOF.burst=2/sec"});
        CHECK(r.messages.empty());
        CHECK(resolves_to(r, "APSPOOF", "APSPOOF,1/min,2/sec"));
    }

    // Set at run time (no load position): the later one wins a tie
    {
        auto entries = parse({{"alerts.rate=APSPOOF,1/min,1/sec", 0}, {"alerts.rate=APSPOOF,2/min,2/sec", 0}});
        auto defs = assemble_config_definitions(root, entries, line_len, rate_row());
        const auto s = resolve_alert_rates(defs.definitions);
        CHECK(s.rates.size() == 1 && same_line(s.rates[0].rate, line_of("APSPOOF,2/min,2/sec")));
    }
}

// Names that can't be a label, and labels that become names
static void test_names() {
    // A valued root names an alert a label can't (one starting with a digit)
    const auto r = resolve({"alerts.rate.my_alert=1ALERT", "alerts.rate.my_alert.limit=3/min", "alerts.rate=1X,1,1",
            "alerts.rate.one=1x", "alerts.rate.one.burst=0/sec", "alerts.rate.dash=a-b_C9"});
    CHECK(r.messages.empty() && r.fatal.empty());
    CHECK(resolves_to(r, "1ALERT", "1ALERT,3/min,1/sec"));
    CHECK(resolves_to(r, "1X", "1X,1,0/sec"));
    CHECK(resolves_to(r, "A-B_C9", "A-B_C9,10/min,1/sec"));

    // A label is the alert name as written, then uppercased
    const auto h = resolve({"alerts.rate.ApSpoof.limit=3/min"});
    CHECK(h.set.rates.size() == 1 && h.set.rates[0].rate.name == "APSPOOF");

    // A one-line name is read as it always was, any bytes but ','
    const std::string odd{"\xc3\xa9t\xc3\xa9"};
    const auto n = resolve({"alerts.rate=" + odd + ",2/min,2/sec", "alerts.rate=MY.ALERT,1/min,1/sec"});
    alert_rate_line one;
    CHECK(parse_alert_rate_line(odd + ",2/min,2/sec", one) == alert_rate_line_error::none);
    CHECK(n.fatal.empty() && n.set.rates.size() == 2 && n.set.rates[0].rate.name == one.name);
    CHECK(resolves_to(n, "MY.ALERT", "MY.ALERT,1/min,1/sec"));

    // A valued root whose value isn't an alert name, 1-64 of A-Z, a-z, 0-9, _ and -, is fatal
    // (alerts.rate.apspoof=0/min used to make an alert named 0/MIN); the value is never shown
    const vec bad_names{"0/min", "A,B", "MY.ALERT", "a b", odd, std::string(65, 'A'), "AP\x1b[31mX", "A\tB",
        "v@lue"};

    for (const auto& b : bad_names) {
        const auto f = resolve({"alerts.rate=A,4/min,4/sec", "alerts.rate.x=" + b, "alerts.rate.x.limit=1/min"});
        CHECK_IN(contains(f.fatal, "Invalid alerts.rate.x (t.conf:2): its value isn't an alert name, 1-64 of A-Z, "
                    "a-z, 0-9, _ and -"), b + " -> " + f.fatal);
        CHECK_IN(f.set.rates.empty(), b);
        CHECK_IN(!contains(f.messages, b) && !contains(f.messages, "\x1b") && !contains(f.messages, "@"), b);
    }

    // The longest name a label can't hold is still one
    const auto longest = resolve({"alerts.rate.x=" + std::string(64, 'A')});
    CHECK(longest.fatal.empty() && longest.set.rates.size() == 1);

    // The code review's cases: the valued root alone, and a ',' header with a bad value after it
    {
        const auto v = resolve({"alerts.rate=APSPOOF,10/min,1/sec", "alerts.rate.apspoof=0/min"});
        CHECK(contains(v.fatal, "Invalid alerts.rate.apspoof (t.conf:2): its value isn't an alert name"));
        CHECK(v.set.rates.empty() && !contains(v.messages, "0/min") && !contains(v.messages, "0/MIN"));

        const auto c = resolve({"alerts.rate.foo=FOO,BAR", "alerts.rate.foo.limit=garbage"});
        CHECK(contains(c.fatal, "Invalid alerts.rate.foo (t.conf:1): its value isn't an alert name"));
        CHECK(!contains(c.messages, "BAR") && !contains(c.messages, "garbage"));
    }

    // ':' and an empty value are the assembler's header rule, fatal for alerts.rate
    for (const auto& b : vec{"A:B", "", "\"\""}) {
        const auto f = resolve({"alerts.rate=A,4/min,4/sec", "alerts.rate.x=" + b, "alerts.rate.x.limit=1/min"});
        CHECK_IN(contains(f.fatal, "Invalid config group alerts.rate.x: the value of alerts.rate.x is empty or holds "
                    "a ':' (t.conf:2)"), b + " -> " + f.fatal);
        CHECK_IN(f.set.rates.empty(), b);
    }
}

// A burst time unit longer than the limit's is fatal at load, for one-line rates and groups alike
// (register_alert refused the alert later, so it never fired); every definition is checked, used
// or not, a group with the values it takes from the one-line rate or the defaults
static void test_units() {
    // Equal units, and a shorter burst, are fine
    for (const auto& l : vec{"A,5/min,1/min", "A,5/day,1/day", "A,5,1", "A,1/sec,1/sec", "A,1/hr,1/sec", "A,0/min,0/sec"}) {
        const auto r = resolve({"alerts.rate=" + l});
        CHECK_IN(r.fatal.empty() && resolves_to(r, "A", l), l);
    }

    const std::vector<std::pair<vec, std::string>> fatal{
        {{"alerts.rate=FOO,5/min,1/hr"}, "Invalid alerts.rate for FOO (t.conf:1): the burst time unit is longer than "
            "the limit time unit"},
        {{"alerts.rate=foo,5/sec,1"}, "Invalid alerts.rate for FOO (t.conf:1): the burst time unit"},
        // A name a message can't show: the line only
        {{"alerts.rate=MY.ALERT,1/sec,1/min"}, "Invalid alerts.rate at t.conf:1: the burst time unit"},
        // Replaced by a later line, still checked
        {{"alerts.rate=FOO,1/sec,1/min", "alerts.rate=FOO,1/min,1/sec"}, "Invalid alerts.rate for FOO (t.conf:1)"},
        // The code review's case: the shipped CHANCHANGE line and a site group's burst
        {{"alerts.rate=CHANCHANGE,5/min,1/sec", "alerts.rate.chanchange.burst=1/hr"},
            "Invalid alerts.rate.chanchange (t.conf:2): the burst time unit is longer than the limit time unit"},
        // A group's limit against the burst it takes from the one-line rate, or the default
        {{"alerts.rate=FOO,5/min,1/min", "alerts.rate.foo.limit=1/sec"}, "Invalid alerts.rate.foo (t.conf:2)"},
        {{"alerts.rate.foo.burst=1/hr"}, "Invalid alerts.rate.foo (t.conf:1): the burst time unit"},
        // Both set in the group
        {{"alerts.rate.foo.limit=1/hr", "alerts.rate.foo.burst=1/day"}, "Invalid alerts.rate.foo (t.conf:1)"},
        // A group that loses to a later one-line rate, still checked
        {{"alerts.rate.foo.burst=1/hr", "alerts.rate=FOO,1/min,1/sec"}, "Invalid alerts.rate.foo (t.conf:1)"},
        // A valued root names its alert
        {{"alerts.rate.x=FOO", "alerts.rate.x.burst=1/day"}, "Invalid alerts.rate.x for FOO (t.conf:1): the burst "
            "time unit"},
        // The first in load order is reported
        {{"alerts.rate.a.burst=1/day", "alerts.rate=B,1/sec,1/min"}, "Invalid alerts.rate.a (t.conf:1)"},
        {{"alerts.rate=B,1/sec,1/min", "alerts.rate.a.burst=1/day"}, "Invalid alerts.rate for B (t.conf:1)"},
    };

    for (const auto& [lines, msg] : fatal) {
        const auto r = resolve(lines);
        CHECK_IN(contains(r.fatal, msg), lines.back() + " -> " + r.fatal);
        CHECK_IN(r.set.rates.empty(), lines.back());
        CHECK_IN(!contains(r.fatal, "/hr") && !contains(r.fatal, "/day") && !contains(r.fatal, "/sec"), r.fatal);
    }

    // A group that fills its limit from a one-line rate with a longer unit is fine
    {
        const auto r = resolve({"alerts.rate=CHANCHANGE,5/day,1/sec", "alerts.rate.chanchange.burst=1/hr"});
        CHECK(r.fatal.empty() && resolves_to(r, "CHANCHANGE", "CHANCHANGE,5/day,1/hr"));
    }

    // Every shipped rate passes, so the shipped file starts (also test_group_equals_line)
    static_assert(alert_rate_units_valid(alert_default_limit, alert_default_burst));
    CHECK(alert_rate_units_valid({sat_minute, 1}, {sat_minute, 1}) && !alert_rate_units_valid({sat_second, 1}, {sat_minute, 1}));
}

// Every error is fatal, as a bad one-line rate always was: a group line the assembler can't read,
// and a value that doesn't parse, in either form
static void test_errors() {
    const auto base = "alerts.rate=APSPOOF,5/hr,3/min";

    // Group lines the assembler can't read, the code review's two first; the message names the
    // line, never the value
    const std::vector<std::pair<vec, std::string>> rejected{
        {{base, "alerts.rate.deauthflood.limt=0/min"}, "Invalid config group alerts.rate.deauthflood: an option name "
            "isn't one of burst, limit (t.conf:2)"},
        {{base, "alerts.rate.1foo.limit=0/min"}, "Invalid config lines under alerts.rate. whose label isn't 1-64 of "
            "a-z, 0-9, _ and -, starting with a letter or _ (t.conf:2)"},
        {{base, "alerts.rate.apspoof.limit=", "alerts.rate.apspoof.burst=1/sec"}, "Invalid config group "
            "alerts.rate.apspoof: an option value is empty (t.conf:2)"},
        {{base, "alerts.rate.apspoof.limit=\"\""}, "an option value is empty (t.conf:2)"},
        {{base, "alerts.rate.apspoof.Name=x"}, "an option name isn't one of burst, limit (t.conf:2)"},
        {{base, "alerts.rate.a.b.c=1"}, "Invalid config group alerts.rate.a: an option name isn't one level"},
        {{base, "alerts.rate.apspoof.limit=" + std::string(9000, '1')}, "Invalid config group alerts.rate.apspoof: it "
            "is longer than"},
        // The group would have won (it's later); it never does
        {{base, "alerts.rate.apspoof.limit=1/min", "alerts.rate.apspoof.x=1"}, "Invalid config group alerts.rate.apspoof"},
    };

    for (const auto& [lines, msg] : rejected) {
        const auto r = resolve(lines);
        CHECK_IN(contains(r.fatal, msg), lines[1] + " -> " + r.fatal);
        CHECK_IN(r.set.rates.empty(), lines[1]);
        CHECK_IN(!contains(r.fatal, "0/min") && !contains(r.fatal, "111"), lines[1]);
    }

    // Every problem is listed, in one message per group, and every bad label line
    {
        const auto r = resolve({base, "alerts.rate.9x.limit=1/min", "alerts.rate.a.b.c=1", "alerts.rate.b.limt=1",
                "alerts.rate.-y.burst=1"});
        CHECK(contains(r.fatal, "whose label isn't") && contains(r.fatal, "(t.conf:2, t.conf:5)"));
        CHECK(contains(r.fatal, "Invalid config group alerts.rate.a:") && contains(r.fatal, "Invalid config group alerts.rate.b:"));
        CHECK(r.messages == r.fatal);
    }

    // An option set twice: the last, reported once
    {
        const auto r = resolve({"alerts.rate.apspoof.limit=1/min", "alerts.rate.apspoof.limit=9/min"});
        CHECK(r.fatal.empty());
        CHECK(resolves_to(r, "APSPOOF", "APSPOOF,9/min,1/sec"));
        CHECK(contains(r.messages, "alerts.rate group sets limit or burst more than once, using the last: apspoof (t.conf:1)"));

        const auto three = resolve({"alerts.rate.apspoof.limit=1/min", "alerts.rate.apspoof.burst=2/sec",
                "alerts.rate.apspoof.limit=2/min", "alerts.rate.apspoof.burst=0", "alerts.rate.apspoof.limit=3/hr"});
        CHECK(three.set.fatal.empty());
        CHECK(resolves_to(three, "APSPOOF", "APSPOOF,3/hr,0"));
    }

    // Every repeated value is checked, the replaced ones too
    const std::vector<std::pair<vec, std::string>> repeated{
        {{"alerts.rate.apspoof.limit=1/min", "alerts.rate.apspoof.limit=bogus"}, "the limit isn't N or N/unit"},
        {{"alerts.rate.apspoof.limit=bogus", "alerts.rate.apspoof.limit=1/min"}, "the limit isn't N or N/unit"},
        {{"alerts.rate.apspoof.burst=1/sec", "alerts.rate.apspoof.burst=1/fortnight"}, "the burst isn't N or N/unit"},
        {{"alerts.rate.apspoof.limit=1/min", "alerts.rate.apspoof.limit=1,2"}, "the limit holds a ','"},
        {{"alerts.rate.apspoof.limit=1,2", "alerts.rate.apspoof.limit=1/min"}, "the limit holds a ','"},
    };

    for (const auto& [lines, msg] : repeated) {
        const auto r = resolve(lines);
        CHECK_IN(contains(r.set.fatal, "Invalid alerts.rate.apspoof (t.conf:1): " + msg), lines[1] + " -> " + r.set.fatal);
        CHECK_IN(r.set.rates.empty(), lines[1]);
    }

    // Values that don't parse are fatal in a group as on one line, used or not
    const std::vector<std::pair<vec, std::string>> fatal{
        {{"alerts.rate.apspoof.limit=fast"}, "Invalid alerts.rate.apspoof (t.conf:1): the limit isn't N or N/unit"},
        {{"alerts.rate.apspoof.burst=1/fortnight"}, "Invalid alerts.rate.apspoof (t.conf:1): the burst isn't N or N/unit"},
        {{"alerts.rate.apspoof.limit=1,2"}, "Invalid alerts.rate.apspoof (t.conf:1): the limit holds a ','"},
        {{"alerts.rate.apspoof.limit=\"1,2\""}, "the limit holds a ','"},
        {{"alerts.rate.apspoof.limit=fast", "alerts.rate=APSPOOF,1,1"}, "Invalid alerts.rate.apspoof (t.conf:1)"},
        {{"alerts.rate=A,1,2,3"}, "Invalid alerts.rate at t.conf:1: expected NAME,limit,burst"},
        {{"alerts.rate=A,1"}, "expected NAME,limit,burst"},
        {{"alerts.rate=APSPOOF,fast,1"}, "Invalid alerts.rate for APSPOOF (t.conf:1): the limit isn't"},
        {{"alerts.rate=APSPOOF,1,-1"}, "Invalid alerts.rate for APSPOOF (t.conf:1): the burst isn't"},
        {{"alerts.rate=MY.ALERT,x,1"}, "Invalid alerts.rate at t.conf:1: the limit isn't"},
        {{"alerts.rate=A,4294967306,1"}, "the limit isn't"},
        // The first in load order is the one reported
        {{"alerts.rate=B,1,1", "alerts.rate.a.limit=bad", "alerts.rate=C,bad,1"}, "Invalid alerts.rate.a (t.conf:2)"},
    };

    for (const auto& [lines, msg] : fatal) {
        const auto r = resolve(lines);
        CHECK_IN(!r.set.fatal.empty(), lines[0]);
        CHECK_IN(contains(r.set.fatal, msg), lines[0] + " -> " + r.set.fatal);
        CHECK_IN(r.set.rates.empty(), lines[0]);
    }
}

// No message holds a value, and many bad lines make a few short messages
static void test_messages() {
    const std::vector<vec> cases{
        {"alerts.rate.apspoof.limit=" + marker},
        {"alerts.rate.apspoof.burst=1," + marker},
        {"alerts.rate=" + marker},
        {"alerts.rate=A," + marker + ",1"},
        {"alerts.rate=A,1," + marker},
        {"alerts.rate=A,1,1," + marker},
        {"alerts.rate.x=A," + marker, "alerts.rate.x.limit=1"},
        {"alerts.rate.x=A:" + marker},
        {"alerts.rate.apspoof.limit=1", "alerts.rate.apspoof.limit=" + marker},
        {"alerts.rate=A,1/min,1/sec", "alerts.rate=A,1/min,1/" + marker},
        {"alerts.rate.apspoof.limt=" + marker},
        {"alerts.rate.apspoof.limit=" + std::string(9000, 'x') + marker},
    };

    for (const auto& c : cases) {
        const auto r = resolve(c);
        CHECK_IN(!r.messages.empty(), c.back());
        CHECK_IN(!contains(r.messages, marker) && !contains(r.messages, "@"), c.back() + " -> " + r.messages);
    }

    // 10,000 repeated one-line rates and 1,000 groups setting limit twice: one short message each
    vec lines;

    for (int i = 0; i < 10000; i++) {
        lines.push_back(fmt::format("alerts.rate=A{},1/min,1/sec", i));
        lines.push_back(fmt::format("alerts.rate=A{},2/min,1/sec", i));
    }

    for (int i = 0; i < 1000; i++) {
        lines.push_back(fmt::format("alerts.rate.g{}.limit=1", i));
        lines.push_back(fmt::format("alerts.rate.g{}.limit=2", i));
    }

    const auto r = resolve(lines);
    CHECK(r.fatal.empty());
    CHECK(r.set.errors.size() == 2);

    for (const auto& e : r.set.errors) {
        CHECK_IN(e.size() < 1000, e.substr(0, 100));
        CHECK_IN(contains(e, "more"), e.substr(0, 100));
    }

    CHECK(contains(r.messages, "Duplicate alerts.rate for A0, A1"));
    CHECK(contains(r.messages, "and 9990 more"));
    CHECK(contains(r.messages, "and 990 more"));

    // 10,000 bad label lines and 10,000 rejected groups: fatal, one short message for the labels,
    // one for the cap, and one for each group under it
    {
        vec bad;

        for (int i = 0; i < 10000; i++) {
            bad.push_back(fmt::format("alerts.rate.{}x.limit=1", i));
            bad.push_back(fmt::format("alerts.rate.g{}.limt=1", i));
        }

        const auto b = resolve(bad);
        CHECK(std::count(b.fatal.begin(), b.fatal.end(), '\n') == 2 + 1024);
        CHECK(contains(b.fatal, "whose label isn't") && contains(b.fatal, "and 9990 more"));
        CHECK(contains(b.fatal, "More than 1024 config groups under alerts.rate ("));
    }

    // Later wins for every repeated name
    const auto a5 = find(r.set, "A5");
    CHECK(a5 != nullptr && a5->rate.limit.count == 2);

    // Names a message can't show are counted
    const auto hidden = resolve({"alerts.rate=A B,1,1", "alerts.rate=a b,1,1"});
    CHECK(contains(hidden.messages, "Duplicate alerts.rate for 1 alert, using the last one"));
}

// Cases from the round 1 audit (repeated values are in test_errors)
static void test_audit_cases() {
    // Valued roots naming one alert with control bytes: fatal, never echoed
    {
        const auto r = resolve({"alerts.rate.a=AP\x1b[31mX", "alerts.rate.a.limit=3/min",
                "alerts.rate.b=AP\x1b[31mX", "alerts.rate.b.limit=4/min"});
        CHECK(contains(r.fatal, "Invalid alerts.rate.a (t.conf:1)"));
        CHECK(!contains(r.messages, "\x1b"));
    }

    // A header holding ',' is fatal without showing the header
    {
        const auto r = resolve({"alerts.rate.a=X," + marker, "alerts.rate.a.limit=3/min"});
        CHECK(!r.fatal.empty() && r.set.rates.empty());
        CHECK(!contains(r.messages, marker));
    }

    // Line, group, line: the last line wins whole
    {
        const auto r = resolve({"alerts.rate=APSPOOF,5/hr,3/min", "alerts.rate.apspoof.limit=7/min",
                "alerts.rate=APSPOOF,6/hr,2/min"});
        CHECK(resolves_to(r, "APSPOOF", "APSPOOF,6/hr,2/min"));
    }

    // More groups than the cap: fatal, one short message; the cap's worth reads
    {
        vec l;
        for (int i = 0; i < 1100; i++)
            l.push_back(fmt::format("alerts.rate.a{}.limit=1/min", i));
        const auto r = resolve(l);
        CHECK(r.set.rates.empty());
        CHECK(contains(r.fatal, "More than 1024 config groups under alerts.rate (") && r.messages.size() < 1000);

        l.resize(1024);
        const auto at_cap = resolve(l);
        CHECK(at_cap.fatal.empty() && at_cap.set.rates.size() == 1024);
    }

    // Labels differing in case set one group
    {
        const auto r = resolve({"alerts.rate.ApSpoof.limit=2/min", "alerts.rate.APSPOOF.burst=2/sec"});
        CHECK(r.messages.empty() && resolves_to(r, "APSPOOF", "APSPOOF,2/min,2/sec"));
    }

    // The fill from a one-line rate with a space reads as that line does
    {
        const auto r = resolve({"alerts.rate=APSPOOF, 5/hr,3/min", "alerts.rate.apspoof.burst=1/sec"});
        CHECK(resolves_to(r, "APSPOOF", "APSPOOF,5/hr,1/sec"));
    }

    // An alert starting with a digit, named on the group's root
    {
        const auto r = resolve({"alerts.rate.x11=11ALERT", "alerts.rate.x11.limit=2/min"});
        CHECK(resolves_to(r, "11ALERT", "11ALERT,2/min,1/sec"));
    }
}

static std::string default_conf() {
    std::string f{__FILE__};
    auto slash = f.rfind('/');
    return (slash == std::string::npos ? std::string{"."} : f.substr(0, slash)) + "/../../conf/kismet_alerts.conf";
}

int main(int argc, char *argv[]) {
    const auto file_lines = shipped_file_lines(argc > 1 ? argv[1] : default_conf());
    const auto shipped = shipped_lines(file_lines);

    test_parsers(shipped);
    test_shipped_file(file_lines, shipped);
    test_row();
    test_group_equals_line(shipped);
    test_latest_wins();
    test_names();
    test_units();
    test_errors();
    test_messages();
    test_audit_cases();

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    printf("alert_config rates: all tests passed (%zu shipped rates)\n", shipped.size());
    return 0;
}
