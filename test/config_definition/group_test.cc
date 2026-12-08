/* Tests for tree groups of source and GPS definitions (assemble_config_definitions,
 * group_override_drops and drop_overridden_stray_lines): a group gives the same header and options as its one-line form, its
 * line() reads back to the same options and doesn't change when lines are reordered or
 * overridden, bad groups are left out whole with one error that never holds a value, and the
 * caps hold.
 *
 *   make test/config_definition/group_test && test/config_definition/group_test
 */

#include "config.h"

#include <algorithm>
#include <cstdio>
#include <map>
#include <random>
#include <set>
#include <string>
#include <vector>

#include "config_definition.h"
#include "config_names.h"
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
static const std::string src_root{"kismet.source"};
static const std::string gps_root{"kismet.gps"};

// Config lines as the parser stores them: key=value with the key lowercased, or a bare
// <root>.<label> line whose value is the label as written.  seq and the line number follow the
// order given, starting at in_first.
static std::vector<config_definition_entry> parse(const std::string& in_root, const vec& in_lines,
        uint64_t in_first = 1, const std::string& in_file = "t.conf") {
    std::vector<config_definition_entry> r;
    auto seq = in_first;

    for (const auto& l : in_lines) {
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
        e.where = {in_file, static_cast<int>(seq)};
        e.seq = seq++;
        r.push_back(e);
    }

    return r;
}

static vec lines_of(const config_definition_set& s) {
    vec r;
    for (const auto& d : s.definitions)
        r.push_back(d.line());
    return r;
}

static bool same_sets(const config_definition_set& a, const config_definition_set& b) {
    if (a.errors != b.errors || a.fatal != b.fatal || lines_of(a) != lines_of(b))
        return false;

    for (size_t i = 0; i < a.definitions.size(); i++) {
        const auto& x = a.definitions[i];
        const auto& y = b.definitions[i];

        if (x.get_origin() != y.get_origin() || x.label() != y.label() || x.header() != y.header() ||
                x.file() != y.file() || x.file_line() != y.file_line() || x.seq() != y.seq() ||
                x.last_seq() != y.last_seq())
            return false;
    }

    return true;
}

// Assemblies of a real root through its config_group_roots row
static size_t real_row_runs = 0;

// Through the root's real row when it has one, which must read exactly as the default rules
// (T-271's behavior) do
static config_definition_set assemble(const std::string& in_root, const vec& in_lines) {
    const auto entries = parse(in_root, in_lines);
    auto dfl = assemble_config_definitions(in_root, entries, line_len);
    const auto row = config_group_root_index(in_root);

    if (!row)
        return dfl;

    auto real = assemble_config_definitions(in_root, entries, line_len, config_group_roots[*row]);
    CHECK_IN(same_sets(real, dfl), in_lines.empty() ? std::string{} : in_lines[0]);
    real_row_runs++;

    return real;
}

static config_definition_set assemble_with(const std::string& in_root, const vec& in_lines,
        const config_group_root& in_rules) {
    return assemble_config_definitions(in_root, parse(in_root, in_lines), line_len, in_rules);
}

static bool contains(const std::string& s, const std::string& what) {
    return s.find(what) != std::string::npos;
}

static size_t count_of(const std::string& s, const std::string& what) {
    size_t n = 0;
    for (auto p = s.find(what); p != std::string::npos; p = s.find(what, p + 1))
        n++;
    return n;
}

static std::string all_errors(const config_definition_set& s) {
    std::string r;
    for (const auto& e : s.errors)
        r += e + "\n";
    return r;
}

static std::vector<opt_pair> sorted_by_name(std::vector<opt_pair> in) {
    std::stable_sort(in.begin(), in.end(), [](const opt_pair& a, const opt_pair& b) { return a.opt < b.opt; });
    return in;
}

static bool same_options(const std::vector<opt_pair>& a, const std::vector<opt_pair>& b) {
    if (a.size() != b.size())
        return false;

    for (size_t i = 0; i < a.size(); i++) {
        if (a[i].opt != b[i].opt || a[i].val != b[i].val)
            return false;
    }

    return true;
}

// A group reads back from its own line as the same header and options, quoted flag included
static void check_round_trip(const config_definition& d) {
    const auto r = config_definition::from_line(d.line());
    CHECK_IN(r.header() == d.header(), d.line());
    CHECK_IN(same_options(r.elements(), d.elements()), d.line());

    for (size_t i = 0; i < r.elements().size() && i < d.elements().size(); i++)
        CHECK_IN(r.elements()[i].quoted == d.elements()[i].quoted, d.line());

    CHECK_IN(same_options(sorted_by_name(d.elements()), d.elements()), d.line());
    CHECK_IN(d.header().find(':') == std::string::npos, d.line());
}

static void test_charsets() {
    for (const auto& l : vec{"wlan0", "_x", "rtl433-0", "a", "eth0_100", std::string(64, 'a'), "a-", "_"})
        CHECK_IN(config_group_label_valid(l), l);

    for (const auto& l : vec{"", "..", "a.b", "-a", "0a", std::string(65, 'a'), "\xc3\xa9", "a\xc3\xa9", "%", "/",
            "a/b", "Wlan0", " a", "a b", "a:b", "a=b", "a\"", std::string("a\0b", 3), "\x80", "a\x7f"})
        CHECK_IN(!config_group_label_valid(l), l);

    for (const auto& n : vec{"name", "channels", "a1_b", "a", std::string(64, 'x'), "channel_hoprate"})
        CHECK_IN(config_group_option_valid(n), n);

    for (const auto& n : vec{"", "_a", "1a", "a-b", "a.b", std::string(65, 'x'), "Name", "a b", "\xc3\xa9", "a="})
        CHECK_IN(!config_group_option_valid(n), n);
}

static void test_locations_text() {
    std::vector<config_location> w;
    for (int i = 1; i <= 12; i++)
        w.push_back({"f", i});

    CHECK(config_locations_text({}, 5) == "5 lines");
    CHECK(config_locations_text({}, 1) == "1 line");
    CHECK(config_locations_text({w[0], w[1]}, 2) == "f:1, f:2");
    CHECK(config_locations_text({w[0], w[1]}, 7) == "f:1, f:2, and 5 more");

    const auto t = config_locations_text(w, 12);
    CHECK(count_of(t, "f:") == 10);
    CHECK(contains(t, "f:10, and 2 more") && !contains(t, "f:11"));
}

static void test_basic() {
    // dragorn's example, with the options out of order
    const auto s = assemble(src_root, {
            "kismet.source.wlan0",
            "kismet.source.wlan0.name=outside",
            "kismet.source.wlan0.channels=1,6,11",
            "kismet.source.wlan0.channel_hop=false",
            });

    CHECK(s.errors.empty());
    CHECK(lines_of(s) == vec{"wlan0:channel_hop=false,channels=\"1,6,11\",name=outside"});

    if (s.definitions.size() == 1) {
        const auto& d = s.definitions[0];
        CHECK(d.get_origin() == config_definition::origin::group);
        CHECK(d.label() == "wlan0");
        CHECK(d.header() == "wlan0");
        CHECK(d.file() == "t.conf" && d.file_line() == 1 && d.seq() == 1);
        CHECK(d.first("channels") == "1,6,11" && d.elements()[1].quoted == 1);
        CHECK(d.first("name") == "outside");
        check_round_trip(d);
    }

    // A bare root alone is the interface with no options
    CHECK(lines_of(assemble(src_root, {"kismet.source.wlan0"})) == vec{"wlan0"});

    // Values are taken whole: '=' and ':' inside them, spaces kept, quotes dropped and kept as quoted
    const auto v = assemble(src_root, {
            "kismet.source.a",
            "kismet.source.a.filter=\" not port 22 \"",
            "kismet.source.a.uri=tcp://192.0.2.1:3501/x?a=b",
            "kismet.source.a.f=a\"b\"c",
            });
    CHECK(v.errors.empty());
    CHECK(lines_of(v) == vec{"a:f=\"abc\",filter=\" not port 22 \",uri=tcp://192.0.2.1:3501/x?a=b"});
    if (v.definitions.size() == 1) {
        check_round_trip(v.definitions[0]);
        CHECK(v.definitions[0].first("uri") == "tcp://192.0.2.1:3501/x?a=b");
        CHECK(v.definitions[0].first("filter") == " not port 22 ");
    }
}

// Q7: a label with an explicit header is the name, unless the group sets one
static void test_label_name() {
    CHECK(lines_of(assemble(src_root, {"kismet.source.uplink=wlan0"})) == vec{"wlan0:name=uplink"});
    CHECK(lines_of(assemble(src_root, {"kismet.source.uplink=wlan0", "kismet.source.uplink.name=out"})) ==
            vec{"wlan0:name=out"});
    CHECK(lines_of(assemble(src_root, {"kismet.source.uplink=eth0.100", "kismet.source.uplink.type=wired"})) ==
            vec{"eth0.100:name=uplink,type=wired"});

    // The label keeps the root line's case, the header the value's
    const auto c = assemble(src_root, {"kismet.source.Uplink=WLAN0", "kismet.source.uplink.Hop=false"});
    CHECK(lines_of(c) == vec{"WLAN0:hop=false,name=Uplink"});
    CHECK(c.definitions.size() == 1 && c.definitions[0].label() == "Uplink");

    // A value equal to the label is still explicit
    CHECK(lines_of(assemble(src_root, {"kismet.source.wlan0=wlan0"})) == vec{"wlan0:name=wlan0"});

    // A bare root adds no name, with the label's case as the header
    CHECK(lines_of(assemble(src_root, {"kismet.source.WLan0", "kismet.source.wlan0.a=1"})) == vec{"WLan0:a=1"});

    // Set at run time: no written key, the lowercased label
    {
        config_definition_entry e;
        e.key = "kismet.source.up";
        e.value = "wlan0";
        e.seq = 1;
        const auto s = assemble_config_definitions(src_root, {e}, line_len);
        CHECK(lines_of(s) == vec{"wlan0:name=up"});
    }

    // GPS the same way
    CHECK(lines_of(assemble(gps_root, {"kismet.gps.boat=virtual", "kismet.gps.boat.lat=-40.0",
                    "kismet.gps.boat.lon=-140.0"})) == vec{"virtual:lat=-40.0,lon=-140.0,name=boat"});
    CHECK(lines_of(assemble(gps_root, {"kismet.gps.virtual", "kismet.gps.virtual.lat=-40.0"})) ==
            vec{"virtual:lat=-40.0"});
}

// Each one-line form and its tree form give the same header, options and lookups
static void test_equivalence() {
    struct pair_case {
        std::string root;
        std::string one;
        vec tree;
    };

    const std::vector<pair_case> cases{
        {src_root, "wlan0:name=outside,channel_hop=false,channels=\"1,6,11\"",
            {"kismet.source.wlan0", "kismet.source.wlan0.name=outside", "kismet.source.wlan0.channel_hop=false",
                "kismet.source.wlan0.channels=1,6,11"}},
        {src_root, "eth0.100:type=wired,name=vlan",
            {"kismet.source.vlan=eth0.100", "kismet.source.vlan.type=wired"}},
        {src_root, "rtl433-0:type=rtl433,channel=433.920MHz",
            {"kismet.source.rtl433-0", "kismet.source.rtl433-0.type=rtl433", "kismet.source.rtl433-0.channel=433.920MHz"}},
        {src_root, "wlan1:d=1,c=\"x\",d=2",
            {"kismet.source.wlan1", "kismet.source.wlan1.d=1", "kismet.source.wlan1.c=\"x\"", "kismet.source.wlan1.d=2"}},
        {src_root, "wlan0:password=s3cret,filter=\"not port 22\"",
            {"kismet.source.wlan0.filter=not port 22", "kismet.source.wlan0", "kismet.source.wlan0.password=s3cret"}},
        {src_root, "1-1.2:type=usbwifi,name=usb",
            {"kismet.source.usb=1-1.2", "kismet.source.usb.type=usbwifi"}},
        {src_root, "wlan0", {"kismet.source.wlan0"}},
        {src_root, "/var/tmp/x.pcap:type=pcapfile,realtime=true,name=replay",
            {"kismet.source.replay=/var/tmp/x.pcap", "kismet.source.replay.realtime=true",
                "kismet.source.replay.type=pcapfile"}},
        {gps_root, "virtual:lat=-40.0,lon=-140.0,alt=0",
            {"kismet.gps.virtual", "kismet.gps.virtual.lat=-40.0", "kismet.gps.virtual.lon=-140.0",
                "kismet.gps.virtual.alt=0"}},
        {gps_root, "gpsd:host=localhost,port=2947,name=main",
            {"kismet.gps.main=gpsd", "kismet.gps.main.host=localhost", "kismet.gps.main.port=2947"}},
    };

    for (const auto& c : cases) {
        const auto one = config_definition::from_line(c.one);
        const auto t = assemble(c.root, c.tree);

        CHECK_IN(t.errors.empty() && t.definitions.size() == 1, c.one);

        if (t.definitions.size() != 1)
            continue;

        const auto& g = t.definitions[0];
        check_round_trip(g);

        CHECK_IN(g.header() == one.header(), c.one);
        CHECK_IN(same_options(g.elements(), sorted_by_name(one.elements())), c.one);

        std::set<std::string> keys{"type", "uuid", "name", "missing"};
        for (const auto& o : one.elements())
            keys.insert(o.opt);

        for (const auto& k : keys) {
            CHECK_IN(g.first(k, "dfl") == one.first(k, "dfl"), c.one + " " + k);
            CHECK_IN(g.all(k) == one.all(k), c.one + " " + k);
        }

        CHECK_IN(g.last_wins_map() == one.last_wins_map(), c.one);
    }

    // The one known difference: option names in a tree are lowercased by the parser, so the
    // tracker's exact-case type lookup sees TYPE there and not in one line
    const auto one = config_definition::from_line("wlan0:TYPE=pcapfile");
    const auto t = assemble(src_root, {"kismet.source.wlan0", "kismet.source.wlan0.TYPE=pcapfile"});
    CHECK(one.first("type").empty());
    CHECK(t.definitions.size() == 1 && t.definitions[0].first("type") == "pcapfile");
    CHECK(one.last_wins_map() == t.definitions[0].last_wins_map());
}

// line() stays the same when the lines are reordered or an option is overridden later
static void test_stable_identity() {
    vec lines{
        "kismet.gps.virtual",
        "kismet.gps.virtual.lat=-40.0",
        "kismet.gps.virtual.lon=-140.0",
        "kismet.gps.virtual.alt=0",
        "kismet.gps.virtual.name=sea",
    };

    const auto expect = lines_of(assemble(gps_root, lines));
    CHECK(expect == vec{"virtual:alt=0,lat=-40.0,lon=-140.0,name=sea"});

    std::sort(lines.begin(), lines.end());
    size_t perms = 0;

    do {
        CHECK_IN(lines_of(assemble(gps_root, lines)) == expect, lines[0] + " " + lines[1]);
        perms++;
    } while (std::next_permutation(lines.begin(), lines.end()));

    CHECK(perms == 120);

    // An override replaced one option; it comes last in load order
    auto base = parse(gps_root, {"kismet.gps.virtual", "kismet.gps.virtual.alt=1", "kismet.gps.virtual.lat=-40.0",
            "kismet.gps.virtual.lon=-140.0", "kismet.gps.virtual.name=sea"});
    auto over = parse(gps_root, {"kismet.gps.virtual.alt=0"}, 100, "site.conf");
    base.erase(base.begin() + 1);
    base.insert(base.end(), over.begin(), over.end());
    CHECK(lines_of(assemble_config_definitions(gps_root, base, line_len)) == expect);

    // Duplicates of one name keep their load order, as in one line
    const auto d = assemble(src_root, {"kismet.source.a", "kismet.source.a.x=2", "kismet.source.a.b=1",
            "kismet.source.a.x=1"});
    CHECK(lines_of(d) == vec{"a:b=1,x=2,x=1"});
    CHECK(d.definitions.size() == 1 && d.definitions[0].first("x") == "2" &&
            d.definitions[0].last_wins_map().at("x") == "1");
}

// Every rejected group gives one error with no value in it; other definitions still load
static void test_rejections() {
    const std::string m = "MARK3R";

    struct reject_case {
        std::string what;
        vec lines;
        std::string expect;
    };

    const std::vector<reject_case> cases{
        {"empty first", {"kismet.source.a", "kismet.source.a.a=\"\"", "kismet.source.a.b=" + m, "kismet.source.a.c=" + m},
            "an option value is empty"},
        {"empty middle", {"kismet.source.a", "kismet.source.a.a=" + m, "kismet.source.a.b=\"\"", "kismet.source.a.c=" + m},
            "an option value is empty"},
        {"empty last", {"kismet.source.a", "kismet.source.a.a=" + m, "kismet.source.a.b=" + m, "kismet.source.a.c=\"\""},
            "an option value is empty"},
        {"quotes only", {"kismet.source.a", "kismet.source.a.a=\"\"\"\"" }, "an option value is empty"},
        {"nested", {"kismet.source.a", "kismet.source.a.b.c=" + m}, "an option name isn't"},
        {"bad option", {"kismet.source.a", "kismet.source.a.b-c=" + m}, "an option name isn't"},
        {"empty option", {"kismet.source.a", "kismet.source.a.=" + m}, "an option name isn't"},
        {"long option", {"kismet.source.a", "kismet.source.a." + std::string(65, 'o') + "=" + m}, "an option name isn't"},
        {"colon header", {"kismet.source.a=" + m + ":x"}, "is empty or holds a ':'"},
        {"quote header", {"kismet.source.a=\"\""}, "is empty or holds a ':'"},
        {"quotes header", {"kismet.source.a=\"\"\""}, "is empty or holds a ':'"},
        {"too long", {"kismet.source.a", "kismet.source.a.x=" + m + std::string(line_len, 'v')}, "longer than 8176"},
    };

    for (const auto& c : cases) {
        auto lines = c.lines;
        lines.insert(lines.begin(), "kismet.source.good");
        lines.push_back("kismet.source=one:x=" + m);

        const auto s = assemble(src_root, lines);
        const auto e = all_errors(s);

        CHECK_IN(s.errors.size() == 1, c.what);
        CHECK_IN(contains(e, "Ignoring config group kismet.source.a:"), c.what);
        CHECK_IN(contains(e, c.expect), c.what);
        CHECK_IN(!contains(e, m), c.what);
        CHECK_IN(lines_of(s) == (vec{"good", "one:x=" + m}), c.what);
    }

    // Several problems in one group: one message, each kind once with its lines
    {
        const auto s = assemble(src_root, {"kismet.source.a=x:y", "kismet.source.a.B-c=" + m,
                "kismet.source.a.d=\"\"", "kismet.source.a.e.f=" + m});
        CHECK(s.errors.size() == 1);
        const auto e = all_errors(s);
        CHECK(contains(e, "holds a ':' (t.conf:1)"));
        CHECK(contains(e, "an option name isn't one level of a-z, 0-9 and _ (at most 64) (t.conf:2, t.conf:4)"));
        CHECK(contains(e, "an option value is empty (t.conf:3)"));
        CHECK(!contains(e, m) && !contains(e, "x:y"));
    }

    // Labels that aren't valid are never echoed; they could be anything typed on the line
    {
        const auto s = assemble(src_root, {"kismet.source.wlan0 hunter2", "kismet.source.0a=" + m,
                "kismet.source.-a.name=" + m, "kismet.source." + std::string(65, 'l'), "kismet.source.\xc3\xa9=" + m,
                "kismet.source.%=" + m, "kismet.source./=" + m, "kismet.source.=" + m, "kismet.source..=" + m,
                "kismet.source.ok"});
        CHECK(s.errors.size() == 1);
        const auto e = all_errors(s);
        CHECK(!contains(e, "hunter2") && !contains(e, m) && !contains(e, "wlan0") && !contains(e, "lll"));
        CHECK(contains(e, "t.conf:1, t.conf:2,") && contains(e, "t.conf:9"));
        CHECK(lines_of(s) == vec{"ok"});
    }

    // Two root lines: the first in load order wins, with an error; the group still loads
    {
        const auto s = assemble(src_root, {"kismet.source.a.name=x", "kismet.source.a=wlan0", "kismet.source.a=" + m,
                "kismet.source.a"});
        CHECK(lines_of(s) == vec{"wlan0:name=x"});
        CHECK(s.errors.size() == 1);
        CHECK(all_errors(s) == "Config group under kismet.source is set more than once, using the first line "
                "of each: a (t.conf:2, t.conf:3, t.conf:4)\n");
        CHECK(!contains(all_errors(s), m));
    }

    // Options with no root line: the group is left out, with an error naming its lines
    {
        const auto s = assemble(src_root, {"kismet.source.good", "kismet.source.a.name=" + m,
                "kismet.source.a.type=" + m});
        CHECK(lines_of(s) == vec{"good"});
        CHECK(all_errors(s) == "Ignoring config group under kismet.source with options but no "
                "kismet.source.<label> line: a (t.conf:2, t.conf:3)\n");
    }
}

static void test_messages() {
    // 10,000 option lines with no root line: one message, 10 lines named
    {
        vec lines;
        for (int i = 0; i < 10000; i++)
            lines.push_back("kismet.source.wlan0.o" + std::to_string(i % 50) + "=hunter2");

        const auto s = assemble(src_root, lines);
        CHECK(s.errors.size() == 1 && s.definitions.empty());
        const auto e = all_errors(s);
        CHECK(count_of(e, "t.conf:") == 10);
        CHECK(contains(e, "and 9990 more"));
        CHECK(!contains(e, "hunter2"));
    }

    // 10,000 options under one root: over the line cap, one message naming the root line
    {
        vec lines{"kismet.source.wlan0"};
        for (int i = 0; i < 10000; i++)
            lines.push_back("kismet.source.wlan0.o" + std::to_string(i) + "=hunter2");

        const auto s = assemble(src_root, lines);
        CHECK(s.errors.size() == 1 && s.definitions.empty());
        CHECK(contains(all_errors(s), "longer than 8176 characters as one kismet.source= line (t.conf:1)"));
        CHECK(!contains(all_errors(s), "hunter2"));
    }

    // Many groups with no root line, or set twice: one message for each kind, 10 labels and lines named
    {
        vec lines;
        for (int g = 0; g < 25; g++) {
            lines.push_back("kismet.source.n" + std::to_string(g) + ".name=hunter2");
            lines.push_back("kismet.source.t" + std::to_string(g) + "=hunter2");
            lines.push_back("kismet.source.t" + std::to_string(g) + "=hunter2");
        }

        const auto s = assemble(src_root, lines);
        CHECK(s.errors.size() == 2);
        CHECK(s.definitions.size() == 25);
        const auto e = all_errors(s);
        CHECK(contains(e, "Ignoring config groups under kismet.source with options but no kismet.source.<label> "
                    "line: n0, n1, n10, n11, n12, n13, n14, n15, n16, n17, and 15 more (t.conf:1, t.conf:4,"));
        CHECK(contains(e, "Config groups under kismet.source are set more than once, using the first line of "
                    "each: t0, t1, t10, t11, t12, t13, t14, t15, t16, t17, and 15 more (t.conf:2, t.conf:3,"));
        CHECK(count_of(e, "and 15 more (") == 2);
        CHECK(!contains(e, "hunter2"));
        for (const auto& m : s.errors)
            CHECK(count_of(m, "t.conf:") == 10);
    }

    // 50,000 groups with no root line: still one message
    {
        vec lines;
        for (int i = 0; i < 50000; i++)
            lines.push_back("kismet.source.g" + std::to_string(i) + ".channels=hunter2");

        const auto s = assemble(src_root, lines);
        CHECK(s.errors.size() == 1 && s.definitions.empty());
        CHECK(contains(all_errors(s), ", and 49990 more (t.conf:"));
        CHECK(contains(all_errors(s), ", and 49990 more)"));
        CHECK(!contains(all_errors(s), "hunter2"));
    }

    // Problems across many groups: one message each, never more than 10 lines in one
    {
        vec lines;
        for (int g = 0; g < 20; g++) {
            for (int i = 0; i < 30; i++)
                lines.push_back("kismet.source.g" + std::to_string(g) + ".x" + std::to_string(i) + "=\"\"");
            lines.push_back("kismet.source.g" + std::to_string(g));
        }

        const auto s = assemble(src_root, lines);
        CHECK(s.errors.size() == 20);
        for (const auto& e : s.errors)
            CHECK(count_of(e, "t.conf:") == 10 && contains(e, "and 20 more"));
    }
}

static void test_caps() {
    // 1024 groups load; the 1025th in load order is left out with one error
    for (const size_t n : {max_config_definition_groups, max_config_definition_groups + 1}) {
        vec lines;
        for (size_t i = n; i > 0; i--)
            lines.push_back("kismet.source.g" + std::to_string(i) + "=hunter2");

        const auto s = assemble(src_root, lines);
        CHECK(s.definitions.size() == max_config_definition_groups);
        CHECK(s.errors.size() == (n > max_config_definition_groups ? 1u : 0u));

        if (n > max_config_definition_groups) {
            CHECK(contains(all_errors(s), "More than 1024 config groups under kismet.source; ignoring the rest (t.conf:1025)"));
            CHECK(!contains(all_errors(s), "hunter2"));
            CHECK(s.definitions.back().label() == "g2");
        }
    }

    // The line cap: <root>=<line>, its newline and fgets' terminator fit in the parser's line
    for (const auto& root : {src_root, gps_root}) {
        const size_t cap = line_len - root.size() - 3;
        const std::string head = root == src_root ? "wlan0" : "virtual";
        const std::string pre = head + ":v=";

        for (const size_t len : {cap - 1, cap, cap + 1}) {
            const auto s = assemble(root, {root + "." + head, root + "." + head + ".v=" + std::string(len - pre.size(), 'x')});
            CHECK_IN(s.definitions.size() == (len <= cap ? 1u : 0u), std::to_string(len));
            CHECK_IN(s.errors.size() == (len <= cap ? 0u : 1u), std::to_string(len));
            if (!s.definitions.empty())
                CHECK(s.definitions[0].line().size() == len);
        }

        // Quotes added for a comma count toward it
        const std::string comma = "x," + std::string(cap - pre.size() - 4, 'x');
        CHECK(assemble(root, {root + "." + head, root + "." + head + ".v=" + comma}).definitions.size() == 1);
        CHECK(assemble(root, {root + "." + head, root + "." + head + ".v=" + comma + "x"}).definitions.empty());

        // As does the name a label adds
        const std::string named = "a:name=" + head + ",v=";
        CHECK(assemble(root, {root + "." + head + "=a", root + "." + head + ".v=" + std::string(cap - named.size(), 'x')})
                .definitions.size() == 1);
        CHECK(assemble(root, {root + "." + head + "=a", root + "." + head + ".v=" + std::string(cap - named.size() + 1, 'x')})
                .definitions.empty());
    }

    // A line the parser couldn't read rejects its group, as a root or an option
    {
        auto e = parse(src_root, {"kismet.source.a", "kismet.source.a.password=x", "kismet.source.b=wlan1",
                "kismet.source.c"});
        e[1].overlong = true;
        e[1].value.clear();
        e[2].overlong = true;
        e[2].value.clear();
        const auto s = assemble_config_definitions(src_root, e, line_len);
        CHECK(lines_of(s) == vec{"c"});
        CHECK(s.errors.size() == 2);
        CHECK(contains(all_errors(s), "kismet.source.a: it is longer than 8176 characters as one kismet.source= line (t.conf:2)"));
        CHECK(contains(all_errors(s), "kismet.source.b: it is longer than 8176 characters as one kismet.source= line (t.conf:3)"));
    }

    // A parser limit too small to hold the root at all leaves no room
    CHECK(assemble_config_definitions(src_root, parse(src_root, {"kismet.source.a"}), 10).definitions.empty());
}

// One-line definitions and groups come out in load order: a group at its root line
static void test_ordering() {
    const auto s = assemble(src_root, {
            "kismet.source.b.name=x",
            "kismet.source=one",
            "kismet.source.b",
            "kismet.source.a.type=t",
            "kismet.source=two:a=1",
            "kismet.source.a=hdr",
            "kismet.source.Zed",
            "kismet.source=three",
            });

    CHECK(s.errors.empty());
    CHECK(lines_of(s) == (vec{"one", "b:name=x", "two:a=1", "hdr:name=a,type=t", "Zed", "three"}));

    if (s.definitions.size() == 6) {
        CHECK(s.definitions[0].get_origin() == config_definition::origin::line && s.definitions[0].label().empty());
        CHECK(s.definitions[0].seq() == 2 && s.definitions[1].seq() == 3);
        CHECK(s.definitions[3].file_line() == 6);
    }

    // Labels group case-insensitively; the first root line's case is kept
    const auto c = assemble(src_root, {"kismet.source.WLAN0", "kismet.source.Wlan0.a=1", "kismet.source.wlan0.b=2"});
    CHECK(lines_of(c) == vec{"WLAN0:a=1,b=2"});
    CHECK(c.definitions.size() == 1 && c.definitions[0].label() == "WLAN0");

    // Keys outside the root and its subtree are not part of it
    auto other = parse(src_root, {"kismet.sources.retry=true", "kismet.source_x=1", "kismet.sourcex.a=1"});
    CHECK(assemble_config_definitions(src_root, other, line_len).definitions.empty());
    CHECK(assemble_config_definitions(src_root, other, line_len).errors.empty());
}

// Generated groups: every line reads back to the same options, in name order
static void test_generated() {
    std::mt19937 rng(7);
    const vec names{"a", "b", "name", "channels", "type", "uuid", "x_1"};
    const vec values{"1", "x,y", "\"q\"", "a\"b\"c", " sp ", "k=v", "h:p", "\"x,\"y", ",", "=", "::", "\"\"x"};

    for (int run = 0; run < 2000; run++) {
        vec lines{"kismet.source.g" + std::string(rng() % 2 ? "=wlan0" : "")};
        const auto n = rng() % 8;

        for (size_t i = 0; i < n; i++)
            lines.push_back("kismet.source.g." + names[rng() % names.size()] + "=" + values[rng() % values.size()]);

        std::shuffle(lines.begin(), lines.end(), rng);

        const auto s = assemble(src_root, lines);
        CHECK(s.errors.empty() && s.definitions.size() == 1);

        for (const auto& d : s.definitions) {
            check_round_trip(d);

            // Every option line's value is there, with quotes dropped
            const std::string opt_prefix{"kismet.source.g."};

            for (const auto& l : lines) {
                const auto eq = l.find('=');

                if (l.compare(0, opt_prefix.size(), opt_prefix) != 0 || eq == std::string::npos)
                    continue;

                auto v = l.substr(eq + 1);
                v.erase(std::remove(v.begin(), v.end(), '"'), v.end());
                const auto all = d.all(l.substr(opt_prefix.size(), eq - opt_prefix.size()));
                CHECK_IN(std::find(all.begin(), all.end(), v) != all.end(), l);
            }
        }
    }
}

static vec drops(const std::vector<config_override_key>& in_over, const vec& in_base) {
    return group_override_drops(src_root, in_over, in_base);
}

// The override table: which earlier keys an override file removes
static void test_override_drops() {
    const vec base{"kismet.source", "kismet.source.wlan0", "kismet.source.wlan0.name", "kismet.source.wlan01",
        "kismet.source.wlan0-x.a", "kismet.source.b", "kismet.source.b.type", "kismet.sources.retry",
        "kismet.source_x", "kismet.source.orphan.x"};
    const vec groups{"kismet.source.wlan0", "kismet.source.wlan0.name", "kismet.source.wlan01",
        "kismet.source.wlan0-x.a", "kismet.source.b", "kismet.source.b.type", "kismet.source.orphan.x"};

    // kismet.source= replaces the whole list, groups included (the root key itself is replaced
    // by the per-key rule)
    CHECK(drops({{"kismet.source", true}}, base) == groups);
    CHECK(drops({{"kismet.source", true}, {"kismet.source.new", true}}, base) == groups);

    // Only += keeps them
    CHECK(drops({{"kismet.source", false}}, base).empty());

    // A group root line replaces that group, root and options, and nothing else
    CHECK(drops({{"kismet.source.wlan0", true}}, base) == (vec{"kismet.source.wlan0", "kismet.source.wlan0.name"}));
    CHECK(drops({{"kismet.source.wlan0", false}}, base) == (vec{"kismet.source.wlan0", "kismet.source.wlan0.name"}));
    CHECK(drops({{"kismet.source.wlan0", true}, {"kismet.source.b", true}}, base) ==
            (vec{"kismet.source.wlan0", "kismet.source.wlan0.name", "kismet.source.b", "kismet.source.b.type"}));

    // A root line for a group with only options earlier drops those options
    CHECK(drops({{"kismet.source.orphan", true}}, base) == vec{"kismet.source.orphan.x"});

    // Options alone follow the per-key rule; new groups add
    CHECK(drops({{"kismet.source.wlan0.name", true}, {"kismet.source.wlan0.channels", true}}, base).empty());
    CHECK(drops({{"kismet.source.new", true}, {"kismet.source.new.type", true}}, base).empty());
    CHECK(drops({}, base).empty());
    CHECK(drops({{"kismet.sources.retry", true}, {"kismet.source_x", true}}, base).empty());
}

static vec stray_keys_after(const std::vector<config_override_key>& in_over) {
    // Loaded before the override (seq < 10): a bare option in wlan0, a bare root with no label,
    // a renamed old-root line in wlan1; then the override file's own stray line
    std::vector<config_stray_line> lines{
        {"kismet.source.wlan0.channel", {"base", 1}, 1},
        {"kismet.source.", {"base", 2}, 2},
        {"kismet.source.wlan1.name", {"base", 3}, 3},
        {"kismet.source.wlan0.hop", {"over", 1}, 11},
    };

    drop_overridden_stray_lines(src_root, in_over, 10, lines);

    vec ret;
    for (const auto& l : lines)
        ret.push_back(l.key + "@" + l.where.file);
    return ret;
}

// T-278: an override drops the earlier stray lines in the groups it replaces, not its own or
// those in groups it keeps
static void test_override_stray_lines() {
    const vec all{"kismet.source.wlan0.channel@base", "kismet.source.@base", "kismet.source.wlan1.name@base",
        "kismet.source.wlan0.hop@over"};

    CHECK(stray_keys_after({{"kismet.source", true}}) == vec{"kismet.source.wlan0.hop@over"});
    CHECK(stray_keys_after({{"kismet.source", false}}) == all);
    CHECK(stray_keys_after({}) == all);

    CHECK(stray_keys_after({{"kismet.source.wlan0", true}}) ==
            (vec{"kismet.source.@base", "kismet.source.wlan1.name@base", "kismet.source.wlan0.hop@over"}));
    CHECK(stray_keys_after({{"kismet.source.wlan1", false}}) ==
            (vec{"kismet.source.wlan0.channel@base", "kismet.source.@base", "kismet.source.wlan0.hop@over"}));

    // Options alone don't replace a group
    CHECK(stray_keys_after({{"kismet.source.wlan0.channel", true}}) == all);

    // Every line is earlier than a later override
    std::vector<config_stray_line> lines{{"kismet.source.a.b", {"f", 1}, 1}, {"kismet.source.c.d", {"f", 2}, 2}};
    drop_overridden_stray_lines(src_root, {{"kismet.source", true}}, 100, lines);
    CHECK(lines.empty());
}

// Test-only per-root rules: an alert-like root (no root line needed, no name=, two options), and
// the other combinations
static const std::string alert_root{"t.alert"};
static constexpr config_group_root alert_rules{"", false, true, {"burst", "limit"}};
static constexpr config_group_root implicit_any{"", true, true, {}};
static constexpr config_group_root unnamed_rooted{"", false, false, {}};
static constexpr config_group_root named_listed{"", true, false, {"name", "type"}};

static_assert(config_names_detail::group_root_options_valid(alert_rules));
static_assert(config_names_detail::group_root_options_valid(named_listed));
static_assert(alert_rules.allows_option("limit") && alert_rules.allows_option("burst"));
static_assert(!alert_rules.allows_option("limt") && !alert_rules.allows_option("") && !alert_rules.allows_option("name"));
static_assert(implicit_any.any_option() && implicit_any.allows_option("anything"));

// Lists that can't be a row: unsorted, a gap, a bad name, label_names without name listed
static_assert(!config_names_detail::group_root_options_valid({"", false, true, {"limit", "burst"}}));
static_assert(!config_names_detail::group_root_options_valid({"", false, true, {"burst", "", "limit"}}));
static_assert(!config_names_detail::group_root_options_valid({"", false, true, {"Burst"}}));
static_assert(!config_names_detail::group_root_options_valid({"", false, true, {"burst", "burst"}}));
static_assert(!config_names_detail::group_root_options_valid({"", true, false, {"type"}}));
static_assert(config_names_detail::group_root_options_valid({"", true, false, {}}));

// The rows sources and GPS read through are exactly T-271's rules
static void test_real_rows() {
    for (const auto& root : {src_root, gps_root}) {
        const auto i = config_group_root_index(root);
        CHECK_IN(i.has_value(), root);

        if (!i)
            continue;

        const auto& r = config_group_roots[*i];
        CHECK_IN(r.name == root, root);
        CHECK_IN(r.label_names && !r.implicit_root && r.any_option(), root);
        CHECK_IN(r.label_names == default_config_group_rules.label_names, root);
        CHECK_IN(r.implicit_root == default_config_group_rules.implicit_root, root);
        CHECK_IN(r.options == default_config_group_rules.options, root);
        CHECK_IN(!r.reject_fatal && !default_config_group_rules.reject_fatal, root);
    }

    CHECK(!config_group_root_index("kismet.sources").has_value());
    CHECK(!config_group_root_index("kismet.source.wlan0").has_value());
    CHECK(!config_group_root_index("").has_value());
}

// A group with options and no root line reads as if a bare root line stood at its first option
static void test_implicit_root() {
    // The header and label are the first option's spelling (the label as written, not lowercased)
    {
        const auto s = assemble_with(alert_root, {"t.alert.ApSpoof.limit=20/min", "t.alert.apspoof.burst=2/sec"},
                alert_rules);
        CHECK(s.errors.empty());
        CHECK(lines_of(s) == vec{"ApSpoof:burst=2/sec,limit=20/min"});

        if (s.definitions.size() == 1) {
            const auto& d = s.definitions[0];
            CHECK(d.get_origin() == config_definition::origin::group);
            CHECK(d.header() == "ApSpoof" && d.label() == "ApSpoof");
            CHECK(d.file() == "t.conf" && d.file_line() == 1);
            CHECK(d.seq() == 1 && d.last_seq() == 2);
            CHECK(d.first("limit") == "20/min" && d.first("burst") == "2/sec");
            check_round_trip(d);
        }
    }

    // The earliest option in load order gives the spelling, whatever order the lines arrive in
    {
        auto e = parse(alert_root, {"t.alert.foo.burst=1", "t.alert.FOO.limit=1"});
        std::swap(e[0], e[1]);
        const auto s = assemble_config_definitions(alert_root, e, line_len, alert_rules);
        CHECK(lines_of(s) == vec{"foo:burst=1,limit=1"});
        CHECK(s.definitions.size() == 1 && s.definitions[0].seq() == 1 && s.definitions[0].last_seq() == 2);
    }

    // A group stands at its first option, among the one-line values
    {
        const auto s = assemble_with(alert_root, {"t.alert=APSPOOF,10/min,1/sec", "t.alert.apspoof.limit=20/min",
                "t.alert=X,1,1", "t.alert.apspoof.burst=2/sec"}, alert_rules);
        CHECK(s.errors.empty());
        CHECK(lines_of(s) == (vec{"APSPOOF,10/min,1/sec", "apspoof:burst=2/sec,limit=20/min", "X,1,1"}));

        if (s.definitions.size() == 3) {
            CHECK(s.definitions[0].seq() == 1 && s.definitions[0].last_seq() == 1);
            CHECK(s.definitions[1].seq() == 2 && s.definitions[1].last_seq() == 4);
            CHECK(s.definitions[2].seq() == 3 && s.definitions[2].last_seq() == 3);
        }
    }

    // A root line, when there is one, still gives the position and the header
    {
        const auto s = assemble_with(alert_root, {"t.alert.ApSpoof.limit=1", "t.alert.APSPOOF"}, alert_rules);
        CHECK(s.errors.empty());
        CHECK(lines_of(s) == vec{"APSPOOF:limit=1"});
        CHECK(s.definitions.size() == 1 && s.definitions[0].seq() == 2 && s.definitions[0].last_seq() == 2 &&
                s.definitions[0].file_line() == 2);

        const auto v = assemble_with(alert_root, {"t.alert.my_alert=MY.ALERT", "t.alert.my_alert.limit=1"}, alert_rules);
        CHECK(lines_of(v) == vec{"MY.ALERT:limit=1"});
        CHECK(v.definitions.size() == 1 && v.definitions[0].label() == "my_alert");

        // A bare root alone is still a group with no options
        CHECK(lines_of(assemble_with(alert_root, {"t.alert.Lone"}, alert_rules)) == vec{"Lone"});

        // A root line twice is still reported once, first wins
        const auto t = assemble_with(alert_root, {"t.alert.a.limit=1", "t.alert.a=B", "t.alert.a=C"}, alert_rules);
        CHECK(lines_of(t) == vec{"B:limit=1"});
        CHECK(t.errors.size() == 1 && contains(all_errors(t), "set more than once"));
    }

    // Set at run time, with no spelling: the lowercased label
    {
        config_definition_entry e;
        e.key = "t.alert.apspoof.limit";
        e.value = "1";
        e.seq = 5;
        const auto s = assemble_config_definitions(alert_root, {e}, line_len, alert_rules);
        CHECK(lines_of(s) == vec{"apspoof:limit=1"});
        CHECK(s.definitions.size() == 1 && s.definitions[0].label() == "apspoof" && s.definitions[0].seq() == 5);
    }

    // An option an override replaced is later than the rest; the group keeps its place
    {
        auto base = parse(alert_root, {"t.alert=A,1,1", "t.alert.a.limit=1", "t.alert.a.burst=1", "t.alert=B,1,1"});
        auto over = parse(alert_root, {"t.alert.a.limit=9"}, 100, "site.conf");
        base.erase(base.begin() + 1);
        base.insert(base.end(), over.begin(), over.end());
        const auto s = assemble_config_definitions(alert_root, base, line_len, alert_rules);
        CHECK(lines_of(s) == (vec{"A,1,1", "a:burst=1,limit=9", "B,1,1"}));

        if (s.definitions.size() == 3) {
            CHECK(s.definitions[1].seq() == 3 && s.definitions[1].last_seq() == 100);
            CHECK(s.definitions[1].file() == "t.conf" && s.definitions[1].file_line() == 3);
        }
    }

    // Any option names when the root lists none; name= only from a valued root line
    {
        const auto s = assemble_with(src_root, {"kismet.source.Wlan0.channels=1,6", "kismet.source.wlan0.type=x"},
                implicit_any);
        CHECK(s.errors.empty());
        CHECK(lines_of(s) == vec{"Wlan0:channels=\"1,6\",type=x"});
        CHECK(lines_of(assemble_with(src_root, {"kismet.source.up.type=x", "kismet.source.up=wlan0"}, implicit_any)) ==
                vec{"wlan0:name=up,type=x"});
    }

    // Without implicit_root the same lines are rejected, as T-271 does
    {
        const auto s = assemble_with(alert_root, {"t.alert.apspoof.limit=1"}, unnamed_rooted);
        CHECK(s.definitions.empty());
        CHECK(all_errors(s) == "Ignoring config group under t.alert with options but no t.alert.<label> line: "
                "apspoof (t.conf:1)\n");
    }

    // Problems in an implicit group: the group is left out whole, at its first option's line
    {
        const std::string m = "MARK3R";
        auto e = parse(alert_root, {"t.alert.a.limit=" + m, "t.alert.a.burst=" + m, "t.alert.b.limit=\"\"",
                "t.alert.c.limit=1"});
        e[1].overlong = true;
        e[1].value.clear();
        const auto s = assemble_config_definitions(alert_root, e, line_len, alert_rules);
        CHECK(lines_of(s) == vec{"c:limit=1"});
        CHECK(s.errors.size() == 2);
        CHECK(contains(all_errors(s), "Ignoring config group t.alert.a: it is longer than"));
        CHECK(contains(all_errors(s), "Ignoring config group t.alert.b: an option value is empty (t.conf:3)"));
        CHECK(!contains(all_errors(s), m));
    }

    // Implicit groups count toward the group cap like any other
    {
        vec lines;
        for (size_t i = 0; i <= max_config_definition_groups; i++)
            lines.push_back("t.alert.g" + std::to_string(i) + ".limit=hunter2");

        const auto s = assemble_with(alert_root, lines, alert_rules);
        CHECK(s.definitions.size() == max_config_definition_groups);
        CHECK(s.errors.size() == 1 && contains(all_errors(s), "More than 1024 config groups under t.alert"));
        CHECK(!contains(all_errors(s), "hunter2"));
    }

    // Bad labels are still never echoed
    {
        const auto s = assemble_with(alert_root, {"t.alert.0a.limit=1", "t.alert.a b.limit=1", "t.alert.ok.limit=1"},
                alert_rules);
        CHECK(lines_of(s) == vec{"ok:limit=1"});
        CHECK(s.errors.size() == 1 && !contains(all_errors(s), "0a") && !contains(all_errors(s), "a b"));
    }
}

// reject_fatal: every group left out is reported in fatal instead of errors, "Invalid" for
// "Ignoring", with the same locations and no value; other errors and the definitions are as without
static void test_reject_fatal() {
    static constexpr config_group_root fatal_rules{"", false, true, {"burst", "limit"}, true};
    static constexpr config_group_root fatal_rooted{"", false, false, {}, true};
    const std::string m = "MARK3R";

    const auto as_fatal = [](std::string e) {
        if (e.compare(0, 9, "Ignoring ") == 0)
            e = "Invalid " + e.substr(9);
        const auto rest = e.find("; ignoring the rest");
        if (rest != std::string::npos)
            e.erase(rest, 19);
        return e;
    };

    const std::vector<std::pair<const config_group_root *, vec>> cases{
        {&fatal_rules, {"t.alert.a.limt=" + m, "t.alert.ok.limit=1"}},
        {&fatal_rules, {"t.alert.0a.limit=" + m, "t.alert.ok.limit=1"}},
        {&fatal_rules, {"t.alert.a.limit=", "t.alert.a.burst=\"\""}},
        {&fatal_rules, {"t.alert.a=A:" + m}},
        {&fatal_rules, {"t.alert.a=", "t.alert.b.x.y=" + m}},
        {&fatal_rules, {"t.alert.a.limit=" + std::string(9000, 'x') + m}},
        {&fatal_rooted, {"t.alert.a.limit=" + m}},
        // Not left out: a root line twice stays an error
        {&fatal_rules, {"t.alert.a=B", "t.alert.a=C"}},
    };

    for (const auto& [rules, lines] : cases) {
        auto plain_rules = *rules;
        plain_rules.reject_fatal = false;

        const auto f = assemble_with(alert_root, lines, *rules);
        const auto p = assemble_with(alert_root, lines, plain_rules);

        CHECK_IN(p.fatal.empty(), lines[0]);
        CHECK_IN(lines_of(f) == lines_of(p), lines[0]);

        vec want_fatal;
        vec want_errors;

        for (const auto& e : p.errors) {
            if (contains(e, "set more than once"))
                want_errors.push_back(e);
            else
                want_fatal.push_back(as_fatal(e));
        }

        CHECK_IN(f.fatal == want_fatal, lines[0]);
        CHECK_IN(f.errors == want_errors, lines[0]);

        for (const auto& e : f.fatal)
            CHECK_IN(!contains(e, m) && !contains(e, "Ignoring") && contains(e, "t.conf:"), e);
    }

    // The group cap
    {
        vec lines;
        for (size_t i = 0; i <= max_config_definition_groups; i++)
            lines.push_back("t.alert.g" + std::to_string(i) + ".limit=1");

        const auto s = assemble_with(alert_root, lines, fatal_rules);
        CHECK(s.errors.empty() && s.fatal.size() == 1);
        CHECK(s.fatal.size() == 1 && s.fatal[0] == "More than 1024 config groups under t.alert (t.conf:1025)");
    }

    // Good lines alone: nothing reported
    {
        const auto s = assemble_with(alert_root, {"t.alert=A,1,1", "t.alert.a.limit=1", "t.alert.B=x"}, fatal_rules);
        CHECK(s.errors.empty() && s.fatal.empty() && s.definitions.size() == 3);
    }
}

// label_names off: a valued root line is the header and adds nothing
static void test_label_names_off() {
    CHECK(lines_of(assemble_with(src_root, {"kismet.source.uplink=wlan0"}, unnamed_rooted)) == vec{"wlan0"});
    CHECK(lines_of(assemble_with(src_root, {"kismet.source.uplink=wlan0", "kismet.source.uplink.type=x"},
                    unnamed_rooted)) == vec{"wlan0:type=x"});
    CHECK(lines_of(assemble_with(alert_root, {"t.alert.x=Y", "t.alert.x.limit=1"}, alert_rules)) == vec{"Y:limit=1"});

    // A written name is an option like any other where any option is allowed
    CHECK(lines_of(assemble_with(src_root, {"kismet.source.uplink=wlan0", "kismet.source.uplink.name=n"},
                    unnamed_rooted)) == vec{"wlan0:name=n"});

    // The label still keeps its case for label()
    const auto s = assemble_with(src_root, {"kismet.source.UpLink=wlan0"}, unnamed_rooted);
    CHECK(s.definitions.size() == 1 && s.definitions[0].label() == "UpLink");
}

// An option a root doesn't list rejects its group, naming the allowed options but never the line's
// name or value
static void test_allowlist() {
    const std::string m = "MARK3R";

    {
        const auto s = assemble_with(alert_root, {"t.alert.good.limit=1", "t.alert.apspoof.limt=" + m,
                "t.alert.apspoof.burst=" + m, "t.alert=one," + m}, alert_rules);
        CHECK(lines_of(s) == (vec{"good:limit=1", "one," + m}));
        CHECK(all_errors(s) == "Ignoring config group t.alert.apspoof: an option name isn't one of burst, limit "
                "(t.conf:2)\n");
        CHECK(!contains(all_errors(s), m) && !contains(all_errors(s), "limt"));
    }

    // Option names are lowercased keys, so any case of an allowed name is allowed
    CHECK(lines_of(assemble_with(alert_root, {"t.alert.a.LIMIT=1", "t.alert.a.Burst=2"}, alert_rules)) ==
            vec{"a:burst=2,limit=1"});

    // name isn't listed for alerts, so a written one is unknown too
    CHECK(assemble_with(alert_root, {"t.alert.a.limit=1", "t.alert.a.name=x"}, alert_rules).definitions.empty());

    // Every kind of problem in one group, in one message, the unknown names after the bad ones
    {
        const auto s = assemble_with(alert_root, {"t.alert.a.b-c=" + m, "t.alert.a.x=" + m, "t.alert.a.y=" + m,
                "t.alert.a.limit=\"\""}, alert_rules);
        CHECK(s.errors.size() == 1);
        CHECK(contains(all_errors(s), "an option name isn't one level of a-z, 0-9 and _ (at most 64) (t.conf:1); "
                    "an option name isn't one of burst, limit (t.conf:2, t.conf:3); an option value is empty (t.conf:4)"));
        CHECK(!contains(all_errors(s), m));
    }

    // With label_names and a list, the added name is the root line's and needs name listed
    CHECK(lines_of(assemble_with(src_root, {"kismet.source.up=wlan0", "kismet.source.up.type=x"}, named_listed)) ==
            vec{"wlan0:name=up,type=x"});
    CHECK(assemble_with(src_root, {"kismet.source.up=wlan0", "kismet.source.up.hop=x"}, named_listed)
            .definitions.empty());
}

// last_seq: a one-line value's own position; a group's latest line
static void test_last_seq() {
    const auto s = assemble(src_root, {"kismet.source=one", "kismet.source.b", "kismet.source.b.x=1",
            "kismet.source=two", "kismet.source.b.y=1"});
    CHECK(lines_of(s) == (vec{"one", "b:x=1,y=1", "two"}));

    if (s.definitions.size() == 3) {
        CHECK(s.definitions[0].seq() == 1 && s.definitions[0].last_seq() == 1);
        CHECK(s.definitions[1].seq() == 2 && s.definitions[1].last_seq() == 5);
        CHECK(s.definitions[2].seq() == 4 && s.definitions[2].last_seq() == 4);
    }

    // A root line after its options is the latest line
    const auto r = assemble(src_root, {"kismet.source.b.x=1", "kismet.source.b"});
    CHECK(r.definitions.size() == 1 && r.definitions[0].seq() == 2 && r.definitions[0].last_seq() == 2);

    // Not from a config file
    const auto d = config_definition::from_line("wlan0");
    CHECK(d.seq() == 0 && d.last_seq() == 0);
}

int main() {
    test_charsets();
    test_locations_text();
    test_basic();
    test_label_name();
    test_equivalence();
    test_stable_identity();
    test_rejections();
    test_messages();
    test_caps();
    test_ordering();
    test_generated();
    test_override_drops();
    test_override_stray_lines();
    test_real_rows();
    test_implicit_root();
    test_reject_fatal();
    test_label_names_off();
    test_allowlist();
    test_last_seq();

    // T-271's cases above ran through the real kismet.source and kismet.gps rows
    CHECK(real_row_runs > 2000);

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    printf("config_definition groups: all tests passed\n");
    return 0;
}
