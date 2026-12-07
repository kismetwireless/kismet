/* Tests for the config option name table: its shape, its lookups, and that it covers
 * exactly the option names master reads (legacy.txt).
 *
 *   make test/config_names/names_test && test/config_names/names_test [legacy.txt]
 */

#include "config.h"

#include <cstdio>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "config_names.h"

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

#define CHECK_NAME(c, n) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed for %s\n", __FILE__, __LINE__, #c, \
                std::string{n}.c_str()); \
        failures++; \
    } \
} while (0)

static_assert(find_legacy_config_name("channel_hop")->name == "kismet.channels.hop");
static_assert(!find_legacy_config_name("kismet.channels.hop"));
static_assert(*legacy_config_name("httpd.port") == "httpd_port");
static_assert(!legacy_config_name("httpd_port"));

// Names master reads that aren't old names in the table: retired, or still a key of their own
static const std::set<std::string> not_aliased{
    "server_announce",
};

// Read as one value by master, and as a list now: on when any of the two names is true
static const std::set<std::string> read_as_list{
    "dontbeevil",
    "hidedata",
};

// Lowercase segments of [a-z0-9_] joined by dots, at least two, none starting with a digit
static bool good_name(std::string_view n) {
    size_t segments = 0;
    size_t seglen = 0;

    for (size_t i = 0; i <= n.size(); i++) {
        if (i == n.size() || n[i] == '.') {
            if (seglen == 0)
                return false;
            segments++;
            seglen = 0;
            continue;
        }

        const auto c = n[i];

        if (seglen == 0 && c >= '0' && c <= '9')
            return false;

        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'))
            return false;

        seglen++;
    }

    return segments >= 2;
}

static bool good_legacy(std::string_view n) {
    if (n.empty())
        return false;

    for (const auto c : n) {
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'))
            return false;
    }

    return true;
}

static void test_good_name() {
    CHECK(good_name("kismet.server.name"));
    CHECK(good_name("dot11.country_ie_full"));
    CHECK(!good_name("kismet"));
    CHECK(!good_name("kismet..name"));
    CHECK(!good_name(".kismet.name"));
    CHECK(!good_name("kismet.name."));
    CHECK(!good_name("dot11.11d"));
    CHECK(!good_name("Kismet.name"));
    CHECK(!good_name("kismet.na-me"));
}

static void test_shape() {
    std::map<std::string_view, std::vector<config_name_alias>> by_name;

    for (size_t i = 0; i < config_name_aliases.size(); i++) {
        const auto& a = config_name_aliases[i];

        if (i > 0)
            CHECK_NAME(config_name_aliases[i - 1].legacy < a.legacy, a.legacy);

        CHECK_NAME(good_legacy(a.legacy), a.legacy);
        CHECK_NAME(good_name(a.name), a.name);
        CHECK_NAME(a.legacy != a.name, a.legacy);

        by_name[a.name].push_back(a);
    }

    // No old name is also a new name, and no new name is both a leaf and a namespace
    for (const auto& a : config_name_aliases) {
        CHECK_NAME(by_name.find(a.legacy) == by_name.end(), a.legacy);

        const auto prefix = std::string{a.name} + ".";
        auto ni = by_name.lower_bound(prefix);
        CHECK_NAME(ni == by_name.end() || ni->first.substr(0, prefix.size()) != prefix, a.name);
    }

    // Old names that share a name agree on its kind, and exactly one is written back
    for (const auto& [name, rows] : by_name) {
        size_t preferred = 0;

        for (const auto& r : rows) {
            CHECK_NAME(r.kind == rows[0].kind, r.legacy);
            if (r.preferred)
                preferred++;
        }

        CHECK_NAME(preferred == 1, name);
    }

    // The four directives keep their names
    CHECK(find_legacy_config_name("include")->name == "config.include");
    CHECK(find_legacy_config_name("opt_include")->name == "config.opt_include");
    CHECK(find_legacy_config_name("opt_override")->name == "config.opt_override");
    CHECK(find_legacy_config_name("opt_override_dir")->name == "config.opt_override_dir");

    size_t directives = 0;
    for (const auto& a : config_name_aliases) {
        if (a.kind == config_name_kind::directive)
            directives++;
    }
    CHECK(directives == 4);
}

// Group roots are lists and the documented exceptions to "a leaf or a namespace": the keys under
// them, and under their old names, are definition data, so no name in the table may sit there
static void test_group_roots() {
    CHECK(config_group_roots.size() == 5);

    // Alert rates: no root line needed, the label is the alert name (no name=), limit and burst only
    {
        const auto i = config_group_root_index("alerts.rate");
        CHECK(i.has_value());

        if (i) {
            const auto& r = config_group_roots[*i];
            CHECK(!r.label_names && r.implicit_root && !r.any_option());
            CHECK(r.reject_fatal);
            CHECK(r.allows_option("burst") && r.allows_option("limit"));
            CHECK(!r.allows_option("name") && !r.allows_option("throttle") && !r.allows_option(""));
        }
    }

    // SSID rules: as rates, the label is the rule name; ssid, and validmacs for APSPOOF
    for (const auto root : {"alerts.apspoof.rule", "alerts.ssidcanary.rule"}) {
        const auto i = config_group_root_index(root);
        CHECK_NAME(i.has_value(), root);

        if (!i)
            continue;

        const auto& r = config_group_roots[*i];
        const bool apspoof = std::string_view{root} == "alerts.apspoof.rule";
        CHECK_NAME(!r.label_names && r.implicit_root && !r.any_option() && r.reject_fatal, root);
        CHECK_NAME(r.allows_option("ssid") && r.allows_option("validmacs") == apspoof, root);
        CHECK_NAME(!r.allows_option("name") && !r.allows_option("limit") && !r.allows_option(""), root);
    }

    // The rows' rules: sources and GPS read groups as T-271 did
    for (const auto root : {"kismet.gps", "kismet.source"}) {
        const auto i = config_group_root_index(root);
        CHECK_NAME(i.has_value(), root);

        if (!i)
            continue;

        const auto& r = config_group_roots[*i];
        CHECK_NAME(r.name == root, root);
        CHECK_NAME(r.label_names, root);
        CHECK_NAME(!r.implicit_root, root);
        CHECK_NAME(!r.reject_fatal, root);
        CHECK_NAME(r.any_option(), root);

        for (const auto o : r.options)
            CHECK_NAME(o.empty(), root);
    }

    // The static_asserts again, at run time for the message
    CHECK(config_names_detail::group_roots_sorted(config_group_roots));
    CHECK(config_names_detail::group_root_options_all_valid(config_group_roots));
    CHECK(config_names_detail::group_roots_disjoint(config_group_roots));

    for (size_t i = 0; i < config_group_roots.size(); i++)
        CHECK_NAME(config_group_root_index(config_group_roots[i].name) == i, config_group_roots[i].name);

    CHECK(!config_group_root_index("kismet.sources"));
    CHECK(!config_group_root_index("kismet"));
    CHECK(!config_group_root_index("Kismet.source"));
    CHECK(!config_group_root_index(""));
    CHECK(!config_group_root_index("source"));

    // The checks catch a table that breaks them
    {
        constexpr auto unsorted = std::to_array<config_group_root>({{"b", true, false, {}}, {"a", true, false, {}}});
        constexpr auto twice = std::to_array<config_group_root>({{"a", true, false, {}}, {"a", true, false, {}}});
        constexpr auto nested = std::to_array<config_group_root>({{"a.b", true, false, {}}, {"a.b.c", true, false, {}}});
        constexpr auto sibling = std::to_array<config_group_root>({{"a.b", true, false, {}}, {"a.bc", true, false, {}}});
        constexpr auto bad_opt = std::to_array<config_group_root>({{"a", false, true, {"x-y"}}});
        static_assert(!config_names_detail::group_roots_sorted(unsorted));
        static_assert(!config_names_detail::group_roots_sorted(twice));
        static_assert(!config_names_detail::group_roots_disjoint(nested));
        static_assert(config_names_detail::group_roots_disjoint(sibling));
        static_assert(!config_names_detail::group_root_options_all_valid(bad_opt));
    }

    for (const auto& gr : config_group_roots) {
        const auto root = gr.name;
        const auto row = find_config_name(root);
        CHECK_NAME(row && row->kind == config_name_kind::multi, root);

        const auto legacy = legacy_config_name(root);
        CHECK_NAME(legacy.has_value(), root);

        const auto under = std::string{root} + ".";
        const auto under_legacy = std::string{legacy.value_or(root)} + ".";

        for (const auto& a : config_name_aliases) {
            for (const auto n : {a.name, a.legacy}) {
                CHECK_NAME(n.substr(0, under.size()) != under, n);
                CHECK_NAME(n.substr(0, under_legacy.size()) != under_legacy, n);
            }
        }
    }

    // A neighbouring namespace is fine, and is not under the root
    CHECK(find_config_name("kismet.sources.retry").has_value());
    CHECK(std::string_view{"kismet.sources.retry"}.substr(0, 14) != "kismet.source.");
}

static void test_lookups() {
    for (const auto& a : config_name_aliases) {
        // Look up through a temporary; the result must point into the table, not the argument
        const auto row = find_legacy_config_name(std::string{a.legacy});
        CHECK_NAME(row.has_value(), a.legacy);

        if (row) {
            CHECK_NAME(row->legacy.data() == a.legacy.data(), a.legacy);
            CHECK_NAME(row->name.data() == a.name.data(), a.legacy);
            CHECK_NAME(row->kind == a.kind, a.legacy);
        }

        // A new name is never an old one
        CHECK_NAME(!find_legacy_config_name(std::string{a.name}), a.name);

        const auto legacy = legacy_config_name(std::string{a.name});
        CHECK_NAME(legacy.has_value(), a.name);

        if (legacy) {
            CHECK_NAME(find_legacy_config_name(*legacy)->name == a.name, a.name);
            if (a.preferred)
                CHECK_NAME(legacy->data() == a.legacy.data(), a.name);
        }
    }

    // The table is lowercase; config_file lowercases keys before looking them up
    CHECK(!find_legacy_config_name("Channel_Hop"));
    CHECK(!find_legacy_config_name(""));
    CHECK(!find_legacy_config_name("channel_ho"));
    CHECK(!find_legacy_config_name("channel_hopx"));
    CHECK(!find_legacy_config_name("zzzz"));
    CHECK(!find_legacy_config_name(std::string_view{"channel_hop\0", 12}));
    CHECK(!legacy_config_name(""));
    CHECK(!legacy_config_name("kismet"));
    CHECK(!legacy_config_name("kismet.channels"));
}

// Old names that share one name: the one written back is the newer, documented one
static void test_merged() {
    const std::vector<std::pair<std::string_view, std::string_view>> merged{
        {"device_location_signal_threshold_dbm", "device_location_signal_threshold"},
        {"environment_history", "system_thermal_history"},
        {"environment_max_sensors", "system_thermal_max_sensors"},
        {"hidedata", "dontbeevil"},
        {"kis_log_datasources_rate", "kis_log_datasource_rate"},
        {"packet_backlog_warning", "packet_log_warning"},
        {"server_name", "servername"},
    };

    std::map<std::string_view, size_t> per_name;
    for (const auto& a : config_name_aliases)
        per_name[a.name]++;

    size_t shared = 0;
    for (const auto& [name, count] : per_name) {
        CHECK_NAME(count <= 2, name);
        if (count > 1)
            shared++;
    }
    CHECK(shared == merged.size());

    for (const auto& [preferred, other] : merged) {
        const auto p = find_legacy_config_name(preferred);
        const auto o = find_legacy_config_name(other);
        CHECK_NAME(p && o && p->name == o->name, other);
        CHECK_NAME(p && p->preferred, preferred);
        CHECK_NAME(o && !o->preferred, other);
        if (p)
            CHECK_NAME(legacy_config_name(p->name) == preferred, preferred);
    }

    CHECK(find_legacy_config_name("hidedata")->kind == config_name_kind::multi);

    // Only the privacy switch is added to by overrides, and only under its stored name
    static_assert(config_override_appends("dot11.hide_data"));
    CHECK(!config_override_appends("hidedata"));
    CHECK(!config_override_appends("dontbeevil"));
    CHECK(!config_override_appends("dot11.wepkey"));
    CHECK(!config_override_appends(""));
}

// legacy.txt: every name master reads, with its kind and its new name
static void test_master_names(const std::string& path) {
    std::ifstream f(path);
    CHECK_NAME(f.good(), path);
    if (!f.good())
        return;

    std::set<std::string> seen;
    std::string line;

    while (std::getline(f, line)) {
        if (line.empty() || line[0] == '#')
            continue;

        std::istringstream ls(line);
        std::string name, kind, newname;
        ls >> name >> kind >> newname;

        CHECK_NAME(seen.insert(name).second, name);

        const auto row = find_legacy_config_name(name);

        if (not_aliased.count(name)) {
            CHECK_NAME(!row, name);
            continue;
        }

        CHECK_NAME(row.has_value(), name);
        if (!row)
            continue;

        const auto expect = (kind == "multi" || read_as_list.count(name)) ? config_name_kind::multi :
            kind == "directive" ? config_name_kind::directive : config_name_kind::single;
        CHECK_NAME(kind == "single" || kind == "multi" || kind == "directive", name);
        CHECK_NAME(row->kind == expect, name);

        // The approved mapping, kept apart from the table so an edit to one shows in the other
        CHECK_NAME(row->name == newname, name);
    }

    // None missing and none extra
    CHECK(seen.size() == config_name_aliases.size() + not_aliased.size());

    for (const auto& a : config_name_aliases)
        CHECK_NAME(seen.count(std::string{a.legacy}), a.legacy);

    for (const auto& n : not_aliased)
        CHECK_NAME(seen.count(n), n);
}

static std::string default_fixture() {
    std::string f{__FILE__};
    auto slash = f.rfind('/');
    return (slash == std::string::npos ? std::string{"."} : f.substr(0, slash)) + "/legacy.txt";
}

int main(int argc, char *argv[]) {
    test_good_name();
    test_shape();
    test_group_roots();
    test_lookups();
    test_merged();
    test_master_names(argc > 1 ? argv[1] : default_fixture());

    if (failures) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }

    printf("config_names: all tests passed (%zu names)\n", config_name_aliases.size());
    return 0;
}
