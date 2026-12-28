/* Tests for config option names in config_file: every old name and its namespaced name read,
 * set, override, include and save alike; the old-name warning and the conflict message never
 * hold a value.  Source and GPS definitions, one-line and tree groups, read from real files.
 * Alert rates and SSID rules of the shipped config read as the old readers read them, and with
 * site overrides.  A CRLF config reads as its LF copy.
 *
 *   make test/config_names/config_test && test/config_names/config_test [legacy.txt]
 *   or test/config_names/run.sh
 */

#include "config.h"

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <tuple>
#include <vector>
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../alert_config/rate_oracle.h"
#include "../alert_config/rule_oracle.h"
#include "alert_config.h"
#include "configfile.h"
#include "entrytracker.h"
#include "eventbus.h"
#include "globalregistry.h"
#include "kis_net_beast_httpd.h"
#include "messagebus.h"
#include "phy_80211_bssid_list.h"
#include "timetracker.h"
#include "uuid.h"

// The web server isn't linked; the entry tracker and event bus only register their routes
// with it once it starts, which it never does here
const std::string kis_net_beast_httpd::RO_ROLE{"readonly"};

void kis_net_beast_httpd::register_route(const std::string&, const std::list<std::string>&,
        const std::string&, const std::list<std::string>&, std::shared_ptr<kis_net_web_endpoint>,
        kis_net_route_effect) {
    abort();
}

void kis_net_beast_httpd::register_websocket_route(const std::string&, const std::string&,
        const std::list<std::string>&, std::shared_ptr<kis_net_web_endpoint>) {
    abort();
}

void kis_net_web_function_endpoint::handle_request(std::shared_ptr<kis_net_beast_httpd_connection>) { abort(); }
void kis_net_web_websocket_endpoint::handle_request(std::shared_ptr<kis_net_beast_httpd_connection>) { abort(); }
void kis_net_web_websocket_endpoint::close() { abort(); }
void kis_net_web_websocket_endpoint::close_impl() { abort(); }
void kis_net_web_websocket_endpoint::start_read(std::shared_ptr<kis_net_web_websocket_endpoint>) { abort(); }
void kis_net_web_websocket_endpoint::on_write(const std::string&) { abort(); }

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

static std::string tmpdir;
static unsigned int file_seq = 0;

static std::string path_of(const std::string& name) {
    return tmpdir + "/" + name;
}

static void write_file(const std::string& path, const std::string& text) {
    std::ofstream f(path);
    f << text;
}

// A new file in the test dir holding text
static std::string conf(const std::string& text) {
    auto p = path_of(fmt::format("c{}.conf", file_seq++));
    write_file(p, text);
    return p;
}

static std::string read_file(const std::string& path) {
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

static bool contains(const std::string& s, const std::string& what) {
    return s.find(what) != std::string::npos;
}

static std::string all_reports(config_file& cf) {
    std::string r;
    for (const auto& m : cf.legacy_name_reports(true))
        r += m + "\n";
    return r;
}

static std::string all_uses(config_file& cf) {
    std::string r;
    for (const auto& u : cf.legacy_name_uses())
        r += u + "\n";
    return r;
}

using vec = std::vector<std::string>;

// Every getter reads an option under either name
static void check_getters(const config_name_alias& a, const std::string& lname, const std::string& nname) {
    {
        config_file cf;
        cf.parse_config(conf(lname + "=true\n"));
        CHECK_NAME(cf.fetch_opt_bool(std::string{a.legacy}, 0) == 1, a.legacy);
        CHECK_NAME(cf.fetch_opt_bool(std::string{a.name}, 0) == 1, a.legacy);
        CHECK_NAME(cf.fetch_opt_as<std::string>(std::string{a.name}, "") == "true", a.legacy);
    }

    {
        config_file cf;
        cf.parse_config(conf(nname + "=42\n"));
        CHECK_NAME(cf.fetch_opt_uint(std::string{a.legacy}, 0) == 42, a.legacy);
        CHECK_NAME(cf.fetch_opt_ulong(std::string{a.name}, 0) == 42, a.legacy);
        CHECK_NAME(cf.fetch_opt_int(std::string{a.legacy}, 0) == 42, a.legacy);
        CHECK_NAME(cf.fetch_opt_as<double>(std::string{a.name}, 0) == 42.0, a.legacy);
        CHECK_NAME(cf.fetch_opt_dirty(std::string{a.legacy}) == 1, a.legacy);
        CHECK_NAME(cf.fetch_opt_dirty(std::string{a.name}) == 1, a.legacy);
    }

    {
        config_file cf;
        cf.parse_config(conf(lname + "=/var/tmp/x\n"));
        CHECK_NAME(cf.fetch_opt_path(std::string{a.name}, "/dfl") == "/var/tmp/x", a.legacy);
        CHECK_NAME(cf.fetch_opt_dfl(std::string{a.legacy}, "dfl") == "/var/tmp/x", a.legacy);
    }
}

// For every row of the table, generated from the table itself
static void test_every_row() {
    for (const auto& a : config_name_aliases) {
        if (a.kind == config_name_kind::directive)
            continue;

        const std::string lname{a.legacy};
        const std::string nname{a.name};

        // Read under either name, fetched under either name
        for (const auto& written : {lname, nname}) {
            config_file cf;
            cf.parse_config(conf(written + "=v1\n"));
            CHECK_NAME(cf.fetch_opt(lname) == "v1", written);
            CHECK_NAME(cf.fetch_opt(nname) == "v1", written);
            CHECK_NAME(cf.fetch_opt_vec(lname) == vec{"v1"}, written);

            const auto src = cf.fetch_opt_vec_sourced(nname);
            CHECK_NAME(src.size() == 1 && src[0].key == written && src[0].line == 1, written);
        }

        check_getters(a, lname, nname);

        if (a.kind == config_name_kind::single) {
            // An override under one name replaces the base value under the other
            for (const auto& [base, over] : {std::pair{lname, nname}, std::pair{nname, lname}}) {
                config_file cf;
                const auto o = conf(over + "=b\n");
                cf.parse_config(conf(base + "=a\nopt_override=" + o + "\n"));
                CHECK_NAME(cf.fetch_opt(lname) == "b", base);
                CHECK_NAME(cf.fetch_opt_vec(nname) == vec{"b"}, base);
            }
        } else {
            // A list under both names holds every value, in load order
            for (const auto& [first, second] : {std::pair{lname, nname}, std::pair{nname, lname}}) {
                config_file cf;
                const auto inc = conf(second + "=b\n");
                cf.parse_config(conf(first + "=a\ninclude=" + inc + "\n" + first + "=c\n"));
                CHECK_NAME(cf.fetch_opt_vec(lname) == (vec{"a", "b", "c"}), first);
                CHECK_NAME(cf.fetch_opt_vec(nname) == (vec{"a", "b", "c"}), first);

                // An append-only override under the other name appends
                config_file ap;
                const auto o = conf(second + "+=d\n" + second + " += e\n");
                ap.parse_config(conf(first + "=a\nopt_override=" + o + "\n"));
                CHECK_NAME(ap.fetch_opt_vec(nname) == (vec{"a", "d", "e"}), first);
            }
        }

        // Set under one name, read and dirty under the other
        {
            config_file cf;
            cf.set_opt(lname, std::string{"s"}, 1);
            CHECK_NAME(cf.fetch_opt(nname) == "s", lname);
            CHECK_NAME(cf.fetch_opt_dirty(nname) == 1, lname);
            cf.set_opt_dirty(nname, 0);
            CHECK_NAME(cf.fetch_opt_dirty(lname) == 0, lname);
            cf.set_opt(nname, 7, 1);
            CHECK_NAME(cf.fetch_opt_uint(lname, 0) == 7, lname);
            cf.set_opt_vec(lname, vec{"x", "y"}, 1);
            CHECK_NAME(cf.fetch_opt_vec(nname) == (vec{"x", "y"}), lname);
        }
    }
}

// The four directives work under either name; a plain file refuses both
static void test_directives() {
    for (const auto& name : {"include", "config.include"}) {
        config_file cf;
        const auto inc = conf("marker=1\n");
        cf.parse_config(conf(std::string{name} + "=" + inc + "\n"));
        CHECK_NAME(cf.fetch_opt("marker") == "1", name);
    }

    for (const auto& name : {"opt_include", "config.opt_include"}) {
        config_file cf;
        const auto inc = conf("marker=2\n");
        cf.parse_config(conf(std::string{name} + "=" + inc + "\n"));
        CHECK_NAME(cf.fetch_opt("marker") == "2", name);
    }

    for (const auto& name : {"opt_override", "config.opt_override"}) {
        config_file cf;
        const auto o = conf("marker=over\n");
        cf.parse_config(conf("marker=base\n" + std::string{name} + "=" + o + "\n"));
        CHECK_NAME(cf.fetch_opt("marker") == "over", name);
    }

    for (const auto& name : {"opt_override_dir", "config.opt_override_dir"}) {
        config_file cf;
        const auto dir = path_of(fmt::format("d{}", file_seq++));
        CHECK(mkdir(dir.c_str(), 0700) == 0);
        write_file(dir + "/10-a.conf", "marker=dir\n");
        cf.parse_config(conf("marker=base\n" + std::string{name} + "=" + dir + "\n"));
        CHECK_NAME(cf.fetch_opt("marker") == "dir", name);
        unlink((dir + "/10-a.conf").c_str());
        rmdir(dir.c_str());
    }

    // A plain file (the saved login) refuses every directive under either name
    for (const auto& name : {"include", "config.include", "opt_include", "config.opt_include",
            "opt_override", "config.opt_override", "opt_override_dir", "config.opt_override_dir"}) {
        config_file cf;
        cf.set_plain(true);
        const auto inc = conf("marker=3\n");
        cf.parse_config(conf(std::string{name} + "=" + inc + "\nhttpd_username=u\n"));
        CHECK_NAME(cf.fetch_opt("marker") == "", name);
        CHECK_NAME(cf.fetch_opt("httpd.username") == "u", name);
    }

    // Directives match as written, as before: Include= is an ordinary key that does nothing
    for (const auto& name : {"Include", "Config.Include", "OPT_INCLUDE"}) {
        config_file cf;
        const auto inc = conf("marker=4\n");
        cf.parse_config(conf(std::string{name} + "=" + inc + "\n"));
        CHECK_NAME(cf.fetch_opt("marker") == "", name);
    }
}

// Mixed case, spaces, and per-source options inside a value
static void test_parse_side() {
    config_file cf;
    const auto o = conf("log_types += wiglecsv\n");
    cf.parse_config(conf("Channel_Hop=false\nKISMET.Channels.Hop_Speed=5/sec\n"
                "logging.types=kismet\n"
                "source=wlan0:channel_hop=false,name=Foo,channels=\"1,6,11\"\n"
                "opt_override=" + o + "\n"));

    CHECK(cf.fetch_opt_bool("kismet.channels.hop", 1) == 0);
    CHECK(cf.fetch_opt_bool("CHANNEL_HOP", 1) == 0);
    CHECK(cf.fetch_opt("channel_hop_speed") == "5/sec");
    CHECK(cf.fetch_opt_vec("log_types") == (vec{"kismet", "wiglecsv"}));

    // The value is never touched, even where it names a source option that is also an old name
    CHECK(cf.fetch_opt_vec("kismet.source") == vec{"wlan0:channel_hop=false,name=Foo,channels=\"1,6,11\""});

    const auto src = cf.fetch_opt_vec_sourced("source");
    CHECK(src.size() == 1 && src[0].key == "source");

    const auto hop = cf.fetch_opt_vec_sourced("kismet.channels.hop");
    CHECK(hop.size() == 1 && hop[0].key == "Channel_Hop");

    // Keys that aren't in the table are unchanged
    config_file other;
    other.parse_config(conf("Some_Plugin_Key=1\n"));
    CHECK(other.fetch_opt("some_plugin_key") == "1");
}

// Plugin manifests and other files that aren't Kismet configs keep their keys
static void test_names_off() {
    config_file cf;
    cf.set_config_names(false);
    const auto inc = conf("marker=5\n");
    const auto inc2 = conf("marker2=6\n");
    cf.parse_config(conf("name=Plugin\nversion=1.0\nsource=x\nchannel_hop=false\n"
                "include=" + inc + "\nconfig.include=" + inc2 + "\n"));

    CHECK(cf.fetch_opt("name") == "Plugin");
    CHECK(cf.fetch_opt("version") == "1.0");
    CHECK(cf.fetch_opt("source") == "x");
    CHECK(cf.fetch_opt("kismet.source") == "");
    CHECK(cf.fetch_opt("kismet.channels.hop") == "");
    CHECK(cf.fetch_opt("marker") == "5");
    CHECK(cf.fetch_opt("marker2") == "");
    CHECK(cf.fetch_opt("config.include") == inc2);
    CHECK(cf.legacy_name_reports(true).empty());

    // Saved as written
    const auto p = path_of("names_off_save.conf");
    config_file sv;
    sv.set_config_names(false);
    sv.set_opt("kismet.source", std::string{"y"}, 1);
    CHECK(sv.save_config(p) == 1);
    CHECK(read_file(p) == "kismet.source=y\n");
    unlink(p.c_str());
}

// legacy.txt: every name master reads reads the same under its old and its new name
static void test_master_names(const std::string& path) {
    std::ifstream f(path);
    CHECK_NAME(f.good(), path);

    std::string line;
    size_t n = 0;

    while (std::getline(f, line)) {
        if (line.empty() || line[0] == '#')
            continue;

        std::istringstream ls(line);
        std::string name, kind, newname;
        ls >> name >> kind >> newname;

        if (kind == "directive")
            continue;

        const auto value = fmt::format("value-{}", n++);
        config_file cf;
        cf.parse_config(conf(name + "=" + value + "\n"));

        CHECK_NAME(cf.fetch_opt(name) == value, name);

        if (find_legacy_config_name(name))
            CHECK_NAME(cf.fetch_opt(newname) == value, name);
    }

    CHECK(n > 290);
}

static void test_legacy_warning() {
    // Old names, listed once each with the first place they were used, and never a value
    {
        config_file cf;
        const auto inc = conf("channel_hop=false\nserver_name=Box\nkismet.channels.hop_speed=5\n");
        const auto main = conf("# comment\nhttpd.port=2501\nchannel_hop=true\nhttpd_password=pw-secret-1\n"
                "httpd_jwt_key=jwt-secret-2\n"
                "webhook_endpoint=hook:url=http://192.0.2.1/,secret=hook-secret-3\n"
                "include=" + inc + "\n");
        cf.parse_config(main);

        // The record keeps each name once, at its first use
        const auto u = all_uses(cf);
        CHECK(cf.legacy_name_uses().size() == 6);
        CHECK(contains(u, fmt::format("channel_hop -> kismet.channels.hop ({}:3)", main)));
        CHECK(contains(u, fmt::format("httpd_password -> httpd.password ({}:4)", main)));
        CHECK(contains(u, fmt::format("httpd_jwt_key -> httpd.jwt.key ({}:5)", main)));
        CHECK(contains(u, fmt::format("webhook_endpoint -> webhooks.endpoint ({}:6)", main)));
        CHECK(contains(u, fmt::format("include -> config.include ({}:7)", main)));
        CHECK(contains(u, fmt::format("server_name -> kismet.server.name ({}:2)", inc)));
        CHECK(!contains(u, inc + ":1"));
        CHECK(!contains(u, "httpd.port ("));
        CHECK(!contains(u, "hop_speed"));

        // The warning is one short message naming only the files, and pointing at the docs
        const auto r = cf.legacy_name_reports(true);
        CHECK(r.size() == 1);

        const auto m = r.empty() ? std::string{} : r[0];
        CHECK(contains(m, fmt::format("Old config option names are used in {}, {}.", main, inc)));
        CHECK(contains(m, "/docs/readme/configuring/config_names/"));
        CHECK(!contains(m, " -> "));
        CHECK(!contains(m, "channel_hop"));
        CHECK(!contains(m, "more"));

        for (const auto& secret : {"pw-secret-1", "jwt-secret-2", "hook-secret-3", "Box", "192.0.2.1"})
            CHECK_NAME(!contains(m, secret) && !contains(u, secret), secret);

        // One report per startup
        CHECK(cf.legacy_name_reports(true).empty());
    }

    // Ten names shown, then a count
    {
        std::string text;
        size_t count = 0;
        for (const auto& a : config_name_aliases) {
            if (a.kind == config_name_kind::directive || !a.preferred)
                continue;
            text += std::string{a.legacy} + "=1\n";
            if (++count == 14)
                break;
        }

        // Fourteen old names in one file: one file in the warning, all fourteen in the record
        config_file cf;
        const auto f = conf(text);
        cf.parse_config(f);
        CHECK(cf.legacy_name_uses().size() == 14);
        const auto m = all_reports(cf);
        CHECK(contains(m, "Old config option names are used in " + f + ".  They still work"));
        CHECK(!contains(m, "more"));
    }

    // Five files shown, then a count
    {
        // A different old name in each file, since each name is recorded once
        std::string main_text = "kismet.channels.hop=true\n";
        std::vector<std::string> incs;
        for (const auto& a : config_name_aliases) {
            if (a.kind == config_name_kind::directive || !a.preferred)
                continue;
            incs.push_back(conf(std::string{a.legacy} + "=1\n"));
            main_text += "config.include=" + incs.back() + "\n";
            if (incs.size() == 12)
                break;
        }

        config_file cf;
        cf.parse_config(conf(main_text));
        const auto m = all_reports(cf);
        CHECK(contains(m, incs[0] + ", " + incs[1]));
        static_assert(config_file::max_reported_legacy_files == 5);
        CHECK(contains(m, incs[4] + ", and 7 more."));
        CHECK(!contains(m, incs[5]));
        CHECK(cf.legacy_name_uses().size() == 12);
    }

    // One old name
    {
        config_file cf;
        const auto f = conf("channel_hop=true\n");
        cf.parse_config(f);
        CHECK(all_reports(cf) == "Old config option names are used in " + f + ".  They still work; see "
                "https://www.kismetwireless.net/docs/readme/configuring/config_names/ for the new names.\n");
    }

    // Nothing for a config with only new names
    {
        config_file cf;
        const auto o = conf("httpd.port=2502\n");
        cf.parse_config(conf("kismet.channels.hop=true\nhttpd.port=2501\nconfig.opt_override=" + o + "\n"));
        CHECK(cf.legacy_name_reports(true).empty());
    }

    // Nothing for the saved login (plain) or the server uuid (read silently)
    {
        config_file login;
        login.set_plain(true);
        login.parse_config(conf("httpd_username=u\nhttpd_password=p\n"));
        CHECK(login.legacy_name_reports(true).empty());

        config_file uuid;
        uuid.parse_config_silent(conf("server_uuid=00000000-0000-0000-0000-000000000000\n"));
        CHECK(uuid.legacy_name_reports(true).empty());
    }

    // Old names used only in an override are reported too
    {
        config_file cf;
        const auto o = conf("tracker_max_devices=10\n");
        const auto f = conf("tracker.devices.max=5\nopt_override=" + o + "\n");
        cf.parse_config(f);
        const auto u = all_uses(cf);
        CHECK(contains(u, "tracker_max_devices -> tracker.devices.max (" + o + ":1)"));
        CHECK(contains(u, "opt_override -> config.opt_override"));
        const auto m = all_reports(cf);
        CHECK(contains(m, "used in " + f + ", " + o + "."));
        CHECK(!contains(m, "set more than once"));
    }

    // The warning is off until the shipped configs use the new names; conflicts still report
    {
        config_file cf;
        cf.parse_config(conf("channel_hop=true\n"));
        CHECK(cf.legacy_name_reports(false).empty());
    }
}

static void test_conflicts() {
    // A single-value option under two names with different values: named, never valued
    {
        config_file cf;
        const auto inc = conf("httpd.password=pw-two\n");
        const auto main = conf("httpd_password=pw-one\ninclude=" + inc + "\n");
        cf.parse_config(main);

        CHECK(cf.fetch_opt("httpd.password") == "pw-one");

        const auto r = cf.legacy_name_reports(false);
        CHECK(r.size() == 1);
        const auto m = r.empty() ? std::string{} : r[0];
        CHECK(m == fmt::format("Config option httpd.password is set more than once with different "
                    "values (as httpd_password at {}:1 and as httpd.password at {}:1); using the first.",
                    main, inc));
        CHECK(!contains(m, "pw-one"));
        CHECK(!contains(m, "pw-two"));
    }

    // Lists, the same name twice, and the same value twice aren't conflicts
    for (const auto& text : {"source=a\nkismet.source=b\n", "channel_hop=true\nchannel_hop=false\n",
            "channel_hop=true\nkismet.channels.hop=true\n", "Channel_Hop=true\nchannel_hop=false\n"}) {
        config_file cf;
        cf.parse_config(conf(text));
        CHECK_NAME(cf.legacy_name_reports(false).empty(), text);
    }

    // Checked on the final config: an override that replaced both leaves no conflict
    {
        config_file cf;
        const auto o = conf("channel_hop=true\n");
        cf.parse_config(conf("channel_hop=true\nkismet.channels.hop=false\nopt_override=" + o + "\n"));
        CHECK(cf.legacy_name_reports(true).size() == 1);
    }

    // ... and an override can make one
    {
        config_file cf;
        const auto o = conf("kismet.channels.hop=false\nchannel_hop=true\n");
        const auto main = conf("channel_hop=true\nopt_override=" + o + "\n");
        cf.parse_config(main);
        const auto m = all_reports(cf);
        CHECK(contains(m, fmt::format("(as kismet.channels.hop at {}:1 and as channel_hop at {}:2)", o, o)));
        CHECK(cf.fetch_opt_bool("channel_hop", 1) == 0);
    }

    // Not in a file without option names
    {
        config_file cf;
        cf.set_config_names(false);
        cf.parse_config(conf("channel_hop=true\nkismet.channels.hop=false\n"));
        CHECK(cf.legacy_name_reports(true).empty());
    }
}

// Old names that now share one name: the first in load order wins, not the newer name
static void test_merged_names() {
    const std::vector<std::pair<std::string, std::string>> merged{
        {"device_location_signal_threshold_dbm", "device_location_signal_threshold"},
        {"environment_history", "system_thermal_history"},
        {"environment_max_sensors", "system_thermal_max_sensors"},
        {"kis_log_datasources_rate", "kis_log_datasource_rate"},
        {"packet_backlog_warning", "packet_log_warning"},
        {"server_name", "servername"},
    };

    for (const auto& [newer, older] : merged) {
        {
            config_file cf;
            const auto main = conf(older + "=1\n" + newer + "=2\n");
            cf.parse_config(main);
            CHECK_NAME(cf.fetch_opt(newer) == "1", older);
            CHECK_NAME(cf.fetch_opt(older) == "1", older);
            CHECK_NAME(contains(all_reports(cf), fmt::format("(as {} at {}:1 and as {} at {}:2); using the first.",
                            older, main, newer, main)), older);
        }

        {
            config_file cf;
            cf.parse_config(conf(newer + "=2\n" + older + "=1\n"));
            CHECK_NAME(cf.fetch_opt(older) == "2", older);
        }

        {
            config_file cf;
            const auto o = conf(older + "=3\n");
            cf.parse_config(conf(newer + "=2\nopt_override=" + o + "\n"));
            CHECK_NAME(cf.fetch_opt(newer) == "3", older);
        }
    }

    // The documented server_name now also names the server for syslog and GPS ids
    {
        config_file cf;
        cf.parse_config(conf("server_name=Sensor-1\n"));
        CHECK(cf.fetch_opt("servername") == "Sensor-1");
        CHECK(cf.fetch_opt("kismet.server.name") == "Sensor-1");
    }

    // Saved under the documented name
    {
        const auto p = path_of("merged_save.conf");
        config_file cf;
        cf.set_opt("servername", std::string{"x"}, 1);
        CHECK(cf.save_config(p) == 1);
        CHECK(read_file(p) == "server_name=x\n");
        unlink(p.c_str());
    }
}

enum class override_via : uint8_t { opt_override, opt_override_dir, final_override };

// Parses base, then override text loaded the given way; dir files are removed after
static void parse_with_override(config_file& cf, const std::string& base, const std::string& over,
        override_via via) {
    if (via == override_via::opt_override) {
        cf.parse_config(conf(base + "opt_override=" + conf(over) + "\n"));
    } else if (via == override_via::opt_override_dir) {
        const auto dir = path_of(fmt::format("d{}", file_seq++));
        CHECK(mkdir(dir.c_str(), 0700) == 0);
        write_file(dir + "/10-a.conf", over);
        cf.parse_config(conf(base + "opt_override_dir=" + dir + "\n"));
        unlink((dir + "/10-a.conf").c_str());
        rmdir(dir.c_str());
    } else {
        cf.set_final_override(conf(over));
        cf.parse_config(conf(base));
    }
}

// An override adds to dot11.hide_data instead of replacing it, so no override turns it off
static void test_hide_data_overrides() {
    const std::vector<std::string> names{"hidedata", "dontbeevil", "dot11.hide_data"};
    const std::vector<override_via> vias{override_via::opt_override, override_via::opt_override_dir,
        override_via::final_override};

    struct override_case {
        std::string base;
        std::string over;
        bool hide;
    };

    for (const auto via : vias) {
        const auto label_via = std::to_string(static_cast<int>(via));

        for (const auto& b : names) {
            for (const auto& o : names) {
                const std::vector<override_case> cases{
                    {b + "=true\n", o + "=false\n", true},
                    {b + "=false\n", o + "=true\n", true},
                    {b + "=true\n" + b + "=false\n", o + "=false\n" + o + "=false\n", true},
                    {"", o + "=true\n", true},
                    {"", o + "=false\n", false},
                    {b + "=false\n", o + "=false\n", false},
                    {b + "=false\n", o + "+=true\n", true},
                };

                for (const auto& c : cases) {
                    const auto label = label_via + ": " + c.base + " / " + c.over;
                    config_file cf;
                    parse_with_override(cf, c.base, c.over, via);
                    CHECK_NAME(cf.fetch_opt_bool_any("hidedata") == c.hide, label);
                    CHECK_NAME(cf.fetch_opt_bool_any("dontbeevil") == c.hide, label);
                    CHECK_NAME(cf.fetch_opt_bool_any("dot11.hide_data") == c.hide, label);
                    CHECK_NAME(!contains(all_reports(cf), "set more than once"), label);
                }
            }
        }

        // Base values first, then the override's, in load order; the old names are still reported
        {
            config_file cf;
            parse_with_override(cf, "hidedata=true\n", "dontbeevil=false\n", via);
            CHECK_NAME(cf.fetch_opt_vec("dot11.hide_data") == (std::vector<std::string>{"true", "false"}),
                    label_via);
            const auto r = all_uses(cf);
            CHECK_NAME(contains(r, "hidedata -> dot11.hide_data"), label_via);
            CHECK_NAME(contains(r, "dontbeevil -> dot11.hide_data"), label_via);
        }

        // Other lists and single options are still replaced by an override
        {
            config_file cf;
            parse_with_override(cf, "wepkey=a\nwepkey=b\nhttpd_port=1\n", "dot11.wepkey=c\nhttpd.port=2\n", via);
            CHECK_NAME(cf.fetch_opt_vec("wepkey") == std::vector<std::string>{"c"}, label_via);
            CHECK_NAME(cf.fetch_opt("httpd_port") == "2", label_via);
        }
    }
}

// hidedata and dontbeevil: either one set to true hides data, as before they were merged
static void test_hide_data() {
    const std::vector<std::pair<std::string, bool>> cases{
        {"hidedata=false\ndontbeevil=true\n", true},
        {"dontbeevil=true\nhidedata=false\n", true},
        {"hidedata=true\ndontbeevil=false\n", true},
        {"dontbeevil=true\n", true},
        {"hidedata=TRUE\n", true},
        {"dot11.hide_data=true\n", true},
        {"hidedata=false\ndontbeevil=false\n", false},
        {"hidedata=junk\n", false},
        {"marker=1\n", false},
    };

    for (const auto& [text, hide] : cases) {
        config_file cf;
        cf.parse_config(conf(text));
        CHECK_NAME(cf.fetch_opt_bool_any("hidedata") == hide, text);
        CHECK_NAME(cf.fetch_opt_bool_any("dontbeevil") == hide, text);
        CHECK_NAME(cf.fetch_opt_bool_any("dot11.hide_data") == hide, text);

        // A list: no conflict to report
        CHECK_NAME(!contains(all_reports(cf), "set more than once"), text);
    }

    test_hide_data_overrides();
}

static vec lines_of(const std::vector<config_definition>& defs) {
    vec r;
    for (const auto& d : defs)
        r.push_back(d.line());
    return r;
}

// The source and GPS callers get from fetch_opt_definitions exactly the strings, in the
// order, that fetch_opt_vec gave them, under either name
static void check_definition_lines(config_file& cf, const std::string& what) {
    for (const auto& k : {"kismet.source", "source", "kismet.gps", "gps"})
        CHECK_NAME(lines_of(cf.fetch_opt_definitions(k)) == cf.fetch_opt_vec(k), what + " " + k);
}

static const std::string sample_sources =
    "kismet.source=wlan0:name=outside,channel_hop=false,channels=\"1,6,11\"\n"
    "source=rtl433-0:type=rtl433,channel=433.920MHz\n"
    "kismet.source = eth0.100:type=wired \n"
    "kismet.source=wlan1:TYPE=linuxwifi,a=,b=1,c=\"x\"y,d=1,d=2\n"
    "kismet.source=1-1.2\n"
    "kismet.gps=virtual:lat=-40.0,lon=-140.0,alt=0\n"
    "gps=gpsd:host=localhost,port=2947\n"
    "kismet.gps=web\n";

// The tree's conf/ dir, found from the test binary's own path (test/config_names/config_test)
// so the shipped files come from this tree whatever the working directory
static std::string tree_conf_dir(const char *argv0) {
    std::string f{argv0};
    auto slash = f.rfind('/');
    return (slash == std::string::npos ? std::string{"."} : f.substr(0, slash)) + "/../../conf";
}

static void test_definitions(const std::string& confdir) {
    // Load order across include and opt_include, old and new names, and where each came from
    {
        config_file cf;
        const auto inc = conf("kismet.source=inc0:name=i\ngps=meta:name=m\n");
        const auto opt = conf("source=opt0\n");
        const auto base = conf(sample_sources + "include=" + inc + "\nopt_include=" + opt +
                "\nopt_include=" + path_of("no-such.conf") + "\nkismet.source=last0\n");
        cf.parse_config(base);
        check_definition_lines(cf, "includes");

        const auto defs = cf.fetch_opt_definitions("kismet.source");
        CHECK(defs.size() == 8);
        CHECK(defs.size() == 8 && defs[0].line() == "wlan0:name=outside,channel_hop=false,channels=\"1,6,11\"");
        CHECK(defs.size() == 8 && defs[0].file() == base && defs[0].file_line() == 1);
        CHECK(defs.size() == 8 && defs[5].line() == "inc0:name=i" && defs[5].file() == inc && defs[5].file_line() == 1);
        CHECK(defs.size() == 8 && defs[6].line() == "opt0" && defs[6].file() == opt);
        CHECK(defs.size() == 8 && defs[7].line() == "last0");
        CHECK(defs.size() == 8 && defs[0].header() == "wlan0" && defs[0].first("channels") == "1,6,11");

        CHECK(cf.fetch_opt_definitions("gps").size() == 4);
        const auto gps = cf.fetch_opt_definitions("kismet.gps");
        CHECK(!gps.empty() && gps[0].file_line() == 6);
    }

    // Overrides replace, += appends, under either name, and the final override
    for (auto via : {override_via::opt_override, override_via::opt_override_dir, override_via::final_override}) {
        config_file rep;
        parse_with_override(rep, sample_sources, "source=over0:name=o\nkismet.gps=serial:device=/dev/ttyACM0\n", via);
        check_definition_lines(rep, "replace");
        CHECK(lines_of(rep.fetch_opt_definitions("kismet.source")) == vec{"over0:name=o"});
        CHECK(lines_of(rep.fetch_opt_definitions("gps")) == vec{"serial:device=/dev/ttyACM0"});

        config_file app;
        parse_with_override(app, sample_sources, "kismet.source+=over1\nsource += over2:x=\"1,2\"\n", via);
        check_definition_lines(app, "append");
        const auto lines = lines_of(app.fetch_opt_definitions("source"));
        CHECK(lines.size() == 7 && lines[5] == "over1" && lines[6] == "over2:x=\"1,2\"");
    }

    // Set at run time, and nothing set at all
    {
        config_file cf;
        cf.set_opt_vec("source", vec{"a:b=c", "d"}, 1);
        check_definition_lines(cf, "set_opt_vec");
        CHECK(lines_of(cf.fetch_opt_definitions("kismet.source")) == (vec{"a:b=c", "d"}));

        config_file none;
        none.parse_config(conf("unrelated=1\n"));
        check_definition_lines(none, "none");
        CHECK(none.fetch_opt_definitions("kismet.source").empty());
    }

    // The shipped config, alone and with sample sources on top
    {
        CHECK(access((confdir + "/kismet.conf").c_str(), R_OK) == 0);

        const auto saved_etc = Globalreg::globalreg->etc_dir;
        Globalreg::globalreg->etc_dir = confdir;

        config_file shipped;
        CHECK(shipped.parse_config(confdir + "/kismet.conf") >= 0);
        CHECK(shipped.fetch_opt("httpd.port") == "2501");
        check_definition_lines(shipped, "shipped");

        config_file sampled;
        sampled.set_final_override(conf(sample_sources));
        CHECK(sampled.parse_config(confdir + "/kismet.conf") >= 0);
        check_definition_lines(sampled, "shipped + samples");
        CHECK(sampled.fetch_opt_definitions("kismet.source").size() == 5);

        Globalreg::globalreg->etc_dir = saved_etc;
    }
}

// Definitions and the problems reported with them
struct fetched {
    vec lines;
    std::string errors;
};

static fetched fetch_defs(config_file& cf, const std::string& in_key) {
    std::vector<std::string> errors;
    std::vector<std::string> fatal;
    fetched r;

    for (const auto& d : cf.fetch_opt_definitions(in_key, errors, fatal))
        r.lines.push_back(d.line());

    // Source and GPS groups are never fatal
    CHECK_NAME(fatal.empty(), in_key);

    for (const auto& e : errors)
        r.errors += e + "\n";

    return r;
}

// Tree groups read from real files: bare and valued root lines, include and override files,
// the override table, old names, stray lines and saving
static void test_tree_groups() {
    // Bare and valued roots, through include, in load order with one-line definitions
    {
        config_file cf;
        const auto inc = conf("kismet.source.Up=eth0.100\nKismet.Source.up.Type=wired\n");
        const auto base = conf("kismet.source=one\nkismet.source.wlan0\n kismet.source.wlan0.channel_hop = false \n"
                "include=" + inc + "\nsource=two:a=1\nkismet.gps.boat=virtual\nkismet.gps.boat.lat=-40.0\n");
        cf.parse_config(base);

        const auto f = fetch_defs(cf, "kismet.source");
        CHECK(f.errors.empty());
        CHECK(f.lines == (vec{"one", "wlan0:channel_hop=false", "eth0.100:name=Up,type=wired", "two:a=1"}));
        CHECK(lines_of(cf.fetch_opt_definitions("source")) == f.lines);
        CHECK(fetch_defs(cf, "gps").lines == vec{"virtual:lat=-40.0,name=boat"});

        // The one-line reader still sees only one-line values
        CHECK(cf.fetch_opt_vec("kismet.source") == (vec{"one", "two:a=1"}));

        const auto defs = cf.fetch_opt_definitions("kismet.source");
        CHECK(defs.size() == 4 && defs[1].file() == base && defs[1].file_line() == 2 && defs[1].label() == "wlan0");
        CHECK(defs.size() == 4 && defs[2].file() == inc && defs[2].label() == "Up");
        CHECK(defs.size() == 4 && defs[2].get_origin() == config_definition::origin::group);

        // Tree keys are no old names: no warning, no conflict
        CHECK(!contains(all_reports(cf), "set more than once"));
        CHECK(!contains(all_uses(cf), "kismet.source."));
    }

    const std::string base_text = "kismet.source=one\nkismet.source.wlan0\nkismet.source.wlan0.name=a\n"
        "kismet.source.wlan0.channel_hop=false\nkismet.source=two\n";

    for (auto via : {override_via::opt_override, override_via::opt_override_dir, override_via::final_override}) {
        const auto v = std::to_string(static_cast<int>(via));

        const auto over = [&](const std::string& base, const std::string& text) {
            auto cf = std::make_unique<config_file>();
            parse_with_override(*cf, base, text, via);
            return cf;
        };

        // A kismet.source= line replaces the whole list, groups included, under either name
        for (const auto& o : {"kismet.source=over\n", "source=over\n"}) {
            auto cf = over(base_text, o);
            const auto f = fetch_defs(*cf, "kismet.source");
            CHECK_NAME(f.lines == vec{"over"} && f.errors.empty(), v + " " + o);
        }

        // ... and groups in the same file add to it
        {
            auto cf = over(base_text, "kismet.source.new\nkismet.source=over\n");
            CHECK_NAME(fetch_defs(*cf, "kismet.source").lines == (vec{"new", "over"}), v);
        }

        // += keeps the groups
        {
            auto cf = over(base_text, "kismet.source+=over\n");
            CHECK_NAME(fetch_defs(*cf, "kismet.source").lines ==
                    (vec{"one", "wlan0:channel_hop=false,name=a", "two", "over"}), v);
        }

        // A root line replaces that group, root and options, and it launches at the override's place;
        // += on a root line does the same and is no second root
        for (const auto& o : {"kismet.source.wlan0=wlan1\n", "kismet.source.wlan0+=wlan1\n"}) {
            auto cf = over(base_text, o);
            const auto f = fetch_defs(*cf, "kismet.source");
            CHECK_NAME(f.lines == (vec{"one", "two", "wlan1:name=wlan0"}), v + " " + o);
            CHECK_NAME(f.errors.empty(), v + " " + o);
        }

        // Labels match in any case; the override's case names it
        {
            auto cf = over(base_text, "kismet.source.WLAN0=wlan1\n");
            CHECK_NAME(fetch_defs(*cf, "kismet.source").lines == (vec{"one", "two", "wlan1:name=WLAN0"}), v);
        }

        {
            auto cf = over(base_text, "kismet.source.wlan0\nkismet.source.wlan0.type=pcapfile\n");
            CHECK_NAME(fetch_defs(*cf, "kismet.source").lines == (vec{"one", "two", "wlan0:type=pcapfile"}), v);
        }

        // Option lines alone replace just those options, and the group keeps its place
        {
            auto cf = over(base_text, "kismet.source.wlan0.channel_hop=true\nkismet.source.wlan0.channels+=1,6\n");
            const auto f = fetch_defs(*cf, "kismet.source");
            CHECK_NAME(f.lines == (vec{"one", "wlan0:channel_hop=true,channels=\"1,6\",name=a", "two"}), v);
            CHECK_NAME(f.errors.empty(), v);
        }

        // Groups in an override add to the earlier one-line sources (the M2 case), both ways
        {
            auto cf = over("kismet.source=wlan1\n", "kismet.source.wlan2\n");
            CHECK_NAME(fetch_defs(*cf, "kismet.source").lines == (vec{"wlan1", "wlan2"}), v);

            auto cg = over("kismet.source.wlan2\n", "kismet.source+=wlan1\n");
            CHECK_NAME(fetch_defs(*cg, "kismet.source").lines == (vec{"wlan2", "wlan1"}), v);
        }

        // kismet.source= in an override drops the base group, so options for it have no root line
        {
            auto cf = over(base_text, "kismet.source=over\nkismet.source.wlan0.name=hunter2\n");
            const auto f = fetch_defs(*cf, "kismet.source");
            CHECK_NAME(f.lines == vec{"over"}, v);
            CHECK_NAME(contains(f.errors, "Ignoring config group under kismet.source with options but no "
                        "kismet.source.<label> line: wlan0 ("), v);
            CHECK_NAME(!contains(f.errors, "hunter2"), v);
        }

        // GPS groups follow the same rules
        {
            auto cf = over("kismet.gps.boat=virtual\nkismet.gps.boat.lat=-40.0\n", "kismet.gps.boat.lat=-41.0\n");
            CHECK_NAME(fetch_defs(*cf, "gps").lines == vec{"virtual:lat=-41.0,name=boat"}, v);
        }
    }

    // Old name mixed with groups, a root twice in one scope, and an override that sets a root line twice
    {
        config_file cf;
        cf.parse_config(conf("source=old0\nkismet.source.t\nkismet.source.t=hunter2\n"));
        const auto f = fetch_defs(cf, "kismet.source");
        CHECK(f.lines == (vec{"old0", "t"}));
        CHECK(contains(f.errors, "Config group under kismet.source is set more than once, using the first "
                    "line of each: t ("));
        CHECK(!contains(f.errors, "hunter2"));
    }

    // Stray lines: an option with no value, trees under the old names, and a label with a typo
    {
        config_file cf;
        const auto p = conf("kismet.source.wlan0\nkismet.source.wlan0.channel_hop\nsource.wlan0.name=hunter2\n"
                "gps.virtual\nkismet.source.wlan1 hunter2\nkismet.source.\nkismet.gps.a.b\n");
        cf.parse_config(p);

        const auto f = fetch_defs(cf, "kismet.source");
        CHECK(f.lines == vec{"wlan0"});
        CHECK(contains(f.errors, "Ignoring config lines under kismet.source. with no value; a group's options are "
                    "written kismet.source.<label>.<option>=<value> (" + p + ":2, " + p + ":6)"));
        CHECK(contains(f.errors, "Ignoring config lines under source.; groups are only read under kismet.source. (" +
                    p + ":3)"));
        CHECK(contains(f.errors, "whose label isn't") && contains(f.errors, p + ":5"));
        CHECK(!contains(f.errors, "hunter2"));

        const auto g = fetch_defs(cf, "kismet.gps");
        CHECK(g.lines.empty());
        CHECK(contains(g.errors, "under gps.; groups are only read under kismet.gps. (" + p + ":4)"));
        CHECK(contains(g.errors, "under kismet.gps. with no value") && contains(g.errors, p + ":7"));
    }

    // Stray lines are kept as at most 10 locations, and counted
    {
        std::string text;
        for (int i = 0; i < 50; i++)
            text += "kismet.source.a.b" + std::to_string(i) + "\n";
        config_file cf;
        cf.parse_config(conf(text));
        const auto f = fetch_defs(cf, "kismet.source");
        CHECK(contains(f.errors, ":10, and 40 more)") && !contains(f.errors, ":11,"));
    }

    // Stray lines in groups an override replaces aren't reported; the override's own are.  Base strays
    // are on lines 2 and 3, the override's on 4 and 5.
    {
        const std::string base = "kismet.source.wlan0\nkismet.source.wlan0.channel\nsource.wlan1.name=hunter2\n";
        const std::string bare = "Ignoring config lines under kismet.source. with no value";
        const std::string old_root = "Ignoring config lines under source.;";

        for (auto via : {override_via::opt_override, override_via::opt_override_dir, override_via::final_override}) {
            const auto v = std::to_string(static_cast<int>(via));

            config_file all;
            parse_with_override(all, base, "kismet.source=over\n", via);
            const auto a = fetch_defs(all, "kismet.source");
            CHECK_NAME(a.lines == vec{"over"}, v);
            CHECK_NAME(!contains(a.errors, bare) && !contains(a.errors, old_root), v);

            config_file add;
            parse_with_override(add, base, "kismet.source+=over\n", via);
            const auto b = fetch_defs(add, "kismet.source");
            CHECK_NAME(contains(b.errors, bare) && contains(b.errors, ".conf:2)"), v);
            CHECK_NAME(contains(b.errors, old_root) && contains(b.errors, ".conf:3)"), v);

            config_file own;
            parse_with_override(own, base, "kismet.source=over\n\n\nkismet.source.wlan3.hop\nsource.wlan3.name=c\n",
                    via);
            const auto c = fetch_defs(own, "kismet.source");
            CHECK_NAME(contains(c.errors, bare) && contains(c.errors, ".conf:4)"), v);
            CHECK_NAME(contains(c.errors, old_root) && contains(c.errors, ".conf:5)"), v);
            CHECK_NAME(!contains(c.errors, ".conf:2") && !contains(c.errors, ".conf:3"), v);

            // A root line replaces only its own group's strays
            config_file one;
            parse_with_override(one, base, "kismet.source.wlan0=wlan5\n", via);
            const auto d = fetch_defs(one, "kismet.source");
            CHECK_NAME(!contains(d.errors, bare), v);
            CHECK_NAME(contains(d.errors, old_root) && contains(d.errors, ".conf:3)"), v);

            CHECK_NAME(!contains(a.errors + b.errors + c.errors + d.errors, "hunter2"), v);
        }
    }

    // No groups in saved files or plugin manifests
    {
        config_file plain;
        plain.set_plain(true);
        plain.parse_config(conf("kismet.source.wlan0\nkismet.source.wlan0.name=a\nsource.x.y=1\n"));
        const auto f = fetch_defs(plain, "kismet.source");
        CHECK(f.lines.empty());
        CHECK(!contains(f.errors, "with no value") && !contains(f.errors, "under source."));

        config_file manifest;
        manifest.set_config_names(false);
        manifest.parse_config(conf("kismet.source.wlan0\nkismet.source=one\n"));
        CHECK(fetch_defs(manifest, "kismet.source").lines == vec{"one"});
    }

    // Saved and read back as the same groups; a bare root stays bare and gains no name
    {
        config_file cf;
        cf.parse_config(conf("kismet.source.WLAN0\nkismet.source.wlan0.a=1\nkismet.source.up=eth0\nkismet.source=one\n"));
        const auto before = fetch_defs(cf, "kismet.source");
        CHECK(before.lines == (vec{"WLAN0:a=1", "eth0:name=up", "one"}));

        const auto p = path_of("groups_save.conf");
        CHECK(cf.save_config(p) == 1);
        CHECK(contains(read_file(p), "\nkismet.source.WLAN0\n"));

        config_file in;
        in.parse_config(p);
        const auto after = fetch_defs(in, "kismet.source");
        CHECK(after.errors.empty());
        CHECK(std::set<std::string>(after.lines.begin(), after.lines.end()) ==
                std::set<std::string>(before.lines.begin(), before.lines.end()));
        unlink(p.c_str());
    }

    // A group at the line cap is one the config could hold as one line
    {
        const size_t cap = config_file::max_line_len - std::string{"kismet.source"}.size() - 3;
        const std::string pre = "wlan0:v=";

        config_file cf;
        cf.parse_config(conf("kismet.source.wlan0\nkismet.source.wlan0.v=" + std::string(cap - pre.size(), 'x') + "\n"));
        const auto f = fetch_defs(cf, "kismet.source");
        CHECK(f.lines.size() == 1 && f.lines[0].size() == cap && f.errors.empty());

        if (f.lines.size() == 1) {
            config_file one;
            one.parse_config(conf("kismet.source=" + f.lines[0] + "\n"));
            CHECK(one.fetch_opt_vec("kismet.source") == f.lines);

            config_file over;
            over.parse_config(conf("kismet.source=" + f.lines[0] + "x\n"));
            CHECK(over.fetch_opt_vec("kismet.source").empty());
        }

        // One character over, from lines that each fit
        config_file big;
        big.parse_config(conf("kismet.source.wlan0\nkismet.source.wlan0.w=1\nkismet.source.wlan0.v=" +
                    std::string(cap - pre.size() - 3, 'x') + "\n"));
        const auto b = fetch_defs(big, "kismet.source");
        CHECK(b.lines.empty() && contains(b.errors, "longer than 8176 characters"));
    }

    // A group line too long to read keeps its group from opening without it
    {
        const std::string huge(config_file::max_line_len + 100, 'x');

        config_file cf;
        const auto p = conf("kismet.source.wlan0\nkismet.source.wlan0.password=" + huge + "\nkismet.source=one\n"
                "kismet.source.up=" + huge + "\nkismet.source.up.type=t\nkismet.source=" + huge + "\n");
        cf.parse_config(p);
        const auto f = fetch_defs(cf, "kismet.source");
        CHECK(f.lines == vec{"one"});
        CHECK(contains(f.errors, "Ignoring config group kismet.source.wlan0: it is longer than 8176 characters as one "
                    "kismet.source= line (" + p + ":2)"));
        CHECK(contains(f.errors, "Ignoring config group kismet.source.up: it is longer than 8176 characters as one "
                    "kismet.source= line (" + p + ":4)"));
        CHECK(!contains(f.errors, "xxxx"));
        CHECK(cf.fetch_opt_vec("kismet.source") == vec{"one"});

        // An override that sets the option again replaces the overlong line; += keeps it
        config_file fixed;
        parse_with_override(fixed, "kismet.source.wlan0\nkismet.source.wlan0.password=" + huge + "\n",
                "kismet.source.wlan0.password=short\n", override_via::opt_override);
        CHECK(fetch_defs(fixed, "kismet.source").lines == vec{"wlan0:password=short"});

        config_file kept;
        parse_with_override(kept, "kismet.source.wlan0\nkismet.source.wlan0.password=short\n",
                "kismet.source.wlan0.password+=" + huge + "\n", override_via::opt_override);
        CHECK(fetch_defs(kept, "kismet.source").lines.empty());
    }

    // An empty value is a bad line: its group isn't opened without it, as an option or the root
    {
        config_file cf;
        const auto p = conf("kismet.source.wlan0\nkismet.source.wlan0.channels=\nkismet.source.up=\n"
                "kismet.source.up.type=t\nkismet.source.ok\nkismet.source.ok.a+=\nkismet.source=one\n");
        cf.parse_config(p);
        const auto f = fetch_defs(cf, "kismet.source");
        CHECK(f.lines == vec{"one"});
        CHECK(contains(f.errors, "Ignoring config group kismet.source.wlan0: an option value is empty (" + p + ":2)"));
        CHECK(contains(f.errors, "Ignoring config group kismet.source.up: the value of kismet.source.up is empty"));
        CHECK(contains(f.errors, "Ignoring config group kismet.source.ok: an option value is empty (" + p + ":6)"));

        // In an override, an empty option replaces the earlier one and rejects the group
        config_file over;
        parse_with_override(over, "kismet.source.wlan0\nkismet.source.wlan0.channels=1,6\n",
                "kismet.source.wlan0.channels=\n", override_via::opt_override);
        CHECK(fetch_defs(over, "kismet.source").lines.empty());

        // A group line kept only to reject its group is never saved
        const auto s = path_of("marker_save.conf");
        CHECK(cf.save_config(s) == -1);
        CHECK(access(s.c_str(), F_OK) != 0);

        // Other empty values are ignored as before
        config_file other;
        other.parse_config(conf("httpd.port=\nkismet.sources.retry=\n"));
        CHECK(other.fetch_opt_vec("httpd.port").empty() && other.fetch_opt_vec("kismet.sources.retry").empty());
    }

    // Set at run time: a group root with a value, seq after the files
    {
        config_file cf;
        cf.parse_config(conf("kismet.source=one\n"));
        cf.set_opt("kismet.source.rt", std::string{"wlan9"}, 1);
        CHECK(fetch_defs(cf, "kismet.source").lines == (vec{"one", "wlan9:name=rt"}));
    }
}

// Saved files keep the old names, so the master reader (and an older Kismet) reads them
static void test_saved_files() {
    const auto p = path_of("login.conf");

    config_file out;
    out.set_opt("httpd_username", std::string{"admin"}, 1);
    out.set_opt("httpd.password", std::string{"pw"}, 1);
    out.set_opt("unrelated_key", std::string{"1"}, 1);
    CHECK(out.save_config(p) == 1);

    const auto text = read_file(p);
    CHECK(text == "httpd_password=pw\nhttpd_username=admin\nunrelated_key=1\n");

    config_file in;
    in.set_plain(true);
    in.parse_config(p);
    CHECK(in.fetch_opt("httpd_username") == "admin");
    CHECK(in.fetch_opt("httpd.password") == "pw");

    // Saving it again, as set_admin_login does, still writes the old names
    in.set_opt("httpd_password", std::string{"pw2"}, 1);
    CHECK(in.save_config(p) == 1);
    CHECK(read_file(p) == "httpd_password=pw2\nhttpd_username=admin\nunrelated_key=1\n");

    // A login file written with new names reads the same
    config_file nn;
    nn.set_plain(true);
    nn.parse_config(conf("httpd.username=admin\nhttpd.password=pw\n"));
    CHECK(nn.fetch_opt("httpd_username") == "admin");
    CHECK(nn.fetch_opt("httpd_password") == "pw");

    // The server uuid file
    const auto u = path_of("uuid.conf");
    config_file uo;
    uo.parse_config_silent(u);
    uo.set_opt("server_uuid", std::string{"00000000-0000-0000-0000-000000000001"}, 1);
    CHECK(uo.save_config(u) == 1);
    CHECK(read_file(u) == "server_uuid=00000000-0000-0000-0000-000000000001\n");

    config_file ui;
    ui.parse_config_silent(u);
    CHECK(ui.fetch_opt("kismet.server.uuid") == "00000000-0000-0000-0000-000000000001");

    unlink(p.c_str());
    unlink(u.c_str());
}

// Alert rates as the alert tracker reads them, with the messages it would send
struct read_rates {
    std::map<std::string, alert_rate_line> rates;
    std::string messages;
    std::string fatal;
};

static read_rates resolve_rates(config_file& cf) {
    std::vector<std::string> errors;
    std::vector<std::string> fatal;
    const auto defs = cf.fetch_opt_definitions("alerts.rate", errors, fatal);
    read_rates r;

    for (const auto& e : errors)
        r.messages += e + "\n";

    // A group line that can't be read stops the tracker before any rate is resolved
    if (!fatal.empty()) {
        for (const auto& e : fatal)
            r.fatal += e + "\n";
        return r;
    }

    const auto set = resolve_alert_rates(defs);

    for (const auto& x : set.rates)
        r.rates.emplace(x.rate.name, x.rate);

    for (const auto& e : set.errors)
        r.messages += e + "\n";

    r.fatal = set.fatal;
    return r;
}

static bool same_rate_line(const alert_rate_line& a, const alert_rate_line& b) {
    return a.name == b.name && a.limit.unit == b.limit.unit && a.limit.count == b.limit.count &&
        a.burst.unit == b.burst.unit && a.burst.count == b.burst.count;
}

static alert_rate_line rate_of(const std::string& in_line) {
    alert_rate_line r;
    CHECK_NAME(parse_alert_rate_line(in_line, r) == alert_rate_line_error::none, in_line);
    return r;
}

// in_got is in_want except for the names in in_changed, which have those rates instead
static bool rates_are(const read_rates& in_got, const std::map<std::string, alert_rate_line>& in_want,
        const vec& in_changed) {
    auto want = in_want;

    for (const auto& c : in_changed) {
        const auto r = rate_of(c);
        want.insert_or_assign(r.name, r);
    }

    if (in_got.rates.size() != want.size())
        return false;

    for (const auto& [n, r] : want) {
        const auto g = in_got.rates.find(n);
        if (g == in_got.rates.end() || !same_rate_line(g->second, r))
            return false;
    }

    return true;
}

// The rates of a loaded config as one-line values, for master's reader: one-line rates as
// written, and each group rebuilt from its limit and burst (the shipped groups set both, once)
static vec rate_lines(config_file& in_cf) {
    vec r = in_cf.fetch_opt_vec("alerts.rate");

    for (const auto& d : in_cf.fetch_opt_definitions("alerts.rate")) {
        if (d.label().empty())
            continue;

        const auto limit = d.all("limit");
        const auto burst = d.all("burst");
        CHECK_NAME(limit.size() == 1 && burst.size() == 1, d.label());

        if (limit.size() == 1 && burst.size() == 1)
            r.push_back(d.header() + "," + limit[0] + "," + burst[0]);
    }

    return r;
}

static read_rates shipped_with(const std::string& confdir, const std::string& in_site) {
    config_file cf;

    if (!in_site.empty())
        cf.set_final_override(conf(in_site));

    CHECK(cf.parse_config(confdir + "/kismet.conf") >= 0);
    return resolve_rates(cf);
}

// The alert names kismet_alerts.conf sets a rate for, read from its text: group labels
// (alerts.rate.<label>.limit/burst, or the name on the group's own line) and one-line rates
static std::set<std::string> shipped_rate_names(const std::string& confdir) {
    std::set<std::string> names;
    std::map<std::string, std::string> named;
    std::ifstream f(confdir + "/kismet_alerts.conf");
    CHECK(f.good());

    const std::string group = "alerts.rate.";
    std::string l;
    while (std::getline(f, l)) {
        if (l.rfind("alerts.rate=", 0) == 0 || l.rfind("alerts.rate+=", 0) == 0) {
            const auto v = l.substr(l.find('=') + 1);
            names.insert(str_upper(v.substr(0, v.find(','))));
        } else if (l.rfind(group, 0) == 0) {
            const auto eq = l.find('=');
            const auto key = l.substr(group.size(), eq == std::string::npos ? std::string::npos : eq - group.size());
            const auto dot = key.find('.');
            if (dot == std::string::npos)
                named[key] = eq == std::string::npos ? "" : l.substr(eq + 1);
            else
                names.insert(str_upper(key.substr(0, dot)));
        }
    }

    for (const auto& [label, name] : named) {
        if (names.erase(str_upper(label)))
            names.insert(str_upper(name));
    }

    return names;
}

// The shipped alert rates read the same as master's reader read them, alone and restated as
// groups, and site files change one alert or all of them as kismet_alerts.conf says
static void test_alert_rates(const std::string& confdir) {
    const auto saved_etc = Globalreg::globalreg->etc_dir;
    Globalreg::globalreg->etc_dir = confdir;

    config_file shipped;
    CHECK(shipped.parse_config(confdir + "/kismet.conf") >= 0);

    std::map<std::string, alert_rate_line> old;
    CHECK(rate_oracle::read_rates(rate_lines(shipped), old));

    const auto now = resolve_rates(shipped);
    CHECK(now.messages.empty() && now.fatal.empty());
    const auto want = shipped_rate_names(confdir);
    CHECK(!want.empty() && old.size() == want.size());
    for (const auto& n : want)
        CHECK_NAME(old.count(n) == 1, n);
    CHECK(rates_are(now, old, {}));
    CHECK(old.count("DISASSOCTRAFFIC") == 0 && old.count("APSPOOF") == 1 && old.count("BLEEDINGTOOTH") == 1);

    // Every shipped rate restated as a group in a site file reads the same, quietly
    {
        std::string site;

        const auto unit_text = [](alert_time_unit u) {
            switch (u) {
                case sat_second: return "sec";
                case sat_minute: return "min";
                case sat_hour: return "hour";
                case sat_day: return "day";
            }
            return "?";
        };

        for (const auto& [n, r] : old) {
            const auto l = str_lower(n);
            site += fmt::format("alerts.rate.{}.limit={}/{}\n", l, r.limit.count, unit_text(r.limit.unit));
            site += fmt::format("alerts.rate.{}.burst={}/{}\n", l, r.burst.count, unit_text(r.burst.unit));
        }

        const auto g = shipped_with(confdir, site);
        CHECK(g.messages.empty() && g.fatal.empty());
        CHECK(rates_are(g, old, {}));
    }

    // A group in the site file changes one value of an alert, keeping the shipped other
    {
        const auto r = shipped_with(confdir, "alerts.rate.apspoof.limit=20/min\n");
        CHECK(r.messages.empty());
        CHECK(rates_are(r, old, {"APSPOOF,20/min,1/sec"}));

        const auto off = shipped_with(confdir, "alerts.rate.apspoof.burst=0/sec\nalerts.rate.apspoof.limit=0/min\n");
        CHECK(rates_are(off, old, {"APSPOOF,0/min,0/sec"}));

        // Any override file, any case
        for (auto via : {override_via::opt_override, override_via::opt_override_dir, override_via::final_override}) {
            config_file cf;
            parse_with_override(cf, "alerts.rate=APSPOOF,10/min,1/sec\nalerts.rate=OTHER,1/min,1/sec\n",
                    "Alerts.Rate.ApSpoof.Limit=20/min\n", via);
            auto v = resolve_rates(cf);
            CHECK(v.messages.empty());
            CHECK(v.rates.size() == 2 && same_rate_line(v.rates["APSPOOF"], rate_of("APSPOOF,20/min,1/sec")));
        }
    }

    // A site alerts.rate= line replaces every rate: the alerts the shipped file turns off are
    // back to the default when activated
    {
        const auto r = shipped_with(confdir, "alerts.rate=APSPOOF,20/min,2/sec\n");
        CHECK(r.messages.empty());
        CHECK(r.rates.size() == 1 && same_rate_line(r.rates.begin()->second, rate_of("APSPOOF,20/min,2/sec")));
        CHECK(r.rates.count("BLEEDINGTOOTH") == 0);
    }

    // A site alerts.rate+= line wins for its alert, quietly: it replaces a shipped group
    {
        const auto r = shipped_with(confdir, "alerts.rate+=APSPOOF,20/min,2/sec\n");
        CHECK(rates_are(r, old, {"APSPOOF,20/min,2/sec"}));
        CHECK(r.messages.empty() && r.fatal.empty());
    }

    // A bad value in a site group stops Kismet, as a bad one-line rate does, naming no value
    {
        const auto r = shipped_with(confdir, "alerts.rate.apspoof.limit=fast\n");
        CHECK(contains(r.fatal, "Invalid alerts.rate.apspoof (") && !contains(r.fatal, "fast"));

        const auto c = shipped_with(confdir, "alerts.rate.apspoof.limit=1,2\n");
        CHECK(contains(c.fatal, "the limit holds a ','") && !contains(c.fatal, "1,2"));
    }

    // Groups in overrides follow the tree group rules: a root line replaces the group, a root=
    // line drops every group, an option line replaces that option
    {
        const std::string base = "alerts.rate.foo.limit=1/min\nalerts.rate.foo.burst=2/sec\nalerts.rate=BAR,3/min,3/sec\n";

        config_file root_line;
        parse_with_override(root_line, base, "alerts.rate.foo\n", override_via::final_override);
        auto r = resolve_rates(root_line);
        CHECK(same_rate_line(r.rates["FOO"], rate_of("FOO,10/min,1/sec")) && r.rates.count("BAR") == 1);

        config_file all;
        parse_with_override(all, base, "alerts.rate=BAZ,4/min,4/sec\n", override_via::final_override);
        r = resolve_rates(all);
        CHECK(r.rates.size() == 1 && r.rates.count("BAZ") == 1);

        config_file one;
        parse_with_override(one, base, "alerts.rate.foo.burst=5/sec\n", override_via::final_override);
        r = resolve_rates(one);
        CHECK(same_rate_line(r.rates["FOO"], rate_of("FOO,1/min,5/sec")) && r.messages.empty());
    }

    // Trees under the old name are reported, not read; an option line with no value can't be
    // read, so it's fatal
    {
        config_file cf;
        cf.parse_config(conf("alerts.rate=APSPOOF,1/min,1/sec\nalert.apspoof.limit=9/min\n"));
        auto r = resolve_rates(cf);
        CHECK(r.fatal.empty() && same_rate_line(r.rates["APSPOOF"], rate_of("APSPOOF,1/min,1/sec")));
        CHECK(contains(r.messages, "Ignoring config lines under alert.; groups are only read under alerts.rate."));
        CHECK(!contains(r.messages, "9/min"));

        config_file bare;
        const auto p = conf("alerts.rate=APSPOOF,1/min,1/sec\nalerts.rate.apspoof.limit\n");
        bare.parse_config(p);
        r = resolve_rates(bare);
        CHECK(r.rates.empty());
        CHECK_NAME(r.fatal == "Invalid config lines under alerts.rate. with no value; a group's options are written "
                "alerts.rate.<label>.<option>=<value> (" + p + ":2)\n", r.fatal);
    }

    // The code review's cases in a site (final override) file over the shipped config: each stops
    // Kismet, naming where the definition stands and never the value: the site file's line, or
    // for a value of a shipped group, the group's first line in kismet_alerts.conf
    {
        const std::vector<std::tuple<std::string, std::string, std::string>> cases{
            {"alerts.rate.deauthflood.limt=0/min\n", "Invalid config group alerts.rate.deauthflood: an option name "
                "isn't one of burst, limit (", ":1)"},
            {"alerts.rate.1foo.limit=0/min\n", "Invalid config lines under alerts.rate. whose label isn't", ":1)"},
            {"alerts.rate.apspoof=0/min\n", "Invalid alerts.rate.apspoof (", ":1)"},
            {"alerts.rate.chanchange.burst=1/hr\n", "Invalid alerts.rate.chanchange (", "kismet_alerts.conf:"},
            {"alerts.rate.foo=FOO,BAR\nalerts.rate.foo.limit=garbage\n", "Invalid alerts.rate.foo (", ":1)"},
            {"alerts.rate.apspoof.limit=\n", "Invalid config group alerts.rate.apspoof: an option value is empty (", ":1)"},
            {"alerts.rate=APSPOOF,1/min,1/hr\n", "Invalid alerts.rate for APSPOOF (", ":1)"},
        };

        for (const auto& [site, msg, where] : cases) {
            const auto r = shipped_with(confdir, site);
            CHECK_NAME(contains(r.fatal, msg) && contains(r.fatal, where) && r.rates.empty(), site + " -> " + r.fatal);
            CHECK_NAME(!contains(r.fatal, "0/min") && !contains(r.fatal, "1/hr") && !contains(r.fatal, "BAR") &&
                    !contains(r.fatal, "garbage"), r.fatal);
        }

        // The shipped CHANCHANGE line's burst unit, with a longer limit unit from the site, is fine
        const auto ok = shipped_with(confdir, "alerts.rate.chanchange.limit=5/hr\nalerts.rate.chanchange.burst=1/hr\n");
        CHECK(ok.fatal.empty() && rates_are(ok, old, {"CHANCHANGE,5/hr,1/hr"}));
    }

    Globalreg::globalreg->etc_dir = saved_etc;
}

// SSID rules as the 802.11 phy reads them, with the messages it would send
struct read_rules {
    std::vector<alert_ssid_rule> rules;
    std::string messages;
    std::string fatal;
};

static read_rules resolve_rules(config_file& cf, const std::string& in_root) {
    std::vector<std::string> errors;
    std::vector<std::string> fatal;
    const auto defs = cf.fetch_opt_definitions(in_root, errors, fatal);
    read_rules r;

    for (const auto& e : errors)
        r.messages += e + "\n";

    for (const auto& e : fatal)
        r.fatal += e + "\n";

    auto set = resolve_alert_ssid_rules(in_root, defs, in_root == "alerts.apspoof.rule");
    r.rules = std::move(set.rules);

    for (const auto& e : set.errors)
        r.messages += e + "\n";

    return r;
}

static std::vector<std::string> rule_names(const read_rules& in_r) {
    std::vector<std::string> r;

    for (const auto& x : in_r.rules)
        r.push_back(x.name);

    return r;
}

static std::string rule_ssid(const read_rules& in_r, const std::string& in_name) {
    for (const auto& x : in_r.rules) {
        if (x.name == in_name)
            return x.ssid;
    }

    return "(none)";
}

// The rules of a loaded config as one-line values, for master's readers: one-line rules as
// written, and each group rebuilt in its order with its values quoted (no shipped value holds a '"')
static vec rule_lines(config_file& in_cf, const std::string& in_root) {
    vec r = in_cf.fetch_opt_vec(in_root);

    for (const auto& d : in_cf.fetch_opt_definitions(in_root)) {
        if (d.label().empty())
            continue;

        std::string l = d.header() + ":";

        for (const auto& opt : {std::string{"ssid"}, std::string{"validmacs"}}) {
            for (const auto& v : d.all(opt)) {
                CHECK_NAME(v.find('"') == std::string::npos, d.label());
                l += fmt::format("{}{}=\"{}\"", l.back() == ':' ? "" : ",", opt, v);
            }
        }

        r.push_back(l);
    }

    return r;
}

static read_rules shipped_rules_with(const std::string& confdir, const std::string& in_root, const std::string& in_site) {
    config_file cf;

    if (!in_site.empty())
        cf.set_final_override(conf(in_site));

    CHECK(cf.parse_config(confdir + "/kismet.conf") >= 0);
    return resolve_rules(cf, in_root);
}

// The shipped APSPOOF and SSIDCANARY rules read as master's readers read them, and site files
// replace one rule, all of them, or one value of a group
static void test_alert_rules(const std::string& confdir) {
    const auto saved_etc = Globalreg::globalreg->etc_dir;
    Globalreg::globalreg->etc_dir = confdir;

    const std::string spoof{"alerts.apspoof.rule"};
    const std::string canary{"alerts.ssidcanary.rule"};

    config_file shipped;
    CHECK(shipped.parse_config(confdir + "/kismet.conf") >= 0);

    // As master read them
    {
        const auto old_spoof = rule_oracle::read_apspoof(rule_lines(shipped, spoof));
        const auto now = resolve_rules(shipped, spoof);
        CHECK(now.messages.empty() && now.fatal.empty());
        CHECK(old_spoof.size() == 2 && now.rules.size() == 2);

        for (size_t i = 0; i < old_spoof.size() && i < now.rules.size(); i++) {
            CHECK(old_spoof[i].name == now.rules[i].name && old_spoof[i].ssid == now.rules[i].ssid);
            CHECK(old_spoof[i].macs.size() == now.rules[i].validmacs.size());
        }

        const auto old_canary = rule_oracle::read_canary(rule_lines(shipped, canary));
        const auto c = resolve_rules(shipped, canary);
        CHECK(c.messages.empty() && c.fatal.empty());
        CHECK(old_canary.size() == 2 && c.rules.size() == 2);

        for (size_t i = 0; i < old_canary.size() && i < c.rules.size(); i++)
            CHECK(old_canary[i].name == c.rules[i].name && old_canary[i].ssid == c.rules[i].ssid);
    }

    // Every shipped rule restated as a group in a site file replaces it, quietly, in the same order
    {
        std::string site;

        for (const auto& l : rule_lines(shipped, spoof)) {
            const auto d = config_definition::from_line(l);
            const auto label = str_lower(d.header());
            site += fmt::format("{}.{}.ssid={}\n{}.{}.validmacs={}\n", spoof, label, d.first("ssid"), spoof, label,
                    d.first("validmacs"));
        }

        const auto r = shipped_rules_with(confdir, spoof, site);
        const auto was = resolve_rules(shipped, spoof);
        CHECK(r.messages.empty() && r.fatal.empty());
        CHECK((rule_names(r) == std::vector<std::string>{"foo1", "foo2"}));
        CHECK(r.rules.size() == 2 && was.rules.size() == 2);

        for (size_t i = 0; i < r.rules.size() && i < was.rules.size(); i++) {
            CHECK(r.rules[i].ssid == was.rules[i].ssid && r.rules[i].validmacs.size() == was.rules[i].validmacs.size());

            for (size_t m = 0; m < r.rules[i].validmacs.size() && m < was.rules[i].validmacs.size(); m++)
                CHECK(r.rules[i].validmacs[m] == was.rules[i].validmacs[m]);
        }
    }

    // A site group replaces the shipped rule of its name, and comes after the other one (Q11)
    {
        const auto r = shipped_rules_with(confdir, spoof,
                "alerts.apspoof.rule.Foo1.ssid=^Corp WiFi$\nalerts.apspoof.rule.Foo1.validmacs=02:00:00:00:00:01\n");
        CHECK(r.messages.empty() && r.fatal.empty());
        CHECK((rule_names(r) == std::vector<std::string>{"Foo2", "Foo1"}));
        CHECK(rule_ssid(r, "Foo1") == "^Corp WiFi$");

        const auto c = shipped_rules_with(confdir, canary, "alerts.ssidcanary.rule.foocanary.ssid=^Mine$\n");
        CHECK(c.messages.empty() && (rule_names(c) == std::vector<std::string>{"FooCanart2", "foocanary"}));
    }

    // A site alerts.apspoof.rule= line replaces every shipped rule; += adds, and a repeated name
    // replaces the shipped group, quietly
    {
        const auto all = shipped_rules_with(confdir, spoof, "alerts.apspoof.rule=Mine:ssid=x,validmacs=02:00:00:00:00:01\n");
        CHECK((rule_names(all) == std::vector<std::string>{"Mine"}) && all.messages.empty());

        const auto add = shipped_rules_with(confdir, spoof, "alerts.apspoof.rule+=FOO1:ssid=x,validmacs=02:00:00:00:00:01\n");
        CHECK((rule_names(add) == std::vector<std::string>{"Foo2", "FOO1"}));
        CHECK(add.messages.empty() && add.fatal.empty());
    }

    // One site value of a shipped group replaces just that value, and the rule keeps its place;
    // a bad one leaves the rule out
    {
        const auto r = shipped_rules_with(confdir, spoof, "alerts.apspoof.rule.foo1.ssid=only\n");
        CHECK((rule_names(r) == std::vector<std::string>{"Foo1", "Foo2"}) && r.fatal.empty() && r.messages.empty());
        CHECK(rule_ssid(r, "Foo1") == "only" && r.rules.size() == 2 && r.rules[0].validmacs.size() == 2);

        const auto c = shipped_rules_with(confdir, canary, "alerts.ssidcanary.rule.FooCanary.ssid=(bad\n");
        CHECK((rule_names(c) == std::vector<std::string>{"FooCanart2"}));
        CHECK(contains(c.messages, "the ssid isn't a valid regular expression within the regex limits (4096 bytes, groups "
                    "nested 32 deep) (") && !contains(c.messages, "(bad"));
    }

    // One option of a group in an override replaces just that value, and the group keeps its place
    {
        const std::string base = "alerts.apspoof.rule.corp.ssid=base\nalerts.apspoof.rule.corp.validmacs=02:00:00:00:00:01\n"
            "alerts.apspoof.rule=Next:ssid=n,validmacs=02:00:00:00:00:01\n";

        for (auto via : {override_via::opt_override, override_via::opt_override_dir, override_via::final_override}) {
            config_file cf;
            parse_with_override(cf, base, "alerts.apspoof.rule.corp.ssid=site\n", via);
            const auto r = resolve_rules(cf, spoof);
            CHECK(r.messages.empty() && r.fatal.empty());
            CHECK((rule_names(r) == std::vector<std::string>{"corp", "Next"}) && rule_ssid(r, "corp") == "site");
            CHECK(r.rules.size() == 2 && r.rules[0].validmacs.size() == 1);
        }

        // A root line in the override replaces the group: with no options it has no ssid, and is
        // left out
        config_file root_line;
        parse_with_override(root_line, base, "alerts.apspoof.rule.corp\n", override_via::final_override);
        const auto r = resolve_rules(root_line, spoof);
        CHECK((rule_names(r) == std::vector<std::string>{"Next"}) && contains(r.messages, "corp: no ssid ("));
    }

    // Group lines that can't be read stop Kismet, naming the line and never the value; old-name
    // trees are reported, not read
    {
        const std::vector<std::pair<std::string, std::string>> cases{
            {"alerts.apspoof.rule.foo1.validmac=v@lue\n", "Invalid config group alerts.apspoof.rule.foo1: an option name "
                "isn't one of ssid, validmacs ("},
            {"alerts.apspoof.rule.foo1.ssid=\n", "Invalid config group alerts.apspoof.rule.foo1: an option value is empty ("},
            {"alerts.ssidcanary.rule.c.validmacs=v@lue\n", "Invalid config group alerts.ssidcanary.rule.c: an option name "
                "isn't one of ssid ("},
            {"alerts.apspoof.rule.foo1\n", ""},
        };

        for (const auto& [site, msg] : cases) {
            const auto root = site.compare(0, spoof.size(), spoof) == 0 ? spoof : canary;
            const auto r = shipped_rules_with(confdir, root, site);

            if (msg.empty()) {
                // A bare root line is a group with no options, not a line with no value
                CHECK_NAME(r.fatal.empty() && contains(r.messages, "foo1: no ssid ("), site + " -> " + r.messages);
                continue;
            }

            CHECK_NAME(contains(r.fatal, msg) && contains(r.fatal, ":1)"), site + " -> " + r.fatal);
            CHECK_NAME(!contains(r.fatal, "v@lue") && !contains(r.messages, "v@lue"), r.fatal + r.messages);
        }

        config_file bare;
        const auto p = conf("alerts.apspoof.rule.foo1.ssid\n");
        bare.parse_config(p);
        CHECK(contains(resolve_rules(bare, spoof).fatal, "Invalid config lines under alerts.apspoof.rule. with no value"));

        config_file old;
        old.parse_config(conf("apspoof.foo.ssid=v@lue\nssidcanary.foo.ssid=v@lue\n"));
        const auto o = resolve_rules(old, spoof);
        CHECK(o.rules.empty() && o.fatal.empty());
        CHECK(contains(o.messages, "Ignoring config lines under apspoof.; groups are only read under alerts.apspoof.rule."));
        CHECK(contains(resolve_rules(old, canary).messages, "Ignoring config lines under ssidcanary.; groups are only "
                    "read under alerts.ssidcanary.rule."));
        CHECK(!contains(o.messages, "v@lue"));
    }

    Globalreg::globalreg->etc_dir = saved_etc;
}

static std::string to_crlf(const std::string& in_text) {
    std::string r;
    for (const auto c : in_text) {
        if (c == '\n')
            r += '\r';
        r += c;
    }
    return r;
}

// A config with CRLF line ends, included file too, reads the same values as its LF copy:
// sources and GPS with uuid= last, groups, device rules, BSSID lists, blank and comment lines
static void test_crlf() {
    const std::string inc_text = "dot11.karma.ignore_bssids+=02:00:00:00:4B:03\n"
        "kismet.source.up.uuid=AAAAAAAA-0000-0000-0000-00000000A002\n";
    const std::string text = "# CRLF fixture\n"
        "kismet.source=wlan0:name=a,uuid=AAAAAAAA-0000-0000-0000-00000000A001\n"
        "source=wlan1:name=b,channel_hop=false\n"
        "kismet.source.up=eth0\n"
        "   \n"
        "\t\n"
        "kismet.gps=serial:device=/dev/ttyACM0,name=g,uuid=AAAAAAAA-0000-0000-0000-00000000A003\n"
        "device_rules.rule=close-apple { when manuf contains \"Apple\" and signal > -60 tag \"close\" }\n"
        "device_rules.rule_disable=close-apple\n"
        "dot11.karma.ignore_bssids=02:00:00:00:4B:01, 02:00:00:00:4B:02 \n"
        "dot11.directed_beacon.ignore_bssids=06:00:00:00:00:00/FF:FF:FF:00:00:00\n"
        "include=";

    config_file lf;
    CHECK(lf.parse_config(conf(text + conf(inc_text) + "\n")) >= 0);
    config_file crlf;
    CHECK(crlf.parse_config(conf(to_crlf(text + conf(to_crlf(inc_text)) + "\n"))) >= 0);

    for (const auto& k : {"kismet.source", "kismet.gps", "device_rules.rule", "device_rules.rule_disable",
            "dot11.karma.ignore_bssids", "dot11.directed_beacon.ignore_bssids"}) {
        CHECK_NAME(!lf.fetch_opt_vec(k).empty(), k);
        CHECK_NAME(lf.fetch_opt_vec(k) == crlf.fetch_opt_vec(k), k);
        CHECK_NAME(lines_of(lf.fetch_opt_definitions(k)) == lines_of(crlf.fetch_opt_definitions(k)), k);
    }

    CHECK(crlf.fetch_opt_vec("dot11.karma.ignore_bssids").size() == 2);
    CHECK(crlf.fetch_opt_vec("device_rules.rule_disable") == vec{"close-apple"});

    // Every uuid= reads as a valid uuid, as it does from the LF file
    const auto uuids_of = [](config_file& cf) {
        vec r;
        for (const auto& k : {"kismet.source", "kismet.gps"}) {
            for (const auto& d : cf.fetch_opt_definitions(k)) {
                const auto u = d.first("uuid");
                if (u.empty())
                    continue;
                CHECK_NAME(!uuid(u).error, u);
                r.push_back(u);
            }
        }
        return r;
    };
    const auto lu = uuids_of(lf);
    CHECK(lu.size() == 3);
    CHECK(lu == uuids_of(crlf));

    for (const auto& k : {"dot11.karma.ignore_bssids", "dot11.directed_beacon.ignore_bssids"}) {
        const auto a = dot11_bssid_list::parse(lf.fetch_opt_vec(k), 256);
        const auto b = dot11_bssid_list::parse(crlf.fetch_opt_vec(k), 256);
        CHECK_NAME(!a.macs.empty() && a.invalid.empty(), k);
        CHECK_NAME(b.invalid.empty() && a.macs.size() == b.macs.size(), k);
        for (const auto& m : a.macs)
            CHECK_NAME(dot11_bssid_list::listed(b.macs, m), k);
    }

    // The old name source= is reported alike (reports are made once, and name their own files)
    CHECK(crlf.legacy_name_uses().size() == lf.legacy_name_uses().size());
    const auto lr = lf.legacy_name_reports(true);
    CHECK(!lr.empty() && crlf.legacy_name_reports(true).size() == lr.size());
}

static std::string default_fixture() {
    std::string f{__FILE__};
    auto slash = f.rfind('/');
    return (slash == std::string::npos ? std::string{"."} : f.substr(0, slash)) + "/legacy.txt";
}

int main(int argc, char *argv[]) {
    Globalreg::globalreg = new global_registry;

    // Config errors are reported through the message bus
    auto entrytracker = entry_tracker::create_entrytracker();
    auto timetracker = time_tracker::create_timetracker();
    auto eventbus = event_bus::create_eventbus();
    Globalreg::globalreg->messagebus = message_bus::create_messagebus();

    const char *td = getenv("TMPDIR");
    std::string tmpl = std::string{td != nullptr && *td != '\0' ? td : "/tmp"} + "/kis_config_names_XXXXXX";
    if (mkdtemp(tmpl.data()) == nullptr) {
        perror("mkdtemp");
        return 1;
    }
    tmpdir = tmpl;

    test_every_row();
    test_directives();
    test_parse_side();
    test_names_off();
    test_master_names(argc > 1 ? argv[1] : default_fixture());
    test_legacy_warning();
    test_conflicts();
    test_merged_names();
    test_hide_data();
    test_definitions(tree_conf_dir(argv[0]));
    test_tree_groups();
    test_saved_files();
    test_alert_rates(tree_conf_dir(argv[0]));
    test_alert_rules(tree_conf_dir(argv[0]));
    test_crlf();

    if (failures) {
        fprintf(stderr, "%d check(s) failed; files left in %s\n", failures, tmpdir.c_str());
        return 1;
    }

    // Only the files this test made are in its own directory
    if (auto d = opendir(tmpdir.c_str())) {
        while (auto e = readdir(d)) {
            std::string n = e->d_name;
            if (n != "." && n != "..")
                unlink(path_of(n).c_str());
        }
        closedir(d);
    }
    rmdir(tmpdir.c_str());

    printf("config_names config_file: all tests passed\n");
    return 0;
}
