/* Golden test of the shipped config files: an older conf/ (old option names) and the current
 * conf/ (namespaced names) load to the same options, with the same values in the same order,
 * on their own and with the wardrive override, except for the values listed in removed_values
 * and the options and alerts added since.
 * The alert rates and the APSPOOF and SSIDCANARY rules, which may be written one-line or as
 * groups, are compared by what they resolve to instead.  The current files use no old names.
 *
 *   test/config_names/golden.sh [ref]     (prepares both dirs and runs this)
 *   test/config_names/golden_test <old conf dir> <new conf dir>
 *
 * With --same, two copies of one conf/ (run.sh: the shipped files and their CRLF copy) load
 * to exactly the same options and alerts.
 */

#include "config.h"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "alert_config.h"
#include "configfile.h"
#include "entrytracker.h"
#include "eventbus.h"
#include "globalregistry.h"
#include "kis_net_beast_httpd.h"
#include "messagebus.h"
#include "timetracker.h"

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

using option_values = std::map<std::string, std::vector<std::string>>;

// Every option of the loaded config, under the name it's stored as, with its values in order
class dump_config : public config_file {
public:
    option_values dump() {
        option_values r;

        kis_lock_guard<kis_mutex> lk(config_locker, "golden_test dump");

        for (const auto& [k, ents] : config_map)
            for (const auto& e : ents)
                r[k].push_back(e.value);

        return r;
    }
};

struct loaded_config {
    bool ok = false;
    option_values values;
    std::vector<std::string> legacy_uses;
    // What the alert roots resolve to, and the problems found reading them
    std::vector<std::string> alerts;
    std::vector<std::string> alert_messages;
};

// Group roots compared by what they resolve to, not by their keys and values
inline constexpr std::array<std::string_view, 3> alert_roots{"alerts.apspoof.rule", "alerts.rate", "alerts.ssidcanary.rule"};

static bool under_alert_root(const std::string& in_key) {
    for (const auto& r : alert_roots) {
        if (in_key == r || (in_key.size() > r.size() && in_key.compare(0, r.size(), r) == 0 && in_key[r.size()] == '.'))
            return true;
    }

    return false;
}

static std::string rate_text(const alert_rate& in_rate) {
    return std::to_string(in_rate.count) + "/" + std::to_string(alert_time_unit_conv[in_rate.unit]) + "s";
}

// The problems fetch_opt_definitions found, added to io_messages (it clears what it's given)
static std::vector<config_definition> fetch_definitions(config_file& in_cf, const std::string& in_root,
        std::vector<std::string>& io_messages) {
    std::vector<std::string> errors;
    std::vector<std::string> fatal;

    auto r = in_cf.fetch_opt_definitions(in_root, errors, fatal);

    io_messages.insert(io_messages.end(), errors.begin(), errors.end());
    io_messages.insert(io_messages.end(), fatal.begin(), fatal.end());

    return r;
}

// The rates sorted by alert name, then each rule root's rules in rule order
static void resolve_alerts(config_file& in_cf, loaded_config& io_r) {
    const auto rates = resolve_alert_rates(fetch_definitions(in_cf, "alerts.rate", io_r.alert_messages));
    std::vector<std::string> rate_lines;

    for (const auto& r : rates.rates)
        rate_lines.push_back("alerts.rate " + r.rate.name + " limit " + rate_text(r.rate.limit) + " burst " +
                rate_text(r.rate.burst));

    std::sort(rate_lines.begin(), rate_lines.end());
    io_r.alerts = rate_lines;
    io_r.alert_messages.insert(io_r.alert_messages.end(), rates.errors.begin(), rates.errors.end());

    if (!rates.fatal.empty())
        io_r.alert_messages.push_back(rates.fatal);

    for (const auto& [root, need_macs] : {std::pair{"alerts.apspoof.rule", true}, std::pair{"alerts.ssidcanary.rule", false}}) {
        const auto rules = resolve_alert_ssid_rules(root, fetch_definitions(in_cf, root, io_r.alert_messages), need_macs);

        for (const auto& r : rules.rules) {
            auto l = std::string{root} + " " + r.name + " ssid=" + r.ssid + " validmacs=";

            for (const auto& m : r.validmacs)
                l += m.mac_full_to_string() + ";";

            io_r.alerts.push_back(l);
        }

        io_r.alert_messages.insert(io_r.alert_messages.end(), rules.errors.begin(), rules.errors.end());
    }
}

// Load kismet.conf from a dir the way the server does, with %E pointing at that dir
static loaded_config load(const std::string& dir, const std::string& flavor) {
    loaded_config r;

    Globalreg::globalreg->etc_dir = dir;

    dump_config cf;

    if (!flavor.empty())
        cf.set_final_override(dir + "/kismet_" + flavor + ".conf");

    if (cf.parse_config(dir + "/kismet.conf") < 0)
        return r;

    r.ok = true;
    r.values = cf.dump();
    r.legacy_uses = cf.legacy_name_uses();
    resolve_alerts(cf, r);
    return r;
}

static std::string joined(const std::vector<std::string>& v) {
    std::string r;

    for (const auto& s : v) {
        if (!r.empty())
            r += " | ";
        r += s;
    }

    return r;
}

// Print every option whose values differ; true when the two are the same
static bool same_options(const option_values& a, const option_values& b, const std::string& what) {
    bool same = true;

    for (const auto& [k, v] : a) {
        auto i = b.find(k);

        if (i == b.end()) {
            fprintf(stderr, "%s: %s only in the old files: %s\n", what.c_str(), k.c_str(), joined(v).c_str());
            same = false;
        } else if (i->second != v) {
            fprintf(stderr, "%s: %s differs\n  old: %s\n  new: %s\n", what.c_str(), k.c_str(),
                    joined(v).c_str(), joined(i->second).c_str());
            same = false;
        }
    }

    for (const auto& [k, v] : b) {
        if (a.find(k) == a.end()) {
            fprintf(stderr, "%s: %s only in the new files: %s\n", what.c_str(), k.c_str(), joined(v).c_str());
            same = false;
        }
    }

    return same;
}

static std::string first_value(const option_values& v, const std::string& key) {
    auto i = v.find(key);

    if (i == v.end() || i->second.empty())
        return "";

    return i->second[0];
}

// Values deliberately removed since the old files, each with why
struct removed_value {
    const char *key;
    const char *value;
    const char *why;
};

static const removed_value removed_values[] = {
    {"alerts.rate", "DISASSOCTRAFFIC,10/min,1/sec", "nothing raises DISASSOCTRAFFIC since 973b5ef7e"},
};

// The old values without the removed ones; each must still be in the old files once, and not in
// the new ones, so the list can't outlive what it excuses
static option_values without_removed(option_values in_old, const option_values& in_new, const std::string& what) {
    for (const auto& r : removed_values) {
        auto& ov = in_old[r.key];
        const auto n = std::count(ov.begin(), ov.end(), r.value);

        if (n != 1)
            fprintf(stderr, "%s: removed %s=%s (%s) is in the old files %ld times, not once\n", what.c_str(),
                    r.key, r.value, r.why, static_cast<long>(n));
        CHECK(n == 1);

        ov.erase(std::remove(ov.begin(), ov.end(), r.value), ov.end());

        const auto ni = in_new.find(r.key);
        CHECK(ni == in_new.end() || std::count(ni->second.begin(), ni->second.end(), r.value) == 0);
    }

    return in_old;
}

// The new values without the options added since the old files, which have nothing to compare
// against; an option in both must still have the same values
static option_values without_added(option_values in_new, const option_values& in_old, size_t& out_added) {
    out_added = std::erase_if(in_new, [&](const auto& kv) { return in_old.find(kv.first) == in_old.end(); });
    return in_new;
}

// An alert's root and name ("alerts.rate APSPOOF"), what its rate or rule is compared under
static std::string alert_key(const std::string& in_alert) {
    const auto sp = in_alert.find(' ');
    return sp == std::string::npos ? in_alert : in_alert.substr(0, in_alert.find(' ', sp + 1));
}

// The new alerts without the ones added since the old files
static std::vector<std::string> alerts_without_added(std::vector<std::string> in_new, const std::vector<std::string>& in_old,
        size_t& out_added) {
    std::set<std::string> old_keys;
    for (const auto& a : in_old)
        old_keys.insert(alert_key(a));

    out_added = std::erase_if(in_new, [&](const auto& a) { return old_keys.count(alert_key(a)) == 0; });
    return in_new;
}

static option_values without_alert_roots(option_values in_values) {
    std::erase_if(in_values, [](const auto& kv) { return under_alert_root(kv.first); });
    return in_values;
}

// The old resolved alerts without the removed rates, each there once
static std::vector<std::string> alerts_without_removed(std::vector<std::string> in_old, const std::string& what) {
    for (const auto& r : removed_values) {
        if (std::string_view{r.key} != "alerts.rate")
            continue;

        alert_rate_line l;
        CHECK(parse_alert_rate_line(r.value, l) == alert_rate_line_error::none);

        const auto prefix = "alerts.rate " + l.name + " ";
        const auto before = in_old.size();
        std::erase_if(in_old, [&prefix](const std::string& a) { return a.compare(0, prefix.size(), prefix) == 0; });
        const auto n = before - in_old.size();

        if (n != 1)
            fprintf(stderr, "%s: removed rate %s resolves in the old files %zu times, not once\n", what.c_str(),
                    l.name.c_str(), static_cast<size_t>(n));
        CHECK(n == 1);
    }

    return in_old;
}

static bool same_alerts(const std::vector<std::string>& a, const std::vector<std::string>& b, const std::string& what) {
    if (a == b)
        return true;

    fprintf(stderr, "%s: the alert rates and rules differ\n  old: %s\n  new: %s\n", what.c_str(), joined(a).c_str(),
            joined(b).c_str());
    return false;
}

static void compare(const std::string& old_dir, const std::string& new_dir, const std::string& flavor) {
    const auto what = flavor.empty() ? std::string{"base"} : "--override " + flavor;

    const auto o = load(old_dir, flavor);
    const auto n = load(new_dir, flavor);

    CHECK(o.ok);
    CHECK(n.ok);

    // A load that found next to nothing would compare equal and prove nothing
    CHECK(o.values.size() > 100);
    CHECK(first_value(o.values, "httpd.port") == "2501");

    // Only the removed values differ, apart from options and alerts added since; the alert roots
    // by what they resolve to, which can't be nothing
    size_t added_options = 0;
    size_t added_alerts = 0;
    const auto old_values = without_alert_roots(without_removed(o.values, n.values, what));
    CHECK(same_options(old_values, without_added(without_alert_roots(n.values), old_values, added_options), what));
    CHECK(same_alerts(alerts_without_removed(o.alerts, what), alerts_without_added(n.alerts, o.alerts, added_alerts), what));
    CHECK(n.alerts.size() >= 60);
    printf("%s: %zu options and %zu alerts added since the old files\n", what.c_str(), added_options, added_alerts);

    for (const auto& m : o.alert_messages)
        fprintf(stderr, "%s: reading the old alert config: %s\n", what.c_str(), m.c_str());
    for (const auto& m : n.alert_messages)
        fprintf(stderr, "%s: reading the new alert config: %s\n", what.c_str(), m.c_str());

    CHECK(o.alert_messages.empty() && n.alert_messages.empty());

    // The old files went through the old names, and the new ones through none
    CHECK(!o.legacy_uses.empty());

    for (const auto& u : n.legacy_uses)
        fprintf(stderr, "%s: the new files use an old name: %s\n", what.c_str(), u.c_str());

    CHECK(n.legacy_uses.empty());

    printf("%s: %zu options, %zu old names in the old files, %zu in the new\n", what.c_str(),
            n.values.size(), o.legacy_uses.size(), n.legacy_uses.size());
}

// Two copies of the same files, such as LF and CRLF ones, load to exactly the same options,
// alerts and old-name uses
static void compare_same(const std::string& a_dir, const std::string& b_dir, const std::string& flavor) {
    const auto what = flavor.empty() ? std::string{"same base"} : "same --override " + flavor;

    const auto a = load(a_dir, flavor);
    const auto b = load(b_dir, flavor);

    CHECK(a.ok && b.ok);
    CHECK(a.values.size() > 100);
    CHECK(first_value(b.values, "httpd.port") == "2501");
    CHECK(same_options(a.values, b.values, what));
    CHECK(same_alerts(a.alerts, b.alerts, what));
    CHECK(a.alert_messages.empty() && b.alert_messages.empty());
    CHECK(a.legacy_uses == b.legacy_uses);

    printf("%s: %zu options, %zu alerts\n", what.c_str(), b.values.size(), b.alerts.size());
}

int main(int argc, char *argv[]) {
    const bool same = argc == 4 && std::string_view{argv[1]} == "--same";

    if (argc != 3 && !same) {
        fprintf(stderr, "usage: %s <old conf dir> <new conf dir>\n"
                "       %s --same <conf dir> <copy of it>\n", argv[0], argv[0]);
        return 2;
    }

    Globalreg::globalreg = new global_registry;

    // Config errors are reported through the message bus
    auto entrytracker = entry_tracker::create_entrytracker();
    auto timetracker = time_tracker::create_timetracker();
    auto eventbus = event_bus::create_eventbus();
    Globalreg::globalreg->messagebus = message_bus::create_messagebus();

    if (same) {
        compare_same(argv[2], argv[3], "");
        compare_same(argv[2], argv[3], "wardrive");

        if (failures) {
            fprintf(stderr, "%d check(s) failed\n", failures);
            return 1;
        }

        printf("golden_test --same: all checks passed\n");
        return 0;
    }

    compare(argv[1], argv[2], "");
    compare(argv[1], argv[2], "wardrive");

    // The override must change something, or the second compare tested the base again
    const auto base = load(argv[2], "");
    const auto wardrive = load(argv[2], "wardrive");
    CHECK(first_value(base.values, "dot11.ap_only_survey") == "false");
    CHECK(first_value(wardrive.values, "dot11.ap_only_survey") == "true");

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    printf("golden_test: all checks passed\n");
    return 0;
}
