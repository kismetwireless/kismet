/* Golden test of the shipped config files: an older conf/ (old option names) and the current
 * conf/ (namespaced names) load to the same options, with the same values in the same order,
 * on their own and with the wardrive override, except for the values listed in removed_values.
 * The current files use no old names.
 *
 *   test/config_names/golden.sh [ref]     (prepares both dirs and runs this)
 *   test/config_names/golden_test <old conf dir> <new conf dir>
 */

#include "config.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <string>
#include <vector>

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
        const std::string&, const std::list<std::string>&, std::shared_ptr<kis_net_web_endpoint>) {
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
};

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

static void compare(const std::string& old_dir, const std::string& new_dir, const std::string& flavor) {
    const auto what = flavor.empty() ? std::string{"base"} : "--override " + flavor;

    const auto o = load(old_dir, flavor);
    const auto n = load(new_dir, flavor);

    CHECK(o.ok);
    CHECK(n.ok);

    // A load that found next to nothing would compare equal and prove nothing
    CHECK(o.values.size() > 100);
    CHECK(first_value(o.values, "httpd.port") == "2501");

    // Only the removed values differ
    CHECK(same_options(without_removed(o.values, n.values, what), n.values, what));

    // The old files went through the old names, and the new ones through none
    CHECK(!o.legacy_uses.empty());

    for (const auto& u : n.legacy_uses)
        fprintf(stderr, "%s: the new files use an old name: %s\n", what.c_str(), u.c_str());

    CHECK(n.legacy_uses.empty());

    printf("%s: %zu options, %zu old names in the old files, %zu in the new\n", what.c_str(),
            n.values.size(), o.legacy_uses.size(), n.legacy_uses.size());
}

int main(int argc, char *argv[]) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s <old conf dir> <new conf dir>\n", argv[0]);
        return 2;
    }

    Globalreg::globalreg = new global_registry;

    // Config errors are reported through the message bus
    auto entrytracker = entry_tracker::create_entrytracker();
    auto timetracker = time_tracker::create_timetracker();
    auto eventbus = event_bus::create_eventbus();
    Globalreg::globalreg->messagebus = message_bus::create_messagebus();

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
