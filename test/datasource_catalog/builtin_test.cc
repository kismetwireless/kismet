/* The datasource catalog (datasource_catalog.h) against the builders the server registers
 * (datasource_builtin.cc), without a server: the same check the server makes at startup.
 *
 *   make test/datasource_catalog/builtin_test && test/datasource_catalog/builtin_test
 */

#include "config.h"

#include <cstdio>
#include <string>
#include <vector>

#include "configfile.h"
#include "datasource_builtin.h"
#include "datasource_catalog.h"
#include "dlttracker.h"
#include "entrytracker.h"
#include "eventbus.h"
#include "globalregistry.h"
#include "ipctracker_v2.h"
#include "kis_net_beast_httpd.h"
#include "messagebus.h"
#include "packetchain.h"
#include "timetracker.h"

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

static void print_lines(const std::vector<std::string>& l) {
    for (const auto& s : l)
        fprintf(stderr, "    %s\n", s.c_str());
}

// The startup check finds nothing on the real builders
static void test_builtin_matches(const std::vector<datasource_catalog_observed>& observed) {
    CHECK(observed.size() == datasource_catalog.size());

    const auto m = datasource_catalog_mismatches(observed);
    CHECK(m.empty());
    print_lines(m);
}

// Changed values in what the builders report are caught, so the check above is live
static void test_drift_detected(const std::vector<datasource_catalog_observed>& observed) {
    auto changed = observed;
    for (auto& o : changed) {
        if (o.type == "linuxwifi") {
            o.binary = "kismet_cap_linux_wifi2";
            o.list_capable = !o.list_capable;
            o.hw_share_group = "rtlsdr";
        }
        if (o.type == "pcapfile")
            o.description = "Pre-recorded pcap file";
    }

    const std::vector<std::string> expect = {
        "type 'pcapfile': description \"Pre-recorded pcap file\" registered, catalog has \"Pre-recorded pcap or pcapng file\"",
        "type 'linuxwifi': helper 'kismet_cap_linux_wifi2' registered, catalog has 'kismet_cap_linux_wifi'",
        std::string("type 'linuxwifi': list_capable ") + (datasource_catalog_linux ? "false" : "true") +
            " registered, catalog has " + (datasource_catalog_linux ? "true" : "false"),
        "type 'linuxwifi': hw_share_group 'rtlsdr' registered, catalog has 'wifi'",
    };

    const auto m = datasource_catalog_mismatches(changed);
    CHECK(m == expect);
    if (m != expect)
        print_lines(m);
}

int main() {
    Globalreg::globalreg = new global_registry;
    Globalreg::globalreg->kismet_config = new config_file;

    // What a datasource needs to be built, as the server creates them before registering sources
    auto entrytracker = entry_tracker::create_entrytracker();
    auto timetracker = time_tracker::create_timetracker();
    auto eventbus = event_bus::create_eventbus();
    Globalreg::globalreg->messagebus = message_bus::create_messagebus();
    auto httpd = kis_net_beast_httpd::create_httpd();
    auto ipctracker = ipc_tracker_v2::create_ipctracker();
    auto packetchain = packet_chain::create_packetchain();
    auto dlttracker = dlt_tracker::create_dltt();

    if (httpd == nullptr || packetchain == nullptr) {
        fprintf(stderr, "could not create the server components a datasource needs\n");
        return 1;
    }

    const auto observed = observe_datasource_builders(builtin_datasource_builders());

    test_builtin_matches(observed);
    test_drift_detected(observed);

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    printf("datasource catalog builtin tests passed\n");
    return 0;
}
