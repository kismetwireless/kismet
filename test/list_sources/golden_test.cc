/* kismet_list_sources --json against the server: the inputs in golden_inputs.h built into
 * kis_datasource_interface records as handle_packet_interfaces_report_v3 builds them and
 * serialized by the server's JSON serializer must equal golden_json.h, and the tool's renderer
 * must give the same JSON (type_driver cut to the keys the tool prints).  output_test checks the
 * tool against golden_json.h without the server; this test keeps golden_json.h honest.
 *
 *   make test/list_sources/golden_test && test/list_sources/golden_test
 */

#include "config.h"

#include <cstdio>
#include <memory>
#include <sstream>
#include <string>

#include "entrytracker.h"
#include "globalregistry.h"
#include "json_adapter.h"
#include "kis_datasource.h"
#include "../../tools/list_sources_output.h"

#include "golden_inputs.h"
#include "golden_json.h"

static int failures = 0;

#define CHECK(...) do { \
    if (!(__VA_ARGS__)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #__VA_ARGS__); \
        failures++; \
    } \
} while (0)

static nlohmann::json server_json() {
    auto listed_id = Globalreg::globalreg->entrytracker->register_field("kismet.datasourcetracker.listed_interface",
            tracker_element_factory<kis_datasource_interface>(), "automatically discovered available interface");

    auto vec = std::make_shared<tracker_element_vector>();

    for (const auto& r : golden::inputs()) {
        auto builder = std::make_shared<kis_datasource_builder>();
        builder->set_source_type(r.type);
        builder->set_source_description(r.description);
        builder->set_list_capable(true);

        for (const auto& li : r.ifaces) {
            auto intf = std::make_shared<kis_datasource_interface>(listed_id);
            intf->set_prototype(builder);
            intf->set_datasource_version(r.version);
            intf->populate(li.iface, li.flags);
            if (li.capif)
                intf->set_cap_interface(*li.capif);
            if (li.hardware)
                intf->set_hardware(*li.hardware);
            vec->push_back(intf);
        }
    }

    std::stringstream ss;
    json_adapter::pack(ss, vec);
    return nlohmann::json::parse(ss.str());
}

int main() {
    Globalreg::globalreg = new global_registry;
    auto entrytracker = entry_tracker::create_entrytracker();

    const auto server = server_json();
    const auto golden_doc = nlohmann::json::parse(golden::json);

    if (server != golden_doc) {
        fprintf(stderr, "server serialization differs from golden_json.h; it is now:\n%s\n", server.dump(4).c_str());
        failures++;
    }

    const auto tool = nlohmann::json::parse(list_sources::render_json(golden::inputs()));
    if (tool != golden::reduce_driver(server)) {
        fprintf(stderr, "kismet_list_sources JSON:\n%s\n", tool.dump(4).c_str());
        failures++;
    }

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    printf("list_sources golden JSON tests passed\n");
    return 0;
}
