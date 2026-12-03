/* What test/list_sources/golden_test feeds the server's serializer and output_test feeds
 * kismet_list_sources' renderer; golden_json.h holds the server's JSON for it.
 */

#ifndef __TEST_LIST_SOURCES_GOLDEN_INPUTS_H__
#define __TEST_LIST_SOURCES_GOLDEN_INPUTS_H__

#include <string>
#include <vector>

#include "datasource_catalog.h"
#include "../../tools/list_sources_run.h"
#include "nlohmann/json.hpp"

namespace golden {
    inline list_sources::helper_result result_for(std::string_view type) {
        list_sources::helper_result r;
        for (const auto& e : datasource_catalog) {
            if (e.type == type) {
                r.type = std::string(e.type);
                r.binary = std::string(e.binary);
                r.description = std::string(e.description);
            }
        }
        r.result = list_sources::outcome::ok;
        return r;
    }

    // Text as it leaves decode_listreport: ids printable, free text already cleaned
    inline std::vector<list_sources::helper_result> inputs() {
        std::vector<list_sources::helper_result> rs;

        auto a = result_for("linuxwifi");
        a.version = "fake-1.0 \"q\" <x> & \\u001b";
        a.ifaces.push_back({"wlan9", "", std::nullopt, std::nullopt});
        a.ifaces.push_back({"fake0", "a,,b,", std::string("fake0mon"), std::string("Hw <&> \"q\" \xc3\xa9")});
        rs.push_back(std::move(a));

        auto b = result_for("rtl433");
        b.ifaces.push_back({"rtl433-0", "", std::string(""), std::string("Generic")});
        rs.push_back(std::move(b));

        return rs;
    }

    // The server's type_driver record cut to the keys kismet_list_sources prints
    inline nlohmann::json reduce_driver(nlohmann::json arr) {
        for (auto& o : arr) {
            auto& d = o["kismet.datasource.type_driver"];
            nlohmann::json keep = nlohmann::json::object();
            for (const char *k : {"kismet.datasource.driver.type", "kismet.datasource.driver.description"})
                if (d.contains(k))
                    keep[k] = d[k];
            d = keep;
        }
        return arr;
    }
}

#endif
