/* Every route the server registers (routes.inc, from gen_routes.py), for route_test and
 * route_fuzz */

#ifndef __HTTPD_ROUTE_ROUTES_H__
#define __HTTPD_ROUTE_ROUTES_H__

#include <stdint.h>
#include <string>
#include <vector>

namespace route_table {

enum class route_kind : uint8_t { route, unauth, websocket };

struct route_def {
    route_kind kind;
    const char *route;
    bool has_ext;
    const char *exts;
};

inline constexpr route_def all[] = {
#include "routes.inc"
};

inline std::vector<std::string> split_exts(const route_def& d) {
    std::vector<std::string> out;
    std::string cur;
    const std::string e = d.exts;

    if (e.empty())
        return out;

    for (const auto c : e) {
        if (c == '|') {
            out.push_back(cur);
            cur.clear();
        } else {
            cur += c;
        }
    }
    out.push_back(cur);
    return out;
}

}

#endif
