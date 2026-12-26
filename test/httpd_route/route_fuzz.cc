/* libFuzzer harness for web route matching: kis_httpd_route against the regex matcher it
 * replaced, with the route's literal text escaped (route_ref.h).  The first byte picks the
 * route: a registered one (routes.inc, the second byte its index) or one made of the input
 * up to the first 0x01 byte, with an extension list the first byte picks.  The rest is the
 * path.  Checked on every input: the same match and the same parameters.
 *
 * The regex recurses per character, so paths are cut to max_path bytes.
 *
 * Built without KIS_UNIT_FUZZ it runs seeded random inputs instead, for the normal, asan
 * and ubsan flavors.
 */

#include "config.h"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <random>
#include <string>
#include <string_view>
#include <vector>

#include "kis_net_httpd_route.h"

#include "route_ref.h"
#include "routes.h"

namespace {

constexpr size_t max_path = 1024;
constexpr size_t n_routes = sizeof(route_table::all) / sizeof(route_table::all[0]);

void fail(const char *what, const std::string& route, const std::string& path) {
    fprintf(stderr, "route_fuzz: %s: route %zu bytes, path %zu bytes\n", what, route.size(), path.size());
    abort();
}

const std::vector<std::vector<std::string>> ext_lists = {
    {}, {"json"}, {"json", "jsonp"}, {"jsonp", "json"}, {"a", "ab"}, {""}, {"x.y"}, {"cmd", "ws"},
};

void check(const std::string& route, bool has_ext, const std::vector<std::string>& exts,
        const std::string& path) {
    const auto p = kis_httpd_route::compile(route, has_ext, exts);
    kis_httpd_route::match_result m;
    kis_httpd_route::param_map_t got;
    const bool matched = kis_httpd_route::match(p, path, m);
    if (matched)
        kis_httpd_route::add_params(p, m, got);

    const route_ref::route rr(route, has_ext, exts, true);
    route_ref::param_map_t want;
    const bool ref_matched = rr.match(path, want);

    if (matched != ref_matched)
        fail("match differs", route, path);
    if (got != want)
        fail("parameters differ", route, path);

    // Captured values view the path
    if (matched) {
        for (size_t k = 0; k < p.keys.size(); k++) {
            const auto& v = m.values[k];
            if (v.empty() || v.find('/') != std::string_view::npos ||
                    v.data() < path.data() || v.data() + v.size() > path.data() + path.size())
                fail("bad value", route, path);
        }
    }
}

void run(const uint8_t *data, size_t size) {
    if (size < 2)
        return;

    const auto sel = data[0];
    std::string_view in(reinterpret_cast<const char *>(data + 1), size - 1);

    if ((sel & 0x80) == 0) {
        const auto& d = route_table::all[(static_cast<size_t>(sel) << 8 | data[1]) % n_routes];
        in.remove_prefix(1);
        const std::string path(in.substr(0, max_path));
        check(d.route, d.has_ext, route_table::split_exts(d), path);
        return;
    }

    // A route of the fuzzer's own; the regex can't take more parameters than the matcher
    const auto cut = in.find('\x01');
    if (cut == std::string_view::npos)
        return;

    const std::string route(in.substr(0, std::min<size_t>(cut, 128)));
    const std::string path(in.substr(cut + 1, max_path));

    size_t params = 0;
    for (const auto c : route)
        if (c == ':')
            params++;
    if (params > kis_httpd_route::max_params)
        return;

    const bool has_ext = (sel & 0x40) != 0;
    check(route, has_ext, has_ext ? ext_lists[sel % ext_lists.size()] : std::vector<std::string>{}, path);
}

}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    run(data, size);
    return 0;
}

#ifndef KIS_UNIT_FUZZ
int main(int argc, char **argv) {
    const unsigned runs = argc > 1 ? static_cast<unsigned>(atoi(argv[1])) : 100000;
    std::mt19937 rng(42);
    std::vector<uint8_t> buf;

    static const uint8_t pool[] = {'a', 'b', 'j', 's', 'o', 'n', 'p', '0', '/', ':', '.', '?', '\n',
        '\r', 0x00, 0x01, 0xff, '-', '%'};
    static const char *pieces[] = {"/devices/by-key/", "/device", ".json", ".jsonp", ".pcapng",
        ".cmd", "?a=1", ":key", "/:x", "/a/b", "..", "?\n"};
    constexpr size_t n_pieces = sizeof(pieces) / sizeof(pieces[0]);

    for (unsigned i = 0; i < runs; i++) {
        buf.clear();
        buf.push_back(static_cast<uint8_t>(rng()));
        buf.push_back(static_cast<uint8_t>(rng()));

        // Half the registered routes get a filled-in path to start from
        if ((buf[0] & 0x80) == 0 && rng() % 2 == 0) {
            const auto& d = route_table::all[(static_cast<size_t>(buf[0]) << 8 | buf[1]) % n_routes];
            const std::string r = d.route;
            std::string u;
            for (size_t j = 0; j < r.size(); ) {
                if (r[j] != ':') {
                    u += r[j++];
                    continue;
                }
                auto end = r.find('/', j);
                j = end == std::string::npos ? r.size() : end;
                u += rng() % 2 ? "a.b" : "x";
            }
            buf.insert(buf.end(), u.begin(), u.end());
        }

        const size_t n = rng() % 48;
        for (size_t j = 0; j < n; j++) {
            if (rng() % 4 == 0) {
                const std::string p = pieces[rng() % n_pieces];
                buf.insert(buf.end(), p.begin(), p.end());
            } else {
                buf.push_back(rng() % 8 == 0 ? static_cast<uint8_t>(rng()) : pool[rng() % sizeof(pool)]);
            }
        }

        run(buf.data(), buf.size());
    }

    printf("route_fuzz: %u inputs\n", runs);
    return 0;
}
#endif
