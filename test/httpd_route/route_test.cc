/* Tests for web route matching (kis_httpd_route) against the regex matcher it replaced
 * (route_ref.h), over every route the server registers (routes.inc):
 *
 *  - each route against a corpus of its own paths (every parameter filled with sample
 *    values, every extension, near misses, '?' tails, CR/LF, NUL and high bytes), and every
 *    route against every other route's paths: the same match and the same parameters as the
 *    regex with the route's literal text escaped.  Against the regex as the server built it,
 *    only routes with a regex metacharacter in their literal text may differ;
 *  - known values for the cases the regex decided by backtracking;
 *  - paths of up to 1 MB on a 64 KiB thread stack, where the regex crashed past ~1000 bytes.
 *
 *   make test/httpd_route/route_test && test/httpd_route/route_test
 *   test/httpd_route/route_test bench [rounds]    old vs new, routes in table order
 *   test/httpd_route/route_test stack-ref         the regex on a 128 KiB stack (crashes)
 */

#include "config.h"

#include <pthread.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include "kis_net_httpd_route.h"

#include "route_ref.h"
#include "routes.h"

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

using route_table::route_def;
using param_map_t = kis_httpd_route::param_map_t;

namespace {

struct result {
    bool matched = false;
    param_map_t params;

    bool operator==(const result& o) const { return matched == o.matched && params == o.params; }
};

struct route_set {
    const route_def *def;
    kis_httpd_route::pattern pat;
    std::unique_ptr<route_ref::route> esc;
    std::unique_ptr<route_ref::route> raw;
    // A regex metacharacter in the literal text or extensions: the raw regex may differ
    bool meta = false;
};

std::string printable(const std::string& s) {
    std::string out;
    for (const auto c : s) {
        const auto u = static_cast<unsigned char>(c);
        if (u < 0x20 || u >= 0x7f || c == '\\') {
            char b[8];
            snprintf(b, sizeof(b), "\\x%02x", u);
            out += b;
        } else {
            out += c;
        }
    }
    return out.size() > 200 ? out.substr(0, 200) + "..." : out;
}

result match_new(const kis_httpd_route::pattern& p, const std::string& url) {
    result r;
    kis_httpd_route::match_result m;
    r.matched = kis_httpd_route::match(p, url, m);
    if (r.matched)
        kis_httpd_route::add_params(p, m, r.params);
    return r;
}

result match_ref(const route_ref::route& rr, const std::string& url) {
    result r;
    r.matched = rr.match(url, r.params);
    return r;
}

bool has_meta(const route_def& d) {
    const std::string r = d.route;
    constexpr std::string_view meta = "\\^$.|?*+()[]{}";

    // Literal text only; a parameter runs from ':' to the next '/'
    bool in_param = false;
    for (const auto c : r) {
        if (c == ':')
            in_param = true;
        else if (c == '/')
            in_param = false;
        if (!in_param && meta.find(c) != std::string_view::npos)
            return true;
    }

    for (const auto& e : route_table::split_exts(d))
        for (const auto c : e)
            if (meta.find(c) != std::string_view::npos)
                return true;

    return false;
}

std::vector<route_set> load_routes() {
    std::vector<route_set> out;
    for (const auto& d : route_table::all) {
        route_set s;
        s.def = &d;
        const auto exts = route_table::split_exts(d);
        s.pat = kis_httpd_route::compile(d.route, d.has_ext, exts);
        s.esc = std::make_unique<route_ref::route>(d.route, d.has_ext, exts, true);
        s.raw = std::make_unique<route_ref::route>(d.route, d.has_ext, exts, false);
        s.meta = has_meta(d);
        out.push_back(std::move(s));
    }
    return out;
}

// The route with its n'th parameter replaced by vals[n]
std::string fill(const std::string& route, const std::vector<std::string>& vals) {
    std::string out;
    size_t n = 0;
    for (size_t i = 0; i < route.size(); ) {
        if (route[i] != ':') {
            out += route[i++];
            continue;
        }
        auto end = route.find('/', i);
        if (end == std::string::npos)
            end = route.size();
        out += vals[n < vals.size() ? n : vals.size() - 1];
        n++;
        i = end;
    }
    return out;
}

size_t param_count(const std::string& route) {
    size_t n = 0;
    bool in_param = false;
    for (const auto c : route) {
        if (c == ':' && !in_param) {
            n++;
            in_param = true;
        } else if (c == '/') {
            in_param = false;
        }
    }
    return n;
}

const std::vector<std::string>& sample_values() {
    static const std::vector<std::string> v = {
        "a", "0", "-60", "02:00:00:00:00:01", "5FE308BD-0000-0000-0000-00000000C0DE", "a.b",
        "a.json", "json", ".", "..", ".json", "a?b", "?", "?x.json", "%2F", "%3F", "a\nb", "a\r",
        "\x01", std::string("\0z", 2), "\xc3\xa9", "\xff\xfe", "A B", "x.cmd", "x.ws.ws", "a.b.c",
        "a:b", "::", std::string(300, 'k'), "a.pcapng.pcapng",
    };
    return v;
}

std::vector<std::string> sample_exts(const route_def& d) {
    std::vector<std::string> e = route_table::split_exts(d);
    for (const auto& x : {"json", "JSON", "jsonx", "", "a1", "x.y", "ws", "cmd", "pcapng", "itjson",
            "pcapng.pcapng", "j-s"})
        e.push_back(x);
    return e;
}

const std::vector<std::string>& sample_tails() {
    static const std::vector<std::string> t = {"", "?", "?a=1", "?a\nb", "?/x/y", "?\r", "&a", "??",
        "?.json", "/"};
    return t;
}

// The route's paths: every sample value in each parameter (others the first value), with
// each extension and tail
std::vector<std::string> own_corpus(const route_def& d) {
    std::vector<std::string> out;
    const std::string route = d.route;
    const auto np = param_count(route);
    const auto& vals = sample_values();
    const auto exts = sample_exts(d);
    const auto& tails = sample_tails();

    std::vector<std::vector<std::string>> fills;
    if (np == 0) {
        fills.push_back({});
    } else {
        for (size_t p = 0; p < np; p++) {
            for (const auto& v : vals) {
                std::vector<std::string> f(np, "a");
                f[p] = v;
                fills.push_back(f);
            }
        }
        // Pairs of the first ten values in the first two parameters
        if (np >= 2) {
            const std::vector<std::string> few(vals.begin(), vals.begin() + 10);
            for (const auto& v1 : few)
                for (const auto& v2 : few) {
                    std::vector<std::string> f(np, "a");
                    f[0] = v1;
                    f[1] = v2;
                    fills.push_back(f);
                }
        }
    }

    for (const auto& f : fills) {
        const auto base = fill(route, f);
        for (const auto& t : tails) {
            out.push_back(base + t);
            for (const auto& e : exts)
                out.push_back(base + "." + e + t);
        }
    }

    return out;
}

// A few paths per route plus near misses, for matching against every route
std::vector<std::string> cross_corpus(const route_def& d) {
    std::vector<std::string> out;
    const std::string route = d.route;
    const auto np = param_count(route);
    const auto exts = route_table::split_exts(d);

    // The route with each '.' of its literal text another character
    std::string lit_x = route;
    bool in_param = false;
    for (auto& c : lit_x) {
        if (c == ':')
            in_param = true;
        else if (c == '/')
            in_param = false;
        else if (c == '.' && !in_param)
            c = 'X';
    }

    for (const auto& v : {"a.b"}) {
        const auto base = fill(route, std::vector<std::string>(np == 0 ? 1 : np, v));
        const auto base_x = fill(lit_x, std::vector<std::string>(np == 0 ? 1 : np, v));
        std::vector<std::string> full;
        for (const auto& b : {base, base_x}) {
            full.push_back(b);
            full.push_back(b + ".json");
            if (!exts.empty())
                full.push_back(b + "." + exts.front());
        }
        for (const auto& u : full) {
            out.push_back(u);
            out.push_back(u + "?a=1");
            out.push_back(u + "/");
            out.push_back(u + "x");
            out.push_back("/x" + u);
            if (!u.empty())
                out.push_back(u.substr(0, u.size() - 1));
            auto dots = u;
            for (auto& c : dots)
                if (c == '.')
                    c = 'X';
            out.push_back(dots);
            auto first = u.find('/', 1);
            if (first != std::string::npos)
                out.push_back(u.substr(first));
        }
    }

    return out;
}

struct tally {
    size_t pairs = 0;
    size_t raw_diffs = 0;
    std::map<std::string, size_t> raw_diff_routes;
};

void compare(const route_set& s, const std::string& url, tally& t) {
    t.pairs++;

    const auto n = match_new(s.pat, url);
    const auto e = match_ref(*s.esc, url);

    if (!(n == e)) {
        fprintf(stderr, "route %s: '%s': new %d, regex %d\n", s.def->route, printable(url).c_str(),
                n.matched, e.matched);
        for (const auto& [k, v] : n.params)
            fprintf(stderr, "    new %s='%s'\n", k.c_str(), printable(v).c_str());
        for (const auto& [k, v] : e.params)
            fprintf(stderr, "    regex %s='%s'\n", k.c_str(), printable(v).c_str());
        failures++;
        return;
    }

    const auto r = match_ref(*s.raw, url);
    if (!(n == r)) {
        if (!s.meta) {
            fprintf(stderr, "route %s: '%s': new %d, unescaped regex %d\n", s.def->route,
                    printable(url).c_str(), n.matched, r.matched);
            failures++;
        } else {
            t.raw_diffs++;
            t.raw_diff_routes[s.def->route]++;
        }
    }
}

void test_equivalence(const std::vector<route_set>& routes) {
    tally own, cross;

    for (const auto& s : routes)
        for (const auto& u : own_corpus(*s.def))
            compare(s, u, own);

    std::vector<std::string> all;
    for (const auto& s : routes)
        for (const auto& u : cross_corpus(*s.def))
            all.push_back(u);

    for (const auto& s : routes)
        for (const auto& u : all)
            compare(s, u, cross);

    printf("route_test: %zu routes, %zu own pairs, %zu cross pairs (%zu paths)\n", routes.size(),
            own.pairs, cross.pairs, all.size());

    // Where the server's regex took a literal '.' as any character
    std::map<std::string, size_t> diffs = own.raw_diff_routes;
    for (const auto& [r, c] : cross.raw_diff_routes)
        diffs[r] += c;
    printf("route_test: %zu paths matched differently by the unescaped regex, on %zu routes "
            "with metacharacters:\n", own.raw_diffs + cross.raw_diffs, diffs.size());
    for (const auto& [r, c] : diffs)
        printf("    %s: %zu\n", r.c_str(), c);
}

struct expect {
    const char *route;
    bool has_ext;
    std::vector<std::string> exts;
    std::string url;
    bool matched;
    std::map<std::string, std::string> params;
};

void test_known() {
    const std::vector<expect> cases = {
        // A parameter followed by "/..." is the whole segment, dots included
        {"/devices/by-key/:key/device", true, {}, "/devices/by-key/a.b.c/device.json", true,
            {{":key", "a.b.c"}, {"FILETYPE", "json"}, {"GETVARS", ""}}},
        {"/devices/by-key/:key/device", true, {}, "/devices/by-key//device.json", false, {}},
        {"/devices/by-key/:key/device", true, {}, "/devices/by-key/a/device.", false, {}},
        {"/devices/by-key/:key/device", true, {}, "/devices/by-key/a/device.j-s", false, {}},
        {"/devices/by-key/:key/device", true, {}, "/devices/by-key/a/device.json/", false, {}},
        {"/devices/by-key/:key/device", true, {}, "/devices/by-key/a/device.json?x=1", true,
            {{":key", "a"}, {"FILETYPE", "json"}, {"GETVARS", "?x=1"}}},
        // A last parameter takes the shortest value the extension and tail can follow
        {"/logging/kismetdb/pcap/:title", true, {"pcapng"}, "/logging/kismetdb/pcap/a.b.pcapng", true,
            {{":title", "a.b"}, {"FILETYPE", "pcapng"}, {"GETVARS", ""}}},
        {"/logging/kismetdb/pcap/:title", true, {"pcapng"}, "/logging/kismetdb/pcap/a.pcapng.pcapng", true,
            {{":title", "a.pcapng"}, {"FILETYPE", "pcapng"}, {"GETVARS", ""}}},
        {"/logging/kismetdb/pcap/:title", true, {"pcapng"}, "/logging/kismetdb/pcap/a.pcapng?b.pcapng", true,
            {{":title", "a"}, {"FILETYPE", "pcapng"}, {"GETVARS", "?b.pcapng"}}},
        {"/logging/kismetdb/pcap/:title", true, {"pcapng"}, "/logging/kismetdb/pcap/.pcapng", false, {}},
        {"/a/:k", true, {}, "/a/x.y.z", true, {{":k", "x.y"}, {"FILETYPE", "z"}, {"GETVARS", ""}}},
        {"/a/:k", true, {}, "/a/x.y-z", false, {}},
        // Alternatives in list order, each followed by the end or a tail
        {"/a/b", true, {"json", "jsonp"}, "/a/b.jsonp", true, {{"FILETYPE", "jsonp"}, {"GETVARS", ""}}},
        {"/a/b", true, {"json", "jsonp"}, "/a/b.json?p", true, {{"FILETYPE", "json"}, {"GETVARS", "?p"}}},
        {"/a/b", true, {"cmd"}, "/a/b.CMD", false, {}},
        // The tail can't hold a CR or LF, so a last parameter takes them, and the '?'
        {"/a/:x", false, {}, "/a/b?c", true, {{":x", "b"}, {"GETVARS", "?c"}}},
        {"/a/:x", false, {}, "/a/b?c\nd", true, {{":x", "b?c\nd"}, {"GETVARS", ""}}},
        {"/a/:x", false, {}, "/a/b?c\n/d", false, {}},
        {"/a/:x", false, {}, "/a/b?c/d", true, {{":x", "b"}, {"GETVARS", "?c/d"}}},
        {"/a/:x", false, {}, "/a/?c", true, {{":x", "?c"}, {"GETVARS", ""}}},
        {"/a/:x", false, {}, "/a/b/", false, {}},
        {"/a/b", false, {}, "/a/b/", false, {}},
        {"/a/b", false, {}, "/a/b?\r", false, {}},
        // Literal text is literal
        {"/dynamic.json", false, {}, "/dynamic.json", true, {{"GETVARS", ""}}},
        {"/dynamic.json", false, {}, "/dynamicXjson", false, {}},
        {"/phy/phy80211/pcap/by-bssid/:mac/packets", true, {"pcapng"},
            "/phy/phy80211/pcap/by-bssid/02:00:00:00:00:01/packets.pcapng", true,
            {{":mac", "02:00:00:00:00:01"}, {"FILETYPE", "pcapng"}, {"GETVARS", ""}}},
        {"/phy/phy80211/pcap/by-bssid/:mac/packets", true, {"pcapng"},
            "/phy/phy80211/pcap/by-bssid/02:00:00:00:00:01/packets.pcapng.pcapng", false, {}},
        // Several parameters
        {"/filters/packet/x/:phyname/:block/set_filter", true, {"cmd"},
            "/filters/packet/x/IEEE802.11/source/set_filter.cmd", true,
            {{":phyname", "IEEE802.11"}, {":block", "source"}, {"FILETYPE", "cmd"}, {"GETVARS", ""}}},
        // A parameter name runs to the next '/', ':' and '.' included; the first of a
        // repeated key wins
        {"/a/:x.json", false, {}, "/a/v", true, {{":x.json", "v"}, {"GETVARS", ""}}},
        {"/a/:x:y/b", false, {}, "/a/v/b", true, {{":x:y", "v"}, {"GETVARS", ""}}},
        {"/a/:x/:x", false, {}, "/a/1/2", true, {{":x", "1"}, {"GETVARS", ""}}},
        {"/a/pre:x/b", false, {}, "/a/prev/b", true, {{":x", "v"}, {"GETVARS", ""}}},
        {"/a/pre:x/b", false, {}, "/a/pre/b", false, {}},
        {"/a/:", false, {}, "/a/v", true, {{":", "v"}, {"GETVARS", ""}}},
        {"", false, {}, "", true, {{"GETVARS", ""}}},
        {"", false, {}, "?x", true, {{"GETVARS", "?x"}}},
    };

    for (const auto& c : cases) {
        const auto p = kis_httpd_route::compile(c.route, c.has_ext, c.exts);
        const auto r = match_new(p, c.url);
        const std::map<std::string, std::string> got(r.params.begin(), r.params.end());

        // The regex agrees with every expectation
        route_ref::route rr(c.route, c.has_ext, c.exts, true);
        const auto e = match_ref(rr, c.url);

        if (r.matched != c.matched || got != c.params || !(r == e)) {
            fprintf(stderr, "known: route '%s' url '%s': got %d (regex %d), want %d\n", c.route,
                    printable(c.url).c_str(), r.matched, e.matched, c.matched);
            for (const auto& [k, v] : got)
                fprintf(stderr, "    got %s='%s'\n", k.c_str(), printable(v).c_str());
            failures++;
        }
    }

    // A key already there keeps its value, as emplace did
    param_map_t params{{":key", "old"}};
    const auto p = kis_httpd_route::compile("/d/:key", false);
    kis_httpd_route::match_result m;
    CHECK(kis_httpd_route::match(p, "/d/new", m));
    kis_httpd_route::add_params(p, m, params);
    CHECK(params[":key"] == "old");
    CHECK(params["GETVARS"] == "");
    CHECK(params.size() == 2);

    CHECK(!kis_httpd_route::match(p, "/e/new", m));

    std::string many = "/r";
    for (size_t i = 0; i < kis_httpd_route::max_params; i++)
        many += "/:p" + std::to_string(i);
    CHECK(kis_httpd_route::compile(many, false).keys.size() == kis_httpd_route::max_params);
    bool threw = false;
    try {
        kis_httpd_route::compile(many + "/:last", false);
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    CHECK(threw);

    // A pattern whose literals don't line up with its keys never matches
    kis_httpd_route::pattern bad;
    bad.keys = {":a", ":b"};
    bad.literals = {"/", "", ""};
    CHECK(!kis_httpd_route::match(bad, "/x", m));
    bad.literals = {"/"};
    CHECK(!kis_httpd_route::match(bad, "/x", m));
}

// Every route against long paths, on a small stack
struct long_job {
    const std::vector<route_set> *routes;
    size_t len;
    size_t matched = 0;
    double secs = 0;
};

void *long_paths(void *arg) {
    auto *j = static_cast<long_job *>(arg);
    const auto t0 = std::chrono::steady_clock::now();
    const std::string run(j->len, 'a');
    std::string dots;
    for (size_t i = 0; i < j->len / 2; i++)
        dots += "a.";

    for (const auto& s : *j->routes) {
        const std::string r = s.def->route;
        const auto np = param_count(r);
        const auto ext = s.def->has_ext ? std::string(".") + (route_table::split_exts(*s.def).empty() ? "json" :
                route_table::split_exts(*s.def).front()) : std::string();
        for (const auto& u : {fill(r, std::vector<std::string>(np ? np : 1, run)) + ext,
                fill(r, std::vector<std::string>(np ? np : 1, dots)) + ext,
                fill(r, std::vector<std::string>(np ? np : 1, "a")) + ext + "?" + run,
                fill(r, std::vector<std::string>(np ? np : 1, dots)) + "?\n" + dots,
                r + run}) {
            kis_httpd_route::match_result m;
            if (kis_httpd_route::match(s.pat, u, m))
                j->matched++;
        }
    }

    j->secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    return nullptr;
}

bool run_small_stack(void *(*fn)(void *), void *arg, size_t stack) {
    pthread_attr_t attr;
    pthread_t t;
    if (pthread_attr_init(&attr) != 0 || pthread_attr_setstacksize(&attr, stack) != 0)
        return false;
    const auto ok = pthread_create(&t, &attr, fn, arg) == 0;
    pthread_attr_destroy(&attr);
    if (ok)
        pthread_join(t, nullptr);
    return ok;
}

void test_long(const std::vector<route_set>& routes) {
    double prev = 0;
    for (const size_t len : {1000, 10000, 100000, 1000000}) {
        long_job j{&routes, len};
        CHECK(run_small_stack(long_paths, &j, 64 * 1024));
        // Every route but those without parameters takes the first three forms
        CHECK(j.matched >= routes.size());
        printf("route_test: %zu routes x 5 paths of ~%zu bytes on a 64 KiB stack: %zu matched, %.3f s\n",
                routes.size(), len, j.matched, j.secs);
        // Linear: ten times the length costs no more than about ten times the time
        if (prev > 0.01)
            CHECK(j.secs < prev * 30);
        prev = j.secs;
    }
}

void *ref_long(void *) {
    route_ref::route rr("/devices/by-key/:key/device", true, {}, false);
    param_map_t params;
    const auto url = "/devices/by-key/" + std::string(8000, 'a') + "/device.json";
    printf("stack-ref: regex on 8000 bytes: %d\n", rr.match(url, params));
    return nullptr;
}

void bench(const std::vector<route_set>& routes, unsigned rounds) {
    const std::vector<std::string> urls = {
        "/system/status.json",
        "/devices/views/all/devices.json",
        "/devices/by-key/4202770D00000000_0100000000000002/device.json",
        "/devices/views/phy-IEEE802.11/last-time/-60/devices.json",
        "/alerts/last-time/0/alerts.json",
        "/index.html",
        "/js/kismet.ui.js",
    };

    const auto run = [&](const std::function<bool(const route_set&, const std::string&, param_map_t&)>& f) {
        size_t hits = 0;
        const auto t0 = std::chrono::steady_clock::now();
        for (unsigned i = 0; i < rounds; i++) {
            for (const auto& u : urls) {
                param_map_t params;
                for (const auto& s : routes) {
                    if (f(s, u, params)) {
                        hits++;
                        break;
                    }
                }
            }
        }
        const auto ns = std::chrono::duration<double, std::nano>(std::chrono::steady_clock::now() - t0).count();
        return std::make_pair(ns / (rounds * urls.size()), hits);
    };

    const auto old_r = run([](const route_set& s, const std::string& u, param_map_t& p) {
        return s.raw->match(u, p);
    });
    const auto new_r = run([](const route_set& s, const std::string& u, param_map_t& p) {
        kis_httpd_route::match_result m;
        if (!kis_httpd_route::match(s.pat, u, m))
            return false;
        kis_httpd_route::add_params(s.pat, m, p);
        return true;
    });

    printf("bench: %u rounds x %zu requests, first match over %zu routes in table order\n", rounds,
            urls.size(), routes.size());
    printf("bench: regex %.0f ns/request, new %.0f ns/request (%.1fx), hits %zu / %zu\n", old_r.first,
            new_r.first, old_r.first / new_r.first, old_r.second, new_r.second);

    const std::string mid = "/devices/by-key/" + std::string(400, 'a') + "/device.json";
    const auto& by_key = *std::find_if(routes.begin(), routes.end(), [](const route_set& s) {
            return std::string(s.def->route) == "/devices/by-key/:key/device"; });
    const auto one = [&](const std::function<bool()>& f) {
        const auto t0 = std::chrono::steady_clock::now();
        for (unsigned i = 0; i < rounds * 10; i++)
            f();
        return std::chrono::duration<double, std::nano>(std::chrono::steady_clock::now() - t0).count() / (rounds * 10);
    };
    const auto o = one([&]() { param_map_t p; return by_key.raw->match(mid, p); });
    const auto n = one([&]() { kis_httpd_route::match_result m; return kis_httpd_route::match(by_key.pat, mid, m); });
    printf("bench: by-key route, 400-byte key: regex %.0f ns, new %.0f ns (%.1fx)\n", o, n, o / n);
}

// A route that takes extensions doesn't name one of them itself, or it answers only at the
// doubled form (the by-bssid pcapng download did)
void test_no_doubled_ext(const std::vector<route_set>& routes) {
    for (const auto& s : routes) {
        if (!s.def->has_ext)
            continue;

        const std::string r = s.def->route;
        for (const auto& e : route_table::split_exts(*s.def)) {
            const auto tail = "." + e;
            const bool doubled = r.size() > tail.size() && r.compare(r.size() - tail.size(), tail.size(), tail) == 0;
            if (doubled)
                fprintf(stderr, "FAIL: %s takes .%s and already ends in it\n", r.c_str(), e.c_str());
            CHECK(!doubled);
        }
    }
}

}

int main(int argc, char **argv) {
    const auto routes = load_routes();

    if (argc > 1 && strcmp(argv[1], "stack-ref") == 0) {
        int dummy = 0;
        return run_small_stack(ref_long, &dummy, 128 * 1024) ? 0 : 2;
    }

    if (argc > 1 && strcmp(argv[1], "bench") == 0) {
        bench(routes, argc > 2 ? static_cast<unsigned>(atoi(argv[2])) : 2000);
        return 0;
    }

    test_known();
    test_equivalence(routes);
    test_long(routes);
    test_no_doubled_ext(routes);

    if (failures != 0) {
        fprintf(stderr, "route_test: %d failures\n", failures);
        return 1;
    }

    printf("route_test: all passed\n");
    return 0;
}
