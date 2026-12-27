/* libFuzzer harness for the web server's request decoding.  The first byte picks a limit,
 * the rest is the query, form or Cookie text.  Checked on every input:
 *
 *  - variables and cookies give what the decoders did before the limits (kept here as the
 *    reference) whenever the reference has no more names than the limit;
 *  - past the limit they return false with exactly limit names, each one the reference has;
 *  - is_media_type agrees with a plain lowercase compare of the trimmed type;
 *  - collapse_slashes gives what the regex it replaced did;
 *  - classify_site, with the input split into Origin and Host, agrees with same_origin, which
 *    is symmetric;
 *  - basic_auth, on the input and on "Basic " and the input, gives what check_login's inline
 *    parse did, never a user with a colon, and no more bytes than the base64 text carries.
 *
 * Built without KIS_UNIT_FUZZ it runs seeded random inputs instead, for the normal, asan
 * and ubsan flavors.
 */

#include "config.h"

#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <optional>
#include <random>
#include <regex>
#include <string>
#include <string_view>
#include <vector>

#include "base64.h"
#include "kis_net_httpd_decode.h"

namespace {

using kis_httpd_decode::var_map_t;

void fail(const char *what, std::string_view s) {
    fprintf(stderr, "decode_fuzz: %s (%zu bytes)\n", what, s.size());
    abort();
}

// The decoders as they were before the limits
void ref_variables(std::string_view raw, var_map_t& var_map, bool query) {
    std::string_view::size_type pos = 0;
    while (pos != std::string_view::npos) {
        auto next = raw.find('&', pos);
        std::string_view varline;

        if (next == std::string_view::npos) {
            varline = raw.substr(pos);
            pos = next;
        } else {
            varline = raw.substr(pos, next - pos);
            pos = next + 1;
        }

        auto eqpos = varline.find('=');

        if (eqpos == std::string_view::npos)
            var_map[kis_httpd_decode::uri(varline, query)] = "";
        else
            var_map[kis_httpd_decode::uri(varline.substr(0, eqpos), query)] =
                kis_httpd_decode::uri(varline.substr(eqpos + 1), query);
    }
}

void ref_cookies(std::string_view raw, var_map_t& var_map) {
    std::string_view::size_type pos = 0;
    while (pos != std::string_view::npos && pos < raw.length()) {
        if (raw[pos] == ' ') {
            pos++;
            continue;
        }

        auto eq = raw.find('=', pos);
        if (eq == std::string_view::npos)
            break;

        auto end = raw.find(';', eq);
        if (end == std::string_view::npos)
            end = raw.length();

        var_map[kis_httpd_decode::uri(raw.substr(pos, eq - pos), true)] =
            kis_httpd_decode::uri(raw.substr(eq + 1, end - (eq + 1)), true);

        pos = end + 1;
    }
}

void compare(const char *what, bool ok, const var_map_t& got, const var_map_t& ref, size_t limit,
        std::string_view in) {
    if (ref.size() <= limit) {
        if (!ok || got != ref)
            fail(what, in);
        return;
    }

    if (ok || got.size() != limit)
        fail(what, in);

    for (const auto& [k, v] : got)
        if (ref.count(k) == 0)
            fail(what, in);
}

bool ref_media_type(std::string_view ct, std::string_view mt) {
    auto semi = ct.find(';');
    std::string t(ct.substr(0, semi));

    while (!t.empty() && (t.front() == ' ' || t.front() == '\t'))
        t.erase(0, 1);
    while (!t.empty() && (t.back() == ' ' || t.back() == '\t'))
        t.pop_back();

    for (auto& c : t)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));

    return t == mt;
}

// The input split at its first newline into an Origin and a Host header
void check_site(std::string_view in) {
    using kis_httpd_decode::request_site;
    using kis_httpd_decode::classify_site;
    using kis_httpd_decode::same_origin;

    const auto nl = in.find('\n');
    const auto origin = in.substr(0, nl);
    const auto host = nl == std::string_view::npos ? std::string_view("127.0.0.1:2501") : in.substr(nl + 1);

    if (classify_site(std::nullopt, std::nullopt, "http", host) != request_site::unknown)
        fail("site with no headers", in);

    if (classify_site(origin, origin, "http", host) == request_site::unknown)
        fail("site with Sec-Fetch-Site", in);

    // An origin matches a Host exactly when it is the same origin as scheme://Host; a Host
    // ending in a slash would be trimmed by same_origin, so it is left out
    for (auto scheme : {"http", "https"}) {
        const auto site = classify_site(std::nullopt, origin, scheme, host);
        if (site == request_site::unknown)
            fail("site with an Origin", in);

        if (!host.empty() && host.back() != '/' && (origin.empty() || origin.back() != '/')) {
            const auto own = std::string(scheme) + "://" + std::string(host);
            if ((site == request_site::same_origin) != same_origin(origin, own))
                fail("site against same_origin", in);
        }
    }

    if (same_origin(origin, host) != same_origin(host, origin))
        fail("same_origin symmetry", in);

    // A helper's Origin is http:// and the Host: the same origin over HTTP, foreign over TLS
    if (kis_httpd_decode::helper_websocket_origin(origin, host)) {
        if (!origin.starts_with("http://") || origin.substr(7) != host)
            fail("helper origin isn't http://Host", in);
        if (classify_site(std::nullopt, origin, "http", host) != request_site::same_origin)
            fail("helper origin isn't the same origin over HTTP", in);
        if (classify_site(std::nullopt, origin, "https", host) != request_site::foreign)
            fail("helper origin isn't foreign over TLS", in);
    }
}

// The Basic auth parse as check_login did it inline before basic_auth
std::optional<kis_httpd_decode::basic_credentials> ref_basic_auth(std::string_view v) {
    auto sp = v.find_first_of(" ");
    if (sp == std::string_view::npos || v.substr(0, sp) != "Basic")
        return std::nullopt;

    auto auth_data = base64::decode(static_cast<std::string>(v.substr(sp + 1, v.length())));
    auto cp = auth_data.find_first_of(":");
    if (cp == std::string::npos)
        return std::nullopt;

    return kis_httpd_decode::basic_credentials{auth_data.substr(0, cp), auth_data.substr(cp + 1, auth_data.length())};
}

void check_basic_auth(std::string_view in) {
    const auto got = kis_httpd_decode::basic_auth(in);
    const auto ref = ref_basic_auth(in);

    if (got.has_value() != ref.has_value())
        fail("basic auth found", in);
    if (!got.has_value())
        return;
    if (got->user != ref->user || got->password != ref->password)
        fail("basic auth against the inline parse", in);
    if (!in.starts_with("Basic ") || got->user.find(':') != std::string::npos)
        fail("basic auth shape", in);
    // Never more than the base64 text carries
    if (got->user.size() + got->password.size() + 1 > (in.size() - 6) * 3 / 4 + 1)
        fail("basic auth length", in);
}

void run(const uint8_t *data, size_t size) {
    if (size < 1)
        return;

    // Small limits reach the cap often; 255 is a large one
    const size_t limit = data[0] == 255 ? 100000 : data[0] % 16;
    const std::string_view in(reinterpret_cast<const char *>(data + 1), size - 1);

    for (bool query : {false, true}) {
        var_map_t got, ref;
        const bool ok = kis_httpd_decode::variables(in, got, query, limit);
        ref_variables(in, ref, query);
        compare("variables", ok, got, ref, limit, in);
    }

    var_map_t got, ref;
    const bool ok = kis_httpd_decode::cookies(in, got, limit);
    ref_cookies(in, ref);
    compare("cookies", ok, got, ref, limit, in);

    for (auto mt : {"application/json", "application/x-www-form-urlencoded"})
        if (kis_httpd_decode::is_media_type(in, mt) != ref_media_type(in, mt))
            fail("media type", in);

    // The regex the path was cleaned with before; inputs stay short enough for its recursion
    static const std::regex slashes_re("/+/");
    if (kis_httpd_decode::collapse_slashes(in) != std::regex_replace(std::string(in), slashes_re, "/"))
        fail("collapse slashes", in);

    check_site(in);

    // As sent, and as a Basic value, so most inputs reach the decode
    check_basic_auth(in);
    check_basic_auth("Basic " + std::string(in));
}

}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    run(data, size);
    return 0;
}

#ifndef KIS_UNIT_FUZZ
int main(int argc, char **argv) {
    const unsigned runs = argc > 1 ? static_cast<unsigned>(atoi(argv[1])) : 200000;
    std::mt19937 rng(42);
    std::vector<uint8_t> buf;

    static const uint8_t pool[] = {'a', 'b', 'A', '0', '1', 'f', 'F', 'g', '%', '+', '&', '=',
        ';', ' ', '\t', '/', ':', '[', ']', '.', '\n', 0x00, 0x7f, 0x80, 0xff};
    static const char *types[] = {"application/json", "application/x-www-form-urlencoded",
        " Application/JSON ;charset=UTF-8", "application/x-www-form-urlencoded;charset=UTF-8",
        "http://127.0.0.1:2501", "HTTPS://a.example\na.example:443", "http://[::1]:80\n[::1]",
        "null", "http://a:80\na", "Basic dTpw", "Basic Zm9v", "Basic OnA=", "Bearer x", "Basic "};
    constexpr size_t n_types = sizeof(types) / sizeof(types[0]);

    for (unsigned i = 0; i < runs; i++) {
        buf.clear();
        buf.push_back(static_cast<uint8_t>(rng()));

        if (rng() % 4 == 0) {
            const std::string t = types[rng() % n_types];
            buf.insert(buf.end(), t.begin(), t.end());
        }

        const size_t n = rng() % 160;
        for (size_t j = 0; j < n; j++)
            buf.push_back(rng() % 8 == 0 ? static_cast<uint8_t>(rng()) : pool[rng() % sizeof(pool)]);

        run(buf.data(), buf.size());
    }

    printf("decode_fuzz: %u inputs\n", runs);
    return 0;
}
#endif
