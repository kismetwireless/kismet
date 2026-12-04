/* libFuzzer harness for the web server's request decoding.  The first byte picks a limit,
 * the rest is the query, form or Cookie text.  Checked on every input:
 *
 *  - variables and cookies give what the decoders did before the limits (kept here as the
 *    reference) whenever the reference has no more names than the limit;
 *  - past the limit they return false with exactly limit names, each one the reference has;
 *  - is_media_type agrees with a plain lowercase compare of the trimmed type;
 *  - collapse_slashes gives what the regex it replaced did.
 *
 * Built without KIS_UNIT_FUZZ it runs seeded random inputs instead, for the normal, asan
 * and ubsan flavors.
 */

#include "config.h"

#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <random>
#include <regex>
#include <string>
#include <string_view>
#include <vector>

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
        ';', ' ', '\t', '/', 0x00, 0x7f, 0x80, 0xff};
    static const char *types[] = {"application/json", "application/x-www-form-urlencoded",
        " Application/JSON ;charset=UTF-8", "application/x-www-form-urlencoded;charset=UTF-8"};

    for (unsigned i = 0; i < runs; i++) {
        buf.clear();
        buf.push_back(static_cast<uint8_t>(rng()));

        if (rng() % 8 == 0) {
            const std::string t = types[rng() % 4];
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
