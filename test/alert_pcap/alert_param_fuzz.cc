/* Alert pcap request parameters through the kismetdb_packet_query parsers: the input is split
 * at newlines into the alert id, the half window and the filter.  Accepted values are in range
 * and print back to the same digits; the window built from them is ordered and within its
 * bounds; nothing throws.
 *
 *   tools/unit.sh <tree> test/alert_pcap/alert_param_fuzz.cc kismetdb_packet_query.cc macaddr.cc \
 *       --libs -lsqlite3 --flavor fuzz
 *
 * Built without KIS_UNIT_FUZZ it runs seeded random inputs instead, for the normal, asan and
 * ubsan flavors.
 */

#include "config.h"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <string>
#include <string_view>

#include "kismetdb_packet_query.h"

using namespace kismetdb_packet_query;

static constexpr uint32_t fuzz_max_window = 300;

static std::string_view field(std::string_view& in) {
    auto nl = in.find('\n');
    auto f = in.substr(0, nl);
    in = nl == std::string_view::npos ? std::string_view{} : in.substr(nl + 1);
    return f;
}

static bool canonical(std::string_view in, uint64_t v) {
    // Leading zeros are accepted; the digits still have to spell v
    while (in.size() > 1 && in.front() == '0')
        in.remove_prefix(1);
    return in == std::to_string(v);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    std::string_view in(reinterpret_cast<const char *>(data), size);
    const auto id_s = field(in);
    const auto window_s = field(in);
    const auto filter_s = field(in);

    const auto id = parse_alert_id(id_s);
    if (id && (id_s.size() > 10 || !canonical(id_s, *id)))
        abort();

    const auto half = parse_half_window(window_s, fuzz_max_window);
    if (half && (*half < 1 || *half > fuzz_max_window || !canonical(window_s, *half)))
        abort();

    const auto filter = parse_alert_filter(filter_s);
    if (filter && filter_s != "devices" && filter_s != "all")
        abort();

    // The rest, as raw bytes, drives the time math
    double centre = 0;
    int64_t now = 0;
    if (in.size() >= sizeof(centre) + sizeof(now)) {
        memcpy(&centre, in.data(), sizeof(centre));
        memcpy(&now, in.data() + sizeof(centre), sizeof(now));
    }

    const auto w = alert_window(centre, half.value_or(1), now);
    if (w) {
        if (!(std::isfinite(centre) && centre > 0 && centre < max_centre_ts))
            abort();
        if (w->start < 0 || w->start > static_cast<int64_t>(centre) || w->end < w->start)
            abort();
        if (w->end > static_cast<int64_t>(std::floor(centre)) + half.value_or(1))
            abort();
    }

    const auto c = coverage_start(now, static_cast<int64_t>(id.value_or(0)), half.has_value(),
            static_cast<int64_t>(half.value_or(0)));
    if (c < static_cast<int64_t>(half.value_or(0)))
        abort();

    return 0;
}

#ifndef KIS_UNIT_FUZZ
int main(int argc, char **argv) {
    const unsigned runs = argc > 1 ? static_cast<unsigned>(atoi(argv[1])) : 200000;
    static const char pool[] = "0123456789+- .xe\n\xff";
    static const char *words[] = { "devices", "all", "4294967295", "4294967296", "300", "301", "0" };
    std::mt19937_64 rng(42);
    unsigned accepted = 0;

    for (unsigned r = 0; r < runs; r++) {
        std::string s;
        for (int f = 0; f < 3; f++) {
            if (rng() % 3 == 0) {
                s += words[rng() % (sizeof(words) / sizeof(words[0]))];
            } else {
                const size_t n = rng() % 14;
                for (size_t i = 0; i < n; i++)
                    s.push_back(pool[rng() % (sizeof(pool) - 1)]);
            }
            s.push_back('\n');
        }

        // A plausible time half the time, raw bits otherwise
        double centre;
        int64_t now;
        if (rng() % 2 == 0) {
            centre = 1.5e9 + static_cast<double>(rng() % 400000000) + (rng() % 1000000) / 1e6;
            now = 1764800000 + static_cast<int64_t>(rng() % 1000) - 500;
        } else {
            const uint64_t bits = rng();
            memcpy(&centre, &bits, sizeof(centre));
            now = static_cast<int64_t>(rng());
        }
        s.append(reinterpret_cast<const char *>(&centre), sizeof(centre));
        s.append(reinterpret_cast<const char *>(&now), sizeof(now));

        LLVMFuzzerTestOneInput(reinterpret_cast<const uint8_t *>(s.data()), s.size());

        std::string_view v(s);
        accepted += parse_alert_id(field(v)) ? 1 : 0;
    }

    printf("alert_param_fuzz: %u seeded runs passed, %u ids accepted\n", runs, accepted);
    return 0;
}
#endif
