/* The rtl433 source's server-side channel handling: channel frequencies as the capture tool
 * reads channel= (a bare number is Hz), how many frequencies a reported channel list hops
 * between (hopping is opt-in below two), and the hop defaults.
 *
 *   tools/unit.sh <tree> test/rtl433_server/defaults_test.cc datasource_rtl433_options.cc \
 *       --set util --flavor asan
 */

#include "config.h"

#include <cmath>
#include <cstdio>
#include <string>
#include <vector>

#include "datasource_channels.h"
#include "datasource_rtl433_options.h"

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

#define CHECK_IN(c, in) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed for '%s'\n", __FILE__, __LINE__, #c, \
                std::string(in).c_str()); \
        failures++; \
    } \
} while (0)

static void test_channel_khz() {
    using rtl433_options::channel_khz;

    struct { const char *in; double khz; } table[] = {
        // Bare numbers are Hz, as the capture tool reads channel=
        { "433920000", 433920 },
        { "433920000.0", 433920 },
        { " 433920000 ", 433920 },
        { "+433920000", 433920 },
        { "\t915000000", 915000 },
        { ".5", 0.0005 },
        // Units, any case, blanks before them
        { "433920000Hz", 433920 },
        { "433920kHz", 433920 },
        { "433920KHZ", 433920 },
        { "433.92MHz", 433920 },
        { "433.92mhz", 433920 },
        { "433.92 MHz", 433920 },
        { "1.09GHz", 1090000 },
        { "868.3MHz", 868300 },
        // Not frequencies
        { "", 0 },
        { "   ", 0 },
        { "MHz", 0 },
        { "-433.92MHz", 0 },
        { "0", 0 },
        { "0MHz", 0 },
        { "0x1a2b", 0 },
        { "0X1a2b", 0 },
        { "nan", 0 },
        { "inf", 0 },
        { "infMHz", 0 },
        { "1e400", 0 },
        { "433.92MHzz", 0 },
        { "433.92 M Hz", 0 },
        { "++433.92MHz", 0 },
        { "433.92THz", 0 },
        { "6", 0.006 },
    };

    for (const auto& t : table) {
        const double v = channel_khz(t.in);
        CHECK_IN(std::fabs(v - t.khz) < 1e-6, t.in);
    }

    // The base reader keeps reading a bare number as kHz; only the units agree
    CHECK(datasource_channels::channel_frequency_khz("433920") == 433920);
    CHECK(datasource_channels::channel_frequency_khz("433.92MHz") == 433920);
    CHECK(datasource_channels::channel_frequency_khz("433.92 MHz") == 0);
}

static void test_channel_list() {
    using datasource_channels::definition_channel_list;

    auto v = definition_channel_list(" 433.92MHz ,\t915MHz,,  , 868.3MHz");
    CHECK(v.size() == 3);
    CHECK(v.size() == 3 && v[0] == "433.92MHz" && v[1] == "915MHz" && v[2] == "868.3MHz");
    CHECK(definition_channel_list("").empty());
    CHECK(definition_channel_list(" , ,").empty());
}

static void test_distinct() {
    using rtl433_options::distinct_frequencies;

    struct { std::vector<std::string> chans; size_t n; } table[] = {
        { {}, 0 },
        { { "433.920000MHz" }, 1 },
        { { "433.920000MHz", "915.000000MHz" }, 2 },
        { { "433.920000MHz", "915.000000MHz", "868.300000MHz" }, 3 },
        // One frequency however it's written: the capture tool's name, and add_channels= or
        // block_channels= spellings the server didn't match by name
        { { "433.920000MHz", "433.92MHz", "433920kHz", "433920000Hz", "433920000", "433.92mhz" }, 1 },
        { { "433.920000MHz", "433.920001MHz" }, 2 },
        // Not frequencies count by text, in any case
        { { "foo", "FOO", "bar" }, 2 },
        { { "foo", "433.92MHz" }, 2 },
    };

    for (const auto& t : table) {
        std::string in;
        for (const auto& c : t.chans)
            in += c + ",";
        CHECK_IN(distinct_frequencies(t.chans) == t.n, in);
    }

    CHECK(rtl433_options::min_hop_frequencies == 2);
    CHECK(std::string(rtl433_options::default_hop_rate) == "60/dwell");
    CHECK(std::fabs(rtl433_options::max_hop_rate - 0.1) < 1e-12);
}

int main() {
    test_channel_khz();
    test_channel_list();
    test_distinct();

    if (failures) {
        fprintf(stderr, "defaults_test: %d failure(s)\n", failures);
        return 1;
    }

    printf("defaults_test: ok\n");
    return 0;
}
