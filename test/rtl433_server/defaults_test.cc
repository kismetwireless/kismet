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

static void test_same_frequency() {
    using rtl433_options::same_frequency;
    using rtl433_options::frequency_key;

    const std::vector<std::string> one = { "433.92MHz", "433.920000MHz", "433920kHz", "433920000",
        "433920000Hz", "433.92mhz", " 433.92MHz", "433.92 MHz", "+433.92MHz", "0.43392GHz",
        "433919999.6" };

    for (const auto& a : one) {
        for (const auto& b : one)
            CHECK_IN(same_frequency(a, b), a + " / " + b);
    }

    CHECK(!same_frequency("433.92MHz", "433.93MHz"));
    CHECK(!same_frequency("433.92MHz", "433.920001MHz"));
    CHECK(!same_frequency("433.92MHz", "433919999.4"));

    // Not frequencies: by text in any case, never equal to a frequency
    CHECK(same_frequency("foo", "FOO"));
    CHECK(!same_frequency("foo", "bar"));
    CHECK(!same_frequency("foo", "433.92MHz"));
    CHECK(!same_frequency("0", "0.3"));
    CHECK(same_frequency("", ""));
    CHECK(!same_frequency("", "433.92MHz"));

    // Hostile text: out of range, exponents, hex, nan, long strings
    CHECK(!same_frequency("1e400MHz", "433.92MHz"));
    CHECK(same_frequency("1e400MHz", "1E400mhz"));
    CHECK(!same_frequency("1e400MHz", "1e401MHz"));
    CHECK(!same_frequency("1e300MHz", "1e300GHz"));
    CHECK(frequency_key("1e300MHz").rfind("text:", 0) == 0);
    CHECK(frequency_key("999999.9GHz").rfind("hz:", 0) == 0);
    CHECK(frequency_key("1000000GHz").rfind("text:", 0) == 0);
    CHECK(!same_frequency("nan", "NaNMHz"));
    CHECK(!same_frequency("0x1p3", "8"));
    CHECK(!same_frequency("inf", "infMHz"));

    const std::string big(4096, '9');
    CHECK(frequency_key(big).rfind("text:", 0) == 0);
    CHECK(!same_frequency(big, big + "0"));
    CHECK(same_frequency(big + "MHz", big + "mhz"));
}

// The open's list merges with each source type's key (kis_datasource.cc v3 and v2 paths)
static void test_merge() {
    using datasource_channels::merge_channels;
    using datasource_channels::filter_channels;
    using datasource_channels::channel_text_key;

    const auto rtl = [](const std::string& c) { return rtl433_options::frequency_key(c); };
    const auto text = [](const std::string& c) { return channel_text_key(c); };

    // An old capture tool reports 433.920000MHz; the definition says channel=433.92MHz
    {
        std::vector<std::string> chans = { "433.920000MHz" };
        merge_channels(std::vector<std::string>{ "433.92MHz" }, chans, rtl);
        CHECK(chans.size() == 1 && chans[0] == "433.920000MHz");

        std::vector<std::string> base = { "433.920000MHz" };
        merge_channels(std::vector<std::string>{ "433.92MHz" }, base, text);
        CHECK(base.size() == 2);
    }

    // channels= with spellings of one frequency: the first of each kept, in order
    {
        std::vector<std::string> chans = { "433.920000MHz", "915.000000MHz" };
        std::vector<std::string> hop;
        const std::vector<std::string> def = { "915MHz", "433920kHz", "868.3MHz", "868300kHz", "433.92MHz" };
        merge_channels(def, chans, rtl);
        CHECK(chans == (std::vector<std::string>{ "433.920000MHz", "915.000000MHz", "868.3MHz" }));
        merge_channels(def, hop, rtl);
        CHECK(hop == (std::vector<std::string>{ "915MHz", "433920kHz", "868.3MHz" }));
    }

    // block_channels=433.92MHz against a reported 433.920000MHz
    {
        std::vector<std::string> chans = { "433.920000MHz", "915.000000MHz", "433.92MHZ" };
        filter_channels(chans, std::vector<std::string>{ "433.92MHz" }, rtl);
        CHECK(chans == (std::vector<std::string>{ "915.000000MHz" }));

        std::vector<std::string> base = { "433.920000MHz", "915.000000MHz", "433.92MHZ" };
        filter_channels(base, std::vector<std::string>{ "433.92MHz" }, text);
        CHECK(base == (std::vector<std::string>{ "433.920000MHz", "915.000000MHz" }));

        // An empty filter, and one matching nothing, leave the list as it was
        filter_channels(base, std::vector<std::string>{}, text);
        filter_channels(base, std::vector<std::string>{ "1" }, text);
        CHECK(base.size() == 2);
    }

    // The text key is strcasecmp's equality, as the merges were before
    {
        std::vector<std::string> base = { "Ch1", "ch2" };
        merge_channels(std::vector<std::string>{ "CH1", "ch1", "Ch3", "CH3", "ch2 " }, base, text);
        CHECK(base == (std::vector<std::string>{ "Ch1", "ch2", "Ch3", "ch2 " }));
        CHECK(channel_text_key("\xc3\x89T\xe9") == "\xc3\x89t\xe9");
    }

    // A long hostile list: every entry distinct, n log n, nothing lost
    {
        std::vector<std::string> chans, add;
        for (int i = 0; i < 8000; i++) {
            chans.push_back(std::to_string(1000000 + i));
            add.push_back(std::to_string(1000000 + i) + "Hz");
            add.push_back(std::to_string(2000000 + i));
        }
        merge_channels(add, chans, rtl);
        CHECK(chans.size() == 16000);
        filter_channels(chans, add, rtl);
        CHECK(chans.empty());
    }
}

int main() {
    test_channel_khz();
    test_channel_list();
    test_distinct();
    test_same_frequency();
    test_merge();

    if (failures) {
        fprintf(stderr, "defaults_test: %d failure(s)\n", failures);
        return 1;
    }

    printf("defaults_test: ok\n");
    return 0;
}
