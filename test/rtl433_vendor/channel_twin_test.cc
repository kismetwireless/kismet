/* The rtl433 capture tool and the server read channel strings alike.
 *
 *   tools/unit.sh <tree> test/rtl433_vendor/channel_twin_test.cc \
 *       capture_sdr_rtl433_v2/rtl433_opts.c datasource_rtl433_options.cc \
 *       --set util --cflags -Icapture_sdr_rtl433_v2 --flavor asan
 *
 * - Every channel the tool takes as a hop or tune target (rtl433_parse_channel) has the same
 *   frequency in the server's channel reader (kis_datasource::channel_frequency_khz) and in the
 *   rtl433 source's span reader (rtl433_options::channel_khz).
 * - Every channel= value the tool takes (rtl433_parse_freq, a bare number being Hz) has the
 *   same frequency in the rtl433 span reader.
 * - A channels= list splits into the same entries, in order, as the tool reports them, and
 *   both count as the same number of frequencies (the server's opt-in hop default).
 *
 * A table, then seeded random strings; with -DKIS_UNIT_FUZZ (the fuzz flavor) the same checks
 * are a libFuzzer target: the first byte picks a channel or a list.
 */

#include "config.h"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <random>
#include <string>
#include <vector>

#include "datasource_channels.h"
#include "datasource_rtl433_options.h"
#include "rtl433_opts.h"

static int failures = 0;

static void fail(const char *what, const std::string& in) {
    fprintf(stderr, "FAIL %s for '%s'\n", what, in.c_str());
    failures++;
#ifdef KIS_UNIT_FUZZ
    abort();
#endif
}

static bool same_hz(double khz, uint32_t hz) {
    return khz > 0 && std::llround(khz * 1000) == static_cast<long long>(hz);
}

/* Returns 1 if the tool took it strictly, 2 if only as channel=, 0 if not at all */
static int check_channel(const std::string& s) {
    uint32_t hz = 0;
    int ret = 0;

    if (rtl433_parse_channel(s.data(), s.size(), &hz, nullptr, 0) == 0) {
        if (!same_hz(datasource_channels::channel_frequency_khz(s), hz))
            fail("server channel reader", s);
        if (!same_hz(rtl433_options::channel_khz(s), hz))
            fail("rtl433 span reader (strict)", s);
        if (std::llround(rtl433_options::channel_hz(s)) != static_cast<long long>(hz))
            fail("rtl433 Hz reader (strict)", s);
        ret = 1;
    }

    if (rtl433_parse_freq(s.data(), s.size(), &hz, nullptr, 0) == 0) {
        if (!same_hz(rtl433_options::channel_khz(s), hz))
            fail("rtl433 span reader (channel=)", s);
        if (std::llround(rtl433_options::channel_hz(s)) != static_cast<long long>(hz))
            fail("rtl433 Hz reader (channel=)", s);
        if (ret == 0)
            ret = 2;
    }

    return ret;
}

/* A channels= list: the tool's entries and count against the server's */
static void check_list(const std::string& list) {
    rtl433_chanplan_t plan;
    char err[256];

    // An empty value is no channels= at all: the tool's default plan, and the server's own
    if (list.empty() ||
            rtl433_chanplan(nullptr, 0, list.data(), list.size(), &plan, err, sizeof(err)) < 0)
        return;

    const auto entries = datasource_channels::definition_channel_list(list);
    size_t j = 0;

    // The tool drops repeats of a frequency; every entry it keeps is the server's next one
    // with the same frequency
    for (unsigned int i = 0; i < plan.count; i++) {
        while (j < entries.size() && entries[j] != plan.name[i])
            j++;
        if (j == entries.size()) {
            fail("channels= entry as the tool reports it", list);
            return;
        }
        j++;
    }

    // The tool's names and the server's entries count as the same number of frequencies
    std::vector<std::string> names(plan.name, plan.name + plan.count);

    if (rtl433_options::distinct_frequencies(entries) != plan.count ||
            rtl433_options::distinct_frequencies(names) != plan.count)
        fail("channels= frequency count", list);
}

#ifdef KIS_UNIT_FUZZ
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    const std::string s(reinterpret_cast<const char *>(data) + 1, size - 1);

    if (data[0] % 2 == 0)
        check_channel(s);
    else
        check_list(s);

    return 0;
}
#else
static void test_table() {
    struct { const char *in; int took; } table[] = {
        { "433.92MHz", 1 }, { "433.92mhz", 1 }, { "433920kHz", 1 }, { "433920000Hz", 1 },
        { "1.09GHz", 1 }, { "868.3MHz", 1 }, { "1MHz", 1 }, { "2200MHz", 1 },
        { "433.9200004MHz", 1 }, { "433.9200005MHz", 1 },
        { "0.999999MHz", 0 }, { "2200.000001MHz", 0 },
        // channel= only: bare Hz, blanks, '+'
        { "433920000", 2 }, { " 433.92MHz", 2 }, { "433.92 MHz", 2 }, { "+433.92MHz", 2 },
        { "433.92e0MHz", 2 },
        // Neither
        { "433920", 0 }, { "-433.92MHz", 0 }, { "0x1a000000", 0 }, { "nan", 0 }, { "inf", 0 },
        { "MHz", 0 }, { "", 0 }, { "433.92THz", 0 },
    };

    for (const auto& t : table) {
        if (check_channel(t.in) != t.took)
            fail("table", t.in);
    }

    for (const char *l : { "433.92MHz,915MHz", " 433.92MHz ,\t915MHz,,868.3MHz",
            "433.92MHz,433920kHz,915MHz", "433.92MHz" })
        check_list(l);
}

static std::string random_channel(std::mt19937& rng) {
    static const char *parts[] = { "0", "1", "2", "4", "9", "433", "915", ".", ".92", "e", "E6",
        "+", "-", " ", "\t", "x", "0x", "Hz", "kHz", "KHZ", "MHz", "mhz", "GHz", "THz", "inf",
        "nan", "00000000000000000000", "2200", "2200000000", "1000000", "999999" };
    std::string s;
    const size_t n = 1 + rng() % 6;

    for (size_t i = 0; i < n; i++)
        s += parts[rng() % (sizeof(parts) / sizeof(parts[0]))];

    return s;
}

static void test_random() {
    std::mt19937 rng(0x2133);
    size_t strict = 0, lenient = 0;

    for (int i = 0; i < 200000; i++) {
        const int took = check_channel(random_channel(rng));
        strict += took == 1;
        lenient += took == 2;
    }

    for (int i = 0; i < 20000; i++) {
        std::string l;
        const size_t n = 1 + rng() % 5;
        for (size_t j = 0; j < n; j++)
            l += (j ? (rng() % 2 ? "," : " , ") : "") + random_channel(rng);
        check_list(l);
    }

    // The generator reaches both kinds
    if (strict < 100 || lenient < 100)
        fail("random coverage", std::to_string(strict) + "/" + std::to_string(lenient));
}

int main() {
    test_table();
    test_random();

    if (failures) {
        fprintf(stderr, "channel_twin_test: %d failure(s)\n", failures);
        return 1;
    }

    printf("channel_twin_test: ok\n");
    return 0;
}
#endif
