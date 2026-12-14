/* An rtl433 source's OPENREPORT channel lists (from a remote capture tool, hostile) through
 * the frequency key and the keyed merge and filter the open uses (datasource_channels.h):
 * the input is split on '\n' into channels, and its first byte cuts them into the reported,
 * add_channels= and block_channels= lists.  Blocked keys are gone, every added key is in, the
 * hop list has one entry per key, and the default text key keeps strcasecmp's equality.
 *
 *   tools/unit.sh <tree> test/rtl433_server/chankey_fuzz.cc datasource_rtl433_options.cc \
 *       --set util --flavor fuzz
 *
 * Built without KIS_UNIT_FUZZ it runs seeded random lists instead, for the normal, asan and
 * ubsan flavors.
 */

#include "config.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <random>
#include <set>
#include <string>
#include <vector>

#include "datasource_channels.h"
#include "datasource_rtl433_options.h"

static void check(bool c, const char *what) {
    if (!c) {
        fprintf(stderr, "chankey_fuzz: invariant failed: %s\n", what);
        abort();
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    const unsigned sel = data[0];
    std::vector<std::string> all;
    std::string cur;

    for (size_t i = 1; i < size; i++) {
        if (data[i] == '\n') {
            all.push_back(cur);
            cur.clear();
        } else {
            cur.push_back(static_cast<char>(data[i]));
        }
    }
    all.push_back(cur);

    const size_t cut1 = (sel & 0x0f) % (all.size() + 1);
    const size_t cut2 = cut1 + ((sel >> 4) % (all.size() - cut1 + 1));

    const std::vector<std::string> reported(all.begin(), all.begin() + cut1);
    const std::vector<std::string> add(all.begin() + cut1, all.begin() + cut2);
    const std::vector<std::string> block(all.begin() + cut2, all.end());

    const auto key = [](const std::string& c) { return rtl433_options::frequency_key(c); };

    for (const auto& c : all) {
        const auto k = key(c);
        check(k.rfind("hz:", 0) == 0 || k.rfind("text:", 0) == 0, "key prefix");
        check(rtl433_options::same_frequency(c, c), "reflexive");
        const double hz = rtl433_options::channel_hz(c);
        check(hz >= 0 && hz == hz, "hz non-negative, not nan");
    }

    std::vector<std::string> chans = reported;
    datasource_channels::filter_channels(chans, block, key);

    std::set<std::string> bk;
    for (const auto& b : block)
        bk.insert(key(b));
    for (const auto& c : chans)
        check(bk.count(key(c)) == 0, "filter dropped every blocked key");
    check(chans.size() <= reported.size(), "filter never grows");

    datasource_channels::merge_channels(add, chans, key);

    std::vector<std::string> hop;
    datasource_channels::merge_channels(chans, hop, key);

    std::set<std::string> hk;
    for (const auto& h : hop)
        check(hk.insert(key(h)).second, "hop list has one entry per key");
    for (const auto& a : add)
        check(hk.count(key(a)) == 1, "every add_channels key present");

    std::vector<std::string> t;
    datasource_channels::merge_channels(all, t, datasource_channels::channel_text_key);
    std::set<std::string> tk;
    for (const auto& x : t)
        check(tk.insert(datasource_channels::channel_text_key(x)).second, "text key unique");

    std::set<std::string> keys;
    for (const auto& c : all)
        keys.insert(key(c));
    check(rtl433_options::distinct_frequencies(all) == keys.size(), "distinct frequencies count keys");

    return 0;
}

#ifndef KIS_UNIT_FUZZ
int main(int argc, char **argv) {
    const unsigned runs = argc > 1 ? static_cast<unsigned>(atoi(argv[1])) : 50000;
    static const char *parts[] = { "433.92", "433920", "MHz", "mhz", "kHz", "Hz", "GHz", "e3",
        "e308", "-", "+", ".", "0x1p3", "inf", "nan", "868.3", " ", "\xff", "\x01", "9999999999" };
    std::mt19937 rng(42);

    for (unsigned r = 0; r < runs; r++) {
        std::string in(1, static_cast<char>(rng() & 0xff));
        const size_t n = rng() % 12;

        for (size_t i = 0; i < n; i++) {
            const size_t m = 1 + rng() % 3;
            for (size_t j = 0; j < m; j++)
                in += parts[rng() % (sizeof(parts) / sizeof(parts[0]))];
            in.push_back('\n');
        }

        LLVMFuzzerTestOneInput(reinterpret_cast<const uint8_t *>(in.data()), in.size());
    }

    printf("chankey_fuzz: %u seeded runs passed\n", runs);
    return 0;
}
#endif
