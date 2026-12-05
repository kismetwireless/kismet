/* Shared sequence counter detection (phy_80211_seqstream.h) under arbitrary beacons: each
 * 6-byte record is one beacon (BSSID index, sequence number, time step, frequency, whether a
 * raised alert failed and which reported BSSIDs' devices took the id).  After every frame the
 * streams are consistent: 2 to max_members
 * members, unique non-zero ids up to max_stream_id (also across their wrap), members unique
 * per frequency, qualified counts and ring entries in range, a reported stream's id fixed
 * while it runs (one taken back from an ended stream included); a report names a running
 * stream, lists at most max_members BSSIDs, and an alert every qualified one.
 *
 *   tools/unit.sh <tree> test/dot11_seqstream/seqstream_fuzz.cc --flavor fuzz
 *
 * Built without KIS_UNIT_FUZZ it runs seeded random inputs instead, for the normal, asan and
 * ubsan flavors.
 */

#include "config.h"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <random>
#include <set>
#include <utility>
#include <vector>

#include "phy_80211_seqstream.h"

using namespace dot11_seqstream;

static void consistent(const tracker& t) {
    std::set<std::pair<uint64_t, uint32_t>> seen;
    std::set<uint64_t> ids;

    for (const auto& s : t.streams()) {
        if (!s.used)
            continue;
        if (s.count < 2 || s.count > max_members)
            abort();
        if (s.id == 0 || s.id > max_stream_id || !ids.insert(s.id).second)
            abort();
        unsigned int q = 0;
        for (unsigned int m = 0; m < s.count; m++) {
            if (s.members[m].hits >= min_member_hits)
                q++;
            if (s.members[m].mac == 0)
                abort();
            if (!seen.insert({s.members[m].mac, s.freq}).second)
                abort();
        }
        if (q != s.qualified)
            abort();
        for (auto r : s.ring)
            if (r > s.count)
                abort();
        if (s.newest_owner != no_member && s.newest_owner >= s.count)
            abort();
    }
}

static void run(const uint8_t *data, size_t size) {
    /* Bit 7 of the first byte starts the ids just short of their wrap */
    const uint8_t b0 = data != nullptr && size > 0 ? data[0] : 10;
    tracker t(b0 & 0x7f, (b0 & 0x80) ? max_stream_id - 2 : first_stream_id(b0));
    int64_t us = 1'790'000'000LL * 1'000'000;
    /* The id each running stream reported with */
    std::vector<uint64_t> reported_ids(max_streams, 0);

    for (size_t i = 1; i + 6 <= size; i += 6) {
        const uint8_t *p = data + i;
        /* A small BSSID set so streams form; 0xff is a zero MAC */
        const uint64_t mac = p[0] == 0xff ? 0 : (0x020000000000ULL | (p[0] & 0x7f)) << 16;
        const auto seq = static_cast<uint16_t>(p[1] | (p[2] << 8));
        int64_t step = static_cast<int8_t>(p[3]);
        /* Steps of milliseconds, or of seconds either way */
        step *= (p[4] & 0x80) ? 1'000'000 : 1000;
        us = capture_us((us + step) / 1'000'000, (us + step) % 1'000'000);
        const uint32_t freq = static_cast<uint32_t>(p[4] & 0x03) * 5000 + 2'412'000;

        auto r = t.observe(mac, seq, us, freq);
        if (r) {
            if (r->macs.size() > max_members)
                abort();
            if (r->alert && r->macs.size() != r->bssids)
                abort();
            /* A report names a running stream */
            if (std::none_of(t.streams().begin(), t.streams().end(),
                        [&](const stream& s) { return s.used && s.id == r->stream_id; }))
                abort();
            /* The devices which took the id: all of them, or every other one as when some
             * BSSIDs have no device; sometimes under a stale id */
            std::vector<uint64_t> took;
            for (size_t m = 0; m < r->macs.size(); m++)
                if ((p[5] & 2) || (m & 1) == 0)
                    took.push_back(r->macs[m]);
            t.carried((p[5] & 0x0c) == 0x0c ? r->stream_id + 1 : r->stream_id, took, us);
            if ((p[5] & 1) && r->alert)
                t.alert_failed(r->stream_id);
        }
        consistent(t);

        for (size_t s = 0; s < max_streams; s++) {
            const auto& st = t.streams()[s];
            if (!st.used || !st.reported) {
                reported_ids[s] = 0;
                continue;
            }
            if (reported_ids[s] != 0 && reported_ids[s] != st.id)
                abort();
            reported_ids[s] = st.id;
        }
    }
}

#ifdef KIS_UNIT_FUZZ
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    run(data, size);
    return 0;
}
#else
int main(int argc, char **argv) {
    const unsigned int runs = argc > 1 ? static_cast<unsigned int>(atoi(argv[1])) : 2000;
    std::mt19937 rng(42);
    std::vector<uint8_t> buf;

    for (unsigned int n = 0; n < runs; n++) {
        buf.resize(1 + 6 * (1 + rng() % 400));
        /* A few BSSIDs, sequence numbers near each other, mostly small time steps */
        const uint16_t base = static_cast<uint16_t>(rng() & 0xfff);
        for (size_t i = 1; i + 6 <= buf.size(); i += 6) {
            const auto seq = static_cast<uint16_t>(base + (i / 6) + rng() % 4);
            buf[i] = static_cast<uint8_t>(rng() % 16 == 0 ? rng() : rng() % 16);
            buf[i + 1] = static_cast<uint8_t>(seq & 0xff);
            buf[i + 2] = static_cast<uint8_t>(rng() % 32 == 0 ? rng() : seq >> 8);
            buf[i + 3] = static_cast<uint8_t>(rng() % 8 == 0 ? rng() : rng() % 20);
            buf[i + 4] = static_cast<uint8_t>(rng() % 64 == 0 ? rng() : rng() & 0x01);
            buf[i + 5] = static_cast<uint8_t>(rng());
        }
        buf[0] = static_cast<uint8_t>(rng());
        run(buf.data(), buf.size());
    }

    printf("seqstream_fuzz: %u inputs\n", runs);
    return 0;
}
#endif
