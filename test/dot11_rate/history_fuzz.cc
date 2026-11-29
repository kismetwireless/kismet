/* libFuzzer harness for the client rate history (dot11_rate_history.cc).  The input is a wall
 * time and a list of 21 byte records: a PHY rate as it comes from the decoders (any byte
 * values), a capture time (a delta from the previous one, or a raw 64-bit value) and a
 * direction choice.  After every add: each add is counted exactly once (buckets plus the
 * late, future, invalid and unrated counters never exceed the adds), every bucket's mean is
 * within its max, which is within the rate cap, empty buckets are zero, the view is the
 * same twice, and keys round trip.
 *
 *   tools/unit.sh <tree> test/dot11_rate/history_fuzz.cc dot11_rate_history.cc dot11_phy_rate.cc --flavor fuzz --time 60
 *
 * Built without KIS_UNIT_FUZZ it runs seeded random inputs instead, for the normal, asan and
 * ubsan flavors.
 */

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <vector>

#include "dot11_rate_history.h"

namespace {

void fail(const char *what) {
    fprintf(stderr, "history_fuzz: %s\n", what);
    abort();
}

constexpr size_t record_len = 21;

int64_t get64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v |= uint64_t{p[i]} << (8 * i);
    return static_cast<int64_t>(v);
}

int32_t get32(const uint8_t *p) {
    uint32_t v = 0;
    for (int i = 0; i < 4; i++)
        v |= uint32_t{p[i]} << (8 * i);
    return static_cast<int32_t>(v);
}

dot11_phy_rate rate_of(const uint8_t *p) {
    dot11_phy_rate r;
    r.mode = static_cast<dot11_phy_mode>(p[0]);
    r.mcs = p[1];
    r.nss = p[2];
    r.gi_code = static_cast<dot11_gi>(p[3]);
    r.bw_mhz = static_cast<uint16_t>(p[4] | (p[5] << 8));
    r.ru_code = static_cast<dot11_ru>(p[6]);
    r.flags = p[7];
    r.rate_kbps = static_cast<uint32_t>(get32(p + 8));
    return r;
}

template<size_t N>
uint64_t check_buckets(const std::array<dot11_rate_bucket, N>& b) {
    uint64_t total = 0;

    for (const auto& x : b) {
        total += x.frames;

        if (x.frames == 0) {
            if (x.mean_kbps != 0 || x.max_kbps != 0 || x.modal != 0)
                fail("empty bucket not zero");
            continue;
        }

        if (x.mean_kbps > x.max_kbps || x.max_kbps > max_phy_rate_kbps || x.max_kbps == 0)
            fail("bucket rates out of range");
        if (x.modal == 0 || x.modal >= (1U << 25))
            fail("bucket modal out of range");
    }

    return total;
}

void check(const dot11_rate_history& h, uint64_t adds, uint64_t counted) {
    const auto v = h.view();
    const auto v2 = h.view();

    if (memcmp(&v, &v2, sizeof(v)) != 0)
        fail("view not deterministic");

    const auto m = check_buckets(v.minutes);
    const auto hr = check_buckets(v.hours);

    if (m > counted || hr > counted)
        fail("buckets hold more frames than were counted");
    // The minutes shown are the last hour or two of the day shown, out of order frames too
    if (m > hr)
        fail("minutes hold frames their hours don't");
    if (counted + h.get_late() + h.get_future() + h.get_invalid() + h.get_unrated() != adds)
        fail("adds not counted exactly once");
    if (counted != 0 && (v.minute_start == 0 || v.hour_start == 0 || v.minutes[59].frames == 0))
        fail("newest minute missing");
    if (counted != 0 && h.get_last_time() <= static_cast<uint64_t>(dot11_rate_history::min_valid_ts))
        fail("last time not valid");
}

void run(const uint8_t *data, size_t size) {
    if (size < 8)
        return;

    const int64_t now = get64(data);
    data += 8;
    size -= 8;

    dot11_rate_history h[2];
    uint64_t adds[2] = {0, 0};
    uint64_t counted[2] = {0, 0};
    int64_t ts = 1767225600;

    for (size_t off = 0; off + record_len <= size; off += record_len) {
        const uint8_t *p = data + off;
        const auto r = rate_of(p);

        const auto k = dot11_rate_key(r);
        if (k >= (1U << 25))
            fail("key over 25 bits");
        if (dot11_rate_key(dot11_rate_unkey(k)) != k)
            fail("key does not round trip");

        if (p[12] & 0x80)
            ts = get64(p + 13);
        else
            ts = static_cast<int64_t>(static_cast<uint64_t>(ts) + static_cast<uint64_t>(int64_t{get32(p + 13)}));

        const int d = p[12] & 1;
        const auto a = h[d].add(r, ts, now);
        adds[d]++;
        if (a == dot11_rate_added::newest || a == dot11_rate_added::counted)
            counted[d]++;

        check(h[d], adds[d], counted[d]);
    }
}

}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    run(data, size);
    return 0;
}

#ifndef KIS_UNIT_FUZZ
int main(int argc, char **argv) {
    const unsigned runs = argc > 1 ? static_cast<unsigned>(atoi(argv[1])) : 20000;
    std::mt19937 rng(42);
    std::vector<uint8_t> buf;

    for (unsigned i = 0; i < runs; i++) {
        buf.resize(8 + record_len * (rng() % 64));
        for (auto& b : buf)
            b = static_cast<uint8_t>(rng());

        // Mostly a valid wall time, rates in range, small forward and backward steps and some
        // up to an hour or a day and a half back, as packet threads reorder a fast replay
        if (rng() % 4) {
            const int64_t now = 1767225600 + 86400;
            memcpy(buf.data(), &now, 8);
            for (size_t off = 8; off + record_len <= buf.size(); off += record_len) {
                buf[off] %= 7;
                buf[off + 11] = 0;
                buf[off + 12] &= 0x7f;
                const auto back = rng() % 4 == 0 ? 130000u : 3700u;
                const int32_t step = rng() % 8 == 0 ? -static_cast<int32_t>(rng() % back) :
                    static_cast<int32_t>(rng() % 400) - 100;
                memcpy(&buf[off + 13], &step, 4);
            }
        }

        run(buf.data(), buf.size());
    }

    printf("history_fuzz: %u random inputs passed\n", runs);
    return 0;
}
#endif
