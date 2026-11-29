/* Differential libFuzzer harness for the client rate history (dot11_rate_history.cc) against
 * a reference model that keeps every minute and hour exactly: a frame counts, in any order, in
 * its minute while that is in the minute ring (no more than minute_slots - 1 before the newest
 * minute seen) and in its hour while that is in the hour ring; frames older than that are
 * late.  After every add the counters, last_time, view start times and every minute and hour
 * bucket's frames, mean and max must match, and the most common rate must be a key of the
 * bucket; with at most modal_slots distinct rates in a minute or hour that never took a frame
 * after its minute closed, it must be the exact most common one.  The input is a wall time
 * choice and a list of 12 byte records: a rate, a rate in kbps and a capture time (raw, a
 * large jump either way, a few seconds on, or up to about a day and a half back).
 *
 *   tools/unit.sh <tree> test/dot11_rate/model_fuzz.cc dot11_rate_history.cc dot11_phy_rate.cc --flavor fuzz --time 60
 *
 * Built without KIS_UNIT_FUZZ it runs seeded random inputs instead (the count is the first
 * argument), for the normal, asan and ubsan flavors.
 */

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <random>
#include <vector>

#include "dot11_rate_history.h"

namespace {

void fail(const char *what, uint64_t a = 0, uint64_t b = 0) {
    fprintf(stderr, "model_fuzz: %s (%llu vs %llu)\n", what,
            static_cast<unsigned long long>(a), static_cast<unsigned long long>(b));
    abort();
}

struct model_bucket {
    uint64_t frames = 0;
    uint64_t sum = 0;
    uint32_t max = 0;
    std::map<uint32_t, uint64_t> keys;
    // Took a frame after its minute closed, so the most common rate may be approximate
    bool reopened = false;
    // Frames that came while the minute was open
    uint64_t open_frames = 0;

    void add(uint32_t kbps, uint32_t key, bool closed) {
        frames++;
        sum += kbps;
        max = std::max(max, kbps);
        keys[key]++;
        reopened = reopened || closed;
        if (!closed)
            open_frames++;
    }
};

constexpr uint64_t per_hour = dot11_rate_history::hour_s / dot11_rate_history::minute_s;

struct model {
    bool started = false;
    uint64_t newest_minute = 0;
    uint64_t last = 0;
    uint64_t late = 0, future = 0, invalid = 0, unrated = 0;
    std::map<uint64_t, model_bucket> minutes;
    std::map<uint64_t, model_bucket> hours;

    void add(const dot11_phy_rate& r, int64_t ts, int64_t now) {
        const auto key = dot11_rate_key(r);

        if (r.rate_kbps == 0 || key == 0) {
            unrated++;
            return;
        }

        if (ts <= dot11_rate_history::min_valid_ts) {
            invalid++;
            return;
        }

        const auto t = static_cast<uint64_t>(ts);

        if (now > dot11_rate_history::min_valid_ts &&
                t > static_cast<uint64_t>(now) + dot11_rate_history::future_slack_s) {
            future++;
            return;
        }

        const uint64_t m = t / dot11_rate_history::minute_s;
        const uint64_t hr = m / per_hour;

        if (started && hr + (dot11_rate_history::hour_slots - 1) < newest_minute / per_hour) {
            late++;
            return;
        }

        // The history keeps two minutes open, the newest and the one before
        const bool closed = started && m + 1 < newest_minute;
        const uint32_t kbps = std::min(r.rate_kbps, max_phy_rate_kbps);

        // Minutes before the minute ring count only in their hour
        if (!started || m + (dot11_rate_history::minute_slots - 1) >= newest_minute)
            minutes[m].add(kbps, key, closed);

        hours[hr].add(kbps, key, closed);

        if (!started || m > newest_minute)
            newest_minute = m;
        started = true;

        last = std::max(last, t);
    }
};

// majority: a minute that closed empty and took only late frames (a Boyer-Moore vote from
// the first) reports a strict majority rate of them
void compare(const dot11_rate_bucket& x, const model_bucket& b, const char *what, bool majority) {
    if (b.frames == 0) {
        if (x.frames || x.mean_kbps || x.max_kbps || x.modal)
            fail(what, x.frames, 0);
        return;
    }

    if (x.frames != b.frames)
        fail(what, x.frames, b.frames);
    if (x.max_kbps != b.max)
        fail("max", x.max_kbps, b.max);
    if (x.mean_kbps != std::min<uint64_t>(b.sum / b.frames, b.max))
        fail("mean", x.mean_kbps, b.sum / b.frames);

    const auto k = b.keys.find(x.modal);

    if (k == b.keys.end())
        fail("modal not a key of the bucket", x.modal, 0);

    if (!b.reopened && b.keys.size() <= dot11_rate_history::modal_slots) {
        uint64_t most = 0;
        for (const auto& e : b.keys)
            most = std::max(most, e.second);
        if (k->second != most)
            fail("modal not the most common rate", k->second, most);
    }

    if (majority && b.open_frames == 0) {
        for (const auto& e : b.keys)
            if (e.second * 2 > b.frames && e.first != x.modal)
                fail("modal not the majority of a minute's late frames", x.modal, e.first);
    }
}

void check(const dot11_rate_history& h, const model& m) {
    using hist = dot11_rate_history;

    if (h.get_late() != m.late)
        fail("late", h.get_late(), m.late);
    if (h.get_future() != m.future)
        fail("future", h.get_future(), m.future);
    if (h.get_invalid() != m.invalid)
        fail("invalid", h.get_invalid(), m.invalid);
    if (h.get_unrated() != m.unrated)
        fail("unrated", h.get_unrated(), m.unrated);
    if (h.get_last_time() != m.last)
        fail("last_time", h.get_last_time(), m.last);

    const auto v = h.view();

    if (!m.started) {
        if (v.minute_start || v.hour_start)
            fail("start nonzero when empty");
        return;
    }

    const uint64_t first_minute = m.newest_minute - (hist::minute_slots - 1);
    const uint64_t newest_hour = m.newest_minute / per_hour;
    const uint64_t first_hour = newest_hour - (hist::hour_slots - 1);

    if (v.minute_start != first_minute * hist::minute_s)
        fail("minute_start", v.minute_start, first_minute * hist::minute_s);
    if (v.hour_start != first_hour * hist::hour_s)
        fail("hour_start", v.hour_start, first_hour * hist::hour_s);

    const model_bucket empty;

    for (size_t i = 0; i < hist::minute_slots; i++) {
        const auto it = m.minutes.find(first_minute + i);
        compare(v.minutes[i], it == m.minutes.end() ? empty : it->second, "minute frames", true);
    }

    for (size_t i = 0; i < hist::hour_slots; i++) {
        const auto it = m.hours.find(first_hour + i);
        compare(v.hours[i], it == m.hours.end() ? empty : it->second, "hour frames", false);
    }
}

int64_t get64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v |= uint64_t{p[i]} << (8 * i);
    return static_cast<int64_t>(v);
}

uint32_t get32(const uint8_t *p) {
    uint32_t v = 0;
    for (int i = 0; i < 4; i++)
        v |= uint32_t{p[i]} << (8 * i);
    return v;
}

constexpr size_t record_len = 12;
constexpr int64_t start_ts = 1767225600;

void run(const uint8_t *data, size_t size) {
    if (size < 1)
        return;

    // A set wall time, or 0 (unset, no future check)
    const int64_t now = (data[0] & 1) ? 0 : start_ts + 86400 * 400;

    data++;
    size--;

    dot11_rate_history h;
    model m;
    int64_t ts = start_ts;

    for (size_t off = 0; off + record_len <= size; off += record_len) {
        const uint8_t *p = data + off;

        dot11_phy_rate r;
        r.mode = static_cast<dot11_phy_mode>(p[0] % 8);
        r.mcs = p[1] & 0x0f;
        r.nss = static_cast<uint8_t>((p[1] >> 4) + 1);
        r.bw_mhz = static_cast<uint16_t>(20 << (p[2] % 5));
        r.gi_code = static_cast<dot11_gi>(p[2] >> 6);
        r.rate_kbps = get32(p + 3) % 200'000'000u;

        // Unsigned steps so a raw time near the limits wraps instead of overflowing
        const auto d = static_cast<int32_t>(get32(p + 8));
        int64_t frame_ts;

        switch (p[7] & 7) {
            case 0:
                ts = get64(p + 4);
                frame_ts = ts;
                break;
            case 1:
                ts = static_cast<int64_t>(static_cast<uint64_t>(ts) + static_cast<uint64_t>(int64_t{d % 4000000}));
                frame_ts = ts;
                break;
            case 2: {
                // One frame from up to an hour, or up to a day and a half, before, as a lagging
                // packet thread hands over
                const uint32_t back = get32(p + 8);
                frame_ts = static_cast<int64_t>(static_cast<uint64_t>(ts) -
                        ((back & 0x80000000u) ? back % 130000 : back % 3700));
                break;
            }
            default:
                ts = static_cast<int64_t>(static_cast<uint64_t>(ts) + static_cast<uint64_t>(int64_t{d % 200}));
                frame_ts = ts;
                break;
        }

        h.add(r, frame_ts, now);
        m.add(r, frame_ts, now);
        check(h, m);
    }
}

}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    run(data, size);
    return 0;
}

#ifndef KIS_UNIT_FUZZ
int main(int argc, char **argv) {
    const unsigned long runs = argc > 1 ? strtoul(argv[1], nullptr, 10) : 200000;

    std::mt19937 rng(7);
    std::vector<uint8_t> buf;

    for (unsigned long i = 0; i < runs; i++) {
        buf.resize(1 + record_len * (rng() % 400));

        for (auto& b : buf)
            b = static_cast<uint8_t>(rng());

        // A small palette of rates in most runs, so minutes and hours hold few enough
        // distinct rates for the exact most common rate check
        const auto palette = 1 + rng() % 12;
        std::vector<std::array<uint8_t, 3>> rates(palette);
        for (auto& x : rates)
            x = {static_cast<uint8_t>(2 + rng() % 4), static_cast<uint8_t>(rng()), static_cast<uint8_t>(rng())};
        const bool use_palette = rng() % 4 != 0;

        for (size_t off = 1; off + record_len <= buf.size(); off += record_len) {
            if (use_palette) {
                const auto& x = rates[rng() % palette];
                buf[off] = x[0];
                buf[off + 1] = x[1];
                buf[off + 2] = x[2];
            } else {
                buf[off] = static_cast<uint8_t>(2 + rng() % 4);
            }

            // Mostly seconds apart, some frames up to an hour back, and a rare large jump
            buf[off + 7] = rng() % 50 == 0 ? 1 : (rng() % 4 == 0 ? 2 : 3);
        }

        run(buf.data(), buf.size());
    }

    printf("model_fuzz: %lu random inputs passed\n", runs);
    return 0;
}
#endif
