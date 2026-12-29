/* libFuzzer harness for the DENM hazard warning table (its_hazard.h).  The first input byte sets
 * the table size; the rest is a sequence of 12-byte operations: DENMs with any times, validity,
 * termination, action id and station, clock moves, expiry, revocation and event drains.
 * Checked after every operation:
 *
 *  - the table holds at most its maximum, and its active list matches its active count;
 *  - no station created more than max_per_station of the warnings it holds;
 *  - no active warning ends at or before the ITS clock once expiry has run;
 *  - the event queue holds at most max_pending_events new and changed events, and never drops
 *    the end of a warning whose new event it sent;
 *  - every changed and ended event follows a new event for that action id, dropped events or
 *    not, and every changed one is for an active warning;
 *  - no packet moves the clock past wall time, and it follows wall time back;
 *  - a revoked station has no active warning it raised or sent last.
 *
 * Built without KIS_UNIT_FUZZ it runs seeded random operation sequences instead, for the
 * normal, asan and ubsan flavors.
 */

#include "config.h"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <optional>
#include <random>
#include <set>
#include <vector>

#include "its_hazard.h"

namespace {

struct key {
    uint32_t id = 0;

    friend auto operator<=>(const key&, const key&) = default;
};

using namespace its_hazard;

// 2026-01-01 00:00:00 UTC
constexpr uint64_t t0 = 1767225600ULL * usec_per_s;
constexpr uint64_t its_base = (t0 - (its_epoch_unix_s - its_leap_s) * usec_per_s) / usec_per_ms;
constexpr size_t op_len = 12;

void fail(const char *what) {
    fprintf(stderr, "its_hazard_fuzz: %s\n", what);
    abort();
}

uint16_t u16(const uint8_t *p) {
    return static_cast<uint16_t>(p[0] | (p[1] << 8));
}

std::vector<hazard<key>> active(const table<key>& t, size_t chunk) {
    std::optional<action_key> cursor;
    std::vector<hazard<key>> r;
    while (t.active_chunk(cursor, chunk, r)) { }
    return r;
}

void run(const uint8_t *data, size_t size) {
    if (size < 1)
        return;

    table<key> t(1 + data[0] % 200);
    uint64_t pkt = t0;
    uint64_t steady = 1;
    uint64_t wall = t0;
    std::set<std::pair<uint32_t, uint16_t>> announced;

    auto drain = [&]() {
        auto q = t.take_events();
        size_t open = 0;
        for (const auto& e : q)
            open += e.what != change::ended;
        if (open > max_pending_events)
            fail("new and changed events over their cap");

        for (const auto& e : q) {
            const auto k = std::make_pair(e.h.originator, e.h.sequence);
            if (e.what == change::added)
                announced.insert(k);
            else if (!announced.contains(k))
                fail("changed or ended event without a new one");

            if (e.what == change::ended) {
                if (e.h.st == state::active)
                    fail("ended event for an active warning");
                announced.erase(k);
            } else if (e.h.st != state::active) {
                fail("new or changed event for an ended warning");
            }
        }

        std::set<std::pair<uint32_t, uint16_t>> held;
        for (const auto& h : active(t, 64))
            held.insert({h.originator, h.sequence});
        for (const auto& k : announced) {
            if (!held.contains(k))
                fail("a warning ended without an event");
        }
    };

    for (size_t off = 1; off + op_len <= size; off += op_len) {
        const uint8_t *p = data + off;
        const uint8_t op = p[0] % 12;

        // Packet time moves back and forth, mostly forward
        pkt += (static_cast<int8_t>(p[1]) + 40) * static_cast<int64_t>(usec_per_s / 4);
        steady += p[2] * usec_per_s / 8;

        // Now and then a packet from a clock ahead of ours, or wall time stepping back
        if (p[5] % 8 != 0)
            wall = std::max(wall, pkt);
        else if (p[6] % 4 == 0)
            wall -= p[6] * usec_per_s;
        const uint64_t clock_before = t.clock_now(steady);

        bool expired = false;

        if (op < 8) {
            denm_in d;
            // Enough action ids per station to reach the per-station cap
            d.originator = p[3] % 48;
            d.sequence = p[4] % 8;
            d.termination = op < 5 ? termination_none : (op == 5 || op == 6 ? termination_cancel : termination_negate);
            const int64_t pkt_ms = static_cast<int64_t>((pkt - t0) / usec_per_ms) + static_cast<int64_t>(its_base);
            const int64_t ref = pkt_ms + static_cast<int16_t>(u16(p + 5)) * 50LL;
            const int64_t det = ref - p[7] * 1000LL + (p[11] & 0x80 ? 4000000000000LL : 0);
            d.reference_time = ref < 0 ? 0 : static_cast<uint64_t>(ref);
            d.detection_time = det < 0 ? 0 : static_cast<uint64_t>(det);
            d.validity_s = p[8] == 0xff ? 86400 : p[8] * 2u;
            d.cause_valid = p[9] & 1;
            d.cause = p[9] >> 5;
            d.subcause = p[10] & 3;
            d.event_position_valid = p[10] & 4;
            d.event_lat = static_cast<int32_t>(p[10] >> 3) * 2000;
            d.event_lon = 0;

            station<key> s;
            s.key.id = p[11] % 3;
            s.addr[5] = static_cast<uint8_t>(s.key.id);

            t.apply(d, s, pkt, steady, wall);
            expired = true;
        } else if (op == 8) {
            t.advance(pkt, steady, wall);
        } else if (op == 9) {
            t.expire(t.sync(steady, wall));
            expired = true;
        } else if (op == 10) {
            key k;
            k.id = p[11] % 3;
            t.end_station(k, steady);
            for (const auto& h : active(t, 1 + p[3] % 16)) {
                if (h.creator == k || h.link.key == k)
                    fail("active warning of a revoked station");
            }
        } else {
            drain();
        }

        if (t.size() > t.max_entries())
            fail("table over its maximum");

        if (t.clock_now(steady) > std::max(clock_before, wall))
            fail("clock past wall time");
        if (op <= 9 && t.clock_now(steady) > wall + clock_tolerance_usec)
            fail("clock didn't follow wall time back");

        const auto act = active(t, 1 + p[3] % 16);
        if (act.size() != t.active_count())
            fail("active list and count disagree");

        std::map<uint32_t, size_t> per;
        const uint64_t now = t.clock_now(steady);
        for (const auto& h : act) {
            if (h.st != state::active)
                fail("active list holds an ended warning");
            if (++per[h.creator.id] > max_per_station)
                fail("station over its cap");
            if (expired && h.end_usec <= now && op != 8)
                fail("active warning past its end after expiry");
        }
    }

    drain();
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
        buf.resize(1 + op_len * (1 + rng() % 200));
        for (auto& b : buf)
            b = static_cast<uint8_t>(rng());
        run(buf.data(), buf.size());
    }

    printf("its_hazard_fuzz: %u runs ok\n", runs);
    return 0;
}
#endif
