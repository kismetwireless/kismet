/* Tests for the DENM hazard warning table (its_hazard.h): validity and freshness on the
 * sender's and the capture's clocks, new / changed / ended decisions, cancellation and negation
 * order, expiry on the ITS clock, the per-station and total caps, and the event queue.  The
 * server replays are its_run.sh (hz_* scenarios).
 *
 *   make test/its/its_hazard_test && test/its/its_hazard_test
 */

#include "config.h"

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <mutex>
#include <optional>
#include <thread>
#include <vector>

#include "its_hazard.h"

using namespace its_hazard;

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

struct key {
    uint32_t id = 0;

    friend auto operator<=>(const key&, const key&) = default;
};

// The table with a wall clock far past every packet time, for the tests it doesn't matter to
struct tbl : table<key> {
    static constexpr uint64_t far = std::numeric_limits<uint64_t>::max();

    using table<key>::table;

    void advance(uint64_t pkt_usec, uint64_t steady_usec, uint64_t wall_usec = far) {
        table<key>::advance(pkt_usec, steady_usec, wall_usec);
    }

    void apply(const denm_in& d, const station<key>& from, uint64_t pkt_usec, uint64_t steady_usec,
            uint64_t wall_usec = far) {
        table<key>::apply(d, from, pkt_usec, steady_usec, wall_usec);
    }

    std::vector<hazard<key>> active() const {
        std::optional<action_key> cursor;
        std::vector<hazard<key>> r;
        while (active_chunk(cursor, 7, r)) { }
        return r;
    }
};

// 2026-01-01 00:00:00 UTC
constexpr uint64_t t0 = 1767225600ULL * usec_per_s;
constexpr uint64_t sec = usec_per_s;

// The TimestampIts of a unix time in microseconds
constexpr uint64_t its_ms(uint64_t unix_usec) {
    return (unix_usec - (its_epoch_unix_s - its_leap_s) * usec_per_s) / usec_per_ms;
}

static_assert(its_to_unix_usec(0) == 1072915195ULL * usec_per_s);
static_assert(its_to_unix_usec(its_ms(t0)) == t0);
static_assert(its_to_unix_usec(timestamp_its_max) == timestamp_its_max * 1000 + 1072915195ULL * usec_per_s);
static_assert(its_to_unix_usec(timestamp_its_max + 1) == std::numeric_limits<uint64_t>::max());
static_assert(state_name(state::negated) == "negated");
static_assert(change_name(change::added) == "new");

static station<key> st(uint32_t id) {
    station<key> s;
    s.key.id = id;
    s.addr = {0x02, 0x00, 0x00, 0x00, 0x00, static_cast<uint8_t>(id)};
    s.type = 5;
    s.position_valid = true;
    s.lat = 100000000;
    s.lon = -300000000;
    return s;
}

// A DENM detected and generated at `at`, valid for validity_s
static denm_in denm(uint32_t orig, uint16_t seq, uint64_t at, uint32_t validity_s = 600) {
    denm_in d;
    d.originator = orig;
    d.sequence = seq;
    d.detection_time = its_ms(at);
    d.reference_time = its_ms(at);
    d.validity_s = validity_s;
    d.cause_valid = true;
    d.cause = 2;
    d.subcause = 3;
    d.event_position_valid = true;
    d.event_lat = 100000000;
    d.event_lon = -300000000;
    return d;
}

static void test_timing() {
    auto t = denm_timing(its_ms(t0), its_ms(t0), 30, t0);
    CHECK(t.f == freshness::ok && t.end_usec == t0 + 30 * sec);

    // Heard 10 s after it was generated: the packet time counts (the clocks may differ), within
    // the cap of the absolute end (t0 + 20 s) plus the skew
    t = denm_timing(its_ms(t0 - 10 * sec), its_ms(t0 - 10 * sec), 30, t0);
    CHECK(t.f == freshness::ok && t.end_usec == t0 + 30 * sec);
    CHECK(t.end_usec <= t0 + 20 * sec + skew_usec);
    t = denm_timing(its_ms(t0 - 10 * sec), its_ms(t0), 30, t0);
    CHECK(t.f == freshness::ok && t.end_usec == t0 + 20 * sec);

    // Detected after it was generated: never more than the validity
    t = denm_timing(its_ms(t0 + 5 * sec), its_ms(t0), 30, t0);
    CHECK(t.f == freshness::ok && t.end_usec == t0 + 30 * sec);

    // Future reference or detection time, at and past the skew
    CHECK(denm_timing(its_ms(t0), its_ms(t0 + skew_usec), 120, t0).f == freshness::ok);
    CHECK(denm_timing(its_ms(t0), its_ms(t0 + skew_usec + 1000), 30, t0).f == freshness::future);
    CHECK(denm_timing(its_ms(t0 + skew_usec + 1000), its_ms(t0), 30, t0).f == freshness::future);
    CHECK(denm_timing(timestamp_its_max, timestamp_its_max, 86400, t0).f == freshness::future);
    CHECK(denm_timing(timestamp_its_max + 1, its_ms(t0), 30, t0).f == freshness::future);
    CHECK(denm_timing(its_ms(t0), its_ms(t0), 86401, t0).f == freshness::future);

    // Validity over before it was heard, at and past the skew
    CHECK(denm_timing(its_ms(t0 - 160 * sec), its_ms(t0 - 160 * sec), 100, t0).f == freshness::ok);
    CHECK(denm_timing(its_ms(t0 - 160 * sec - 1000), its_ms(t0 - 160 * sec), 100, t0).f == freshness::stale);

    // Over on the sender's clock, and no validity at all
    CHECK(denm_timing(its_ms(t0 - 30 * sec), its_ms(t0), 30, t0).f == freshness::stale);
    CHECK(denm_timing(its_ms(t0), its_ms(t0), 0, t0).f == freshness::stale);
    CHECK(denm_timing(its_ms(t0), its_ms(t0), 86400, t0).end_usec == t0 + 86400 * sec);
    // Packet times before 2004 see every DENM in the future
    CHECK(denm_timing(0, 0, 1, 0).f == freshness::future);

    // Reference time within the skew: never past the absolute end plus the skew
    for (uint64_t back = 0; back <= skew_usec; back += 7 * sec) {
        const uint64_t det = t0 - back - 20 * sec;
        t = denm_timing(its_ms(det), its_ms(t0 - back), 60, t0);
        CHECK(t.f == freshness::ok && t.end_usec <= det + 60 * sec + skew_usec);
    }

    // An old repetition heard late (generated 600 s before, validity 900): ends by its absolute
    // end plus the skew, not 900 s after it was heard
    t = denm_timing(its_ms(t0 - 600 * sec), its_ms(t0 - 600 * sec), 900, t0);
    CHECK(t.f == freshness::ok && t.end_usec == t0 + 300 * sec + skew_usec);
    {
        tbl h(default_max_entries);
        h.apply(denm(7, 1, t0 - 600 * sec, 900), st(1), t0, 0);
        const auto a = h.active();
        CHECK(a.size() == 1 && a[0].end_usec <= t0 + 300 * sec + skew_usec);
    }
}

static void test_distance() {
    // 0.0001 degree of latitude is about 11.1 m
    CHECK(distance_m(0, 0, 1000, 0) > 11.0 && distance_m(0, 0, 1000, 0) < 11.2);
    CHECK(distance_m(0, 0, 4400, 0) < change_move_m);
    CHECK(distance_m(0, 0, 4600, 0) > change_move_m);
    // Across the antimeridian
    CHECK(distance_m(0, 1799999000, 0, -1799999000) < 23.0);
    CHECK(distance_m(900000000, 0, -900000000, 0) > 2.0e7);
}

static std::vector<event<key>> drain(tbl& t) {
    auto q = t.take_events();
    return {q.begin(), q.end()};
}

static void test_lifecycle() {
    tbl t(default_max_entries);
    auto d = denm(7, 1, t0, 60);

    t.apply(d, st(1), t0, 0);
    auto ev = drain(t);
    CHECK(ev.size() == 1 && ev[0].what == change::added && ev[0].h.st == state::active);
    CHECK(t.active_count() == 1 && t.active().size() == 1);
    CHECK(t.active()[0].end_usec == t0 + 60 * sec && t.active()[0].link.key.id == 1);

    // Repetitions: no event, no longer validity, the station link follows the newest packet
    t.apply(d, st(2), t0 + 1 * sec, 0);
    CHECK(drain(t).empty());
    auto a = t.active()[0];
    CHECK(a.end_usec == t0 + 60 * sec && a.last_usec == t0 + 1 * sec && a.first_usec == t0 && a.link.key.id == 2);
    // An older repetition heard late doesn't move the link back
    t.apply(d, st(3), t0 + sec / 2, 0);
    CHECK(t.active()[0].link.key.id == 2);

    // An update with only a new reference time: re-anchored, no event
    auto u = d;
    u.reference_time = its_ms(t0 + 2 * sec);
    t.apply(u, st(1), t0 + 2 * sec, 0);
    CHECK(drain(t).empty());
    CHECK(t.active()[0].end_usec == t0 + 60 * sec && t.active()[0].anchor_usec == t0 + 2 * sec);

    // Moved 30 m: updated, no event; moved 100 m: changed
    u.reference_time = its_ms(t0 + 3 * sec);
    u.event_lat += 2700;
    t.apply(u, st(1), t0 + 3 * sec, 0);
    CHECK(drain(t).empty() && t.active()[0].event_lat == u.event_lat);
    u.reference_time = its_ms(t0 + 4 * sec);
    u.event_lat += 9000;
    t.apply(u, st(1), t0 + 4 * sec, 0);
    ev = drain(t);
    CHECK(ev.size() == 1 && ev[0].what == change::changed && ev[0].h.revision == 1);

    // Creeping 40 m per update adds up: a change about every other step, measured from the
    // position last announced
    {
        tbl c(default_max_entries);
        auto m = denm(7, 1, t0);
        c.apply(m, st(1), t0, 0);
        drain(c);
        int changed = 0;
        for (uint64_t i = 1; i <= 25; i++) {
            m.reference_time = its_ms(t0 + i * sec);
            m.event_lat += 3600;
            c.apply(m, st(1), t0 + i * sec, 0);
            for (const auto& e : drain(c)) {
                CHECK(e.what == change::changed && e.h.announced_lat == e.h.event_lat);
                changed++;
            }
        }
        CHECK(changed == 12);
    }

    // Each of cause, sub cause, validity, and the position becoming unavailable
    auto step = [&](auto f, uint64_t s) {
        u.reference_time = its_ms(t0 + s * sec);
        f(u);
        t.apply(u, st(1), t0 + s * sec, 0);
        return drain(t);
    };
    CHECK(step([](denm_in& x) { x.cause = 9; }, 5).size() == 1);
    CHECK(step([](denm_in& x) { x.subcause = 1; }, 6).size() == 1);
    CHECK(step([](denm_in& x) { x.validity_s = 90; }, 7).size() == 1);
    CHECK(step([](denm_in& x) { x.event_position_valid = false; }, 8).size() == 1);
    CHECK(step([](denm_in& x) { x.event_lat += 50000000; }, 9).empty());
    CHECK(t.active()[0].revision == 5);

    // Older than the newest applied: ignored
    const auto older = t.stats().older;
    auto o = d;
    o.cause = 1;
    t.apply(o, st(1), t0 + 10 * sec, 0);
    CHECK(drain(t).empty() && t.stats().older == older + 1 && t.active()[0].cause == 9);

    // A cancellation older than the newest update is ignored
    auto c = d;
    c.termination = termination_cancel;
    t.apply(c, st(1), t0 + 11 * sec, 0);
    CHECK(drain(t).empty() && t.stats().older == older + 2 && t.active_count() == 1);

    c.reference_time = its_ms(t0 + 20 * sec);
    t.apply(c, st(4), t0 + 20 * sec, 0);
    ev = drain(t);
    CHECK(ev.size() == 1 && ev[0].what == change::ended && ev[0].h.st == state::cancelled);
    CHECK(ev[0].h.terminated && ev[0].h.terminated_by[5] == 4 && ev[0].h.reference_time == c.reference_time);
    CHECK(t.active_count() == 0 && t.active().empty() && t.size() == 1);

    // Repeated cancellations and updates older than it don't raise it again
    const auto unmatched = t.stats().unmatched;
    t.apply(c, st(1), t0 + 21 * sec, 0);
    CHECK(t.stats().unmatched == unmatched + 1);
    u.reference_time = its_ms(t0 + 15 * sec);
    t.apply(u, st(1), t0 + 22 * sec, 0);
    CHECK(drain(t).empty() && t.active_count() == 0);

    // A newer one does
    u.reference_time = its_ms(t0 + 30 * sec);
    t.apply(u, st(1), t0 + 30 * sec, 0);
    ev = drain(t);
    CHECK(ev.size() == 1 && ev[0].what == change::added && t.active_count() == 1 && ev[0].h.revision == 0);
}

static void test_negation() {
    tbl t(default_max_entries);
    t.apply(denm(7, 1, t0), st(1), t0, 0);
    drain(t);

    auto n = denm(7, 1, t0 + 5 * sec);
    n.termination = termination_negate;
    t.apply(n, st(9), t0 + 5 * sec, 0);
    auto ev = drain(t);
    CHECK(ev.size() == 1 && ev[0].h.st == state::negated && ev[0].h.terminated_by[5] == 9);
    CHECK(ev[0].h.link.key.id == 1 && ev[0].h.end_usec == t0 + 5 * sec);

    // Unknown action ids
    auto x = denm(8, 1, t0 + 5 * sec);
    x.termination = termination_cancel;
    t.apply(x, st(9), t0 + 5 * sec, 0);
    CHECK(drain(t).empty() && t.stats().unmatched == 1 && t.size() == 2 && t.active_count() == 0);

    // The warning it ended arrives after it (another packet thread): ignored, as is a repeat of
    // the termination; a newer DENM raises it
    t.apply(denm(8, 1, t0), st(1), t0, 0);
    x.termination = termination_negate;
    t.apply(x, st(9), t0 + 6 * sec, 0);
    CHECK(drain(t).empty() && t.active_count() == 0 && t.stats().older == 1 && t.stats().unmatched == 2);
    t.apply(denm(8, 1, t0 + 7 * sec), st(1), t0 + 7 * sec, 0);
    auto ev2 = drain(t);
    CHECK(ev2.size() == 1 && ev2[0].what == change::added && t.active_count() == 1);

    // A termination dated after its own packet (within the skew) isn't kept: it can't pre-empt
    // the warning raised later
    {
        tbl p(default_max_entries);
        for (uint16_t s = 1; s <= 4; s++) {
            auto q = denm(0x1234, s, t0);
            q.reference_time = its_ms(t0 + 59 * sec);
            q.termination = termination_negate;
            p.apply(q, st(66), t0, 0);
        }
        CHECK(p.size() == 0 && p.stats().unmatched == 4);
        p.apply(denm(0x1234, 1, t0 + 30 * sec), st(1), t0 + 30 * sec, 0);
        auto pe = drain(p);
        CHECK(pe.size() == 1 && pe[0].what == change::added && p.active_count() == 1);
    }

    // A station at its cap leaves no record of terminations
    tbl c(default_max_entries);
    for (uint16_t s = 0; s < max_per_station; s++)
        c.apply(denm(7, s, t0), st(1), t0, 0);
    auto y = denm(9, 1, t0 + sec);
    y.termination = termination_cancel;
    c.apply(y, st(1), t0 + sec, 0);
    CHECK(c.size() == max_per_station && c.stats().unmatched == 1);

    // A full table makes room only from ended entries
    tbl f(2);
    f.apply(denm(1, 1, t0), st(1), t0, 0);
    f.apply(denm(2, 1, t0), st(2), t0, 0);
    f.apply(y, st(3), t0 + sec, 0);
    CHECK(f.size() == 2 && f.active_count() == 2 && f.stats().evicted == 0);
}

static void test_expiry() {
    // By packet time
    tbl t(default_max_entries);
    t.apply(denm(7, 1, t0, 10), st(1), t0, 0);
    t.advance(t0 + 10 * sec - 1, 0);
    t.expire(t.clock_now(0));
    CHECK(t.active_count() == 1);
    t.advance(t0 + 10 * sec, 0);
    t.expire(t.clock_now(0));
    auto ev = drain(t);
    CHECK(t.active_count() == 0 && ev.size() == 2 && ev[1].what == change::ended && ev[1].h.st == state::expired);
    CHECK(ev[1].h.end_usec == t0 + 10 * sec);

    // Retained, then forgotten
    t.expire(t.clock_now(0) + ended_retain_usec - 1);
    CHECK(t.size() == 1);
    t.expire(t.clock_now(0) + ended_retain_usec);
    CHECK(t.size() == 0);

    // By steady time with no packets
    tbl w(default_max_entries);
    w.apply(denm(7, 1, t0, 10), st(1), t0, 5 * sec);
    w.expire(w.clock_now(15 * sec - 1));
    CHECK(w.active_count() == 1);
    w.expire(w.clock_now(15 * sec));
    CHECK(w.active_count() == 0);

    // A packet applies expiry at its own time first
    tbl p(default_max_entries);
    p.apply(denm(7, 1, t0, 10), st(1), t0, 0);
    p.apply(denm(8, 1, t0 + 11 * sec, 10), st(1), t0 + 11 * sec, 0);
    auto pe = drain(p);
    CHECK(pe.size() == 3 && pe[1].what == change::ended && pe[2].what == change::added);
}

static void test_clock() {
    tbl t(default_max_entries);
    CHECK(t.clock_now(100) == 0);
    t.advance(0, 100);
    CHECK(t.clock_now(100) == 0);

    t.advance(t0 + 10 * sec, 100);
    CHECK(t.clock_now(100) == t0 + 10 * sec);
    CHECK(t.clock_now(100 + sec) == t0 + 11 * sec);
    // An older packet and an older steady stamp never move it back
    t.advance(t0 + 5 * sec, 100 + sec);
    CHECK(t.clock_now(100 + sec) == t0 + 11 * sec);
    t.advance(t0, 50);
    CHECK(t.clock_now(100 + sec) == t0 + 11 * sec && t.clock_now(50) >= t0 + 11 * sec);

    // Advance and read interleaved from threads, as the server does under its mutex: a live
    // stream whose packet time tracks steady time reads exactly that, never a jump ahead
    tbl c(default_max_entries);
    std::mutex m;
    std::atomic<uint64_t> steady{1};
    std::atomic<int> bad{0};

    auto writer = [&]() {
        for (int i = 0; i < 20000; i++) {
            std::lock_guard<std::mutex> lk(m);
            const uint64_t s = steady.fetch_add(1);
            c.advance(t0 + s, s);
        }
    };
    auto reader = [&]() {
        for (int i = 0; i < 20000; i++) {
            std::lock_guard<std::mutex> lk(m);
            const uint64_t s = steady.fetch_add(1);
            const uint64_t now = c.clock_now(s);
            if (now != 0 && now != t0 + s)
                bad++;
        }
    };

    std::thread a(writer), b(reader), w2(writer), r2(reader);
    a.join();
    b.join();
    w2.join();
    r2.join();
    CHECK(bad.load() == 0);
}

static void test_fresh() {
    tbl t(default_max_entries);

    // Replayed: generated long before the packet time
    t.apply(denm(7, 1, t0 - 3600 * sec, 600), st(1), t0, 0);
    CHECK(t.size() == 0 && t.stats().stale == 1);

    auto f = denm(7, 2, t0 + 3600 * sec);
    t.apply(f, st(1), t0, 0);
    CHECK(t.size() == 0 && t.stats().future == 1);
    f = denm(7, 2, t0);
    f.reference_time = timestamp_its_max;
    t.apply(f, st(1), t0, 0);
    CHECK(t.size() == 0 && t.stats().future == 2);

    // Packet time 0 never applies
    t.apply(denm(7, 3, t0), st(1), 0, 0);
    CHECK(t.size() == 0 && t.clock_now(0) == t0);

    // Another stream (or packet thread) moved the clock past this one's end: kept as history,
    // ended at once, never active
    t.take_events();
    t.advance(t0 + 100 * sec, 0);
    t.apply(denm(7, 4, t0, 30), st(1), t0, 0);
    auto ev = t.take_events();
    CHECK(t.size() == 1 && t.active_count() == 0 && t.stats().stale == 1);
    CHECK(ev.size() == 2 && ev[0].what == change::added && ev[1].what == change::ended &&
            ev[1].h.st == state::expired && ev[1].h.end_usec == t0 + 30 * sec);
    // An update that's over by the clock ends it too
    t.apply(denm(7, 5, t0 + 90 * sec, 30), st(1), t0 + 90 * sec, 0);
    CHECK(t.active_count() == 1);
    auto u = denm(7, 5, t0 + 90 * sec, 30);
    u.reference_time = its_ms(t0 + 95 * sec);
    t.advance(t0 + 130 * sec, 0);
    t.apply(u, st(1), t0 + 95 * sec, 0);
    CHECK(t.active_count() == 0);

    // Tracking off
    tbl off(0);
    off.apply(denm(7, 1, t0), st(1), t0, 0);
    CHECK(off.size() == 0 && drain(off).empty());
}

static void test_caps() {
    // Per station
    tbl t(default_max_entries);
    for (uint16_t s = 0; s <= max_per_station; s++)
        t.apply(denm(7, s, t0), st(1), t0, 0);
    CHECK(t.size() == max_per_station && t.stats().refused == 1);
    t.apply(denm(8, 0, t0), st(2), t0, 0);
    CHECK(t.size() == max_per_station + 1);

    // Ended but retained still count; forgotten ones don't, down to an erased count
    auto c = denm(7, 0, t0 + sec);
    c.termination = termination_cancel;
    t.apply(c, st(1), t0 + sec, 0);
    t.apply(denm(7, 100, t0 + sec), st(1), t0 + sec, 0);
    CHECK(t.stats().refused == 2);
    t.expire(t.clock_now(0) + ended_retain_usec);
    CHECK(t.size() == max_per_station);
    t.apply(denm(7, 100, t0 + sec), st(1), t0 + sec, 0);
    CHECK(t.size() == max_per_station + 1 && t.stats().refused == 2);

    // Total: the oldest ended goes first, then the active one heard least recently
    tbl g(3);
    g.apply(denm(1, 1, t0), st(1), t0, 0);
    g.apply(denm(2, 1, t0), st(2), t0 + 1 * sec, 0);
    g.apply(denm(3, 1, t0), st(3), t0 + 2 * sec, 0);
    auto x = denm(2, 1, t0 + 3 * sec);
    x.termination = termination_cancel;
    g.apply(x, st(2), t0 + 3 * sec, 0);
    drain(g);
    g.apply(denm(4, 1, t0 + 4 * sec), st(4), t0 + 4 * sec, 0);
    CHECK(g.size() == 3 && g.stats().evicted == 0 && g.active_count() == 3);
    drain(g);

    // Station 1's warning heard again, so station 3's is the least recently heard
    g.apply(denm(1, 1, t0), st(1), t0 + 5 * sec, 0);
    g.apply(denm(5, 1, t0 + 6 * sec), st(5), t0 + 6 * sec, 0);
    auto ev = drain(g);
    CHECK(g.size() == 3 && g.stats().evicted == 1 && ev.size() == 2);
    CHECK(ev[0].what == change::ended && ev[0].h.st == state::evicted && ev[0].h.originator == 3);
    CHECK(ev[1].what == change::added && ev[1].h.originator == 5);

    // Rotating addresses: the total holds
    tbl r(64);
    for (uint32_t i = 0; i < 1000; i++)
        r.apply(denm(i, 1, t0), st(i), t0 + i, 0);
    CHECK(r.size() == 64 && r.active_count() == 64 && r.stats().evicted == 936);
}

static void test_revoke() {
    tbl t(default_max_entries);
    t.apply(denm(7, 1, t0), st(1), t0, 0);
    t.apply(denm(8, 1, t0), st(2), t0, 0);
    drain(t);
    t.end_station(key{1}, 0);
    auto ev = drain(t);
    CHECK(ev.size() == 1 && ev[0].h.st == state::revoked && ev[0].h.originator == 7 && t.active_count() == 1);
}

static void test_events() {
    tbl t(limit_max_entries);
    const size_t n = max_pending_events + 76;
    for (uint32_t i = 0; i < n; i++)
        t.apply(denm(i / max_per_station, static_cast<uint16_t>(i % max_per_station), t0),
                st(i / max_per_station), t0, 0);
    CHECK(t.size() == n && t.stats().events_dropped == 76);

    // An ended event still gets in, from its reserve, after the new ones it follows
    auto c = denm(0, 0, t0 + sec);
    c.termination = termination_cancel;
    t.apply(c, st(0), t0 + sec, 0);
    auto q = t.take_events();
    CHECK(q.size() == max_pending_events + 1 && t.stats().events_dropped == 76);
    CHECK(q.front().h.originator == 0 && q.front().h.sequence == 0 && q.back().what == change::ended);
    CHECK(t.take_events().empty());

    // A flood raised and cancelled at once: new events are dropped, but never the end of a
    // warning announced before it; draining makes room again, into a reused buffer
    tbl e(limit_max_entries);
    e.apply(denm(6000, 0, t0), st(6000), t0, 0);
    drain(e);
    for (uint32_t i = 0; i < max_pending_events; i++)
        e.apply(denm(i, 0, t0), st(i), t0, 0);
    for (uint32_t i = 0; i < max_pending_events; i++) {
        auto x = denm(i, 0, t0 + sec);
        x.termination = termination_cancel;
        e.apply(x, st(i), t0 + sec, 0);
    }
    e.apply(denm(5000, 0, t0 + sec), st(5000), t0 + sec, 0);
    CHECK(e.stats().events_dropped == 1);
    auto y = denm(6000, 0, t0 + 2 * sec);
    y.termination = termination_cancel;
    e.apply(y, st(6000), t0 + 2 * sec, 0);
    std::vector<event<key>> buf;
    e.take_events(buf);
    CHECK(e.stats().events_dropped == 1 && buf.size() == 2 * max_pending_events + 1);
    CHECK(buf.back().h.originator == 6000 && buf.back().what == change::ended);
    e.apply(denm(5001, 0, t0 + 2 * sec), st(5001), t0 + 2 * sec, 0);
    const auto cap = buf.capacity();
    e.take_events(buf);
    CHECK(buf.size() == 1 && buf[0].what == change::added && buf[0].h.originator == 5001);
    e.take_events(buf);
    CHECK(buf.empty() && buf.capacity() == cap);
}

// An update that's over on the sender's clock ends the warning it updates
static void test_over_update() {
    tbl t(default_max_entries);
    t.apply(denm(7, 1, t0), st(1), t0, 0);
    drain(t);

    // One older than the warning's newest doesn't
    t.apply(denm(7, 1, t0 - sec, 0), st(1), t0 + sec, 0);
    CHECK(drain(t).empty() && t.active_count() == 1 && t.stats().stale == 1);

    auto u = denm(7, 1, t0, 20);
    u.reference_time = its_ms(t0 + 30 * sec);
    t.apply(u, st(2), t0 + 30 * sec, 0);
    auto ev = drain(t);
    CHECK(t.active_count() == 0 && t.stats().stale == 1);
    CHECK(ev.size() == 1 && ev[0].what == change::ended && ev[0].h.st == state::expired &&
            ev[0].h.end_usec == t0 + 30 * sec && ev[0].h.validity_s == 20 && ev[0].h.link.key.id == 2);

    // It's remembered: an older update heard later doesn't raise the warning again
    auto l = denm(7, 1, t0);
    l.reference_time = its_ms(t0 + 10 * sec);
    t.apply(l, st(1), t0 + 31 * sec, 0);
    CHECK(drain(t).empty() && t.active_count() == 0 && t.stats().older == 1);

    // A cancellation that's over keeps its reason
    t.apply(denm(8, 1, t0 + 40 * sec), st(1), t0 + 40 * sec, 0);
    drain(t);
    auto c = denm(8, 1, t0 + 40 * sec, 5);
    c.reference_time = its_ms(t0 + 50 * sec);
    c.termination = termination_cancel;
    t.apply(c, st(1), t0 + 50 * sec, 0);
    ev = drain(t);
    CHECK(ev.size() == 1 && ev[0].h.st == state::cancelled && t.active_count() == 0);

    // With no warning to end it's only counted
    t.apply(denm(9, 1, t0 + 50 * sec, 0), st(1), t0 + 50 * sec, 0);
    CHECK(drain(t).empty() && t.stats().stale == 2);
}

// DENMs already over by the clock when heard: they can't take the ended events' reserve, nor
// push out active warnings or remembered terminations
static void test_over_flood() {
    tbl t(limit_max_entries);
    t.apply(denm(1, 1, t0), st(1), t0, 0);
    drain(t);
    t.advance(t0 + 100 * sec, 0);

    const uint32_t n = max_pending_events + 100;
    for (uint32_t i = 0; i < n; i++)
        t.apply(denm(100 + i, 1, t0, 30), st(100 + i), t0, 0);
    CHECK(t.active_count() == 1);

    auto c = denm(1, 1, t0 + 100 * sec);
    c.termination = termination_cancel;
    t.apply(c, st(1), t0 + 100 * sec, 0);
    auto ev = drain(t);
    CHECK(!ev.empty() && ev.back().h.originator == 1 && ev.back().h.st == state::cancelled);
    CHECK(ev.size() == max_pending_events + 1 && t.stats().events_dropped == 2 * n - max_pending_events);

    // The same action ids raised again, each time already over
    for (uint32_t i = 0; i < n; i++) {
        auto d = denm(100 + i, 1, t0, 30);
        d.reference_time = its_ms(t0 + sec);
        t.apply(d, st(100 + i), t0 + sec, 0);
    }
    ev = drain(t);
    CHECK(ev.size() == max_pending_events && t.active_count() == 0);

    // A full table: no ended warning to replace, so it isn't kept
    tbl f(2);
    f.apply(denm(1, 1, t0), st(1), t0, 0);
    f.apply(denm(2, 1, t0), st(2), t0, 0);
    f.advance(t0 + 100 * sec, 0);
    drain(f);
    f.apply(denm(3, 1, t0, 30), st(3), t0, 0);
    CHECK(f.active_count() == 2 && f.stats().evicted == 0 && f.stats().stale == 1 && drain(f).empty());

    auto x = denm(2, 1, t0 + 100 * sec);
    x.termination = termination_cancel;
    f.apply(x, st(2), t0 + 100 * sec, 0);
    drain(f);
    f.apply(denm(3, 1, t0, 30), st(3), t0, 0);
    f.apply(denm(2, 1, t0), st(2), t0 + 101 * sec, 0);
    CHECK(f.active_count() == 1 && drain(f).empty() && f.stats().older == 1);
}

// A full table drops other ended warnings before remembered terminations
static void test_keep_terminations() {
    tbl t(3);
    t.apply(denm(1, 1, t0), st(1), t0, 0);
    t.apply(denm(2, 1, t0, 10), st(2), t0, 0);
    t.apply(denm(3, 1, t0), st(3), t0, 0);
    auto c = denm(1, 1, t0 + sec);
    c.termination = termination_cancel;
    t.apply(c, st(1), t0 + sec, 0);
    t.advance(t0 + 11 * sec, 0);
    t.expire(t.clock_now(0));
    CHECK(t.size() == 3 && t.active_count() == 1);

    // 2 expired after 1 was cancelled, and still goes first
    t.apply(denm(4, 1, t0 + 12 * sec), st(4), t0 + 12 * sec, 0);
    CHECK(t.size() == 3 && t.active_count() == 2 && t.stats().evicted == 0);
    drain(t);
    t.apply(denm(1, 1, t0), st(1), t0 + 13 * sec, 0);
    CHECK(drain(t).empty() && t.active_count() == 2 && t.stats().older == 1);

    // Then the termination, before an active warning
    t.apply(denm(5, 1, t0 + 14 * sec), st(5), t0 + 14 * sec, 0);
    CHECK(t.size() == 3 && t.active_count() == 3 && t.stats().evicted == 0);

    // Room for a termination of an unknown warning comes from the same place
    tbl u(2);
    u.apply(denm(1, 1, t0), st(1), t0, 0);
    u.apply(denm(2, 1, t0, 10), st(2), t0, 0);
    u.apply(c, st(1), t0 + sec, 0);
    u.advance(t0 + 11 * sec, 0);
    auto y = denm(9, 1, t0 + 11 * sec);
    y.termination = termination_negate;
    u.apply(y, st(3), t0 + 11 * sec, 0);
    u.apply(denm(1, 1, t0), st(1), t0 + 12 * sec, 0);
    u.apply(denm(9, 1, t0), st(3), t0 + 12 * sec, 0);
    CHECK(u.size() == 2 && u.active_count() == 0 && u.stats().older == 2);
}

static void test_revoke_creator() {
    // Another station repeated it last: still the revoked station's warning
    tbl t(default_max_entries);
    t.apply(denm(7, 1, t0), st(1), t0, 0);
    t.apply(denm(7, 1, t0), st(2), t0 + sec, 0);
    drain(t);
    t.end_station(key{1}, 0);
    auto ev = drain(t);
    CHECK(ev.size() == 1 && ev[0].h.st == state::revoked && ev[0].h.link.key.id == 2 && t.active_count() == 0);

    // Raised by one station, after another one's termination of it was remembered: not the
    // other's, for revocation or for the cap
    tbl r(default_max_entries);
    auto c = denm(8, 1, t0);
    c.termination = termination_negate;
    r.apply(c, st(66), t0, 0);
    r.apply(denm(8, 1, t0 + sec), st(1), t0 + sec, 0);
    CHECK(r.active_count() == 1);
    r.end_station(key{66}, 0);
    CHECK(r.active_count() == 1);
    for (uint16_t s = 0; s < max_per_station; s++)
        r.apply(denm(9, s, t0 + sec), st(66), t0 + sec, 0);
    CHECK(r.stats().refused == 0 && r.active_count() == max_per_station + 1);
    r.end_station(key{1}, 0);
    CHECK(r.active_count() == max_per_station);
    // At its cap a station can't raise another's ended warning either
    r.apply(denm(8, 1, t0 + 2 * sec), st(66), t0 + 2 * sec, 0);
    CHECK(r.stats().refused == 1 && r.active_count() == max_per_station);
}

// A packet from a clock ahead of ours moves the ITS clock no further than wall time
static void test_clock_ahead() {
    tbl t(default_max_entries);
    t.apply(denm(7, 1, t0, 100), st(1), t0, 0, t0);
    t.advance(t0 + 300 * sec, sec, t0 + sec);
    CHECK(t.clock_now(sec) == t0 + sec);
    t.expire(t.clock_now(sec));
    CHECK(t.active_count() == 1);

    // Nor does a DENM from it, and one whose sender's clock is ahead as well isn't tracked
    t.apply(denm(8, 1, t0 + 300 * sec, 100), st(2), t0 + 300 * sec, 2 * sec, t0 + 2 * sec);
    CHECK(t.clock_now(2 * sec) == t0 + 2 * sec && t.active_count() == 1 && t.stats().future == 1);
    drain(t);

    // A good update it hears isn't over because of its clock
    auto u = denm(7, 1, t0, 100);
    u.reference_time = its_ms(t0 + 3 * sec);
    t.apply(u, st(2), t0 + 253 * sec, 3 * sec, t0 + 3 * sec);
    auto a = t.active();
    CHECK(a.size() == 1 && a[0].link.key.id == 2 && a[0].end_usec == t0 + 100 * sec && t.stats().stale == 0);

    // Nor does its packet time hold the station link: the next one heard takes it
    CHECK(a[0].last_usec == t0 + 3 * sec);
    t.apply(u, st(1), t0 + 4 * sec, 4 * sec, t0 + 4 * sec);
    a = t.active();
    CHECK(a.size() == 1 && a[0].link.key.id == 1 && a[0].last_usec == t0 + 4 * sec);

    // A short warning it hears ends on time
    t.apply(denm(9, 1, t0 + 5 * sec, 2), st(2), t0 + 55 * sec, 5 * sec, t0 + 5 * sec);
    CHECK(t.active_count() == 2);
    t.expire(t.clock_now(7 * sec));
    CHECK(t.active_count() == 1);

    // A replay's packet times are behind wall time and move it as before
    tbl r(default_max_entries);
    r.advance(t0, 0, t0 + 86400 * sec);
    r.advance(t0 + 3600 * sec, 1, t0 + 86400 * sec);
    CHECK(r.clock_now(1) == t0 + 3600 * sec);
}

// Wall time stepping back takes the ITS clock with it, and what the warnings have left stays
static void test_clock_step() {
    constexpr uint64_t hour = 3600 * sec;
    tbl t(default_max_entries);
    t.apply(denm(7, 1, t0 + hour, 100), st(1), t0 + hour, 0, t0 + hour);
    auto c = denm(6, 1, t0 + hour);
    c.termination = termination_cancel;
    t.apply(c, st(3), t0 + hour, 0, t0 + hour);
    drain(t);

    // A slew, or packets behind wall time, change nothing
    t.advance(t0 + hour + sec / 2, sec, t0 + hour + sec / 2);
    CHECK(t.clock_now(sec) == t0 + hour + sec);

    t.advance(t0 + 10 * sec, 10 * sec, t0 + 10 * sec);
    CHECK(t.clock_now(10 * sec) == t0 + 10 * sec);
    auto a = t.active();
    CHECK(a.size() == 1 && a[0].end_usec == t0 + 100 * sec && a[0].last_usec == t0);

    // New warnings are tracked again, and the old one and the termination leave on time
    t.apply(denm(8, 1, t0 + 11 * sec, 30), st(2), t0 + 11 * sec, 11 * sec, t0 + 11 * sec);
    CHECK(t.active_count() == 2 && t.size() == 3);
    t.expire(t.clock_now(60 * sec));
    CHECK(t.active_count() == 1 && t.size() == 2);
    t.expire(t.clock_now(100 * sec));
    CHECK(t.active_count() == 0);
    auto ev = drain(t);
    CHECK(ev.size() == 3 && ev[2].h.originator == 7 && ev[2].h.st == state::expired);

    // A fast replay of an old capture never does, whatever its packet times do
    tbl r(default_max_entries);
    r.advance(t0 + hour, 0, t0 + 24 * hour);
    r.advance(t0, 1, t0 + 24 * hour);
    CHECK(r.clock_now(1) == t0 + hour + 1);
}

// Stale terminations: as good as fresh ones for ending, and for being remembered
static void test_stale_termination() {
    // One with the active warning's own reference time ends it
    tbl t(default_max_entries);
    auto d = denm(7, 1, t0);
    d.reference_time = its_ms(t0 + 10 * sec);
    t.apply(d, st(1), t0 + 10 * sec, 0);
    drain(t);
    auto c = d;
    c.validity_s = 5;
    c.termination = termination_cancel;
    t.apply(c, st(1), t0 + 10 * sec, 0);
    auto ev = drain(t);
    CHECK(ev.size() == 1 && ev[0].h.st == state::cancelled && t.active_count() == 0);

    // One for a warning not heard yet is remembered
    c = denm(8, 1, t0, 5);
    c.reference_time = its_ms(t0 + 10 * sec);
    c.termination = termination_negate;
    t.apply(c, st(2), t0 + 10 * sec, 0);
    t.apply(denm(8, 1, t0), st(1), t0 + 11 * sec, 0);
    CHECK(drain(t).empty() && t.active_count() == 0 && t.stats().older == 1);

    // A newer DENM that's over moves an ended warning's reference time on
    t.apply(denm(9, 1, t0 + 11 * sec, 5), st(1), t0 + 11 * sec, 0);
    t.advance(t0 + 20 * sec, 0);
    t.expire(t.clock_now(0));
    auto o = denm(9, 1, t0 + 11 * sec, 5);
    o.reference_time = its_ms(t0 + 30 * sec);
    t.apply(o, st(1), t0 + 30 * sec, 0);
    drain(t);
    auto l = denm(9, 1, t0 + 11 * sec);
    l.reference_time = its_ms(t0 + 25 * sec);
    t.apply(l, st(1), t0 + 31 * sec, 0);
    CHECK(drain(t).empty() && t.active_count() == 0 && t.stats().older == 2);
    // But not past its own packet time: it can't pre-empt a warning raised later
    o.reference_time = its_ms(t0 + 80 * sec);
    t.apply(o, st(66), t0 + 32 * sec, 0);
    l.reference_time = its_ms(t0 + 33 * sec);
    t.apply(l, st(1), t0 + 33 * sec, 0);
    CHECK(t.active_count() == 1);
}

// A warning ended with a spoofed station comes back when another station still sends it
static void test_revoked_again() {
    tbl t(default_max_entries);
    t.apply(denm(7, 1, t0), st(66), t0, 0);
    t.apply(denm(7, 1, t0), st(1), t0 + sec, 0);
    t.end_station(key{66}, 0);
    drain(t);

    // Not from the revoked station, nor by an older DENM
    t.apply(denm(7, 1, t0), st(66), t0 + 2 * sec, 0);
    t.apply(denm(7, 1, t0 - sec), st(1), t0 + 2 * sec, 0);
    CHECK(drain(t).empty() && t.active_count() == 0 && t.stats().older == 2);

    t.apply(denm(7, 1, t0), st(1), t0 + 3 * sec, 0);
    auto ev = drain(t);
    CHECK(ev.size() == 1 && ev[0].what == change::added && ev[0].h.creator.id == 1 && t.active_count() == 1);
    t.end_station(key{66}, 0);
    CHECK(t.active_count() == 1);

    // The creator's own repetition, when a station that only repeated it was revoked
    t.apply(denm(8, 1, t0), st(1), t0 + 3 * sec, 0);
    t.apply(denm(8, 1, t0), st(66), t0 + 4 * sec, 0);
    t.end_station(key{66}, 0);
    CHECK(t.active_count() == 1);
    t.apply(denm(8, 1, t0), st(1), t0 + 5 * sec, 0);
    CHECK(t.active_count() == 2);

    // Expired and cancelled ones still need a newer DENM
    auto c = denm(8, 1, t0);
    c.termination = termination_cancel;
    t.apply(c, st(1), t0 + 6 * sec, 0);
    t.apply(denm(8, 1, t0), st(2), t0 + 7 * sec, 0);
    CHECK(t.active_count() == 1);

    // A flood of warnings that are already over doesn't push a revoked one out
    tbl f(2);
    f.apply(denm(1, 1, t0), st(66), t0, 0);
    f.apply(denm(2, 1, t0), st(2), t0, 0);
    f.end_station(key{66}, 0);
    f.advance(t0 + 40 * sec, 0);
    f.apply(denm(3, 1, t0, 30), st(3), t0, 0);
    f.apply(denm(1, 1, t0 - sec), st(1), t0 + 41 * sec, 0);
    CHECK(f.active_count() == 1 && f.stats().older == 1);
}

// No ended or changed event for a warning whose new event was dropped
static void test_unannounced() {
    tbl t(limit_max_entries);
    for (uint32_t i = 0; i < max_pending_events; i++)
        t.apply(denm(100 + i, 1, t0), st(100 + i), t0, 0);
    t.apply(denm(1, 1, t0), st(1), t0, 0);
    t.apply(denm(2, 1, t0), st(2), t0, 0);
    CHECK(t.stats().events_dropped == 2);

    auto c = denm(1, 1, t0 + sec);
    c.termination = termination_cancel;
    t.apply(c, st(1), t0 + sec, 0);
    auto ev = drain(t);
    CHECK(ev.size() == max_pending_events && ev.back().what == change::added && t.stats().events_dropped == 2);

    // A later change is the first event heard of it, so it goes out as new
    auto u = denm(2, 1, t0 + 2 * sec);
    u.cause = 9;
    t.apply(u, st(2), t0 + 2 * sec, 0);
    ev = drain(t);
    CHECK(ev.size() == 1 && ev[0].what == change::added && ev[0].h.cause == 9 && ev[0].h.revision == 0);
    u.reference_time = its_ms(t0 + 3 * sec);
    u.cause = 1;
    t.apply(u, st(2), t0 + 3 * sec, 0);
    ev = drain(t);
    CHECK(ev.size() == 1 && ev[0].what == change::changed && ev[0].h.revision == 1);
    u.reference_time = its_ms(t0 + 4 * sec);
    u.termination = termination_cancel;
    t.apply(u, st(2), t0 + 4 * sec, 0);
    ev = drain(t);
    CHECK(ev.size() == 1 && ev[0].what == change::ended);

    // A repetition is enough once there's room, and counts no further drops before that
    tbl r(limit_max_entries);
    for (uint32_t i = 0; i < max_pending_events; i++)
        r.apply(denm(100 + i, 1, t0), st(100 + i), t0, 0);
    r.apply(denm(1, 1, t0), st(1), t0, 0);
    r.apply(denm(1, 1, t0), st(1), t0 + sec, 0);
    CHECK(r.stats().events_dropped == 1);
    drain(r);
    r.apply(denm(1, 1, t0), st(1), t0 + 2 * sec, 0);
    r.apply(denm(1, 1, t0), st(1), t0 + 3 * sec, 0);
    ev = drain(r);
    CHECK(ev.size() == 1 && ev[0].what == change::added && ev[0].h.originator == 1 && r.stats().events_dropped == 1);
}

static void test_active_chunk() {
    tbl t(default_max_entries);
    std::optional<action_key> cur;
    std::vector<hazard<key>> got;
    CHECK(!t.active_chunk(cur, 3, got) && got.empty() && !cur.has_value());

    for (uint32_t i = 1; i <= 10; i++)
        t.apply(denm(i, 1, t0), st(i), t0, 0);
    auto c = denm(2, 1, t0 + sec);
    c.termination = termination_cancel;
    t.apply(c, st(2), t0 + sec, 0);

    // Ended entries count against the scan; one gone, or ended, between chunks is skipped
    CHECK(t.active_chunk(cur, 3, got) && got.size() == 2);
    c = denm(3, 1, t0 + sec);
    c.termination = termination_cancel;
    t.apply(c, st(3), t0 + sec, 0);
    t.expire(t.clock_now(0) + ended_retain_usec);
    CHECK(t.size() == 8);
    CHECK(t.active_chunk(cur, 3, got) && got.size() == 5);
    c = denm(8, 1, t0 + 2 * sec);
    c.termination = termination_cancel;
    t.apply(c, st(8), t0 + 2 * sec, 0);
    CHECK(t.active_chunk(cur, 3, got) && got.size() == 7);
    CHECK(!t.active_chunk(cur, 3, got) && got.size() == 8);

    uint32_t last = 0;
    for (const auto& h : got) {
        CHECK(h.st == state::active && h.originator > last && h.originator != 2 && h.originator != 8);
        last = h.originator;
    }
}

int main() {
    test_timing();
    test_distance();
    test_lifecycle();
    test_negation();
    test_expiry();
    test_clock();
    test_fresh();
    test_caps();
    test_revoke();
    test_events();
    test_over_update();
    test_over_flood();
    test_keep_terminations();
    test_revoke_creator();
    test_clock_ahead();
    test_clock_step();
    test_stale_termination();
    test_revoked_again();
    test_unannounced();
    test_active_chunk();

    if (failures != 0) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }

    printf("its_hazard_test: ok\n");
    return 0;
}
