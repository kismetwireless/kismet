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

using tbl = table<key>;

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

    // Both full: new and ended events are dropped; draining makes room again, into a reused buffer
    tbl e(limit_max_entries);
    for (uint32_t i = 0; i < max_pending_events; i++)
        e.apply(denm(i, 0, t0), st(i), t0, 0);
    for (uint32_t i = 0; i < max_pending_ended; i++) {
        auto x = denm(i, 0, t0 + sec);
        x.termination = termination_cancel;
        e.apply(x, st(i), t0 + sec, 0);
    }
    e.apply(denm(5000, 0, t0 + sec), st(5000), t0 + sec, 0);
    CHECK(e.stats().events_dropped == 1);
    auto y = denm(5000, 0, t0 + 2 * sec);
    y.termination = termination_cancel;
    e.apply(y, st(5000), t0 + 2 * sec, 0);
    std::vector<event<key>> buf;
    e.take_events(buf);
    CHECK(e.stats().events_dropped == 2 && buf.size() == max_pending_events + max_pending_ended);
    e.apply(denm(5001, 0, t0 + 2 * sec), st(5001), t0 + 2 * sec, 0);
    const auto cap = buf.capacity();
    e.take_events(buf);
    CHECK(buf.size() == 1 && buf[0].what == change::added && buf[0].h.originator == 5001);
    e.take_events(buf);
    CHECK(buf.empty() && buf.capacity() == cap);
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

    if (failures != 0) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }

    printf("its_hazard_test: ok\n");
    return 0;
}
