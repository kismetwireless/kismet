/* Tests for the shared sequence counter detection (phy_80211_seqstream.h).
 *
 *   make test/dot11_seqstream/seqstream_test && test/dot11_seqstream/seqstream_test
 */

#include "config.h"

#include <algorithm>
#include <cstddef>
#include <cstdio>
#include <limits>
#include <map>
#include <optional>
#include <random>
#include <set>
#include <vector>

#include "phy_80211_seqstream.h"

using namespace dot11_seqstream;

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

static constexpr int64_t T0 = 1'790'000'000LL * 1'000'000;
static constexpr int64_t MS = 1000;
static constexpr int64_t TU = 1024;

static_assert(seq_diff(5, 3) == 2);
static_assert(seq_diff(3, 5) == 4094);
static_assert(seq_diff(1, 4095) == 2);
static_assert(seq_diff(0, 0) == 0);
static_assert(seq_diff(0, 4096 + 7) == 4089);
static_assert(clamp_min_bssids(0) == min_min_bssids);
static_assert(clamp_min_bssids(10) == 10);
static_assert(clamp_min_bssids(100000) == max_members);
static_assert(capture_us(0, 0) == 1'000'000);
static_assert(capture_us(std::numeric_limits<int64_t>::max(), 5'000'000) == max_capture_s * 1'000'000 + 999'999);
static_assert(capture_us(std::numeric_limits<int64_t>::min(), -1) == 1'000'000);
static_assert(abs_diff(3, 10) == 7 && abs_diff(10, 3) == 7);
static_assert(first_stream_id(0) == 1);
static_assert(first_stream_id(first_id_span - 1) == first_id_span);
static_assert(first_stream_id(first_id_span) == 1);
static_assert(first_stream_id(std::numeric_limits<uint64_t>::max()) <= first_id_span);
static_assert(max_stream_id == (1ULL << 53) - 1 && first_id_span < max_stream_id);

static uint64_t bss(unsigned int n) {
    // 02:00:00:xx:xx:xx, left aligned as mac_addr keeps it
    return (0x020000000000ULL | n) << 16;
}

static constexpr uint32_t CH6 = 2'437'000;
static constexpr uint32_t CH11 = 2'462'000;

struct frame {
    uint64_t mac;
    uint16_t seq;
    int64_t us;
    uint32_t freq = CH6;
};

struct outcome {
    unsigned int alerts = 0;
    // Distinct BSSIDs marked (alert reports and later marks)
    std::set<uint64_t> marked;
    unsigned int max_bssids = 0;
};

// The stream state is consistent: qualified counts, ring entries, owners, members unique per
// frequency
static bool consistent(const tracker& t) {
    std::set<std::pair<uint64_t, uint32_t>> seen;
    std::set<uint64_t> ids;

    for (const auto& s : t.streams()) {
        if (!s.used)
            continue;

        if (s.count < 2 || s.count > max_members)
            return false;

        if (!ids.insert(s.id).second)
            return false;

        unsigned int q = 0;
        for (unsigned int m = 0; m < s.count; m++) {
            if (s.members[m].hits >= min_member_hits)
                q++;
            if (!seen.insert({s.members[m].mac, s.freq}).second)
                return false;
        }

        if (q != s.qualified)
            return false;

        for (auto r : s.ring)
            if (r > s.count)
                return false;

        if (s.newest_owner != no_member && s.newest_owner >= s.count)
            return false;
    }

    return true;
}

static outcome feed(tracker& t, std::vector<frame> frames, bool sort = true, bool check = false) {
    outcome o;

    if (sort)
        std::stable_sort(frames.begin(), frames.end(), [](const frame& a, const frame& b) { return a.us < b.us; });

    for (size_t i = 0; i < frames.size(); i++) {
        const auto& f = frames[i];
        auto r = t.observe(f.mac, f.seq, f.us, f.freq);

        if (r) {
            if (r->alert)
                o.alerts++;
            o.max_bssids = std::max(o.max_bssids, r->bssids);
            o.marked.insert(r->macs.begin(), r->macs.end());
            t.carried(r->stream_id, r->macs, f.us);
        }

        if (check && (i % 7) == 0 && !consistent(t)) {
            fprintf(stderr, "inconsistent state after frame %zu\n", i);
            failures++;
            check = false;
        }
    }

    return o;
}

static unsigned int max_qualified(const tracker& t) {
    unsigned int q = 0;
    for (const auto& s : t.streams())
        if (s.used)
            q = std::max<unsigned int>(q, s.qualified);
    return q;
}

// One radio beaconing n BSSIDs in turn from one counter, every step_us, for rounds rounds;
// each round may use extra sequence numbers for frames not seen (probe responses)
static std::vector<frame> pool(unsigned int first, unsigned int n, unsigned int rounds, uint16_t seq0,
        int64_t start, int64_t step_us, unsigned int extra = 0) {
    std::vector<frame> out;
    uint16_t seq = seq0;
    int64_t t = start;

    for (unsigned int r = 0; r < rounds; r++) {
        for (unsigned int i = 0; i < n; i++) {
            out.push_back(frame{bss(first + i), static_cast<uint16_t>(seq & 0xfff), t});
            seq = static_cast<uint16_t>(seq + 1 + (extra != 0 && (i % 3) == 0 ? extra : 0));
            t += step_us;
        }
    }

    return out;
}

// Shuffles frames within blocks of win, as worker threads and several sources reorder them
static void shuffle_blocks(std::vector<frame>& frames, size_t win, unsigned int seed) {
    std::mt19937 rng(seed);

    for (size_t i = 0; i < frames.size(); i += win)
        std::shuffle(frames.begin() + static_cast<std::ptrdiff_t>(i),
                frames.begin() + static_cast<std::ptrdiff_t>(std::min(frames.size(), i + win)), rng);
}

static void test_pool_fires() {
    tracker t(default_min_bssids);
    auto o = feed(t, pool(0x100, 12, 6, 100, T0, 8 * MS), true, true);

    CHECK(o.alerts == 1);
    CHECK(o.max_bssids >= default_min_bssids);
    // The two members which counted after the alert are marked too
    CHECK(o.marked.size() == 12);
    CHECK(consistent(t));
}

static void test_pool_under_threshold() {
    tracker t(default_min_bssids);
    auto o = feed(t, pool(0x100, 9, 50, 100, T0, 11 * MS));

    CHECK(o.alerts == 0);
    CHECK(o.marked.empty());
    CHECK(max_qualified(t) == 9);
}

// A legitimate access point with 8 networks on one radio and one counter, beaconing every
// 100 TU staggered across the interval, answering probes in between
static void test_vap8_quiet() {
    tracker t(default_min_bssids);
    auto o = feed(t, pool(0x200, 8, 600, 4000, T0, 100 * TU / 8, 2));

    CHECK(o.alerts == 0);
    CHECK(max_qualified(t) <= 8);

    // The same with a threshold of 8 alerts: the count is all that tells them apart
    tracker t8(8);
    CHECK(feed(t8, pool(0x200, 8, 20, 4000, T0, 100 * TU / 8, 2)).alerts == 1);
}

// Idle access points whose counters sit one apart and beacon one after another in each
// interval: every frame is 1 after a neighbour's, but each AP's own frames are consecutive,
// so nothing is interleaved
static void test_staircase_quiet() {
    tracker t(3);
    std::vector<frame> frames;

    for (unsigned int k = 0; k < 600; k++)
        for (unsigned int i = 0; i < 50; i++)
            frames.push_back(frame{bss(0x300 + i), static_cast<uint16_t>((1000 + i + k) & 0xfff),
                    T0 + int64_t{k} * 100 * TU + int64_t{i} * MS});

    auto o = feed(t, frames, true, true);

    CHECK(o.alerts == 0);
    CHECK(max_qualified(t) == 0);
}

// Many independent access points on one channel, with random counters and phases; one in
// busy of their beacons comes after up to 5 frames not seen (probe responses)
static std::vector<frame> independent(unsigned int aps, unsigned int rounds, unsigned int busy, unsigned int seed) {
    std::mt19937 rng(seed);
    std::vector<frame> frames;

    for (unsigned int a = 0; a < aps; a++) {
        auto seq = static_cast<uint16_t>(rng() & 0xfff);
        int64_t ts = T0 + static_cast<int64_t>(rng() % 102'400);
        const int64_t interval = 100 * TU + static_cast<int64_t>(rng() % 200) - 100;

        for (unsigned int k = 0; k < rounds; k++) {
            frames.push_back(frame{bss(0x1000 + a), seq, ts});
            seq = static_cast<uint16_t>((seq + 1 + (rng() % busy == 0 ? rng() % 6 : 0)) & 0xfff);
            ts += interval;
        }
    }

    return frames;
}

static void test_dense_quiet() {
    tracker t(min_min_bssids);
    auto o = feed(t, independent(200, 600, 4, 12345), true, true);

    CHECK(o.alerts == 0);
    CHECK(max_qualified(t) < min_min_bssids);
    CHECK(consistent(t));

    // Every beacon after a few unseen frames: chance members score more, well under the default
    tracker busy(default_min_bssids);
    o = feed(busy, independent(200, 300, 1, 9), true, true);
    CHECK(o.alerts == 0);
    CHECK(max_qualified(busy) < default_min_bssids / 2);

    // The same, out of order
    tracker shuffled(default_min_bssids);
    auto frames = independent(200, 300, 1, 9);
    std::sort(frames.begin(), frames.end(), [](const frame& a, const frame& b) { return a.us < b.us; });
    shuffle_blocks(frames, 16, 3);
    o = feed(shuffled, frames, false, true);
    CHECK(o.alerts == 0);
    CHECK(max_qualified(shuffled) < default_min_bssids / 2);
}

static void test_wrap() {
    tracker t(default_min_bssids);
    CHECK(feed(t, pool(0x100, 12, 6, 4090, T0, 8 * MS)).alerts == 1);
}

// Two sources hear every frame, the second a little later: copies change nothing
static void test_two_sources() {
    tracker t(default_min_bssids);
    auto frames = pool(0x100, 12, 6, 100, T0, 8 * MS);
    const auto n = frames.size();

    for (size_t i = 0; i < n; i++)
        frames.push_back(frame{frames[i].mac, frames[i].seq, frames[i].us + 3 * MS});

    auto o = feed(t, frames, true, true);

    CHECK(o.alerts == 1);
    CHECK(o.marked.size() == 12);
    CHECK(max_qualified(t) == 12);
}

// Frames handled out of order: joins and hits use the frames around a number, not only the
// newest
static void test_reorder() {
    static constexpr size_t windows[] = {2, 3, 4, 8, 16, 64, 128};

    for (const size_t win : windows) {
        tracker t(default_min_bssids);
        auto frames = pool(0x100, 12, 40, 100, T0, 8 * MS);

        std::sort(frames.begin(), frames.end(), [](const frame& a, const frame& b) { return a.us < b.us; });
        shuffle_blocks(frames, win, 5);

        auto o = feed(t, frames, false, true);
        if (o.alerts != 1 || o.marked.size() != 12)
            fprintf(stderr, "reorder window %zu: %u alerts, %zu marked\n", win, o.alerts, o.marked.size());
        CHECK(o.alerts == 1);
        CHECK(o.marked.size() == 12);
    }
}

// A hopping source hears 200 ms of the channel every 1.5 s: the stream starts over on each
// visit and keeps its members
static void test_hopping() {
    tracker t(default_min_bssids);
    auto all = pool(0x100, 20, 200, 10, T0, 5 * MS);
    std::vector<frame> heard;

    for (const auto& f : all)
        if ((f.us - T0) % (1500 * MS) < 200 * MS)
            heard.push_back(f);

    auto o = feed(t, heard, true, true);
    CHECK(o.alerts == 1);
}

// A big pool over the member cap fills more than one stream; each alerts once
static void test_big_pool() {
    tracker t(default_min_bssids);
    auto o = feed(t, pool(0x100, 200, 6, 0, T0, 2 * MS), true, true);

    CHECK(o.alerts >= 1);
    CHECK(o.alerts <= (200 + max_members - 2) / (max_members - 1));
}

// Two BSSIDs numbering frames alike aren't one counter
static void test_collision() {
    tracker t(3);
    auto frames = pool(0x100, 4, 8, 100, T0, 8 * MS);
    feed(t, frames);
    CHECK(max_qualified(t) == 4);

    // A new member, joining after the newest frame, then repeating a number a member which
    // counts used: the new one, with fewer hits, is taken for the one not on the counter
    const auto& last = frames.back();
    t.observe(bss(0x900), (last.seq + 1) & 0xfff, last.us + 1 * MS, CH6);
    t.observe(bss(0x900), frames[frames.size() - 3].seq, last.us + 2 * MS, CH6);
    CHECK(max_qualified(t) == 4);

    // A member which counts repeating another's number, with as many hits: its hits reset
    frame dup{frames[frames.size() - 2].mac, last.seq, last.us + 3 * MS};
    t.observe(dup.mac, dup.seq, dup.us, CH6);
    CHECK(max_qualified(t) == 3);
    CHECK(consistent(t));
}

// The same pool heard on two channels, alternate BSSIDs on each: one radio's frames are on
// one channel, so neither half reaches the threshold
static void test_frequency_split() {
    tracker t(default_min_bssids);
    auto frames = pool(0x100, 12, 10, 100, T0, 8 * MS);

    for (auto& f : frames)
        f.freq = ((f.mac >> 16) & 1) ? CH11 : CH6;

    auto o = feed(t, frames, true, true);
    CHECK(o.alerts == 0);
    CHECK(max_qualified(t) == 6);

    static_assert(freq_key(2'437'000.0) == CH6);
    static_assert(freq_key(0.0) == 0 && freq_key(-5.0) == 0 && freq_key(1e300) == 0);
    CHECK(freq_key(std::numeric_limits<double>::quiet_NaN()) == 0);
    CHECK(freq_key(std::numeric_limits<double>::infinity()) == 0);
}

// A member whose counter is far from the stream's, while the stream runs, leaves it
static void test_member_leaves() {
    tracker t(3);
    feed(t, pool(0x100, 4, 5, 100, T0, 8 * MS));

    size_t members = 0;
    for (const auto& s : t.streams())
        if (s.used)
            members += s.count;
    CHECK(members == 4);

    t.observe(bss(0x100), 3000, T0 + MS * 20 * 8 + MS, CH6);

    members = 0;
    for (const auto& s : t.streams())
        if (s.used)
            members += s.count;
    CHECK(members == 3);
    CHECK(consistent(t));
}

// A beacon flood of random BSSIDs and numbers churns the streams but a pool still alerts
static void test_flood() {
    tracker t(default_min_bssids);
    std::mt19937 rng(777);
    auto frames = pool(0x100, 12, 30, 100, T0, 8 * MS);

    for (unsigned int i = 0; i < 30000; i++)
        frames.push_back(frame{bss(0x10000 + (rng() % 5000)), static_cast<uint16_t>(rng() & 0xfff),
                T0 + static_cast<int64_t>(rng() % (12 * 30 * 8 * MS))});

    auto o = feed(t, frames, true, true);
    CHECK(o.alerts >= 1);
    CHECK(o.marked.count(bss(0x100)) == 1);
}

// A rate limited alert is tried again no sooner than alert_retry_us later
static void test_alert_retry() {
    tracker t(default_min_bssids);
    auto frames = pool(0x100, 12, 40, 100, T0, 8 * MS);
    std::sort(frames.begin(), frames.end(), [](const frame& a, const frame& b) { return a.us < b.us; });

    int64_t first = 0;
    int64_t second = 0;
    uint64_t id = 0;

    for (const auto& f : frames) {
        auto r = t.observe(f.mac, f.seq, f.us, f.freq);

        if (!r || !r->alert)
            continue;

        if (first == 0) {
            first = f.us;
            id = r->stream_id;
            CHECK(r->macs.size() == r->bssids);
            t.alert_failed(id + 1000);
            t.alert_failed(id);
        } else if (second == 0) {
            second = f.us;
            CHECK(r->stream_id == id);
        } else {
            CHECK(false);
        }
    }

    CHECK(first != 0 && second != 0);
    CHECK(second - first >= alert_retry_us);
}

static void test_hostile_inputs() {
    tracker t(default_min_bssids);

    CHECK(!t.observe(0, 5, T0, CH6));
    // Sequence numbers above 12 bits are masked; extreme times come clamped
    t.observe(bss(1), 0xffff, capture_us(std::numeric_limits<int64_t>::max(), 0), CH6);
    t.observe(bss(2), 0x1000, capture_us(std::numeric_limits<int64_t>::min(), 0), CH6);
    t.observe(bss(3), 0, capture_us(0, 0), 0);
    t.observe(bss(4), 1, capture_us(0, 5), 0);
    t.observe(bss(5), 2, capture_us(0, 6), 0);
    CHECK(consistent(t));

    // One frame of a pool member a year ahead: the stream it moved ahead is freed at the next
    // frame, and the pool is found again
    tracker f(default_min_bssids);
    auto frames = pool(0x100, 12, 4, 100, T0, 8 * MS);
    feed(f, frames);
    f.observe(frames.back().mac, (frames.back().seq + 1) & 0xfff, T0 + 365LL * 86400 * 1'000'000, CH6);
    CHECK(feed(f, pool(0x100, 12, 8, (frames.back().seq + 2) & 0xfff, frames.back().us + 8 * MS, 8 * MS)).alerts == 1);
    CHECK(consistent(f));
}

// A pool on channel 6 from one sensor, with beacons on channel 11 from a second sensor whose
// clock is off by skew_s, from each of others access points every gap_ms from start_ms on:
// frames that far from the stream's time on another frequency neither free it nor take its
// place, which would keep the pool from alerting, or find it again and alert twice
static unsigned int skew_case(int64_t skew_s, int64_t gap_ms, unsigned int others, int64_t start_ms) {
    tracker t(default_min_bssids);
    std::vector<frame> mixed;
    int64_t next = T0 + start_ms * MS;
    uint16_t oseq = 2000;

    for (const auto& f : pool(0x100, 12, 40, 100, T0, 8 * MS)) {
        if (f.us >= next) {
            for (unsigned int o = 0; o < others; o++) {
                mixed.push_back(frame{bss(0x9000 + o), oseq, f.us + skew_s * 1'000'000 + o, CH11});
                oseq = static_cast<uint16_t>((oseq + 1) & 0xfff);
            }
            next += gap_ms * MS;
        }
        mixed.push_back(f);
    }

    return feed(t, mixed, false, true).alerts;
}

// A single frame of a pool member heard on the pool's own channel by a second sensor whose
// clock is off by skew_s, after the pool alerted: the stream starts over at it but keeps its
// other members, so it doesn't alert again
static unsigned int skew_member_case(int64_t skew_s) {
    tracker t(default_min_bssids);
    std::vector<frame> mixed;
    bool skewed = false;

    for (const auto& f : pool(0x100, 12, 120, 100, T0, 8 * MS)) {
        mixed.push_back(f);
        if (!skewed && f.us >= T0 + 3000 * MS) {
            mixed.push_back(frame{f.mac, f.seq, f.us + skew_s * 1'000'000});
            skewed = true;
        }
    }

    return feed(t, mixed, false, true).alerts;
}

static void test_skewed_sensor() {
    static constexpr int64_t skews[] = {-200, 200, 30, -30};
    static constexpr int64_t gaps[] = {50, 500, 2000};
    // Before the pool's stream forms, and after it alerted
    static constexpr int64_t starts[] = {0, 1500};

    for (const auto skew : skews) {
        for (const auto gap : gaps) {
            for (unsigned int others = 1; others <= 2; others++) {
                for (const auto start : starts) {
                    const auto a = skew_case(skew, gap, others, start);
                    if (a != 1)
                        fprintf(stderr, "skew %+lld s, %u other APs every %lld ms from %lld ms: %u alerts\n",
                                static_cast<long long>(skew), others, static_cast<long long>(gap),
                                static_cast<long long>(start), a);
                    CHECK(a == 1);
                }
            }
        }
    }

    // +90 s starts the stream over as a pause in reception does, +-200 s as a skewed frame
    static constexpr int64_t member_skews[] = {200, -200, 90, 30, -30};

    for (const auto skew : member_skews) {
        const auto a = skew_member_case(skew);
        if (a != 1)
            fprintf(stderr, "skew %+lld s, one frame of a pool member on its channel: %u alerts\n",
                    static_cast<long long>(skew), a);
        CHECK(a == 1);
    }
}

// Every report's stream id per BSSID
static std::map<uint64_t, std::set<uint64_t>> ids_by_mac(tracker& t, std::vector<frame> frames, unsigned int& alerts) {
    std::map<uint64_t, std::set<uint64_t>> ids;

    std::stable_sort(frames.begin(), frames.end(), [](const frame& a, const frame& b) { return a.us < b.us; });

    for (const auto& f : frames) {
        auto r = t.observe(f.mac, f.seq, f.us, f.freq);

        if (!r)
            continue;

        if (r->alert)
            alerts++;

        for (const auto m : r->macs)
            ids[m].insert(r->stream_id);

        t.carried(r->stream_id, r->macs, f.us);
    }

    return ids;
}

// Two pools on two channels at once: each pool's BSSIDs carry one id, the pools different ones
static void test_stream_ids() {
    constexpr uint64_t first = 1000;
    tracker t(default_min_bssids, first);
    auto frames = pool(0x100, 12, 8, 100, T0, 8 * MS);
    auto b = pool(0x400, 12, 8, 2000, T0 + 4 * MS, 8 * MS);

    for (auto& f : b)
        f.freq = CH11;

    frames.insert(frames.end(), b.begin(), b.end());

    unsigned int alerts = 0;
    auto ids = ids_by_mac(t, frames, alerts);
    std::set<uint64_t> pool_a;
    std::set<uint64_t> pool_b;

    CHECK(alerts == 2);
    CHECK(ids.size() == 24);

    for (const auto& [mac, s] : ids) {
        CHECK(s.size() == 1);
        ((((mac >> 16) & 0xffff) < 0x400) ? pool_a : pool_b).insert(s.begin(), s.end());
    }

    CHECK(pool_a.size() == 1 && pool_b.size() == 1);
    CHECK(pool_a != pool_b);

    for (const auto id : {*pool_a.begin(), *pool_b.begin()})
        CHECK(id >= first && id <= max_stream_id);
}

// A stream keeps its id when it starts over after a pause, and a member which counts later is
// reported with it
static void test_stream_id_stable() {
    tracker t(default_min_bssids);
    auto frames = pool(0x100, 12, 6, 100, T0, 8 * MS);
    // Back after 2 s, the counter run on, with a 13th BSSID
    auto later = pool(0x100, 13, 10, 100 + 12 * 6 + 200, T0 + 6 * 12 * 8 * MS + 2'000 * MS, 8 * MS);

    frames.insert(frames.end(), later.begin(), later.end());

    unsigned int alerts = 0;
    auto ids = ids_by_mac(t, frames, alerts);
    std::set<uint64_t> all;

    for (const auto& [mac, s] : ids)
        all.insert(s.begin(), s.end());

    CHECK(alerts == 1);
    CHECK(all.size() == 1);
    CHECK(ids.count(bss(0x10c)) == 1);
}

// Ids are handed out in order and never twice, wrapping to 1 only after max_stream_id
static void test_stream_id_order() {
    tracker t(min_min_bssids, max_stream_id);
    std::set<uint64_t> seen;
    std::vector<uint64_t> order;

    for (unsigned int p = 0; p < 3; p++) {
        // Pairs of BSSIDs one sequence number apart start a stream each, far apart in time
        feed(t, pool(0x100 + p * 2, 2, 2, static_cast<uint16_t>(100 + p * 1000), T0 + p * 200'000 * MS, 8 * MS));

        for (const auto& s : t.streams())
            if (s.used && seen.insert(s.id).second)
                order.push_back(s.id);
    }

    CHECK(order.size() == 3);
    CHECK(order.size() == 3 && order[0] == max_stream_id && order[1] == 1 && order[2] == 2);

    // A tracker started at 0 starts at 1
    tracker z(min_min_bssids, 0);
    feed(z, pool(0x100, 2, 2, 100, T0, 8 * MS));
    for (const auto& s : z.streams())
        if (s.used)
            CHECK(s.id == 1);
}

// The id each BSSID's device ends up with, merging reports as seq_stream_report does: the
// largest id wins, whatever the order, and the BSSIDs whose devices took the report's id are
// passed back (tracker::carried).  With known set, only those BSSIDs have devices.
static std::map<uint64_t, uint64_t> device_ids(tracker& t, std::vector<frame> frames, std::vector<uint64_t>& alert_ids,
        bool check = false, const std::set<uint64_t>* known = nullptr) {
    std::map<uint64_t, uint64_t> dev;
    size_t i = 0;

    std::stable_sort(frames.begin(), frames.end(), [](const frame& a, const frame& b) { return a.us < b.us; });

    for (const auto& f : frames) {
        auto r = t.observe(f.mac, f.seq, f.us, f.freq);

        if (check && (i++ % 7) == 0 && !consistent(t)) {
            fprintf(stderr, "inconsistent state at %lld us\n", static_cast<long long>(f.us - T0));
            failures++;
            check = false;
        }

        if (!r)
            continue;

        if (r->alert)
            alert_ids.push_back(r->stream_id);

        std::vector<uint64_t> took;

        for (const auto m : r->macs) {
            if (known != nullptr && known->count(m) == 0)
                continue;

            auto& id = dev[m];
            id = std::max(id, r->stream_id);

            if (id == r->stream_id)
                took.push_back(m);
        }

        t.carried(r->stream_id, took, f.us);
    }

    return dev;
}

static std::set<uint64_t> distinct(const std::map<uint64_t, uint64_t>& dev) {
    std::set<uint64_t> ids;
    for (const auto& [mac, id] : dev)
        ids.insert(id);
    return ids;
}

// Pairs of chance neighbours, one a second from start on, starting a stream each: more than
// max_streams of them take over every stream which ran out (stream_expire_us)
static std::vector<frame> chance_pairs(int64_t start, uint32_t freq = CH6, unsigned int first = 0x5000) {
    std::vector<frame> out;

    for (unsigned int p = 0; p < max_streams + 6; p++) {
        const auto seq = static_cast<uint16_t>((p * 50) & 0xfff);
        out.push_back(frame{bss(first + 2 * p), seq, start + p * 1000 * MS, freq});
        out.push_back(frame{bss(first + 1 + 2 * p), static_cast<uint16_t>(seq + 1), start + p * 1000 * MS + MS, freq});
    }

    return out;
}

// The pool's radio restarts its counter far from where it was: the BSSIDs leave the stream one
// by one and form a new one, which takes back the pool's id; a BSSID silent since keeps it too
static void test_relearn_jump() {
    tracker t(default_min_bssids, 5000);
    auto frames = pool(0x100, 12, 8, 100, T0, 8 * MS);
    auto later = pool(0x100, 11, 20, 2100, T0 + 12 * 8 * 8 * MS, 8 * MS);

    frames.insert(frames.end(), later.begin(), later.end());

    std::vector<uint64_t> alert_ids;
    auto dev = device_ids(t, frames, alert_ids, true);

    CHECK(alert_ids.size() == 2);
    CHECK(dev.size() == 12);
    CHECK(distinct(dev).size() == 1);
    CHECK(alert_ids.size() == 2 && alert_ids[0] == alert_ids[1]);
    CHECK(dev.count(bss(0x10b)) == 1 && dev[bss(0x10b)] == 5000);
}

// The pool's stream ran out while the source was away and another took its place; the pool
// is found again 4 minutes later and keeps its id.  Pools of twice min_bssids and more too,
// though the first report names only min_bssids of them.
static void test_relearn_evicted() {
    struct evict_case {
        unsigned int min_bssids;
        unsigned int bssids;
        unsigned int back;
    };

    for (const auto& c : {evict_case{default_min_bssids, 12, 11}, evict_case{default_min_bssids, 20, 20},
            evict_case{default_min_bssids, 24, 24}, evict_case{min_min_bssids, 12, 12},
            evict_case{min_min_bssids, 16, 16}}) {
        tracker t(c.min_bssids, 5000);
        auto frames = pool(0x100, c.bssids, 8, 100, T0, 8 * MS);
        auto pairs = chance_pairs(T0 + 130'000 * MS);
        auto later = pool(0x100, c.back, 12, 900, T0 + 240'000 * MS, 8 * MS);

        frames.insert(frames.end(), pairs.begin(), pairs.end());
        frames.insert(frames.end(), later.begin(), later.end());

        std::vector<uint64_t> alert_ids;
        auto dev = device_ids(t, frames, alert_ids, true);

        CHECK(alert_ids.size() == 2);
        CHECK(dev.size() == c.bssids);
        CHECK(distinct(dev) == std::set<uint64_t>{5000});
    }
}

// A new id instead when the pool is found again after former_keep_us, on another frequency,
// or with only a minority of the old pool's BSSIDs
static void test_relearn_fresh() {
    struct relearn_case {
        int64_t back_us;
        uint32_t freq;
        unsigned int old_bssids;
    };

    for (const auto& c : {relearn_case{former_keep_us + 60'000 * MS, CH6, 12},
            relearn_case{240'000 * MS, CH11, 12}, relearn_case{240'000 * MS, CH6, 4}}) {
        tracker t(default_min_bssids, 5000);
        auto frames = pool(0x100, 12, 8, 100, T0, 8 * MS);
        auto pairs = chance_pairs(T0 + 130'000 * MS);
        // The old pool's first old_bssids, then new ones
        auto later = pool(0x100 + 12 - c.old_bssids, 12, 12, 900, T0 + c.back_us, 8 * MS);

        for (auto& f : later)
            f.freq = c.freq;

        frames.insert(frames.end(), pairs.begin(), pairs.end());
        frames.insert(frames.end(), later.begin(), later.end());

        std::vector<uint64_t> alert_ids;
        device_ids(t, frames, alert_ids, true);

        CHECK(alert_ids.size() == 2);
        CHECK(alert_ids.size() == 2 && alert_ids[0] == 5000 && alert_ids[1] > 5000);
    }

    // A majority is enough: 8 of the old 12 and 4 new
    tracker t(default_min_bssids, 5000);
    auto frames = pool(0x100, 12, 8, 100, T0, 8 * MS);
    auto pairs = chance_pairs(T0 + 130'000 * MS);
    auto later = pool(0x104, 12, 12, 900, T0 + 240'000 * MS, 8 * MS);

    frames.insert(frames.end(), pairs.begin(), pairs.end());
    frames.insert(frames.end(), later.begin(), later.end());

    std::vector<uint64_t> alert_ids;
    device_ids(t, frames, alert_ids, true);

    CHECK(alert_ids.size() == 2 && alert_ids[0] == 5000 && alert_ids[1] == 5000);
}

// Most of a pool moves to a new counter while two of its BSSIDs keep the old stream running:
// the new stream can't take the running one's id, so no id is on two streams
static void test_relearn_running() {
    tracker t(default_min_bssids, 5000);
    auto frames = pool(0x100, 12, 8, 100, T0, 8 * MS);
    int64_t ts = T0 + 12 * 8 * 8 * MS;
    uint16_t moved = 2100;
    uint16_t stayed = 100 + 12 * 8;

    for (unsigned int r = 0; r < 20; r++) {
        for (unsigned int i = 0; i < 12; i++) {
            const bool stays = i >= 10;
            frames.push_back(frame{bss(0x100 + i), static_cast<uint16_t>((stays ? stayed++ : moved++) & 0xfff), ts});
            ts += 8 * MS;
        }
    }

    std::vector<uint64_t> alert_ids;
    device_ids(t, frames, alert_ids, true);

    unsigned int running = 0;
    for (const auto& s : t.streams())
        if (s.used && s.id == 5000)
            running++;

    CHECK(alert_ids.size() == 2);
    CHECK(running == 1);
    CHECK(alert_ids.size() == 2 && alert_ids[0] == 5000 && alert_ids[1] != 5000);
    CHECK(consistent(t));
}

// Spoofed frames can't move a pool's id to other BSSIDs: pool P (12, id 5000) runs out; an
// attacker beacons some of P's BSSIDs and pool Q's on one counter, which runs out too; the
// real Q and then the real P are heard again.  Q never gets P's id, and P keeps it.
static void test_relearn_hijack() {
    struct hijack_case {
        unsigned int spoofed_p;
        unsigned int q;
    };

    for (const auto& c : {hijack_case{12, 11}, hijack_case{6, 30}}) {
        tracker t(default_min_bssids, 5000);
        auto frames = pool(0x100, 12, 8, 100, T0, 8 * MS);
        auto add = [&frames](const std::vector<frame>& f) { frames.insert(frames.end(), f.begin(), f.end()); };

        add(chance_pairs(T0 + 130'000 * MS));

        // P's first spoofed_p, then Q's, on the attacker's counter
        std::vector<frame> spoofed;
        uint16_t seq = 1000;
        int64_t ts = T0 + 240'000 * MS;

        for (unsigned int r = 0; r < 10; r++) {
            for (unsigned int i = 0; i < c.spoofed_p + c.q; i++) {
                const auto n = i < c.spoofed_p ? 0x100 + i : 0x200 + i - c.spoofed_p;
                spoofed.push_back(frame{bss(n), static_cast<uint16_t>(seq++ & 0xfff), ts});
                ts += 8 * MS;
            }
        }

        add(spoofed);
        add(chance_pairs(T0 + 370'000 * MS, CH6, 0x6000));
        add(pool(0x200, c.q, 12, 3000, T0 + 480'000 * MS, 8 * MS));
        add(pool(0x100, 12, 12, 200, T0 + 482'000 * MS, 8 * MS));

        std::vector<uint64_t> alert_ids;
        auto dev = device_ids(t, frames, alert_ids, true);

        std::set<uint64_t> pid;
        std::set<uint64_t> qid;

        for (unsigned int i = 0; i < 12; i++)
            pid.insert(dev[bss(0x100 + i)]);
        for (unsigned int i = 0; i < c.q; i++)
            qid.insert(dev[bss(0x200 + i)]);

        CHECK(qid.count(5000) == 0);
        CHECK(pid == std::set<uint64_t>{5000});
        CHECK(qid.size() == 1);
        CHECK(consistent(t));
    }
}

// Only BSSIDs whose devices took the pool's id vote for it: pool P (12, id 5000) is reported
// while devices exist for only `known` of its BSSIDs, runs out, and is found again.  It takes
// its id back only when most of the BSSIDs in the new report carried it.
static void test_relearn_unknown_devices() {
    struct unknown_case {
        unsigned int known;
        bool kept;
    };

    for (const auto& c : {unknown_case{5, false}, unknown_case{8, true}, unknown_case{12, true}}) {
        tracker t(default_min_bssids, 5000);
        auto frames = pool(0x100, 12, 8, 100, T0, 8 * MS);
        auto pairs = chance_pairs(T0 + 130'000 * MS);
        auto later = pool(0x100, 12, 12, 900, T0 + 240'000 * MS, 8 * MS);
        std::set<uint64_t> known;

        for (unsigned int i = 0; i < c.known; i++)
            known.insert(bss(0x100 + i));

        frames.insert(frames.end(), pairs.begin(), pairs.end());
        frames.insert(frames.end(), later.begin(), later.end());

        std::vector<uint64_t> alert_ids;
        device_ids(t, frames, alert_ids, true, &known);

        CHECK(alert_ids.size() == 2);
        CHECK(alert_ids.size() == 2 && alert_ids[0] == 5000 && (alert_ids[1] == 5000) == c.kept);
        CHECK(consistent(t));
    }
}

// carried marks only the named members of the running stream with that id
static void test_carried_marks() {
    tracker t(default_min_bssids, 5000);
    std::optional<report> first;

    for (const auto& f : pool(0x100, 12, 8, 100, T0, 8 * MS)) {
        auto r = t.observe(f.mac, f.seq, f.us, f.freq);
        if (r && r->alert && !first)
            first = r;
    }

    CHECK(first.has_value());
    if (!first)
        return;

    auto marked_of = [&t](uint64_t mac) {
        for (const auto& s : t.streams())
            for (unsigned int m = 0; s.used && m < s.count; m++)
                if (s.members[m].mac == mac)
                    return s.members[m].marked;
        return false;
    };

    // Nothing is marked by the report itself, nor by another id or a BSSID not on the stream
    for (const auto m : first->macs)
        CHECK(!marked_of(m));

    t.carried(first->stream_id + 1, first->macs, T0 + 800 * MS);
    t.carried(first->stream_id, {bss(0x999)}, T0 + 800 * MS);
    t.carried(first->stream_id, {}, T0 + 800 * MS);

    for (const auto m : first->macs)
        CHECK(!marked_of(m));

    t.carried(first->stream_id, {first->macs[0], first->macs[2]}, T0 + 800 * MS);

    for (size_t i = 0; i < first->macs.size(); i++)
        CHECK(marked_of(first->macs[i]) == (i == 0 || i == 2));

    CHECK(consistent(t));
}

// Random frames from a few counters and many BSSIDs, with the state checked throughout
static void test_random_sweep() {
    for (unsigned int seed = 1; seed <= 6; seed++) {
        tracker t(min_min_bssids);
        std::mt19937 rng(seed);
        std::vector<frame> frames;
        uint16_t counters[4] = {0, 1000, 2000, 3000};
        int64_t ts = T0;

        for (unsigned int i = 0; i < 20000; i++) {
            auto& c = counters[rng() % 4];
            c = (c + 1 + rng() % 3) & 0xfff;
            ts += rng() % (20 * MS);
            if (rng() % 50 == 0)
                ts += rng() % (5000 * MS);
            frames.push_back(frame{bss(rng() % 300), rng() % 8 == 0 ? static_cast<uint16_t>(rng() & 0xfff) : c, ts});
        }

        feed(t, frames, false, true);
        CHECK(consistent(t));

        // A stream slot taken over gets an id newer than any before it, or at its first report
        // the id of an ended stream
        tracker u(min_min_bssids);
        std::vector<uint64_t> slot_ids(max_streams, 0);
        std::set<uint64_t> handed_out;
        uint64_t newest_id = 0;
        unsigned int fresh = 0;

        for (const auto& f : frames) {
            if (auto r = u.observe(f.mac, f.seq, f.us, f.freq))
                u.carried(r->stream_id, r->macs, f.us);

            for (size_t i = 0; i < max_streams; i++) {
                const auto& s = u.streams()[i];

                if (!s.used || s.id == slot_ids[i])
                    continue;

                if (!s.reported || handed_out.count(s.id) == 0) {
                    CHECK(s.id > newest_id);
                    newest_id = std::max(newest_id, s.id);
                    fresh++;
                }

                handed_out.insert(s.id);
                slot_ids[i] = s.id;
            }
        }

        CHECK(fresh > 0);
    }
}

int main() {
    test_pool_fires();
    test_pool_under_threshold();
    test_vap8_quiet();
    test_staircase_quiet();
    test_dense_quiet();
    test_wrap();
    test_two_sources();
    test_reorder();
    test_hopping();
    test_big_pool();
    test_collision();
    test_frequency_split();
    test_member_leaves();
    test_flood();
    test_alert_retry();
    test_hostile_inputs();
    test_skewed_sensor();
    test_stream_ids();
    test_stream_id_stable();
    test_stream_id_order();
    test_relearn_jump();
    test_relearn_evicted();
    test_relearn_fresh();
    test_relearn_running();
    test_relearn_hijack();
    test_relearn_unknown_devices();
    test_carried_marks();
    test_random_sweep();

    if (failures) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }

    printf("dot11_seqstream: all tests passed\n");
    return 0;
}
