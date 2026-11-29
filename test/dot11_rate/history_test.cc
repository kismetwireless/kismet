/* Tests for the per-client rate history (dot11_rate_history.cc): which frames count in which
 * direction, rate keys, minute and hour rings, open minutes, late, future and invalid capture
 * times, gaps, the modal rate, saturation, folding the open minutes into a view, and the
 * client cap token, including from several threads.  --bench times add().
 *
 *   tools/unit.sh <tree> test/dot11_rate/history_test.cc dot11_rate_history.cc --flavor ubsan
 *   tools/unit.sh <tree> test/dot11_rate/history_test.cc dot11_rate_history.cc --flavor tsan
 */

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "dot11_rate_history.h"

namespace {

int failures = 0;
int checks = 0;
std::string current_case;

#define CHECK(cond) do { \
    checks++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s [%s]\n", __FILE__, __LINE__, #cond, current_case.c_str()); \
        failures++; \
    } \
} while (0)

#define CHECK_EQ(a, b) do { \
    checks++; \
    const auto va_ = (a); \
    const auto vb_ = (b); \
    if (!(va_ == vb_)) { \
        fprintf(stderr, "FAIL %s:%d: %s == %s (%llu vs %llu) [%s]\n", __FILE__, __LINE__, #a, #b, \
                (unsigned long long) va_, (unsigned long long) vb_, current_case.c_str()); \
        failures++; \
    } \
} while (0)

using hist = dot11_rate_history;

// 2026-01-01 00:00:00, on a minute and hour boundary
constexpr int64_t t0 = 1767225600;
constexpr int64_t now0 = t0 + 86400;

const mac_addr ap_mac{"02:00:00:00:00:01"};
const mac_addr client_mac{"02:00:00:00:00:02"};
const mac_addr other_mac{"02:00:00:00:00:03"};
const mac_addr wired_mac{"02:00:00:00:00:04"};
const mac_addr group_mac{"03:00:00:00:00:fb"};
const mac_addr bcast_mac{"ff:ff:ff:ff:ff:ff"};

dot11_phy_rate ht_rate(uint8_t mcs, uint32_t kbps, uint8_t nss = 1, uint16_t bw = 20) {
    dot11_phy_rate r;
    r.mode = dot11_phy_mode::ht;
    r.mcs = mcs;
    r.nss = nss;
    r.bw_mhz = bw;
    r.rate_kbps = kbps;
    return r;
}

dot11_rate_frame data_frame(ieee_80211_disttype d, const mac_addr& src, const mac_addr& dst,
        const mac_addr& bssid, int subtype = packet_sub_data_qos_data, bool retry = false) {
    dot11_rate_frame f;
    f.distrib = d;
    f.type = packet_data;
    f.subtype = subtype;
    f.retry = retry;
    f.source = src;
    f.dest = dst;
    f.bssid = bssid;
    return f;
}

void test_direction() {
    current_case = "direction";

    using D = dot11_rate_dir;

    // Uplink: to-DS from the client, any DA including group ones
    CHECK(dot11_rate_direction(data_frame(distrib_to, client_mac, wired_mac, ap_mac), client_mac, ap_mac) == D::uplink);
    CHECK(dot11_rate_direction(data_frame(distrib_to, client_mac, bcast_mac, ap_mac), client_mac, ap_mac) == D::uplink);
    CHECK(dot11_rate_direction(data_frame(distrib_to, client_mac, group_mac, ap_mac), client_mac, ap_mac) == D::uplink);
    // The DA of an uplink frame (beyond the AP) isn't the client
    CHECK(dot11_rate_direction(data_frame(distrib_to, client_mac, wired_mac, ap_mac), wired_mac, ap_mac) == D::none);

    // Downlink: from-DS to the client; the SA beyond the AP doesn't count
    CHECK(dot11_rate_direction(data_frame(distrib_from, wired_mac, client_mac, ap_mac), client_mac, ap_mac) == D::downlink);
    CHECK(dot11_rate_direction(data_frame(distrib_from, wired_mac, client_mac, ap_mac), wired_mac, ap_mac) == D::none);
    CHECK(dot11_rate_direction(data_frame(distrib_from, other_mac, client_mac, ap_mac), other_mac, ap_mac) == D::none);
    // Group addressed downlink never names a client
    CHECK(dot11_rate_direction(data_frame(distrib_from, wired_mac, bcast_mac, ap_mac), bcast_mac, ap_mac) == D::none);
    CHECK(dot11_rate_direction(data_frame(distrib_from, wired_mac, group_mac, ap_mac), group_mac, ap_mac) == D::none);

    // Every data subtype with a body counts; null and CF-only ones don't
    for (int st : {packet_sub_data, packet_sub_data_cf_ack, packet_sub_data_cf_poll, packet_sub_data_cf_ack_poll,
            packet_sub_data_qos_data, packet_sub_data_qos_data_cf_ack, packet_sub_data_qos_data_cf_poll,
            packet_sub_data_qos_data_cf_ack_poll}) {
        current_case = "direction subtype " + std::to_string(st);
        CHECK(dot11_rate_direction(data_frame(distrib_to, client_mac, wired_mac, ap_mac, st), client_mac, ap_mac) == D::uplink);
    }

    for (int st : std::initializer_list<int>{packet_sub_data_null, packet_sub_cf_ack, packet_sub_cf_ack_poll,
            packet_sub_data_qos_null, packet_sub_data_qos_cf_poll_nod, packet_sub_data_qos_cf_ack_poll, 7, 13, -1}) {
        current_case = "direction no body " + std::to_string(st);
        CHECK(dot11_rate_direction(data_frame(distrib_to, client_mac, wired_mac, ap_mac, st), client_mac, ap_mac) == D::none);
        CHECK(dot11_rate_direction(data_frame(distrib_from, wired_mac, client_mac, ap_mac, st), client_mac, ap_mac) == D::none);
    }

    current_case = "direction other";

    // Retries
    CHECK(dot11_rate_direction(data_frame(distrib_to, client_mac, wired_mac, ap_mac, packet_sub_data, true),
                client_mac, ap_mac) == D::none);
    CHECK(dot11_rate_direction(data_frame(distrib_from, wired_mac, client_mac, ap_mac, packet_sub_data, true),
                client_mac, ap_mac) == D::none);

    // Management and control
    for (int type : {packet_management, packet_phy, packet_extension, packet_unknown}) {
        auto f = data_frame(distrib_to, client_mac, wired_mac, ap_mac);
        f.type = type;
        CHECK(dot11_rate_direction(f, client_mac, ap_mac) == D::none);
    }

    // WDS, ad-hoc and unknown distribution
    for (auto d : {distrib_inter, distrib_adhoc, distrib_unknown}) {
        CHECK(dot11_rate_direction(data_frame(d, client_mac, other_mac, ap_mac), client_mac, ap_mac) == D::none);
        CHECK(dot11_rate_direction(data_frame(d, other_mac, client_mac, ap_mac), client_mac, ap_mac) == D::none);
    }

    // Paired with a device that isn't the frame's BSSID (WDS transmitters)
    CHECK(dot11_rate_direction(data_frame(distrib_to, client_mac, wired_mac, ap_mac), client_mac, other_mac) == D::none);
    CHECK(dot11_rate_direction(data_frame(distrib_from, wired_mac, client_mac, ap_mac), client_mac, other_mac) == D::none);

    // The AP itself as the client
    CHECK(dot11_rate_direction(data_frame(distrib_to, ap_mac, wired_mac, ap_mac), ap_mac, ap_mac) == D::none);
    CHECK(dot11_rate_direction(data_frame(distrib_from, wired_mac, ap_mac, ap_mac), ap_mac, ap_mac) == D::none);

    // A group source can't be a client
    CHECK(dot11_rate_direction(data_frame(distrib_to, group_mac, wired_mac, ap_mac), group_mac, ap_mac) == D::none);
}

// Each frame counts once over every client the classifier pairs with the BSSID (source, dest)
// and with a WDS transmitter
void test_exactly_once() {
    current_case = "exactly once";

    struct frame_case {
        dot11_rate_frame f;
        mac_addr transmitter;
        int expected;
    };

    const std::vector<frame_case> cases = {
        {data_frame(distrib_to, client_mac, wired_mac, ap_mac), {}, 1},
        {data_frame(distrib_to, client_mac, bcast_mac, ap_mac), {}, 1},
        {data_frame(distrib_from, wired_mac, client_mac, ap_mac), {}, 1},
        {data_frame(distrib_from, other_mac, client_mac, ap_mac), {}, 1},
        {data_frame(distrib_from, wired_mac, bcast_mac, ap_mac), {}, 0},
        {data_frame(distrib_inter, client_mac, other_mac, ap_mac), wired_mac, 0},
        {data_frame(distrib_adhoc, client_mac, other_mac, ap_mac), {}, 0},
    };

    for (const auto& c : cases) {
        int n = 0;

        for (const auto& m : {c.f.source, c.f.dest}) {
            if (dot11_rate_direction(c.f, m, c.f.bssid) != dot11_rate_dir::none)
                n++;
            if (c.transmitter.longmac != 0 && dot11_rate_direction(c.f, m, c.transmitter) != dot11_rate_dir::none)
                n++;
        }

        CHECK_EQ(n, c.expected);
    }
}

void test_keys() {
    current_case = "keys";

    CHECK_EQ(dot11_rate_key(dot11_phy_rate{}), 0U);
    CHECK(dot11_rate_key(dot11_phy_rate{}) < (1U << 25));

    // Every mode, width, GI, RU, NSS 0-16 and MCS 0-15 round trips
    for (auto mode : {dot11_phy_mode::legacy, dot11_phy_mode::ht, dot11_phy_mode::vht, dot11_phy_mode::he,
            dot11_phy_mode::eht, dot11_phy_mode::s1g}) {
        for (uint16_t bw : {0, 1, 2, 4, 8, 16, 20, 40, 80, 160, 320}) {
            for (uint8_t gi = 0; gi <= 3; gi++) {
                for (uint8_t ru = 0; ru <= static_cast<uint8_t>(dot11_ru::mru3x996_484); ru++) {
                    for (uint8_t nss : {0, 1, 2, 8, 15, 16}) {
                        for (uint8_t mcs : {0, 7, 13, 15}) {
                            dot11_phy_rate r;
                            r.mode = mode;
                            r.mcs = mcs;
                            r.nss = nss;
                            r.bw_mhz = bw;
                            r.gi_code = static_cast<dot11_gi>(gi);
                            r.ru_code = static_cast<dot11_ru>(ru);
                            r.flags = dot11_phy_flag::stbc | dot11_phy_flag::ldpc;
                            r.rate_kbps = 1234;

                            const auto k = dot11_rate_key(r);
                            const auto u = dot11_rate_unkey(k);

                            CHECK(k != 0);
                            CHECK(k < (1U << 25));
                            CHECK(u.mode == mode);
                            CHECK_EQ(u.mcs, mcs);
                            CHECK_EQ(u.nss, nss);
                            CHECK_EQ(u.bw_mhz, bw);
                            CHECK(u.gi_code == r.gi_code);
                            CHECK(u.ru_code == r.ru_code);
                            // Only the HT MCS 32 and DCM flags are kept
                            CHECK_EQ(u.flags, 0);
                            CHECK_EQ(u.rate_kbps, 0U);
                        }
                    }
                }
            }
        }
    }

    dot11_phy_rate f = ht_rate(0, 6000, 1, 40);
    f.flags = dot11_phy_flag::ht_mcs32 | dot11_phy_flag::dcm | dot11_phy_flag::mu;
    CHECK_EQ(dot11_rate_unkey(dot11_rate_key(f)).flags, dot11_phy_flag::ht_mcs32 | dot11_phy_flag::dcm);
    CHECK(dot11_rate_key(f) != dot11_rate_key(ht_rate(0, 6000, 1, 40)));

    // Widths with no code are unknown
    CHECK_EQ(dot11_rate_unkey(dot11_rate_key(ht_rate(0, 6000, 1, 30))).bw_mhz, 0);

    // Modes out of range have no key, RUs out of range are the full channel
    for (uint8_t m : {7, 8, 0x80, 0xff}) {
        auto r = ht_rate(1, 13000);
        r.mode = static_cast<dot11_phy_mode>(m);
        CHECK_EQ(dot11_rate_key(r), 0U);
    }
    for (uint8_t ru : {17, 31, 32, 0xff}) {
        auto r = ht_rate(1, 13000);
        r.ru_code = static_cast<dot11_ru>(ru);
        CHECK(dot11_rate_unkey(dot11_rate_key(r)).ru_code == dot11_ru::full);
        CHECK_EQ(dot11_rate_key(dot11_rate_unkey(dot11_rate_key(r))), dot11_rate_key(r));
    }

    // Mode bits past S1G and unused width codes decode to nothing
    CHECK(dot11_rate_unkey(7).mode == dot11_phy_mode::none);
    CHECK_EQ(dot11_rate_unkey(1U | (15U << 12)).bw_mhz, 0);
    CHECK(dot11_rate_unkey(1U | (31U << 18)).ru_code == dot11_ru::full);
}

void test_allocates() {
    current_case = "allocates";

    CHECK(!dot11_rate_allocates(dot11_phy_rate{}));
    CHECK(!dot11_rate_allocates(dot11_rate_legacy(108)));
    CHECK(!dot11_rate_allocates(ht_rate(0, 0)));
    CHECK(dot11_rate_allocates(ht_rate(0, 6500)));

    for (auto mode : {dot11_phy_mode::vht, dot11_phy_mode::he, dot11_phy_mode::eht, dot11_phy_mode::s1g}) {
        auto r = ht_rate(3, 1000);
        r.mode = mode;
        CHECK(dot11_rate_allocates(r));
        r.rate_kbps = 0;
        CHECK(!dot11_rate_allocates(r));
    }
}

void test_basic_minute() {
    current_case = "basic minute";

    hist h;

    auto v = h.view();
    CHECK_EQ(v.minute_start, 0U);
    CHECK_EQ(v.hour_start, 0U);
    CHECK_EQ(v.minutes[59].frames, 0U);

    CHECK(h.add(ht_rate(7, 65000), t0 + 5, now0) == dot11_rate_added::newest);
    CHECK(h.add(ht_rate(7, 65000), t0 + 10, now0) == dot11_rate_added::newest);
    CHECK(h.add(ht_rate(3, 26000), t0 + 7, now0) == dot11_rate_added::counted);

    v = h.view();
    CHECK_EQ(v.minute_start, static_cast<uint64_t>(t0) - 59 * 60);
    CHECK_EQ(v.hour_start, static_cast<uint64_t>(t0) - 23 * 3600);
    CHECK_EQ(v.minutes[59].frames, 3U);
    CHECK_EQ(v.minutes[59].mean_kbps, (65000U * 2 + 26000) / 3);
    CHECK_EQ(v.minutes[59].max_kbps, 65000U);
    CHECK_EQ(v.minutes[59].modal, dot11_rate_key(ht_rate(7, 0)));
    CHECK_EQ(v.minutes[58].frames, 0U);

    CHECK_EQ(v.hours[23].frames, 3U);
    CHECK_EQ(v.hours[23].max_kbps, 65000U);
    CHECK_EQ(v.hours[23].modal, dot11_rate_key(ht_rate(7, 0)));
    CHECK_EQ(v.hours[22].frames, 0U);

    CHECK_EQ(h.get_last_time(), static_cast<uint64_t>(t0 + 10));
}

void test_roll_and_open_minutes() {
    current_case = "roll";

    hist h;

    h.add(ht_rate(1, 13000), t0, now0);
    h.add(ht_rate(2, 19500), t0 + 60, now0);
    h.add(ht_rate(3, 26000), t0 + 120, now0);

    auto v = h.view();
    CHECK_EQ(v.minute_start, static_cast<uint64_t>(t0) + 120 - 59 * 60);
    CHECK_EQ(v.minutes[57].max_kbps, 13000U);
    CHECK_EQ(v.minutes[58].max_kbps, 19500U);
    CHECK_EQ(v.minutes[59].max_kbps, 26000U);
    CHECK_EQ(v.hours[23].frames, 3U);
    CHECK_EQ(v.hours[23].max_kbps, 26000U);

    // A frame for the previous minute still counts there; one for the minute before is late
    current_case = "open minutes";
    CHECK(h.add(ht_rate(4, 39000), t0 + 61, now0) == dot11_rate_added::counted);
    CHECK(h.add(ht_rate(4, 39000), t0 + 59, now0) == dot11_rate_added::late);
    CHECK_EQ(h.get_late(), 1U);

    v = h.view();
    CHECK_EQ(v.minutes[58].frames, 2U);
    CHECK_EQ(v.minutes[58].max_kbps, 39000U);
    CHECK_EQ(v.minutes[57].frames, 1U);
    CHECK_EQ(v.hours[23].frames, 4U);

    // The last time is the newest counted, not the last added
    CHECK_EQ(h.get_last_time(), static_cast<uint64_t>(t0 + 120));
}

void test_fold_equals_closed() {
    current_case = "fold";

    hist h;

    for (int i = 0; i < 50; i++)
        h.add(ht_rate(static_cast<uint8_t>(i % 3), 6500U * (1 + i % 3)), t0 + 3600 + i, now0);

    const auto open = h.view();

    // Closing the minute for real (two minutes later) gives the same buckets
    h.add(ht_rate(7, 65000), t0 + 3600 + 180, now0);
    const auto closed = h.view();

    const auto& a = open.minutes[59];
    const auto& b = closed.minutes[56];

    CHECK_EQ(a.frames, b.frames);
    CHECK_EQ(a.mean_kbps, b.mean_kbps);
    CHECK_EQ(a.max_kbps, b.max_kbps);
    CHECK_EQ(a.modal, b.modal);
    CHECK_EQ(open.minutes[59].frames, 50U);
    CHECK_EQ(closed.minutes[58].frames, 0U);
    CHECK_EQ(closed.minutes[57].frames, 0U);

    CHECK_EQ(open.hours[23].frames, 50U);
    CHECK_EQ(closed.hours[23].frames, 51U);
    CHECK_EQ(closed.hours[23].max_kbps, 65000U);

    // view() doesn't change the history
    const auto again = h.view();
    CHECK(memcmp(&again, &closed, sizeof(again)) == 0);
}

void test_gaps_and_hours() {
    current_case = "gap";

    hist h;

    h.add(ht_rate(1, 13000), t0, now0);
    h.add(ht_rate(2, 19500), t0 + 30 * 60, now0);
    // More than an hour later: the minute ring holds only the new frame
    h.add(ht_rate(5, 52000), t0 + 1000 * 60, now0);

    auto v = h.view();
    unsigned int total = 0;
    for (const auto& b : v.minutes)
        total += b.frames;
    CHECK_EQ(total, 1U);
    CHECK_EQ(v.minutes[59].max_kbps, 52000U);

    // Hours: t0's hour (2 frames) is 16 hours before the newest
    const uint64_t newest_hour = static_cast<uint64_t>(t0 + 1000 * 60) / 3600;
    const uint64_t first_hour = static_cast<uint64_t>(t0) / 3600;
    CHECK_EQ(v.hour_start, (newest_hour - 23) * 3600);
    CHECK_EQ(v.hours[23 - (newest_hour - first_hour)].frames, 2U);
    CHECK_EQ(v.hours[23].frames, 1U);

    // A day and more later: everything before is gone
    current_case = "gap day";
    h.add(ht_rate(6, 58500), t0 + 3 * 86400, now0 + 3 * 86400);
    v = h.view();
    total = 0;
    for (const auto& b : v.hours)
        total += b.frames;
    CHECK_EQ(total, 1U);
    total = 0;
    for (const auto& b : v.minutes)
        total += b.frames;
    CHECK_EQ(total, 1U);

    // Every minute of two hours, one frame each
    current_case = "hours";
    hist h2;
    for (int m = 0; m < 120; m++)
        h2.add(ht_rate(m < 60 ? 1 : 2, m < 60 ? 13000 : 19500), t0 + m * 60 + 1, now0);

    v = h2.view();
    CHECK_EQ(v.hours[22].frames, 60U);
    CHECK_EQ(v.hours[22].mean_kbps, 13000U);
    CHECK_EQ(v.hours[23].frames, 60U);
    CHECK_EQ(v.hours[23].modal, dot11_rate_key(ht_rate(2, 0)));
    for (const auto& b : v.minutes) {
        CHECK_EQ(b.frames, 1U);
        CHECK_EQ(b.max_kbps, 19500U);
    }
}

void test_times() {
    current_case = "times";

    hist h;

    // At or before 2000-01-01, negative, and the extremes
    for (int64_t ts : {int64_t{0}, int64_t{-1}, std::numeric_limits<int64_t>::min(), hist::min_valid_ts,
            hist::min_valid_ts - 1}) {
        CHECK(h.add(ht_rate(1, 13000), ts, now0) == dot11_rate_added::invalid);
    }
    CHECK_EQ(h.get_invalid(), 5U);
    CHECK_EQ(h.view().minute_start, 0U);

    // Past wall time by more than the slack
    CHECK(h.add(ht_rate(1, 13000), now0 + 301, now0) == dot11_rate_added::future);
    CHECK(h.add(ht_rate(1, 13000), std::numeric_limits<int64_t>::max(), now0) == dot11_rate_added::future);
    CHECK_EQ(h.get_future(), 2U);
    CHECK(h.add(ht_rate(1, 13000), now0 + 300, now0) == dot11_rate_added::newest);

    // Just after the floor is valid; with no valid wall time nothing is in the future
    hist h2;
    CHECK(h2.add(ht_rate(1, 13000), hist::min_valid_ts + 1, 0) == dot11_rate_added::newest);
    CHECK(h2.add(ht_rate(1, 13000), hist::min_valid_ts + 1, hist::min_valid_ts) == dot11_rate_added::newest);

    hist h3;
    CHECK(h3.add(ht_rate(1, 13000), std::numeric_limits<int64_t>::max(), 0) == dot11_rate_added::newest);
    const auto v = h3.view();
    const uint64_t m = static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) / 60;
    CHECK_EQ(v.minute_start, (m - 59) * 60);
    CHECK_EQ(v.minutes[59].frames, 1U);
    CHECK_EQ(v.hours[23].frames, 1U);
    // The history never goes back to an older time
    CHECK(h3.add(ht_rate(1, 13000), t0, 0) == dot11_rate_added::late);

    // A late sensor's frames are dropped, a valid one's still recorded after
    hist h4;
    h4.add(ht_rate(1, 13000), t0 + 600, now0);
    for (int i = 0; i < 10; i++)
        CHECK(h4.add(ht_rate(1, 13000), t0 + i, now0) == dot11_rate_added::late);
    CHECK(h4.add(ht_rate(1, 13000), t0 + 601, now0) == dot11_rate_added::newest);
    CHECK_EQ(h4.get_late(), 10U);
    CHECK_EQ(h4.view().minutes[59].frames, 2U);
}

void test_unrated_and_legacy() {
    current_case = "unrated";

    hist h;

    CHECK(h.add(ht_rate(0, 0), t0, now0) == dot11_rate_added::unrated);
    CHECK(h.add(dot11_phy_rate{}, t0, now0) == dot11_rate_added::unrated);
    // A rate with no mode never comes from the decoders; it isn't counted either
    auto nomode = ht_rate(1, 13000);
    nomode.mode = dot11_phy_mode::none;
    CHECK(h.add(nomode, t0, now0) == dot11_rate_added::unrated);
    nomode.mode = static_cast<dot11_phy_mode>(9);
    CHECK(h.add(nomode, t0, now0) == dot11_rate_added::unrated);
    CHECK_EQ(h.get_unrated(), 4U);
    CHECK_EQ(h.view().minute_start, 0U);
    CHECK_EQ(h.get_last_time(), 0U);

    // A known MCS 0 is counted as MCS 0; an unknown one never is
    h.add(ht_rate(0, 6500), t0, now0);
    h.add(ht_rate(0, 0), t0, now0);
    auto v = h.view();
    CHECK_EQ(v.minutes[59].frames, 1U);
    CHECK_EQ(h.get_unrated(), 5U);

    current_case = "legacy";
    // Legacy frames after the history exists are kept as legacy, MCS 0
    for (int i = 0; i < 5; i++)
        h.add(dot11_rate_legacy(108), t0 + 1, now0);

    v = h.view();
    CHECK_EQ(v.minutes[59].frames, 6U);
    CHECK_EQ(v.minutes[59].max_kbps, 54000U);
    const auto u = dot11_rate_unkey(v.minutes[59].modal);
    CHECK(u.mode == dot11_phy_mode::legacy);
    CHECK_EQ(u.mcs, 0);

    // Rates over the cap are clamped
    h.add(ht_rate(7, std::numeric_limits<uint32_t>::max()), t0 + 2, now0);
    CHECK_EQ(h.view().minutes[59].max_kbps, max_phy_rate_kbps);
}

void test_modal() {
    current_case = "modal";

    hist::modal_table t;
    CHECK_EQ(t.top(), 0U);

    // Ten keys, one far more common: it survives the decrements
    for (int round = 0; round < 100; round++) {
        for (uint32_t k = 1; k <= 10; k++)
            t.add(k, 1);
        t.add(42, 1);
        t.add(42, 1);
    }
    CHECK_EQ(t.top(), 42U);

    // Misra-Gries: any key over 1/9 of the weight is in the table
    hist::modal_table t2;
    uint64_t total = 0;
    for (int i = 0; i < 9000; i++) {
        const uint32_t k = (i % 8 == 0) ? 7 : static_cast<uint32_t>(100 + i);
        t2.add(k, 1);
        total++;
    }
    bool found = false;
    for (const auto& e : t2.e)
        if (e.key == 7 && e.count > 0)
            found = true;
    CHECK(found);
    CHECK_EQ(t2.top(), 7U);
    CHECK(total == 9000);

    // Weighted adds
    hist::modal_table t3;
    for (uint32_t k = 1; k <= 8; k++)
        t3.add(k, 10);
    t3.add(99, 25);
    CHECK_EQ(t3.top(), 99U);
    t3.add(5, std::numeric_limits<uint64_t>::max());
    CHECK_EQ(t3.top(), 5U);
    t3.add(5, std::numeric_limits<uint64_t>::max());
    CHECK_EQ(t3.top(), 5U);

    // All cancelled: the bucket falls back to the last key
    current_case = "modal fallback";
    hist h;
    for (uint8_t m = 0; m < 9; m++) {
        auto r = ht_rate(m % 8, 6500U + m, static_cast<uint8_t>(1 + m / 8));
        h.add(r, t0, now0);
    }
    const auto v = h.view();
    CHECK(v.minutes[59].modal != 0);

    // The hour counts every minute's rates, not each minute's most common one: minute 1 is
    // split 34/33/33 with MCS 7 on top, minute 2 is 60 frames of MCS 5
    current_case = "modal hour exact";
    for (bool open : {false, true}) {
        hist h2;
        for (int i = 0; i < 100; i++) {
            const uint8_t mcs = i < 34 ? 7 : (i < 67 ? 6 : 4);
            h2.add(ht_rate(mcs, 6500U * mcs), t0 + 1, now0);
        }
        for (int i = 0; i < 60; i++)
            h2.add(ht_rate(5, 32500), t0 + 61, now0);
        // Both minutes closed into the hour, or both still open and folded by view()
        if (!open)
            h2.add(ht_rate(5, 32500), t0 + 4 * 60, now0);
        const auto v2 = h2.view();
        CHECK_EQ(v2.hours[23].modal, dot11_rate_key(ht_rate(5, 0)));
        CHECK_EQ(v2.hours[23].frames, open ? 160U : 161U);
    }

    // Two minutes in different hours stay separate
    hist h3;
    for (int i = 0; i < 10; i++)
        h3.add(ht_rate(3, 26000), t0 + 59 * 60 + 1, now0);
    for (int i = 0; i < 5; i++)
        h3.add(ht_rate(2, 19500), t0 + 60 * 60 + 1, now0);
    const auto v3 = h3.view();
    CHECK_EQ(v3.hours[22].modal, dot11_rate_key(ht_rate(3, 0)));
    CHECK_EQ(v3.hours[23].modal, dot11_rate_key(ht_rate(2, 0)));
}

// The key helpers and time checks are constexpr
static_assert(dot11_rate_unkey(dot11_rate_key(dot11_phy_rate{dot11_phy_mode::vht, 9, 4,
                dot11_gi::gi_0_4, 160, dot11_ru::full, 0, 1})).bw_mhz == 160);
static_assert(dot11_rate_key_bits::bw_code(320) == 10 && dot11_rate_key_bits::bw_code(30) == 0);
static_assert(hist::time_ok(t0, now0) && !hist::time_ok(hist::min_valid_ts, now0) &&
        !hist::time_ok(now0 + 301, now0) && hist::time_ok(now0 + 301, 0));

void test_saturation() {
    current_case = "saturation";

    hist::accum a;
    a.frames = std::numeric_limits<uint64_t>::max() - 1;
    a.sum_kbps = std::numeric_limits<uint64_t>::max() - 10;
    a.max_kbps = 1000;
    a.add_frame(5000, 1);
    a.add_frame(5000, 1);
    CHECK_EQ(a.frames, std::numeric_limits<uint64_t>::max());
    CHECK_EQ(a.sum_kbps, std::numeric_limits<uint64_t>::max());

    auto b = a.bucket();
    CHECK_EQ(b.frames, std::numeric_limits<uint32_t>::max());
    CHECK(b.mean_kbps <= b.max_kbps);
    CHECK_EQ(b.max_kbps, 5000U);

    hist::accum c;
    c.frames = 1ULL << 40;
    c.sum_kbps = (1ULL << 40) * 7;
    c.max_kbps = 9;
    b = c.bucket();
    CHECK_EQ(b.frames, std::numeric_limits<uint32_t>::max());
    CHECK_EQ(b.mean_kbps, 7U);

    hist::accum hr;
    hr.merge(a);
    hr.merge(a);
    CHECK_EQ(hr.frames, std::numeric_limits<uint64_t>::max());
    CHECK(hr.bucket().mean_kbps <= hr.bucket().max_kbps);

    // Merging an empty minute changes nothing
    hist::accum e;
    hr.merge(e);
    CHECK_EQ(hr.max_kbps, 5000U);
}

void test_cap_token() {
    current_case = "cap token";

    std::atomic<size_t> counter{0};

    {
        std::vector<dot11_rate_cap_token> held;

        for (int i = 0; i < 5; i++) {
            auto t = dot11_rate_cap_token::acquire(counter, 5);
            CHECK(t.has_value());
            if (t)
                held.push_back(std::move(*t));
        }

        CHECK_EQ(counter.load(), 5U);
        CHECK(!dot11_rate_cap_token::acquire(counter, 5).has_value());
        CHECK_EQ(counter.load(), 5U);

        // Moves keep one count
        auto moved = std::move(held.back());
        held.pop_back();
        CHECK_EQ(counter.load(), 5U);

        auto t2 = dot11_rate_cap_token::acquire(counter, 6);
        CHECK(t2.has_value());
        CHECK_EQ(counter.load(), 6U);
        // Move assignment releases the target's own count
        moved = std::move(*t2);
        CHECK_EQ(counter.load(), 5U);

        dot11_rate_state st{std::move(moved)};
        CHECK_EQ(counter.load(), 5U);
        held.clear();
        CHECK_EQ(counter.load(), 1U);
    }

    CHECK_EQ(counter.load(), 0U);

    // A cap of 0 refuses everything
    CHECK(!dot11_rate_cap_token::acquire(counter, 0).has_value());
    CHECK_EQ(counter.load(), 0U);

    // Copies of a history carry no count
    {
        auto t = dot11_rate_cap_token::acquire(counter, 1);
        CHECK(t.has_value());
        if (t) {
            dot11_rate_state st{std::move(*t)};
            st.uplink.add(ht_rate(1, 13000), t0, now0);
            auto copy = st.uplink;
            CHECK_EQ(copy.view().minutes[59].frames, 1U);
        }
    }
    CHECK_EQ(counter.load(), 0U);

    CHECK_EQ(dot11_rate_clients().load(), 0U);
}

void test_cap_threads() {
    current_case = "cap threads";

    constexpr size_t cap = 100;
    constexpr int threads = 8;
    constexpr int rounds = 2000;

    std::atomic<size_t> counter{0};
    std::atomic<size_t> peak{0};
    std::atomic<bool> over{false};

    std::vector<std::thread> tv;

    for (int i = 0; i < threads; i++) {
        tv.emplace_back([&]() {
            std::vector<dot11_rate_cap_token> held;

            for (int r = 0; r < rounds; r++) {
                auto t = dot11_rate_cap_token::acquire(counter, cap);

                const auto n = counter.load(std::memory_order_relaxed);
                if (n > cap)
                    over = true;

                auto p = peak.load();
                while (n > p && !peak.compare_exchange_weak(p, n))
                    ;

                if (t)
                    held.push_back(std::move(*t));

                if (held.size() > 20 || (r % 7) == 0)
                    held.clear();
            }
        });
    }

    for (auto& t : tv)
        t.join();

    CHECK(!over.load());
    CHECK(peak.load() <= cap);
    CHECK_EQ(counter.load(), 0U);
}

void bench() {
    using clock = std::chrono::steady_clock;

    constexpr int n = 20'000'000;

    for (int worst = 0; worst < 2; worst++) {
        hist h;
        const auto start = clock::now();

        for (int i = 0; i < n; i++) {
            auto r = ht_rate(worst ? static_cast<uint8_t>(i % 8) : 7, 65000,
                    worst ? static_cast<uint8_t>(1 + (i / 8) % 4) : 1,
                    worst ? static_cast<uint16_t>(20 << ((i / 32) % 3)) : 20);
            h.add(r, t0 + i / 2000, now0 + n);
        }

        const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(clock::now() - start).count();
        printf("bench %s: %.2f ns per add (%d adds, 2000 per second)\n",
                worst ? "new rate tuple every frame" : "one rate", static_cast<double>(ns) / n, n);

        if (h.view().minutes[59].frames == 0)
            printf("bench: empty\n");
    }

    hist h;
    for (int i = 0; i < 1000; i++)
        h.add(ht_rate(static_cast<uint8_t>(i % 8), 65000), t0 + i * 37, now0 + 86400);

    constexpr int views = 200'000;
    uint64_t sink = 0;
    const auto start = clock::now();
    for (int i = 0; i < views; i++)
        sink += h.view().minutes[59].frames;
    const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(clock::now() - start).count();
    printf("bench view: %.1f ns per view (%llu)\n", static_cast<double>(ns) / views, (unsigned long long) sink);
}

}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--bench") == 0) {
        bench();
        return 0;
    }

    test_direction();
    test_exactly_once();
    test_keys();
    test_allocates();
    test_basic_minute();
    test_roll_and_open_minutes();
    test_fold_equals_closed();
    test_gaps_and_hours();
    test_times();
    test_unrated_and_legacy();
    test_modal();
    test_saturation();
    test_cap_token();
    test_cap_threads();

    printf("%d checks, %d failures\n", checks, failures);

    return failures == 0 ? 0 : 1;
}
