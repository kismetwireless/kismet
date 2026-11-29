/* Tests for the per-client rate history (dot11_rate_history.cc): which frames count in which
 * direction, rate keys, minute and hour rings, open minutes, frames out of order, late,
 * future and invalid capture times, gaps, the modal rate, saturation, folding the open minutes
 * into a view, and the client cap token, including from several threads; the cap's reclaim:
 * client activity, the holder list's victim order and bound, and the cap, evict and
 * reacquire cycle.  --bench times add().
 *
 *   tools/unit.sh <tree> test/dot11_rate/history_test.cc dot11_rate_history.cc --flavor ubsan
 *   tools/unit.sh <tree> test/dot11_rate/history_test.cc dot11_rate_history.cc --flavor tsan
 */

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <string>
#include <thread>
#include <utility>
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

    // A frame for the previous minute still counts there, and one for a closed minute in it
    current_case = "open minutes";
    CHECK(h.add(ht_rate(4, 39000), t0 + 61, now0) == dot11_rate_added::counted);
    CHECK(h.add(ht_rate(4, 39000), t0 + 59, now0) == dot11_rate_added::counted);
    CHECK_EQ(h.get_late(), 0U);

    v = h.view();
    CHECK_EQ(v.minutes[58].frames, 2U);
    CHECK_EQ(v.minutes[58].max_kbps, 39000U);
    CHECK_EQ(v.minutes[57].frames, 2U);
    CHECK_EQ(v.minutes[57].max_kbps, 39000U);
    CHECK_EQ(v.minutes[57].mean_kbps, (13000U + 39000) / 2);
    CHECK_EQ(v.hours[23].frames, 5U);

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

// Packet threads hand one client's frames over out of order, minutes apart on a fast replay
void test_reorder() {
    current_case = "reorder window";

    // Newest first: every minute of the ring counts; older minutes count only in their hour,
    // back to the first hour of the hour ring, and before that they're late
    hist h;
    for (int m = 59; m >= 0; m--)
        CHECK(h.add(ht_rate(1, 13000), t0 + m * 60 + 1, now0) ==
                (m == 59 ? dot11_rate_added::newest : dot11_rate_added::counted));
    CHECK(h.add(ht_rate(2, 19500), t0 - 1, now0) == dot11_rate_added::counted);
    CHECK(h.add(ht_rate(3, 26000), t0 - 23 * 3600, now0) == dot11_rate_added::counted);
    CHECK(h.add(ht_rate(3, 26000), t0 - 23 * 3600 - 1, now0) == dot11_rate_added::late);
    CHECK(h.add(ht_rate(3, 26000), t0 - 30 * 86400, now0) == dot11_rate_added::late);
    CHECK_EQ(h.get_late(), 2U);
    CHECK_EQ(h.get_last_time(), static_cast<uint64_t>(t0 + 59 * 60 + 1));

    auto v = h.view();
    for (const auto& b : v.minutes) {
        CHECK_EQ(b.frames, 1U);
        CHECK_EQ(b.modal, dot11_rate_key(ht_rate(1, 0)));
    }
    CHECK_EQ(v.hours[23].frames, 60U);
    CHECK_EQ(v.hours[22].frames, 1U);
    CHECK_EQ(v.hours[22].modal, dot11_rate_key(ht_rate(2, 0)));
    CHECK_EQ(v.hours[0].frames, 1U);
    CHECK_EQ(v.hours[0].max_kbps, 26000U);
    unsigned int total = 0;
    for (const auto& b : v.hours)
        total += b.frames;
    CHECK_EQ(total, 62U);

    // Late frames keep a closed minute's frames, mean and max exact (1001 + 1002 + 1003
    // averages 1002 only with the remainder of the first two kept); the open hour takes them
    current_case = "reorder closed minute";
    hist h2;
    h2.add(ht_rate(1, 1001), t0 + 1, now0);
    h2.add(ht_rate(2, 1002), t0 + 2, now0);
    h2.add(ht_rate(7, 5000), t0 + 5 * 60, now0);
    const auto closed_modal = h2.view().minutes[54].modal;
    CHECK(h2.add(ht_rate(3, 1003), t0 + 3, now0) == dot11_rate_added::counted);
    v = h2.view();
    CHECK_EQ(v.minutes[54].frames, 3U);
    CHECK_EQ(v.minutes[54].mean_kbps, 1002U);
    CHECK_EQ(v.minutes[54].max_kbps, 1003U);
    // The most common rate of an already closed minute isn't recounted
    CHECK_EQ(v.minutes[54].modal, closed_modal);
    CHECK_EQ(v.hours[23].frames, 4U);
    CHECK_EQ(v.hours[23].mean_kbps, (1001U + 1002 + 1003 + 5000) / 4);
    CHECK_EQ(v.hours[23].max_kbps, 5000U);

    // An empty closed minute takes the late frame's rate
    CHECK(h2.add(ht_rate(4, 2000), t0 + 2 * 60, now0) == dot11_rate_added::counted);
    v = h2.view();
    CHECK_EQ(v.minutes[56].frames, 1U);
    CHECK_EQ(v.minutes[56].modal, dot11_rate_key(ht_rate(4, 0)));
    CHECK_EQ(v.hours[23].frames, 5U);

    // A closed hour in the ring: two frames in minute 50 of hour 0, closed by minute 70's
    current_case = "reorder closed hour";
    hist h3;
    h3.add(ht_rate(1, 1001), t0 + 50 * 60, now0);
    h3.add(ht_rate(1, 1002), t0 + 50 * 60, now0);
    h3.add(ht_rate(5, 5000), t0 + 70 * 60, now0);
    h3.add(ht_rate(5, 5000), t0 + 72 * 60, now0);
    CHECK(h3.add(ht_rate(2, 1003), t0 + 55 * 60, now0) == dot11_rate_added::counted);
    v = h3.view();
    CHECK_EQ(v.minutes[59 - (72 - 55)].frames, 1U);
    CHECK_EQ(v.minutes[59 - (72 - 50)].frames, 2U);
    CHECK_EQ(v.hours[22].frames, 3U);
    CHECK_EQ(v.hours[22].mean_kbps, 1002U);
    CHECK_EQ(v.hours[22].max_kbps, 1003U);
    CHECK_EQ(v.hours[22].modal, dot11_rate_key(ht_rate(1, 0)));
    CHECK_EQ(v.hours[23].frames, 2U);

    // A late frame for a skipped minute in an hour newer than the open one: it closes the
    // open hour, and the minutes closed after it keep the skipped ones empty
    current_case = "reorder skipped minute";
    hist h4;
    h4.add(ht_rate(1, 1000), t0 + 50 * 60, now0);
    h4.add(ht_rate(5, 5000), t0 + 90 * 60, now0);
    CHECK(h4.add(ht_rate(3, 3000), t0 + 70 * 60, now0) == dot11_rate_added::counted);
    CHECK(h4.add(ht_rate(2, 2000), t0 + 55 * 60, now0) == dot11_rate_added::counted);
    h4.add(ht_rate(5, 5000), t0 + 92 * 60, now0);
    v = h4.view();
    total = 0;
    for (const auto& b : v.minutes)
        total += b.frames;
    CHECK_EQ(total, 5U);
    for (int m : {50, 55, 70, 90, 92})
        CHECK_EQ(v.minutes[59 - (92 - m)].frames, 1U);
    CHECK_EQ(v.minutes[59 - (92 - 70)].max_kbps, 3000U);
    CHECK_EQ(v.hours[22].frames, 2U);
    CHECK_EQ(v.hours[22].max_kbps, 2000U);
    CHECK_EQ(v.hours[23].frames, 3U);
    CHECK_EQ(v.hours[23].mean_kbps, (3000U + 5000 + 5000) / 3);

    // Before any minute has closed
    current_case = "reorder first minutes";
    hist h5;
    h5.add(ht_rate(1, 1000), t0 + 10 * 60, now0);
    CHECK(h5.add(ht_rate(2, 2000), t0 + 3 * 60, now0) == dot11_rate_added::counted);
    h5.add(ht_rate(1, 1000), t0 + 11 * 60, now0);
    h5.add(ht_rate(1, 1000), t0 + 12 * 60, now0);
    v = h5.view();
    total = 0;
    for (const auto& b : v.minutes)
        total += b.frames;
    CHECK_EQ(total, 4U);
    CHECK_EQ(v.minutes[59 - 9].frames, 1U);
    CHECK_EQ(v.minutes[59 - 9].max_kbps, 2000U);
    CHECK_EQ(v.hours[23].frames, 4U);
    CHECK_EQ(v.hours[23].max_kbps, 2000U);

    // A bucket that closed empty reports the majority of its late frames, not the first one:
    // hour 2 is a gap in the hour ring when its frames (1 MCS 0, then 50 MCS 7) come after
    // hour 5's, and minute 5 a skipped minute
    current_case = "reorder modal majority";
    for (int order = 0; order < 2; order++) {
        hist hm;
        auto hour2 = [&hm] {
            hm.add(ht_rate(0, 6500), t0 + 2 * 3600 + 10, now0);
            for (int i = 0; i < 50; i++)
                hm.add(ht_rate(7, 65000), t0 + 2 * 3600 + 20 + i, now0);
        };
        hm.add(ht_rate(7, 65000), t0 + 1 * 3600 + 5, now0);
        if (order == 0)
            hour2();
        hm.add(ht_rate(7, 65000), t0 + 4 * 3600 + 5, now0);
        hm.add(ht_rate(7, 65000), t0 + 5 * 3600 + 5, now0);
        if (order == 1)
            hour2();
        v = hm.view();
        CHECK_EQ(v.hours[20].frames, 51U);
        CHECK_EQ(v.hours[20].modal, dot11_rate_key(ht_rate(7, 0)));
    }

    hist h6;
    for (int i = 0; i < 3; i++)
        h6.add(ht_rate(1, 13000), t0 + 1, now0);
    h6.add(ht_rate(1, 13000), t0 + 10 * 60, now0);
    h6.add(ht_rate(0, 6500), t0 + 5 * 60, now0);
    for (int i = 0; i < 5; i++)
        h6.add(ht_rate(7, 65000), t0 + 5 * 60 + 1, now0);
    // Minute 0 closed with 3 MCS 1: it keeps that rate until later frames outnumber them
    for (int i = 0; i < 3; i++)
        h6.add(ht_rate(7, 65000), t0 + 2, now0);
    v = h6.view();
    CHECK_EQ(v.minutes[59 - 5].frames, 6U);
    CHECK_EQ(v.minutes[59 - 5].modal, dot11_rate_key(ht_rate(7, 0)));
    CHECK_EQ(v.minutes[59 - 10].modal, dot11_rate_key(ht_rate(1, 0)));
    h6.add(ht_rate(7, 65000), t0 + 2, now0);
    v = h6.view();
    CHECK_EQ(v.minutes[59 - 10].frames, 7U);
    CHECK_EQ(v.minutes[59 - 10].modal, dot11_rate_key(ht_rate(7, 0)));

    // Any order gives the same frames, means and maxes as capture order: frames over 3 hours
    // (all counted) or 40 hours (the late ones are outside the day shown), fully shuffled
    current_case = "reorder equivalence";
    std::mt19937 rng(11);
    for (int round = 0; round < 40; round++) {
        const int64_t span = round % 2 ? 40 * 3600 : 3 * 3600;
        std::vector<std::pair<int64_t, dot11_phy_rate>> frames;
        for (int i = 0; i < 3000; i++)
            frames.emplace_back(t0 + static_cast<int64_t>(rng() % span),
                    ht_rate(static_cast<uint8_t>(rng() % 8), 1000 + rng() % 100000));
        std::sort(frames.begin(), frames.end(), [](const auto& a, const auto& b) { return a.first < b.first; });

        hist sorted;
        for (const auto& f : frames)
            sorted.add(f.second, f.first, now0);

        std::shuffle(frames.begin(), frames.end(), rng);

        hist shuffled;
        for (const auto& f : frames)
            shuffled.add(f.second, f.first, now0);

        CHECK_EQ(sorted.get_late(), 0U);
        if (span <= 24 * 3600)
            CHECK_EQ(shuffled.get_late(), 0U);
        CHECK_EQ(shuffled.get_last_time(), sorted.get_last_time());

        const auto a = sorted.view();
        const auto b = shuffled.view();
        CHECK_EQ(a.minute_start, b.minute_start);
        CHECK_EQ(a.hour_start, b.hour_start);
        for (size_t i = 0; i < hist::minute_slots; i++) {
            CHECK_EQ(a.minutes[i].frames, b.minutes[i].frames);
            CHECK_EQ(a.minutes[i].mean_kbps, b.minutes[i].mean_kbps);
            CHECK_EQ(a.minutes[i].max_kbps, b.minutes[i].max_kbps);
        }
        uint64_t hour_frames = 0;
        for (size_t i = 0; i < hist::hour_slots; i++) {
            CHECK_EQ(a.hours[i].frames, b.hours[i].frames);
            CHECK_EQ(a.hours[i].mean_kbps, b.hours[i].mean_kbps);
            CHECK_EQ(a.hours[i].max_kbps, b.hours[i].max_kbps);
            hour_frames += b.hours[i].frames;
        }
        if (span <= 24 * 3600)
            CHECK_EQ(hour_frames, frames.size());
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

    // Frames from a sensor two hours behind count only in their hour, from one more than the
    // hour ring behind they're dropped, and a valid one's still recorded after
    hist h4;
    h4.add(ht_rate(1, 13000), t0 + 7200, now0);
    for (int i = 0; i < 10; i++) {
        CHECK(h4.add(ht_rate(1, 13000), t0 + i, now0) == dot11_rate_added::counted);
        CHECK(h4.add(ht_rate(1, 13000), t0 - 86400 + i, now0) == dot11_rate_added::late);
    }
    CHECK(h4.add(ht_rate(1, 13000), t0 + 7201, now0) == dot11_rate_added::newest);
    CHECK_EQ(h4.get_late(), 10U);
    const auto v4 = h4.view();
    unsigned int minute_frames = 0;
    for (const auto& b : v4.minutes)
        minute_frames += b.frames;
    CHECK_EQ(minute_frames, 2U);
    CHECK_EQ(v4.minutes[59].frames, 2U);
    CHECK_EQ(v4.hours[23].frames, 2U);
    CHECK_EQ(v4.hours[21].frames, 10U);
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

void test_activity() {
    current_case = "activity";

    std::atomic<size_t> counter{0};
    auto t = dot11_rate_cap_token::acquire(counter, 1);
    CHECK(t.has_value());
    if (!t)
        return;

    std::shared_ptr<dot11_rate_activity> a;

    {
        dot11_rate_state st{std::move(*t)};
        a = st.activity;

        CHECK(a != nullptr);
        CHECK(a->held.load());
        CHECK_EQ(a->last_time.load(), 0U);

        CHECK(st.add(dot11_rate_dir::uplink, ht_rate(1, 13000), t0 + 100, now0) == dot11_rate_added::newest);
        CHECK_EQ(a->last_time.load(), static_cast<uint64_t>(t0 + 100));

        // Older frames in the other direction are that direction's newest, but not the client's
        CHECK(st.add(dot11_rate_dir::downlink, ht_rate(1, 13000), t0 + 50, now0) == dot11_rate_added::newest);
        CHECK_EQ(a->last_time.load(), static_cast<uint64_t>(t0 + 100));
        CHECK(st.add(dot11_rate_dir::downlink, ht_rate(1, 13000), t0 + 200, now0) == dot11_rate_added::newest);
        CHECK_EQ(a->last_time.load(), static_cast<uint64_t>(t0 + 200));

        // Out of order, refused and unrated frames leave it
        CHECK(st.add(dot11_rate_dir::uplink, ht_rate(1, 13000), t0 + 60, now0) == dot11_rate_added::counted);
        CHECK(st.add(dot11_rate_dir::uplink, ht_rate(1, 13000), now0 + 3600, now0) == dot11_rate_added::future);
        CHECK(st.add(dot11_rate_dir::uplink, ht_rate(1, 13000), hist::min_valid_ts, now0) ==
                dot11_rate_added::invalid);
        CHECK(st.add(dot11_rate_dir::uplink, ht_rate(1, 0), t0 + 300, now0) == dot11_rate_added::unrated);
        CHECK_EQ(a->last_time.load(), static_cast<uint64_t>(t0 + 200));

        CHECK_EQ(st.uplink.view().minutes[59].frames, 2U);
        CHECK_EQ(counter.load(), 1U);
    }

    // Freeing the state releases the slot and marks the activity, which outlives it
    CHECK_EQ(counter.load(), 0U);
    CHECK(!a->held.load());
    CHECK_EQ(a->last_time.load(), static_cast<uint64_t>(t0 + 200));
}

static_assert(dot11_rate_reclaim::batch(1) == 1 && dot11_rate_reclaim::batch(99) == 1 &&
        dot11_rate_reclaim::batch(149) == 2 && dot11_rate_reclaim::batch(150) == 3);

std::shared_ptr<dot11_rate_activity> activity_at(uint64_t t) {
    auto a = std::make_shared<dot11_rate_activity>();
    a->note(t);
    return a;
}

std::vector<uint64_t> keys_of(const std::vector<dot11_rate_holders<uint64_t>::entry>& v) {
    std::vector<uint64_t> r;
    r.reserve(v.size());
    for (const auto& e : v)
        r.push_back(e.key);
    return r;
}

void test_holders() {
    current_case = "holders";

    dot11_rate_holders<uint64_t> h{100};

    CHECK(h.oldest(5).empty());
    CHECK_EQ(h.prune(), 0U);

    std::vector<std::shared_ptr<dot11_rate_activity>> acts;

    // Keys 0..5 at times 50, 10, 40, 10, 30, 20
    for (uint64_t t : {50U, 10U, 40U, 10U, 30U, 20U}) {
        acts.push_back(activity_at(t));
        h.add(acts.size() - 1, acts.back());
    }

    CHECK_EQ(h.size(), 6U);
    CHECK(keys_of(h.oldest(0)).empty());
    // Oldest first; the tie at 10 in list order
    CHECK(keys_of(h.oldest(3)) == (std::vector<uint64_t>{1, 3, 5}));
    CHECK(keys_of(h.oldest(100)) == (std::vector<uint64_t>{1, 3, 5, 4, 2, 0}));

    // Freed histories are never picked and are pruned
    acts[1]->held = false;
    acts[5]->held = false;
    CHECK(keys_of(h.oldest(3)) == (std::vector<uint64_t>{3, 4, 2}));
    CHECK_EQ(h.size(), 6U);
    CHECK_EQ(h.prune(), 2U);
    CHECK_EQ(h.size(), 4U);
    CHECK(keys_of(h.oldest(10)) == (std::vector<uint64_t>{3, 4, 2, 0}));

    // A client becoming active moves to the back
    acts[3]->note(60);
    CHECK(keys_of(h.oldest(1)) == (std::vector<uint64_t>{4}));
    // note never moves backwards
    acts[3]->note(5);
    CHECK_EQ(acts[3]->last_time.load(), 60U);

    // Null activities are dropped, never picked
    h.add(99, nullptr);
    CHECK_EQ(h.size(), 5U);
    CHECK_EQ(h.oldest(10).size(), 4U);
    CHECK_EQ(h.prune(), 1U);
}

void test_holders_bound() {
    current_case = "holders bound";

    constexpr size_t cap = 10;
    constexpr size_t max_entries = cap * 2;

    dot11_rate_holders<uint64_t> h{max_entries};
    std::vector<std::shared_ptr<dot11_rate_activity>> live;
    size_t peak = 0;
    size_t lost = 0;

    // Clients that get a history and are removed at once, as under device churn, with no
    // reclaim pass at all: a full list prunes inline, so it never passes its maximum and
    // every live history stays listed
    for (uint64_t i = 0; i < 10'000; i++) {
        auto a = activity_at(i);

        h.add(i, a);

        if (i % 3 == 0) {
            live.push_back(a);
            if (live.size() > cap) {
                live.front()->held = false;
                live.erase(live.begin());
            }
        } else {
            a->held = false;
        }

        peak = std::max(peak, h.size());
        if (h.live() != live.size())
            lost++;
    }

    CHECK_EQ(peak, max_entries);
    CHECK_EQ(lost, 0U);
    h.prune();
    CHECK_EQ(h.size(), live.size());
}

static_assert(dot11_rate_reclaim::to_free(false, 100, 100) == 0);
static_assert(dot11_rate_reclaim::to_free(true, 99, 100) == 0);
static_assert(dot11_rate_reclaim::to_free(true, 100, 100) == 2);
static_assert(dot11_rate_reclaim::to_free(true, 3, 3) == 1);

// The phy's cap, packet path and reclaim pass, without the tracker: clients keyed by number
// hold a state as a device's rate summary does
struct cap_model {
    size_t cap;
    std::atomic<size_t> counter{0};
    std::map<uint64_t, std::unique_ptr<dot11_rate_state>> devices;
    dot11_rate_holders<uint64_t> holders;
    bool refused = false;
    uint64_t evicted = 0;

    explicit cap_model(size_t c) :
        cap{c},
        holders{c * 2} { }

    // A client's HT frame; false when it was refused a history
    bool frame(uint64_t client, int64_t ts) {
        auto& st = devices[client];

        if (st == nullptr) {
            auto t = dot11_rate_cap_token::acquire(counter, cap);

            if (!t) {
                refused = true;
                return false;
            }

            auto s = std::make_unique<dot11_rate_state>(std::move(*t));
            holders.add(client, s->activity);
            st = std::move(s);
        }

        st->add(dot11_rate_dir::uplink, ht_rate(7, 65000), ts, now0 + 86400);
        return true;
    }

    void remove(uint64_t client) {
        devices.erase(client);
    }

    // The pass's two halves: picking under the holders lock, then freeing each under its
    // device lock, which other threads may change in between
    std::vector<dot11_rate_holders<uint64_t>::entry> pick() {
        const bool r = std::exchange(refused, false);

        holders.prune();

        const auto n = dot11_rate_reclaim::to_free(r, counter.load(), cap);

        if (n == 0)
            return {};

        return holders.oldest(n);
    }

    std::vector<uint64_t> apply(const std::vector<dot11_rate_holders<uint64_t>::entry>& victims) {
        std::vector<uint64_t> freed;

        for (const auto& v : victims) {
            auto i = devices.find(v.key);

            if (i == devices.end() || i->second == nullptr || i->second->activity != v.activity)
                continue;

            i->second.reset();
            freed.push_back(v.key);
            evicted++;
        }

        return freed;
    }

    std::vector<uint64_t> reclaim() {
        return apply(pick());
    }

    bool has(uint64_t client) const {
        auto i = devices.find(client);
        return i != devices.end() && i->second != nullptr;
    }
};

void test_evict_cycle() {
    current_case = "evict cycle";

    cap_model m{3};

    // Nothing to do under the cap
    CHECK(m.frame(1, t0 + 10));
    CHECK(m.frame(2, t0 + 20));
    CHECK(m.reclaim().empty());

    CHECK(m.frame(3, t0 + 30));
    CHECK_EQ(m.counter.load(), 3U);

    // Full, but nobody was refused: every history stays
    CHECK(m.reclaim().empty());
    CHECK_EQ(m.counter.load(), 3U);
    CHECK_EQ(m.evicted, 0U);

    // Full: a fourth client is refused, and the pass frees the least recently active
    CHECK(!m.frame(4, t0 + 40));
    CHECK(!m.has(4));
    CHECK(m.frame(1, t0 + 50));
    CHECK(m.reclaim() == (std::vector<uint64_t>{2}));
    CHECK_EQ(m.counter.load(), 2U);
    CHECK_EQ(m.evicted, 1U);

    // The new client gets the freed slot on its next frame
    CHECK(m.frame(4, t0 + 60));
    CHECK(m.has(4));
    CHECK_EQ(m.counter.load(), 3U);

    // The evicted client comes back with a fresh history once a slot is free
    CHECK(!m.frame(2, t0 + 70));
    CHECK(m.reclaim() == (std::vector<uint64_t>{3}));
    CHECK(m.frame(2, t0 + 80));
    CHECK(m.has(2));
    CHECK_EQ(m.devices[2]->uplink.view().minutes[59].frames, 1U);
    CHECK_EQ(m.devices[2]->activity->last_time.load(), static_cast<uint64_t>(t0 + 80));

    // A removed device's entry is pruned
    m.remove(1);
    CHECK_EQ(m.counter.load(), 2U);
    CHECK(m.frame(1, t0 + 90));
    CHECK_EQ(m.counter.load(), 3U);
    m.holders.prune();
    CHECK_EQ(m.holders.size(), 3U);

    // Holders are 4 (60), 2 (80) and 1 (90).  The device picked is removed and a new one with
    // the same key gets a history before the pass frees it: the new history stays.
    CHECK(!m.frame(5, t0 + 95));
    const auto victims = m.pick();
    CHECK(keys_of(victims) == (std::vector<uint64_t>{4}));
    m.remove(4);
    CHECK(m.frame(4, t0 + 100));
    CHECK(m.apply(victims).empty());
    CHECK(m.has(4));
    CHECK_EQ(m.evicted, 2U);

    // At the cap with no refusal since the last pass, nothing is freed
    CHECK(m.reclaim().empty());
    CHECK_EQ(m.evicted, 2U);
    CHECK_EQ(m.counter.load(), 3U);

    // The next refusal frees the least recently active
    CHECK(!m.frame(6, t0 + 110));
    CHECK(m.reclaim() == (std::vector<uint64_t>{2}));
    CHECK_EQ(m.evicted, 3U);
    CHECK_EQ(m.counter.load(), 2U);

    // The counter always matches the states held
    size_t held = 0;
    for (const auto& d : m.devices)
        held += d.second != nullptr;
    CHECK_EQ(m.counter.load(), held);

    m.devices.clear();
    CHECK_EQ(m.counter.load(), 0U);
    m.holders.prune();
    CHECK_EQ(m.holders.size(), 0U);
}

// Cap 100: a client is refused at t=10, device expiry removes 50 holders before the pass at
// t=60, and the pass frees nothing, since the refused client gets a freed slot on its next frame
void test_reclaim_slots_freed() {
    current_case = "reclaim slots freed";

    cap_model m{100};

    for (uint64_t c = 0; c < 100; c++)
        CHECK(m.frame(c, t0 + 1));

    CHECK(!m.frame(100, t0 + 10));

    for (uint64_t c = 0; c < 50; c++)
        m.remove(c);

    CHECK_EQ(m.counter.load(), 50U);
    CHECK(m.reclaim().empty());
    CHECK_EQ(m.evicted, 0U);
    CHECK_EQ(m.counter.load(), 50U);
    CHECK(m.frame(100, t0 + 61));

    // Full again with a refusal: the pass frees a batch, 2 of 100, oldest first
    for (uint64_t c = 200; c < 249; c++)
        CHECK(m.frame(c, t0 + 70));

    CHECK_EQ(m.counter.load(), 100U);
    CHECK(!m.frame(300, t0 + 80));
    CHECK(m.reclaim() == (std::vector<uint64_t>{50, 51}));
    CHECK_EQ(m.evicted, 2U);
    CHECK_EQ(m.counter.load(), 98U);
}

// The holder list fills with freed entries between passes: the next new client prunes it
// inline and gets its history at once, and every live history stays listed
void test_holders_full() {
    current_case = "holders full";

    cap_model m{3};

    // 6 entries max; 5 clients come and go before any pass, filling the list
    for (uint64_t c = 0; c < 6; c++) {
        CHECK(m.frame(c, t0 + 1));
        if (c < 5)
            m.remove(c);
    }

    CHECK_EQ(m.holders.size(), 6U);
    CHECK_EQ(m.counter.load(), 1U);

    // The next client prunes the full list inline and gets its history at once, no refusal
    CHECK(m.frame(10, t0 + 2));
    CHECK(m.has(10));
    CHECK(!m.refused);
    CHECK_EQ(m.holders.size(), 2U);
    CHECK_EQ(m.holders.live(), 2U);
    CHECK_EQ(m.counter.load(), 2U);
}

// Writers note frames while a reader picks victims, as the packet threads and the reclaim
// timer do; under the tsan flavor this checks the activity atomics
void test_holders_threads() {
    current_case = "holders threads";

    constexpr size_t clients = 64;
    constexpr size_t rounds = 20000;

    std::mutex mutex;
    dot11_rate_holders<uint64_t> h{clients};
    std::vector<std::shared_ptr<dot11_rate_activity>> acts;

    for (size_t i = 0; i < clients; i++) {
        acts.push_back(activity_at(i));
        h.add(i, acts.back());
    }

    std::atomic<bool> stop{false};
    std::atomic<bool> bad{false};

    std::vector<std::thread> tv;

    for (size_t w = 0; w < 4; w++) {
        tv.emplace_back([&, w]() {
            for (size_t r = 0; r < rounds; r++) {
                // Each writer owns clients w, w + 4, ...
                for (size_t i = w; i < clients; i += 4)
                    acts[i]->note(clients + r);
            }
        });
    }

    tv.emplace_back([&]() {
        while (!stop.load()) {
            std::lock_guard<std::mutex> lk(mutex);
            const auto v = h.oldest(8);
            if (v.size() != 8)
                bad = true;
        }
    });

    for (size_t i = 0; i < 4; i++)
        tv[i].join();

    stop = true;
    tv.back().join();

    CHECK(!bad.load());

    for (const auto& a : acts)
        CHECK_EQ(a->last_time.load(), clients + rounds - 1);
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

    // Every other frame half an hour behind, into a closed minute and its hour
    {
        hist h;
        const auto start = clock::now();

        for (int i = 0; i < n; i++)
            h.add(ht_rate(7, 65000), t0 + 3600 + i / 2000 - (i % 2 ? 1800 : 0), now0 + n);

        const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(clock::now() - start).count();
        printf("bench reordered: %.2f ns per add (%d adds, every other one 30 minutes late, late %llu)\n",
                static_cast<double>(ns) / n, n, (unsigned long long) h.get_late());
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

    // The timer pass at the 1M client limit: 2M listed, half freed, then the batch picked
    {
        constexpr size_t entries = 2'000'000;

        dot11_rate_holders<uint64_t> holders{entries};
        std::vector<std::shared_ptr<dot11_rate_activity>> acts;
        acts.reserve(entries);

        for (size_t i = 0; i < entries; i++) {
            acts.push_back(activity_at(i));
            holders.add(i, acts.back());
            if (i % 2)
                acts.back()->held = false;
        }

        // The list is full, so this add prunes inline, as the packet path does once per
        // max_entries / 2 new histories
        const auto p0 = clock::now();
        holders.add(entries, activity_at(entries));
        const auto p1 = clock::now();
        const auto picked = holders.oldest(dot11_rate_reclaim::batch(entries / 2)).size();
        const auto p2 = clock::now();

        printf("bench prune: add to a full list of %zu entries (half freed) %.1f ms, now %zu; "
                "oldest %zu: %.1f ms\n", entries, std::chrono::duration<double, std::milli>(p1 - p0).count(),
                holders.size(), picked, std::chrono::duration<double, std::milli>(p2 - p1).count());
    }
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
    test_reorder();
    test_times();
    test_unrated_and_legacy();
    test_modal();
    test_saturation();
    test_cap_token();
    test_cap_threads();
    test_activity();
    test_holders();
    test_holders_bound();
    test_evict_cycle();
    test_reclaim_slots_freed();
    test_holders_full();
    test_holders_threads();

    printf("%d checks, %d failures\n", checks, failures);

    return failures == 0 ? 0 : 1;
}
