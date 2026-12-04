/* Tests for the directed beacon detection (phy_80211_directed_beacon.h) and the BSSID ignore
 * list parser it shares with karma detection (phy_80211_bssid_list.h).
 *
 *   make test/dot11_directed_beacon/directed_beacon_test && test/dot11_directed_beacon/directed_beacon_test
 */

#include "config.h"

#include <cstdio>
#include <limits>
#include <string>
#include <vector>

#include "phy_80211_bssid_list.h"
#include "phy_80211_directed_beacon.h"

using namespace dot11_directed_beacon;

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

static_assert(clamp_min_count(0) == 1);
static_assert(clamp_min_count(1) == 1);
static_assert(clamp_min_count(2) == 2);
static_assert(clamp_min_count(1000) == 1000);
static_assert(clamp_min_count(1001) == 1000);
static_assert(clamp_min_count(~0U) == 1000);
static_assert(corrupt_broadcast_min_bits == 40);

static mac_addr m(const char *s) {
    mac_addr r(s);
    CHECK(!r.error());
    return r;
}

struct bssid {
    uint16_t count = 0;
    bool alerted = false;

    // A beacon to dest; a raise sets alerted unless the raise is refused
    verdict beacon(const char *dest, bool fcs_checked = true, bool fcs_valid = true,
            bool retry = false, unsigned int min_count = default_min_count, bool refused = false) {
        auto v = seen(count, alerted, m(dest), fcs_checked, fcs_valid, retry, min_count);
        if (v == verdict::raise && !refused)
            alerted = true;
        return v;
    }
};

static void test_directed() {
    CHECK(!directed(m("FF:FF:FF:FF:FF:FF")));
    CHECK(!directed(m("01:00:5E:00:00:FB")));
    CHECK(!directed(m("33:33:00:00:00:01")));
    CHECK(!directed(m("00:00:00:00:00:00")));
    CHECK(directed(m("02:00:00:00:10:01")));
    CHECK(directed(m("06:00:00:00:10:01")));
    // Broadcast with only the group bit lost
    CHECK(directed(m("FE:FF:FF:FF:FF:FF")));
}

static void test_corrupt_broadcast() {
    CHECK(addr_bits_set(m("FF:FF:FF:FF:FF:FF")) == 48);
    CHECK(addr_bits_set(m("FE:FF:FF:FF:FF:FF")) == 47);
    CHECK(addr_bits_set(m("00:00:00:00:00:00")) == 0);
    CHECK(addr_bits_set(m("02:00:00:00:10:01")) == 3);

    // 39 / 40 bits: FE (7) FF FF FF (24) and the last two octets
    CHECK(addr_bits_set(m("FE:FF:FF:FF:00:FF")) == 39);
    CHECK(addr_bits_set(m("FE:FF:FF:FF:80:FF")) == 40);
    CHECK(!likely_corrupt_broadcast(m("FE:FF:FF:FF:00:FF")));
    CHECK(likely_corrupt_broadcast(m("FE:FF:FF:FF:80:FF")));
    CHECK(likely_corrupt_broadcast(m("FE:FF:FF:FF:FF:FF")));
    CHECK(likely_corrupt_broadcast(m("FE:FF:FF:EF:FF:FB")));

    // Locally administered station addresses of every kind are far below
    CHECK(!likely_corrupt_broadcast(m("02:00:00:00:10:01")));
    CHECK(!likely_corrupt_broadcast(m("06:00:00:00:10:01")));
    CHECK(!likely_corrupt_broadcast(m("DA:A1:19:5E:C3:77")));
    CHECK(!likely_corrupt_broadcast(m("FE:DC:BA:98:76:54")));

    // The bytes past a 6 byte address never count
    mac_addr wide = m("02:00:00:00:10:01");
    wide.longmac |= 0xFFFF;
    CHECK(addr_bits_set(wide) == 3);
}

static void test_threshold() {
    bssid b;
    CHECK(b.beacon("02:00:00:00:10:01") == verdict::counted);
    CHECK(b.count == 1);
    CHECK(b.beacon("02:00:00:00:10:02") == verdict::raise);
    CHECK(b.alerted);
    // Raised once
    CHECK(b.beacon("02:00:00:00:10:03") == verdict::counted);
    CHECK(b.beacon("02:00:00:00:10:01") == verdict::counted);
    CHECK(b.count == 4);

    bssid one;
    CHECK(one.beacon("02:00:00:00:10:01", true, true, false, 1) == verdict::raise);

    // 0 is clamped to 1
    bssid zero;
    CHECK(zero.beacon("02:00:00:00:10:01", true, true, false, 0) == verdict::raise);

    bssid k;
    for (int i = 0; i < 999; i++)
        CHECK(k.beacon("02:00:00:00:10:01", true, true, false, 1000) == verdict::counted);
    CHECK(k.beacon("02:00:00:00:10:01", true, true, false, 1000) == verdict::raise);

    // Above the cap counts as the cap
    bssid big;
    for (int i = 0; i < 999; i++)
        big.beacon("02:00:00:00:10:01", true, true, false, 100000);
    CHECK(big.beacon("02:00:00:00:10:01", true, true, false, 100000) == verdict::raise);
}

static void test_not_counted() {
    bssid b;
    for (int i = 0; i < 10; i++) {
        CHECK(b.beacon("FF:FF:FF:FF:FF:FF") == verdict::none);
        CHECK(b.beacon("01:00:5E:00:00:FB") == verdict::none);
        CHECK(b.beacon("33:33:00:00:00:01") == verdict::none);
        CHECK(b.beacon("00:00:00:00:00:00") == verdict::none);
        // Bad FCS
        CHECK(b.beacon("02:00:00:00:10:01", true, false) == verdict::none);
        // Retransmission
        CHECK(b.beacon("02:00:00:00:10:01", true, true, true) == verdict::none);
        CHECK(b.beacon("02:00:00:00:10:01", false, false, true) == verdict::none);
        // No FCS, close to broadcast
        CHECK(b.beacon("FE:FF:FF:FF:FF:FF", false, false) == verdict::none);
        CHECK(b.beacon("FE:FF:FF:FF:80:FF", false, false) == verdict::none);
    }
    CHECK(b.count == 0);
    CHECK(!b.alerted);

    // One frame and its retry stay under 2
    bssid r;
    CHECK(r.beacon("02:00:00:00:10:01") == verdict::counted);
    CHECK(r.beacon("02:00:00:00:10:01", true, true, true) == verdict::none);
    CHECK(!r.alerted);
}

static void test_fcs() {
    // Without an FCS, a station address counts
    bssid n;
    CHECK(n.beacon("02:00:00:00:10:01", false, false) == verdict::counted);
    CHECK(n.beacon("FE:FF:FF:FF:00:FF", false, false) == verdict::raise);

    // With a valid FCS, even an address close to broadcast counts
    bssid v;
    CHECK(v.beacon("FE:FF:FF:FF:FF:FF") == verdict::counted);
    CHECK(v.beacon("FE:FF:FF:FF:80:FF") == verdict::raise);
}

static void test_refused() {
    bssid b;
    CHECK(b.beacon("02:00:00:00:10:01") == verdict::counted);
    // Rate limited: the alert isn't taken, and the next frame raises it
    CHECK(b.beacon("02:00:00:00:10:02", true, true, false, 2, true) == verdict::raise);
    CHECK(!b.alerted);
    CHECK(b.beacon("02:00:00:00:10:03", true, true, false, 2, true) == verdict::raise);
    // Raised, then the alert failed after the lock was released and was cleared
    CHECK(b.beacon("02:00:00:00:10:04") == verdict::raise);
    CHECK(b.alerted);
    b.alerted = false;
    // A frame that doesn't count doesn't raise it
    CHECK(b.beacon("FF:FF:FF:FF:FF:FF") == verdict::none);
    CHECK(b.beacon("02:00:00:00:10:05", true, true, true) == verdict::none);
    CHECK(b.beacon("02:00:00:00:10:05") == verdict::raise);
    CHECK(b.alerted);
    CHECK(b.count == 5);
}

static void test_saturation() {
    bssid b;
    b.count = std::numeric_limits<uint16_t>::max() - 1;
    b.alerted = true;
    CHECK(b.beacon("02:00:00:00:10:01") == verdict::counted);
    CHECK(b.count == std::numeric_limits<uint16_t>::max());
    for (int i = 0; i < 10; i++)
        CHECK(b.beacon("02:00:00:00:10:01") == verdict::counted);
    CHECK(b.count == std::numeric_limits<uint16_t>::max());

    // Not alerted yet at the top: still raised, the count doesn't wrap
    bssid t;
    t.count = std::numeric_limits<uint16_t>::max();
    CHECK(t.beacon("02:00:00:00:10:01", true, true, false, 1000) == verdict::raise);
    CHECK(t.count == std::numeric_limits<uint16_t>::max());
}

static void test_bssid_list() {
    using dot11_bssid_list::parse;
    using dot11_bssid_list::listed;

    auto e = parse({}, 256);
    CHECK(e.macs.empty() && e.invalid.empty() && !e.truncated);

    auto blank = parse({"", " ", ",", " , ,\t,"}, 256);
    CHECK(blank.macs.empty() && blank.invalid.empty() && !blank.truncated);

    auto r = parse({"02:00:00:00:4B:01, 02:00:00:00:4b:02", "\t06:00:00:00:00:00/FF:FF:FF:00:00:00 ,"}, 256);
    CHECK(r.macs.size() == 3);
    CHECK(r.invalid.empty());
    CHECK(!r.truncated);
    CHECK(listed(r.macs, m("02:00:00:00:4B:01")));
    CHECK(listed(r.macs, m("02:00:00:00:4B:02")));
    CHECK(!listed(r.macs, m("02:00:00:00:4B:03")));
    // The mask covers 06:00:00:xx:xx:xx
    CHECK(listed(r.macs, m("06:00:00:12:34:56")));
    CHECK(!listed(r.macs, m("06:00:01:12:34:56")));
    CHECK(!listed({}, m("02:00:00:00:4B:01")));

    auto bad = parse({"02:00:00:00:4B:01,not-a-mac,ZZ:00:00:00:00:00,02:00:00:00:4B:02"}, 256);
    CHECK(bad.macs.size() == 2);
    CHECK(bad.invalid.size() == 2);
    CHECK(bad.invalid.size() == 2 && bad.invalid[0] == "not-a-mac");

    // The cap keeps the first entries, across lines
    std::vector<std::string> lines;
    for (int i = 0; i < 3; i++) {
        std::string l;
        for (int j = 0; j < 100; j++) {
            char b[32];
            snprintf(b, sizeof(b), "02:00:00:00:%02X:%02X,", i, j);
            l += b;
        }
        lines.push_back(l);
    }
    auto capped = parse(lines, 256);
    CHECK(capped.macs.size() == 256);
    CHECK(capped.truncated);
    CHECK(listed(capped.macs, m("02:00:00:00:00:00")));
    CHECK(listed(capped.macs, m("02:00:00:00:02:37")));
    CHECK(!listed(capped.macs, m("02:00:00:00:02:38")));

    auto exact = parse({lines[0], lines[1]}, 200);
    CHECK(exact.macs.size() == 200);
    CHECK(!exact.truncated);

    auto zero = parse({"02:00:00:00:4B:01"}, 0);
    CHECK(zero.macs.empty() && zero.truncated);
}

int main() {
    test_directed();
    test_corrupt_broadcast();
    test_threshold();
    test_not_counted();
    test_fcs();
    test_refused();
    test_saturation();
    test_bssid_list();

    if (failures) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }

    printf("directed beacon tests passed\n");
    return 0;
}
