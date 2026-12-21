/* Tests for the OCB (802.11p) frame and device decisions (phy_80211_its.h): which frames are
 * sent outside a BSS, and which devices an OCB frame may show as an OCB station.  The replay of
 * OCB stations next to APs and clients is ocb_run.sh.
 *
 *   make test/its/its_classify_test && test/its/its_classify_test
 */

#include "config.h"

#include <array>
#include <cstdio>
#include <vector>

#include "phy_80211_its.h"

using namespace dot11_its;

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

constexpr std::array<uint8_t, 6> wildcard{0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
constexpr std::array<uint8_t, 6> bssid{0x02, 0x00, 0x00, 0x00, 0x45, 0x01};

static_assert(wildcard_bssid(wildcard));
static_assert(!wildcard_bssid(bssid));
static_assert(is_ocb(2, 8, false, false, wildcard));
static_assert(is_ocb(0, 6, false, false, wildcard));
static_assert(!is_ocb(0, 8, false, false, wildcard));
static_assert(ocb_allowed(0, 0));
static_assert(!ocb_allowed(dot11_type_beacon_ap, 0));
static_assert(!ocb_allowed(0, basic_type_client));
static_assert(timing_advertisement_fixed_len == 10);

static void test_wildcard() {
    CHECK(wildcard_bssid(wildcard));
    CHECK(!wildcard_bssid(bssid));
    CHECK(!wildcard_bssid(std::span<const uint8_t>()));
    CHECK(!wildcard_bssid(std::span<const uint8_t>(wildcard.data(), 5)));

    // One byte off in any position is a real BSSID or a group address, not the wildcard
    for (size_t i = 0; i < wildcard.size(); i++) {
        auto a = wildcard;
        a[i] = 0xfe;
        CHECK(!wildcard_bssid(a));
    }

    // Longer views read only the first six bytes
    const std::array<uint8_t, 8> longer{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00};
    CHECK(wildcard_bssid(longer));
}

static void test_is_ocb() {
    // Every data subtype, QoS and null included
    for (unsigned int st = 0; st < 16; st++) {
        CHECK(is_ocb(frame_type_data, st, false, false, wildcard));
        CHECK(!is_ocb(frame_type_data, st, true, false, wildcard));
        CHECK(!is_ocb(frame_type_data, st, false, true, wildcard));
        CHECK(!is_ocb(frame_type_data, st, true, true, wildcard));
        CHECK(!is_ocb(frame_type_data, st, false, false, bssid));
    }

    // Of the management frames only the Timing Advertisement
    for (unsigned int st = 0; st < 16; st++) {
        CHECK(is_ocb(frame_type_mgmt, st, false, false, wildcard) == (st == mgmt_subtype_timing_advertisement));
        CHECK(!is_ocb(frame_type_mgmt, st, false, false, bssid));
    }

    CHECK(!is_ocb(frame_type_mgmt, mgmt_subtype_timing_advertisement, true, false, wildcard));

    // Control and extension frames never
    for (unsigned int st = 0; st < 16; st++) {
        CHECK(!is_ocb(1, st, false, false, wildcard));
        CHECK(!is_ocb(3, st, false, false, wildcard));
    }

    CHECK(!is_ocb(frame_type_data, 0, false, false, std::span<const uint8_t>(wildcard.data(), 5)));
}

static void test_ocb_allowed() {
    // Fresh devices, and those OCB frames made a peer
    CHECK(ocb_allowed(0, 0));
    CHECK(ocb_allowed(dot11_type_ocb, 0));
    CHECK(ocb_allowed(dot11_type_ocb, basic_type_peer));

    // A peer for another reason (WDS, IBSS data) keeps its role
    CHECK(!ocb_allowed(0, basic_type_peer));

    // BSS and IBSS roles, before or after OCB frames
    for (uint64_t ocb : {uint64_t{0}, dot11_type_ocb}) {
        CHECK(!ocb_allowed(ocb | dot11_type_beacon_ap, 0));
        CHECK(!ocb_allowed(ocb | dot11_type_probe_ap, 0));
        CHECK(!ocb_allowed(ocb | dot11_type_adhoc, basic_type_peer));
        CHECK(!ocb_allowed(ocb | dot11_type_mbssid, 0));
        CHECK(!ocb_allowed(ocb, basic_type_ap));
        CHECK(!ocb_allowed(ocb, basic_type_ap | basic_type_peer));
        CHECK(!ocb_allowed(ocb, basic_type_client));
        CHECK(!ocb_allowed(ocb, basic_type_client | basic_type_peer));
        CHECK(!ocb_allowed(ocb, basic_type_wired));
    }

    // dot11 bits that say nothing about a BSS role (client, WDS, turbocell, inferred)
    constexpr uint64_t neutral = (1ULL << 2) | (1ULL << 3) | (1ULL << 4) | (1ULL << 5) |
        (1ULL << 6) | (1ULL << 7);
    CHECK(ocb_allowed(neutral, 0));
    CHECK(ocb_allowed(neutral | dot11_type_ocb, basic_type_peer));

    // Every combination of the bits read: refused whenever any BSS or IBSS bit is set
    const std::array<uint64_t, 5> d11_bits{dot11_type_beacon_ap, dot11_type_adhoc, dot11_type_probe_ap,
        dot11_type_mbssid, dot11_type_ocb};
    const std::array<uint64_t, 4> basic_bits{basic_type_ap, basic_type_client, basic_type_wired,
        basic_type_peer};

    unsigned int allowed = 0;

    for (unsigned int dm = 0; dm < (1U << d11_bits.size()); dm++) {
        for (unsigned int bm = 0; bm < (1U << basic_bits.size()); bm++) {
            uint64_t d11 = 0, basic = 0;
            bool infra = false;

            for (size_t i = 0; i < d11_bits.size(); i++) {
                if (dm & (1U << i)) {
                    d11 |= d11_bits[i];
                    if (d11_bits[i] != dot11_type_ocb)
                        infra = true;
                }
            }

            for (size_t i = 0; i < basic_bits.size(); i++) {
                if (bm & (1U << i)) {
                    basic |= basic_bits[i];
                    if (basic_bits[i] != basic_type_peer)
                        infra = true;
                }
            }

            const bool got = ocb_allowed(d11, basic);

            if (infra)
                CHECK(!got);

            if (got)
                allowed++;
        }
    }

    // {no bits, ocb only, ocb + peer}
    CHECK(allowed == 3);
}

// A stored OCB data frame from 02:00:00:00:45:11: 802.11 header only
static std::vector<uint8_t> ocb_header(uint8_t fc0, uint8_t fc1, bool wild) {
    std::vector<uint8_t> f{fc0, fc1, 0, 0};
    f.insert(f.end(), wildcard.begin(), wildcard.end());
    f.insert(f.end(), {0x02, 0x00, 0x00, 0x00, 0x45, 0x11});
    if (wild)
        f.insert(f.end(), wildcard.begin(), wildcard.end());
    else
        f.insert(f.end(), bssid.begin(), bssid.end());
    f.insert(f.end(), {0x10, 0x00});
    return f;
}

static std::vector<uint8_t> with_radio_header(uint32_t dlt, size_t hdr_len, std::vector<uint8_t> frame) {
    std::vector<uint8_t> l(hdr_len < 8 ? 8 : hdr_len, 0);
    l[2] = hdr_len & 0xff;
    l[3] = (hdr_len >> 8) & 0xff;
    if (dlt == dlt_ppi)
        l[4] = dlt_ieee80211;
    l.insert(l.end(), frame.begin(), frame.end());
    return l;
}

static void test_stored_frames() {
    const auto data = ocb_header(0x88, 0x00, true);
    const auto ta = ocb_header(0x60, 0x00, true);

    CHECK(frame_is_ocb(data));
    CHECK(frame_is_ocb(ta));
    CHECK(!frame_is_ocb(ocb_header(0x88, 0x00, false)));
    CHECK(!frame_is_ocb(ocb_header(0x88, 0x01, true)));
    CHECK(!frame_is_ocb(ocb_header(0x88, 0x02, true)));
    CHECK(!frame_is_ocb(ocb_header(0x80, 0x00, true)));
    CHECK(!frame_is_ocb(ocb_header(0x60, 0x00, false)));

    // Every length short of the header, through every link type
    for (size_t n = 0; n < data.size(); n++) {
        const std::vector<uint8_t> cut(data.begin(), data.begin() + n);
        CHECK(!frame_is_ocb(cut));
        CHECK(!frame_is_ocb(dot11_in_link(dlt_ieee80211, cut)));
        CHECK(!frame_is_ocb(dot11_in_link(dlt_radiotap, with_radio_header(dlt_radiotap, 13, cut))));
        CHECK(!frame_is_ocb(dot11_in_link(dlt_ppi, with_radio_header(dlt_ppi, 8, cut))));
    }

    CHECK(frame_is_ocb(dot11_in_link(dlt_ieee80211, data)));
    CHECK(frame_is_ocb(dot11_in_link(dlt_radiotap, with_radio_header(dlt_radiotap, 13, data))));
    CHECK(frame_is_ocb(dot11_in_link(dlt_ppi, with_radio_header(dlt_ppi, 8, data))));

    // Other link types, PPI around something other than 802.11, and radio headers that are too
    // short or claim more than was stored
    CHECK(dot11_in_link(1, data).empty());
    auto ppi_other = with_radio_header(dlt_ppi, 8, data);
    ppi_other[4] = 127;
    CHECK(dot11_in_link(dlt_ppi, ppi_other).empty());
    CHECK(dot11_in_link(dlt_radiotap, std::vector<uint8_t>(7, 0)).empty());
    CHECK(dot11_in_link(dlt_radiotap, with_radio_header(dlt_radiotap, 4, data)).empty());

    auto overlong = with_radio_header(dlt_radiotap, 13, data);
    overlong[2] = 0xff;
    overlong[3] = 0xff;
    CHECK(dot11_in_link(dlt_radiotap, overlong).empty());

    // A header length of exactly the stored length leaves an empty frame
    auto exact = with_radio_header(dlt_radiotap, 13, {});
    CHECK(dot11_in_link(dlt_radiotap, exact).empty());
    CHECK(!frame_is_ocb(dot11_in_link(dlt_radiotap, exact)));
}

int main() {
    test_wildcard();
    test_is_ocb();
    test_ocb_allowed();
    test_stored_frames();

    if (failures) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }

    printf("its_classify_test: all passed\n");
    return 0;
}
