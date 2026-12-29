/* Tests for the OCB (802.11p) frame and device decisions (phy_80211_its.h): which frames are
 * sent outside a BSS, which devices an OCB frame may show as an OCB station, which BSS frames
 * end an OCB station's role and which roles the spoof alert names, and the ITS station values
 * (message kinds, station type names, the device type each station type shows and which source
 * sets the type, reported position units, CAMs ignored for their position).  The replays are
 * ocb_run.sh and its_run.sh.
 *
 *   make test/its/its_classify_test && test/its/its_classify_test
 */

#include "config.h"

#include <array>
#include <cstdint>
#include <cstdio>
#include <iterator>
#include <string_view>
#include <utility>
#include <vector>

#include "its_uper_vectors.h"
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

static_assert(ocb_bss_role_change(dot11_type_ocb, basic_type_peer, false) == ocb_bss_role::ignore);
static_assert(ocb_bss_role_change(dot11_type_ocb, basic_type_peer, true) == ocb_bss_role::end_peer);

static void test_bss_role() {
    // A deauth or action frame to an OCB station, or naming it as BSSID: no role change
    CHECK(ocb_bss_role_change(dot11_type_ocb, basic_type_peer, false) == ocb_bss_role::ignore);
    CHECK(ocb_bss_role_change(dot11_type_ocb | dot11_type_its, basic_type_peer, false) == ocb_bss_role::ignore);

    // The station sent a BSS frame itself: it moved to the BSS
    CHECK(ocb_bss_role_change(dot11_type_ocb, basic_type_peer, true) == ocb_bss_role::end_peer);
    CHECK(ocb_bss_role_change(dot11_type_ocb | dot11_type_its, basic_type_peer, true) == ocb_bss_role::end_peer);

    // Not an OCB-only peer: the BSS role applies whoever sent the frame
    for (bool sent : {false, true}) {
        CHECK(ocb_bss_role_change(0, 0, sent) == ocb_bss_role::apply);
        // A WDS peer that never sent OCB frames
        CHECK(ocb_bss_role_change(0, basic_type_peer, sent) == ocb_bss_role::apply);
        // OCB frames sent, but the peer role already ended (a client) or never given (refused)
        CHECK(ocb_bss_role_change(dot11_type_ocb, basic_type_client, sent) == ocb_bss_role::apply);
        CHECK(ocb_bss_role_change(dot11_type_ocb, 0, sent) == ocb_bss_role::apply);
        // An IBSS peer
        CHECK(ocb_bss_role_change(dot11_type_ocb | dot11_type_adhoc, basic_type_peer, sent) == ocb_bss_role::apply);
        // A peer that already has a BSS role: a WDS AP (transmitted 4-address frames), a WDS AP
        // that is also a client, bridged
        CHECK(ocb_bss_role_change(dot11_type_ocb, basic_type_peer | basic_type_ap, sent) == ocb_bss_role::apply);
        CHECK(ocb_bss_role_change(dot11_type_ocb, basic_type_peer | basic_type_ap | basic_type_client, sent) ==
                ocb_bss_role::apply);
        CHECK(ocb_bss_role_change(dot11_type_ocb, basic_type_peer | basic_type_wired, sent) == ocb_bss_role::apply);
    }

    // Every combination of the bits read, and two it doesn't read: only an OCB-only peer (OCB,
    // peer, not ad-hoc, no AP, client or bridged role) is ever kept or ended, kept exactly when it
    // didn't send the frame
    const std::array<uint64_t, 4> d11_bits{dot11_type_ocb, dot11_type_adhoc, dot11_type_its, dot11_type_beacon_ap};
    const std::array<uint64_t, 4> basic_bits{basic_type_peer, basic_type_client, basic_type_ap, basic_type_wired};
    unsigned int ignored = 0, ended = 0;

    for (unsigned int dm = 0; dm < (1U << d11_bits.size()); dm++) {
        for (unsigned int bm = 0; bm < (1U << basic_bits.size()); bm++) {
            uint64_t d11 = 0, basic = 0;
            for (size_t i = 0; i < d11_bits.size(); i++)
                if (dm & (1U << i))
                    d11 |= d11_bits[i];
            for (size_t i = 0; i < basic_bits.size(); i++)
                if (bm & (1U << i))
                    basic |= basic_bits[i];

            const bool ocb_peer = (d11 & dot11_type_ocb) && !(d11 & dot11_type_adhoc) && basic == basic_type_peer;

            for (bool sent : {false, true}) {
                const auto got = ocb_bss_role_change(d11, basic, sent);

                if (!ocb_peer)
                    CHECK(got == ocb_bss_role::apply);
                else if (!sent)
                    CHECK(got == ocb_bss_role::ignore);
                else
                    CHECK(got == ocb_bss_role::end_peer);

                ignored += got == ocb_bss_role::ignore;
                ended += got == ocb_bss_role::end_peer;
            }
        }
    }

    // OCB-only peers: {its, beacon} = 4, each kept when named and ended when it sent the frame
    CHECK(ignored == 4);
    CHECK(ended == 4);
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

static void test_claimed_roles() {
    // Every combination of the bits the guard and the roles read: a refused device always
    // names at least one role, and an allowed one never does
    const uint64_t dot11_bits[] = {dot11_type_beacon_ap, dot11_type_adhoc, dot11_type_probe_ap,
        dot11_type_mbssid, dot11_type_ocb, dot11_type_its};
    const uint64_t basic_bits[] = {basic_type_ap, basic_type_client, basic_type_wired, basic_type_peer};

    for (unsigned int dm = 0; dm < (1u << std::size(dot11_bits)); dm++) {
        uint64_t d = 0;
        for (size_t i = 0; i < std::size(dot11_bits); i++)
            if (dm & (1u << i))
                d |= dot11_bits[i];

        for (unsigned int bm = 0; bm < (1u << std::size(basic_bits)); bm++) {
            uint64_t b = 0;
            for (size_t i = 0; i < std::size(basic_bits); i++)
                if (bm & (1u << i))
                    b |= basic_bits[i];

            CHECK(ocb_allowed(d, b) == (ocb_claimed_roles(d, b) == 0));
        }
    }

    CHECK(ocb_claimed_roles(dot11_type_beacon_ap, 0) == claim_ap);
    CHECK(ocb_claimed_roles(dot11_type_probe_ap, 0) == claim_ap);
    CHECK(ocb_claimed_roles(dot11_type_mbssid, 0) == claim_ap);
    CHECK(ocb_claimed_roles(0, basic_type_ap) == claim_ap);
    CHECK(ocb_claimed_roles(0, basic_type_client) == claim_client);
    CHECK(ocb_claimed_roles(0, basic_type_wired) == claim_bridged);
    CHECK(ocb_claimed_roles(0, basic_type_peer) == claim_peer);
    CHECK(ocb_claimed_roles(dot11_type_adhoc, basic_type_peer) == claim_peer);
    CHECK(ocb_claimed_roles(dot11_type_beacon_ap, basic_type_client | basic_type_wired) ==
            (claim_ap | claim_client | claim_bridged));

    // An OCB or ITS station alone claims nothing
    CHECK(ocb_claimed_roles(dot11_type_ocb, basic_type_peer) == 0);
    CHECK(ocb_claimed_roles(dot11_type_ocb | dot11_type_its, basic_type_peer) == 0);
    CHECK(ocb_claimed_roles(0, 0) == 0);
}

static void test_messages() {
    CHECK(message_from_port(2001) == its_message::cam);
    CHECK(message_from_port(2002) == its_message::denm);
    CHECK(message_from_port(2003) == its_message::mapem);
    CHECK(message_from_port(2004) == its_message::spatem);
    CHECK(message_from_port(2006) == its_message::ivim);
    CHECK(message_from_port(2009) == its_message::cpm);
    CHECK(message_from_port(2018) == its_message::vam);

    // Ports next to them, other assigned ports and no BTP header (0) are "other"
    for (uint16_t p : {0, 2000, 2005, 2007, 2008, 2010, 2017, 2019, 0xffff})
        CHECK(message_from_port(p) == its_message::other);

    CHECK(station_type_name(0) == "unknown");
    CHECK(station_type_name(5) == "passenger car");
    CHECK(station_type_name(15) == "roadside unit");
    for (unsigned int st = 16; st < 256; st++)
        CHECK(station_type_name(static_cast<uint8_t>(st)) == "reserved");
    for (unsigned int st = 0; st < 16; st++)
        CHECK(!station_type_name(static_cast<uint8_t>(st)).empty() &&
                station_type_name(static_cast<uint8_t>(st)) != "reserved");
}

static_assert(device_kind_of(15) == device_kind::roadside);
static_assert(device_kind_name(device_kind::station) == "ITS Station");

static void test_device_kinds() {
    const std::pair<uint8_t, device_kind> want[] = {
        {0, device_kind::station}, {1, device_kind::vru}, {2, device_kind::vru},
        {3, device_kind::vehicle}, {4, device_kind::vehicle}, {5, device_kind::vehicle},
        {6, device_kind::vehicle}, {7, device_kind::vehicle}, {8, device_kind::vehicle},
        {9, device_kind::vehicle}, {10, device_kind::vehicle}, {11, device_kind::vehicle},
        {12, device_kind::vru}, {13, device_kind::vru}, {14, device_kind::vehicle},
        {15, device_kind::roadside},
    };
    static_assert(std::size(want) == 16);

    for (const auto& [st, k] : want)
        CHECK(device_kind_of(st) == k);

    // Reserved types show as a plain ITS station
    for (unsigned int st = 16; st < 256; st++)
        CHECK(device_kind_of(static_cast<uint8_t>(st)) == device_kind::station);

    CHECK(device_kind_name(device_kind::station) == "ITS Station");
    CHECK(device_kind_name(device_kind::vehicle) == "ITS Vehicle");
    CHECK(device_kind_name(device_kind::vru) == "ITS VRU");
    CHECK(device_kind_name(device_kind::roadside) == "ITS Roadside Unit");

    // Every kind indexes the phy's type table and has its own name
    constexpr uint8_t sample[device_kind_count] = {0, 5, 1, 15};
    for (size_t a = 0; a < device_kind_count; a++) {
        CHECK(static_cast<size_t>(device_kind_of(sample[a])) == a);
        for (size_t b = a + 1; b < device_kind_count; b++)
            CHECK(device_kind_name(static_cast<device_kind>(a)) != device_kind_name(static_cast<device_kind>(b)));
    }
}

static bool near(double a, double b) {
    return a - b < 1e-9 && b - a < 1e-9;
}

static void test_position() {
    // 30 S 140 W, 13.89 m/s (50.004 km/h), heading 90.0
    auto p = position_from_pv(-300000000, -1400000000, 1389, 900);
    CHECK(p.has_value());
    if (p) {
        CHECK(near(p->lat, -30.0));
        CHECK(near(p->lon, -140.0));
        CHECK(near(p->speed_kmh, 50.004));
        CHECK(p->heading.has_value() && near(*p->heading, 90.0));
    }

    // Reversing: the speed's magnitude
    p = position_from_pv(-300000000, -1400000000, -1389, 900);
    CHECK(p && near(p->speed_kmh, 50.004));
    p = position_from_pv(1, 1, -16384, 0);
    CHECK(p && near(p->speed_kmh, 16384 * 0.036));
    p = position_from_pv(1, 1, 16383, 0);
    CHECK(p && near(p->speed_kmh, 16383 * 0.036));

    // Heading: 0 is north and known, 3600 is north again, above it unknown (not north)
    p = position_from_pv(1, 1, 0, 0);
    CHECK(p && p->heading.has_value() && near(*p->heading, 0));
    p = position_from_pv(1, 1, 0, 3599);
    CHECK(p && p->heading.has_value() && near(*p->heading, 359.9));
    p = position_from_pv(1, 1, 0, 3600);
    CHECK(p && p->heading.has_value() && near(*p->heading, 0));
    for (uint16_t h : {3601, 4000, 0x7fff, 0xffff}) {
        p = position_from_pv(1, 1, 0, h);
        CHECK(p && !p->heading.has_value());
    }

    // Range edges; the CDD "unavailable" values (900000001, 1800000001) are just past them
    CHECK(position_from_pv(900000000, 1800000000, 0, 0).has_value());
    CHECK(position_from_pv(-900000000, -1800000000, 0, 0).has_value());
    CHECK(!position_from_pv(900000001, 0, 0, 0).has_value());
    CHECK(!position_from_pv(-900000001, 1, 0, 0).has_value());
    CHECK(!position_from_pv(1, 1800000001, 0, 0).has_value());
    CHECK(!position_from_pv(1, -1800000001, 0, 0).has_value());
    CHECK(!position_from_pv(INT32_MIN, INT32_MIN, 0, 0).has_value());
    CHECK(!position_from_pv(INT32_MAX, INT32_MAX, 0, 0).has_value());

    // 0/0 is no position; one axis at 0 is
    CHECK(!position_from_pv(0, 0, 100, 100).has_value());
    CHECK(position_from_pv(0, 1, 0, 0).has_value());
    CHECK(position_from_pv(1, 0, 0, 0).has_value());
}

// CAM / DENM values: position check, altitude and DENM termination
static void test_pdu_values() {
    CHECK(position_ok(-300000000, -1400000000));
    CHECK(position_ok(900000000, 1800000000) && position_ok(-900000000, -1800000000));
    CHECK(!position_ok(900000001, 1));
    CHECK(!position_ok(1, 1800000001));
    CHECK(!position_ok(0, 0));
    CHECK(position_ok(0, 1));

    // cm to m; the v2 out-of-range markers and unavailable (800001) are no altitude
    auto a = altitude_from_cam(12345);
    CHECK(a && near(*a, 123.45));
    a = altitude_from_cam(0);
    CHECK(a && near(*a, 0));
    a = altitude_from_cam(-99999);
    CHECK(a && near(*a, -999.99));
    a = altitude_from_cam(799999);
    CHECK(a && near(*a, 7999.99));
    for (int32_t cm : {-100000, 800000, 800001, INT32_MIN, INT32_MAX})
        CHECK(!altitude_from_cam(cm).has_value());

    CHECK(denm_termination(false, 0) == 0);
    CHECK(denm_termination(false, 1) == 0);
    CHECK(denm_termination(true, 0) == 1);
    CHECK(denm_termination(true, 1) == 2);
    CHECK(denm_termination(true, 255) == 2);
}

// The packet carries only summarize()'s fields: each comes from a part that decoded whole
static void test_summarize() {
    its_uper::result r;
    auto s = summarize(r);
    CHECK(!s.error && !s.cam && !s.cam_basic && !s.denm && s.station_id == 0);

    r.st = its_uper::status::truncated;
    CHECK(summarize(r).error);
    r.st = its_uper::status::wrong_message;
    CHECK(summarize(r).error);
    r.st = its_uper::status::unknown_version;
    CHECK(!summarize(r).error);

    // A CAM header, cut before its basic container
    r = {};
    r.st = its_uper::status::truncated;
    r.kind = its_uper::message::cam;
    r.header_valid = true;
    r.hdr.station_id = 0xa0000001;
    r.cam.station_type = 8;
    r.cam.position.altitude = 12345;
    s = summarize(r);
    CHECK(s.error && s.cam && !s.cam_basic && s.station_id == 0xa0000001);
    CHECK(s.cam_station_type == 0 && s.cam_altitude == 0 && !s.denm);

    r.st = its_uper::status::ok;
    r.cam.basic_valid = true;
    s = summarize(r);
    CHECK(!s.error && s.cam && s.cam_basic && s.cam_station_type == 8 && s.cam_altitude == 12345);

    // Not a CAM without a valid header
    r.header_valid = false;
    CHECK(!summarize(r).cam && summarize(r).station_id == 0);

    // A DENM: management, then the situation's cause
    r = {};
    r.kind = its_uper::message::denm;
    r.header_valid = true;
    r.hdr.station_id = 0xc0000003;
    auto& d = r.denm;
    d.action_station_id = 0xc0000003;
    d.action_sequence = 4;
    d.detection_time = (1ULL << 42) - 1;
    d.reference_time = 1ULL << 32;
    d.termination_present = true;
    d.termination = 1;
    d.station_type = 15;
    d.event_position.lat = -325000000;
    d.event_position.lon = -1425000000;
    d.cause = 2;
    d.subcause = 3;
    CHECK(!summarize(r).denm);

    d.management_valid = true;
    s = summarize(r);
    CHECK(s.denm && !s.cam && s.station_id == 0 && s.action_station_id == 0xc0000003 && s.action_sequence == 4);
    CHECK(s.detection_time == (1ULL << 42) - 1 && s.reference_time == 1ULL << 32);
    CHECK(s.denm_termination == 2 && s.denm_station_type == 15);
    CHECK(s.event_lat == -325000000 && s.event_lon == -1425000000);
    CHECK(!s.denm_cause_valid && s.denm_cause == 0 && s.denm_subcause == 0);

    d.situation_valid = true;
    s = summarize(r);
    CHECK(s.denm_cause_valid && s.denm_cause == 2 && s.denm_subcause == 3);
    CHECK(s.denm_validity == 0 && s.denm_event_position);

    // Validity as decoded, and the event position only when in range
    d.validity_duration = its_uper::validity_duration_default;
    CHECK(summarize(r).denm_validity == 600);
    d.validity_duration = 86400;
    d.event_position.lat = its_uper::latitude_max;
    s = summarize(r);
    CHECK(s.denm_validity == 86400 && !s.denm_event_position);

    // What the hazard warning table gets
    const auto h = hazard_denm(s);
    CHECK(h.originator == 0xc0000003 && h.sequence == 4 && h.termination == its_hazard::termination_negate);
    CHECK(h.detection_time == (1ULL << 42) - 1 && h.reference_time == 1ULL << 32 && h.validity_s == 86400);
    CHECK(h.cause_valid && h.cause == 2 && h.subcause == 3 && !h.event_position_valid);
    CHECK(h.event_lat == its_uper::latitude_max && h.event_lon == -1425000000);
    d.event_position.lat = -325000000;

    r.kind = its_uper::message::cam;
    CHECK(!summarize(r).denm);

    // The DENM's own header station id, apart from the CAM-only station id
    r.kind = its_uper::message::denm;
    r.hdr.station_id = 0xd0000004;
    s = summarize(r);
    CHECK(s.denm && s.denm_station_id == 0xd0000004 && s.station_id == 0 && s.action_station_id == 0xc0000003);
    r.kind = its_uper::message::cam;
    CHECK(summarize(r).denm_station_id == 0);
}

static uint8_t hex_digit(char c) {
    return static_cast<uint8_t>(c <= '9' ? c - '0' : c - 'a' + 10);
}

static std::vector<uint8_t> vector_pdu(std::string_view name) {
    std::vector<uint8_t> pdu;
    for (const auto& v : uper_vectors) {
        if (name != v.name)
            continue;
        const std::string_view hex(v.pdu_hex);
        for (size_t i = 0; i + 1 < hex.size(); i += 2)
            pdu.push_back(static_cast<uint8_t>(hex_digit(hex[i]) << 4 | hex_digit(hex[i + 1])));
    }
    CHECK(!pdu.empty());
    return pdu;
}

static bool cam_ignored(const pdu_summary& s) {
    return s.cam_misplaced && !s.cam && !s.cam_basic && s.station_id == 0 && s.cam_station_type == 0 &&
        s.cam_altitude == 0;
}

// Raw units a metre north on the sphere distance_m uses
constexpr double raw_per_m = 1e7 / 111195.08;

static void test_misplaced_cam() {
    constexpr int32_t lat = -300000000, lon = -1400000000;
    constexpr uint16_t cam_port = its_uper::port_cam;

    // The limit itself, both ways, and across the date line
    CHECK(!sender_position_conflicts(lat, lon, lat, lon));
    for (int sign : {-1, 1}) {
        const auto at = [&](double m) { return lat + sign * static_cast<int32_t>(m * raw_per_m); };
        CHECK(!sender_position_conflicts(at(999), lon, lat, lon));
        CHECK(sender_position_conflicts(at(1001), lon, lat, lon));
        CHECK(sender_position_conflicts(lat, lon, at(1001), lon));
    }
    CHECK(!sender_position_conflicts(1, 1799999000, 1, -1799999000));
    CHECK(sender_position_conflicts(-900000000, -1800000000, 900000000, 1800000000));

    // Either position unavailable, out of range or 0/0: nothing to compare
    const std::pair<int32_t, int32_t> none[] = {
        {0, 0}, {900000001, lon}, {lat, 1800000001}, {INT32_MIN, INT32_MIN}, {INT32_MAX, INT32_MAX},
    };
    for (const auto& [la, lo] : none) {
        CHECK(!sender_position_conflicts(la, lo, lat, lon));
        CHECK(!sender_position_conflicts(lat, lon, la, lo));
    }

    // A good CAM at the sender, then from a sender elsewhere, then one without a position
    const auto good = vector_pdu("cam_v2_vehicle");
    auto r = its_uper::decode(good, cam_port);
    auto s = summarize(r, lat, lon);
    CHECK(!s.error && !s.cam_misplaced && s.cam && s.cam_basic && s.cam_station_type == 5);
    CHECK(s.station_id == 0x12345678 && s.cam_altitude == 12345);
    s = summarize(r, lat + 200000, lon);
    CHECK(!s.error && cam_ignored(s));
    s = summarize(r, 0, 0);
    CHECK(!s.cam_misplaced && s.cam_basic);

    // The same CAM with 6 bytes added after generationDeltaTime: still in range, a pedestrian
    auto shifted = good;
    shifted.insert(shifted.begin() + 8, {0x00, 0x10, 0x00, 0x00, 0x00, 0x2a});
    r = its_uper::decode(shifted, cam_port);
    CHECK(r.st == its_uper::status::ok && r.cam.basic_valid && r.cam.station_type == 1);
    CHECK(position_ok(r.cam.position.lat, r.cam.position.lon));
    s = summarize(r, lat, lon);
    CHECK(!s.error && cam_ignored(s));
    // The packet's type then comes from its GN address
    CHECK(station_type_of(s, 5).source == station_type_source::gn && station_type_of(s, 5).type == 5);

    // Every cut: ignored exactly once the position is whole, and a cut CAM stays an error
    for (size_t bits = 0; bits <= shifted.size() * 8; bits++) {
        r = its_uper::decode_bits(shifted, bits, cam_port);
        s = summarize(r, lat, lon);
        CHECK(s.cam_misplaced == r.cam.basic_valid);
        CHECK(!s.cam_misplaced || cam_ignored(s));
        CHECK(s.error == its_uper::is_error(r.st));
    }

    // A DENM's event can be anywhere
    r = its_uper::decode(vector_pdu("denm_v2_full"), its_uper::port_denm);
    s = summarize(r, -lat, lon);
    CHECK(s.denm && !s.cam_misplaced);
}

static pdu_summary cam_pdu(uint8_t st) {
    pdu_summary p;
    p.cam = true;
    p.cam_basic = true;
    p.cam_station_type = st;
    return p;
}

static pdu_summary denm_pdu(uint8_t st, uint32_t header_id, uint32_t action_id) {
    pdu_summary p;
    p.denm_header = true;
    p.denm_originator_valid = true;
    p.denm = true;
    p.denm_station_type = st;
    p.denm_station_id = header_id;
    p.action_station_id = action_id;
    return p;
}

// What handle_its_source keeps for a newest packet
static station_type_claim apply_type(station_type_claim stored, const pdu_summary& pdu, uint8_t gn_type) {
    const auto c = station_type_of(pdu, gn_type);
    stored = stored_type_for(pdu, stored);
    return station_type_replaces(c, stored) ? c : stored;
}

static bool is(station_type_claim c, station_type_source s, uint8_t t) {
    return c.source == s && c.type == t;
}

static void test_station_type() {
    using src = station_type_source;
    constexpr uint32_t self = 0xc0000003;
    constexpr uint32_t other = 0xe0000005;

    CHECK(station_type_source_name(src::cam) == "cam");
    CHECK(station_type_source_name(src::denm) == "denm");
    CHECK(station_type_source_name(src::gn) == "gn");
    CHECK(station_type_source_name(src::none).empty());
    for (auto s : {src::none, src::gn, src::denm, src::cam})
        CHECK(station_type_source_from_name(station_type_source_name(s)) == s);
    CHECK(station_type_source_from_name("CAM") == src::none);
    CHECK(station_type_source_from_name("cam ") == src::none);
    CHECK(station_type_source_from_name("x") == src::none);

    // One packet: CAM over DENM over GN, an unknown type from a higher source giving way
    pdu_summary both = cam_pdu(5);
    both.denm = true;
    both.denm_station_type = 15;
    both.denm_station_id = self;
    both.action_station_id = self;
    CHECK(is(station_type_of(both, 6), src::cam, 5));
    both.cam_station_type = 0;
    CHECK(is(station_type_of(both, 6), src::denm, 15));
    CHECK(is(station_type_of(denm_pdu(15, self, self), 6), src::denm, 15));
    CHECK(is(station_type_of(denm_pdu(0, self, self), 6), src::gn, 6));
    CHECK(is(station_type_of(denm_pdu(0, self, self), 0), src::denm, 0));
    CHECK(is(station_type_of(cam_pdu(0), 0), src::cam, 0));
    CHECK(is(station_type_of(pdu_summary{}, 9), src::gn, 9));
    CHECK(is(station_type_of(pdu_summary{}, 0), src::gn, 0));
    // A CAM cut before its basic container gives no type
    pdu_summary cut = cam_pdu(8);
    cut.cam_basic = false;
    CHECK(is(station_type_of(cut, 6), src::gn, 6));
    // Another station's DENM repeated (keep-alive forwarding): its type isn't the sender's
    CHECK(is(station_type_of(denm_pdu(9, self, other), 0), src::gn, 0));
    CHECK(is(station_type_of(denm_pdu(9, other, self), 5), src::gn, 5));
    // Only a management container that decoded counts
    pdu_summary nomgmt = denm_pdu(9, self, self);
    nomgmt.denm = false;
    CHECK(is(station_type_of(nomgmt, 0), src::gn, 0));

    // CAM then DENM: the DENM doesn't replace the CAM's type; another CAM does
    station_type_claim st;
    st = apply_type(st, cam_pdu(5), 0);
    CHECK(is(st, src::cam, 5));
    st = apply_type(st, denm_pdu(15, self, self), 0);
    CHECK(is(st, src::cam, 5));
    st = apply_type(st, pdu_summary{}, 6);
    CHECK(is(st, src::cam, 5));
    st = apply_type(st, cam_pdu(6), 0);
    CHECK(is(st, src::cam, 6));

    // DENM then CAM
    st = {};
    st = apply_type(st, pdu_summary{}, 0);
    CHECK(is(st, src::gn, 0));
    st = apply_type(st, denm_pdu(15, self, self), 0);
    CHECK(is(st, src::denm, 15));
    st = apply_type(st, denm_pdu(8, self, self), 0);
    CHECK(is(st, src::denm, 8));
    st = apply_type(st, cam_pdu(5), 0);
    CHECK(is(st, src::cam, 5));
    st = apply_type(st, denm_pdu(15, self, self), 0);
    CHECK(is(st, src::cam, 5));

    // A repeated DENM is ignored, before and after the station's own
    st = {};
    st = apply_type(st, denm_pdu(9, self, other), 0);
    CHECK(is(st, src::gn, 0));
    st = apply_type(st, denm_pdu(15, self, self), 0);
    CHECK(is(st, src::denm, 15));
    st = apply_type(st, denm_pdu(9, self, other), 3);
    CHECK(is(st, src::denm, 15));

    // GN: a known type replaces unknown and another GN type, and an unknown one clears nothing
    st = {};
    st = apply_type(st, pdu_summary{}, 5);
    CHECK(is(st, src::gn, 5));
    st = apply_type(st, pdu_summary{}, 0);
    CHECK(is(st, src::gn, 5));
    st = apply_type(st, pdu_summary{}, 7);
    CHECK(is(st, src::gn, 7));
    st = apply_type(st, denm_pdu(15, self, self), 0);
    st = apply_type(st, pdu_summary{}, 0);
    CHECK(is(st, src::denm, 15));

    // An unknown type from any source never replaces a known one, and a known one from any
    // source replaces unknown
    st = apply_type({}, cam_pdu(5), 0);
    st = apply_type(st, cam_pdu(0), 0);
    CHECK(is(st, src::cam, 5));
    st = apply_type({}, cam_pdu(0), 0);
    CHECK(is(st, src::cam, 0));
    st = apply_type(st, pdu_summary{}, 6);
    CHECK(is(st, src::gn, 6));

    // A stored record with no source (restored without one) takes any claim
    CHECK(station_type_replaces({src::gn, 0}, {src::none, 15}));

    // Unknown everywhere: the higher source's label stays
    CHECK(!station_type_replaces({src::gn, 0}, {src::cam, 0}));
    CHECK(station_type_replaces({src::cam, 0}, {src::gn, 0}));
    st = apply_type({}, cam_pdu(0), 0);
    st = apply_type(st, pdu_summary{}, 0);
    CHECK(is(st, src::cam, 0));
    CHECK(station_type_rank({src::none, 15}) == 0);
    CHECK(station_type_rank({src::cam, 0}) == 0);
    CHECK(station_type_rank({src::gn, 255}) == 1);
    CHECK(station_type_rank({src::cam, 255}) == 3);
}

// A misplaced CAM drops the type an earlier CAM gave: that one may never have been checked
static void test_misplaced_type() {
    using src = station_type_source;
    constexpr int32_t lat = -300000000, lon = -1400000000;
    constexpr uint32_t self = 0x12345678;

    auto bytes = vector_pdu("cam_v2_vehicle");
    const auto good = its_uper::decode(bytes, its_uper::port_cam);
    bytes.insert(bytes.begin() + 8, {0x00, 0x10, 0x00, 0x00, 0x00, 0x2a});
    const auto shifted = its_uper::decode(bytes, its_uper::port_cam);

    // Shifted CAMs from a station without a position (0/0 or unavailable), then with one: a car,
    // or unknown when its GN address names no type
    for (const auto& [la, lo] : {std::pair<int32_t, int32_t>{0, 0}, {900000001, 1800000001}}) {
        for (const uint8_t gn_type : std::array<uint8_t, 2>{5, 0}) {
            auto st = apply_type({}, summarize(shifted, la, lo), gn_type);
            CHECK(is(st, src::cam, 1));
            st = apply_type(st, summarize(shifted, lat, lon), gn_type);
            CHECK(is(st, src::gn, gn_type));
            st = apply_type(st, summarize(shifted, lat, lon), gn_type);
            CHECK(is(st, src::gn, gn_type));
            // One that passes sets it again
            st = apply_type(st, summarize(good, lat, lon), gn_type);
            CHECK(is(st, src::cam, 5));
        }
    }

    // Only a CAM's type is dropped, and only by a misplaced CAM
    const auto bad = summarize(shifted, lat, lon);
    auto st = apply_type({}, denm_pdu(15, self, self), 0);
    st = apply_type(st, bad, 5);
    CHECK(is(st, src::denm, 15));
    st = apply_type(apply_type({}, cam_pdu(6), 0), pdu_summary{}, 5);
    CHECK(is(st, src::cam, 6));
    CHECK(is(stored_type_for(bad, {src::gn, 5}), src::gn, 5));
    CHECK(is(stored_type_for(bad, {src::cam, 1}), src::none, 0));
}

static void test_unsigned() {
    using sec = its_gn::security;

    const auto cam = cam_pdu(5);
    const auto denm = denm_pdu(5, 1, 1);

    for (const auto& pdu : {cam, denm}) {
        CHECK(unsigned_message(sec::none, pdu));
        // An envelope around unsecured data carries no signature
        CHECK(unsigned_message(sec::unsecured_data, pdu));
        CHECK(!unsigned_message(sec::signed_data, pdu));
    }

    // A CAM ignored for its position keeps nothing else, but it was still sent unsigned
    pdu_summary misplaced;
    misplaced.cam_misplaced = true;
    CHECK(unsigned_message(sec::none, misplaced));
    CHECK(unsigned_message(sec::unsecured_data, misplaced));
    CHECK(!unsigned_message(sec::signed_data, misplaced));

    // Other messages, and packets whose message didn't decode
    for (const auto s : {sec::none, sec::unsecured_data, sec::signed_data})
        CHECK(!unsigned_message(s, pdu_summary{}));

    // A DENM repeated for another station isn't its sender's own
    CHECK(!unsigned_message(sec::none, denm_pdu(5, 1, 2)));

    // Only the header read: a CAM, and a DENM whose originator isn't known, still count
    its_uper::result r;
    r.header_valid = true;
    r.hdr.station_id = 1;
    r.st = its_uper::status::unknown_version;
    r.kind = its_uper::message::cam;
    CHECK(unsigned_message(sec::none, summarize(r)));
    r.kind = its_uper::message::denm;
    CHECK(unsigned_message(sec::none, summarize(r)) && !summarize(r).denm);
    CHECK(!unsigned_message(sec::signed_data, summarize(r)));

    // Cut in the management container, after the originator
    r.st = its_uper::status::truncated;
    r.denm_originator_valid = true;
    r.denm_originator = 1;
    CHECK(unsigned_message(sec::none, summarize(r)));
    r.denm_originator = 2;
    CHECK(!unsigned_message(sec::none, summarize(r)));
    r.header_valid = false;
    CHECK(!unsigned_message(sec::none, summarize(r)));
}

static void test_once_alert() {
    constexpr uint64_t t = 5'000'000;
    constexpr auto retry = once_alert::retry_usec;

    once_alert a;
    CHECK(a.due(0) && a.due(t));

    // Rate limited: not marked, and tried again only after a second
    a.refused(t);
    CHECK(!a.due(t) && !a.due(t + retry - 1) && a.due(t + retry));

    // Two stations queue on the last slot; the one whose alert wasn't raised tries again
    once_alert b;
    a.mark();
    b.mark();
    CHECK(!a.due(t + retry) && !b.due(t + retry));
    b.refused(t + retry);
    CHECK(!a.due(UINT64_MAX));
    CHECK(!b.due(t + retry) && b.due(t + 2 * retry));
    b.mark();
    CHECK(!b.due(UINT64_MAX));
}

static void test_newer() {
    CHECK(newer_or_same(10, 0));
    CHECK(newer_or_same(10, 10));
    CHECK(!newer_or_same(9, 10));
    CHECK(newer_or_same(UINT64_MAX, UINT64_MAX - 1));
    // A time that can't take part never wins, not even the first time
    CHECK(!newer_or_same(0, 0));

    constexpr int64_t now = 1'790'000'000;
    CHECK(merge_usec(now, 5, now) == 1'790'000'000'000'005ULL);
    CHECK(merge_usec(now + max_future_s, 0, now) == static_cast<uint64_t>(now + max_future_s) * 1'000'000);
    CHECK(merge_usec(now + max_future_s + 1, 0, now) == 0);
    // libpcap's 1960 for seconds from 2^31 on, and bad microsecond counts
    CHECK(merge_usec(-1, 0, now) == 0);
    CHECK(merge_usec(INT32_MIN, 0, now) == 0);
    CHECK(merge_usec(now, -1, now) == 0);
    CHECK(merge_usec(now, 1'000'000, now) == 0);
    CHECK(merge_usec(now, 999'999, now) == 1'790'000'000'999'999ULL);
    CHECK(merge_usec(0, 1, now) == 1);

    // One far-future frame doesn't hold the station: it never applies, so the next real one does
    uint64_t last = merge_usec(now - 10, 0, now);
    const uint64_t future = merge_usec(now + 86400 * 365, 0, now);
    CHECK(!newer_or_same(future, last));
    CHECK(newer_or_same(merge_usec(now - 5, 0, now), last));
}

int main() {
    test_wildcard();
    test_is_ocb();
    test_ocb_allowed();
    test_bss_role();
    test_stored_frames();
    test_claimed_roles();
    test_messages();
    test_device_kinds();
    test_position();
    test_pdu_values();
    test_summarize();
    test_misplaced_cam();
    test_station_type();
    test_misplaced_type();
    test_unsigned();
    test_once_alert();
    test_newer();

    if (failures) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }

    printf("its_classify_test: all passed\n");
    return 0;
}
