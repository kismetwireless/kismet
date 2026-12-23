/*
    This file is part of Kismet

    Kismet is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

    Kismet is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with Kismet; if not, write to the Free Software
    Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
*/

#ifndef __PHY_80211_ASSOCIDS_H__
#define __PHY_80211_ASSOCIDS_H__

#include "config.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include "wire_order.h"

// Single-frame checks for the alerts on the SAEnguine MediaTek mt_wifi attacks
// (https://subjective.work/blog/saenguine/en.html): pure functions over the captured bytes
// and lengths of one frame, with no tracker state.  Reads are bounded by the captured view;
// lengths as sent are only compared ("longer than"), and "shorter than" needs an uncut frame.
namespace dot11_ids {

inline constexpr std::string_view saenguine_url = "https://subjective.work/blog/saenguine/en.html";
// The follow-up research on the same driver
inline constexpr std::string_view piskuit_url = "https://subjective.work/blog/piskuit/en.html";

namespace detail {
    constexpr uint8_t u8(std::string_view v, size_t pos) {
        return static_cast<uint8_t>(v[pos]);
    }

    inline uint16_t le16(std::string_view v, size_t pos) {
        return kismet::load_le<uint16_t>(reinterpret_cast<const uint8_t *>(v.data()) + pos);
    }

    // Byte by byte, so it's usable in constant expressions
    constexpr uint16_t be16(std::string_view v, size_t pos) {
        const std::array<uint8_t, 2> b{u8(v, pos), u8(v, pos + 1)};
        return kismet::load_be<uint16_t>(std::span<const uint8_t, 2>{b});
    }

    constexpr uint32_t be32(std::string_view v, size_t pos) {
        const std::array<uint8_t, 4> b{u8(v, pos), u8(v, pos + 1), u8(v, pos + 2), u8(v, pos + 3)};
        return kismet::load_be<uint32_t>(std::span<const uint8_t, 4>{b});
    }
}

// The 802.11 frame's captured and sent lengths
struct frame_lengths {
    // In the buffer
    size_t captured = 0;
    // As sent: what was captured plus what the capture cut, which can include an FCS
    uint64_t wire = 0;
    // Captured as long as it was sent
    bool uncut = false;
};

// chunk_len is the 802.11 frame in the buffer, link_len the link frame it came from (capture
// headers and any FCS included), original_len that link frame's length on the air
constexpr frame_lengths measure_frame(size_t chunk_len, size_t link_len, uint64_t original_len) {
    frame_lengths r;
    r.captured = chunk_len;
    r.wire = chunk_len;
    r.uncut = original_len <= link_len;

    if (!r.uncut) {
        const uint64_t missing = original_len - link_len;
        r.wire = missing > UINT64_MAX - r.wire ? UINT64_MAX : r.wire + missing;
    }

    return r;
}

// Robust action categories, which PMF protects: 802.11-2020 Table 9-51, and Protected HE (31)
// from 802.11ax-2021
constexpr bool robust_category(uint8_t category) {
    switch (category) {
        case 0: case 1: case 2: case 3: case 5: case 6: case 8: case 9: case 10:
        case 13: case 14: case 16: case 18: case 19: case 23: case 24: case 25:
        case 27: case 28: case 29: case 31: case 126:
            return true;
        default:
            return false;
    }
}

// The category error bit (a returned frame); mt_wifi dispatches on the low 7 bits, so a robust
// category with it set reaches the robust handlers without PMF (SAEnguine 3.5)
inline constexpr uint8_t category_error_bit = 0x80;

constexpr bool error_bit_robust_category(uint8_t category) {
    return (category & category_error_bit) != 0 &&
        robust_category(static_cast<uint8_t>(category & ~category_error_bit));
}

// Action frame categories and codes the checks look at (802.11-2020 9.6)
inline constexpr uint8_t category_spectrum_mgmt = 0;
inline constexpr uint8_t category_qos = 1;
inline constexpr uint8_t category_public = 4;
inline constexpr uint8_t category_radio_measurement = 5;
inline constexpr uint8_t category_ft = 6;
inline constexpr uint8_t category_sa_query = 8;
inline constexpr uint8_t category_protected_dual_public = 9;
inline constexpr uint8_t category_wnm = 10;
inline constexpr uint8_t category_vht = 21;

inline constexpr uint8_t ft_action_request = 1;
inline constexpr uint8_t ft_action_response = 2;
inline constexpr uint8_t public_action_gas_initial_request = 10;
inline constexpr uint8_t rm_action_neighbor_request = 4;
inline constexpr uint8_t wnm_action_btm_query = 6;
inline constexpr uint8_t wnm_action_sleep_mode_request = 16;
inline constexpr uint8_t wnm_action_notification_request = 26;
inline constexpr uint8_t vht_action_group_id_management = 1;

// Legitimate FT requests are under about 400 bytes; the article's overflow is 1057
inline constexpr uint64_t ft_body_long = 1000;
// Category, action, dialog token, and the notification type or the BTM query reason
inline constexpr size_t wnm_body_min = 4;
// GAS query lengths from here on wrap mt_wifi's buffer arithmetic
inline constexpr uint16_t gas_query_len_max = 0xff00;
inline constexpr uint8_t element_advertisement_protocol = 108;
inline constexpr size_t ssid_len_max = 32;
// Category, action, 8 bytes of membership status and 16 of user positions
inline constexpr uint64_t vht_group_id_body_len = 26;

enum class action_fault : uint8_t {
    none,
    // FT request or response body of 1000 bytes or more
    ft_long,
    // WNM notification request body under 4 bytes
    wnm_notify_short,
    // BSS transition management query body under 4 bytes
    btm_query_short,
    // GAS initial request query length of 0xff00 or more, or past the end of the frame
    gas_query_len,
    // Neighbor report request (category 0x85) with an SSID over 32 bytes
    nbr_ssid_long,
    // WNM notification request with address 3 all zero
    wnm_notify_zero_a3,
    // VHT group ID management sent by a station to its AP
    vht_gid_to_ap,
    // VHT group ID management body other than 26 bytes
    vht_gid_len,
};

struct action_frame {
    // The body after the 802.11 header as captured, starting with the category; never the
    // body of a protected frame
    std::string_view body;
    // The body's length as sent
    uint64_t body_wire_len = 0;
    bool uncut = false;
    // Address 1 is address 3 (the BSSID) and address 2 isn't: a station sending to its AP
    bool to_ap = false;
    // Address 1 is an individual address
    bool a1_unicast = false;
    bool a3_zero = false;
};

struct action_result {
    action_fault fault = action_fault::none;
    // The length the fault is about
    uint64_t value = 0;
};

// The declared length of the first SSID element of a neighbor report request (category,
// action, dialog token, then optional elements); only element headers have to be captured
inline std::optional<uint8_t> nbr_request_ssid_len(std::string_view body) {
    size_t pos = 3;

    while (pos + 2 <= body.size()) {
        const auto len = detail::u8(body, pos + 1);

        if (detail::u8(body, pos) == 0)
            return len;

        pos += 2 + len;
    }

    return std::nullopt;
}

inline action_result check_gas_initial_request(const action_frame& f) {
    // Category, action, dialog token, advertisement protocol element, query request length
    // (2, little endian), query request
    const auto& b = f.body;

    if (b.size() < 5 || detail::u8(b, 3) != element_advertisement_protocol)
        return {};

    const size_t len_pos = 5 + detail::u8(b, 4);

    if (len_pos + 2 > b.size())
        return {};

    const uint16_t query_len = detail::le16(b, len_pos);

    if (query_len >= gas_query_len_max)
        return {action_fault::gas_query_len, query_len};

    if (f.uncut && query_len > b.size() - (len_pos + 2))
        return {action_fault::gas_query_len, query_len};

    return {};
}

inline action_result check_action(const action_frame& f) {
    if (f.body.size() < 2)
        return {};

    const auto category = detail::u8(f.body, 0);
    const auto action = detail::u8(f.body, 1);
    const auto low_category = static_cast<uint8_t>(category & ~category_error_bit);

    switch (low_category) {
        case category_ft:
            if ((action == ft_action_request || action == ft_action_response) &&
                    f.body_wire_len >= ft_body_long)
                return {action_fault::ft_long, f.body_wire_len};
            break;

        case category_wnm:
            if (action == wnm_action_notification_request) {
                if (f.uncut && f.body.size() < wnm_body_min)
                    return {action_fault::wnm_notify_short, f.body.size()};

                if (f.a3_zero)
                    return {action_fault::wnm_notify_zero_a3, 0};
            } else if (action == wnm_action_btm_query && f.uncut && f.body.size() < wnm_body_min) {
                return {action_fault::btm_query_short, f.body.size()};
            }
            break;

        case category_public:
            if (action == public_action_gas_initial_request)
                return check_gas_initial_request(f);
            break;

        case category_radio_measurement:
            // Category 5 itself is LONGSSID's
            if (category != low_category && action == rm_action_neighbor_request) {
                const auto ssid_len = nbr_request_ssid_len(f.body);

                if (ssid_len.has_value() && *ssid_len > ssid_len_max)
                    return {action_fault::nbr_ssid_long, *ssid_len};
            }
            break;

        case category_vht:
            // A returned (error bit) group ID frame is a station answering its AP
            if (category != low_category || action != vht_action_group_id_management)
                break;

            if (f.to_ap)
                return {action_fault::vht_gid_to_ap, f.body_wire_len};

            // Only whole frames: the sent length of a cut frame can include an FCS
            if (f.uncut && (f.body_wire_len > vht_group_id_body_len ||
                        f.body.size() < vht_group_id_body_len))
                return {action_fault::vht_gid_len, f.body_wire_len};
            break;

        default:
            break;
    }

    return {};
}

struct category_action {
    uint8_t category = 0;
    uint8_t action = 0;
};

// Robust requests and reports a station sends its AP (802.11-2020 9.6).  An AP sends the report
// actions only in answer to that station's own request, which the station handles, so a station
// returning an AP's frame with the error bit set doesn't carry one of these.  Robust actions an
// AP starts aren't listed, so error-bit frames carrying them raise nothing.  Not listed either:
// DLS request (2/0), which the AP relays to the peer station, and WNM notification request
// (10/26), which Passpoint APs send
inline constexpr auto sta_originated_actions = std::to_array<category_action>({
    {category_spectrum_mgmt, 1},                            // measurement report
    {category_spectrum_mgmt, 3},                            // TPC report
    {category_qos, 0},                                      // ADDTS request
    {category_radio_measurement, 1},                        // radio measurement report
    {category_radio_measurement, 3},                        // link measurement report
    {category_radio_measurement, rm_action_neighbor_request},
    {category_ft, ft_action_request},
    {category_ft, 3},                                       // FT confirm
    // An AP sends SA queries only to PMF clients, which handle them and never return them
    {category_sa_query, 0},                                 // SA query request
    {category_sa_query, 1},                                 // SA query response
    {category_protected_dual_public, public_action_gas_initial_request},
    {category_protected_dual_public, 12},                   // GAS comeback request
    {category_wnm, wnm_action_btm_query},
    {category_wnm, 8},                                      // BSS transition management response
    {category_wnm, 9},                                      // FMS request
    {category_wnm, 13},                                     // TFS request
    {category_wnm, wnm_action_sleep_mode_request},
    {category_wnm, 18},                                     // TIM broadcast request
    {category_wnm, 23},                                     // DMS request
});

constexpr bool sta_originated_action(uint8_t low_category, uint8_t action) {
    for (const auto& a : sta_originated_actions)
        if (a.category == low_category && a.action == action)
            return true;

    return false;
}

// Every entry robust, and none listed twice
constexpr bool sta_originated_actions_valid() {
    for (size_t i = 0; i < sta_originated_actions.size(); i++) {
        const auto& a = sta_originated_actions[i];

        if (!robust_category(a.category))
            return false;

        for (size_t j = i + 1; j < sta_originated_actions.size(); j++)
            if (sta_originated_actions[j].category == a.category &&
                    sta_originated_actions[j].action == a.action)
                return false;
    }

    return true;
}

static_assert(sta_originated_actions_valid());

// UNPROTROBUSTACTION: an unprotected robust action with the error bit set, which mt_wifi
// handles by its low 7 bits without PMF (SAEnguine 3.5), that a station sent to its AP
// (unicast), carrying a request or report a station sends
constexpr bool check_unprot_robust_action(uint8_t category, uint8_t action, bool sta_to_ap) {
    return sta_to_ap && error_bit_robust_category(category) &&
        sta_originated_action(static_cast<uint8_t>(category & ~category_error_bit), action);
}

// Spectrum management measurement reports (802.11-2020 9.6.2.3, 9.4.2.21): a Measurement Report
// element holds the token, report mode and type, then for a basic report the channel, start time
// (8), duration (2) and the map, whose bit 3 says radar was detected (9.4.2.21.2)
inline constexpr uint8_t spectrum_action_measurement_report = 1;
inline constexpr uint8_t element_measurement_report = 39;
inline constexpr size_t measurement_report_type_pos = 2;
inline constexpr uint8_t measurement_type_basic = 0;
inline constexpr size_t basic_report_map_pos = 14;
inline constexpr uint8_t basic_report_map_radar = 0x08;

// A Measurement Report element in a measurement report body (category, action, dialog token,
// then elements) that is a basic report with Radar set, its map read inside the element and
// inside what was captured
constexpr bool measurement_report_radar(std::string_view body) {
    size_t pos = 3;

    while (pos + 2 <= body.size()) {
        const auto len = detail::u8(body, pos + 1);
        const size_t map_pos = pos + 2 + basic_report_map_pos;

        if (detail::u8(body, pos) == element_measurement_report && len > basic_report_map_pos &&
                map_pos < body.size() &&
                detail::u8(body, pos + 2 + measurement_report_type_pos) == measurement_type_basic &&
                (detail::u8(body, map_pos) & basic_report_map_radar))
            return true;

        pos += 2 + len;
    }

    return false;
}

// RADARREPORT: an unprotected measurement report (category 0, so not the error-bit form
// UNPROTROBUSTACTION reports) from a station to its AP saying it detected radar; a forged one
// makes the AP leave its DFS channel and block it for 30 minutes (SAEnguine)
constexpr bool check_radar_report(const action_frame& f) {
    return f.to_ap && f.a1_unicast && f.body.size() >= 2 &&
        detail::u8(f.body, 0) == category_spectrum_mgmt &&
        detail::u8(f.body, 1) == spectrum_action_measurement_report && measurement_report_radar(f.body);
}

struct action_checks {
    // MTWIFIACTIONLEN
    action_result len;
    // UNPROTROBUSTACTION, only when len found no fault, so one frame raises one of the two
    bool unprot_robust = false;
    // The frame passes UNPROTROBUSTACTION's checks but len found a fault: raised only when
    // MTWIFIACTIONLEN can't raise (disabled or rate limited), so the frame isn't left silent
    bool unprot_robust_len_fault = false;
    // RADARREPORT; category 0 has no MTWIFIACTIONLEN fault or error bit, so it stands alone
    bool radar_report = false;
};

inline action_checks check_action_frame(const action_frame& f) {
    action_checks r;
    r.len = check_action(f);
    r.radar_report = check_radar_report(f);

    // Positive evidence in the first two bytes, so judged on cut frames too
    if (f.body.size() < 2 || !check_unprot_robust_action(detail::u8(f.body, 0),
                detail::u8(f.body, 1), f.to_ap && f.a1_unicast))
        return r;

    if (r.len.fault == action_fault::none)
        r.unprot_robust = true;
    else
        r.unprot_robust_len_fault = true;

    return r;
}

inline constexpr uint8_t element_ssid = 0;
inline constexpr uint8_t element_rsn = 48;
// 802.11-2020 9.4.2.46: MDID and FT capability and policy
inline constexpr uint8_t element_mobility_domain = 54;
inline constexpr uint8_t mobility_domain_len = 3;
inline constexpr uint8_t element_ht_operation = 61;
inline constexpr uint8_t element_extension = 255;
inline constexpr uint8_t extension_owe_dh = 32;
inline constexpr uint8_t extension_fils_session = 4;
inline constexpr uint8_t ht_operation_len = 22;
inline constexpr uint8_t element_vendor = 221;

// Vendor element OUIs and types: WPS (Microsoft 00:50:F2 type 4) and Wi-Fi Direct P2P (WFA
// 50:6F:9A type 9)
inline constexpr std::string_view wps_oui_type{"\x00\x50\xf2\x04", 4};
inline constexpr std::string_view p2p_oui_type{"\x50\x6f\x9a\x09", 4};
// WFA RSN Override elements (WPA3 compatibility mode, Wi-Fi 7): RSNE override 1 and 2 carry the
// SAE, SAE-EXT and FT AKMs the RSN element leaves out for older clients; the RSNXE override
// comes with them
inline constexpr std::string_view rsne_override_oui_type{"\x50\x6f\x9a\x29", 4};
inline constexpr std::string_view rsne_override_2_oui_type{"\x50\x6f\x9a\x2a", 4};
inline constexpr std::string_view rsnxe_override_oui_type{"\x50\x6f\x9a\x2b", 4};
// The WFA OUI the last four share, and their type bytes
inline constexpr std::string_view wfa_oui{"\x50\x6f\x9a", 3};
inline constexpr uint8_t wfa_type_p2p = 0x09;
inline constexpr uint8_t wfa_type_rsne_override = 0x29;
inline constexpr uint8_t wfa_type_rsne_override_2 = 0x2a;
inline constexpr uint8_t wfa_type_rsnxe_override = 0x2b;
static_assert(p2p_oui_type.substr(0, 3) == wfa_oui && static_cast<uint8_t>(p2p_oui_type[3]) == wfa_type_p2p);
static_assert(rsne_override_oui_type.substr(0, 3) == wfa_oui &&
        static_cast<uint8_t>(rsne_override_oui_type[3]) == wfa_type_rsne_override);
static_assert(rsne_override_2_oui_type.substr(0, 3) == wfa_oui &&
        static_cast<uint8_t>(rsne_override_2_oui_type[3]) == wfa_type_rsne_override_2);
static_assert(rsnxe_override_oui_type.substr(0, 3) == wfa_oui &&
        static_cast<uint8_t>(rsnxe_override_oui_type[3]) == wfa_type_rsnxe_override);

// A vendor element of oui_type, however short its body; dd 04 00 50 f2 04 is a WPS element
constexpr bool vendor_element_is(uint8_t tag, std::string_view body, std::string_view oui_type) {
    return tag == element_vendor && body.size() >= oui_type.size() &&
        body.substr(0, oui_type.size()) == oui_type;
}

// WPS attributes (WSC 2.0 12: big-endian type, length, value) across a frame's WPS elements
inline constexpr uint16_t wps_attr_version = 0x104a;
inline constexpr uint16_t wps_attr_request_type = 0x103a;
inline constexpr uint16_t wps_attr_uuid_e = 0x1047;
inline constexpr size_t wps_uuid_len = 16;

struct wps_attr_summary {
    // A whole Version and Request Type attribute, of length 1 or more
    bool version = false;
    bool request_type = false;
    // A whole UUID-E of 16 zero bytes
    bool zero_uuid = false;
};

// body: a WPS element body after its OUI and type.  An attribute running past the element ends
// the element's walk; the next WPS element starts a fresh one
constexpr void note_wps_attrs(wps_attr_summary& s, std::string_view body) {
    constexpr size_t attr_hdr_len = 4;
    size_t pos = 0;

    while (body.size() - pos >= attr_hdr_len) {
        const uint16_t type = detail::be16(body, pos);
        const size_t len = detail::be16(body, pos + 2);
        pos += attr_hdr_len;

        if (body.size() - pos < len)
            return;

        const auto value = body.substr(pos, len);
        if (type == wps_attr_version && len >= 1)
            s.version = true;
        else if (type == wps_attr_request_type && len >= 1)
            s.request_type = true;
        else if (type == wps_attr_uuid_e && len == wps_uuid_len &&
                value.find_first_not_of('\0') == std::string_view::npos)
            s.zero_uuid = true;

        pos += len;
    }
}

constexpr bool wps_attrs_malformed(const wps_attr_summary& s) {
    return !s.version || !s.request_type || s.zero_uuid;
}

// Elements the association checks look for anywhere in a frame
struct element_presence {
    bool wps = false;
    // Only walk_ies reads the attributes
    wps_attr_summary wps_attrs;
    bool p2p = false;
    bool ssid_seen = false;
    // The first SSID element is empty or all NUL
    bool hidden_ssid = false;
    // An RSN Override element of any type; its body isn't read
    bool rsn_override = false;
    // A Mobility Domain element of the valid length: the BSS offers FT, with or without RSN
    bool mobility_domain = false;
};

constexpr void note_presence(element_presence& p, uint8_t tag, std::string_view body) {
    if (tag == element_ssid) {
        if (!p.ssid_seen) {
            p.ssid_seen = true;
            p.hidden_ssid = body.find_first_not_of('\0') == std::string_view::npos;
        }
    } else if (tag == element_mobility_domain) {
        if (body.size() == mobility_domain_len)
            p.mobility_domain = true;
    } else if (vendor_element_is(tag, body, wps_oui_type)) {
        p.wps = true;
    } else if (tag == element_vendor && body.size() > wfa_oui.size() && body.substr(0, wfa_oui.size()) == wfa_oui) {
        switch (static_cast<uint8_t>(body[wfa_oui.size()])) {
            case wfa_type_p2p:
                p.p2p = true;
                break;
            case wfa_type_rsne_override:
            case wfa_type_rsne_override_2:
            case wfa_type_rsnxe_override:
                p.rsn_override = true;
                break;
            default:
                break;
        }
    }
}

// Whether an RSN element body lists a FILS AKM (00-0F-AC 14 to 17); false when the AKM list
// isn't all there
inline bool rsn_has_fils_akm(std::string_view rsn) {
    constexpr size_t suite_len = 4;
    constexpr size_t pairwise_pos = 6;

    if (rsn.size() < pairwise_pos + 2)
        return false;

    const size_t akm_pos = pairwise_pos + 2 + static_cast<size_t>(detail::le16(rsn, pairwise_pos)) * suite_len;
    if (rsn.size() < akm_pos + 2)
        return false;

    const size_t akms = detail::le16(rsn, akm_pos);
    if (rsn.size() - akm_pos - 2 < akms * suite_len)
        return false;

    for (size_t i = 0; i < akms; i++) {
        const auto suite = rsn.substr(akm_pos + 2 + i * suite_len, suite_len);
        const auto type = detail::u8(suite, 3);
        if (suite.substr(0, 3) == std::string_view("\x00\x0f\xac", 3) && type >= 14 && type <= 17)
            return true;
    }

    return false;
}

// Where an element walk may stop early
enum class ie_walk_end : uint8_t {
    body,
    // After a FILS Session element, when an earlier RSN element lists a FILS AKM: the rest of
    // a FILS (re)association frame is AES-SIV ciphertext
    fils_session,
};

inline constexpr size_t rsn_version_len = 2;

// Defined after summarize_rsn
inline bool rsn_names_wpa3(std::string_view rsn);

// What one walk over a frame's elements found; the views point into the walked bytes, so the
// caller keeps those alive
struct ie_walk {
    // The elements fill the body exactly, with no partial element at the end, or end with a
    // FILS Session element, where the walk stops
    bool clean = false;
    // The bodies of the first RSN element and the first OWE Diffie-Hellman parameter element
    // (from its extension id on), when they were captured whole
    std::optional<std::string_view> rsn;
    // Whole RSN elements, saturating; after the first, only those with a version field, so a
    // stray FCS read as elements rarely counts
    uint8_t rsn_count = 0;
    // A whole RSN element after the first names SAE or OWE or requires MFP
    bool later_rsn_wpa3 = false;
    std::optional<std::string_view> owe_dh;
    // The bodies of the first and last SSID elements, and how many there are, saturating
    std::optional<std::string_view> ssid;
    std::optional<std::string_view> ssid_last;
    uint8_t ssid_count = 0;
    // Whole OWE Diffie-Hellman parameter elements, saturating; for_each_owe_dh visits them all
    uint8_t owe_dh_count = 0;
    // The whole elements the walk read, from the start
    std::string_view walked;
    // The length of the first HT Operation element that isn't 22 bytes
    std::optional<uint8_t> bad_ht_op_len;
    // Elements found before the walk ended
    element_presence presence;
};

inline ie_walk walk_ies(std::string_view ies, ie_walk_end end = ie_walk_end::body) {
    ie_walk r;
    size_t pos = 0;
    bool fils = false;

    while (pos + 2 <= ies.size()) {
        const auto tag = detail::u8(ies, pos);
        const auto len = detail::u8(ies, pos + 1);

        if (pos + 2 + len > ies.size()) {
            r.walked = ies.substr(0, pos);
            return r;
        }

        const auto body = ies.substr(pos + 2, len);
        const bool owe_dh = tag == element_extension && len >= 1 && detail::u8(body, 0) == extension_owe_dh;

        if (owe_dh && r.owe_dh_count < UINT8_MAX)
            r.owe_dh_count++;

        if (tag == element_rsn && r.rsn_count < UINT8_MAX && (r.rsn_count == 0 || len >= rsn_version_len))
            r.rsn_count++;

        if (tag == element_rsn && r.rsn.has_value()) {
            r.later_rsn_wpa3 = r.later_rsn_wpa3 || rsn_names_wpa3(body);
        } else if (tag == element_rsn) {
            r.rsn = body;
            fils = end == ie_walk_end::fils_session && rsn_has_fils_akm(body);
        } else if (owe_dh && !r.owe_dh.has_value())
            r.owe_dh = body;
        else if (tag == element_ssid) {
            if (!r.ssid.has_value())
                r.ssid = body;
            r.ssid_last = body;
            if (r.ssid_count < UINT8_MAX)
                r.ssid_count++;
        } else if (tag == element_ht_operation && len != ht_operation_len && !r.bad_ht_op_len.has_value())
            r.bad_ht_op_len = len;

        note_presence(r.presence, tag, body);
        if (vendor_element_is(tag, body, wps_oui_type))
            note_wps_attrs(r.presence.wps_attrs, body.substr(wps_oui_type.size()));

        pos += 2 + len;

        if (fils && tag == element_extension && len >= 1 && detail::u8(body, 0) == extension_fils_session) {
            r.clean = true;
            r.walked = ies.substr(0, pos);
            return r;
        }
    }

    r.clean = pos == ies.size();
    r.walked = ies.substr(0, pos);
    return r;
}

// Calls f with the body (from the extension id on) of every OWE Diffie-Hellman parameter
// element the walk found whole, in order
template <typename F>
void for_each_owe_dh(const ie_walk& w, F&& f) {
    const auto ies = w.walked;
    size_t pos = 0;

    while (pos + 2 <= ies.size()) {
        const auto tag = detail::u8(ies, pos);
        const auto len = detail::u8(ies, pos + 1);

        if (pos + 2 + len > ies.size())
            return;

        const auto body = ies.substr(pos + 2, len);

        if (tag == element_extension && len >= 1 && detail::u8(body, 0) == extension_owe_dh)
            f(body);

        pos += 2 + len;
    }
}

// RSN element counts that claim more suites or PMKIDs than the element holds
enum class rsn_count_fault : uint8_t { none, pairwise, akm, pmkid };

struct rsn_count_check {
    rsn_count_fault fault = rsn_count_fault::none;
    uint16_t count = 0;
    // The bytes left in the element for the list
    size_t room = 0;
};

// RSNLOOP already reports pairwise counts over this (CVE-2017-9714)
inline constexpr uint16_t rsnloop_pairwise_count = 1024;

// The element body: version (2), group cipher (4), pairwise and AKM lists (2 byte count, 4 byte
// suites), capabilities (2), PMKIDs (2 byte count, 16 byte entries), group management cipher;
// it may end after any complete field (802.11-2020 9.4.2.24)
inline rsn_count_check check_rsn_counts(std::string_view rsn) {
    constexpr size_t suite_len = 4;
    constexpr size_t pmkid_len = 16;

    size_t pos = 6;

    const auto list = [&](rsn_count_fault which, size_t entry_len) -> std::optional<rsn_count_check> {
        const uint16_t count = detail::le16(rsn, pos);
        pos += 2;

        const size_t room = rsn.size() - pos;

        if (static_cast<size_t>(count) * entry_len > room)
            return rsn_count_check{which, count, room};

        pos += static_cast<size_t>(count) * entry_len;
        return std::nullopt;
    };

    for (const auto which : {rsn_count_fault::pairwise, rsn_count_fault::akm}) {
        if (rsn.size() < pos + 2)
            return {};

        if (const auto fault = list(which, suite_len))
            return *fault;
    }

    // Capabilities, then the PMKID count
    if (rsn.size() < pos + 4)
        return {};

    pos += 2;

    if (const auto fault = list(rsn_count_fault::pmkid, pmkid_len))
        return *fault;

    return {};
}

constexpr bool rsnloop_covers(const rsn_count_check& c) {
    return c.fault == rsn_count_fault::pairwise && c.count > rsnloop_pairwise_count;
}

// AKM suite classes (802.11-2020 Table 9-151)
namespace akm_flag {
    // PSK, FT-PSK, PSK-SHA256, FT-PSK-SHA384, PSK-SHA384
    inline constexpr uint8_t psk = 0x01;
    // SAE (8) and SAE with extended key (24), which authenticate with SAE (algorithm 3)
    inline constexpr uint8_t sae = 0x02;
    // FT over SAE (9, 25), which authenticates with FT (algorithm 2)
    inline constexpr uint8_t ft_sae = 0x04;
    inline constexpr uint8_t owe = 0x08;
    // 802.1X, FILS, other vendors' suites, and anything unknown
    inline constexpr uint8_t other = 0x10;
}

// AKM suites by the authentication algorithm they use, beside akm_flag's classes
namespace akm_auth_flag {
    // FT-802.1X (3), FT-PSK (4), FT-SAE (9), FT-802.1X-SHA384 (13, 22), FT-FILS (16, 17),
    // FT-PSK-SHA384 (19) and FT-SAE with extended key (25): FT authentication (algorithm 2)
    inline constexpr uint8_t ft = 0x01;
    // FILS-SHA256 (14), FILS-SHA384 (15) and FT-FILS (16, 17): FILS authentication (4-6)
    inline constexpr uint8_t fils = 0x02;
    // A later IEEE suite (0 or over 25) or a vendor suite, which may authenticate with any
    // algorithm.  Wi-Fi Easy Connect (DPP, 50-6F-9A:2) is known and uses open system, so it
    // sets no bit here
    inline constexpr uint8_t unknown = 0x04;
}

// Wi-Fi Easy Connect (DPP)
inline constexpr std::string_view akm_suite_dpp{"\x50\x6f\x9a\x02", 4};
inline constexpr uint32_t akm_suite_psk = 0x000fac02;

// A suite's akm_flag class and akm_auth_flag bits, from one read of its type
struct akm_classes {
    uint8_t akm = akm_flag::other;
    uint8_t auth = 0;
};

constexpr akm_classes classify_akm_suite(std::string_view suite) {
    constexpr uint8_t ieee_suite_max = 25;
    constexpr uint8_t ft = akm_auth_flag::ft;
    constexpr uint8_t fils = akm_auth_flag::fils;
    constexpr uint8_t unknown = akm_auth_flag::unknown;

    if (suite == akm_suite_dpp)
        return {};

    if (suite.size() != 4 || suite.substr(0, 3) != std::string_view("\x00\x0f\xac", 3))
        return {akm_flag::other, unknown};

    const uint8_t type = detail::u8(suite, 3);

    switch (type) {
        case 2: case 6: case 20:
            return {akm_flag::psk, 0};
        case 4: case 19:
            return {akm_flag::psk, ft};
        case 8: case 24:
            return {akm_flag::sae, 0};
        case 9: case 25:
            return {akm_flag::ft_sae, ft};
        case 18:
            return {akm_flag::owe, 0};
        case 3: case 13: case 22:
            return {akm_flag::other, ft};
        case 14: case 15:
            return {akm_flag::other, fils};
        case 16: case 17:
            return {akm_flag::other, ft | fils};
        case 0:
            return {akm_flag::other, unknown};
        default:
            return {akm_flag::other, type > ieee_suite_max ? unknown : uint8_t{0}};
    }
}

constexpr uint8_t classify_akm(std::string_view suite) {
    return classify_akm_suite(suite).akm;
}

constexpr uint8_t classify_akm_auth(std::string_view suite) {
    return classify_akm_suite(suite).auth;
}

inline constexpr uint16_t rsn_cap_mfpr = 0x0040;
inline constexpr uint16_t rsn_cap_mfpc = 0x0080;

// What the association checks read from an RSN element body
struct rsn_summary {
    // The AKM list was read whole
    bool akms_read = false;
    uint16_t akm_count = 0;
    // akm_flag bits of the listed suites
    uint8_t akms = 0;
    // akm_auth_flag bits of the listed suites
    uint8_t auth_akms = 0;
    // DPP is listed; akm_flag classes it as other
    bool dpp = false;
    // PSK (00-0F-AC:2) itself is listed, not only its class
    bool psk = false;
    // The first listed suites as read, OUI and type, for alert text; akm_count says how many
    // were listed
    static constexpr size_t akm_suites_kept = 4;
    std::array<uint32_t, akm_suites_kept> akm_suites{};
    // WEP-40 or WEP-104 group cipher
    bool group_wep = false;
    std::optional<uint16_t> capabilities;
    // The PMKID count when its field was captured, whether or not the list fits
    // (check_rsn_counts judges that)
    std::optional<uint16_t> pmkid_count;
    // The AKM list was read and fewer than 2 bytes are left where the capabilities or the PMKID
    // count would start, so the element names no PMKID; an AP reads a stray byte the same way
    bool pmkid_count_absent = false;
};

// The same layout check_rsn_counts reads, up to the capabilities; never reads past the body
inline rsn_summary summarize_rsn(std::string_view rsn) {
    constexpr size_t suite_len = 4;
    constexpr std::string_view ieee_oui{"\x00\x0f\xac", 3};

    rsn_summary r;
    size_t pos = 0;

    const auto room = [&](size_t n) { return rsn.size() - pos >= n; };
    const auto ends = [&]() { return pos == rsn.size(); };
    // A list's count, then its entries; false when they don't fit
    const auto list = [&](size_t entry_len, uint16_t& count) {
        if (!room(2))
            return false;
        count = detail::le16(rsn, pos);
        pos += 2;
        if (!room(static_cast<size_t>(count) * entry_len))
            return false;
        pos += static_cast<size_t>(count) * entry_len;
        return true;
    };

    // Version
    if (!room(2))
        return r;
    pos += 2;

    if (!ends()) {
        if (!room(suite_len))
            return r;
        const auto group = rsn.substr(pos, suite_len);
        r.group_wep = group.substr(0, 3) == ieee_oui && (detail::u8(group, 3) == 1 || detail::u8(group, 3) == 5);
        pos += suite_len;
    }

    uint16_t pairwise = 0;
    if (!ends() && !list(suite_len, pairwise))
        return r;

    if (!ends()) {
        const size_t akm_pos = pos + 2;
        if (!list(suite_len, r.akm_count))
            return r;
        r.akms_read = true;
        for (size_t i = 0; i < r.akm_count; i++) {
            const auto suite = rsn.substr(akm_pos + i * suite_len, suite_len);
            const auto c = classify_akm_suite(suite);
            r.akms |= c.akm;
            r.auth_akms |= c.auth;
            const uint32_t selector = detail::be32(suite, 0);
            r.dpp = r.dpp || suite == akm_suite_dpp;
            r.psk = r.psk || selector == akm_suite_psk;
            if (i < r.akm_suites.size())
                r.akm_suites[i] = selector;
        }
    }

    if (!room(2)) {
        r.pmkid_count_absent = true;
        return r;
    }

    r.capabilities = detail::le16(rsn, pos);
    pos += 2;

    if (room(2))
        r.pmkid_count = detail::le16(rsn, pos);
    else
        r.pmkid_count_absent = true;

    return r;
}

// SAE or OWE among the AKMs, or MFP required: WPS goes with neither
constexpr bool rsn_names_wpa3(const rsn_summary& r) {
    return (r.akms_read && (r.akms & (akm_flag::sae | akm_flag::ft_sae | akm_flag::owe))) ||
        (r.capabilities.value_or(0) & rsn_cap_mfpr);
}

inline bool rsn_names_wpa3(std::string_view rsn) {
    return rsn_names_wpa3(summarize_rsn(rsn));
}

// MULTIAKMASSOC: an RSN element in a (re)association request, or its copy in message 2 of the
// 4-way handshake, listing several AKMs where a station selects one (802.11-2020
// 9.4.2.24.3).  mt_wifi accepts the request if any listed AKM is offered and stores them all
// on the station's record (PiSKuit)
enum class multi_akm_severity : uint8_t { none, low, high };

struct multi_akm_check {
    multi_akm_severity severity = multi_akm_severity::none;
    // What makes it high: DPP (zero-PMK login), OWE (zero-PMK login, OWE exchange on a
    // password network, or a reboot), SAE or FT over SAE without MFPC (the SAEnguine primer)
    bool dpp = false;
    bool owe = false;
    bool sae_nomfpc = false;
};

// The AKM list read whole, so a cut request counts.  An RSN element without the capabilities
// field has them all clear (9.4.2.24.1), and the walk only yields whole elements
constexpr multi_akm_check check_multi_akm(const rsn_summary& r) {
    if (!r.akms_read || r.akm_count <= 1)
        return {};

    multi_akm_check c;
    c.dpp = r.dpp;
    c.owe = r.akms & akm_flag::owe;
    c.sae_nomfpc = (r.akms & (akm_flag::sae | akm_flag::ft_sae)) && !(r.capabilities.value_or(0) & rsn_cap_mfpc);
    c.severity = (c.dpp || c.owe || c.sae_nomfpc) ? multi_akm_severity::high : multi_akm_severity::low;
    return c;
}

// How many of akm_suites hold listed suites; none unless the list was read whole
constexpr size_t akm_suites_held(const rsn_summary& r) {
    return r.akms_read ? std::min<size_t>(r.akm_count, r.akm_suites.size()) : 0;
}

// The listed suites as OUI:type ("00-0F-AC:2, 50-6F-9A:2"), the first akm_suites_kept of them,
// then "and N more"
inline std::string akm_suites_text(const rsn_summary& r) {
    constexpr std::string_view hex = "0123456789ABCDEF";
    const size_t shown = akm_suites_held(r);
    std::string s;

    if (!r.akms_read)
        return s;

    for (size_t i = 0; i < shown; i++) {
        const uint32_t v = r.akm_suites[i];

        if (i > 0)
            s += ", ";

        for (int shift = 28; shift >= 8; shift -= 4) {
            s += hex[(v >> shift) & 0xf];
            if (shift == 24 || shift == 16)
                s += '-';
        }

        s += ':';
        s += std::to_string(v & 0xff);
    }

    if (r.akm_count > shown)
        s += " and " + std::to_string(r.akm_count - shown) + " more";

    return s;
}

// What the association checks use from one frame's elements
struct element_summary {
    element_presence presence;
    bool rsn_present = false;
    // The first RSN element
    rsn_summary rsn;
    bool later_rsn_wpa3 = false;
    bool owe_dh = false;
};

inline element_summary summarize_elements(const ie_walk& w) {
    element_summary s;
    s.presence = w.presence;
    s.rsn_present = w.rsn.has_value();
    if (w.rsn.has_value())
        s.rsn = summarize_rsn(*w.rsn);
    s.later_rsn_wpa3 = w.later_rsn_wpa3;
    s.owe_dh = w.owe_dh.has_value();
    return s;
}

// What a BSS advertises, from its uncut beacons and probe responses with a clean element walk
namespace bss_flag {
    inline constexpr uint16_t rsn = 0x0002;
    inline constexpr uint16_t akm_psk = 0x0004;
    // SAE, SAE with extended key, and FT over either
    inline constexpr uint16_t akm_sae = 0x0008;
    inline constexpr uint16_t akm_owe = 0x0010;
    inline constexpr uint16_t akm_other = 0x0020;
    inline constexpr uint16_t group_wep = 0x0040;
    inline constexpr uint16_t mfpc = 0x0080;
    inline constexpr uint16_t mfpr = 0x0100;
    // akm_auth_flag classes: FT, FILS, and suites that may use any algorithm, which an RSN
    // Override element also stands for, since its AKMs aren't read.  A Mobility Domain element
    // also sets akm_ft: FT works on open networks too
    inline constexpr uint16_t akm_ft = 0x1000;
    inline constexpr uint16_t akm_fils = 0x2000;
    inline constexpr uint16_t akm_unknown = 0x8000;
    // The RSN element's AKM list wasn't read whole: neither the AKMs nor the group cipher are known
    inline constexpr uint16_t akm_unread = 0x4000;
    inline constexpr uint16_t rsn_bits = rsn | akm_psk | akm_sae | akm_owe | akm_other | group_wep | mfpc | mfpr |
        akm_ft | akm_fils | akm_unknown | akm_unread;
    // Only beacons set these: a beacon was seen, the SSID is hidden (a probe response names
    // it), and WPS and P2P, which are judged from beacons
    inline constexpr uint16_t beaconed = 0x0001;
    inline constexpr uint16_t p2p = 0x0200;
    inline constexpr uint16_t hidden = 0x0400;
    inline constexpr uint16_t wps = 0x0800;
    inline constexpr uint16_t beacon_only = beaconed | p2p | hidden | wps;
}

constexpr uint16_t bss_profile_flags(const element_summary& e, bool beacon) {
    uint16_t f = 0;

    if (e.rsn_present) {
        f |= bss_flag::rsn;

        if (e.rsn.akms & akm_flag::psk)
            f |= bss_flag::akm_psk;
        if (e.rsn.akms & (akm_flag::sae | akm_flag::ft_sae))
            f |= bss_flag::akm_sae;
        if (e.rsn.akms & akm_flag::owe)
            f |= bss_flag::akm_owe;
        if (e.rsn.akms & akm_flag::other)
            f |= bss_flag::akm_other;
        if (e.rsn.auth_akms & akm_auth_flag::ft)
            f |= bss_flag::akm_ft;
        if (e.rsn.auth_akms & akm_auth_flag::fils)
            f |= bss_flag::akm_fils;
        if (e.rsn.auth_akms & akm_auth_flag::unknown)
            f |= bss_flag::akm_unknown;
        if (!e.rsn.akms_read)
            f |= bss_flag::akm_unread;
        if (e.rsn.group_wep)
            f |= bss_flag::group_wep;
        if (e.rsn.capabilities.value_or(0) & rsn_cap_mfpc)
            f |= bss_flag::mfpc;
        if (e.rsn.capabilities.value_or(0) & rsn_cap_mfpr)
            f |= bss_flag::mfpr;
    }

    if (e.presence.rsn_override)
        f |= bss_flag::akm_unknown;
    if (e.presence.mobility_domain)
        f |= bss_flag::akm_ft;

    if (beacon) {
        f |= bss_flag::beaconed;
        if (e.presence.p2p)
            f |= bss_flag::p2p;
        if (e.presence.hidden_ssid)
            f |= bss_flag::hidden;
        if (e.presence.wps)
            f |= bss_flag::wps;
    }

    return f;
}

// A probe response keeps what only beacons say, and after a beacon changes nothing: anyone can
// send one from the BSSID, and an open, non-P2P or transition-mode profile would quiet the WPS
// checks.  Before any beacon, the last probe response sets the RSN bits
constexpr uint16_t merge_bss_profile(uint16_t old_flags, uint16_t new_flags, bool beacon) {
    if (beacon)
        return new_flags;

    if (old_flags & bss_flag::beaconed)
        return old_flags;

    return static_cast<uint16_t>((new_flags & ~bss_flag::beacon_only) | (old_flags & bss_flag::beacon_only));
}

// The profile after one beacon or probe response.  What's missing only counts in an uncut frame
// with a clean walk; a WPS element the walk reached in an uncut beacon counts whatever follows it
constexpr uint16_t next_bss_profile(uint16_t old_flags, const element_summary& e, bool beacon, bool uncut,
        bool walk_clean) {
    if (!uncut)
        return old_flags;

    if (walk_clean)
        return merge_bss_profile(old_flags, bss_profile_flags(e, beacon), beacon);

    if (beacon && e.presence.wps)
        return static_cast<uint16_t>(old_flags | bss_flag::wps);

    return old_flags;
}

// WPSASSOCBYPASS: a (re)association request with a WPS element that no WPS enrollee sends, or
// to a BSS that expects none; mt_wifi skips its RSN checks for such requests (SAEnguine 3.1.1).
// Checked in this order, one fault per request
enum class wps_assoc_fault : uint8_t {
    none,
    // (a) Without a whole Version or Request Type attribute, or with an all-zero UUID-E
    malformed_wps,
    // (b) With an RSN element naming SAE or OWE or requiring MFP, where WPS isn't allowed;
    // medium for a transition-mode client's SAE join with an enrollee's WPS element
    wps_with_wpa3_rsn,
    // (d) Without RSN, to a BSS that allows only SAE and OWE or requires MFP
    wps_to_wpa3_bss,
    // (c) With any other RSN element; WPS enrollees send none
    wps_with_rsn,
    // (e) Without RSN, to an RSN BSS whose last clean beacon carried no WPS element
    wps_to_rsn_bss_without_wps,
};

struct wps_assoc_check {
    wps_assoc_fault fault = wps_assoc_fault::none;
    // At the alert's high severity; medium otherwise
    bool high = false;
};

// A transition-mode client joining with SAE: one RSN element naming SAE without OWE or MFPR, an
// enrollee's WPS attributes, to a BSS beaconing PSK, SAE and WPS
constexpr bool wps_sae_transition_join(const element_summary& req, uint16_t bss) {
    constexpr uint16_t transition_wps = bss_flag::beaconed | bss_flag::akm_psk | bss_flag::akm_sae | bss_flag::wps;

    return req.rsn_present && !req.later_rsn_wpa3 && req.rsn.akms_read &&
        (req.rsn.akms & (akm_flag::sae | akm_flag::ft_sae)) && !(req.rsn.akms & akm_flag::owe) &&
        !(req.rsn.capabilities.value_or(0) & rsn_cap_mfpr) && !wps_attrs_malformed(req.presence.wps_attrs) &&
        (bss & transition_wps) == transition_wps;
}

// The BSS requires MFP, or allows only SAE and OWE, where WPA3 requires SAE clients to use MFP
constexpr bool bss_wpa3_only(uint16_t bss) {
    return ((bss & (bss_flag::akm_sae | bss_flag::akm_owe)) && !(bss & (bss_flag::akm_psk | bss_flag::akm_other))) ||
        (bss & bss_flag::mfpr);
}

// uncut: elements and attributes missing before any bad length are missing, as for an AP that
// stops there; what two whole elements show counts in a cut request too.  bss: the profile from
// the BSS's last clean beacon.  (a) and (b) are judged on the request alone, so no frame sent
// from the BSSID can quiet them, except a P2P group owner's beacons for (b)
constexpr wps_assoc_check check_wps_assoc(const element_summary& req, bool uncut, uint16_t bss) {
    using enum wps_assoc_fault;

    if (!req.presence.wps)
        return {};

    if (uncut && wps_attrs_malformed(req.presence.wps_attrs))
        return {malformed_wps, true};

    // Wi-Fi Direct provisioning and joins use WPS, to a group owner whose beacons say P2P
    if (req.presence.p2p && (bss & bss_flag::p2p))
        return {};

    if ((req.rsn_present && rsn_names_wpa3(req.rsn)) || req.later_rsn_wpa3)
        return {wps_with_wpa3_rsn, !wps_sae_transition_join(req, bss)};

    const bool beaconed = bss & bss_flag::beaconed;

    // The rest needs a clean beacon; an open or WEP network has no RSN checks to bypass
    if (!beaconed || !(bss & bss_flag::rsn))
        return {};

    const bool bss_wpa3 = bss_wpa3_only(bss);
    const bool bss_wps = bss & bss_flag::wps;

    if (uncut && !req.rsn_present && bss_wpa3)
        return {wps_to_wpa3_bss, !bss_wps};

    if (req.rsn_present)
        return {wps_with_rsn, bss_wpa3};

    if (uncut && !bss_wps)
        return {wps_to_rsn_bss_without_wps, false};

    return {};
}

// OWEASSOCCRASH: an uncut (re)association request selecting OWE (00-0F-AC:18) alone without an
// OWE Diffie-Hellman parameter element before any bad length, which is all an AP that stops at
// the first overrunning element sees.  mt_wifi dereferences the missing key and crashes on
// older firmware (SAEnguine 3.4.1); later firmware answers without one, and with MFPC set
// panics building message 1 (PiSKuit).  OWE among several AKMs is MULTIAKMASSOC's
enum class owe_assoc_fault : uint8_t { none, no_dh };

constexpr owe_assoc_fault check_owe_assoc(const element_summary& req, bool uncut) {
    if (!req.rsn_present || !req.rsn.akms_read || req.rsn.akm_count != 1 || !(req.rsn.akms & akm_flag::owe))
        return owe_assoc_fault::none;

    if (uncut && !req.owe_dh)
        return owe_assoc_fault::no_dh;

    return owe_assoc_fault::none;
}

// SAEASSOCNOMFP: a (re)association request selecting SAE without MFP capability, refused by
// the AP but leaving SAE set on mt_wifi's station record, the first step of the published
// zero-PMK attack (SAEnguine).  Legitimate SAE clients without MFP exist, so a single AKM is
// judged only against a network that requires MFP, or allows only SAE and OWE, where WPA3
// requires SAE clients to use MFP.  SAE among several AKMs is MULTIAKMASSOC's
enum class sae_nomfp_fault : uint8_t {
    none,
    // One AKM, SAE or FT over SAE, to a network that allows only SAE and OWE or requires MFP
    one_akm,
};

// The AKM list read whole and the capabilities present, so a cut request counts.  bss: the
// profile from the last clean beacon
constexpr sae_nomfp_fault sae_assoc_without_mfpc(const element_summary& req, uint16_t bss) {
    if (!req.rsn_present || !req.rsn.akms_read || req.rsn.akm_count != 1 ||
            !(req.rsn.akms & (akm_flag::sae | akm_flag::ft_sae)) ||
            !req.rsn.capabilities.has_value() || (*req.rsn.capabilities & rsn_cap_mfpc))
        return sae_nomfp_fault::none;

    if ((bss & bss_flag::beaconed) && bss_wpa3_only(bss))
        return sae_nomfp_fault::one_akm;

    return sae_nomfp_fault::none;
}

// Authentication algorithm numbers (802.11-2020 9.4.1.1)
inline constexpr uint16_t auth_alg_open = 0;
inline constexpr uint16_t auth_alg_shared_key = 1;
inline constexpr uint16_t auth_alg_ft = 2;
inline constexpr uint16_t auth_alg_sae = 3;
inline constexpr uint16_t auth_alg_fils_sk = 4;
inline constexpr uint16_t auth_alg_fils_sk_pfs = 5;
inline constexpr uint16_t auth_alg_fils_pk = 6;
inline constexpr uint16_t auth_alg_pasn = 7;
// 802.11bi (D2.0): 802.1X over authentication frames, and EPPKE
inline constexpr uint16_t auth_alg_8021x_auth_frames = 8;
inline constexpr uint16_t auth_alg_eppke = 9;
inline constexpr uint16_t auth_alg_vendor = 0xffff;

constexpr std::string_view auth_alg_name(uint16_t alg) {
    switch (alg) {
        case auth_alg_open: return "open system";
        case auth_alg_shared_key: return "shared key";
        case auth_alg_ft: return "FT";
        case auth_alg_sae: return "SAE";
        case auth_alg_fils_sk: return "FILS shared key";
        case auth_alg_fils_sk_pfs: return "FILS shared key with PFS";
        case auth_alg_fils_pk: return "FILS public key";
        case auth_alg_pasn: return "PASN";
        case auth_alg_8021x_auth_frames: return "802.1X over authentication frames";
        case auth_alg_eppke: return "EPPKE";
        case auth_alg_vendor: return "vendor specific";
        default: return "unassigned";
    }
}

// CLIENTREMOVAL: an authentication frame from a station naming an algorithm its network
// doesn't support; mt_wifi deletes the station's record for it, MFP or not (SAEnguine)
enum class client_removal_fault : uint8_t {
    none,
    // 10 to 0xfffe, unassigned
    unassigned_alg,
    // Shared key (1) to an RSN network without a WEP group cipher
    shared_key,
    // FT (2), SAE (3) or FILS (4-6) to a network whose AKMs include no suite that uses it; for
    // FT, without a Mobility Domain element either
    alg_not_offered,
    // Protected set, to an RSN network without a WEP group cipher; only shared key's third
    // frame is protected
    protected_auth,
};

// A beaconed RSN network whose group cipher is known and isn't WEP
constexpr bool bss_rsn_without_wep(uint16_t bss) {
    return (bss & bss_flag::beaconed) && (bss & bss_flag::rsn) && !(bss & (bss_flag::group_wep | bss_flag::akm_unread));
}

// alg: from an unprotected frame, any transaction sequence number; bss: the profile from the
// last clean beacon.  Open system, PASN, 802.11bi's 8 and 9, and vendor algorithms never count
constexpr client_removal_fault client_removal_auth(uint16_t alg, uint16_t bss) {
    using enum client_removal_fault;

    if (alg == auth_alg_open || (alg >= auth_alg_pasn && alg <= auth_alg_eppke) || alg == auth_alg_vendor)
        return none;

    if (alg > auth_alg_eppke)
        return unassigned_alg;

    if (alg == auth_alg_shared_key)
        return bss_rsn_without_wep(bss) ? shared_key : none;

    // The rest needs a clean beacon whose AKMs were read whole, none of unknown use; a network
    // without RSN lists none, and offers only FT, with a Mobility Domain element
    if (!(bss & bss_flag::beaconed) || (bss & (bss_flag::akm_unread | bss_flag::akm_unknown)))
        return none;

    const uint16_t offered = alg == auth_alg_ft ? bss_flag::akm_ft :
        alg == auth_alg_sae ? bss_flag::akm_sae : bss_flag::akm_fils;

    return (bss & offered) ? none : alg_not_offered;
}

// A protected authentication frame; its body is ciphertext and isn't read
constexpr client_removal_fault client_removal_protected(uint16_t bss) {
    return bss_rsn_without_wep(bss) ? client_removal_fault::protected_auth : client_removal_fault::none;
}

// Packet times for the checks that span frames, in microseconds since the epoch; 0 is never a
// time.  Nothing before 1970 or over a day past the wall clock is kept, so one future-dated
// frame can't hold a window open
inline constexpr uint64_t us_per_s = 1'000'000;
inline constexpr int64_t ids_future_skew_s = 86'400;

constexpr std::optional<uint64_t> ids_packet_time_us(int64_t sec, int64_t usec, int64_t wall_sec) {
    constexpr int64_t sec_max = INT64_MAX / static_cast<int64_t>(us_per_s);

    if (sec <= 0 || sec > sec_max || usec < 0 || usec >= static_cast<int64_t>(us_per_s) ||
            sec - ids_future_skew_s > wall_sec)
        return std::nullopt;

    return static_cast<uint64_t>(sec) * us_per_s + static_cast<uint64_t>(usec);
}

// SAEOPENLOGIN: open system authentication, then within 3 s a (re)association request selecting
// SAE alone with no PMKID, with no SAE authentication frame from the station, no SAE confirm
// from the AP and no request naming a PMKID between them.  A real SAE client authenticates
// with SAE, or names a cached PMKSA after open system authentication (802.11-2020 12.6.10.3),
// and falls back to SAE when the AP refuses it.  mt_wifi admits such a login with an all-zero
// PMK once an SAE exchange left SAE on the station's record (PiSKuit)
inline constexpr uint64_t sae_login_window_us = 3 * us_per_s;
// An SAE exchange this long before the open authentication is named in the text
inline constexpr uint64_t sae_login_prior_us = 60 * us_per_s;

// A frame's earliest and latest times, and the earliest at or after the open authentication (0
// for none), so one in the window still counts after a later one outside it.  Any order of an
// open authentication and two frames gives the same answer; with more frames before a newer
// open authentication, one between the earliest and latest can be missed
struct sae_login_mark {
    uint64_t earliest_us = 0;
    uint64_t latest_us = 0;
    uint64_t since_open_us = 0;
};

// Per client and BSSID; frames reordered across threads and sources give the same answer
struct sae_login_times {
    // Open system authentication, sequence 1, unprotected, from the client to the BSSID
    uint64_t open_auth_us = 0;
    // SAE authentication counted by classify_sae_login_auth
    sae_login_mark sae;
    // A (re)association request from the client naming a PMKID
    sae_login_mark pmkid;
    // The open authentication SAEOPENLOGIN last fired for, so a request's retries and repeats in
    // the same window don't fire again
    uint64_t alerted_open_us = 0;
};

// A newer open authentication keeps the earliest time at or after it, or else takes the earliest
// or latest time at or after it
constexpr void restart_mark(sae_login_mark& m, uint64_t t_o) {
    if (m.since_open_us >= t_o)
        return;

    m.since_open_us = m.earliest_us >= t_o ? m.earliest_us : m.latest_us >= t_o ? m.latest_us : 0;
}

constexpr void note_mark(sae_login_mark& m, uint64_t t_o, uint64_t t) {
    m.earliest_us = m.earliest_us == 0 ? t : std::min(m.earliest_us, t);
    m.latest_us = std::max(m.latest_us, t);

    if (t_o != 0 && t >= t_o && (m.since_open_us == 0 || t < m.since_open_us))
        m.since_open_us = t;
}

constexpr void note_open_auth(sae_login_times& s, uint64_t t) {
    if (t <= s.open_auth_us)
        return;

    s.open_auth_us = t;
    restart_mark(s.sae, t);
    restart_mark(s.pmkid, t);
}

constexpr void note_sae_auth(sae_login_times& s, uint64_t t) {
    note_mark(s.sae, s.open_auth_us, t);
}

constexpr void note_pmkid_assoc(sae_login_times& s, uint64_t t) {
    note_mark(s.pmkid, s.open_auth_us, t);
}

struct sae_login_check {
    bool fire = false;
    // From the open authentication to the request
    uint64_t delay_us = 0;
    // The latest SAE authentication came before the open authentication, this long
    std::optional<uint64_t> sae_before_us;
};

// assoc_us: the time of a request selecting SAE alone with no PMKID (sae_login_request).  Once
// per open authentication: the caller marks it with note_login_alerted
constexpr sae_login_check sae_open_login(const sae_login_times& s, uint64_t assoc_us) {
    const uint64_t t_o = s.open_auth_us;

    if (t_o == 0 || s.alerted_open_us == t_o || assoc_us < t_o || assoc_us - t_o > sae_login_window_us)
        return {};

    const auto between = [&](uint64_t t) { return t != 0 && t >= t_o && t <= assoc_us; };
    const auto in_window = [&](const sae_login_mark& m) { return between(m.latest_us) || between(m.since_open_us); };

    if (in_window(s.sae) || in_window(s.pmkid))
        return {};

    sae_login_check c;
    c.fire = true;
    c.delay_us = assoc_us - t_o;
    if (s.sae.latest_us != 0 && s.sae.latest_us < t_o)
        c.sae_before_us = t_o - s.sae.latest_us;
    return c;
}

constexpr void note_login_alerted(sae_login_times& s) {
    s.alerted_open_us = s.open_auth_us;
}

// The authentication frames the check records
enum class sae_login_auth : uint8_t { none, open, sae };

inline constexpr uint16_t auth_seq_sae_confirm = 2;

// alg, seq, status: from an unprotected frame; to_bssid: sent by the client to the BSSID;
// from_bssid: sent by the BSSID to the client.  Every SAE frame from the client counts; from
// the AP only a successful confirm, which a forged or refused commit doesn't bring.  No other
// algorithm counts, so frames the station sends can't quiet it
constexpr sae_login_auth classify_sae_login_auth(uint16_t alg, uint16_t seq, uint16_t status, bool to_bssid,
        bool from_bssid) {
    if (alg == auth_alg_open)
        return (to_bssid && seq == 1) ? sae_login_auth::open : sae_login_auth::none;

    if (alg != auth_alg_sae)
        return sae_login_auth::none;

    if (to_bssid || (from_bssid && seq == auth_seq_sae_confirm && status == 0))
        return sae_login_auth::sae;

    return sae_login_auth::none;
}

// The request names a PMKID: a count over 0, whether or not the list fits
constexpr bool request_names_pmkid(const element_summary& req) {
    return req.rsn_present && req.rsn.pmkid_count.value_or(0) > 0;
}

// The request selects SAE or SAE with extended key alone and names no PMKID: a count of 0, or
// an element ending before the count; FT over SAE authenticates with FT, and only a whole RSN
// element counts (walk_ies)
constexpr bool sae_login_request(const element_summary& req) {
    return req.rsn_present && req.rsn.akms_read && req.rsn.akm_count == 1 && req.rsn.akms == akm_flag::sae &&
        (req.rsn.pmkid_count == uint16_t{0} || (!req.rsn.pmkid_count.has_value() && req.rsn.pmkid_count_absent));
}

// The network's last clean beacon advertises SAE
constexpr bool sae_login_bss(uint16_t bss) {
    return (bss & bss_flag::beaconed) && (bss & bss_flag::akm_sae);
}

// ASSOCSSIDMISMATCH: an unprotected (re)association request to a BSSID naming an SSID the BSSID
// never advertised in a beacon or probe response.  mt_wifi and hostapd remove the station from
// the AP's other network it is associated with, MFP or not (PiSKuit)
struct assoc_ssid_known {
    // The request's SSID is in the advertised or responded SSID records
    bool matched = false;
    // A record names a non-empty, uncloaked SSID
    bool named = false;
};

// What a request's SSID element holds; only named can match a record, and every other one is a
// mismatch for a BSSID that named an SSID
enum class assoc_ssid_name : uint8_t { named, empty, all_nul, oversized, missing };

// body: the element's body, or none when the request has no SSID element
constexpr assoc_ssid_name classify_assoc_ssid(std::optional<std::string_view> body) {
    if (!body.has_value())
        return assoc_ssid_name::missing;
    if (body->empty())
        return assoc_ssid_name::empty;
    if (body->size() > ssid_len_max)
        return assoc_ssid_name::oversized;
    if (body->find_first_not_of('\0') == std::string_view::npos)
        return assoc_ssid_name::all_nul;
    return assoc_ssid_name::named;
}

// The text an alert prints for an SSID that isn't named
constexpr std::string_view assoc_ssid_label(assoc_ssid_name n) {
    switch (n) {
        case assoc_ssid_name::empty:
            return "(empty)";
        case assoc_ssid_name::all_nul:
            return "(all NUL bytes)";
        case assoc_ssid_name::oversized:
            return "(over 32 bytes)";
        case assoc_ssid_name::missing:
            return "(no SSID element)";
        case assoc_ssid_name::named:
            break;
    }
    return {};
}

// The walk read an SSID element, or read the whole request and found none.  The walk reads the
// elements an AP reads, so a bad element after the SSID doesn't hide it.  bss: the profile from
// the last clean beacon, which S1G beacons never set
constexpr bool assoc_ssid_checkable(uint16_t bss, uint8_t ssid_count, bool walk_clean) {
    return (bss & bss_flag::beaconed) && (ssid_count > 0 || walk_clean);
}

// The BSSID named some SSID, and never the request's
constexpr bool assoc_ssid_mismatch(const assoc_ssid_known& known) {
    return !known.matched && known.named;
}

// OWE Diffie-Hellman parameter elements (RFC 8110 4.3) mt_wifi copies without checking
enum class owe_dh_fault : uint8_t {
    none,
    // No room for the group
    too_short,
    // A known group whose public key isn't the size of its x coordinate
    key_len_mismatch,
    // An unknown group with a key longer than any known one
    unknown_group_long,
};

struct owe_dh_check {
    owe_dh_fault fault = owe_dh_fault::none;
    uint16_t group = 0;
    size_t key_len = 0;
    // The element's length, extension id included
    size_t element_len = 0;
};

// Element lengths from here up overflow mt_wifi's copy of the key
inline constexpr size_t owe_dh_overflow_len = 132;
inline constexpr size_t owe_dh_key_len_max = 66;

// x-only public key sizes of the OWE groups (RFC 8110 4.4)
constexpr std::optional<size_t> owe_group_key_len(uint16_t group) {
    switch (group) {
        case 19: return 32;
        case 20: return 48;
        case 21: return 66;
        default: return std::nullopt;
    }
}

constexpr bool owe_dh_overflow_range(size_t element_len) {
    return element_len >= owe_dh_overflow_len;
}

// body: the element body from the extension id on: extension id, group (2, little endian),
// public key
inline owe_dh_check check_owe_dh(std::string_view body) {
    owe_dh_check r;
    r.element_len = body.size();

    if (body.size() < 3) {
        r.fault = owe_dh_fault::too_short;
        return r;
    }

    r.group = detail::le16(body, 1);
    r.key_len = body.size() - 3;

    const auto want = owe_group_key_len(r.group);

    if (want.has_value()) {
        if (r.key_len != *want)
            r.fault = owe_dh_fault::key_len_mismatch;
    } else if (r.key_len > owe_dh_key_len_max) {
        r.fault = owe_dh_fault::unknown_group_long;
    }

    return r;
}

// The whole OWE Diffie-Hellman elements of a request, for MTWIFIIELEN and OWEDHBADPOINT: the
// first length fault, and the first and the last key of a known group's size (only the first
// when there's one), which are the keys the curve check reads
struct owe_dh_key {
    uint16_t group = 0;
    // The public key, after the group
    std::string_view key;
};

struct owe_dh_scan {
    std::optional<owe_dh_check> len_fault;
    std::array<owe_dh_key, 2> keys;
    size_t key_count = 0;
};

inline owe_dh_scan scan_owe_dh(const ie_walk& w) {
    owe_dh_scan r;

    for_each_owe_dh(w, [&r](std::string_view body) {
        const auto c = check_owe_dh(body);

        if (c.fault != owe_dh_fault::none) {
            if (!r.len_fault.has_value())
                r.len_fault = c;
            return;
        }

        if (!owe_group_key_len(c.group).has_value())
            return;

        r.keys[r.key_count == 0 ? 0 : 1] = owe_dh_key{c.group, body.substr(3)};
        r.key_count = r.key_count == 0 ? 1 : 2;
    });

    return r;
}

// EAPOL-Key frames (802.11-2020 12.7.2)
inline constexpr uint8_t eapol_descriptor_rsn = 2;
inline constexpr uint8_t eapol_descriptor_wpa = 254;

inline constexpr uint16_t key_info_version_mask = 0x0007;
inline constexpr uint16_t key_info_reserved_bits = 0x0030;
inline constexpr uint16_t key_info_ack = 0x0080;
inline constexpr uint16_t key_info_mic = 0x0100;
inline constexpr uint16_t key_info_request = 0x0800;
inline constexpr uint16_t key_info_encrypted_data = 0x1000;
// Versions 4 through 7 are reserved
inline constexpr uint16_t key_info_version_reserved_min = 4;

struct eapol_key {
    uint8_t descriptor_type = 0;
    uint16_t key_info = 0;
    // The first 16 bytes of the MIC field were captured, and are all zero
    bool mic_captured = false;
    bool mic_zero = false;
};

// payload: a data frame body after the 802.11 header, as captured
inline std::optional<eapol_key> parse_eapol_key(std::string_view payload) {
    // LLC/SNAP for 802.1X, then the EAPOL version, packet type, body length
    constexpr std::string_view llc{"\xaa\xaa\x03\x00\x00\x00\x88\x8e", 8};
    constexpr size_t type_pos = llc.size() + 1;
    constexpr uint8_t type_key = 3;
    constexpr size_t desc_pos = llc.size() + 4;
    // Descriptor type 1, key info 2, key length 2, replay counter 8, nonce 32, IV 16, RSC 8,
    // reserved 8, then the MIC
    constexpr size_t mic_pos = desc_pos + 77;
    constexpr size_t mic_len = 16;

    if (payload.size() < desc_pos + 3 || payload.substr(0, llc.size()) != llc ||
            detail::u8(payload, type_pos) != type_key)
        return std::nullopt;

    eapol_key k;
    k.descriptor_type = detail::u8(payload, desc_pos);

    if (k.descriptor_type != eapol_descriptor_rsn && k.descriptor_type != eapol_descriptor_wpa)
        return std::nullopt;

    k.key_info = detail::be16(payload, desc_pos + 1);

    if (payload.size() >= mic_pos + mic_len) {
        k.mic_captured = true;
        k.mic_zero = payload.substr(mic_pos, mic_len).find_first_not_of('\0') == std::string_view::npos;
    }

    return k;
}

// What a station's EAPOL-Key frame to its AP gets wrong
enum class eapol_sta_fault : uint8_t {
    none,
    // Key Ack: only the authenticator sets it, as in the M3 sent to the AP (SAEnguine 3.4.2)
    key_ack,
    // A reserved descriptor version (4-7)
    reserved_version,
    // Reserved key info bits 4-5 of an RSN descriptor
    reserved_bits,
    // MIC flag with an all zero MIC
    zero_mic,
    // A request without a MIC, other than with encrypted key data (FILS)
    request_without_mic,
};

constexpr eapol_sta_fault check_station_eapol(const eapol_key& k) {
    if (k.key_info & key_info_ack)
        return eapol_sta_fault::key_ack;

    if ((k.key_info & key_info_version_mask) >= key_info_version_reserved_min)
        return eapol_sta_fault::reserved_version;

    if (k.descriptor_type == eapol_descriptor_rsn && (k.key_info & key_info_reserved_bits))
        return eapol_sta_fault::reserved_bits;

    if ((k.key_info & key_info_mic) && k.mic_captured && k.mic_zero)
        return eapol_sta_fault::zero_mic;

    if ((k.key_info & key_info_request) && !(k.key_info & key_info_mic) &&
            !(k.key_info & key_info_encrypted_data))
        return eapol_sta_fault::request_without_mic;

    return eapol_sta_fault::none;
}

// A station's EAPOL-Key frame that may be message 2 of the 4-way handshake, with its key data
// read for each MIC size that fits
struct eapol_m2 {
    uint16_t key_info = 0;
    static constexpr size_t mic_sizes = 3;
    std::array<std::string_view, mic_sizes> key_data{};
    uint8_t fits = 0;
};

// The key data of an RSN message 2 of the 4-way handshake (802.11-2020 12.7.6.3), which
// carries a copy of the station's RSN element.  payload: a data frame body after the 802.11
// header, as captured.  The MIC is 16, 24 or 32 bytes by AKM (Table 12-11), which message 2
// alone doesn't say: each size whose key data length fills the EAPOL body is kept, since the
// length field of a longer MIC lies in key data the sender writes.  The body must have been
// captured whole.  Ack, Request and Encrypted Key Data rule out message 2; Secure and Install
// don't, as an AP may tell message 2 by its state, and message 4 carries no key data
inline std::optional<eapol_m2> eapol_key_data(std::string_view payload) {
    constexpr std::string_view llc{"\xaa\xaa\x03\x00\x00\x00\x88\x8e", 8};
    constexpr size_t type_pos = llc.size() + 1;
    constexpr size_t body_len_pos = llc.size() + 2;
    constexpr uint8_t type_key = 3;
    constexpr size_t desc_pos = llc.size() + 4;
    // Descriptor type 1, key info 2, key length 2, replay counter 8, nonce 32, IV 16, RSC 8,
    // reserved 8, then the MIC
    constexpr size_t mic_off = 77;
    constexpr size_t key_data_len_len = 2;
    constexpr std::array<size_t, 3> mic_lens{16, 24, 32};
    constexpr uint16_t must_set = key_info_mic;
    constexpr uint16_t must_clear = key_info_ack | key_info_encrypted_data | key_info_request;
    static_assert(mic_lens.size() == eapol_m2::mic_sizes);

    if (payload.size() < desc_pos + 3 || payload.substr(0, llc.size()) != llc ||
            detail::u8(payload, type_pos) != type_key ||
            detail::u8(payload, desc_pos) != eapol_descriptor_rsn)
        return std::nullopt;

    const uint16_t key_info = detail::be16(payload, desc_pos + 1);

    if ((key_info & must_set) != must_set || (key_info & must_clear))
        return std::nullopt;

    const size_t body_len = detail::be16(payload, body_len_pos);

    if (payload.size() - desc_pos < body_len)
        return std::nullopt;

    const auto body = payload.substr(desc_pos, body_len);
    eapol_m2 m;
    m.key_info = key_info;

    for (const size_t mic_len : mic_lens) {
        const size_t len_pos = mic_off + mic_len;

        if (body.size() < len_pos + key_data_len_len)
            continue;

        const size_t key_data_len = detail::be16(body, len_pos);

        if (body.size() - len_pos - key_data_len_len != key_data_len)
            continue;

        m.key_data[m.fits++] = body.substr(len_pos + key_data_len_len);
    }

    if (m.fits == 0)
        return std::nullopt;

    return m;
}

// MULTIAKMASSOC for message 2: every whole RSN element in the key data of every MIC size that
// fits, as an AP may keep any of them; the worst one is reported
struct m2_multi_akm {
    multi_akm_check check;
    // The RSN element reported, and how many whole RSN elements its key data holds
    rsn_summary rsn;
    uint8_t rsn_elements = 0;
};

inline m2_multi_akm check_m2_multi_akm(const eapol_m2& m) {
    m2_multi_akm r;

    for (size_t k = 0; k < m.fits && k < m.key_data.size(); k++) {
        const auto kd = m.key_data[k];
        uint8_t count = 0;
        bool worse = false;
        size_t pos = 0;

        while (pos + 2 <= kd.size()) {
            const auto tag = detail::u8(kd, pos);
            const auto len = detail::u8(kd, pos + 1);

            if (pos + 2 + len > kd.size())
                break;

            if (tag == element_rsn) {
                if (count < UINT8_MAX)
                    count++;

                const auto s = summarize_rsn(kd.substr(pos + 2, len));
                const auto c = check_multi_akm(s);

                if (c.severity > r.check.severity) {
                    r.check = c;
                    r.rsn = s;
                    worse = true;
                }
            }

            pos += 2 + len;
        }

        if (worse)
            r.rsn_elements = count;
    }

    return r;
}

// A slot once per minute for MULTIAKMASSOC's low severity, so harmless lists can't use up the
// budget a DPP, OWE or SAE list needs.  minute: a monotonic minute count, never 0 (last
// starts at 0).  Nothing else is ordered by it, so relaxed
inline bool claim_minute_slot(std::atomic<uint64_t>& last, uint64_t minute) {
    auto seen = last.load(std::memory_order_relaxed);
    return seen != minute && last.compare_exchange_strong(seen, minute, std::memory_order_relaxed);
}

// Data frame fragments mt_wifi reassembles without checking
enum class frag_fault : uint8_t {
    none,
    // A first fragment over 7800 bytes
    first_fragment_long,
    // A protected fragment with a body shorter than its CCMP/TKIP header
    protected_fragment_short,
};

inline constexpr uint64_t first_fragment_len_max = 7800;
inline constexpr size_t crypt_header_len = 8;

struct data_fragment {
    bool more_fragments = false;
    unsigned int frag_number = 0;
    bool protected_frame = false;
    // The frame's length as sent
    uint64_t wire_len = 0;
    // The body after the 802.11 header, as captured
    size_t body_captured = 0;
    bool uncut = false;
};

constexpr frag_fault check_fragment(const data_fragment& f) {
    if (f.more_fragments && f.frag_number == 0 && f.wire_len > first_fragment_len_max)
        return frag_fault::first_fragment_long;

    if (f.protected_frame && (f.more_fragments || f.frag_number != 0) && f.uncut &&
            f.body_captured < crypt_header_len)
        return frag_fault::protected_fragment_short;

    return frag_fault::none;
}

// Ethertypes a station sends unencrypted to an RSN network: 802.1X (EAPOL), RSN
// pre-authentication, and 802.11 encapsulation (TDLS setup)
inline constexpr uint16_t ethertype_eapol = 0x888e;
inline constexpr uint16_t ethertype_rsn_preauth = 0x88c7;
inline constexpr uint16_t ethertype_80211_encap = 0x890d;

// The ethertype after an LLC/SNAP header (RFC 1042, or 802.1H bridge tunnel) at the start of a
// data frame body, when all 8 bytes were captured
constexpr std::optional<uint16_t> snap_ethertype(std::string_view body) {
    constexpr std::string_view snap{"\xaa\xaa\x03\x00\x00", 5};
    constexpr uint8_t oui_rfc1042 = 0x00;
    constexpr uint8_t oui_bridge_tunnel = 0xf8;
    constexpr size_t ethertype_pos = 6;

    if (body.size() < ethertype_pos + 2 || body.substr(0, snap.size()) != snap)
        return std::nullopt;

    const auto oui_last = detail::u8(body, snap.size());

    if (oui_last != oui_rfc1042 && oui_last != oui_bridge_tunnel)
        return std::nullopt;

    return detail::be16(body, ethertype_pos);
}

// Data subtypes with bit 2 set (null, CF-Poll, CF-Ack+CF-Poll without data, and the QoS forms)
// carry no frame body (802.11-2020 9.2.4.1.3)
inline constexpr uint8_t data_subtype_no_body = 0x04;

struct data_frame {
    // The body after the 802.11 header, as captured; empty when the capture ends in the header
    std::string_view body;
    // Frame control subtype
    uint8_t subtype = 0;
    unsigned int frag_number = 0;
    bool to_ds = false;
    bool from_ds = false;
    bool protected_frame = false;
    // Address 1 is an individual address
    bool a1_unicast = false;
    // Address 2 (the transmitter) is address 1 (the receiver, or the BSSID to-DS)
    bool a2_is_a1 = false;
    // 4-address: address 3 (the destination) is address 1, and address 4 (the source) is
    // address 2
    bool a3_is_a1 = false;
    bool a4_is_a2 = false;
    // 4-address: address 4 is an individual address other than zero
    bool a4_individual = false;
};

// An unprotected frame body that starts with an LLC/SNAP header: not a null subtype, not a
// later fragment (which continues the first one's payload)
constexpr std::optional<uint16_t> unprotected_ethertype(const data_frame& f) {
    if (f.protected_frame || (f.subtype & data_subtype_no_body) || f.frag_number != 0)
        return std::nullopt;

    return snap_ethertype(f.body);
}

// FOURADDREAPOL: an unprotected 4-address frame carrying EAPOL, addressed to the receiver
// itself (address 3 is address 1), from an individual source (address 4) other than its
// transmitter (address 2).  WDS, 4-address clients and mesh send their own EAPOL with
// themselves as the source.  SAEnguine's PoC sends it with the source of another client, which
// MediaTek's mt_wifi then treats as sitting behind the sender and removes.  A Wi-Fi 7 MLO link
// address naming its MLD address, or a bridged wired 802.1X supplicant, can match too; the
// classifier tells them apart by whether address 4 is a known client of address 1.  A Mesh
// Control field or an A-MSDU subframe header starting with an LLC/SNAP header for EAPOL is just
// as crafted (reserved mesh flags; a destination of AA:AA:03:00:00:00), so those flags aren't
// read
constexpr bool check_four_addr_eapol(const data_frame& f) {
    return f.to_ds && f.from_ds && f.a1_unicast && f.a3_is_a1 && !f.a4_is_a2 && f.a4_individual &&
        unprotected_ethertype(f) == ethertype_eapol;
}

// What UNPROTDATARSN reads from the frame alone: an unprotected to-DS frame from a station to its
// AP carrying something other than EAPOL, pre-authentication or TDLS setup, with its ethertype
constexpr std::optional<uint16_t> unprot_data_ethertype(const data_frame& f) {
    if (!f.to_ds || f.from_ds || !f.a1_unicast || f.a2_is_a1)
        return std::nullopt;

    const auto ethertype = unprotected_ethertype(f);

    if (!ethertype.has_value() || *ethertype == ethertype_eapol || *ethertype == ethertype_rsn_preauth ||
            *ethertype == ethertype_80211_encap)
        return std::nullopt;

    return ethertype;
}

// The BSS half: its last clean beacon advertised RSN; a probe response alone doesn't count
constexpr bool unprot_data_bss(uint16_t bss) {
    return (bss & bss_flag::beaconed) && (bss & bss_flag::rsn);
}

// UNPROTDATARSN: unencrypted data into a WPA2/WPA3 network, which mt_wifi delivers before the
// 4-way handshake (SAEnguine, CVE-2025-20674)
constexpr bool check_unprot_data(const data_frame& f, uint16_t bss) {
    return unprot_data_bss(bss) && unprot_data_ethertype(f).has_value();
}

}

#endif
