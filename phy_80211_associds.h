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

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

#include "wire_order.h"

// Single-frame checks for the alerts on the SAEnguine MediaTek mt_wifi attacks
// (https://subjective.work/blog/saenguine/en.html): pure functions over the captured bytes
// and lengths of one frame, with no tracker state.  Reads are bounded by the captured view;
// lengths as sent are only compared ("longer than"), and "shorter than" needs an uncut frame.
namespace dot11_ids {

inline constexpr std::string_view saenguine_url = "https://subjective.work/blog/saenguine/en.html";

namespace detail {
    constexpr uint8_t u8(std::string_view v, size_t pos) {
        return static_cast<uint8_t>(v[pos]);
    }

    inline uint16_t le16(std::string_view v, size_t pos) {
        return kismet::load_le<uint16_t>(reinterpret_cast<const uint8_t *>(v.data()) + pos);
    }

    inline uint16_t be16(std::string_view v, size_t pos) {
        return kismet::load_be<uint16_t>(reinterpret_cast<const uint8_t *>(v.data()) + pos);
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
inline constexpr uint8_t category_public = 4;
inline constexpr uint8_t category_radio_measurement = 5;
inline constexpr uint8_t category_ft = 6;
inline constexpr uint8_t category_wnm = 10;
inline constexpr uint8_t category_vht = 21;

inline constexpr uint8_t ft_action_request = 1;
inline constexpr uint8_t ft_action_response = 2;
inline constexpr uint8_t public_action_gas_initial_request = 10;
inline constexpr uint8_t rm_action_neighbor_request = 4;
inline constexpr uint8_t wnm_action_btm_query = 6;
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

inline constexpr uint8_t element_ssid = 0;
inline constexpr uint8_t element_rsn = 48;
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

// A vendor element of oui_type, however short its body; dd 04 00 50 f2 04 is a WPS element
constexpr bool vendor_element_is(uint8_t tag, std::string_view body, std::string_view oui_type) {
    return tag == element_vendor && body.size() >= oui_type.size() &&
        body.substr(0, oui_type.size()) == oui_type;
}

// Elements the association checks look for anywhere in a frame
struct element_presence {
    bool wps = false;
    bool p2p = false;
    bool ssid_seen = false;
    // The first SSID element is empty or all NUL
    bool hidden_ssid = false;
};

constexpr void note_presence(element_presence& p, uint8_t tag, std::string_view body) {
    if (tag == element_ssid && !p.ssid_seen) {
        p.ssid_seen = true;
        p.hidden_ssid = body.find_first_not_of('\0') == std::string_view::npos;
    } else if (vendor_element_is(tag, body, wps_oui_type)) {
        p.wps = true;
    } else if (vendor_element_is(tag, body, p2p_oui_type)) {
        p.p2p = true;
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

// What one walk over a frame's elements found; the views point into the walked bytes, so the
// caller keeps those alive
struct ie_walk {
    // The elements fill the body exactly, with no partial element at the end, or end with a
    // FILS Session element, where the walk stops
    bool clean = false;
    // The bodies of the first RSN element and the first OWE Diffie-Hellman parameter element
    // (from its extension id on), when they were captured whole
    std::optional<std::string_view> rsn;
    std::optional<std::string_view> owe_dh;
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

        if (pos + 2 + len > ies.size())
            return r;

        const auto body = ies.substr(pos + 2, len);

        if (tag == element_rsn && !r.rsn.has_value()) {
            r.rsn = body;
            fils = end == ie_walk_end::fils_session && rsn_has_fils_akm(body);
        } else if (tag == element_extension && len >= 1 && detail::u8(body, 0) == extension_owe_dh &&
                !r.owe_dh.has_value())
            r.owe_dh = body;
        else if (tag == element_ht_operation && len != ht_operation_len && !r.bad_ht_op_len.has_value())
            r.bad_ht_op_len = len;

        note_presence(r.presence, tag, body);

        pos += 2 + len;

        if (fils && tag == element_extension && len >= 1 && detail::u8(body, 0) == extension_fils_session) {
            r.clean = true;
            return r;
        }
    }

    r.clean = pos == ies.size();
    return r;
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

constexpr uint8_t classify_akm(std::string_view suite) {
    if (suite.size() != 4 || suite.substr(0, 3) != std::string_view("\x00\x0f\xac", 3))
        return akm_flag::other;

    switch (detail::u8(suite, 3)) {
        case 2: case 4: case 6: case 19: case 20:
            return akm_flag::psk;
        case 8: case 24:
            return akm_flag::sae;
        case 9: case 25:
            return akm_flag::ft_sae;
        case 18:
            return akm_flag::owe;
        default:
            return akm_flag::other;
    }
}

inline constexpr uint16_t rsn_cap_mfpr = 0x0040;
inline constexpr uint16_t rsn_cap_mfpc = 0x0080;

// What the association checks read from an RSN element body
struct rsn_summary {
    // Every field present is whole and its list fits; the element may end after any field
    bool well_formed = false;
    // The AKM list was read whole
    bool akms_read = false;
    uint16_t akm_count = 0;
    // akm_flag bits of the listed suites
    uint8_t akms = 0;
    // WEP-40 or WEP-104 group cipher
    bool group_wep = false;
    std::optional<uint16_t> capabilities;
    // 0 when the element ends before the PMKID count; only meaningful when well formed
    uint16_t pmkid_count = 0;
};

// The same layout check_rsn_counts reads; never reads past the body
inline rsn_summary summarize_rsn(std::string_view rsn) {
    constexpr size_t suite_len = 4;
    constexpr size_t pmkid_len = 16;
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
        for (size_t i = 0; i < r.akm_count; i++)
            r.akms |= classify_akm(rsn.substr(akm_pos + i * suite_len, suite_len));
    }

    if (!ends()) {
        if (!room(2))
            return r;
        r.capabilities = detail::le16(rsn, pos);
        pos += 2;
    }

    if (!ends() && !list(pmkid_len, r.pmkid_count))
        return r;

    // The group management cipher; anything after it is left for future fields
    if (!ends() && !room(suite_len))
        return r;

    r.well_formed = true;
    return r;
}

// What the association checks use from one frame's elements
struct element_summary {
    element_presence presence;
    bool rsn_present = false;
    rsn_summary rsn;
    bool owe_dh = false;
};

inline element_summary summarize_elements(const ie_walk& w) {
    element_summary s;
    s.presence = w.presence;
    s.rsn_present = w.rsn.has_value();
    if (w.rsn.has_value())
        s.rsn = summarize_rsn(*w.rsn);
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
    inline constexpr uint16_t p2p = 0x0200;
    // Only beacons set these: a beacon was seen, the SSID is hidden (a probe response names
    // it), and WPS, which is judged from beacons
    inline constexpr uint16_t beaconed = 0x0001;
    inline constexpr uint16_t hidden = 0x0400;
    inline constexpr uint16_t wps = 0x0800;
    inline constexpr uint16_t beacon_only = beaconed | hidden | wps;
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
        if (e.rsn.group_wep)
            f |= bss_flag::group_wep;
        if (e.rsn.capabilities.value_or(0) & rsn_cap_mfpc)
            f |= bss_flag::mfpc;
        if (e.rsn.capabilities.value_or(0) & rsn_cap_mfpr)
            f |= bss_flag::mfpr;
    }

    if (e.presence.p2p)
        f |= bss_flag::p2p;

    if (beacon) {
        f |= bss_flag::beaconed;
        if (e.presence.hidden_ssid)
            f |= bss_flag::hidden;
        if (e.presence.wps)
            f |= bss_flag::wps;
    }

    return f;
}

// A probe response keeps what only beacons say
constexpr uint16_t merge_bss_profile(uint16_t old_flags, uint16_t new_flags, bool beacon) {
    if (beacon)
        return new_flags;

    return static_cast<uint16_t>((new_flags & ~bss_flag::beacon_only) | (old_flags & bss_flag::beacon_only));
}

// A BSS that stops putting a WPS element in its beacons still counts as advertising WPS for
// 10 minutes, so one odd beacon can't make WPS enrollees look unexpected
inline constexpr int64_t wps_advertised_window_us = 600'000'000;

// wps_adv_us: capture time of the newest uncut beacon with a WPS element (0 for none); now_us:
// the request's capture time, which may be older after reordering
constexpr bool wps_advertised(uint16_t bss_flags, int64_t wps_adv_us, int64_t now_us) {
    if (bss_flags & bss_flag::wps)
        return true;

    return wps_adv_us != 0 && (now_us <= wps_adv_us || now_us - wps_adv_us <= wps_advertised_window_us);
}

// WPSASSOCBYPASS: a (re)association request with a WPS element to a BSS that expects none;
// mt_wifi skips its RSN checks for such requests (SAEnguine 3.1.1)
enum class wps_assoc_fault : uint8_t {
    none,
    // The BSS uses RSN and its beacons carried no WPS element in the window
    wps_not_advertised,
    // The BSS allows only SAE and OWE, where WPS isn't allowed (WPS 2.0)
    sae_owe_only,
    // The BSS requires management frame protection, where WPS isn't allowed
    mfp_required,
    // The BSS advertises WPS, but the request carries an RSN element too
    wps_with_rsn,
};

struct wps_assoc_check {
    wps_assoc_fault fault = wps_assoc_fault::none;
    // At the alert's high severity; medium otherwise
    bool high = false;
};

// judged: the request was uncut, so elements missing before any bad length are missing
constexpr wps_assoc_check check_wps_assoc(const element_summary& req, bool judged, uint16_t bss, bool bss_wps) {
    if (!judged || !req.presence.wps)
        return {};

    if (!(bss & bss_flag::beaconed) || !(bss & bss_flag::rsn))
        return {};

    // Wi-Fi Direct joins use WPS
    if (req.presence.p2p && (bss & bss_flag::p2p))
        return {};

    const bool sae_owe_only = (bss & (bss_flag::akm_sae | bss_flag::akm_owe)) &&
        !(bss & (bss_flag::akm_psk | bss_flag::akm_other));
    const bool mfpr = bss & bss_flag::mfpr;

    const auto fault =
        sae_owe_only ? wps_assoc_fault::sae_owe_only :
        mfpr ? wps_assoc_fault::mfp_required :
        !bss_wps ? wps_assoc_fault::wps_not_advertised :
        req.rsn_present ? wps_assoc_fault::wps_with_rsn :
        wps_assoc_fault::none;

    // Never high when the beacons carried WPS
    return {fault, fault != wps_assoc_fault::none && !bss_wps};
}

// SAESTATEABUSE (a): an open system authentication, then within 10 s a (re)association request
// with an SAE AKM and no PMKID from the same station.  Without PMKSA caching (a PMKID) an SAE
// association must follow SAE authentication; mt_wifi instead reuses a stale SAE record
// (SAEnguine 3.1.3).  FT over SAE authenticates with algorithm 2 and isn't counted; an SAE
// commit (algorithm 3, sequence 1) between the two means a real SAE login, so no alert.
inline constexpr int64_t sae_stale_window_us = 10'000'000;

// The PMKID list can only be in the RSN element, so a well-formed one in an uncut request is
// enough, whatever follows it
constexpr bool sae_without_pmkid(const element_summary& req, bool uncut) {
    return uncut && req.rsn_present && req.rsn.well_formed && req.rsn.akms_read &&
        (req.rsn.akms & akm_flag::sae) && req.rsn.pmkid_count == 0;
}

inline constexpr uint16_t auth_alg_sae = 3;
inline constexpr uint16_t auth_status_success = 0;
// SAE_HASH_TO_ELEMENT and SAE_PK: commits using hash-to-element, and SAE-PK, which also uses it
// (802.11-2020 9.4.1.9; WLAN_STATUS_SAE_HASH_TO_ELEMENT / WLAN_STATUS_SAE_PK in Linux ieee80211.h)
inline constexpr uint16_t auth_status_sae_h2e = 126;
inline constexpr uint16_t auth_status_sae_pk = 127;

// Prime (and order) length in bytes of the ECC groups WPA3 uses: P-256, P-384 and P-521; 0 for
// any other group
constexpr size_t sae_group_prime_len(uint16_t group) {
    switch (group) {
        case 19: return 32;
        case 20: return 48;
        case 21: return 66;
        default: return 0;
    }
}

// An SAE commit (sequence 1, success, hash-to-element or SAE-PK) whose captured body, after the
// algorithm, sequence and status, holds a known group and at least a scalar and an element
// (x, y).  An anti-clogging token or a password identifier may also be there, so only a
// minimum length is checked.  A frame cut by the capture (snaplen, a cut remote capture) can't
// show the scalar and element, so it counts on the group alone; it doesn't count if the cut
// is before the group
constexpr bool sae_commit_plausible(uint16_t alg, uint16_t seq, uint16_t status, std::string_view body, bool uncut) {
    if (alg != auth_alg_sae || seq != 1 ||
            (status != auth_status_success && status != auth_status_sae_h2e && status != auth_status_sae_pk))
        return false;

    if (body.size() < 2)
        return false;

    const auto group = static_cast<uint16_t>(detail::u8(body, 0) | (detail::u8(body, 1) << 8));
    const size_t prime_len = sae_group_prime_len(group);

    if (prime_len == 0)
        return false;

    return !uncut || body.size() - 2 >= 3 * prime_len;
}

// Association state of one client and BSSID, kept on the client record under the pair lock;
// capture times in us.  Frames from several sources can arrive out of order: the open
// authentication and request keep the newest seen, which can only miss a pair (a retry still
// pairs) and keeps each alerted authentication from coming back; commits keep several, so a
// later commit delivered first can't hide the one between the authentication and the request
struct assoc_ids {
    static constexpr size_t sae_commits_kept = 4;

    std::optional<int64_t> open_auth_us;
    // The newest SAE (re)association request without a PMKID
    std::optional<int64_t> sae_assoc_us;
    // The open authentication last alerted on, so each is reported once
    std::optional<int64_t> sae_alerted_auth_us;
    // The newest distinct SAE commit times the station sent, unordered
    std::array<int64_t, sae_commits_kept> sae_commit_us{};
    uint8_t sae_commit_count = 0;
};

namespace detail {
    inline void note_newest(std::optional<int64_t>& t, int64_t us) {
        if (!t.has_value() || us > *t)
            t = us;
    }

    constexpr bool sae_commit_between(const assoc_ids& ids, int64_t from_us, int64_t to_us) {
        for (size_t i = 0; i < ids.sae_commit_count && i < assoc_ids::sae_commits_kept; i++)
            if (ids.sae_commit_us[i] >= from_us && ids.sae_commit_us[i] <= to_us)
                return true;
        return false;
    }
}

// The gap between the authentication and the request, when they newly make the pattern;
// either may arrive first
inline std::optional<int64_t> sae_stale_pair(assoc_ids& ids) {
    if (!ids.open_auth_us.has_value() || !ids.sae_assoc_us.has_value() ||
            *ids.sae_assoc_us < *ids.open_auth_us)
        return std::nullopt;

    const int64_t gap = *ids.sae_assoc_us - *ids.open_auth_us;

    if (gap > sae_stale_window_us || ids.sae_alerted_auth_us == ids.open_auth_us)
        return std::nullopt;

    if (detail::sae_commit_between(ids, *ids.open_auth_us, *ids.sae_assoc_us))
        return std::nullopt;

    ids.sae_alerted_auth_us = ids.open_auth_us;
    return gap;
}

inline std::optional<int64_t> note_open_auth(assoc_ids& ids, int64_t us) {
    detail::note_newest(ids.open_auth_us, us);
    return sae_stale_pair(ids);
}

// Replaces the oldest kept commit once all slots are used; a commit older than all of them is dropped
constexpr void note_sae_commit(assoc_ids& ids, int64_t us) {
    size_t oldest = 0;

    for (size_t i = 0; i < ids.sae_commit_count && i < assoc_ids::sae_commits_kept; i++) {
        if (ids.sae_commit_us[i] == us)
            return;
        if (ids.sae_commit_us[i] < ids.sae_commit_us[oldest])
            oldest = i;
    }

    if (ids.sae_commit_count < assoc_ids::sae_commits_kept) {
        ids.sae_commit_us[ids.sae_commit_count++] = us;
    } else if (us > ids.sae_commit_us[oldest]) {
        ids.sae_commit_us[oldest] = us;
    }
}

inline std::optional<int64_t> note_sae_assoc_without_pmkid(assoc_ids& ids, int64_t us) {
    detail::note_newest(ids.sae_assoc_us, us);
    return sae_stale_pair(ids);
}

// OWEASSOCCRASH: a (re)association request listing OWE (00-0F-AC:18) among several AKMs (the
// whole AKM list read, so a cut frame counts), or an uncut one selecting OWE without an OWE
// Diffie-Hellman parameter element before any bad length, which is all an AP that stops at the
// first overrunning element sees; mt_wifi dereferences the missing key (SAEnguine 3.4.1)
enum class owe_assoc_fault : uint8_t { none, several_akms, no_dh };

constexpr owe_assoc_fault check_owe_assoc(const element_summary& req, bool uncut) {
    if (!req.rsn_present || !req.rsn.akms_read || !(req.rsn.akms & akm_flag::owe))
        return owe_assoc_fault::none;

    if (req.rsn.akm_count > 1)
        return owe_assoc_fault::several_akms;

    if (uncut && !req.owe_dh)
        return owe_assoc_fault::no_dh;

    return owe_assoc_fault::none;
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

}

#endif
