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

#ifndef __PHY_80211_ITS_H__
#define __PHY_80211_ITS_H__

#include "config.h"

#include <cstddef>
#include <cstdint>
#include <span>

// 802.11 stations outside the context of a BSS (OCB, 802.11p / ITS-G5 vehicle and roadside
// stations).  The transmitter address of an OCB frame is chosen by the sender, so it can name an
// AP or client already seen; OCB frames never change a device that has acted in a BSS or IBSS.
namespace dot11_its {

constexpr unsigned int frame_type_mgmt = 0;
constexpr unsigned int frame_type_data = 2;
// Timing Advertisement, the one management frame sent outside a BSS (IEEE 802.11-2016 Table 9-1)
constexpr unsigned int mgmt_subtype_timing_advertisement = 6;
// Its fixed fields, Timestamp and Capability Information (IEEE 802.11-2016 9.3.3.15)
constexpr size_t timing_advertisement_fixed_len = 10;

constexpr size_t mac_len = 6;

// OCB frames carry the wildcard BSSID in address 3 (IEEE 802.11-2016 11.19)
constexpr bool wildcard_bssid(std::span<const uint8_t> addr3) {
    if (addr3.size() < mac_len)
        return false;

    for (size_t i = 0; i < mac_len; i++) {
        if (addr3[i] != 0xff)
            return false;
    }

    return true;
}

// A data frame or Timing Advertisement with neither DS bit and the wildcard BSSID; decided on
// the frame alone, since test rigs and SDRs use OCB outside the 5.9 GHz band
constexpr bool is_ocb(unsigned int type, unsigned int subtype, bool to_ds, bool from_ds,
        std::span<const uint8_t> addr3) {
    if (to_ds || from_ds)
        return false;

    if (type != frame_type_data &&
            !(type == frame_type_mgmt && subtype == mgmt_subtype_timing_advertisement))
        return false;

    return wildcard_bssid(addr3);
}

// Link types an 802.11 frame is stored with (kismetdb packets.dlt)
constexpr uint32_t dlt_ieee80211 = 105;
constexpr uint32_t dlt_radiotap = 127;
constexpr uint32_t dlt_ppi = 192;

// Frame control, duration, addresses 1 to 3 and sequence control
constexpr size_t dot11_header_len = 24;
constexpr size_t addr3_offset = 16;

// The 802.11 frame inside a stored link frame: raw, radiotap, or PPI carrying raw 802.11.  Empty
// for other link types and for a radio header longer than what was stored.
constexpr std::span<const uint8_t> dot11_in_link(uint32_t dlt, std::span<const uint8_t> link) {
    if (dlt == dlt_ieee80211)
        return link;

    if (dlt != dlt_radiotap && dlt != dlt_ppi)
        return {};

    // Both headers keep their own length, little endian, at offset 2; PPI names the inner link
    // type in the next four bytes
    constexpr size_t radiotap_min_len = 8;

    if (link.size() < radiotap_min_len)
        return {};

    const size_t hdr_len = static_cast<size_t>(link[2]) | (static_cast<size_t>(link[3]) << 8);

    if (dlt == dlt_ppi) {
        const uint32_t inner = static_cast<uint32_t>(link[4]) | (static_cast<uint32_t>(link[5]) << 8) |
            (static_cast<uint32_t>(link[6]) << 16) | (static_cast<uint32_t>(link[7]) << 24);
        if (inner != dlt_ieee80211)
            return {};
    }

    if (hdr_len < radiotap_min_len || hdr_len > link.size())
        return {};

    return link.subspan(hdr_len);
}

// Whether a stored 802.11 frame is an OCB frame, from its frame control and address 3
constexpr bool frame_is_ocb(std::span<const uint8_t> frame) {
    if (frame.size() < dot11_header_len)
        return false;

    const unsigned int type = (frame[0] >> 2) & 0x03;
    const unsigned int subtype = (frame[0] >> 4) & 0x0f;
    const bool to_ds = (frame[1] & 0x01) != 0;
    const bool from_ds = (frame[1] & 0x02) != 0;

    return is_ocb(type, subtype, to_ds, from_ds, frame.subspan(addr3_offset, mac_len));
}

// The bits of dot11_tracked_device::type_set (DOT11_DEVICE_TYPE_*) and of the base device's
// basic type set (KIS_DEVICE_BASICTYPE_*) the guard reads; phy_80211.cc checks they match
constexpr uint64_t dot11_type_beacon_ap = 1ULL << 0;
constexpr uint64_t dot11_type_adhoc = 1ULL << 1;
constexpr uint64_t dot11_type_probe_ap = 1ULL << 8;
constexpr uint64_t dot11_type_mbssid = 1ULL << 9;
constexpr uint64_t dot11_type_ocb = 1ULL << 10;

constexpr uint64_t basic_type_ap = 1;
constexpr uint64_t basic_type_client = 2;
constexpr uint64_t basic_type_wired = 4;
constexpr uint64_t basic_type_peer = 8;

// Beaconed, answered probes, was advertised by another AP, or beaconed as IBSS
constexpr uint64_t infra_dot11_types =
    dot11_type_beacon_ap | dot11_type_adhoc | dot11_type_probe_ap | dot11_type_mbssid;

// AP (sent from-DS data or management as a BSSID), client (to-DS data, null data, management
// frames, addressed by management frames) or bridged behind an AP
constexpr uint64_t infra_basic_types = basic_type_ap | basic_type_client | basic_type_wired;

// Whether an OCB frame may show its transmitter (or a unicast receiver) as an OCB station, with
// the signal, frequency and location of the frame: only a device with no BSS or IBSS role, and
// no peer role (WDS, IBSS data) other than one OCB frames gave it
constexpr bool ocb_allowed(uint64_t dot11_type_set, uint64_t basic_type_set) {
    if ((dot11_type_set & infra_dot11_types) != 0)
        return false;

    if ((basic_type_set & infra_basic_types) != 0)
        return false;

    if ((basic_type_set & basic_type_peer) != 0 && (dot11_type_set & dot11_type_ocb) == 0)
        return false;

    return true;
}

}

#endif
