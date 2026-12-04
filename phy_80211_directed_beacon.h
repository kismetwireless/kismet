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

#ifndef __PHY_80211_DIRECTED_BEACON_H__
#define __PHY_80211_DIRECTED_BEACON_H__

#include "config.h"

#include <algorithm>
#include <cstdint>
#include <limits>

#include "macaddr.h"

// Directed beacon detection: beacons are always group addressed (802.11-2020 11.1.3), so a
// BSSID sending beacons to a single station is a lure tool (Wi-Fi Pineapple beacon response
// mode) or a targeted channel switch attack.  The state is a count and an alerted flag kept
// on the BSSID's device; nothing here depends on the tracker.
namespace dot11_directed_beacon {

// Counted directed beacons before the alert (dot11_directed_beacon_min)
constexpr unsigned int default_min_count = 2;
constexpr unsigned int max_min_count = 1000;

// A broadcast addr1 turns unicast only by losing the group bit, and a corrupted copy keeps
// most of its other bits; real station addresses almost never have this many of 48 set
constexpr unsigned int corrupt_broadcast_min_bits = 40;

enum class verdict : uint8_t {
    // Not a directed beacon, or one that doesn't count
    none,
    // Counted; under the threshold, or already alerted
    counted,
    // Counted, and the threshold is reached without an alert yet
    raise,
};

constexpr unsigned int clamp_min_count(unsigned int v) {
    return std::clamp(v, 1U, max_min_count);
}

// Addressed to one station: not group addressed (broadcast included) and not all zero
constexpr bool directed(const mac_addr& dest) {
    return !dest.is_multicast() && !(dest == mac_addr(0));
}

// The bits of a 6 byte address set; mac_addr keeps the bytes left aligned in longmac
constexpr unsigned int addr_bits_set(const mac_addr& dest) {
    constexpr uint64_t addr48 = ~uint64_t{0} << 16;
    return static_cast<unsigned int>(__builtin_popcountll(dest.longmac & addr48));
}

constexpr bool likely_corrupt_broadcast(const mac_addr& dest) {
    return addr_bits_set(dest) >= corrupt_broadcast_min_bits;
}

// A beacon to dest for a BSSID that counted directed beacons so far and has or hasn't been
// alerted on.  Only frames whose FCS was checked and valid count, or, without an FCS, those
// whose addr1 doesn't look like a corrupted broadcast address.  Retransmissions don't count,
// so one frame and its retry can't reach a threshold of 2.  The count saturates.
constexpr verdict seen(uint16_t& count, bool alerted, const mac_addr& dest,
        bool fcs_checked, bool fcs_valid, bool retry, unsigned int min_count) {
    if (!directed(dest) || retry)
        return verdict::none;

    if (fcs_checked ? !fcs_valid : likely_corrupt_broadcast(dest))
        return verdict::none;

    if (count < std::numeric_limits<uint16_t>::max())
        count++;

    if (!alerted && count >= clamp_min_count(min_count))
        return verdict::raise;

    return verdict::counted;
}

}

#endif
