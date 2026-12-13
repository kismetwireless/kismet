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

#ifndef __PHY_80211_CRYPT_CHANGE_H__
#define __PHY_80211_CRYPT_CHANGE_H__

#include "config.h"

#include <array>
#include <cstdint>
#include <string>
#include <string_view>

// The printable encryption string merges bits (WPA1 under WPA2, group and pairwise ciphers), so
// two different sets can print the same; the change alerts name the bits that changed.
namespace dot11_crypt_change {

// One name per dot11_crypt_* bit (packet_ieee80211.h); reserved bits are empty
inline constexpr std::array<std::string_view, 64> bit_names{{
    "WEP", "WPA", "WPA1", "WPA2", "WPA3", "UNKNOWN-SUITE", "",
    "group-WEP40", "group-WEP104", "group-TKIP", "group-CCMP", "group-BIP-CMAC128",
    "group-GCMP128", "group-GCMP256", "group-CCMP256", "group-BIP-GMAC128", "group-BIP-GMAC256",
    "group-BIP-CMAC256", "group-OCB", "", "", "", "",
    "pairwise-WEP40", "pairwise-WEP104", "pairwise-TKIP", "pairwise-CCMP", "pairwise-BIP-CMAC128",
    "pairwise-GCMP128", "pairwise-GCMP256", "pairwise-CCMP256", "pairwise-BIP-GMAC128",
    "pairwise-BIP-GMAC256", "pairwise-BIP-CMAC256", "pairwise-OCB", "", "",
    "EAP", "PSK", "EAP-FT", "PSK-FT", "EAP-SHA256", "PSK-SHA256", "TDLS", "SAE", "SAE-FT",
    "AP-PEER", "EAP-SUITEB-SHA256", "EAP-SUITEB-SHA384", "EAP-FT-SHA384", "FILS-SHA256",
    "FILS-SHA384", "FILS-SHA256-FT", "FILS-SHA384-FT", "OWE", "PSK-SHA384-FT", "PSK-SHA384", "WPS",
    "LEAP", "EAP-TLS", "EAP-TTLS", "PEAP", "EAP-IDENTITY", "",
}};

// Space separated names of the set bits, lowest first
inline std::string bits_to_names(uint64_t bits) {
    std::string ret;

    for (size_t b = 0; b < bit_names.size(); b++) {
        if ((bits & (1ULL << b)) == 0)
            continue;

        if (!ret.empty())
            ret += ' ';

        if (bit_names[b].empty())
            ret += "bit" + std::to_string(b);
        else
            ret.append(bit_names[b]);
    }

    return ret;
}

// "added X Y; removed Z", or empty when the sets are the same
inline std::string change_detail(uint64_t from, uint64_t to) {
    const auto added = to & ~from;
    const auto removed = from & ~to;
    std::string ret;

    if (added != 0)
        ret = "added " + bits_to_names(added);

    if (removed != 0) {
        if (!ret.empty())
            ret += "; ";
        ret += "removed " + bits_to_names(removed);
    }

    return ret;
}

}

#endif
