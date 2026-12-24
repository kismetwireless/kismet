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

#ifndef __PHY_80211_ADHOC_CONFLICT_H__
#define __PHY_80211_ADHOC_CONFLICT_H__

#include <cstdint>

// ADHOCCONFLICT: one BSSID seen as an access point and as an ad-hoc (IBSS) network.  Only
// frames that show the BSSID's own role count: from-DS data, and beacons and probe responses
// (ESS ones sent by the BSSID itself; IBSS ones from any member station, as IBSS stations
// beacon in turn for a BSSID that is not their address).  Each change of role alerts.

namespace dot11_adhoc_conflict {

enum class role : uint8_t {
    none,
    ap,
    adhoc,
};

enum class change : uint8_t {
    none,
    adhoc_to_ap,
    ap_to_adhoc,
};

// The role a beacon or probe response shows for its BSSID; frames with both or neither
// capability bit show none
constexpr role advertised_role(bool beacon_or_probe_resp, bool ess, bool ibss, bool sent_by_bssid) {
    if (!beacon_or_probe_resp || ess == ibss)
        return role::none;

    if (ibss)
        return role::adhoc;

    return sent_by_bssid ? role::ap : role::none;
}

// Records the role a frame showed and returns the change from the last one seen
constexpr change observe(role& last, role seen) {
    if (seen == role::none)
        return change::none;

    const auto prev = last;
    last = seen;

    if (prev == role::adhoc && seen == role::ap)
        return change::adhoc_to_ap;
    if (prev == role::ap && seen == role::adhoc)
        return change::ap_to_adhoc;

    return change::none;
}

}

#endif
