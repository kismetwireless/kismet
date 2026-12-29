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

#ifndef __PHY_80211_PENDING_ALERT_H__
#define __PHY_80211_PENDING_ALERT_H__

#include "config.h"

#include <array>
#include <cstddef>
#include <cstdint>

#include "macaddr.h"

// Alerts decided while device locks are held, kept on the packet's dot11_packinfo and raised
// by the classifier once the locks are released.  Nothing here depends on the tracker.
namespace dot11_pending_alert {

enum class kind : uint8_t {
    noclientmfp,
    wps_assoc_bypass,
    client_removal,
    sae_assoc_nomfp,
    // An OCB frame from the address of an AP, client, WDS peer or bridged device; flags hold
    // the roles it has (dot11_its::claim_*)
    ocb_spoof,
    // An ITS station's own unsigned message; reason: 1 for a DENM, 0 for a CAM
    its_unsigned,
    // number: the delay from the open authentication in ms; reason: seconds since an earlier
    // SAE authentication, when flags say there was one
    sae_open_login,
    assoc_ssid_mismatch,
    // reason: the dot11_adhoc_conflict::change
    adhoc_conflict,
};

struct entry {
    kind what = kind::noclientmfp;
    mac_addr bssid;
    mac_addr client;
    // What the alert's text reports, as each kind defines it
    uint8_t reason = 0;
    uint8_t flags = 0;
    // Raised below the alert's own severity
    bool weaker = false;
    // The authentication algorithm (client_removal), the delay (sae_open_login)
    uint16_t number = 0;
};

// A packet decides only a few alerts; a full queue drops the new one, and the caller counts it.
// One (re)association request can queue NOCLIENTMFP, WPSASSOCBYPASS, SAEASSOCNOMFP,
// SAEOPENLOGIN and ASSOCSSIDMISMATCH
constexpr size_t max_entries = 6;

class queue {
public:
    [[nodiscard]] bool push(const entry& e) {
        if (count_ >= max_entries)
            return false;

        entries_[count_++] = e;
        return true;
    }

    const entry *begin() const { return entries_.data(); }
    const entry *end() const { return entries_.data() + count_; }

    size_t size() const { return count_; }
    bool empty() const { return count_ == 0; }

    void clear() { count_ = 0; }

private:
    std::array<entry, max_entries> entries_{};
    size_t count_ = 0;
};

}

#endif
