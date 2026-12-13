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

#ifndef __PHY_80211_CUT_FRAME_H__
#define __PHY_80211_CUT_FRAME_H__

#include "config.h"

#include <cstddef>
#include <cstdint>

// Frames captured shorter than they were sent (a snap length, a sensor or pcap that trims them).
// A cut on an element boundary still parses cleanly, but the elements past it are unknown, not
// absent: SSID state and the change alerts must not treat them as removed.
namespace dot11_cut_frame {

// A file with its FCS chopped off but counted in the original length (editcap -C 4 without -L)
// is short by the FCS; no element fits in 4 bytes, so that isn't a cut
constexpr uint64_t max_fcs_short_len = 4;

// Beacon and probe response bodies normally stay within the 2304 byte MMPDU size, under 2400
// bytes with the 802.11 header and FCS, and radio headers add a few hundred bytes at most.  A cut
// is only trusted on frames up to 4096 bytes: a larger frame (one padded past the helpers' 8192
// byte capture, or an inflated original length) counts as complete, as it did before cut frames
// were told apart, so padding can't hide a change behind a cut
constexpr uint64_t max_cut_original_len = 4096;

// Judged on the link frame, as captured with any radio header and FCS, so a decoder stripping
// the FCS from the 802.11 frame isn't a cut
constexpr bool frame_cut(uint64_t original_len, bool have_linkframe, size_t linkframe_len) {
    if (!have_linkframe || original_len > max_cut_original_len || original_len <= linkframe_len)
        return false;

    return original_len - linkframe_len > max_fcs_short_len;
}

// Whether a field taken from one element can be updated from this frame: always when the
// element is there, and its absence only counts on a complete frame
constexpr bool element_known(bool cut, bool present) {
    return present || !cut;
}

// The tag checksum covers only the captured elements, so a frame cut on an element boundary
// matches a complete frame carrying just those elements.  Cut frames cache it salted: copies of
// the cut frame still skip the parse, a complete frame never skips it on a cut frame's entry
constexpr uint32_t cut_ie_csum_salt = 0x9e3779b9;

constexpr uint32_t cached_ie_csum(uint32_t ietag_csum, bool cut) {
    return cut ? ietag_csum ^ cut_ie_csum_salt : ietag_csum;
}

enum class crypt_update : uint8_t {
    keep,       // nothing to record
    confirm,    // a record made from a cut frame meets a complete one: record it, alert on removals
    change,     // the advertised encryption changed: alert and record it
};

constexpr crypt_update ssid_crypt_update(bool cut, bool unconfirmed, uint64_t stored, uint64_t seen) {
    if (cut)
        return crypt_update::keep;

    if (unconfirmed)
        return crypt_update::confirm;

    return stored != seen ? crypt_update::change : crypt_update::keep;
}

// Whether an update alerts, on the encryption sets the change alerts compare: a change on any
// difference, a confirmation only on what the cut frame showed and the complete one lacks
constexpr bool crypt_update_alerts(crypt_update update, uint64_t stored_alert, uint64_t seen_alert) {
    if (update == crypt_update::change)
        return stored_alert != seen_alert;

    if (update == crypt_update::confirm)
        return (stored_alert & ~seen_alert) != 0;

    return false;
}

}

#endif
