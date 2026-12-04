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

#ifndef __PHY_80211_BSSID_LIST_H__
#define __PHY_80211_BSSID_LIST_H__

#include "config.h"

#include <algorithm>
#include <string>
#include <vector>

#include "macaddr.h"
#include "util.h"

// BSSID lists from config options, such as the access points a detector leaves out: MAC
// addresses or masks (AA:BB:CC:00:00:00/FF:FF:FF:00:00:00), comma separated, on one or more
// lines of the option
namespace dot11_bssid_list {

struct parsed {
    std::vector<mac_addr> macs;
    // Entries that aren't a MAC address or mask, to report
    std::vector<std::string> invalid;
    // There were more than the cap; only the first ones are kept
    bool truncated = false;
};

inline parsed parse(const std::vector<std::string>& lines, size_t max_entries) {
    parsed r;

    for (const auto& l : lines) {
        for (const auto& m : str_tokenize(l, ",")) {
            const auto ms = str_strip(m);

            // str_strip leaves an all-blank entry as it was
            if (ms.find_first_not_of(" \t\r\n") == std::string::npos)
                continue;

            mac_addr ma(ms);

            if (ma.state.error) {
                r.invalid.push_back(ms);
                continue;
            }

            if (r.macs.size() >= max_entries) {
                r.truncated = true;
                return r;
            }

            r.macs.push_back(ma);
        }
    }

    return r;
}

// Compared under each entry's mask
inline bool listed(const std::vector<mac_addr>& list, const mac_addr& mac) {
    return std::find(list.begin(), list.end(), mac) != list.end();
}

}

#endif
