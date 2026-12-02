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

#ifndef __DEVICETRACKER_VIEW_SEARCH_H__
#define __DEVICETRACKER_VIEW_SEARCH_H__

#include "config.h"

#include <string>
#include <string_view>
#include <vector>

#include "nlohmann/json.hpp"

// Limits on device list searches
constexpr size_t max_search_fields = 32;
constexpr size_t max_search_field_len = 512;
// The longest string literal the device rules take
constexpr size_t max_search_term_len = 4096;
// Containers crossed along a search field path, as the device rules allow
constexpr unsigned int max_search_nesting = 4;

// IPv4 addresses held as integers, first octet in the top byte (kis_tracked_ip_data);
// searches and the device rules read them as dotted text
constexpr std::string_view ipv4_text_fields[] = {
    "kismet.common.ipdata.address",
    "kismet.common.ipdata.netmask",
    "kismet.common.ipdata.gateway",
};

// The 'search_fields' of a device list request: field paths searched by the plain search
// and text(), but not returned.  An array of at most max_search_fields strings of 1 to
// max_search_field_len bytes; duplicates are dropped.  Returns false with a fixed error
// that holds nothing from the request.
bool parse_search_fields(const nlohmann::json& j, std::vector<std::string>& out, std::string& err);

#endif
