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

#ifndef __DATASOURCE_HWID_H__
#define __DATASOURCE_HWID_H__

#include "config.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

// Hardware attachment ids from capture tools, and the keyed values the server shows for them.
// Self-contained, so kismet_list_sources and the unit tests use it too.
//
// A capture tool sends where a device is attached right now (usb:1-2.3, pci:0000:03:00.0,
// sys:<16 hex>); every tool which can drive that device sends the same id.  It is never shown:
// rows and sources carry hw_key, SipHash-2-4 of the id and its share group under a 128-bit key
// drawn once per process from the system CSPRNG.  Equal keys mean the same device within one
// run; without the key, a reader can't recover the id or link keys across runs.

namespace datasource_hwid {
    constexpr size_t hw_id_max_len = 64;

    // The full grammar of an id; anything else is ignored
    bool hw_id_ok(std::string_view in_id);

    // The group a type's ids are compared in: its declared share group, or the type itself
    // Owning, so callers can pass temporaries from tracked-field getters
    inline std::string key_group(std::string_view in_share_group, std::string_view in_type) {
        return std::string(in_share_group.empty() ? in_type : in_share_group);
    }

    constexpr size_t siphash_key_len = 16;

    // SipHash-2-4, 64-bit output, as the reference implementation (little-endian key and words)
    uint64_t siphash24(const uint8_t (&in_key)[siphash_key_len], const void *in_data, size_t in_len);

    // 16 lowercase hex digits; empty when the group is empty, the id is not valid, or no key
    // could be read from the system CSPRNG
    std::string hw_key(std::string_view in_group, std::string_view in_id);
}

#endif
