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

#include "config.h"

#ifdef HAVE_STDINT_H
#include <stdint.h>
#endif
#ifdef HAVE_INTTYPES_H
#include <inttypes.h>
#endif

#include <algorithm>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include "globalregistry.h"
#include "macaddr.h"
#include "packet.h"
#include "packetchain.h"
#include "trackedlocation.h"


kis_packet::kis_packet() {
    packet_no = 0;
    arrival_no = 0;
    arrival_us = 0;
	error = 0;
    crc_ok = 0;
    checksum_valid = false;
	filtered = 0;
    duplicate = 0;
    dedupe_exempt = false;
    chanswitch = false;
    dedupe_source = nullptr;
    hash = 0;
    hash_frame = std::string_view();

    assignment_id = 0;

    raw_streambuf = nullptr;
    data = std::string_view(nullptr, 0);

    common_info.reset();

    suppress_gps = false;
    gps_info.reset();
    reported_gps.reset();

    signal_info.reset();
}

// The packet lock is only held by scoped guards that keep the packet alive, so it's never
// held here; unlocking a mutex we don't own is undefined
kis_packet::~kis_packet() = default;

void kis_packet::reset() {
    assignment_id = 0;
    packet_no = 0;
    arrival_no = 0;
    arrival_us = 0;
    error = 0;
    crc_ok = false;
    checksum_valid = false;
    filtered = 0;
    duplicate = 0;
    dedupe_exempt = false;
    chanswitch = false;

    common_info.reset();

    original.reset();
    dedupe_sources.clear();
    dedupe_source = nullptr;

    suppress_gps = false;
    gps_info.reset();
    reported_gps.reset();

    signal_info.reset();

    hash = 0;
    hash_frame = std::string_view();

    // reset raw data if in use
    raw_data.clear();
    data = std::string_view{nullptr, 0};
    raw_streambuf.reset();

    process_complete_events.clear();

    for (size_t x = 0; x < MAX_PACKET_COMPONENTS; x++)
        content_vec[x].reset();

    tag_map.clear();

    // Dedupe locks packets newest first; this object's next packet is a new one in that order
    mutex.recycled();
}

   
void kis_packet::insert(const unsigned int index, std::shared_ptr<packet_component> data) {
	if (index >= MAX_PACKET_COMPONENTS) {
        const auto e = fmt::format("Attempted to reference packet component index {} "
                    "outside of the maximum bounds {}; this implies the pack_comp_x or _PCM "
                    "index is corrupt.", index, MAX_PACKET_COMPONENTS);
        throw std::runtime_error(e);
    }

    if (original == nullptr) {
        content_vec[index] = std::move(data);
        return;
    }

    content_vec[index] = data;

    // The original's chain is done (dedupe waited for it) and its other duplicates may be
    // inserting too; an original is never a duplicate, so there's no further original.
    // The replaced component is released after the leaf lock.
    std::shared_ptr<packet_component> replaced;

    std::lock_guard<std::mutex> lk(original->content_mutex);
    replaced = std::exchange(original->content_vec[index], std::move(data));
}

void kis_packet::erase(const unsigned int index) {
	if (index >= MAX_PACKET_COMPONENTS)
		return;

    content_vec[index].reset();
}

