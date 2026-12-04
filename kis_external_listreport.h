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

#ifndef __KIS_EXTERNAL_LISTREPORT_H__
#define __KIS_EXTERNAL_LISTREPORT_H__

#include "config.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// Decoding of a capture tool's v3 LISTREPORT, shared by the server's datasources and
// the tools that list sources without a server; pure, links only mpack and util

enum class kis_listreport_status : uint8_t {
    ok,
    // Not msgpack, or no usable seqno: nothing can be answered
    unparseable,
    no_seqno,
    // A field after the seqno is malformed; ifaces holds the entries decoded before it
    malformed,
    // The tool reported a failure (code != 0); msg is the reason
    helper_error,
};

struct kis_listreport_iface {
    // As sent: they go back to the capture tool, so they pass capture_id_ok or aren't listed
    std::string iface;
    std::string flags;
    std::optional<std::string> capif;
    // Cleaned with clean_capture_text; nullopt when not sent
    std::optional<std::string> hardware;
    // Passes datasource_hwid::hw_id_ok; nullopt when not sent or not valid
    std::optional<std::string> hw_id;
};

struct kis_listreport {
    kis_listreport_status status = kis_listreport_status::unparseable;
    uint32_t seqno = 0;
    // Cleaned with clean_capture_text
    std::string msg;
    std::string version;
    std::vector<kis_listreport_iface> ifaces;
    // Entries whose name, flags or capture interface failed capture_id_ok, left out of ifaces
    size_t n_refused = 0;
    // Hardware ids of the wrong type or not valid; their entries are listed without one
    size_t n_hwid_ignored = 0;
};

// The reason given for a failed list that carries no msg of its own
constexpr std::string_view kis_listreport_default_error = "capture tool could not list interfaces";

kis_listreport decode_listreport(std::string_view in_content, uint16_t in_code);

#endif
