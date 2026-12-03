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

#ifndef __LIST_SOURCES_FRAME_H__
#define __LIST_SOURCES_FRAME_H__

#include "config.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include "kis_external_packet.h"

// The capture protocol frames kismet_list_sources sends and reads: the server's v2 probe PING,
// the v3 commands without content, and a splitter for what a capture tool writes back.  Pure;
// fields are read and written byte by byte in network order, never through the packed structs.
namespace list_sources {
    constexpr size_t v2_header_len = sizeof(kismet_external_frame_v2_t);
    constexpr size_t v3_header_len = sizeof(kismet_external_frame_v3_t);
    constexpr size_t v2_command_len = sizeof(kismet_external_frame_v2_t::command);

    using v2_frame = std::array<uint8_t, v2_header_len>;
    using v3_frame = std::array<uint8_t, v3_header_len>;

    // What the server sends first, for protocol discovery (kis_external send_v2_probe_ping)
    v2_frame v2_probe_ping();

    // A v3 frame without content (PING, PONG, LISTREQ), with the server's code of 1
    v3_frame v3_command(uint16_t cmd, uint32_t seqno);

    enum class frame_version : uint8_t { v2, v3 };

    enum class split_status : uint8_t { frame, need_more, error };

    struct split_result {
        split_status status = split_status::need_more;
        // Whole frame, header included; the caller drops this many bytes
        size_t frame_len = 0;
        frame_version version = frame_version::v3;
        // v3 only
        uint16_t cmd = 0;
        uint16_t code = 0;
        uint32_t seqno = 0;
        // Points into the buffer given to split_frame
        std::string_view content;
        // A fixed reason when status is error
        std::string_view error;
    };

    // The first frame in buf, as the server's reader takes it: the signature, a v2 or v3
    // sentinel with its version, and a length bounded by MAX_EXTERNAL_FRAME_LEN (checked before
    // the header is added) or the frame is an error.  need_more until the frame is whole.
    split_result split_frame(std::string_view buf);

    // The text field of a v3 MESSAGE, ERROR or SHUTDOWN, as sent (the caller cleans it).
    // nullopt when the content isn't a msgpack map or the field has the wrong type; an absent
    // field is an empty string.
    std::optional<std::string> frame_text(std::string_view content, uint64_t field);
}

#endif
