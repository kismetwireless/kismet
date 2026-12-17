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

#ifndef __KIS_EXTERNAL_FRAME_H__
#define __KIS_EXTERNAL_FRAME_H__

// Splitting a capture IPC byte stream or websocket message into frames, before anything reads
// a frame's content.  No globals, so tests and fuzzers link it alone.

#include <cstddef>
#include <cstdint>

#include "kis_external_packet.h"

enum class kis_external_frame_status : uint8_t {
    complete,
    // Not enough bytes yet for the header or the whole frame
    need_more,
    bad_signature,
    oversized,
    // Neither a v2 nor a v3 frame header
    unknown_protocol,
    // A websocket message holding more frames than allowed
    too_many_frames,
};

struct kis_external_frame_scan {
    kis_external_frame_status status = kis_external_frame_status::need_more;
    // The whole frame, header included, when complete
    size_t length = 0;
    // The header's content length, for an oversized frame's log line
    uint32_t data_sz = 0;
    bool v2 = false;
};

namespace kis_external_frame {
    constexpr uint32_t read_be32(const uint8_t *p) {
        return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
            (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
    }

    constexpr uint16_t read_be16(const uint8_t *p) {
        return static_cast<uint16_t>((p[0] << 8) | p[1]);
    }
}

// The frame at the start of data.  The size limit is the one the server reads frames with
// (handle_packet): content shorter than MAX_EXTERNAL_FRAME_LEN less the header.  data_sz is
// checked before the header is added, so the sum can't wrap.
inline kis_external_frame_scan kis_external_scan_frame(const void *data, size_t avail) {
    using kis_external_frame::read_be16;
    using kis_external_frame::read_be32;

    kis_external_frame_scan ret;

    if (data == nullptr || avail < sizeof(kismet_external_frame_stub_t))
        return ret;

    const auto p = static_cast<const uint8_t *>(data);

    if (read_be32(p) != KIS_EXTERNAL_PROTO_SIG) {
        ret.status = kis_external_frame_status::bad_signature;
        return ret;
    }

    const auto sentinel = read_be16(p + 4);
    const auto version = read_be16(p + 6);
    ret.data_sz = read_be32(p + 8);

    size_t header_sz;

    if (sentinel == KIS_EXTERNAL_V2_SIG && version == 2) {
        header_sz = sizeof(kismet_external_frame_v2_t);
        ret.v2 = true;
    } else if (sentinel == KIS_EXTERNAL_V3_SIG && version == 3) {
        header_sz = sizeof(kismet_external_frame_v3_t);
    } else {
        ret.status = kis_external_frame_status::unknown_protocol;
        return ret;
    }

    if (ret.data_sz >= MAX_EXTERNAL_FRAME_LEN - header_sz) {
        ret.status = kis_external_frame_status::oversized;
        return ret;
    }

    const size_t length = header_sz + ret.data_sz;

    if (avail < length)
        return ret;

    ret.status = kis_external_frame_status::complete;
    ret.length = length;
    return ret;
}

// Complete v3 packet reports already waiting behind a validated packet report.
// Never wait to fill a buffer or include a control command. Bound the storage
// one retained packet can pin, even when the stream contains a much longer run.
inline size_t kis_external_packet_run(const void *data, size_t avail, size_t first_length) {
    constexpr size_t limit = 8192;
    const auto p = static_cast<const uint8_t *>(data);
    const size_t end = avail < limit ? avail : limit;
    size_t off = first_length;

    while (off < end) {
        const auto f = kis_external_scan_frame(p + off, end - off);
        if (f.status != kis_external_frame_status::complete || f.v2 ||
                kis_external_frame::read_be16(p + off + offsetof(kismet_external_frame_v3_t, pkt_type)) != KIS_EXTERNAL_V3_KDS_PACKET)
            break;
        off += f.length;
    }

    return off;
}

struct kis_external_message_scan {
    // complete when the message is whole frames end to end; otherwise why it isn't, where
    // need_more is a partial frame (or an empty message), which can't be completed
    kis_external_frame_status status = kis_external_frame_status::need_more;
    size_t frames = 0;
    // The frame that failed, for the log line
    uint32_t data_sz = 0;
};

// A websocket message must be one or more whole frames, at most max_frames of them
inline kis_external_message_scan kis_external_scan_message(const void *data, size_t size, size_t max_frames) {
    kis_external_message_scan ret;

    const auto p = static_cast<const uint8_t *>(data);
    size_t off = 0;

    while (off < size) {
        const auto f = kis_external_scan_frame(p + off, size - off);

        if (f.status != kis_external_frame_status::complete) {
            ret.status = f.status;
            ret.data_sz = f.data_sz;
            return ret;
        }

        if (++ret.frames > max_frames) {
            ret.status = kis_external_frame_status::too_many_frames;
            return ret;
        }

        off += f.length;
    }

    if (ret.frames > 0)
        ret.status = kis_external_frame_status::complete;

    return ret;
}

#endif
