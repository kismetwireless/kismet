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

#include <cstddef>

#include "list_sources_frame.h"

#include "mpack/mpack.h"
#include "mpack/mpack_cpp.h"

namespace {
    // Field offsets of the packed headers in kis_external_packet.h
    constexpr size_t off_signature = 0;
    constexpr size_t off_sentinel = 4;
    constexpr size_t off_version = 6;
    constexpr size_t off_length = 8;
    constexpr size_t off_v3_type = 12;
    constexpr size_t off_v3_code = 14;
    constexpr size_t off_v3_seqno = 16;
    constexpr size_t off_v2_command = 12;
    constexpr size_t off_v2_seqno = 44;

    static_assert(offsetof(kismet_external_frame_v3_t, signature) == off_signature);
    static_assert(offsetof(kismet_external_frame_v3_t, v3_sentinel) == off_sentinel);
    static_assert(offsetof(kismet_external_frame_v3_t, v3_version) == off_version);
    static_assert(offsetof(kismet_external_frame_v3_t, length) == off_length);
    static_assert(offsetof(kismet_external_frame_v3_t, pkt_type) == off_v3_type);
    static_assert(offsetof(kismet_external_frame_v3_t, code) == off_v3_code);
    static_assert(offsetof(kismet_external_frame_v3_t, seqno) == off_v3_seqno);
    static_assert(offsetof(kismet_external_frame_v3_t, data) == list_sources::v3_header_len);
    static_assert(offsetof(kismet_external_frame_v2_t, v2_sentinel) == off_sentinel);
    static_assert(offsetof(kismet_external_frame_v2_t, frame_version) == off_version);
    static_assert(offsetof(kismet_external_frame_v2_t, data_sz) == off_length);
    static_assert(offsetof(kismet_external_frame_v2_t, command) == off_v2_command);
    static_assert(offsetof(kismet_external_frame_v2_t, seqno) == off_v2_seqno);
    static_assert(offsetof(kismet_external_frame_v2_t, data) == list_sources::v2_header_len);

    // The server's v3 sends use a code of 1 for success
    constexpr uint16_t server_code = 1;

    template<size_t N>
    void put16(std::array<uint8_t, N>& f, size_t off, uint16_t v) {
        f[off] = static_cast<uint8_t>(v >> 8);
        f[off + 1] = static_cast<uint8_t>(v);
    }

    template<size_t N>
    void put32(std::array<uint8_t, N>& f, size_t off, uint32_t v) {
        f[off] = static_cast<uint8_t>(v >> 24);
        f[off + 1] = static_cast<uint8_t>(v >> 16);
        f[off + 2] = static_cast<uint8_t>(v >> 8);
        f[off + 3] = static_cast<uint8_t>(v);
    }

    uint16_t get16(std::string_view b, size_t off) {
        return static_cast<uint16_t>((static_cast<uint8_t>(b[off]) << 8) | static_cast<uint8_t>(b[off + 1]));
    }

    uint32_t get32(std::string_view b, size_t off) {
        return (static_cast<uint32_t>(static_cast<uint8_t>(b[off])) << 24) |
            (static_cast<uint32_t>(static_cast<uint8_t>(b[off + 1])) << 16) |
            (static_cast<uint32_t>(static_cast<uint8_t>(b[off + 2])) << 8) |
            static_cast<uint32_t>(static_cast<uint8_t>(b[off + 3]));
    }

    list_sources::split_result split_error(std::string_view why) {
        list_sources::split_result r;
        r.status = list_sources::split_status::error;
        r.error = why;
        return r;
    }
}

namespace list_sources {

v2_frame v2_probe_ping() {
    v2_frame f{};
    put32(f, off_signature, KIS_EXTERNAL_PROTO_SIG);
    put16(f, off_sentinel, KIS_EXTERNAL_V2_SIG);
    put16(f, off_version, 2);
    constexpr std::string_view ping = "PING";
    for (size_t i = 0; i < ping.size(); i++)
        f[off_v2_command + i] = static_cast<uint8_t>(ping[i]);
    return f;
}

v3_frame v3_command(uint16_t cmd, uint32_t seqno) {
    v3_frame f{};
    put32(f, off_signature, KIS_EXTERNAL_PROTO_SIG);
    put16(f, off_sentinel, KIS_EXTERNAL_V3_SIG);
    put16(f, off_version, 3);
    put16(f, off_v3_type, cmd);
    put16(f, off_v3_code, server_code);
    put32(f, off_v3_seqno, seqno);
    return f;
}

split_result split_frame(std::string_view buf) {
    split_result r;

    // The signature, sentinel, version and length are common to v2 and v3
    if (buf.size() < off_length + 4)
        return r;

    if (get32(buf, off_signature) != KIS_EXTERNAL_PROTO_SIG)
        return split_error("bad frame signature");

    const auto sentinel = get16(buf, off_sentinel);
    const auto version = get16(buf, off_version);
    size_t header_len;

    if (sentinel == KIS_EXTERNAL_V3_SIG && version == 3) {
        header_len = v3_header_len;
        r.version = frame_version::v3;
    } else if (sentinel == KIS_EXTERNAL_V2_SIG && version == 2) {
        header_len = v2_header_len;
        r.version = frame_version::v2;
    } else {
        return split_error("unknown protocol version");
    }

    // As the server: bounded before the header is added, so nothing wraps on 32-bit
    const size_t data_len = get32(buf, off_length);
    if (data_len >= MAX_EXTERNAL_FRAME_LEN - header_len)
        return split_error("frame larger than the protocol allows");

    if (buf.size() < header_len + data_len)
        return r;

    if (r.version == frame_version::v3) {
        r.cmd = get16(buf, off_v3_type);
        r.code = get16(buf, off_v3_code);
        r.seqno = get32(buf, off_v3_seqno);
    } else {
        r.seqno = get32(buf, off_v2_seqno);
    }

    r.status = split_status::frame;
    r.frame_len = header_len + data_len;
    r.content = buf.substr(header_len, data_len);
    return r;
}

std::optional<std::string> frame_text(std::string_view content, uint64_t field) {
    if (content.empty())
        return std::nullopt;

    mpack_tree_raii tree;
    mpack_tree_init_data(&tree, content.data(), content.size());

    if (!mpack_tree_try_parse(&tree))
        return std::nullopt;

    auto root = mpack_tree_root(&tree);
    auto n = mpack_node_map_uint_optional(root, field);
    if (mpack_tree_error(&tree) != mpack_ok)
        return std::nullopt;

    if (mpack_node_is_missing(n))
        return std::string();

    const char *s = mpack_node_str(n);
    const size_t len = mpack_node_data_len(n);
    if (mpack_tree_error(&tree) != mpack_ok || (s == nullptr && len != 0))
        return std::nullopt;

    return std::string(s == nullptr ? "" : s, len);
}

}
