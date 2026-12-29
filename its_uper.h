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

#ifndef __ITS_UPER_H__
#define __ITS_UPER_H__

// Bounded decode of the leading fields of ETSI ITS messages in ASN.1 unaligned PER (X.691),
// as carried after the BTP header: the ItsPduHeader of every message, and a fixed prefix of
// CAM (EN 302 637-2 v1.4 / TS 103 900 v2) and DENM (EN 302 637-3 v1.3 / TS 103 831 v2).
//
// Not a general ASN.1 decoder: a fixed sequence of fields, no loops over counts from the wire,
// no SEQUENCE OF, no open types.  An extension addition is never skipped: when a container's
// extension bit is set, what was read of its root is kept and decoding stops before anything
// that would follow its additions (the next container).  Fields are read the same way in
// protocol versions 1 and 2, whose root layouts match for everything decoded here.
//
// Every read is bounded by the bits given; a constrained value past its range is refused.
// Pure: no tracker, no globals, no allocation, no exceptions.

#include <bit>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>

namespace its_uper {

enum class status : uint8_t {
    // Decoded as far as this decoder goes (or up to a set extension bit)
    ok,
    // The BTP port carries no message whose header is decoded; nothing read
    not_decoded,
    // The bits ran out
    truncated,
    // A constrained value past its range: not a valid encoding
    bad_value,
    // The messageId isn't the message of the BTP port
    wrong_message,
    // A CAM or DENM protocolVersion other than 1 or 2: header only
    unknown_version,
};

// Errors count against the station; the rest don't
constexpr bool is_error(status s) {
    return s == status::truncated || s == status::bad_value || s == status::wrong_message;
}

// MSB-first reader over a byte span, bounded to a bit count no larger than the span
class bit_reader {
public:
    constexpr explicit bit_reader(std::span<const uint8_t> buf) :
        buf_{buf},
        end_{span_bits(buf)} { }

    // At most nbits of buf, for the truncation tests
    constexpr bit_reader(std::span<const uint8_t> buf, size_t nbits) :
        buf_{buf},
        end_{nbits < span_bits(buf) ? nbits : span_bits(buf)} { }

    constexpr size_t position() const {
        return pos_;
    }

    constexpr size_t bits_left() const {
        return end_ - pos_;
    }

    // n from 0 to 32 bits; truncated, with nothing consumed, if fewer than n remain
    constexpr status read(unsigned int n, uint32_t& out) {
        if (n > 32)
            return status::bad_value;

        if (n > bits_left())
            return status::truncated;

        // A byte's worth at a time: the rest of the current byte, whole bytes, then the tail
        uint64_t v = 0;
        size_t p = pos_;
        for (unsigned int left = n; left > 0; ) {
            const unsigned int off = static_cast<unsigned int>(p & 7);
            const unsigned int take = left < 8 - off ? left : 8 - off;
            v = (v << take) | ((buf_[p >> 3] >> (8 - off - take)) & ((1u << take) - 1));
            p += take;
            left -= take;
        }

        pos_ = p;
        out = static_cast<uint32_t>(v);
        return status::ok;
    }

    constexpr status read_bit(bool& out) {
        uint32_t v = 0;
        const auto s = read(1, v);
        out = v != 0;
        return s;
    }

    // n from 0 to 64 bits, as a high part of n - 32 bits and a low part of 32
    constexpr status read_wide(unsigned int n, uint64_t& out) {
        if (n > 64)
            return status::bad_value;

        if (n > bits_left())
            return status::truncated;

        if (n <= 32) {
            uint32_t v = 0;
            const auto s = read(n, v);
            out = v;
            return s;
        }

        uint32_t hi = 0, lo = 0;
        if (read(n - 32, hi) != status::ok || read(32, lo) != status::ok)
            return status::truncated;

        out = (static_cast<uint64_t>(hi) << 32) | lo;
        return status::ok;
    }

    // Constrained whole number lb..ub (X.691 12.2.2, unaligned): the offset from lb in the
    // fewest bits that hold ub - lb; bad_value for an offset past ub
    constexpr status read_constrained(int64_t lb, int64_t ub, int64_t& out) {
        if (ub < lb)
            return status::bad_value;

        const uint64_t range = static_cast<uint64_t>(ub) - static_cast<uint64_t>(lb);
        uint64_t off = 0;

        const auto s = read_wide(static_cast<unsigned int>(std::bit_width(range)), off);
        if (s != status::ok)
            return s;

        if (off > range)
            return status::bad_value;

        out = static_cast<int64_t>(static_cast<uint64_t>(lb) + off);
        return status::ok;
    }

private:
    static constexpr size_t span_bits(std::span<const uint8_t> b) {
        constexpr size_t max_bytes = std::numeric_limits<size_t>::max() / 8;
        return (b.size() < max_bytes ? b.size() : max_bytes) * 8;
    }

    std::span<const uint8_t> buf_;
    size_t end_ = 0;
    size_t pos_ = 0;
};

// ItsPduHeader messageId values (TS 102 894-2 MessageId)
constexpr uint8_t message_id_denm = 1;
constexpr uint8_t message_id_cam = 2;
constexpr uint8_t message_id_spatem = 4;
constexpr uint8_t message_id_mapem = 5;
constexpr uint8_t message_id_ivim = 6;
constexpr uint8_t message_id_cpm = 14;
constexpr uint8_t message_id_vam = 16;

// BTP well-known ports (TS 103 248)
constexpr uint16_t port_cam = 2001;
constexpr uint16_t port_denm = 2002;
constexpr uint16_t port_mapem = 2003;
constexpr uint16_t port_spatem = 2004;
constexpr uint16_t port_ivim = 2006;
constexpr uint16_t port_cpm = 2009;
constexpr uint16_t port_vam = 2018;

// The messageId a BTP port carries, 0 for a port whose messages aren't decoded
constexpr uint8_t message_id_for_port(uint16_t port) {
    switch (port) {
        case port_cam:
            return message_id_cam;
        case port_denm:
            return message_id_denm;
        case port_mapem:
            return message_id_mapem;
        case port_spatem:
            return message_id_spatem;
        case port_ivim:
            return message_id_ivim;
        case port_cpm:
            return message_id_cpm;
        case port_vam:
            return message_id_vam;
        default:
            return 0;
    }
}

// Value ranges (TS 102 894-2 CDD; the same in v1 ITS-Container for the fields used here)
constexpr int64_t latitude_min = -900000000;
constexpr int64_t latitude_max = 900000001;
constexpr int64_t longitude_min = -1800000000;
constexpr int64_t longitude_max = 1800000001;
constexpr int64_t semi_axis_max = 4095;
constexpr int64_t heading_value_max = 3601;
constexpr int64_t altitude_min = -100000;
constexpr int64_t altitude_max = 800001;
constexpr int64_t altitude_confidence_max = 15;
constexpr int64_t confidence_min = 1;
constexpr int64_t confidence_max = 127;
constexpr int64_t speed_value_max = 16383;
constexpr int64_t station_id_max = 4294967295;
constexpr int64_t sequence_number_max = 65535;
constexpr int64_t generation_delta_time_max = 65535;
// TimestampIts: ms since 2004-01-01 00:00:00.000 UTC, 42 bits
constexpr int64_t timestamp_its_max = 4398046511103;
constexpr int64_t validity_duration_max = 86400;
constexpr uint32_t validity_duration_default = 600;
constexpr int64_t transmission_interval_min = 1;
constexpr int64_t transmission_interval_max = 10000;
constexpr int64_t standard_length_3b_max = 7;
constexpr int64_t traffic_direction_max = 3;
constexpr int64_t termination_max = 1;
constexpr int64_t information_quality_max = 7;
// CauseCodeChoice has 129 alternatives (0..128), every one a sub cause code of 0..255
constexpr int64_t cause_code_choice_max = 128;

enum class message : uint8_t {
    other,
    cam,
    denm,
};

struct header {
    uint8_t protocol_version = 0;
    uint8_t message_id = 0;
    uint32_t station_id = 0;
};

// ReferencePosition (v1) / ReferencePositionWithConfidence (v2), raw units
struct reference_position {
    // 1/10 micro degree; latitude_max / longitude_max mean unavailable
    int32_t lat = 0;
    int32_t lon = 0;
    // cm, and 0.1 degree from north
    uint16_t semi_major = 0;
    uint16_t semi_minor = 0;
    uint16_t semi_major_orientation = 0;
    // cm; altitude_max means unavailable
    int32_t altitude = 0;
    uint8_t altitude_confidence = 0;
};

struct cam_fields {
    bool generation_valid = false;
    uint16_t generation_delta_time = 0;

    // Basic container: station type and reference position
    bool basic_valid = false;
    uint8_t station_type = 0;
    reference_position position;

    // High frequency container: the vehicle alternative's heading and speed, or a roadside
    // unit's (nothing of it decoded)
    bool hf_valid = false;
    bool hf_vehicle = false;
    // 0.1 degree (3601 unavailable), 0.01 m/s (16383 unavailable)
    uint16_t heading = 0;
    uint8_t heading_confidence = 0;
    uint16_t speed = 0;
    uint8_t speed_confidence = 0;
};

struct denm_fields {
    // Management container, all of its root
    bool management_valid = false;
    uint32_t action_station_id = 0;
    uint16_t action_sequence = 0;
    // TimestampIts
    uint64_t detection_time = 0;
    uint64_t reference_time = 0;
    bool termination_present = false;
    // 0 isCancellation, 1 isNegation
    uint8_t termination = 0;
    reference_position event_position;
    bool awareness_distance_present = false;
    uint8_t awareness_distance = 0;
    bool traffic_direction_present = false;
    uint8_t traffic_direction = 0;
    // validity_duration_default when absent
    uint32_t validity_duration = 0;
    bool transmission_interval_present = false;
    uint16_t transmission_interval = 0;
    uint8_t station_type = 0;

    // Situation container (optional): event type
    bool situation_present = false;
    bool situation_valid = false;
    uint8_t information_quality = 0;
    // v1 CauseCodeType / v2 CauseCodeChoice alternative, and the sub cause code
    uint8_t cause = 0;
    uint8_t subcause = 0;
};

struct result {
    status st = status::not_decoded;
    message kind = message::other;

    // Read, and its messageId is the one of the BTP port
    bool header_valid = false;
    header hdr;

    // A container's extension bit was set and decoding stopped after its root
    bool stopped_at_extension = false;

    cam_fields cam;
    denm_fields denm;

    // A DENM's originatingStationId, kept even when the management container is cut after it
    bool denm_originator_valid = false;
    uint32_t denm_originator = 0;

    // Bits consumed
    size_t bits_read = 0;
};

// Decode the ITS PDU after a BTP header with this destination port
result decode(std::span<const uint8_t> pdu, uint16_t btp_dst_port);

// The same, reading at most nbits of pdu
result decode_bits(std::span<const uint8_t> pdu, size_t nbits, uint16_t btp_dst_port);

}

#endif
