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

#ifndef __ITS_GEONET_H__
#define __ITS_GEONET_H__

// Bounded decode of ITS-G5 GeoNetworking (ETSI EN 302 636-4-1) and BTP (EN 302 636-5-1)
// headers, as carried in 802.11 OCB frames after LLC/SNAP ethertype 0x8947.  A secured packet
// (IEEE 1609.2 / ETSI TS 103 097 v1.3+, COER) is walked only as far as its unsecured payload;
// signer, certificates and signatures are not parsed.
//
// The captured length bounds every read.  Wire lengths (the common header PL, the OER length
// of the secured payload) only ever shorten what is read, and each is kept apart from the
// captured length it is compared with.  Bytes after PL (an FCS, padding, the 1609.2 trailer)
// are ignored.
//
// Only the source position vector (SO PV) is decoded.  The destination PV of a GUC or LS
// reply and the target address of an LS request describe other stations and are skipped.
//
// Pure: no tracker, no globals, no allocation, no exceptions; one call fills one result.

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace its_gn {

constexpr uint16_t ethertype_geonet = 0x8947;

// LLC/SNAP header before the ethertype: AA AA 03 00 00 00
constexpr size_t llc_snap_len = 8;

constexpr size_t basic_header_len = 4;
constexpr size_t common_header_len = 8;
constexpr size_t long_pv_len = 24;
constexpr size_t btp_header_len = 4;

// Basic header version 0 and 1 are defined (EN 302 636-4-1 v1.2 / v1.3+)
constexpr uint8_t max_version = 1;

constexpr uint8_t bh_nh_common = 1;
constexpr uint8_t bh_nh_secured = 2;

constexpr uint8_t ch_nh_btp_a = 1;
constexpr uint8_t ch_nh_btp_b = 2;

// Common header HT values
constexpr uint8_t ht_beacon = 1;
constexpr uint8_t ht_guc = 2;
constexpr uint8_t ht_gac = 3;
constexpr uint8_t ht_gbc = 4;
constexpr uint8_t ht_tsb = 5;
constexpr uint8_t ht_ls = 6;

// HST of a TSB: 0 is a single-hop broadcast (SHB)
constexpr uint8_t hst_tsb_single = 0;

// IEEE 1609.2 Ieee1609Dot2Data protocolVersion, and the COER tags of the content CHOICE
constexpr uint8_t ieee1609dot2_version = 3;
constexpr uint8_t sec_tag_unsecured = 0x80;
constexpr uint8_t sec_tag_signed = 0x81;

// OER long-form lengths of more than 2 bytes are refused; a GN packet never needs them
constexpr size_t max_oer_length_bytes = 2;
constexpr size_t max_psid_bytes = 4;

enum class status : uint8_t {
    ok,
    // parse_llc only: not LLC/SNAP with the GeoNetworking ethertype
    not_gn,
    // A header doesn't fit in the captured bytes, or in the secured payload's OER length
    truncated,
    bad_version,
    // A secured packet that isn't a plain signed or unsecured 1609.2 v3 envelope (encrypted,
    // another version, extension choices, nested more than one level, long OER lengths)
    secured_undecoded,
    // Basic header NH or common header HT/HST not defined
    unknown_header,
};

enum class security : uint8_t {
    none,
    unsecured_data,
    signed_data,
};

enum class btp_type : uint8_t {
    none,
    a,
    b,
};

// Long position vector (EN 302 636-4-1 9.5.2).  Raw wire units; range checks are the caller's
struct long_pv {
    // GN_ADDR: M bit, ITS-S station type (5 bits), MID (normally the 802.11 MAC)
    uint8_t manual = 0;
    uint8_t station_type = 0;
    std::array<uint8_t, 6> mid{};
    // ms modulo 2^32 since 2004-01-01 TAI
    uint32_t tst = 0;
    // 1/10 micro degree
    int32_t lat = 0;
    int32_t lon = 0;
    uint8_t pai = 0;
    // 0.01 m/s, sign-extended from 15 bits
    int16_t speed = 0;
    // 0.1 degree from north, as sent (values over 3600 aren't refused here)
    uint16_t heading = 0;
};

struct result {
    status st = status::truncated;

    // Basic header
    uint8_t version = 0;
    uint8_t bh_nh = 0;
    uint8_t lifetime = 0;
    uint8_t rhl = 0;

    // Secured packet envelope
    security sec = security::none;
    uint8_t hash_id = 0;
    // OER length of the unsecured payload as sent; counting only, never a read bound
    size_t sec_inner_wire = 0;
    // The OER length runs past the captured bytes
    bool sec_inner_cut = false;
    // HeaderInfo psid, when the signed envelope's layout puts it at a fixed place
    bool psid_valid = false;
    uint32_t psid = 0;

    // Common header
    uint8_t ch_nh = 0;
    uint8_t ht = 0;
    uint8_t hst = 0;
    uint8_t tc = 0;
    uint8_t flags = 0;
    // PL as sent; counting only, never a read bound
    uint16_t pl_wire = 0;
    uint8_t mhl = 0;

    bool so_pv_valid = false;
    long_pv so_pv;

    // GN payload after the extended header: offset into the span given to parse, length
    // min(PL, bytes available); payload_cut when PL runs past them
    size_t payload_offset = 0;
    size_t payload_len = 0;
    bool payload_cut = false;

    // BTP header from the common header NH; btp_valid once its 4 bytes are inside the payload
    btp_type btp = btp_type::none;
    bool btp_valid = false;
    uint16_t btp_dst_port = 0;
    // BTP-A source port, or BTP-B destination port info
    uint16_t btp_src_port = 0;
    uint16_t btp_dst_port_info = 0;

    // The ITS PDU after the BTP header, inside the payload
    size_t pdu_offset = 0;
    size_t pdu_len = 0;
};

// Length of the extended header after the common header, 0 for an undefined HT/HST
constexpr size_t extended_header_len(uint8_t ht, uint8_t hst) {
    switch (ht) {
        case ht_beacon:
            return hst == 0 ? 24 : 0;
        case ht_guc:
            return hst == 0 ? 48 : 0;
        case ht_gac:
        case ht_gbc:
            return hst <= 2 ? 44 : 0;
        case ht_tsb:
            return hst <= 1 ? 28 : 0;
        case ht_ls:
            return hst == 0 ? 36 : hst == 1 ? 48 : 0;
        default:
            return 0;
    }
}

// Offset of the SO PV inside the extended header: beacon and SHB start with it, the others
// with a sequence number and a reserved field
constexpr size_t so_pv_offset(uint8_t ht, uint8_t hst) {
    return (ht == ht_beacon || (ht == ht_tsb && hst == hst_tsb_single)) ? 0 : 4;
}

// 15-bit two's complement speed from the low bits of the PAI/speed field
constexpr int16_t speed_from_wire(uint16_t v) {
    const int raw = v & 0x7fff;
    return static_cast<int16_t>((raw & 0x4000) ? raw - 0x8000 : raw);
}

// Parse a GeoNetworking packet starting at the basic header
result parse(std::span<const uint8_t> gn);

// Parse LLC/SNAP + GeoNetworking; not_gn unless the SNAP ethertype is 0x8947.  Offsets in the
// result count from the start of the LLC header.
result parse_llc(std::span<const uint8_t> llc);

enum class origin : uint8_t {
    // The SO PV is the transmitter's own: GN_ADDR MID is the 802.11 source and the packet
    // hasn't been forwarded (RHL == MHL)
    transmitter,
    // Another station's packet relayed by the transmitter, or a MID that isn't the transmitter
    forwarded,
    // No usable SO PV, or RHL above MHL (dropped by GN routers)
    invalid,
};

// Decides whether the SO PV describes the station that sent the 802.11 frame
origin attribute(const result& r, const std::array<uint8_t, 6>& transmitter);

}

#endif
