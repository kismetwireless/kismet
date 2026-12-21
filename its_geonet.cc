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

#include "its_geonet.h"

#include <algorithm>

// In this file a *_len, avail or left value is a count of captured bytes and bounds reads;
// lengths from the wire are named *_wire and only ever shorten them.

namespace its_gn {

namespace {

constexpr uint16_t be16(const uint8_t *p) {
    return static_cast<uint16_t>((p[0] << 8) | p[1]);
}

constexpr uint32_t be32(const uint8_t *p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
        (static_cast<uint32_t>(p[2]) << 8) | p[3];
}

// Every header that carries an SO PV holds all of it
constexpr bool so_pv_fits(uint8_t ht, uint8_t hst) {
    return so_pv_offset(ht, hst) + long_pv_len <= extended_header_len(ht, hst);
}
static_assert(so_pv_fits(ht_beacon, 0) && so_pv_fits(ht_guc, 0) && so_pv_fits(ht_tsb, 0) &&
        so_pv_fits(ht_tsb, 1) && so_pv_fits(ht_ls, 0) && so_pv_fits(ht_ls, 1));
static_assert(so_pv_fits(ht_gac, 0) && so_pv_fits(ht_gac, 1) && so_pv_fits(ht_gac, 2) &&
        so_pv_fits(ht_gbc, 0) && so_pv_fits(ht_gbc, 1) && so_pv_fits(ht_gbc, 2));

// Forward reads through a span, each checked against the bytes left
class cursor {
public:
    cursor(std::span<const uint8_t> data, size_t pos) :
        data_{data},
        pos_{std::min(pos, data.size())} { }

    size_t pos() const { return pos_; }
    size_t left() const { return data_.size() - pos_; }

    bool u8(uint8_t& v) {
        if (left() < 1)
            return false;
        v = data_[pos_++];
        return true;
    }

    // Big-endian unsigned of 1-4 bytes
    bool uint_be(size_t n, uint32_t& v) {
        if (n < 1 || n > 4 || left() < n)
            return false;
        v = 0;
        for (size_t i = 0; i < n; i++)
            v = (v << 8) | data_[pos_ + i];
        pos_ += n;
        return true;
    }

private:
    std::span<const uint8_t> data_;
    size_t pos_;
};

enum class oer_length : uint8_t { ok, cut, refused };

// OER length determinant (X.696 8.6): short form, or long form with at most
// max_oer_length_bytes length bytes
oer_length read_oer_length(cursor& c, size_t& out_wire) {
    uint8_t b = 0;
    if (!c.u8(b))
        return oer_length::cut;
    if (b < 0x80) {
        out_wire = b;
        return oer_length::ok;
    }
    const size_t n = b & 0x7f;
    if (n == 0 || n > max_oer_length_bytes)
        return oer_length::refused;
    uint32_t v = 0;
    if (!c.uint_be(n, v))
        return oer_length::cut;
    out_wire = v;
    return oer_length::ok;
}

bool stop(result& r, status s) {
    r.st = s;
    return false;
}

// HeaderInfo follows the signed payload: a preamble byte (extension bit and the root
// optionals), then psid as an OER unsigned integer (length byte, value)
void read_psid(std::span<const uint8_t> gn, size_t pos, result& r) {
    cursor c(gn, pos);
    uint8_t preamble = 0;
    uint8_t n = 0;
    uint32_t v = 0;
    if (!c.u8(preamble) || !c.u8(n) || n > max_psid_bytes || !c.uint_be(n, v))
        return;
    r.psid = v;
    r.psid_valid = true;
}

// Walks Ieee1609Dot2Data from off down to the unsecured payload: unsecuredData directly, or
// signedData whose SignedDataPayload.data is an unsecuredData Ieee1609Dot2Data.  One fixed
// level, no recursion.  On success inner_off/inner_len are the payload's captured bytes.
bool walk_secured(std::span<const uint8_t> gn, size_t off, result& r, size_t& inner_off,
        size_t& inner_len) {
    cursor c(gn, off);
    uint8_t version = 0;
    uint8_t tag = 0;
    uint8_t payload_preamble = 0;

    if (!c.u8(version))
        return stop(r, status::truncated);
    if (version != ieee1609dot2_version)
        return stop(r, status::secured_undecoded);
    if (!c.u8(tag))
        return stop(r, status::truncated);

    if (tag == sec_tag_signed) {
        r.sec = security::signed_data;

        // HashAlgorithm, an extensible ENUMERATED; no long-form values are defined
        if (!c.u8(r.hash_id))
            return stop(r, status::truncated);
        if (r.hash_id & 0x80)
            return stop(r, status::secured_undecoded);

        // SignedDataPayload preamble: extension bit, data present, extDataHash present
        if (!c.u8(payload_preamble))
            return stop(r, status::truncated);
        if (!(payload_preamble & 0x40))
            return stop(r, status::secured_undecoded);

        // The signed data, which must be unsecuredData itself
        if (!c.u8(version))
            return stop(r, status::truncated);
        if (version != ieee1609dot2_version)
            return stop(r, status::secured_undecoded);
        if (!c.u8(tag))
            return stop(r, status::truncated);
        if (tag != sec_tag_unsecured)
            return stop(r, status::secured_undecoded);
    } else if (tag == sec_tag_unsecured) {
        r.sec = security::unsecured_data;
    } else {
        return stop(r, status::secured_undecoded);
    }

    size_t inner_wire = 0;
    switch (read_oer_length(c, inner_wire)) {
        case oer_length::ok:
            break;
        case oer_length::cut:
            return stop(r, status::truncated);
        case oer_length::refused:
            return stop(r, status::secured_undecoded);
    }

    const size_t avail = c.left();
    r.sec_inner_wire = inner_wire;
    r.sec_inner_cut = inner_wire > avail;
    inner_off = c.pos();
    inner_len = std::min(inner_wire, avail);

    // HeaderInfo sits right after the data only without extDataHash or extension additions
    if (r.sec == security::signed_data && !r.sec_inner_cut && (payload_preamble & 0xa0) == 0)
        read_psid(gn, inner_off + inner_len, r);

    return true;
}

void parse_long_pv(std::span<const uint8_t, long_pv_len> p, long_pv& pv) {
    pv.manual = p[0] >> 7;
    pv.station_type = (p[0] >> 2) & 0x1f;
    std::copy(p.begin() + 2, p.begin() + 8, pv.mid.begin());
    pv.tst = be32(&p[8]);
    pv.lat = static_cast<int32_t>(be32(&p[12]));
    pv.lon = static_cast<int32_t>(be32(&p[16]));
    const uint16_t pai_speed = be16(&p[20]);
    pv.pai = pai_speed >> 15;
    pv.speed = speed_from_wire(pai_speed);
    pv.heading = be16(&p[22]);
}

// Common header, extended header and BTP from region, which starts at base in the caller's
// span and holds only the bytes this packet may use
void parse_common(std::span<const uint8_t> region, size_t base, result& r) {
    if (region.size() < common_header_len) {
        r.st = status::truncated;
        return;
    }

    const uint8_t *h = region.data();
    r.ch_nh = h[0] >> 4;
    r.ht = h[1] >> 4;
    r.hst = h[1] & 0x0f;
    r.tc = h[2];
    r.flags = h[3];
    r.pl_wire = be16(h + 4);
    r.mhl = h[6];

    const size_t ext_len = extended_header_len(r.ht, r.hst);
    if (ext_len == 0) {
        r.st = status::unknown_header;
        return;
    }

    const size_t hdr_len = common_header_len + ext_len;
    if (region.size() < hdr_len) {
        r.st = status::truncated;
        return;
    }

    parse_long_pv(region.subspan(common_header_len + so_pv_offset(r.ht, r.hst)).first<long_pv_len>(), r.so_pv);
    r.so_pv_valid = true;

    const size_t avail = region.size() - hdr_len;
    r.payload_offset = base + hdr_len;
    r.payload_len = std::min<size_t>(r.pl_wire, avail);
    r.payload_cut = r.pl_wire > avail;

    if (r.ch_nh == ch_nh_btp_a || r.ch_nh == ch_nh_btp_b) {
        r.btp = r.ch_nh == ch_nh_btp_a ? btp_type::a : btp_type::b;

        if (r.payload_len >= btp_header_len) {
            const uint8_t *b = h + hdr_len;
            r.btp_dst_port = be16(b);
            if (r.btp == btp_type::a)
                r.btp_src_port = be16(b + 2);
            else
                r.btp_dst_port_info = be16(b + 2);
            r.btp_valid = true;
            r.pdu_offset = r.payload_offset + btp_header_len;
            r.pdu_len = r.payload_len - btp_header_len;
        }
    }

    r.st = status::ok;
}

}

result parse(std::span<const uint8_t> gn) {
    result r;

    if (gn.size() < basic_header_len)
        return r;

    r.version = gn[0] >> 4;
    r.bh_nh = gn[0] & 0x0f;
    r.lifetime = gn[2];
    r.rhl = gn[3];

    if (r.version > max_version) {
        r.st = status::bad_version;
        return r;
    }

    size_t ch_off = basic_header_len;
    size_t region_len = gn.size() - basic_header_len;

    if (r.bh_nh == bh_nh_secured) {
        if (!walk_secured(gn, basic_header_len, r, ch_off, region_len))
            return r;
    } else if (r.bh_nh != bh_nh_common) {
        r.st = status::unknown_header;
        return r;
    }

    parse_common(gn.subspan(ch_off, region_len), ch_off, r);
    return r;
}

result parse_llc(std::span<const uint8_t> llc) {
    static constexpr std::array<uint8_t, 6> snap{0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00};

    if (llc.size() < llc_snap_len || !std::equal(snap.begin(), snap.end(), llc.begin()) ||
            be16(llc.data() + snap.size()) != ethertype_geonet) {
        result r;
        r.st = status::not_gn;
        return r;
    }

    result r = parse(llc.subspan(llc_snap_len));
    if (r.st == status::ok) {
        r.payload_offset += llc_snap_len;
        if (r.btp_valid)
            r.pdu_offset += llc_snap_len;
    }
    return r;
}

origin attribute(const result& r, const std::array<uint8_t, 6>& transmitter) {
    if (r.st != status::ok || !r.so_pv_valid || r.rhl > r.mhl)
        return origin::invalid;
    if (r.rhl < r.mhl || r.so_pv.mid != transmitter)
        return origin::forwarded;
    return origin::transmitter;
}

}
