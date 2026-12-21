#ifndef __ITS_CHECK_H__
#define __ITS_CHECK_H__

// Invariants every its_gn::parse result holds for any input, shared by the unit test and the
// fuzz harness.  Returns the first one broken, or nullptr.  Reads every payload byte the
// result points at, so ASan/MSan see an offset outside the input.

#include <cstddef>
#include <cstdint>
#include <span>

#include "its_geonet.h"

inline const char *its_check(const its_gn::result& r, std::span<const uint8_t> in) {
    using namespace its_gn;

    if (r.version > max_version && r.st != status::bad_version)
        return "version above max without bad_version";
    if (r.psid_valid && r.sec != security::signed_data)
        return "psid without a signed envelope";
    if (r.sec != security::none && r.bh_nh != bh_nh_secured)
        return "envelope without secured NH";

    if (r.st != status::ok) {
        if (r.so_pv_valid || r.btp_valid || r.payload_offset || r.payload_len || r.pdu_offset || r.pdu_len)
            return "payload or SO PV set without ok";
        if (attribute(r, r.so_pv.mid) != origin::invalid)
            return "attributable without ok";
        return nullptr;
    }

    if (!r.so_pv_valid)
        return "ok without SO PV";
    const size_t ext_len = extended_header_len(r.ht, r.hst);
    if (ext_len == 0)
        return "ok with undefined HT/HST";
    if (r.bh_nh != bh_nh_common && r.bh_nh != bh_nh_secured)
        return "ok with undefined basic NH";
    if (r.payload_offset < basic_header_len + common_header_len + ext_len)
        return "payload inside the headers";
    if (r.payload_offset > in.size() || r.payload_len > in.size() - r.payload_offset)
        return "payload past the input";
    if (r.payload_len > r.pl_wire)
        return "payload longer than PL";
    if (r.payload_cut != (r.pl_wire > r.payload_len))
        return "payload_cut disagrees with PL";
    if (r.sec != security::none && r.payload_len > r.sec_inner_wire)
        return "payload longer than the OER length";
    if (r.sec != security::none && r.sec_inner_cut && r.psid_valid)
        return "psid read past a cut envelope";

    if (r.btp_valid != (r.btp != btp_type::none && r.payload_len >= btp_header_len))
        return "btp_valid";
    if (r.btp_valid) {
        if (r.pdu_offset != r.payload_offset + btp_header_len || r.pdu_len + btp_header_len != r.payload_len)
            return "PDU outside the payload";
    } else if (r.pdu_offset || r.pdu_len || r.btp_dst_port || r.btp_src_port || r.btp_dst_port_info) {
        return "BTP fields without a BTP header";
    }

    const auto& pv = r.so_pv;
    if (pv.manual > 1 || pv.station_type > 31 || pv.pai > 1)
        return "GN_ADDR or PAI field wider than its bits";
    if (pv.speed < -16384 || pv.speed > 16383)
        return "speed outside 15 bits";

    const auto o = attribute(r, pv.mid);
    if ((r.rhl > r.mhl) != (o == origin::invalid))
        return "attribution with RHL above MHL";
    if (r.rhl == r.mhl && o != origin::transmitter)
        return "own MID not attributed";

    unsigned sum = 0;
    for (size_t i = 0; i < r.payload_len; i++)
        sum += in[r.payload_offset + i];
    volatile unsigned sink = sum;
    (void) sink;

    return nullptr;
}

#endif
