// SPDX-License-Identifier: GPL-2.0-or-later
// 0xB0C0 C++ enrichment leg.
//
// Consumes the ksc-generated Kaitai C++ raw fields (generated/cpp/diag_0xb0c0.*)
// and produces the enriched fields that need no C++ ASN.1 decoder:
//   * channel_name   -- version-keyed enum lookup      (shared table data)
//   * sibs_present    -- sib_mask bit walk              (trivial derived logic)
//
// It stops at the opaque msg_data PER blob. The SIB / NAS / measConfig /
// MeasurementReport decode lives in the separate LTE RRC decoders
// (lte_rrc_sib, lte_rrc_reconfig, lte_rrc_meas_report).
//
// LIBRARY TU: the two helpers are declared in diag_0xb0c0_enrich.h and reused
// by both the standalone runner (diag_0xb0c0_enrich_verify.cpp) and the
// datasource adapter (diag_0xb0c0_gsmtap.cpp). This TU carries no main(), so it
// can be linked into another program.
#include <cstdint>
#include <cstdio>
#include <exception>
#include <map>
#include <string>
#include <utility>
#include <vector>
#include "diag_0xb0c0_enrich.h"

#include "kaitai/kaitaistream.h"
#include "diag_0xb0c0.h"

// The v20 / non-v20 channel-name enums are generated into diagspec::lte_rrc from
// shared_data/enrichment_tables.yaml, with drift caught by the shared-table drift
// check.
#include "../../generated/cpp/enrichment_tables.h"

namespace diag_0xb0c0_enrich {

// Version-keyed channel_type → channel_name via the generated tables. v20 uses
// its own byte[12] enum; every other version has its own oracle-pinned enum
// (there is NO single non-v20 map). An unmapped value falls back to an honest
// hex string, "0x%02X" (upper-case, two hex digits).
// The version's channel table, or null when no table covers the version.
static const std::map<int, std::string>* channel_table(uint8_t version) {
    if (version == 20)
        return &diagspec::lte_rrc::v20_channel_names();
    const auto& byver = diagspec::lte_rrc::nonv20_channel_names();
    auto vit = byver.find(version);
    return vit != byver.end() ? &vit->second : nullptr;
}

bool channel_known(uint8_t version, uint8_t ct) {
    const auto* t = channel_table(version);
    return t != nullptr && t->find(ct) != t->end();
}

bool version_names_channel(uint8_t version, const std::string& name) {
    const auto* t = channel_table(version);
    if (t == nullptr)
        return false;
    for (const auto& kv : *t)
        if (kv.second == name)
            return true;
    return false;
}

std::string channel_name(uint8_t version, uint8_t ct) {
    if (const auto* t = channel_table(version)) {
        auto it = t->find(ct);
        if (it != t->end()) return it->second;
    }
    // honest hex fallback: "0x" + two upper-case hex digits
    char buf[8];
    std::snprintf(buf, sizeof(buf), "0x%02X", ct);
    return std::string(buf);
}

// derived logic: sib_mask bit N (1..31) set <=> SIB N present. bit0 unused.
std::vector<int> sibs_present(uint32_t sib_mask) {
    std::vector<int> out;
    for (int n = 1; n < 32; ++n)
        if (sib_mask & (1u << n)) out.push_back(n);
    return out;
}

// v6 and v7 always carry the u32 SIB bitmap, which puts the PDU at 17: v6 over
// a 504-record census, v7 on every fixture. A record whose lengths only fit a
// header 4 bytes short of it would be read at the wrong place.
bool lacks_sib_mask(const std::string& p) {
    const size_t n = p.size();
    if (n < 13 || (p[0] != 0x06 && p[0] != 0x07))
        return false;
    auto u16 = [&p](size_t i) {
        return static_cast<size_t>(static_cast<unsigned char>(p[i])) |
               (static_cast<size_t>(static_cast<unsigned char>(p[i + 1])) << 8);
    };
    if (n < 17)
        return 13 + u16(11) <= n;
    return 13 + u16(11) == n && 17 + u16(15) != n;
}

namespace {

// Fill `out` from one layout's body. False when the body is not that type,
// which the switch below rules out; kept so a mismatch refuses rather than
// dereferencing a null. Every layout names these fields alike; sfn / subfn
// are the type's value instances (the 10-bit SFN mask lives in the .ksy).
template <class Body>
bool flatten(kaitai::kstruct* raw_body, Record* out) {
    Body* body = dynamic_cast<Body*>(raw_body);
    if (body == nullptr)
        return false;
    out->rrc_release = body->rrc_release();
    out->channel_type = body->channel_type();
    out->pci = body->pci();
    out->earfcn = static_cast<uint32_t>(body->earfcn());
    out->sfn = static_cast<uint16_t>(body->sfn());
    out->subfn = static_cast<uint8_t>(body->subfn());
    out->msg_length = body->msg_length();
    out->msg_data = body->msg_data();
    return true;
}

// Every layout but the v1 / v2 one carries the u32 sib_mask between channel_type
// and msg_length.
template <class Body>
bool flatten_masked(kaitai::kstruct* raw_body, Record* out) {
    if (!flatten<Body>(raw_body, out))
        return false;
    Body* body = dynamic_cast<Body*>(raw_body);
    out->has_sib_mask = true;
    out->sib_mask = body->sib_mask();
    return true;
}

}  // namespace

bool parse_record(const std::string& payload, Record* out) {
    if (lacks_sib_mask(payload))
        return false;
    // Refused: a version with no known layout, or a payload shorter than its
    // version's header + msg_length, which is an EOF in the generated parser.
    try {
        kaitai::kstream ks(payload);
        diag_0xb0c0_t rec(&ks);
        Record r;
        r.version = rec.version();
        bool known = false;
        switch (rec.version()) {
            case 0x14: known = flatten_masked<diag_0xb0c0_t::v20_t>(rec.body(), &r); break;
            case 0x01: case 0x02:
                       known = flatten<diag_0xb0c0_t::narrow_t>(rec.body(), &r); break;
            case 0x06: case 0x07:
                       known = flatten_masked<diag_0xb0c0_t::narrow_rb_t>(rec.body(), &r); break;
            case 0x09: case 0x0c: case 0x0d: case 0x0e: case 0x0f:
                       known = flatten_masked<diag_0xb0c0_t::wide_t>(rec.body(), &r); break;
            case 0x18: known = flatten_masked<diag_0xb0c0_t::wide_rb_t>(rec.body(), &r); break;
            case 0x1a: case 0x1b:
                       known = flatten_masked<diag_0xb0c0_t::bearer_t>(rec.body(), &r); break;
            case 0x1e: known = flatten_masked<diag_0xb0c0_t::bearer_pad_t>(rec.body(), &r); break;
            default: break;                       // unknown_version
        }
        if (!known)
            return false;
        if (out != nullptr)
            *out = std::move(r);
        return true;
    } catch (const std::exception&) {
        return false;                             // EOF: a truncated record
    }
}

// ---------------------------------------------------------------------------
// The ASN.1/UPER PER decode of the msg_data blob is not done in this TU: it is
// the uper + asn1_helpers + lte_rrc_sib* + lte_rrc_reconfig + lte_rrc_meas_report
// layer, the part that churns with firmware. It lives in lte_rrc_sib.{h,cpp}
// (SIB1 cellAccessRelatedInfo: PLMN / TAC / CellID, decode_sib1_cell_access) and
// the sibling lte_rrc_* files.
//
// Do not add a stub here that returns placeholder RRC fields: an unpopulated
// result struct is a dead symbol that looks like a decoder. The GSMTAP adapter
// (diag_0xb0c0_gsmtap.cpp) does not need an RRC decode at all: it wraps the RAW
// msg_data PDU and lets Wireshark's ASN.1 dissector decode it, so
// channel_name() above is the only enrichment on that path.

} // namespace diag_0xb0c0_enrich
