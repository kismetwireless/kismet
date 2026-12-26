// SPDX-License-Identifier: GPL-2.0-or-later
// 0xB821 (NR RRC OTA) C++ enrichment leg — the one liftable enrichment the
// NR→Exported-PDU adapter needs: the version-keyed pdu_id -> channel_name lookup
// (the NR counterpart of the 0xB0C0 leg).
//
// Like diag_0xb0c0_enrich.cpp, this STOPS at the opaque msg_data PER blob: the
// NR RRC / SIB / MIB / measConfig ASN.1 decode is a separate enrichment and is
// NOT done here — the Exported-PDU adapter (diag_0xb821_exported_pdu)
// wraps the RAW msg_data PDU and lets Wireshark's nr-rrc.<channel> dissector
// decode it, so channel_name() below is the only enrichment on that path.
#include <cstdint>
#include <exception>
#include <string>
#include <utility>

#include "diag_0xb821_enrich.h"

#include "kaitai/kaitaistream.h"
#include "diag_0xb821.h"

// The NR RRC pdu_id->name maps are generated
// into diagspec::nr_rrc from shared_data/enrichment_tables.yaml, with drift
// caught by the shared-table drift check.
#include "../../generated/cpp/enrichment_tables.h"

namespace diag_0xb821_enrich {

std::string channel_name(uint32_t version, uint8_t pdu_id) {
    const auto& byver = diagspec::nr_rrc::channel_names_by_version();
    auto vit = byver.find(static_cast<int>(version));
    if (vit == byver.end()) {
        return "";  // unsupported version -> unmapped signal
    }
    auto it = vit->second.find(static_cast<int>(pdu_id));
    if (it == vit->second.end()) {
        return "";  // pdu_id outside this version's map -> unmapped signal
    }
    return it->second;
}

namespace {

// Every version's type names these fields alike.
template <class Body>
bool flatten(kaitai::kstruct* raw_body, Record* out) {
    Body* body = dynamic_cast<Body*>(raw_body);
    if (body == nullptr)
        return false;
    out->pci = body->pci();
    out->arfcn = body->arfcn();
    out->pdu_id = body->pdu_id();
    out->msg_data = body->msg_data();
    return true;
}

}  // namespace

bool parse_record(const std::string& payload, Record* out) {
    try {
        kaitai::kstream ks(payload);
        diag_0xb821_t rec(&ks);
        Record r;
        r.version = rec.version();
        bool known = false;
        switch (rec.version()) {
            case 9:  known = flatten<diag_0xb821_t::v9_t>(rec.body(), &r); break;
            case 12: known = flatten<diag_0xb821_t::v12_t>(rec.body(), &r); break;
            case 14: known = flatten<diag_0xb821_t::v14_t>(rec.body(), &r); break;
            case 17: known = flatten<diag_0xb821_t::v17_t>(rec.body(), &r); break;
            case 19: known = flatten<diag_0xb821_t::v19_t>(rec.body(), &r); break;
            case 23: known = flatten<diag_0xb821_t::v23_t>(rec.body(), &r); break;
            case 26: known = flatten<diag_0xb821_t::v26_t>(rec.body(), &r); break;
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

}  // namespace diag_0xb821_enrich
