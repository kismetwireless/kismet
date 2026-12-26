// SPDX-License-Identifier: GPL-2.0-or-later
// Linkable surface of the 0xB821 (NR RRC OTA) C++ enrichment leg — the NR
// sibling of diag_0xb0c0_enrich.h (0xB0C0 feeds LTE→GSMTAP; 0xB821 feeds
// NR→Exported-PDU the same way).
//
// The generated Kaitai raw parser (generated/cpp/diag_0xb821) exposes only the
// per-version integer pdu_id() (the channel discriminator) and version(), never
// the resolved 3GPP TS 38.331 channel NAME the Exported-PDU dissector selection
// keys on (as with 0xB0C0). So the name resolution lives here,
// declared once and reused by both the standalone enrich runner and the
// datasource-facing adapter (diag_0xb821_exported_pdu).
#ifndef DIAGSPEC_DIAG_0XB821_ENRICH_H
#define DIAGSPEC_DIAG_0XB821_ENRICH_H

#include <cstdint>
#include <string>

namespace diag_0xb821_enrich {

// Version-keyed pdu_id -> canonical NR RRC channel_name via the generated
// enrichment tables (diagspec::nr_rrc::channel_names_by_version, single-sourced
// from shared_data/enrichment_tables.yaml). Returns "" — the UNMAPPED signal —
// when the version is unsupported or pdu_id is outside that version's map (NB:
// unlike 0xB0C0's channel_name, there is NO hex fallback here; the caller
// declines the record on empty).
std::string channel_name(uint32_t version, uint8_t pdu_id);

// The header fields the 0xB821 legs read, whichever layout the version has.
struct Record {
    uint32_t version = 0;
    uint16_t pci = 0;
    uint32_t arfcn = 0;
    uint8_t pdu_id = 0;      // the per-version channel discriminator
    std::string msg_data;    // the raw ASN.1 PER RRC PDU
};

// Parse a payload into `out`. False when the record is refused, i.e. when the
// native census must count it DROPPED, not decoded: a version with no known
// layout (v7 included), or a record shorter than its header plus the declared
// msg_length (truncated RRC PDU). Every 0xB821 leg reports the same refusal,
// because they all front the same parser. Never throws.
bool parse_record(const std::string& payload, Record* out);

}  // namespace diag_0xb821_enrich

#endif  // DIAGSPEC_DIAG_0XB821_ENRICH_H
