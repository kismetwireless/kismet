// SPDX-License-Identifier: GPL-2.0-or-later
// Linkable surface of the 0xB0C0 C++ enrichment leg.
//
// The Kismet datasource needs a linkable symbol for the version-keyed
// channel-name lookup: the GSMTAP sub-type is selected off the canonical
// channel NAME, and the generated Kaitai raw parser only exposes
// channel_type() (the per-version integer), never the resolved name.
//
// So the name resolution lives here, declared once and reused by both the
// standalone enrich runner and the datasource-facing adapter (diag_0xb0c0_gsmtap).
#ifndef DIAGSPEC_DIAG_0XB0C0_ENRICH_H
#define DIAGSPEC_DIAG_0XB0C0_ENRICH_H

#include <cstdint>
#include <string>
#include <vector>

namespace diag_0xb0c0_enrich {

// Version-keyed channel_type → canonical channel_name via the generated
// enrichment tables (v20 has its own byte[12] enum; every other version has its
// own oracle-pinned enum). An unmapped value falls back to the honest hex string
// "0x%02X" (upper-case, two hex digits).
std::string channel_name(uint8_t version, uint8_t ct);

// True when the version's table names channel_type `ct` (channel_name() then
// returns a name, not the hex fallback).
bool channel_known(uint8_t version, uint8_t ct);

// True when the version's table maps some channel_type to `name`.
bool version_names_channel(uint8_t version, const std::string& name);

// Derived logic: sib_mask bit N (1..31) set <=> SIB N present. bit0 unused.
std::vector<int> sibs_present(uint32_t sib_mask);

// The header fields the 0xB0C0 legs read, whichever layout the version has.
struct Record {
    uint8_t version = 0;
    uint8_t rrc_release = 0;
    uint8_t channel_type = 0;   // the per-version channel discriminator
    uint16_t pci = 0;
    uint32_t earfcn = 0;        // u32 on the wire from v9 on
    uint16_t sfn = 0;           // 10-bit, masked on every version
    uint8_t subfn = 0;
    bool has_sib_mask = false;  // false on v1 and v2 only
    uint32_t sib_mask = 0;
    uint16_t msg_length = 0;
    std::string msg_data;       // the raw ASN.1 PER RRC PDU (msg_length bytes)
};

// True for a v6/v7 record without the SIB bitmap those versions always carry,
// so its PDU can't be placed.
bool lacks_sib_mask(const std::string& payload);

// Parse a payload into `out`. False for an unknown version, a truncated record,
// or one that lacks_sib_mask(). Never throws.
bool parse_record(const std::string& payload, Record* out);

}  // namespace diag_0xb0c0_enrich

#endif  // DIAGSPEC_DIAG_0XB0C0_ENRICH_H
