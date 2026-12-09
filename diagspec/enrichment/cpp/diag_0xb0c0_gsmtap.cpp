// SPDX-License-Identifier: GPL-2.0-or-later
// Implementation of the 0xB0C0 → GSMTAP datasource adapter. See the header.
#include "diag_0xb0c0_gsmtap.h"

#include <exception>
#include <string>

#include "kaitai/kaitaistream.h"
#include "diag_0xb0c0.h"
#include "diag_0xb0c0_enrich.h"
#include "gsmtap.h"

namespace diagspec {
namespace celldiag {

// Versions whose header always carries the u32 SIB bitmap (17 bytes before the
// PDU): v6 over a 504-record census (#792), v7 on every fixture. The parse
// falls back to the bitmap-less 13-byte v2 shape for a record too short for
// the bitmap, or one whose bitmap low half equals len - 13; for these versions
// that fallback frames the bitmap's high half (or a header 4 bytes short) as
// the PDU, so such a record is declined instead.
static constexpr bool always_has_sib_mask(uint8_t version) {
  return version == 0x06 || version == 0x07;
}

bool diag_0xb0c0_to_gsmtap(const uint8_t* payload, std::size_t len,
                           std::vector<uint8_t>& out_frame) {
  // Kaitai throws (std::exception subclasses) on a truncated / malformed
  // buffer; a capture source must never let one bad record abort the stream, so
  // a parse failure DECLINES the record rather than propagating.
  try {
    std::string blob(reinterpret_cast<const char*>(payload), len);
    kaitai::kstream ks(blob);
    diag_0xb0c0_t rec(&ks);

    // The same layout test the observation leg uses before trusting the PDU.
    const bool mask_layout = rec.version() == 20 || rec.nonv20_has_mask();
    if (!mask_layout && always_has_sib_mask(rec.version()))
      return false;

    // channel_name is resolved off the per-version channel_type enum by the
    // enrichment leg; GSMTAP sub-type selection keys on the NAME.
    const std::string chan =
        diag_0xb0c0_enrich::channel_name(rec.version(), rec.channel_type());

    // msg_data() is the raw RRC PDU (Kaitai returns it as a std::string of
    // bytes under KS_STR_ENCODING_NONE); an empty PDU makes the encoder decline.
    const std::string& pdu = rec.msg_data();
    std::vector<uint8_t> msg(pdu.begin(), pdu.end());

    gsmtap::GsmtapFrame frame;
    if (!gsmtap::encode_lte_rrc(chan, static_cast<long>(rec.earfcn()),
                                static_cast<uint32_t>(rec.sfn()), msg, frame)) {
      return false;
    }
    out_frame = frame.serialize();
    return true;
  } catch (const std::exception&) {
    return false;
  }
}

}  // namespace celldiag
}  // namespace diagspec
