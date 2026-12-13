/* libFuzzer harness for the SAEnguine parsers (phy_80211_associds.h): the action body checks,
 * the element walk with its RSN count and OWE Diffie-Hellman checks, the RSN summary and the
 * association request decisions, and the EAPOL-Key reader.  The first byte sets the frame
 * flags, the rest is the body, copied to a buffer of its exact size so any read past it is
 * caught.
 *
 *   unit.sh <tree> test/dot11_mtwifi/ids_fuzz.cc --flavor fuzz --time 60 -- -max_len=2048
 */

#include "config.h"

#include <cstdint>
#include <cstdlib>
#include <memory>
#include <string_view>

#include "phy_80211_associds.h"

using namespace dot11_ids;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    const uint8_t flags = data[0];
    const size_t len = size - 1;

    auto buf = std::make_unique<char[]>(len == 0 ? 1 : len);
    for (size_t i = 0; i < len; i++)
        buf[i] = static_cast<char>(data[i + 1]);

    const std::string_view body(buf.get(), len);

    action_frame f;
    f.body = body;
    f.uncut = flags & 1;
    f.to_ap = flags & 2;
    f.a3_zero = flags & 4;
    // A cut frame was longer as sent
    f.body_wire_len = len + (f.uncut ? 0 : static_cast<uint64_t>(flags >> 3) * 100);

    const auto a = check_action(f);
    if (a.fault == action_fault::nbr_ssid_long && a.value <= ssid_len_max)
        abort();
    if ((a.fault == action_fault::wnm_notify_short || a.fault == action_fault::btm_query_short) &&
            (!f.uncut || a.value >= wnm_body_min))
        abort();

    nbr_request_ssid_len(body);

    const auto w = walk_ies(body);

    if (w.rsn.has_value()) {
        if (w.rsn->data() < body.data() || w.rsn->data() + w.rsn->size() > body.data() + body.size())
            abort();

        const auto c = check_rsn_counts(*w.rsn);
        if (c.fault != rsn_count_fault::none && c.room >= w.rsn->size())
            abort();
    }

    if (w.owe_dh.has_value()) {
        const auto o = check_owe_dh(*w.owe_dh);
        if (o.fault == owe_dh_fault::none && o.element_len < 3)
            abort();
    }

    if (w.bad_ht_op_len == ht_operation_len)
        abort();

    // Stopping at a FILS session only drops what came after it, and only after a FILS AKM
    const auto wf = walk_ies(body, ie_walk_end::fils_session);
    const bool same = wf.clean == w.clean && wf.owe_dh == w.owe_dh && wf.bad_ht_op_len == w.bad_ht_op_len;
    if (wf.rsn != w.rsn || (w.clean && !wf.clean) ||
            (wf.bad_ht_op_len.has_value() && wf.bad_ht_op_len != w.bad_ht_op_len) ||
            ((!w.rsn.has_value() || !rsn_has_fils_akm(*w.rsn)) && !same))
        abort();

    // The body as an RSN element or an OWE element on its own
    const auto counts = check_rsn_counts(body);
    check_owe_dh(body);
    rsn_has_fils_akm(body);

    // The RSN summary reads the layout check_rsn_counts checks, and only what fits
    const auto rs = summarize_rsn(body);
    if (counts.fault == rsn_count_fault::akm && rs.akms_read)
        abort();
    // Version, group cipher and two list counts come before the AKMs, and the AKMs before the
    // capabilities
    if (rs.akms_read && static_cast<size_t>(rs.akm_count) * 4 + 10 > len)
        abort();
    if (rs.capabilities.has_value() && (!rs.akms_read || static_cast<size_t>(rs.akm_count) * 4 + 12 > len))
        abort();
    if (!rs.akms_read && rs.akms != 0)
        abort();

    // The association decisions over the walk's elements and a BSS profile from the flags
    const auto req = summarize_elements(w);
    const bool judged = flags & 1;
    const uint16_t bss = merge_bss_profile(bss_profile_flags(req, flags & 2),
            static_cast<uint16_t>(len > 1 ? (data[1] << 8) | data[len] : 0), flags & 4);
    if ((bss_profile_flags(req, false) & bss_flag::beacon_only) != 0)
        abort();

    // A cut frame changes nothing, and one without a clean walk adds at most the WPS flag
    if (next_bss_profile(bss, req, flags & 2, false, flags & 8) != bss)
        abort();
    const uint16_t unclean = next_bss_profile(bss, req, flags & 2, true, false);
    if ((unclean | bss_flag::wps) != (bss | bss_flag::wps) || (bss & ~unclean) != 0 ||
            (unclean != bss && (!(flags & 2) || !req.presence.wps)))
        abort();
    if (next_bss_profile(bss, req, flags & 2, true, true) !=
            merge_bss_profile(bss, bss_profile_flags(req, flags & 2), flags & 2))
        abort();

    // The BSS profile says whether its last clean beacon carried WPS
    const auto wa = check_wps_assoc(req, judged, bss);
    if (wa.fault != wps_assoc_fault::none &&
            (!judged || !req.presence.wps || !(bss & bss_flag::rsn) || !(bss & bss_flag::beaconed)))
        abort();
    if (wa.high && (bss & bss_flag::wps))
        abort();

    const auto oa = check_owe_assoc(req, flags & 1);
    if (oa != owe_assoc_fault::none && (!req.rsn.akms_read || !(req.rsn.akms & akm_flag::owe)))
        abort();
    if (oa == owe_assoc_fault::no_dh && (!(flags & 1) || req.owe_dh || req.rsn.akm_count != 1))
        abort();

    const auto k = parse_eapol_key(body);
    if (k.has_value()) {
        check_station_eapol(*k);
        if (k->mic_captured && len < 105)
            abort();
    }

    data_fragment d;
    d.more_fragments = flags & 8;
    d.protected_frame = flags & 16;
    d.frag_number = flags >> 5;
    d.uncut = flags & 1;
    d.body_captured = len;
    d.wire_len = len + 24;
    check_fragment(d);

    return 0;
}
