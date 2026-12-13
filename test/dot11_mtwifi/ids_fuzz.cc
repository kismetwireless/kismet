/* libFuzzer harness for the SAEnguine parsers (phy_80211_associds.h): the action body checks
 * and the error-bit robust action decision (against a reference table), the element walk with
 * its RSN count and OWE Diffie-Hellman checks, the RSN summary and the association request
 * decisions, and the EAPOL-Key reader.  The first byte sets the frame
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

// UNPROTROBUSTACTION's decision written out from 802.11-2020 9.4.1.11 and 9.6, apart from the
// header's tables: a robust category with the error bit, carrying a station's request or report
// (not DLS request 2/0 or WNM notification request 10/26)
static bool ref_unprot_robust(uint8_t category, uint8_t action) {
    static constexpr uint8_t robust[] = {0, 1, 2, 3, 5, 6, 8, 9, 10, 13, 14, 16, 18, 19, 23, 24, 25,
        27, 28, 29, 31, 126};
    static constexpr uint8_t sta_sends[][2] = {{0, 1}, {0, 3}, {1, 0}, {5, 1}, {5, 3}, {5, 4},
        {6, 1}, {6, 3}, {8, 0}, {8, 1}, {9, 10}, {9, 12}, {10, 6}, {10, 8}, {10, 9}, {10, 13},
        {10, 16}, {10, 18}, {10, 23}};

    if (!(category & 0x80))
        return false;

    const auto low = static_cast<uint8_t>(category & 0x7f);
    bool is_robust = false;
    for (auto c : robust)
        is_robust |= c == low;

    bool listed = false;
    for (const auto& e : sta_sends)
        listed |= e[0] == low && e[1] == action;

    return is_robust && listed;
}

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
    f.a1_unicast = flags & 0x80;
    // A cut frame was longer as sent, by flag bits 3-6
    f.body_wire_len = len + (f.uncut ? 0 : static_cast<uint64_t>((flags >> 3) & 0x0f) * 100);

    const auto a = check_action(f);
    if (a.fault == action_fault::nbr_ssid_long && a.value <= ssid_len_max)
        abort();
    if ((a.fault == action_fault::wnm_notify_short || a.fault == action_fault::btm_query_short) &&
            (!f.uncut || a.value >= wnm_body_min))
        abort();

    // UNPROTROBUSTACTION against the reference: on a unicast frame to the AP whose category and
    // action were captured, raised without a MTWIFIACTIONLEN fault, marked for the fallback
    // with one
    const auto ac = check_action_frame(f);
    if (ac.len.fault != a.fault || ac.len.value != a.value)
        abort();
    const bool want = body.size() >= 2 && f.to_ap && f.a1_unicast &&
        ref_unprot_robust(static_cast<uint8_t>(body[0]), static_cast<uint8_t>(body[1]));
    if (ac.unprot_robust != (want && a.fault == action_fault::none) ||
            ac.unprot_robust_len_fault != (want && a.fault != action_fault::none))
        abort();
    if (body.size() >= 2 && check_unprot_robust_action(static_cast<uint8_t>(body[0]),
                static_cast<uint8_t>(body[1]), f.to_ap && f.a1_unicast) != want)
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

    // Every counted RSN element is a whole one: 2 bytes at least
    if (w.rsn.has_value() != (w.rsn_count > 0) || static_cast<size_t>(w.rsn_count) * 2 > len)
        abort();

    // The body as a WPS element's attributes: each one found is whole and at least 1 byte long
    wps_attr_summary wps_attrs;
    note_wps_attrs(wps_attrs, body);
    if ((wps_attrs.version || wps_attrs.request_type) && len < 5)
        abort();
    if (wps_attrs.zero_uuid && len < 4 + wps_uuid_len)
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
    // A probe response never changes what only beacons say, and after a beacon leaves the RSN
    // bits as they were; before one it sets them
    const uint16_t probed = merge_bss_profile(bss, bss_profile_flags(req, false), false);
    if ((probed & bss_flag::beacon_only) != (bss & bss_flag::beacon_only))
        abort();
    if ((bss & bss_flag::beaconed) ? (probed != bss) :
            ((probed & bss_flag::rsn_bits) != (bss_profile_flags(req, false) & bss_flag::rsn_bits)))
        abort();
    if (next_bss_profile(bss, req, false, true, true) != probed)
        abort();
    if (w.later_rsn_wpa3 && w.rsn_count < 2)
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

    // The WPS tiers: what each needs from the request and the BSS
    const auto wa = check_wps_assoc(req, judged, bss);
    const bool beaconed = bss & bss_flag::beaconed;
    // Only a P2P group owner's beacons exempt a request; (a) and (b) need nothing else from the
    // BSS, the others a beaconed RSN BSS
    const bool p2p_excluded = req.presence.p2p && (bss & bss_flag::p2p);
    const bool rsn_bss = beaconed && (bss & bss_flag::rsn);
    const bool req_wpa3 = (req.rsn_present && rsn_names_wpa3(req.rsn)) || req.later_rsn_wpa3;
    const bool malformed = judged && wps_attrs_malformed(req.presence.wps_attrs);
    if (wa.fault != wps_assoc_fault::none && !req.presence.wps)
        abort();
    if (req.later_rsn_wpa3 && !req.rsn_present)
        abort();
    switch (wa.fault) {
        case wps_assoc_fault::malformed_wps:
            if (!malformed || !wa.high)
                abort();
            break;
        case wps_assoc_fault::wps_with_wpa3_rsn:
            if (!req_wpa3 || malformed || p2p_excluded || wa.high == wps_sae_transition_join(req, bss))
                abort();
            // Medium only with a whole MFPR-free SAE element and valid attributes, to a beaconed
            // BSS saying PSK, SAE and WPS
            if (!wa.high && (req.later_rsn_wpa3 || (req.rsn.capabilities.value_or(0) & rsn_cap_mfpr) ||
                        wps_attrs_malformed(req.presence.wps_attrs) || !beaconed || !(bss & bss_flag::wps) ||
                        !(bss & bss_flag::akm_psk)))
                abort();
            break;
        case wps_assoc_fault::wps_to_wpa3_bss:
            if (!judged || req.rsn_present || !rsn_bss || p2p_excluded || req_wpa3 ||
                    wa.high == static_cast<bool>(bss & bss_flag::wps))
                abort();
            break;
        case wps_assoc_fault::wps_with_rsn:
            if (!req.rsn_present || req_wpa3 || p2p_excluded || !rsn_bss)
                abort();
            break;
        case wps_assoc_fault::wps_to_rsn_bss_without_wps:
            if (!judged || req.rsn_present || !rsn_bss || (bss & bss_flag::wps) || p2p_excluded || wa.high)
                abort();
            break;
        case wps_assoc_fault::none:
            // Quiet only without WPS, for a P2P join, or for an enrollee of valid attributes
            // and no RSN element; any RSN element to a beaconed RSN BSS is judged
            if (req.presence.wps && (malformed ||
                        (!p2p_excluded && (req_wpa3 || (req.rsn_present && rsn_bss)))))
                abort();
            break;
    }
    // A cut request only loses what absence decides
    const auto wc = check_wps_assoc(req, false, bss);
    if (wc.fault != wps_assoc_fault::none && wc.fault != wps_assoc_fault::wps_with_wpa3_rsn &&
            wc.fault != wps_assoc_fault::wps_with_rsn)
        abort();
    if (req.presence.wps && wc.fault == wps_assoc_fault::none && !p2p_excluded &&
            (req_wpa3 || (req.rsn_present && rsn_bss)))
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
