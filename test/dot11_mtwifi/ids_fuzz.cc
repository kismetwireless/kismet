/* libFuzzer harness for the SAEnguine parsers (phy_80211_associds.h): the action body checks
 * and the error-bit robust action decision (against a reference table), the element walk with
 * its RSN count and OWE Diffie-Hellman checks, the RSN summary and the association request
 * decisions (SAEASSOCNOMFP, MULTIAKMASSOC and the AKM profile bits against a reference RSN
 * reader), message 2's key data against a reference reader,
 * CLIENTREMOVAL against a reference table, the EAPOL-Key reader, and RADARREPORT, FOURADDREAPOL
 * and UNPROTDATARSN against reference readers, and the OWEDHBADPOINT curve check (dot11_owe_point.h)
 * and its budget.  The first byte sets the frame flags, the rest is the body, copied to a buffer
 * of its exact size so any read past it is caught.
 *
 *   unit.sh <tree> test/dot11_mtwifi/ids_fuzz.cc --src dot11_owe_point.cc --libs -lcrypto \
 *       --flavor fuzz --time 60 -- -max_len=2048
 */

#include "config.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

#include "dot11_owe_point.h"
#include "phy_80211_associds.h"

using namespace dot11_ids;

static std::span<const uint8_t> byte_span(std::string_view s) {
    return {reinterpret_cast<const uint8_t *>(s.data()), s.size()};
}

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

// What the reference reads from the first whole RSN element of an element list, written from
// 802.11-2020 9.4.2.24 apart from the header's walk and summary
struct ref_rsn {
    bool found = false;
    bool akms_whole = false;
    size_t akm_count = 0;
    bool sae = false;
    bool owe = false;
    bool ft = false;
    bool fils = false;
    bool unknown = false;
    bool dpp = false;
    bool psk2 = false;
    bool caps = false;
    unsigned int cap_bits = 0;
};

static ref_rsn ref_first_rsn(std::string_view ies) {
    ref_rsn r;
    std::string_view e;
    for (size_t i = 0; i + 2 <= ies.size(); ) {
        const size_t n = static_cast<uint8_t>(ies[i + 1]);
        if (ies.size() - i - 2 < n)
            break;
        if (static_cast<uint8_t>(ies[i]) == 48) {
            e = ies.substr(i + 2, n);
            r.found = true;
            break;
        }
        i += 2 + n;
    }
    if (!r.found)
        return r;

    const auto le = [&](size_t at) {
        return static_cast<size_t>(static_cast<uint8_t>(e[at])) | (static_cast<size_t>(static_cast<uint8_t>(e[at + 1])) << 8);
    };
    // version, group, pairwise count and suites, AKM count and suites, capabilities
    if (e.size() < 8)
        return r;
    const size_t pw = le(6);
    const size_t akm_at = 8 + pw * 4;
    if (e.size() < akm_at + 2)
        return r;
    r.akm_count = le(akm_at);
    if (e.size() < akm_at + 2 + r.akm_count * 4)
        return r;
    r.akms_whole = true;
    for (size_t k = 0; k < r.akm_count; k++) {
        const auto s = e.substr(akm_at + 2 + k * 4, 4);
        const bool ieee = s.substr(0, 3) == std::string_view("\x00\x0f\xac", 3);
        const unsigned int t = static_cast<uint8_t>(s[3]);
        r.sae |= ieee && (t == 8 || t == 9 || t == 24 || t == 25);
        r.owe |= ieee && t == 18;
        r.ft |= ieee && (t == 3 || t == 4 || t == 9 || t == 13 || t == 16 || t == 17 || t == 19 || t == 22 || t == 25);
        r.fils |= ieee && t >= 14 && t <= 17;
        r.unknown |= ieee ? (t == 0 || t > 25) : s != std::string_view("\x50\x6f\x9a\x02", 4);
        r.dpp |= s == std::string_view("\x50\x6f\x9a\x02", 4);
        r.psk2 |= ieee && t == 2;
    }
    const size_t cap_at = akm_at + 2 + r.akm_count * 4;
    if (e.size() >= cap_at + 2) {
        r.caps = true;
        r.cap_bits = static_cast<unsigned int>(le(cap_at));
    }
    return r;
}

// Any whole WFA RSN Override element (50-6F-9A:0x29, 0x2a, 0x2b) before the elements stop fitting
static bool ref_rsn_override(std::string_view ies) {
    for (size_t i = 0; i + 2 <= ies.size(); ) {
        const size_t n = static_cast<uint8_t>(ies[i + 1]);
        if (ies.size() - i - 2 < n)
            return false;
        const auto b = ies.substr(i + 2, n);
        if (static_cast<uint8_t>(ies[i]) == 221 && n >= 4 && b.substr(0, 3) == std::string_view("\x50\x6f\x9a", 3) &&
                static_cast<uint8_t>(b[3]) >= 0x29 && static_cast<uint8_t>(b[3]) <= 0x2b)
            return true;
        i += 2 + n;
    }
    return false;
}

// Any whole Mobility Domain element (54) of length 3 before the elements stop fitting
static bool ref_mobility_domain(std::string_view ies) {
    for (size_t i = 0; i + 2 <= ies.size(); ) {
        const size_t n = static_cast<uint8_t>(ies[i + 1]);
        if (ies.size() - i - 2 < n)
            return false;
        if (static_cast<uint8_t>(ies[i]) == 54 && n == 3)
            return true;
        i += 2 + n;
    }
    return false;
}

// CLIENTREMOVAL from the plan's table: 0, 7, 8, 9 and 0xffff never; 10-0xfffe always; 1 to a
// beaconed RSN network with a known non-WEP group; 2-6 to a beaconed network whose read, fully
// known AKMs include none for the algorithm
static client_removal_fault ref_client_removal(unsigned int alg, uint16_t bss) {
    if (alg == 0 || (alg >= 7 && alg <= 9) || alg == 0xffff)
        return client_removal_fault::none;
    if (alg >= 10)
        return client_removal_fault::unassigned_alg;
    const bool beaconed = bss & bss_flag::beaconed;
    if (alg == 1)
        return beaconed && (bss & bss_flag::rsn) && !(bss & bss_flag::group_wep) && !(bss & bss_flag::akm_unread) ?
            client_removal_fault::shared_key : client_removal_fault::none;
    if (!beaconed || (bss & bss_flag::akm_unread) || (bss & bss_flag::akm_unknown))
        return client_removal_fault::none;
    static constexpr uint16_t needs[] = {0, 0, bss_flag::akm_ft, bss_flag::akm_sae, bss_flag::akm_fils,
        bss_flag::akm_fils, bss_flag::akm_fils};
    return (bss & needs[alg]) ? client_removal_fault::none : client_removal_fault::alg_not_offered;
}

// RADARREPORT from 802.11-2020 9.4.2.21.2, apart from the header's walk: after category, action
// and dialog token, any Measurement Report element (39) holding at least 15 bytes whose type
// (byte 2) is basic (0) and whose map (byte 14) has bit 3 set, with the map captured
static bool ref_radar(std::string_view b) {
    size_t i = 3;
    while (i + 1 < b.size()) {
        const size_t n = static_cast<uint8_t>(b[i + 1]);
        if (static_cast<uint8_t>(b[i]) == 39 && n >= 15 && i + 16 < b.size() &&
                static_cast<uint8_t>(b[i + 4]) == 0 && (static_cast<uint8_t>(b[i + 16]) & 0x08))
            return true;
        i += n + 2;
    }
    return false;
}

// The ethertype after AA AA 03 00 00 00 (RFC 1042) or AA AA 03 00 00 F8 (802.1H), or -1
static long ref_snap(std::string_view b) {
    if (b.size() < 8)
        return -1;
    const auto u = [&](size_t at) { return static_cast<unsigned int>(static_cast<uint8_t>(b[at])); };
    if (u(0) != 0xaa || u(1) != 0xaa || u(2) != 3 || u(3) != 0 || u(4) != 0 || (u(5) != 0 && u(5) != 0xf8))
        return -1;
    return static_cast<long>((u(6) << 8) | u(7));
}

// Message 2 of the 4-way handshake written out from 802.11-2020 12.7.2: LLC/SNAP for 802.1X,
// an EAPOL-Key packet with the RSN descriptor, MIC set and Ack, Request and Encrypted Key Data
// clear, captured whole; the key data length field after a 16, 24 or 32 byte MIC, each one
// that makes the key data end the EAPOL body
static std::vector<std::string_view> ref_m2_key_data(std::string_view p, size_t *key_info_out) {
    std::vector<std::string_view> r;
    const auto u = [&](size_t at) { return static_cast<size_t>(static_cast<uint8_t>(p[at])); };
    if (p.size() < 15 || p.substr(0, 8) != std::string_view("\xaa\xaa\x03\x00\x00\x00\x88\x8e", 8) ||
            u(9) != 3 || u(12) != 2)
        return r;
    const size_t key_info = (u(13) << 8) | u(14);
    if (!(key_info & 0x0100) || (key_info & (0x0080 | 0x0800 | 0x1000)))
        return r;
    const size_t end = 12 + ((u(10) << 8) | u(11));
    if (p.size() < end)
        return r;
    for (size_t mic : {16, 24, 32}) {
        const size_t at = 12 + 77 + mic;
        if (end < at + 2)
            continue;
        if (at + 2 + ((u(at) << 8) | u(at + 1)) != end)
            continue;
        r.push_back(p.substr(at + 2, end - at - 2));
    }
    *key_info_out = key_info;
    return r;
}

// MULTIAKMASSOC's severity for one RSN element's reference reading
static multi_akm_severity ref_multi_severity(const ref_rsn& ref) {
    if (!(ref.found && ref.akms_whole && ref.akm_count > 1))
        return multi_akm_severity::none;
    const bool sae_nomfpc = ref.sae && !(ref.caps && (ref.cap_bits & 0x0080));
    return (ref.dpp || ref.owe || sae_nomfpc) ? multi_akm_severity::high : multi_akm_severity::low;
}

// The worst over every whole RSN element of every key data reading, and how many whole RSN
// elements the key data it came from holds
static std::pair<multi_akm_severity, int> ref_m2_multi(const std::vector<std::string_view>& kds) {
    auto worst = multi_akm_severity::none;
    int count_at_worst = 0;
    for (const auto kd : kds) {
        int count = 0;
        bool worse = false;
        for (size_t i = 0; i + 2 <= kd.size(); ) {
            const size_t n = static_cast<uint8_t>(kd[i + 1]);
            if (i + 2 + n > kd.size())
                break;
            if (static_cast<uint8_t>(kd[i]) == 48) {
                // The count stops at 255
                count = std::min(count + 1, 255);
                const auto s = ref_multi_severity(ref_first_rsn(kd.substr(i, 2 + n)));
                if (s > worst) {
                    worst = s;
                    worse = true;
                }
            }
            i += 2 + n;
        }
        if (worse)
            count_at_worst = count;
    }
    return {worst, count_at_worst};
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

    // Every whole OWE Diffie-Hellman element, the first one first, each inside the body
    size_t owe_seen = 0;
    // scan_owe_dh's reference: first length fault, first and last key with a curve
    const char *ref_fault = nullptr, *ref_first = nullptr, *ref_last = nullptr;
    for_each_owe_dh(w, [&](std::string_view e) {
        if (e.data() < body.data() || e.data() + e.size() > body.data() + body.size() || e.empty())
            abort();
        if (owe_seen == 0 && (!w.owe_dh.has_value() || w.owe_dh->data() != e.data()))
            abort();
        owe_seen++;

        const auto o = check_owe_dh(e);
        if (o.fault == owe_dh_fault::none && o.element_len < 3)
            abort();
        if (o.fault != owe_dh_fault::none && ref_fault == nullptr)
            ref_fault = e.data();
        if (o.fault == owe_dh_fault::none && owe_curve_for(o.group).has_value()) {
            if (ref_first == nullptr)
                ref_first = e.data() + 3;
            else
                ref_last = e.data() + 3;
        }

        // OWEDHBADPOINT's curve check on a key of its group's size: x >= p by a reference
        // compare.  check_failed is allowed only where OpenSSL ran (it may be out of memory)
        const auto curve = owe_curve_for(o.group);
        if (o.fault == owe_dh_fault::none && curve.has_value()) {
            const auto x = byte_span(e.substr(3));
            const bool ge_p = !std::lexicographical_compare(x.begin(), x.end(), curve->p.begin(), curve->p.end());
            const auto f = check_owe_point(o.group, x);
            if ((f == owe_point_fault::x_not_field_element) != ge_p || (ge_p && f == owe_point_fault::check_failed))
                abort();
        }
    });
    if (std::min<size_t>(owe_seen, UINT8_MAX) != w.owe_dh_count || (owe_seen == 0) == w.owe_dh.has_value())
        abort();
    if (w.walked.data() != body.data() || w.walked.size() > body.size())
        abort();

    // At most two keys reach the curve check (one budget unit), each of its curve's size
    const auto scan = scan_owe_dh(w);
    if (scan.key_count != (ref_first == nullptr ? 0 : ref_last == nullptr ? 1 : 2))
        abort();
    if (scan.key_count >= 1 && scan.keys[0].key.data() != ref_first)
        abort();
    if (scan.key_count == 2 && scan.keys[1].key.data() != ref_last)
        abort();
    for (size_t i = 0; i < scan.key_count; i++) {
        const auto c = owe_curve_for(scan.keys[i].group);
        if (!c.has_value() || c->p.size() != scan.keys[i].key.size())
            abort();
    }
    if (scan.len_fault.has_value() != (ref_fault != nullptr))
        abort();
    if (scan.len_fault.has_value() && scan.len_fault->fault == owe_dh_fault::none)
        abort();

    // The curve check on the whole body: any size but the group's is refused before OpenSSL
    const uint16_t point_group = 19 + (flags & 0x03);
    const auto point_curve = owe_curve_for(point_group);
    const auto point = check_owe_point(point_group, byte_span(body));
    if (!(point_curve.has_value() && body.size() == point_curve->p.size()) && point != owe_point_fault::check_failed)
        abort();

    // The curve check budget from the first 14 body bytes: word, now and limit
    if (len >= 14) {
        uint64_t word = 0;
        for (size_t i = 0; i < 8; i++)
            word = (word << 8) | static_cast<uint8_t>(body[i]);
        const uint32_t now = (static_cast<uint32_t>(static_cast<uint8_t>(body[8])) << 24) |
            (static_cast<uint32_t>(static_cast<uint8_t>(body[9])) << 16) |
            (static_cast<uint32_t>(static_cast<uint8_t>(body[10])) << 8) | static_cast<uint8_t>(body[11]);
        const uint32_t limit = (static_cast<uint32_t>(static_cast<uint8_t>(body[12])) << 8) |
            static_cast<uint8_t>(body[13]);
        const auto s = owe_point_budget_take(word, now, limit);
        const auto old_second = static_cast<uint32_t>(word >> 32);
        const auto new_second = static_cast<uint32_t>(s.word >> 32);
        const auto new_count = static_cast<uint32_t>(s.word);
        if (!s.allowed && s.word != word)
            abort();
        if (s.allowed && (new_count == 0 || new_count > limit ||
                    (new_second != now && new_second != old_second)))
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
    // The PMKID count follows whole capabilities
    if (rs.pmkid_count.has_value() && (!rs.capabilities.has_value() || static_cast<size_t>(rs.akm_count) * 4 + 14 > len))
        abort();
    // A read AKM list ends with a PMKID count or none, never both or neither
    if (rs.akms_read && rs.pmkid_count.has_value() == rs.pmkid_count_absent)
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

    // SAEOPENLOGIN: a request naming a PMKID is never the login, which selects SAE alone
    if (sae_login_request(req) && (request_names_pmkid(req) || req.rsn.akm_count != 1 || req.rsn.akms != akm_flag::sae))
        abort();

    // Its state over times from the bytes, in any order: the decision fires only inside the
    // window with no SAE frame or PMKID request between, and matches a full replay when the
    // frames come in time order or there are at most two SAE and two PMKID frames
    if (len >= 9) {
        struct ev { uint8_t kind; uint64_t t; };
        std::array<ev, 4> evs{};
        const uint64_t base = 1'000'000'000ULL * us_per_s;
        for (size_t i = 0; i < 4; i++)
            evs[i] = {static_cast<uint8_t>(data[1 + 2 * i] & 3), base + static_cast<uint64_t>(data[2 + 2 * i]) * 100'000};
        const uint64_t ta = base + static_cast<uint64_t>(data[8]) * 100'000;

        const auto replay = [&](const std::array<ev, 4>& order) {
            sae_login_times st;
            for (const auto& e : order) {
                switch (e.kind) {
                    case 0: note_open_auth(st, e.t); break;
                    case 1: note_sae_auth(st, e.t); break;
                    case 2: note_pmkid_assoc(st, e.t); break;
                    default: break;
                }
            }
            return st;
        };

        uint64_t t_o = 0;
        for (const auto& e : evs)
            if (e.kind == 0)
                t_o = std::max(t_o, e.t);
        bool quiet = t_o == 0 || ta < t_o || ta - t_o > sae_login_window_us;
        for (const auto& e : evs)
            if ((e.kind == 1 || e.kind == 2) && e.t >= t_o && e.t <= ta)
                quiet = true;

        const auto st = replay(evs);
        const auto c = sae_open_login(st, ta);
        if (c.fire && (st.open_auth_us != t_o || ta < t_o || ta - t_o > sae_login_window_us || c.delay_us != ta - t_o))
            abort();
        for (const auto* m : {&st.sae, &st.pmkid})
            if (m->since_open_us != 0 && (m->since_open_us < st.open_auth_us || m->since_open_us > m->latest_us ||
                        m->since_open_us < m->earliest_us))
                abort();

        // At most two frames of each kind: exact in this order
        size_t n_sae = 0, n_pmkid = 0;
        for (const auto& e : evs) {
            n_sae += e.kind == 1;
            n_pmkid += e.kind == 2;
        }
        if (n_sae <= 2 && n_pmkid <= 2 && c.fire == quiet)
            abort();

        auto sorted = evs;
        std::stable_sort(sorted.begin(), sorted.end(), [](const ev& a, const ev& b) { return a.t < b.t; });
        if (sae_open_login(replay(sorted), ta).fire == quiet)
            abort();
    }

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
    if (oa != owe_assoc_fault::none && (!req.rsn.akms_read || req.rsn.akm_count != 1 || !(req.rsn.akms & akm_flag::owe)))
        abort();
    if (oa == owe_assoc_fault::no_dh && (!(flags & 1) || req.owe_dh || req.rsn.akm_count != 1))
        abort();

    // The first whole RSN element as the reference reads it, and the profile bits from it
    const auto ref = ref_first_rsn(body);
    if (ref.found != req.rsn_present || (ref.found && ref.akms_whole != req.rsn.akms_read) ||
            (ref.akms_whole && ref.akm_count != req.rsn.akm_count) ||
            (ref.caps != req.rsn.capabilities.has_value()) || (ref.caps && ref.cap_bits != *req.rsn.capabilities))
        abort();
    // An RSN Override element marks the AKMs unknown, with or without an RSN element
    const bool rsno = ref_rsn_override(body);
    if (req.presence.rsn_override != rsno)
        abort();
    // A Mobility Domain element offers FT, with or without an RSN element
    const bool mde = ref_mobility_domain(body);
    if (req.presence.mobility_domain != mde)
        abort();
    const uint16_t prof = bss_profile_flags(req, true);
    const uint16_t auth_bits = bss_flag::akm_ft | bss_flag::akm_fils;
    const uint16_t mde_ft = mde ? bss_flag::akm_ft : 0;
    if (!ref.found && (prof & bss_flag::rsn_bits) != ((rsno ? bss_flag::akm_unknown : 0) | mde_ft))
        abort();
    if (ref.found && (!!(prof & bss_flag::akm_unread) != !ref.akms_whole ||
                (!ref.akms_whole && (prof & auth_bits) != mde_ft) ||
                !!(prof & bss_flag::akm_unknown) != (rsno || (ref.akms_whole && ref.unknown)) ||
                (ref.akms_whole && (!!(prof & bss_flag::akm_ft) != (ref.ft || mde) ||
                                    !!(prof & bss_flag::akm_fils) != ref.fils))))
        abort();

    // SAEASSOCNOMFP: SAE alone in a whole AKM list, capabilities captured with MFPC clear, to a
    // beaconed network allowing only SAE and OWE or requiring MFP
    auto sae_want = sae_nomfp_fault::none;
    if (ref.found && ref.akms_whole && ref.akm_count == 1 && ref.sae && ref.caps && !(ref.cap_bits & 0x0080)) {
        const bool wpa3_bss = (bss & bss_flag::beaconed) && ((bss & bss_flag::mfpr) ||
                ((bss & (bss_flag::akm_sae | bss_flag::akm_owe)) && !(bss & (bss_flag::akm_psk | bss_flag::akm_other))));
        if (wpa3_bss)
            sae_want = sae_nomfp_fault::one_akm;
    }
    if (sae_assoc_without_mfpc(req, bss) != sae_want)
        abort();

    // MULTIAKMASSOC: any whole list of several AKMs, high with DPP, OWE, or SAE without MFPC
    // (absent capabilities are all clear); OWEASSOCCRASH and SAEASSOCNOMFP never judge one
    const auto ma = check_multi_akm(req.rsn);
    const bool multi = ref.found && ref.akms_whole && ref.akm_count > 1;
    const bool sae_nomfpc_want = multi && ref.sae && !(ref.caps && (ref.cap_bits & 0x0080));
    const auto ma_want = !multi ? multi_akm_severity::none :
        (ref.dpp || ref.owe || sae_nomfpc_want) ? multi_akm_severity::high : multi_akm_severity::low;
    if (ma.severity != ma_want || (multi && (ma.dpp != ref.dpp || ma.owe != ref.owe || ma.sae_nomfpc != sae_nomfpc_want)))
        abort();
    if (multi && (oa != owe_assoc_fault::none || sae_want != sae_nomfp_fault::none))
        abort();
    if (req.rsn.psk != (ref.found && ref.akms_whole && ref.psk2))
        abort();
    const auto suites = akm_suites_text(req.rsn);
    if (suites.empty() != !(ref.found && ref.akms_whole && ref.akm_count > 0) || suites.size() > 70)
        abort();

    // Message 2's key data against the reference
    const auto kd = eapol_key_data(body);
    size_t ki_want = 0;
    const auto kd_want = ref_m2_key_data(body, &ki_want);
    if (kd.has_value() != !kd_want.empty())
        abort();
    if (kd.has_value()) {
        if (kd->fits != kd_want.size() || kd->key_info != ki_want)
            abort();
        for (size_t i = 0; i < kd_want.size(); i++)
            if (kd->key_data[i].data() != kd_want[i].data() || kd->key_data[i].size() != kd_want[i].size())
                abort();
        if (!parse_eapol_key(body).has_value() || parse_eapol_key(body)->key_info != kd->key_info)
            abort();
        const auto m = check_m2_multi_akm(*kd);
        const auto [sev_want, count_want] = ref_m2_multi(kd_want);
        if (m.check.severity != sev_want ||
                (sev_want != multi_akm_severity::none && m.rsn_elements != count_want))
            abort();
        if (sev_want != multi_akm_severity::none && check_multi_akm(m.rsn).severity != sev_want)
            abort();
    }

    // CLIENTREMOVAL for the algorithm in the first two body bytes and for each class edge,
    // against the reference
    const unsigned int alg = len >= 2 ? static_cast<unsigned int>(data[1]) | (static_cast<unsigned int>(data[2]) << 8) : len;
    if (client_removal_auth(static_cast<uint16_t>(alg), bss) != ref_client_removal(alg, bss))
        abort();
    for (unsigned int edge : {0u, 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 10u, 0xfffeu, 0xffffu})
        if (client_removal_auth(static_cast<uint16_t>(edge), bss) != ref_client_removal(edge, bss))
            abort();
    if ((client_removal_protected(bss) == client_removal_fault::protected_auth) !=
            (ref_client_removal(1, bss) == client_removal_fault::shared_key))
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

    // RADARREPORT against the reference; it never comes with a MTWIFIACTIONLEN fault or the
    // error-bit alert
    const bool radar_want = f.to_ap && f.a1_unicast && len >= 2 && data[1] == 0 && data[2] == 1 && ref_radar(body);
    if (ac.radar_report != radar_want || check_radar_report(f) != radar_want ||
            (ac.radar_report && (ac.len.fault != action_fault::none || ac.unprot_robust || ac.unprot_robust_len_fault)))
        abort();

    // FOURADDREAPOL and UNPROTDATARSN against the references: the body's last byte sets the
    // frame's flags and addresses, the first byte's high nibble its subtype and its low nibble
    // the fragment number and whether address 4 is individual, and the rest is the body in its
    // own exact-size buffer
    if (len >= 1) {
        const uint8_t df = data[size - 1];
        const size_t dlen = len - 1;
        auto dbuf = std::make_unique<char[]>(dlen == 0 ? 1 : dlen);
        for (size_t i = 0; i < dlen; i++)
            dbuf[i] = static_cast<char>(data[i + 1]);

        data_frame df_frame;
        df_frame.body = std::string_view(dbuf.get(), dlen);
        df_frame.subtype = static_cast<uint8_t>(flags >> 4);
        df_frame.to_ds = df & 0x01;
        df_frame.from_ds = df & 0x02;
        df_frame.protected_frame = df & 0x04;
        df_frame.a1_unicast = df & 0x08;
        df_frame.a2_is_a1 = df & 0x10;
        df_frame.a3_is_a1 = df & 0x20;
        df_frame.a4_is_a2 = df & 0x40;
        df_frame.frag_number = (df & 0x80) ? (flags & 0x07) + 1u : 0u;
        df_frame.a4_individual = flags & 0x08;

        const long et = ref_snap(df_frame.body);
        const auto se = snap_ethertype(df_frame.body);
        if (se.has_value() != (et >= 0) || (se.has_value() && *se != et))
            abort();

        const bool carries = !df_frame.protected_frame && !(df_frame.subtype & 0x04) && df_frame.frag_number == 0 && et >= 0;
        const bool four_want = df_frame.to_ds && df_frame.from_ds && df_frame.a1_unicast && df_frame.a3_is_a1 &&
            !df_frame.a4_is_a2 && df_frame.a4_individual && carries && et == 0x888e;
        if (check_four_addr_eapol(df_frame) != four_want)
            abort();

        const bool unprot_want = df_frame.to_ds && !df_frame.from_ds && df_frame.a1_unicast && !df_frame.a2_is_a1 &&
            carries && et != 0x888e && et != 0x88c7 && et != 0x890d;
        const auto ue = unprot_data_ethertype(df_frame);
        if (ue.has_value() != unprot_want || (ue.has_value() && *ue != et) || (four_want && ue.has_value()))
            abort();
        for (uint16_t b : {uint16_t{0}, bss_flag::beaconed, bss_flag::rsn,
                    static_cast<uint16_t>(bss_flag::beaconed | bss_flag::rsn), bss, uint16_t{0xffff}})
            if (check_unprot_data(df_frame, b) != (unprot_want && (b & bss_flag::beaconed) && (b & bss_flag::rsn)))
                abort();
    }

    return 0;
}
