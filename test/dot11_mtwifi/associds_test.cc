/* Tests for the SAEnguine single-frame checks (phy_80211_associds.h).
 *
 *   make test/dot11_mtwifi/associds_test && test/dot11_mtwifi/associds_test
 */

#include "config.h"

#include <cstdio>
#include <string>

#include "phy_80211_associds.h"

using namespace dot11_ids;

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

static std::string bytes(std::initializer_list<int> b) {
    std::string r;
    for (auto c : b)
        r.push_back(static_cast<char>(c));
    return r;
}

static std::string ie(int tag, const std::string& body) {
    return bytes({tag, static_cast<int>(body.size())}) + body;
}

static std::string le16(unsigned int v) {
    return bytes({static_cast<int>(v & 0xff), static_cast<int>((v >> 8) & 0xff)});
}

static void test_measure_frame() {
    // Raw 802.11, nothing cut
    auto f = measure_frame(100, 100, 100);
    CHECK(f.uncut && f.captured == 100 && f.wire == 100);

    // Radiotap of 20 bytes and an FCS of 4: the 802.11 frame excludes both, still uncut
    f = measure_frame(100, 124, 124);
    CHECK(f.uncut && f.wire == 100);

    // Snap length cut 50 bytes off the link frame
    f = measure_frame(100, 124, 174);
    CHECK(!f.uncut && f.captured == 100 && f.wire == 150);

    // An original length below the captured one counts as uncut
    f = measure_frame(100, 124, 0);
    CHECK(f.uncut && f.wire == 100);

    // A bogus original length saturates instead of wrapping
    f = measure_frame(100, 0, UINT64_MAX);
    CHECK(!f.uncut && f.wire == UINT64_MAX);
}

static void test_robust_categories() {
    // 802.11-2020 Table 9-51
    for (int c : {0, 1, 2, 3, 5, 6, 8, 9, 10, 13, 14, 16, 18, 19, 23, 24, 25, 27, 28, 29, 31, 126})
        CHECK(robust_category(static_cast<uint8_t>(c)));
    for (int c : {4, 7, 11, 12, 15, 17, 20, 21, 22, 26, 30, 32, 125, 127, 128, 133, 255})
        CHECK(!robust_category(static_cast<uint8_t>(c)));

    // The PoC's 0x85 (radio measurement) and 0x88 (SA query)
    CHECK(error_bit_robust_category(0x85));
    CHECK(error_bit_robust_category(0x88));
    CHECK(!error_bit_robust_category(0x05));
    CHECK(!error_bit_robust_category(0x84));
    CHECK(!error_bit_robust_category(0xff));
}

static action_frame act(const std::string& body, bool uncut = true) {
    action_frame f;
    f.body = body;
    f.body_wire_len = body.size();
    f.uncut = uncut;
    return f;
}

static void test_ft() {
    for (int cat : {6, 0x86}) {
        for (int a : {1, 2}) {
            std::string body = bytes({cat, a}) + std::string(997, 'x');
            CHECK(body.size() == 999);
            CHECK(check_action(act(body)).fault == action_fault::none);

            body.push_back('x');
            auto r = check_action(act(body));
            CHECK(r.fault == action_fault::ft_long && r.value == 1000);

            // Captured short, long as sent: a length threshold may use the wire length
            const auto head = body.substr(0, 40);
            auto f = act(head, false);
            f.body_wire_len = 1100;
            CHECK(check_action(f).fault == action_fault::ft_long);
        }

        // Other FT actions are left alone
        CHECK(check_action(act(bytes({cat, 3}) + std::string(1200, 'x'))).fault == action_fault::none);
    }

    // A legitimate size
    CHECK(check_action(act(bytes({6, 1}) + std::string(398, 'x'))).fault == action_fault::none);
}

static void test_wnm() {
    for (int cat : {10, 0x8a}) {
        // The 26 and 27 byte frames: category and action, then a dialog token
        CHECK(check_action(act(bytes({cat, 26}))).fault == action_fault::wnm_notify_short);
        auto r = check_action(act(bytes({cat, 26, 1})));
        CHECK(r.fault == action_fault::wnm_notify_short && r.value == 3);
        CHECK(check_action(act(bytes({cat, 26, 1, 0}))).fault == action_fault::none);

        // Short checks need the whole frame
        CHECK(check_action(act(bytes({cat, 26, 1}), false)).fault == action_fault::none);

        CHECK(check_action(act(bytes({cat, 6}))).fault == action_fault::btm_query_short);
        CHECK(check_action(act(bytes({cat, 6, 1, 2}))).fault == action_fault::none);
        CHECK(check_action(act(bytes({cat, 6, 1}), false)).fault == action_fault::none);

        // Zero address 3, only on the notification request
        const auto notify = bytes({cat, 26, 1, 0});
        auto f = act(notify);
        f.a3_zero = true;
        CHECK(check_action(f).fault == action_fault::wnm_notify_zero_a3);

        const auto btm_req = bytes({cat, 7, 1, 0});
        auto g = act(btm_req);
        g.a3_zero = true;
        CHECK(check_action(g).fault == action_fault::none);
    }

    // Other categories with short bodies
    CHECK(check_action(act(bytes({11, 26}))).fault == action_fault::none);
}

static std::string gas(unsigned int query_len, size_t query_bytes, int cat = 4) {
    // dialog token, advertisement protocol element (one ANQP tuple), query length, query
    return bytes({cat, 10, 1}) + ie(108, bytes({0x00, 0x00})) + le16(query_len) +
        std::string(query_bytes, 'q');
}

static void test_gas() {
    for (int cat : {4, 0x84}) {
        CHECK(check_action(act(gas(10, 10, cat))).fault == action_fault::none);

        auto r = check_action(act(gas(0xff00, 10, cat)));
        CHECK(r.fault == action_fault::gas_query_len && r.value == 0xff00);
        CHECK(check_action(act(gas(0xfeff, 0xfeff, cat))).fault == action_fault::none);

        // Longer than the rest of an uncut frame; a cut frame can't be judged
        CHECK(check_action(act(gas(11, 10, cat))).fault == action_fault::gas_query_len);
        CHECK(check_action(act(gas(11, 10, cat), false)).fault == action_fault::none);

        // Length field not captured
        auto cut = gas(0xffff, 0, cat);
        CHECK(check_action(act(cut.substr(0, cut.size() - 1), false)).fault == action_fault::none);
    }

    // Not an advertisement protocol element
    auto other = gas(0xffff, 0);
    other[3] = 0x6b;
    CHECK(check_action(act(other)).fault == action_fault::none);
}

static void test_nbr_request() {
    auto req = [](int cat, size_t ssid_len) {
        return bytes({cat, 4, 1}) + ie(0, std::string(ssid_len, 's'));
    };

    CHECK(nbr_request_ssid_len(req(5, 34)) == 34);
    CHECK(nbr_request_ssid_len(bytes({5, 4, 1})) == std::nullopt);
    // The SSID after another element
    CHECK(nbr_request_ssid_len(bytes({5, 4, 1}) + ie(38, "abc") + ie(0, std::string(40, 's'))) == 40);
    // Only the header captured
    CHECK(nbr_request_ssid_len(bytes({5, 4, 1, 0, 50})) == 50);

    CHECK(check_action(act(req(0x85, 32))).fault == action_fault::none);
    auto r = check_action(act(req(0x85, 33)));
    CHECK(r.fault == action_fault::nbr_ssid_long && r.value == 33);
    CHECK(check_action(act(req(0x85, 34))).fault == action_fault::nbr_ssid_long);

    // Category 5 is LONGSSID's; action 5 is a response
    CHECK(check_action(act(req(5, 34))).fault == action_fault::none);
    CHECK(check_action(act(bytes({0x85, 5, 1}) + ie(0, std::string(34, 's')))).fault == action_fault::none);
}

static void test_vht_gid() {
    std::string gid = bytes({21, 1}) + std::string(24, '\0');
    CHECK(gid.size() == 26);
    CHECK(check_action(act(gid)).fault == action_fault::none);

    auto f = act(gid);
    f.to_ap = true;
    CHECK(check_action(f).fault == action_fault::vht_gid_to_ap);

    CHECK(check_action(act(gid + "x")).fault == action_fault::vht_gid_len);
    CHECK(check_action(act(gid.substr(0, 25))).fault == action_fault::vht_gid_len);
    CHECK(check_action(act(gid.substr(0, 25), false)).fault == action_fault::none);
    // A cut 26 byte frame whose sent length counts the FCS
    const auto gid_cut = gid.substr(0, 20);
    auto cut = act(gid_cut, false);
    cut.body_wire_len = 30;
    CHECK(check_action(cut).fault == action_fault::none);

    // Returned by a station with the error bit, and other VHT actions
    std::string ret = gid;
    ret[0] = static_cast<char>(0x95);
    const auto ret_long = ret + "xx";
    auto g = act(ret_long);
    g.to_ap = true;
    CHECK(check_action(g).fault == action_fault::none);
    CHECK(check_action(act(bytes({21, 0}) + std::string(100, 'x'))).fault == action_fault::none);
}

static void test_protected_body_shapes() {
    // The CCMP header of a protected frame (PN0 0x15, PN1 0x01) reads as a short VHT group ID
    // frame, which is why the dissector never passes a protected body
    CHECK(check_action(act(bytes({0x15, 0x01, 0x00, 0x20, 0, 0, 0, 0}))).fault == action_fault::vht_gid_len);
    CHECK(check_action(act(bytes({0x85, 0x00, 0x00, 0x20}))).fault == action_fault::none);
    CHECK(check_action(act("")).fault == action_fault::none);
    CHECK(check_action(act(bytes({10}))).fault == action_fault::none);
}

static std::string rsn_body(int pairwise_count, int pairwise_entries, int akm_count = -1, int akm_entries = 0,
        bool caps = false, int pmkid_count = -1, int pmkid_entries = 0) {
    std::string r = le16(1) + bytes({0, 0x0f, 0xac, 4});
    if (pairwise_count < 0)
        return r;
    r += le16(pairwise_count);
    for (int i = 0; i < pairwise_entries; i++)
        r += bytes({0, 0x0f, 0xac, 4});
    if (akm_count < 0)
        return r;
    r += le16(akm_count);
    for (int i = 0; i < akm_entries; i++)
        r += bytes({0, 0x0f, 0xac, 2});
    if (!caps)
        return r;
    r += le16(0x0080);
    if (pmkid_count < 0)
        return r;
    r += le16(pmkid_count);
    r += std::string(16 * pmkid_entries, 'p');
    return r;
}

static void test_rsn_counts() {
    // Complete elements, and ones that end after any whole field
    CHECK(check_rsn_counts(rsn_body(1, 1, 1, 1, true)).fault == rsn_count_fault::none);
    CHECK(check_rsn_counts(rsn_body(1, 1, 1, 1, true, 1, 1)).fault == rsn_count_fault::none);
    CHECK(check_rsn_counts(rsn_body(-1, 0)).fault == rsn_count_fault::none);
    CHECK(check_rsn_counts(rsn_body(1, 1)).fault == rsn_count_fault::none);
    CHECK(check_rsn_counts(rsn_body(1, 1, 1, 1)).fault == rsn_count_fault::none);
    CHECK(check_rsn_counts("").fault == rsn_count_fault::none);
    CHECK(check_rsn_counts(bytes({1})).fault == rsn_count_fault::none);
    CHECK(check_rsn_counts(rsn_body(1, 1) + bytes({1})).fault == rsn_count_fault::none);

    auto c = check_rsn_counts(rsn_body(2, 1));
    CHECK(c.fault == rsn_count_fault::pairwise && c.count == 2 && c.room == 4);
    CHECK(!rsnloop_covers(c));

    c = check_rsn_counts(rsn_body(1, 1, 3, 2, true));
    CHECK(c.fault == rsn_count_fault::akm && c.count == 3 && c.room == 10);

    c = check_rsn_counts(rsn_body(1, 1, 1, 1, true, 2, 1));
    CHECK(c.fault == rsn_count_fault::pmkid && c.count == 2 && c.room == 16);

    // RSNLOOP's territory
    c = check_rsn_counts(rsn_body(1025, 1));
    CHECK(c.fault == rsn_count_fault::pairwise && rsnloop_covers(c));
    CHECK(!rsnloop_covers(check_rsn_counts(rsn_body(1024, 1))));

    // The largest element
    c = check_rsn_counts(rsn_body(0xffff, 61));
    CHECK(c.fault == rsn_count_fault::pairwise && c.count == 0xffff);
    CHECK(rsn_body(0xffff, 61).size() == 252);
}

static std::string owe(unsigned int group, size_t key_len) {
    return bytes({32}) + le16(group) + std::string(key_len, 'k');
}

static void test_owe_dh() {
    // Element lengths 35, 51 and 69 are the right sizes for groups 19, 20, 21
    CHECK(check_owe_dh(owe(19, 32)).fault == owe_dh_fault::none);
    CHECK(check_owe_dh(owe(20, 48)).fault == owe_dh_fault::none);
    CHECK(check_owe_dh(owe(21, 66)).fault == owe_dh_fault::none);
    CHECK(owe(19, 32).size() == 35 && owe(21, 66).size() == 69);

    // 2: no room for the group; 3: no key
    auto r = check_owe_dh(bytes({32, 19}));
    CHECK(r.fault == owe_dh_fault::too_short && r.element_len == 2);
    r = check_owe_dh(owe(19, 0));
    CHECK(r.fault == owe_dh_fault::key_len_mismatch && r.element_len == 3 && r.key_len == 0);

    for (size_t len : {131, 132, 255}) {
        r = check_owe_dh(owe(19, len - 3));
        CHECK(r.fault == owe_dh_fault::key_len_mismatch && r.group == 19 && r.element_len == len);
        CHECK(owe_dh_overflow_range(r.element_len) == (len >= 132));
    }

    CHECK(check_owe_dh(owe(20, 32)).fault == owe_dh_fault::key_len_mismatch);

    // Unknown groups: only keys longer than any known one
    CHECK(check_owe_dh(owe(0x1234, 66)).fault == owe_dh_fault::none);
    CHECK(check_owe_dh(owe(0x1234, 67)).fault == owe_dh_fault::unknown_group_long);
}

static void test_walk_ies() {
    const auto rsn = rsn_body(1, 1, 1, 1, true);
    const auto owe_el = owe(19, 32);
    const auto ies = ie(0, "test-net") + ie(48, rsn) + ie(255, owe_el) + ie(61, std::string(22, '\0'));

    auto w = walk_ies(ies);
    CHECK(w.clean);
    CHECK(w.rsn.has_value() && *w.rsn == rsn);
    CHECK(w.owe_dh.has_value() && *w.owe_dh == owe_el);
    CHECK(!w.bad_ht_op_len.has_value());

    // HT operation of 23 bytes, and the first RSN element wins
    const auto two_rsn = ie(61, std::string(23, '\0')) + ie(48, "ab") + ie(48, rsn);
    w = walk_ies(two_rsn);
    CHECK(w.clean && w.bad_ht_op_len == 23 && w.rsn == std::string_view("ab"));
    CHECK(walk_ies(ie(61, "")).bad_ht_op_len == 0);

    // A partial element at the end, or a lone byte
    w = walk_ies(ie(0, "x") + bytes({48, 20, 1, 0}));
    CHECK(!w.clean && !w.rsn.has_value());
    CHECK(!walk_ies(ie(0, "x") + bytes({221})).clean);

    // Other extension elements
    w = walk_ies(ie(255, bytes({35, 1, 2})) + ie(255, ""));
    CHECK(w.clean && !w.owe_dh.has_value());

    // After an RSN element with a FILS AKM, nothing past the FILS Session element is read:
    // AES-SIV ciphertext that looks like an HT operation, an OWE element and a partial element
    const auto rsn_fils = ie(48, bytes({1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 2, 0,
                0, 0x0f, 0xac, 2, 0, 0x0f, 0xac, 16, 0, 0}));
    const auto session = ie(255, bytes({4}) + std::string(8, '\x22'));
    const auto ciphertext = ie(61, "x") + ie(255, bytes({32, 19, 0})) + bytes({221, 50});
    const auto fils = rsn_fils + session + ciphertext;
    w = walk_ies(fils, ie_walk_end::fils_session);
    CHECK(w.clean && w.rsn.has_value() && !w.owe_dh.has_value() && !w.bad_ht_op_len.has_value());
    CHECK(rsn_has_fils_akm(w.rsn.value_or("")));

    // Not in a walk that runs to the end of the body
    w = walk_ies(fils);
    CHECK(!w.clean && w.owe_dh.has_value() && w.bad_ht_op_len == 1);

    // A FILS Session element without a FILS AKM before it hides nothing
    const auto session_first = session + bytes({48, 2, 1, 0}) + ie(255, bytes({32, 19, 0})) + ie(61, "x");
    w = walk_ies(session_first, ie_walk_end::fils_session);
    CHECK(w.clean && w.rsn.has_value() && w.owe_dh.has_value() && w.bad_ht_op_len == 1);
    const auto psk_then_session = ie(48, bytes({1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0,
                0, 0x0f, 0xac, 2, 0, 0})) + session + ie(61, "x");
    w = walk_ies(psk_then_session, ie_walk_end::fils_session);
    CHECK(w.clean && w.bad_ht_op_len == 1);

    // FILS AKMs 14 to 17 only, and only from a whole AKM list
    for (int type = 13; type <= 18; type++) {
        const auto r = bytes({1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, type});
        CHECK(rsn_has_fils_akm(r) == (type >= 14 && type <= 17));
    }
    CHECK(!rsn_has_fils_akm(bytes({1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 2, 0, 0, 0x0f, 0xac, 15})));
    CHECK(!rsn_has_fils_akm(bytes({1, 0, 0, 0x0f, 0xac, 4, 0xff, 0xff})));
    CHECK(!rsn_has_fils_akm(""));

    CHECK(walk_ies("").clean);
}

// An RSN element body: group cipher group, one CCMP pairwise cipher, the AKMs (00-0F-AC types),
// then capabilities and PMKIDs when not negative
static std::string rsn_akms(std::initializer_list<int> akms, int caps = -1, int pmkids = -1, int group = 4) {
    std::string r = le16(1) + bytes({0, 0x0f, 0xac, group}) + le16(1) + bytes({0, 0x0f, 0xac, 4});
    r += le16(static_cast<unsigned int>(akms.size()));
    for (auto a : akms)
        r += bytes({0, 0x0f, 0xac, a});
    if (caps < 0)
        return r;
    r += le16(static_cast<unsigned int>(caps));
    if (pmkids < 0)
        return r;
    r += le16(static_cast<unsigned int>(pmkids)) + std::string(16 * static_cast<size_t>(pmkids), 'p');
    return r;
}

static const std::string wps_min = ie(221, bytes({0x00, 0x50, 0xf2, 0x04}));
static const std::string wps_short = ie(221, bytes({0x00, 0x50, 0xf2, 0x04, 0x10, 0x4a, 0x00, 0x01, 0x10}));
static const std::string p2p_ie = ie(221, bytes({0x50, 0x6f, 0x9a, 0x09, 0x02, 0x02, 0x00, 0x25, 0x00}));

static void test_presence() {
    auto p = walk_ies(wps_min).presence;
    CHECK(p.wps && !p.p2p && !p.ssid_seen);
    CHECK(walk_ies(wps_short).presence.wps);

    // Too short for the OUI and type, WPA (type 1), another tag number
    CHECK(!walk_ies(ie(221, bytes({0x00, 0x50, 0xf2}))).presence.wps);
    CHECK(!walk_ies(ie(221, bytes({0x00, 0x50, 0xf2, 0x01, 0x01, 0x00}))).presence.wps);
    CHECK(!vendor_element_is(220, bytes({0x00, 0x50, 0xf2, 0x04}), wps_oui_type));
    CHECK(!walk_ies(ie(221, "")).presence.wps);

    p = walk_ies(p2p_ie).presence;
    CHECK(p.p2p && !p.wps);
    CHECK(walk_ies(ie(221, bytes({0x50, 0x6f, 0x9a, 0x09}))).presence.p2p);
    CHECK(!walk_ies(ie(221, bytes({0x50, 0x6f, 0x9a, 0x0a, 0}))).presence.p2p);

    // Hidden SSIDs: empty or all NUL; only the first SSID element counts
    CHECK(walk_ies(ie(0, "")).presence.hidden_ssid);
    CHECK(walk_ies(ie(0, std::string(8, '\0'))).presence.hidden_ssid);
    CHECK(!walk_ies(ie(0, "test-net")).presence.hidden_ssid);
    CHECK(!walk_ies(ie(0, "test-net") + ie(0, "")).presence.hidden_ssid);
    CHECK(walk_ies(ie(0, "") + ie(0, "x")).presence.ssid_seen);

    // Nothing after a partial element is seen
    p = walk_ies(ie(0, "x") + bytes({48, 30, 1, 0}) + wps_min).presence;
    CHECK(!p.wps);
}

static void test_rsn_summary() {
    auto r = summarize_rsn(rsn_akms({2}, 0x0080));
    CHECK(r.akms_read && r.akm_count == 1 && r.akms == akm_flag::psk);
    CHECK(r.capabilities == 0x0080 && !r.group_wep);

    // What follows the capabilities isn't read: PMKIDs, a PMKID count the element can't hold,
    // a partial PMKID count, a group management cipher or part of one
    for (const auto& b : {rsn_akms({8}, 0x00c0, 1), rsn_akms({8}, 0x00c0, 0), rsn_akms({8}, 0x00c0) + le16(0xffff),
            rsn_akms({8}, 0x00c0) + bytes({1}), rsn_akms({8}, 0x00c0, 0) + bytes({0, 0x0f}),
            rsn_akms({8}, 0x00c0, 2).substr(0, rsn_akms({8}, 0x00c0, 1).size())}) {
        r = summarize_rsn(b);
        CHECK(r.akms_read && r.akm_count == 1 && r.akms == akm_flag::sae && r.capabilities == 0x00c0);
    }

    // Ending after the AKM list (no capabilities), the version, or nothing at all
    r = summarize_rsn(rsn_akms({8}));
    CHECK(r.akms_read && !r.capabilities.has_value());
    for (const auto& b : {le16(1), std::string(), bytes({1}), le16(1) + bytes({0, 0x0f})}) {
        r = summarize_rsn(b);
        CHECK(!r.akms_read && r.akm_count == 0 && r.akms == 0 && !r.group_wep && !r.capabilities.has_value());
    }
    // A partial capability field
    r = summarize_rsn(rsn_akms({2}) + bytes({0x80}));
    CHECK(r.akms_read && !r.capabilities.has_value());

    // WEP-40 and WEP-104 group ciphers, under the IEEE OUI only
    CHECK(summarize_rsn(rsn_akms({2}, 0, -1, 1)).group_wep);
    CHECK(summarize_rsn(rsn_akms({2}, 0, -1, 5)).group_wep);
    CHECK(!summarize_rsn(rsn_akms({2}, 0, -1, 2)).group_wep);
    CHECK(!summarize_rsn(le16(1) + bytes({0x00, 0x50, 0xf2, 1})).group_wep);

    // AKM classes
    for (int t : {2, 4, 6, 19, 20})
        CHECK(classify_akm(bytes({0, 0x0f, 0xac, t})) == akm_flag::psk);
    for (int t : {8, 24})
        CHECK(classify_akm(bytes({0, 0x0f, 0xac, t})) == akm_flag::sae);
    for (int t : {9, 25})
        CHECK(classify_akm(bytes({0, 0x0f, 0xac, t})) == akm_flag::ft_sae);
    CHECK(classify_akm(bytes({0, 0x0f, 0xac, 18})) == akm_flag::owe);
    for (int t : {0, 1, 3, 5, 11, 14, 17, 21, 23, 255})
        CHECK(classify_akm(bytes({0, 0x0f, 0xac, t})) == akm_flag::other);
    CHECK(classify_akm(bytes({0x50, 0x6f, 0x9a, 2})) == akm_flag::other);
    CHECK(classify_akm(bytes({0x50, 0x6f, 0x9a, 8})) == akm_flag::other);
    CHECK(classify_akm(bytes({0, 0x0f, 0xac})) == akm_flag::other);

    r = summarize_rsn(rsn_akms({2, 18}, 0));
    CHECK(r.akm_count == 2 && r.akms == (akm_flag::psk | akm_flag::owe));

    // An AKM count the element can't hold: the list isn't read
    // Version 2, group 4, pairwise count 2 and one suite 4: the AKM count is at 12
    auto over = rsn_akms({18});
    over[12] = 2;
    r = summarize_rsn(over);
    CHECK(!r.akms_read && r.akms == 0 && !r.capabilities.has_value());

    // The longest element: 14 PMKIDs, a group management cipher and 5 bytes for future fields
    const auto longest = rsn_akms({2}, 0x80, 14) + bytes({0, 0x0f, 0xac, 6, 1, 2, 3, 4, 5});
    CHECK(longest.size() == 255);
    r = summarize_rsn(longest);
    CHECK(r.akms_read && r.akms == akm_flag::psk && r.capabilities == 0x0080);

    // Pairwise and AKM counts check_rsn_counts reports leave the AKM list unread; a PMKID count
    // it reports comes after what the summary reads
    for (const auto& b : {rsn_body(2, 1), rsn_body(1, 1, 3, 2, true), rsn_body(0xffff, 61)}) {
        CHECK(check_rsn_counts(b).fault != rsn_count_fault::none);
        r = summarize_rsn(b);
        CHECK(!r.akms_read && !r.capabilities.has_value());
    }
    const auto pmkid_over = rsn_body(1, 1, 1, 1, true, 2, 1);
    CHECK(check_rsn_counts(pmkid_over).fault == rsn_count_fault::pmkid);
    r = summarize_rsn(pmkid_over);
    CHECK(r.akms_read && r.akms == akm_flag::psk && r.capabilities == 0x0080);
}

static element_summary elements(const std::string& ies) {
    return summarize_elements(walk_ies(ies));
}

static void test_bss_profile() {
    using namespace bss_flag;

    // A hidden SAE-only BSS requiring MFP, with WPS in its beacon
    const auto sae_hidden = elements(ie(0, "") + ie(48, rsn_akms({8}, 0x00c0)) + wps_min);
    CHECK(bss_profile_flags(sae_hidden, true) == (beaconed | rsn | akm_sae | mfpc | mfpr | hidden | wps));
    // The same in a probe response: nothing only beacons say
    CHECK(bss_profile_flags(sae_hidden, false) == (rsn | akm_sae | mfpc | mfpr));

    CHECK(bss_profile_flags(elements(ie(0, "open")), true) == beaconed);
    CHECK(bss_profile_flags(elements(ie(0, "x") + ie(48, rsn_akms({2, 9, 18, 1}, 0x0080, -1, 1))), true) ==
            (beaconed | rsn | akm_psk | akm_sae | akm_owe | akm_other | group_wep | mfpc));
    CHECK(bss_profile_flags(elements(ie(0, "x") + p2p_ie), true) == (beaconed | p2p));

    // A probe response keeps what the beacons said and takes the rest from itself; a beacon
    // replaces everything
    const uint16_t from_beacon = beaconed | rsn | akm_psk | wps | hidden;
    CHECK(merge_bss_profile(from_beacon, rsn | akm_sae, false) == (beaconed | wps | hidden | rsn | akm_sae));
    CHECK(merge_bss_profile(0, rsn | akm_sae | wps, false) == (rsn | akm_sae));
    CHECK(merge_bss_profile(from_beacon, beaconed | rsn | akm_psk, true) == (beaconed | rsn | akm_psk));

    // A clean beacon without WPS clears the flag; an uncut beacon whose walk reached a WPS
    // element sets it, whatever follows; nothing else changes without a clean walk
    const auto psk_bss = beaconed | rsn | akm_psk | mfpc;
    const auto psk = ie(0, "x") + ie(48, rsn_akms({2}, 0x0080));
    const auto clean_nowps = elements(psk);
    const auto unclean_wps = elements(psk + wps_short + bytes({0xdd}));
    const auto unclean_nowps = elements(ie(0, "x") + bytes({0xdd}));
    uint16_t p = next_bss_profile(psk_bss | wps, clean_nowps, true, true, true);
    CHECK(p == psk_bss);
    p = next_bss_profile(p, unclean_wps, true, true, false);
    CHECK(p == (psk_bss | wps));
    CHECK(next_bss_profile(p, unclean_nowps, true, true, false) == (psk_bss | wps));
    CHECK(next_bss_profile(p, clean_nowps, true, true, true) == psk_bss);
    // Not from a cut beacon, nor a probe response; an unclean beacon without WPS changes nothing
    CHECK(next_bss_profile(psk_bss, unclean_wps, true, false, false) == psk_bss);
    CHECK(next_bss_profile(psk_bss, unclean_wps, true, false, true) == psk_bss);
    CHECK(next_bss_profile(psk_bss, unclean_wps, false, true, false) == psk_bss);
    CHECK(next_bss_profile(psk_bss | wps, unclean_nowps, true, true, false) == (psk_bss | wps));
    CHECK(next_bss_profile(0, unclean_nowps, true, true, false) == 0);
    // WPS alone is no beacon profile, so nothing is judged from it
    CHECK(next_bss_profile(0, unclean_wps, true, true, false) == wps);
    CHECK(check_wps_assoc(elements(ie(0, "x") + wps_short), true, wps).fault == wps_assoc_fault::none);
}

static void test_wps_assoc() {
    using namespace bss_flag;

    const auto psk_bss = beaconed | rsn | akm_psk | mfpc;
    const auto req_wps = elements(ie(0, "x") + wps_short);
    const auto req_rsn_wps = elements(ie(0, "x") + ie(48, rsn_akms({2}, 0x0080)) + wps_short);
    const auto req_rsn = elements(ie(0, "x") + ie(48, rsn_akms({2}, 0x0080)));

    // A WPA2 BSS whose last clean beacon carries no WPS: with or without an RSN element, high
    auto w = check_wps_assoc(req_wps, true, psk_bss);
    CHECK(w.fault == wps_assoc_fault::wps_not_advertised && w.high);
    w = check_wps_assoc(req_rsn_wps, true, psk_bss);
    CHECK(w.fault == wps_assoc_fault::wps_not_advertised && w.high);
    CHECK(check_wps_assoc(elements(ie(0, "x") + wps_min), true, psk_bss).high);

    // No WPS element, a request that can't be judged, a BSS without a beacon profile or RSN
    CHECK(check_wps_assoc(req_rsn, true, psk_bss).fault == wps_assoc_fault::none);
    CHECK(check_wps_assoc(req_wps, false, psk_bss).fault == wps_assoc_fault::none);
    CHECK(check_wps_assoc(req_wps, true, 0).fault == wps_assoc_fault::none);
    CHECK(check_wps_assoc(req_wps, true, rsn | akm_psk).fault == wps_assoc_fault::none);
    CHECK(check_wps_assoc(req_wps, true, beaconed).fault == wps_assoc_fault::none);
    // WPS in a probe response alone never sets the flag, and without a beacon nothing is judged
    CHECK(check_wps_assoc(req_wps, true, merge_bss_profile(0, rsn | akm_psk | wps, false)).fault ==
            wps_assoc_fault::none);

    // A BSS advertising WPS: an enrollee is quiet, RSN and WPS together is medium
    CHECK(check_wps_assoc(req_wps, true, psk_bss | wps).fault == wps_assoc_fault::none);
    w = check_wps_assoc(req_rsn_wps, true, psk_bss | wps);
    CHECK(w.fault == wps_assoc_fault::wps_with_rsn && !w.high);

    // The flag follows the last clean beacon, with no window: WPS that left the beacons is gone,
    // and a probe response keeps what the last beacon said
    const uint16_t with_wps = psk_bss | wps;
    const uint16_t left = merge_bss_profile(with_wps, psk_bss, true);
    CHECK(check_wps_assoc(req_wps, true, left).fault == wps_assoc_fault::wps_not_advertised);
    CHECK(check_wps_assoc(req_wps, true, merge_bss_profile(with_wps, rsn | akm_psk | mfpc, false)).fault ==
            wps_assoc_fault::none);
    CHECK(check_wps_assoc(req_wps, true, merge_bss_profile(left, rsn | akm_psk | mfpc | wps, false)).fault ==
            wps_assoc_fault::wps_not_advertised);

    // SAE-only and OWE-only BSSs; never high when their beacons carry WPS
    w = check_wps_assoc(req_wps, true, beaconed | rsn | akm_sae | mfpc);
    CHECK(w.fault == wps_assoc_fault::sae_owe_only && w.high);
    w = check_wps_assoc(req_wps, true, beaconed | rsn | akm_sae | mfpc | wps);
    CHECK(w.fault == wps_assoc_fault::sae_owe_only && !w.high);
    CHECK(check_wps_assoc(req_wps, true, beaconed | rsn | akm_owe).fault == wps_assoc_fault::sae_owe_only);
    CHECK(check_wps_assoc(req_wps, true, beaconed | rsn | akm_sae | akm_owe).fault ==
            wps_assoc_fault::sae_owe_only);

    // SAE transition (PSK and SAE) is like WPA2
    w = check_wps_assoc(req_wps, true, beaconed | rsn | akm_psk | akm_sae);
    CHECK(w.fault == wps_assoc_fault::wps_not_advertised && w.high);
    CHECK(check_wps_assoc(req_wps, true, beaconed | rsn | akm_psk | akm_sae | wps).fault ==
            wps_assoc_fault::none);
    // An enterprise BSS with SAE isn't SAE-only
    CHECK(check_wps_assoc(req_wps, true, beaconed | rsn | akm_sae | akm_other | wps).fault ==
            wps_assoc_fault::none);

    // MFP required
    w = check_wps_assoc(req_wps, true, psk_bss | mfpr);
    CHECK(w.fault == wps_assoc_fault::mfp_required && w.high);
    w = check_wps_assoc(req_wps, true, psk_bss | mfpr | wps);
    CHECK(w.fault == wps_assoc_fault::mfp_required && !w.high);

    // Wi-Fi Direct: excluded only when both the request and the BSS carry P2P
    const auto req_p2p = elements(ie(0, "x") + wps_short + p2p_ie);
    CHECK(check_wps_assoc(req_p2p, true, psk_bss | p2p).fault == wps_assoc_fault::none);
    CHECK(check_wps_assoc(req_p2p, true, psk_bss).fault == wps_assoc_fault::wps_not_advertised);
    CHECK(check_wps_assoc(req_wps, true, psk_bss | p2p).fault == wps_assoc_fault::wps_not_advertised);
}

// The single-frame association checks are usable at compile time
static_assert(classify_akm(std::string_view("\x00\x0f\xac\x08", 4)) == akm_flag::sae);
static_assert(classify_akm(std::string_view("\x00\x0f\xac\x12", 4)) == akm_flag::owe);
static_assert(classify_akm(std::string_view("\x00\x50\xf2\x02", 4)) == akm_flag::other);
static_assert(bss_profile_flags(element_summary{}, true) == bss_flag::beaconed);
static_assert(check_wps_assoc(element_summary{}, true, bss_flag::beaconed | bss_flag::rsn).fault ==
        wps_assoc_fault::none);
static_assert(check_owe_assoc(element_summary{}, true) == owe_assoc_fault::none);
static_assert([] {
    element_presence p;
    note_presence(p, element_vendor, std::string_view("\x00\x50\xf2\x04", 4));
    note_presence(p, element_ssid, std::string_view("\0\0", 2));
    return p.wps && p.hidden_ssid && !p.p2p;
}());

// An overrunning element anywhere ends the walk; an AP that stops there sees only the elements
// before it, so an uncut request is judged on those whatever follows
static void test_unclean_tail() {
    const auto sae = ie(48, rsn_akms({8}, 0x00c0));
    const auto owe_rsn = ie(48, rsn_akms({18}, 0));
    const auto wps = std::string("\xdd\x04\x00\x50\xf2\x04", 6);
    const auto tails = {std::string("\xdd"), std::string("\x30"), std::string("\xff\x05", 2),
        std::string("\xdd\x04\x00\x00", 4), std::string("\xdd\x03\x00\x00", 4),
        std::string("\x7f\xff", 2) + ie(221, std::string("\x00\x11\x22\x01", 4) + "abcdef"),
        std::string("\xff\x22\x01\x01\x82", 5),
        std::string("\x00\x40", 2) + ie(1, "\x82\x84") + ie(50, "\x0c\x12")};
    constexpr uint16_t sae_bss = bss_flag::beaconed | bss_flag::rsn | bss_flag::akm_sae;

    for (const auto& tail : tails) {
        // The walk's views point into the body
        const auto sae_body = sae + wps + tail;
        const auto ws = walk_ies(sae_body);
        CHECK(!ws.clean);
        const auto es = summarize_elements(ws);
        CHECK(es.presence.wps && es.rsn.akms == akm_flag::sae && es.rsn.capabilities == 0x00c0);
        CHECK(check_wps_assoc(es, true, sae_bss).fault == wps_assoc_fault::sae_owe_only);

        const auto owe_body = owe_rsn + tail;
        CHECK(check_owe_assoc(summarize_elements(walk_ies(owe_body)), true) == owe_assoc_fault::no_dh);
        CHECK(check_owe_assoc(summarize_elements(walk_ies(owe_body)), false) == owe_assoc_fault::none);
    }
}

static void test_owe_assoc() {
    const auto dh = ie(255, owe(19, 32));

    CHECK(check_owe_assoc(elements(ie(48, rsn_akms({2, 18}, 0))), true) == owe_assoc_fault::several_akms);
    CHECK(check_owe_assoc(elements(ie(48, rsn_akms({8, 18}, 0x00c0)) + dh), true) ==
            owe_assoc_fault::several_akms);
    CHECK(check_owe_assoc(elements(ie(48, rsn_akms({18}, 0))), true) == owe_assoc_fault::no_dh);

    // Several AKMs are seen in a cut request too; a cut request can't show the element is missing
    CHECK(check_owe_assoc(elements(ie(48, rsn_akms({2, 18}, 0))), false) == owe_assoc_fault::several_akms);
    CHECK(check_owe_assoc(elements(ie(48, rsn_akms({18}, 0))), false) == owe_assoc_fault::none);

    // A proper OWE request, other AKMs, no RSN, and an AKM list past the element
    CHECK(check_owe_assoc(elements(ie(48, rsn_akms({18}, 0)) + dh), true) == owe_assoc_fault::none);
    CHECK(check_owe_assoc(elements(ie(48, rsn_akms({2}, 0))), true) == owe_assoc_fault::none);
    CHECK(check_owe_assoc(elements(ie(0, "x")), true) == owe_assoc_fault::none);
    auto over = rsn_akms({18}, 0);
    over[12] = 3;
    CHECK(check_owe_assoc(elements(ie(48, over)), true) == owe_assoc_fault::none);
}

static std::string eapol(unsigned int key_info, int desc = 2, bool mic_zero = false, size_t trim = 0) {
    std::string r = bytes({0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8e});
    r += bytes({2, 3, 0, 95});
    r += bytes({desc, static_cast<int>((key_info >> 8) & 0xff), static_cast<int>(key_info & 0xff)});
    r += bytes({0, 16});
    r += std::string(8, '\0');               // replay counter
    r += std::string(32, 'n');               // nonce
    r += std::string(16, '\0');              // IV
    r += std::string(8, '\0');               // RSC
    r += std::string(8, '\0');               // reserved
    r += mic_zero ? std::string(16, '\0') : std::string(16, 'm');
    r += bytes({0, 0});
    return r.substr(0, r.size() - trim);
}

static void test_eapol() {
    auto k = parse_eapol_key(eapol(0x010a));
    CHECK(k.has_value() && k->descriptor_type == 2 && k->key_info == 0x010a);
    CHECK(k->mic_captured && !k->mic_zero);

    // Not EAPOL-Key, an unknown descriptor, too short, wrong LLC
    auto start = eapol(0x010a);
    start[9] = 1;
    CHECK(!parse_eapol_key(start).has_value());
    CHECK(!parse_eapol_key(eapol(0x010a, 1)).has_value());
    CHECK(!parse_eapol_key(eapol(0x010a).substr(0, 14)).has_value());
    CHECK(parse_eapol_key(eapol(0x010a).substr(0, 15)).has_value());
    auto llc = eapol(0x010a);
    llc[7] = static_cast<char>(0xc7);
    CHECK(!parse_eapol_key(llc).has_value());

    // The MIC needs 105 bytes captured
    CHECK(eapol(0).size() == 107);
    k = parse_eapol_key(eapol(0x0108, 2, true, 3));
    CHECK(k.has_value() && !k->mic_captured);
    k = parse_eapol_key(eapol(0x0108, 2, true, 2));
    CHECK(k.has_value() && k->mic_captured && k->mic_zero);

    auto fault = [](unsigned int ki, int desc = 2, bool mic_zero = false, size_t trim = 0) {
        return check_station_eapol(*parse_eapol_key(eapol(ki, desc, mic_zero, trim)));
    };

    // The PoC's M3 to the AP: version 7, reserved bits, install, ack, MIC
    CHECK(fault(0x01ff) == eapol_sta_fault::key_ack);
    CHECK(fault(0x0089) == eapol_sta_fault::key_ack);
    CHECK(fault(0x008a, 254) == eapol_sta_fault::key_ack);

    // Station messages 2 and 4 (versions 0, 1, 2, 3), and a request with a MIC
    for (unsigned int v : {0u, 1u, 2u, 3u}) {
        CHECK(fault(0x0108 | v) == eapol_sta_fault::none);
        CHECK(fault(0x0308 | v) == eapol_sta_fault::none);
    }
    CHECK(fault(0x0b0a) == eapol_sta_fault::none);

    for (unsigned int v : {4u, 5u, 6u, 7u})
        CHECK(fault(0x0108 | v) == eapol_sta_fault::reserved_version);

    // Reserved bits 4-5: RSN descriptor only (WPA's key index)
    CHECK(fault(0x0118) == eapol_sta_fault::reserved_bits);
    CHECK(fault(0x0128) == eapol_sta_fault::reserved_bits);
    CHECK(fault(0x0119, 254) == eapol_sta_fault::none);

    CHECK(fault(0x010a, 2, true) == eapol_sta_fault::zero_mic);
    CHECK(fault(0x000a, 2, true) == eapol_sta_fault::none);
    CHECK(fault(0x010a, 2, true, 3) == eapol_sta_fault::none);

    CHECK(fault(0x0802) == eapol_sta_fault::request_without_mic);
    CHECK(fault(0x0902) == eapol_sta_fault::none);
    CHECK(fault(0x1a02) == eapol_sta_fault::none);
}

static void test_fragments() {
    data_fragment f;
    f.more_fragments = true;
    f.wire_len = 7800;
    f.uncut = true;
    f.body_captured = 7700;
    CHECK(check_fragment(f) == frag_fault::none);
    f.wire_len = 7801;
    CHECK(check_fragment(f) == frag_fault::first_fragment_long);

    // Only the first fragment, and only with more to come
    f.frag_number = 1;
    CHECK(check_fragment(f) == frag_fault::none);
    f.frag_number = 0;
    f.more_fragments = false;
    CHECK(check_fragment(f) == frag_fault::none);

    data_fragment p;
    p.protected_frame = true;
    p.more_fragments = true;
    p.uncut = true;
    p.wire_len = 31;
    p.body_captured = 7;
    CHECK(check_fragment(p) == frag_fault::protected_fragment_short);
    p.body_captured = 8;
    CHECK(check_fragment(p) == frag_fault::none);
    p.body_captured = 0;
    CHECK(check_fragment(p) == frag_fault::protected_fragment_short);

    // The last fragment counts; an unfragmented frame, a cut one or an open one doesn't
    p.more_fragments = false;
    p.frag_number = 2;
    CHECK(check_fragment(p) == frag_fault::protected_fragment_short);
    p.frag_number = 0;
    CHECK(check_fragment(p) == frag_fault::none);
    p.more_fragments = true;
    p.uncut = false;
    CHECK(check_fragment(p) == frag_fault::none);
    p.uncut = true;
    p.protected_frame = false;
    CHECK(check_fragment(p) == frag_fault::none);
}

int main() {
    test_measure_frame();
    test_robust_categories();
    test_ft();
    test_wnm();
    test_gas();
    test_nbr_request();
    test_vht_gid();
    test_protected_body_shapes();
    test_rsn_counts();
    test_owe_dh();
    test_walk_ies();
    test_presence();
    test_rsn_summary();
    test_bss_profile();
    test_wps_assoc();
    test_owe_assoc();
    test_unclean_tail();
    test_eapol();
    test_fragments();

    if (failures) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }

    printf("associds tests passed\n");
    return 0;
}
