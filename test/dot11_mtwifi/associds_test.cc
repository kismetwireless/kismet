/* Tests for the SAEnguine single-frame checks (phy_80211_associds.h).
 *
 *   make test/dot11_mtwifi/associds_test && test/dot11_mtwifi/associds_test
 */

#include "config.h"

#include <algorithm>
#include <array>
#include <cstdio>
#include <string>
#include <string_view>
#include <vector>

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

static void test_unprot_robust_action() {
    // Written out from 802.11-2020 9.6, apart from the header's table
    auto sta_sends = [](int c, int a) {
        switch (c) {
            case 0: return a == 1 || a == 3;
            case 1: return a == 0;
            case 5: return a == 1 || a == 3 || a == 4;
            case 6: return a == 1 || a == 3;
            case 8: return a == 0 || a == 1;
            case 9: return a == 10 || a == 12;
            case 10: return a == 6 || a == 8 || a == 9 || a == 13 || a == 16 || a == 18 || a == 23;
            default: return false;
        }
    };

    int alerting = 0;
    for (int c = 0; c < 256; c++) {
        for (int a = 0; a < 256; a++) {
            const auto cat = static_cast<uint8_t>(c);
            const auto act_code = static_cast<uint8_t>(a);
            const bool want = (c & 0x80) && robust_category(static_cast<uint8_t>(c & 0x7f)) &&
                sta_sends(c & 0x7f, a);
            CHECK(check_unprot_robust_action(cat, act_code, true) == want);
            CHECK(!check_unprot_robust_action(cat, act_code, false));
            CHECK(sta_originated_action(static_cast<uint8_t>(c & 0x7f), act_code) ==
                    sta_sends(c & 0x7f, a));
            alerting += want;
        }
    }
    CHECK(alerting == 19);
    CHECK(sta_originated_actions.size() == 19);

    // PoC 09, the SA query and the WNM sleep mode request; AP-originated robust actions, the
    // DLS request an AP relays, the WNM notification request Passpoint APs send, no error bit,
    // public, the error-bit public and reserved categories
    CHECK(check_unprot_robust_action(0x85, 4, true));
    CHECK(check_unprot_robust_action(0x88, 0, true));
    CHECK(check_unprot_robust_action(0x8a, 16, true));
    CHECK(!check_unprot_robust_action(0x8a, 17, true));
    CHECK(!check_unprot_robust_action(0x82, 0, true));
    CHECK(!check_unprot_robust_action(0x8a, 26, true));
    CHECK(!check_unprot_robust_action(0x85, 0, true));
    CHECK(!check_unprot_robust_action(0x85, 5, true));
    CHECK(!check_unprot_robust_action(0x83, 0, true));
    CHECK(!check_unprot_robust_action(0x8a, 7, true));
    CHECK(!check_unprot_robust_action(0x05, 4, true));
    CHECK(!check_unprot_robust_action(0x84, 10, true));
    CHECK(!check_unprot_robust_action(0xff, 4, true));

    auto frame = [](const std::string& body, bool uncut = true) {
        action_frame f = act(body, uncut);
        f.to_ap = true;
        f.a1_unicast = true;
        return f;
    };

    // PoC 09: category 0x85, action 4, dialog token, the network's SSID
    const std::string poc09 = bytes({0x85, 4, 0x40}) + ie(0, "test-net");
    auto r = check_action_frame(frame(poc09));
    CHECK(r.unprot_robust && r.len.fault == action_fault::none);

    auto f = frame(poc09);
    f.a1_unicast = false;
    CHECK(!check_action_frame(f).unprot_robust);
    f = frame(poc09);
    f.to_ap = false;
    CHECK(!check_action_frame(f).unprot_robust);

    // Positive evidence is the first two bytes: a stray byte after it, an SSID running past the
    // end, a cut frame, and every cut from 2 bytes on
    const auto tail = poc09 + "\xdd";
    CHECK(check_action_frame(frame(tail)).unprot_robust);
    const auto overrun = bytes({0x85, 4, 0x40, 0, 20}) + "test-net";
    CHECK(check_action_frame(frame(overrun)).unprot_robust);
    for (size_t n = 0; n <= poc09.size(); n++) {
        const auto part = poc09.substr(0, n);
        auto c = frame(part, false);
        c.body_wire_len = poc09.size();
        CHECK(check_action_frame(c).unprot_robust == (n >= 2));
        CHECK(check_action_frame(frame(part)).unprot_robust == (n >= 2));
    }

    // A frame MTWIFIACTIONLEN raises for never raises this too; it's marked for the fallback
    // used when MTWIFIACTIONLEN can't raise
    auto len_fault_only = [](const action_checks& c, action_fault fault) {
        return c.len.fault == fault && !c.unprot_robust && c.unprot_robust_len_fault;
    };
    const auto long_ssid = bytes({0x85, 4, 0x40}) + ie(0, std::string(33, 's'));
    CHECK(len_fault_only(check_action_frame(frame(long_ssid)), action_fault::nbr_ssid_long));
    const auto ssid34 = bytes({0x85, 4, 0x40}) + ie(0, std::string(34, 's'));
    CHECK(len_fault_only(check_action_frame(frame(ssid34)), action_fault::nbr_ssid_long));
    const auto bad_len = bytes({0x85, 4, 0x40, 0, 34}) + "test-net";
    CHECK(len_fault_only(check_action_frame(frame(bad_len)), action_fault::nbr_ssid_long));
    const auto ft_long = bytes({0x86, 1}) + std::string(1098, 'f');
    CHECK(len_fault_only(check_action_frame(frame(ft_long)), action_fault::ft_long));
    r = check_action_frame(frame(bytes({0x86, 1}) + std::string(398, 'f')));
    CHECK(r.unprot_robust && !r.unprot_robust_len_fault);
    CHECK(len_fault_only(check_action_frame(frame(bytes({0x8a, 6, 1}))),
                action_fault::btm_query_short));
    CHECK(check_action_frame(frame(bytes({0x8a, 6, 1, 0}))).unprot_robust);
    // Cut short BTM queries aren't judged short, so the error bit decides
    CHECK(check_action_frame(frame(bytes({0x8a, 6}), false)).unprot_robust);

    // WNM notification requests with the error bit, which a station returns to its Passpoint AP:
    // MTWIFIACTIONLEN's faults only, never this alert or its fallback
    auto len_fault_unmarked = [](const action_checks& c, action_fault fault) {
        return c.len.fault == fault && !c.unprot_robust && !c.unprot_robust_len_fault;
    };
    CHECK(len_fault_unmarked(check_action_frame(frame(bytes({0x8a, 26}))),
                action_fault::wnm_notify_short));
    CHECK(len_fault_unmarked(check_action_frame(frame(bytes({0x8a, 26, 1}))),
                action_fault::wnm_notify_short));
    const auto wnm = bytes({0x8a, 26, 1, 0});
    f = frame(wnm);
    f.a3_zero = true;
    CHECK(len_fault_unmarked(check_action_frame(f), action_fault::wnm_notify_zero_a3));
    // Dialog token, type 1 (vendor specific), a WFA subscription remediation subelement
    const auto hs20 = bytes({0x8a, 26, 1, 1}) +
        ie(221, bytes({0x50, 0x6f, 0x9a, 0x00, 4}) + "http" + bytes({1}));
    CHECK(len_fault_unmarked(check_action_frame(frame(hs20)), action_fault::none));
    CHECK(len_fault_unmarked(check_action_frame(frame(hs20 + "\xdd")), action_fault::none));
    for (size_t n = 0; n <= hs20.size(); n++) {
        const auto part = hs20.substr(0, n);
        auto c = frame(part, false);
        c.body_wire_len = hs20.size();
        r = check_action_frame(c);
        CHECK(!r.unprot_robust && !r.unprot_robust_len_fault);
    }

    // The fallback keeps the direction and table checks: a length fault alone, or one on a
    // frame the AP sent, on a broadcast, or on an action the AP starts, isn't marked
    const auto cat05_ssid34 = bytes({0x05, 4, 0x40}) + ie(0, std::string(34, 's'));
    CHECK(!check_action_frame(frame(cat05_ssid34)).unprot_robust_len_fault);
    const auto gas84_ff00 = bytes({0x84, 10, 1}) + ie(108, std::string(2, '\0')) + le16(0xff00);
    CHECK(!check_action_frame(frame(gas84_ff00)).unprot_robust_len_fault);
    f = frame(ssid34);
    f.to_ap = false;
    CHECK(!check_action_frame(f).unprot_robust_len_fault);
    f = frame(ssid34);
    f.a1_unicast = false;
    CHECK(!check_action_frame(f).unprot_robust_len_fault);
    r = check_action_frame(frame(bytes({0x86, 2}) + std::string(1098, 'f')));
    CHECK(r.len.fault == action_fault::ft_long && !r.unprot_robust && !r.unprot_robust_len_fault);

    // WNM sleep mode request: action, dialog token, WNM sleep mode element
    r = check_action_frame(frame(bytes({0x8a, 16, 1}) + ie(93, bytes({0, 0, 10, 0}))));
    CHECK(r.unprot_robust && r.len.fault == action_fault::none);
    // Each cut shorter than the category and action raises nothing; no flag is ever set twice
    for (size_t n = 0; n <= ssid34.size(); n++) {
        const auto part = ssid34.substr(0, n);
        auto c = frame(part, n == ssid34.size());
        c.body_wire_len = ssid34.size();
        r = check_action_frame(c);
        CHECK(!(r.unprot_robust && r.unprot_robust_len_fault));
        CHECK((r.unprot_robust || r.unprot_robust_len_fault) == (n >= 2));
    }
    const auto gas89 = bytes({0x89, 10, 1}) + ie(108, std::string(2, '\0')) + le16(4) + "qqqq";
    CHECK(check_action_frame(frame(gas89)).unprot_robust);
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

// Every whole OWE Diffie-Hellman element is counted and visited, not just the first
static void test_owe_dh_all() {
    const auto first = owe(19, 32);
    const auto second = owe(19, 194);
    const auto third = owe(21, 66);
    const auto ies = ie(0, "test-net") + ie(255, first) + ie(221, bytes({0x00, 0x11, 0x22, 0x01})) + ie(255, second) +
        ie(255, third);

    auto w = walk_ies(ies);
    CHECK(w.clean && w.owe_dh_count == 3 && w.walked == std::string_view(ies));
    CHECK(w.owe_dh.has_value() && *w.owe_dh == first);

    std::vector<std::string> seen;
    for_each_owe_dh(w, [&](std::string_view b) { seen.emplace_back(b); });
    CHECK(seen.size() == 3 && seen[0] == first && seen[1] == second && seen[2] == third);

    // A cut last element: the whole ones before it are visited, the cut one isn't
    const std::string_view cut_ies(ies.data(), ies.size() - 1);
    w = walk_ies(cut_ies);
    seen.clear();
    for_each_owe_dh(w, [&](std::string_view b) { seen.emplace_back(b); });
    CHECK(!w.clean && w.owe_dh_count == 2 && seen.size() == 2 && seen[1] == second);
    CHECK(w.walked.size() == ies.size() - 2 - third.size());

    // Another extension element isn't one
    const auto other_ext = ie(0, "x") + ie(255, std::string("\x21\x13\x00", 3)) + ie(255, std::string(1, '\x20'));
    w = walk_ies(other_ext);
    seen.clear();
    for_each_owe_dh(w, [&](std::string_view b) { seen.emplace_back(b); });
    CHECK(w.owe_dh_count == 1 && seen.size() == 1 && seen[0] == std::string(1, '\x20'));

    // Nothing walked, nothing visited; the count saturates
    w = walk_ies(std::string_view());
    CHECK(w.owe_dh_count == 0 && w.walked.empty());
    std::string many;
    for (int i = 0; i < 300; i++)
        many += ie(255, std::string(1, '\x20'));
    w = walk_ies(many);
    size_t n = 0;
    for_each_owe_dh(w, [&](std::string_view) { n++; });
    CHECK(w.owe_dh_count == UINT8_MAX && n == 300);
}

// The curve check reads the first and the last key of a known group's size, whatever the count
static void test_scan_owe_dh() {
    const auto a = owe(19, 32);
    const auto long_el = owe(19, 194);
    const auto unknown = owe(0x1234, 32);
    const auto b = owe(20, 48);
    const auto c = owe(21, 66);

    // The scan points into the walked elements, so they outlive it
    const auto one = ie(255, a);
    auto s = scan_owe_dh(walk_ies(one));
    CHECK(s.key_count == 1 && s.keys[0].group == 19 && s.keys[0].key == std::string_view(a).substr(3));
    CHECK(!s.len_fault.has_value());

    const auto mixed = ie(255, long_el) + ie(255, unknown) + ie(255, a) + ie(255, b) + ie(255, c) +
        ie(255, owe(19, 0));
    s = scan_owe_dh(walk_ies(mixed));
    CHECK(s.key_count == 2 && s.keys[0].group == 19 && s.keys[1].group == 21);
    CHECK(s.keys[1].key == std::string_view(c).substr(3));
    CHECK(s.len_fault.has_value() && s.len_fault->key_len == 194);

    // 59 keys: still two
    std::string many;
    for (int i = 0; i < 59; i++)
        many += ie(255, a);
    s = scan_owe_dh(walk_ies(many));
    CHECK(s.key_count == 2 && s.keys[0].key.data() != s.keys[1].key.data());

    // Only faults and unknown groups: nothing to curve check
    const auto faults = ie(255, long_el) + ie(255, unknown);
    s = scan_owe_dh(walk_ies(faults));
    CHECK(s.key_count == 0 && s.len_fault.has_value());
    s = scan_owe_dh(walk_ies(std::string_view()));
    CHECK(s.key_count == 0 && !s.len_fault.has_value());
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
    CHECK(w.clean && w.bad_ht_op_len == 23 && w.rsn == std::string_view("ab") && w.rsn_count == 2);
    CHECK(walk_ies(ies).rsn_count == 1 && walk_ies(ie(0, "x")).rsn_count == 0);
    CHECK(walk_ies(two_rsn + ie(48, bytes({1, 0}))).rsn_count == 3);

    // Only whole RSN elements count: not a partial one at the end, nor one an overrun swallows,
    // and the count saturates.  After the first, one without a version field doesn't count: a
    // stray FCS of 30 00 or 30 01
    CHECK(walk_ies(ie(48, rsn) + bytes({48, 20, 1, 0})).rsn_count == 1);
    CHECK(walk_ies(ie(48, rsn) + bytes({221, 60}) + ie(48, rsn)).rsn_count == 1);
    CHECK(walk_ies(ie(48, rsn) + ie(48, "")).rsn_count == 1);
    CHECK(walk_ies(ie(48, rsn) + ie(48, "\x01")).rsn_count == 1);
    CHECK(walk_ies(ie(48, "") + ie(48, "x")).rsn_count == 1);
    CHECK(walk_ies(ie(48, "") + ie(48, rsn)).rsn_count == 2);
    std::string many;
    for (int i = 0; i < 300; i++)
        many += ie(48, bytes({1, 0}));
    CHECK(walk_ies(many).rsn_count == 255);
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
    CHECK(w.owe_dh_count == 0 && w.walked.size() == rsn_fils.size() + session.size());
    size_t fils_dh = 0;
    for_each_owe_dh(w, [&](std::string_view) { fils_dh++; });
    CHECK(fils_dh == 0);
    CHECK(walk_ies(fils + ie(48, rsn), ie_walk_end::fils_session).rsn_count == 1);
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

// The WPS elements the published proof of concept sends: no attributes; version 1.0 and request
// type 1; and version, request type 0, config methods and an all-zero UUID-E, whose element
// length of 29 ends 5 bytes into the UUID, with the other 11 zero bytes after the element
static const std::string wps_oui = bytes({0x00, 0x50, 0xf2, 0x04});
static const std::string wps_version = bytes({0x10, 0x4a, 0x00, 0x01, 0x10});
static const std::string wps_req_type = bytes({0x10, 0x3a, 0x00, 0x01, 0x01});
static const std::string wps_min = ie(221, wps_oui);
static const std::string wps_short = ie(221, wps_oui + wps_version + wps_req_type);
static const std::string wps_long_attrs = wps_version + bytes({0x10, 0x3a, 0x00, 0x01, 0x00}) +
    bytes({0x10, 0x08, 0x00, 0x02, 0x31, 0x48, 0x10, 0x47, 0x00, 0x10}) + std::string(16, '\0');
static const std::string wps_long_published = bytes({221, 29}) + wps_oui + wps_long_attrs;
static const std::string wps_long_whole = ie(221, wps_oui + wps_long_attrs);
// What wpa_supplicant sends: version, request type and the WFA vendor extension with Version2
static const std::string wps_supplicant = ie(221, wps_oui + wps_version + wps_req_type +
        bytes({0x10, 0x49, 0x00, 0x06, 0x00, 0x37, 0x2a, 0x00, 0x01, 0x20}));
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

    // Mobility Domain: only the valid length, anywhere, and not one running past the end
    for (size_t n = 0; n <= 5; n++)
        CHECK(walk_ies(ie(54, std::string(n, '\x01'))).presence.mobility_domain == (n == 3));
    CHECK(walk_ies(ie(54, bytes({1})) + ie(54, bytes({1, 2, 3}))).presence.mobility_domain);
    CHECK(!walk_ies(ie(0, "x") + bytes({54, 3, 1, 2})).presence.mobility_domain);
    CHECK(!walk_ies(ie(221, bytes({0x50, 0x6f, 0x9a, 54, 3, 1, 2, 3}))).presence.mobility_domain);

    // Every element number, vendor OUI and type byte against the per-element predicates
    for (int tag : {0, 48, 54, 220, 221, 222}) {
        for (int type = 0; type <= 255; type++) {
            for (std::string_view oui : {std::string_view("\x50\x6f\x9a", 3), std::string_view("\x00\x50\xf2", 3),
                    std::string_view("\x50\x6f\x9b", 3)}) {
                for (size_t n = 0; n <= 5; n++) {
                    const auto body = (std::string(oui) + static_cast<char>(type) + "\x01").substr(0, n);
                    element_presence q;
                    note_presence(q, static_cast<uint8_t>(tag), body);
                    const bool wfa = tag == 221 && n >= 4 && oui[0] == '\x50' && oui[2] == '\x9a';
                    const bool ms = tag == 221 && n >= 4 && oui[0] == '\x00';
                    CHECK(q.wps == (ms && type == 4));
                    CHECK(q.p2p == (wfa && type == 9));
                    CHECK(q.rsn_override == (wfa && type >= 0x29 && type <= 0x2b));
                    CHECK(q.mobility_domain == (tag == 54 && n == 3));
                    CHECK(q.ssid_seen == (tag == 0));
                }
            }
        }
    }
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
            (beaconed | rsn | akm_psk | akm_sae | akm_owe | akm_other | akm_ft | group_wep | mfpc));
    CHECK(bss_profile_flags(elements(ie(0, "x") + p2p_ie), true) == (beaconed | p2p));
    CHECK(bss_profile_flags(elements(ie(0, "x") + p2p_ie), false) == 0);

    // After a beacon a probe response changes nothing, neither adding nor clearing an RSN bit;
    // P2P comes from beacons only; a beacon replaces everything
    const uint16_t from_beacon = beaconed | rsn | akm_psk | wps | hidden;
    CHECK(merge_bss_profile(from_beacon, rsn | akm_sae, false) == from_beacon);
    CHECK(merge_bss_profile(from_beacon, rsn_bits, false) == from_beacon);
    CHECK(merge_bss_profile(from_beacon | rsn_bits, 0, false) == (from_beacon | rsn_bits));
    CHECK(merge_bss_profile(beaconed, rsn | akm_psk | mfpc, false) == beaconed);
    CHECK(merge_bss_profile(beaconed | rsn | akm_sae | mfpc, rsn | akm_psk | akm_sae | mfpc | mfpr | group_wep, false) ==
            (beaconed | rsn | akm_sae | mfpc));
    CHECK(merge_bss_profile(from_beacon, 0, false) == from_beacon);
    CHECK(merge_bss_profile(from_beacon, p2p, false) == from_beacon);
    CHECK(merge_bss_profile(from_beacon | p2p | mfpr | mfpc, rsn, false) == (from_beacon | p2p | mfpr | mfpc));
    CHECK(merge_bss_profile(0, rsn | akm_sae | wps | p2p, false) == (rsn | akm_sae));
    // Before any beacon, the last probe response decides
    CHECK(merge_bss_profile(rsn | akm_sae | mfpr, rsn | akm_psk, false) == (rsn | akm_psk));
    CHECK(merge_bss_profile(rsn | akm_psk, 0, false) == 0);
    CHECK(merge_bss_profile(from_beacon, beaconed | rsn | akm_psk, true) == (beaconed | rsn | akm_psk));
    CHECK(merge_bss_profile(from_beacon | p2p, beaconed, true) == beaconed);
    // An open probe response after a beacon, through the walk
    CHECK(next_bss_profile(from_beacon, elements(ie(0, "x")), false, true, true) == from_beacon);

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

static wps_attr_summary wps_attrs_of(const std::string& body) {
    wps_attr_summary s;
    note_wps_attrs(s, body);
    return s;
}

static void test_wps_attrs() {
    const auto short_attrs = wps_version + wps_req_type;

    auto s = wps_attrs_of(short_attrs);
    CHECK(s.version && s.request_type && !s.zero_uuid && !wps_attrs_malformed(s));
    CHECK(wps_attrs_malformed(wps_attrs_of("")));
    CHECK(!wps_attrs_malformed(walk_ies(wps_supplicant).presence.wps_attrs));

    // The published long element: its UUID-E runs past the element, so only what's whole counts
    auto w = walk_ies(wps_long_published);
    CHECK(!w.clean && w.presence.wps && !wps_attrs_malformed(w.presence.wps_attrs));
    s = walk_ies(wps_long_whole).presence.wps_attrs;
    CHECK(s.version && s.request_type && s.zero_uuid && wps_attrs_malformed(s));
    CHECK(!wps_attrs_of(short_attrs + bytes({0x10, 0x47, 0x00, 0x10}) + std::string(15, '\0') + "u").zero_uuid);
    CHECK(!wps_attrs_of(short_attrs + bytes({0x10, 0x47, 0x00, 0x0f}) + std::string(15, '\0')).zero_uuid);

    // A Version or Request Type of length 0 isn't whole
    s = wps_attrs_of(bytes({0x10, 0x4a, 0x00, 0x00}) + wps_req_type);
    CHECK(!s.version && s.request_type);
    s = wps_attrs_of(wps_version + bytes({0x10, 0x3a, 0x00, 0x00}));
    CHECK(s.version && !s.request_type);

    // The element ending at each byte: an attribute is whole only when all of it is there
    for (size_t n = 0; n <= short_attrs.size(); n++) {
        s = wps_attrs_of(short_attrs.substr(0, n));
        CHECK(s.version == (n >= wps_version.size()) && s.request_type == (n == short_attrs.size()));
    }

    // A length past the element ends its walk: nothing after it is read
    s = wps_attrs_of(bytes({0x10, 0x4a, 0x01, 0x00}) + wps_version + wps_req_type);
    CHECK(!s.version && !s.request_type);

    // Across WPS elements: each attribute whole in one of them; one split over two isn't
    w = walk_ies(ie(221, wps_oui + wps_version) + ie(221, wps_oui + wps_req_type));
    CHECK(!wps_attrs_malformed(w.presence.wps_attrs));
    w = walk_ies(ie(221, wps_oui + short_attrs) + ie(221, wps_oui + bytes({0x10})));
    CHECK(!wps_attrs_malformed(w.presence.wps_attrs));
    w = walk_ies(ie(221, wps_oui + wps_version + bytes({0x10, 0x3a, 0x00})) + ie(221, wps_oui + bytes({0x01, 0x01})));
    CHECK(w.presence.wps && wps_attrs_malformed(w.presence.wps_attrs));
    w = walk_ies(ie(221, wps_oui + wps_version + bytes({0x10, 0x3a, 0x00, 0x01})) + ie(221, wps_oui + bytes({0x01})));
    CHECK(wps_attrs_malformed(w.presence.wps_attrs));

    // Bodies of 0 to 3 bytes after the OUI hold no attribute; under 4 bytes in all it's no WPS
    for (size_t n = 0; n < 4; n++) {
        CHECK(wps_attrs_malformed(walk_ies(ie(221, wps_oui + wps_version.substr(0, n))).presence.wps_attrs));
        CHECK(!walk_ies(ie(221, wps_oui.substr(0, n))).presence.wps);
    }
}

static void expect_wps(int line, const element_summary& req, bool uncut, uint16_t bss,
        wps_assoc_fault fault, bool high) {
    const auto w = check_wps_assoc(req, uncut, bss);
    if (w.fault != fault || w.high != high) {
        fprintf(stderr, "%s:%d: check_wps_assoc gave fault %d high %d, expected %d %d\n", __FILE__, line,
                static_cast<int>(w.fault), w.high, static_cast<int>(fault), high);
        failures++;
    }
}

#define EXPECT_WPS(req, uncut, bss, fault, high) \
    expect_wps(__LINE__, req, uncut, bss, wps_assoc_fault::fault, high)

static void test_wps_assoc() {
    using namespace bss_flag;

    const uint16_t open_bss = beaconed;
    const uint16_t psk_bss = beaconed | rsn | akm_psk | mfpc;
    const uint16_t psk_wps = psk_bss | wps;
    const uint16_t sae_bss = beaconed | rsn | akm_sae | mfpc | mfpr;
    const uint16_t sae_wps = sae_bss | wps;
    const uint16_t owe_bss = beaconed | rsn | akm_owe | mfpc;
    const uint16_t mfpr_bss = psk_bss | mfpr;
    const uint16_t transition = beaconed | rsn | akm_psk | akm_sae | mfpc;
    const uint16_t p2p_bss = psk_bss | p2p;
    const uint16_t probed_only = rsn | akm_psk | mfpc;

    const auto with = [](const std::string& rsn_el, const std::string& tail = "") {
        return elements(ie(0, "x") + rsn_el + wps_short + tail);
    };
    const auto r_min = elements(ie(0, "x") + wps_min);
    const auto r_short = with("");
    const auto r_psk = with(ie(48, rsn_akms({2}, 0x0080)));
    const auto r_short_p2p = with("", p2p_ie);
    const auto r_psk_p2p = with(ie(48, rsn_akms({2}, 0x0080)), p2p_ie);
    // An AKM list that isn't whole names nothing
    const auto r_akms_cut = with(ie(48, bytes({1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 2, 0, 0, 0x0f, 0xac, 8})));

    // No WPS element
    EXPECT_WPS(elements(ie(0, "x") + ie(48, rsn_akms({8}, 0))), true, sae_bss, none, false);

    // (a) on an uncut request, whatever else it carries, to any BSS, an open one or a P2P group
    // owner too: no frame from the BSSID quiets it
    for (const uint16_t bss : {psk_bss, psk_wps, sae_bss, sae_wps, mfpr_bss, transition, p2p_bss, uint16_t(0),
            probed_only, open_bss, uint16_t(sae_bss | p2p)})
        EXPECT_WPS(r_min, true, bss, malformed_wps, true);
    EXPECT_WPS(elements(ie(48, rsn_akms({8}, 0x00c0)) + wps_min), true, sae_bss, malformed_wps, true);
    EXPECT_WPS(elements(ie(48, rsn_akms({8}, 0x00c0)) + wps_min), true, open_bss, malformed_wps, true);
    EXPECT_WPS(elements(wps_min + p2p_ie), true, p2p_bss, malformed_wps, true);
    EXPECT_WPS(elements(wps_long_whole), true, psk_wps, malformed_wps, true);
    // Cut: a missing attribute isn't judged, and the request falls to the other tiers
    EXPECT_WPS(r_min, false, psk_bss, none, false);
    EXPECT_WPS(elements(ie(48, rsn_akms({2}, 0x0080)) + wps_min), false, psk_bss, wps_with_rsn, false);

    // (b): SAE, SAE-ext, FT-SAE, FT-SAE-ext, OWE, or MFPR; cut requests too; any BSS but a P2P
    // group owner joined with a P2P element
    for (const auto& r : {rsn_akms({8}, 0x00c0), rsn_akms({8}, 0), rsn_akms({24}, 0x0080), rsn_akms({9}, 0x0080),
            rsn_akms({25}), rsn_akms({18}, 0), rsn_akms({2, 18}, 0), rsn_akms({2}, 0x00c0)}) {
        for (const uint16_t bss : {psk_bss, psk_wps, sae_bss, owe_bss, p2p_bss, uint16_t(0), probed_only, open_bss}) {
            EXPECT_WPS(with(ie(48, r)), true, bss, wps_with_wpa3_rsn, true);
            EXPECT_WPS(with(ie(48, r)), false, bss, wps_with_wpa3_rsn, true);
            if (!(bss & p2p))
                EXPECT_WPS(with(ie(48, r), p2p_ie), true, bss, wps_with_wpa3_rsn, true);
        }
        EXPECT_WPS(with(ie(48, r), p2p_ie), true, p2p_bss, none, false);
    }
    // The published long element with SAE: its attributes are whole, so (b)
    EXPECT_WPS(elements(ie(48, rsn_akms({8}, 0x00c0)) + wps_long_published), true, sae_bss, wps_with_wpa3_rsn, true);
    EXPECT_WPS(elements(ie(48, rsn_akms({8}, 0x00c0)) + wps_long_published), true, open_bss, wps_with_wpa3_rsn, true);

    // (b) from a later RSN element: a harmless one first doesn't hide it
    const auto psk_rsn = ie(48, rsn_akms({2}, 0x0080));
    const auto decoy = elements(psk_rsn + ie(48, rsn_akms({8}, 0x00c0)) + wps_short);
    CHECK(decoy.later_rsn_wpa3 && decoy.rsn.akms == akm_flag::psk);
    for (const uint16_t bss : {psk_bss, psk_wps, uint16_t(transition | wps), uint16_t(0)}) {
        EXPECT_WPS(decoy, true, bss, wps_with_wpa3_rsn, true);
        EXPECT_WPS(decoy, false, bss, wps_with_wpa3_rsn, true);
    }
    EXPECT_WPS(elements(psk_rsn + ie(48, rsn_akms({2}, 0x00c0)) + wps_short), true, psk_bss, wps_with_wpa3_rsn, true);
    EXPECT_WPS(elements(psk_rsn + ie(48, rsn_akms({18}, 0)) + wps_short), true, psk_bss, wps_with_wpa3_rsn, true);
    // A later SAE element after an SAE join that would be a transition one is still high
    EXPECT_WPS(elements(ie(48, rsn_akms({8}, 0x0080)) + ie(48, rsn_akms({8}, 0x00c0)) + wps_short), true,
            uint16_t(transition | wps), wps_with_wpa3_rsn, true);
    // Later elements that name neither, or aren't whole, leave (c)
    EXPECT_WPS(elements(psk_rsn + psk_rsn + wps_short), true, psk_bss, wps_with_rsn, false);
    EXPECT_WPS(elements(psk_rsn + ie(48, bytes({1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac})) +
                wps_short), true, psk_bss, wps_with_rsn, false);
    EXPECT_WPS(elements(psk_rsn + wps_short + bytes({48, 20, 1, 0})), false, psk_bss, wps_with_rsn, false);

    // (b) at medium for a transition-mode client's SAE join with an enrollee's WPS element, to a
    // BSS beaconing PSK, SAE and WPS
    const uint16_t transition_wps = transition | wps;
    for (const auto& r : {rsn_akms({8}, 0x0080), rsn_akms({8}, 0), rsn_akms({9}, 0x0080), rsn_akms({24}, 0x0080),
            rsn_akms({2, 8}, 0x0080)}) {
        EXPECT_WPS(with(ie(48, r)), true, transition_wps, wps_with_wpa3_rsn, false);
        EXPECT_WPS(elements(ie(48, r) + wps_supplicant), true, transition_wps, wps_with_wpa3_rsn, false);
        EXPECT_WPS(with(ie(48, r)), false, transition_wps, wps_with_wpa3_rsn, false);
        // Not without WPS or PSK in the beacons, without a beacon, or with SAE unknown to the BSS
        for (const uint16_t bss : {transition, sae_wps, uint16_t(transition_wps & ~beaconed), psk_wps})
            EXPECT_WPS(with(ie(48, r)), true, bss, wps_with_wpa3_rsn, true);
    }
    // Not with MFPR or OWE in the request, nor with attributes a cut request may have lost
    EXPECT_WPS(with(ie(48, rsn_akms({8}, 0x00c0))), true, transition_wps, wps_with_wpa3_rsn, true);
    EXPECT_WPS(with(ie(48, rsn_akms({8, 18}, 0x0080))), true, transition_wps, wps_with_wpa3_rsn, true);
    EXPECT_WPS(with(ie(48, rsn_akms({18}, 0x0080))), true, transition_wps, wps_with_wpa3_rsn, true);
    EXPECT_WPS(elements(ie(48, rsn_akms({8}, 0x0080)) + wps_min), false, transition_wps, wps_with_wpa3_rsn, true);
    EXPECT_WPS(elements(ie(48, rsn_akms({8}, 0x0080)) + wps_long_whole), false, transition_wps, wps_with_wpa3_rsn, true);
    EXPECT_WPS(elements(ie(48, rsn_akms({8}, 0x0080)) + wps_min), true, transition_wps, malformed_wps, true);

    // Wi-Fi Direct R2: provisioning and the SAE join to a group owner beaconing P2P, SAE and MFPR
    const uint16_t sae_go = sae_bss | p2p;
    EXPECT_WPS(elements(ie(0, "x") + wps_supplicant + p2p_ie), true, sae_go, none, false);
    EXPECT_WPS(elements(ie(0, "x") + ie(48, rsn_akms({8}, 0x00c0)) + wps_supplicant + p2p_ie), true, sae_go, none, false);
    EXPECT_WPS(elements(ie(0, "x") + ie(48, rsn_akms({8}, 0x00c0)) + wps_supplicant), true, sae_go, wps_with_wpa3_rsn, true);
    EXPECT_WPS(elements(ie(0, "x") + wps_supplicant), true, sae_go, wps_to_wpa3_bss, true);

    // Probe responses forged from the BSSID: an open one doesn't make the BSS open, nor a P2P one
    // a group owner
    const uint16_t forged_open = merge_bss_profile(sae_bss, 0, false);
    CHECK(forged_open == sae_bss);
    EXPECT_WPS(elements(ie(48, rsn_akms({8}, 0x00c0)) + wps_min), true, forged_open, malformed_wps, true);
    EXPECT_WPS(r_short, true, forged_open, wps_to_wpa3_bss, true);
    const uint16_t forged_p2p = merge_bss_profile(psk_bss, psk_bss | p2p, false);
    CHECK(forged_p2p == psk_bss);
    EXPECT_WPS(r_psk_p2p, true, forged_p2p, wps_with_rsn, false);
    // Nor does one adding PSK make an SAE-only BSS without MFPR a transition-mode one: (d) and
    // (b) stay high
    const uint16_t sae_no_mfpr = beaconed | rsn | akm_sae | mfpc;
    const auto trans_resp = elements(ie(0, "x") + ie(48, rsn_akms({2, 8}, 0x0080)));
    const uint16_t forged_psk = next_bss_profile(sae_no_mfpr, trans_resp, false, true, true);
    CHECK(forged_psk == sae_no_mfpr);
    EXPECT_WPS(r_short, true, forged_psk, wps_to_wpa3_bss, true);
    const uint16_t forged_psk_wps = next_bss_profile(sae_no_mfpr | wps, trans_resp, false, true, true);
    CHECK(forged_psk_wps == (sae_no_mfpr | wps));
    EXPECT_WPS(with(ie(48, rsn_akms({8}, 0x0080))), true, forged_psk_wps, wps_with_wpa3_rsn, true);
    // Before any beacon the probe response decides, and (d) needs a beacon
    EXPECT_WPS(r_short, true, next_bss_profile(0, trans_resp, false, true, true), none, false);

    // (d): WPS alone to a WPA3-only or MFPR BSS; medium when its beacon carries WPS
    for (const uint16_t bss : {sae_bss, owe_bss, mfpr_bss, uint16_t(beaconed | rsn | akm_sae | akm_owe)}) {
        EXPECT_WPS(r_short, true, bss, wps_to_wpa3_bss, true);
        EXPECT_WPS(r_short, true, bss | wps, wps_to_wpa3_bss, false);
        EXPECT_WPS(r_short_p2p, true, bss, wps_to_wpa3_bss, true);
        EXPECT_WPS(r_short_p2p, true, bss | p2p, none, false);
        EXPECT_WPS(r_short, false, bss, none, false);
    }
    EXPECT_WPS(r_short, true, sae_wps, wps_to_wpa3_bss, false);

    // (c): any other RSN, to a beaconed RSN BSS; high to a WPA3-only or MFPR BSS; cut requests too
    for (const uint16_t bss : {psk_bss, psk_wps, transition}) {
        EXPECT_WPS(r_psk, true, bss, wps_with_rsn, false);
        EXPECT_WPS(r_psk, false, bss, wps_with_rsn, false);
    }
    // Not to a BSS without a clean beacon (cut beacons, probe responses alone)
    for (const uint16_t bss : {uint16_t(0), probed_only, wps}) {
        EXPECT_WPS(r_psk, true, bss, none, false);
        EXPECT_WPS(r_psk, false, bss, none, false);
    }
    EXPECT_WPS(r_akms_cut, true, psk_bss, wps_with_rsn, false);
    for (const uint16_t bss : {sae_bss, sae_wps, owe_bss, mfpr_bss}) {
        EXPECT_WPS(r_psk, true, bss, wps_with_rsn, true);
        EXPECT_WPS(r_psk, false, bss, wps_with_rsn, true);
    }
    EXPECT_WPS(r_psk, true, open_bss, none, false);
    // P2P: excluded to a BSS whose beacons say P2P; nothing is judged without a beacon
    EXPECT_WPS(r_psk_p2p, true, p2p_bss, none, false);
    EXPECT_WPS(r_psk_p2p, true, uint16_t(0), none, false);
    EXPECT_WPS(r_psk_p2p, true, psk_bss, wps_with_rsn, false);
    EXPECT_WPS(r_psk_p2p, true, sae_bss, wps_with_rsn, true);

    // (e): WPS alone to an RSN BSS whose last clean beacon carried no WPS; uncut only
    for (const uint16_t bss : {psk_bss, transition, uint16_t(beaconed | rsn | akm_sae | akm_other)})
        EXPECT_WPS(r_short, true, bss, wps_to_rsn_bss_without_wps, false);
    EXPECT_WPS(r_short, false, psk_bss, none, false);
    EXPECT_WPS(r_short_p2p, true, psk_bss, wps_to_rsn_bss_without_wps, false);
    EXPECT_WPS(r_short_p2p, true, p2p_bss, none, false);
    EXPECT_WPS(r_short_p2p, true, uint16_t(0), none, false);

    // Not alerted: an enrollee to a WPA2 BSS advertising WPS, no beacon, an open BSS
    for (const uint16_t bss : {psk_wps, uint16_t(transition | wps), uint16_t(0), probed_only, open_bss}) {
        EXPECT_WPS(r_short, true, bss, none, false);
        EXPECT_WPS(elements(ie(0, "x") + wps_supplicant), true, bss, none, false);
    }

    // The flag follows the last clean beacon: WPS that left the beacons is gone, and a probe
    // response keeps what the last beacon said
    const uint16_t left = merge_bss_profile(psk_wps, psk_bss, true);
    EXPECT_WPS(r_short, true, left, wps_to_rsn_bss_without_wps, false);
    EXPECT_WPS(r_short, true, merge_bss_profile(psk_wps, probed_only, false), none, false);
    EXPECT_WPS(r_short, true, merge_bss_profile(left, probed_only | wps, false), wps_to_rsn_bss_without_wps, false);
    EXPECT_WPS(r_short, true, merge_bss_profile(0, probed_only | wps, false), none, false);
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
    wps_attr_summary s;
    note_wps_attrs(s, std::string_view("\x10\x4a\x00\x01\x10\x10\x3a\x00\x01", 9));
    return s.version && !s.request_type && wps_attrs_malformed(s);
}());
static_assert([] {
    element_presence p;
    note_presence(p, element_vendor, std::string_view("\x00\x50\xf2\x04", 4));
    note_presence(p, element_ssid, std::string_view("\0\0", 2));
    return p.wps && p.hidden_ssid && !p.p2p;
}());
// RSN Override elements of the three types, however short, and nothing else from WFA
static_assert([] {
    bool all = true;
    for (char type : {'\x29', '\x2a', '\x2b'}) {
        element_presence p;
        const char body[4] = {'\x50', '\x6f', '\x9a', type};
        note_presence(p, element_vendor, std::string_view(body, 4));
        all = all && p.rsn_override && !p.wps && !p.p2p;
    }
    element_presence q;
    note_presence(q, element_vendor, std::string_view("\x50\x6f\x9a\x2c\x01", 5));
    note_presence(q, element_vendor, std::string_view("\x50\x6f\x9a", 3));
    note_presence(q, element_rsn, std::string_view("\x50\x6f\x9a\x29", 4));
    return all && !q.rsn_override;
}());
// Beacons and probe responses don't read WPS attributes; only walk_ies does
static_assert([] {
    element_presence p;
    note_presence(p, element_vendor, std::string_view("\x00\x50\xf2\x04\x10\x4a\x00\x01\x10\x10\x3a\x00\x01\x01", 14));
    return p.wps && !p.wps_attrs.version && !p.wps_attrs.request_type;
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
        CHECK(check_wps_assoc(es, true, sae_bss).fault == wps_assoc_fault::malformed_wps);
        // An attribute the tail would have held isn't there; the RSN element still counts
        CHECK(check_wps_assoc(es, false, sae_bss).fault == wps_assoc_fault::wps_with_wpa3_rsn);

        const auto owe_body = owe_rsn + tail;
        CHECK(check_owe_assoc(summarize_elements(walk_ies(owe_body)), true) == owe_assoc_fault::no_dh);
        CHECK(check_owe_assoc(summarize_elements(walk_ies(owe_body)), false) == owe_assoc_fault::none);
    }
}

static void test_owe_assoc() {
    const auto dh = ie(255, owe(19, 32));

    CHECK(check_owe_assoc(elements(ie(48, rsn_akms({18}, 0))), true) == owe_assoc_fault::no_dh);
    CHECK(check_owe_assoc(elements(ie(48, rsn_akms({18}, 0x80))), true) == owe_assoc_fault::no_dh);

    // OWE among several AKMs is MULTIAKMASSOC's, with or without the element, cut or not
    for (bool uncut : {true, false}) {
        CHECK(check_owe_assoc(elements(ie(48, rsn_akms({2, 18}, 0))), uncut) == owe_assoc_fault::none);
        CHECK(check_owe_assoc(elements(ie(48, rsn_akms({18, 18}, 0))), uncut) == owe_assoc_fault::none);
        CHECK(check_owe_assoc(elements(ie(48, rsn_akms({8, 18}, 0x00c0)) + dh), uncut) == owe_assoc_fault::none);
    }

    // A cut request can't show the element is missing
    CHECK(check_owe_assoc(elements(ie(48, rsn_akms({18}, 0))), false) == owe_assoc_fault::none);

    // A proper OWE request, other AKMs, no RSN, and an AKM list past the element
    CHECK(check_owe_assoc(elements(ie(48, rsn_akms({18}, 0)) + dh), true) == owe_assoc_fault::none);
    CHECK(check_owe_assoc(elements(ie(48, rsn_akms({2}, 0))), true) == owe_assoc_fault::none);
    CHECK(check_owe_assoc(elements(ie(0, "x")), true) == owe_assoc_fault::none);
    auto over = rsn_akms({18}, 0);
    over[12] = 3;
    CHECK(check_owe_assoc(elements(ie(48, over)), true) == owe_assoc_fault::none);
}

static void test_akm_auth_classes() {
    using namespace bss_flag;

    // Every IEEE suite: FT, FILS, both, known with neither, or unknown
    for (int t = 0; t < 256; t++) {
        const bool ft = t == 3 || t == 4 || t == 9 || t == 13 || t == 16 || t == 17 || t == 19 || t == 22 || t == 25;
        const bool fils = t >= 14 && t <= 17;
        const bool unknown = t == 0 || t > 25;
        const auto c = classify_akm_auth(bytes({0, 0x0f, 0xac, t}));
        CHECK(!!(c & akm_auth_flag::ft) == ft);
        CHECK(!!(c & akm_auth_flag::fils) == fils);
        CHECK(!!(c & akm_auth_flag::unknown) == unknown);

        // One switch gives both classes
        const uint8_t akm = (t == 2 || t == 4 || t == 6 || t == 19 || t == 20) ? akm_flag::psk :
            (t == 8 || t == 24) ? akm_flag::sae : (t == 9 || t == 25) ? akm_flag::ft_sae :
            t == 18 ? akm_flag::owe : akm_flag::other;
        const auto both = classify_akm_suite(bytes({0, 0x0f, 0xac, t}));
        CHECK(both.akm == akm && both.auth == c && classify_akm(bytes({0, 0x0f, 0xac, t})) == akm);
    }
    CHECK(classify_akm_suite(bytes({0x50, 0x6f, 0x9a, 2})).akm == akm_flag::other);
    CHECK(classify_akm_suite(bytes({0x00, 0x40, 0x96, 0})).akm == akm_flag::other);
    // DPP is known and uses open system; other vendor suites and short suites aren't known
    CHECK(classify_akm_auth(bytes({0x50, 0x6f, 0x9a, 2})) == 0);
    CHECK(classify_akm_auth(bytes({0x50, 0x6f, 0x9a, 1})) == akm_auth_flag::unknown);
    CHECK(classify_akm_auth(bytes({0x00, 0x40, 0x96, 0})) == akm_auth_flag::unknown);
    CHECK(classify_akm_auth(bytes({0, 0x0f, 0xac})) == akm_auth_flag::unknown);
    CHECK(classify_akm_auth(bytes({0, 0x0f, 0xac, 4, 0})) == akm_auth_flag::unknown);

    // The existing classes are unchanged beside the new ones
    auto r = summarize_rsn(rsn_akms({4}, 0x80));
    CHECK(r.akms == akm_flag::psk && r.auth_akms == akm_auth_flag::ft);
    r = summarize_rsn(rsn_akms({16}, 0x80));
    CHECK(r.akms == akm_flag::other && r.auth_akms == (akm_auth_flag::ft | akm_auth_flag::fils));
    r = summarize_rsn(rsn_akms({2, 25}, 0x80));
    CHECK(r.akms == (akm_flag::psk | akm_flag::ft_sae) && r.auth_akms == akm_auth_flag::ft);
    // An AKM list the element can't hold isn't classed
    auto over = rsn_akms({4});
    over[12] = 2;
    CHECK(summarize_rsn(over).auth_akms == 0);

    // BSS profiles: FT, FILS and unknown suites, an unread AKM list
    const auto beacon = [](const std::string& rsn_ie_body) {
        return bss_profile_flags(elements(ie(0, "x") + ie(48, rsn_ie_body)), true);
    };
    CHECK(beacon(rsn_akms({2, 4}, 0x80)) == (beaconed | rsn | akm_psk | akm_ft | mfpc));
    CHECK(beacon(rsn_akms({14}, 0)) == (beaconed | rsn | akm_other | akm_fils));
    CHECK(beacon(rsn_akms({17}, 0)) == (beaconed | rsn | akm_other | akm_fils | akm_ft));
    CHECK(beacon(rsn_akms({8, 30}, 0xc0)) == (beaconed | rsn | akm_sae | akm_other | akm_unknown | mfpc | mfpr));
    CHECK(beacon(over) == (beaconed | rsn | akm_unread));
    CHECK(beacon(le16(1)) == (beaconed | rsn | akm_unread));
    // A probe response sets them before a beacon and never after one
    const auto probed = bss_profile_flags(elements(ie(0, "x") + ie(48, rsn_akms({8, 4}, 0xc0))), false);
    CHECK(probed == (rsn | akm_sae | akm_psk | akm_ft | mfpc | mfpr));
    CHECK(merge_bss_profile(beaconed | rsn | akm_psk, probed, false) == (beaconed | rsn | akm_psk));
    CHECK(merge_bss_profile(0, probed, false) == probed);
}

// Algorithms to check, and the BSSs as the profile path builds them
static constexpr uint16_t test_algs[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0x1234, 0xfffe, 0xffff};

// A WFA RSN Override element (50-6F-9A:type) whose body is an RSN element's after the version,
// as hostapd writes it; only its presence is read
static std::string rsno(int type, std::initializer_list<int> akms, int caps) {
    return ie(221, bytes({0x50, 0x6f, 0x9a, type}) + rsn_akms(akms, caps).substr(2));
}

static void test_client_removal() {
    using namespace bss_flag;

    const auto beacon = [](const std::string& ies) { return bss_profile_flags(elements(ie(0, "x") + ies), true); };
    const auto rsn_beacon = [&](const std::string& rsn_ie_body) { return beacon(ie(48, rsn_ie_body)); };
    // An AKM count of 2 with one suite
    auto over = rsn_akms({8}, 0xc0);
    over[12] = 2;
    // SAE and DPP (50-6F-9A:2)
    const auto sae_dpp = le16(1) + bytes({0, 0x0f, 0xac, 4}) + le16(1) + bytes({0, 0x0f, 0xac, 4}) + le16(2) +
        bytes({0, 0x0f, 0xac, 8, 0x50, 0x6f, 0x9a, 2}) + le16(0xc0);

    // WPA3 compatibility mode: PSK in the RSN element, SAE and SAE-EXT (or FT-SAE) in the override
    // elements; an RSNXE override (0x2b) alone counts too
    const auto psk_rsn = ie(48, rsn_akms({2}, 0x80));
    const auto compat = psk_rsn + rsno(0x29, {8}, 0xc0) + rsno(0x2a, {24}, 0xc0);
    const auto rsnxo = ie(221, bytes({0x50, 0x6f, 0x9a, 0x2b, 0x20}));
    // Mobility Domain: MDID, FT capability and policy
    const auto mde = ie(54, bytes({0x34, 0x12, 0x01}));

    // The algorithms 1-6 that alert, per BSS; unassigned ones (10-0xfffe) alert everywhere, 0,
    // 7, 8, 9 and 0xffff nowhere
    const struct {
        const char *name;
        uint16_t bss;
        std::string_view alerting;
    } cases[] = {
        // A Mobility Domain element offers FT, with or without RSN
        {"open-no-mde", beacon(""), "23456"},
        {"open-mde", beacon(mde), "3456"},
        {"open-bad-mde-then-mde", beacon(ie(54, bytes({1})) + mde), "3456"},
        {"psk-mde", beacon(psk_rsn + mde), "13456"},
        {"sae-mde", beacon(ie(48, rsn_akms({8}, 0xc0)) + mde), "1456"},
        // Near misses: short, long, running past the end
        {"open-mde-short", beacon(ie(54, bytes({1, 2}))), "23456"},
        {"open-mde-long", beacon(ie(54, bytes({1, 2, 3, 4}))), "23456"},
        {"open-mde-overrun", beacon(bytes({54, 3, 1, 2})), "23456"},
        {"rsn-wep-group", rsn_beacon(rsn_akms({2}, 0, -1, 1)), "23456"},
        {"rsn-wep104-group", rsn_beacon(rsn_akms({2}, 0, -1, 5)), "23456"},
        {"psk", rsn_beacon(rsn_akms({2}, 0x80)), "123456"},
        {"psk-ft", rsn_beacon(rsn_akms({2, 4}, 0x80)), "13456"},
        {"dot1x", rsn_beacon(rsn_akms({1}, 0)), "123456"},
        {"dot1x-ft-sha384", rsn_beacon(rsn_akms({22}, 0)), "13456"},
        {"sae", rsn_beacon(rsn_akms({8}, 0xc0)), "12456"},
        {"sae-ext", rsn_beacon(rsn_akms({24}, 0xc0)), "12456"},
        {"ft-sae", rsn_beacon(rsn_akms({9}, 0xc0)), "1456"},
        {"transition", rsn_beacon(rsn_akms({2, 8}, 0x80)), "12456"},
        {"owe", rsn_beacon(rsn_akms({18}, 0x80)), "123456"},
        {"fils", rsn_beacon(rsn_akms({14}, 0)), "123"},
        {"ft-fils", rsn_beacon(rsn_akms({16}, 0)), "13"},
        {"sae-dpp", rsn_beacon(sae_dpp), "12456"},
        // Unknown suites may use any algorithm; an unread list says neither AKMs nor cipher
        {"psk-unknown", rsn_beacon(rsn_akms({2, 26}, 0x80)), "1"},
        {"vendor-akm", rsn_beacon(le16(1) + bytes({0, 0x0f, 0xac, 4}) + le16(1) + bytes({0, 0x0f, 0xac, 4}) +
                le16(1) + bytes({0x00, 0x40, 0x96, 0}) + le16(0)), "1"},
        {"akm-unread", rsn_beacon(over), ""},
        {"rsn-version-only", rsn_beacon(le16(1)), ""},
        // RSN Override elements carry AKMs the RSN element doesn't list; their bodies aren't read
        {"compat-rsno", beacon(compat), "1"},
        {"compat-rsno-ft", beacon(ie(48, rsn_akms({2, 4}, 0x80)) + rsno(0x29, {8, 9}, 0xc0)), "1"},
        {"compat-rsno2-only", beacon(psk_rsn + rsno(0x2a, {24}, 0xc0)), "1"},
        {"compat-rsnxo", beacon(psk_rsn + rsnxo), "1"},
        {"compat-rsno-empty", beacon(psk_rsn + ie(221, bytes({0x50, 0x6f, 0x9a, 0x29}))), "1"},
        {"rsno-before-rsn", beacon(rsno(0x29, {8}, 0xc0) + psk_rsn), "1"},
        {"rsno-no-rsn", beacon(rsno(0x29, {8}, 0xc0)), ""},
        // Near misses: another WFA type, a short vendor element, another OUI
        {"psk-wfa-0x28", beacon(psk_rsn + ie(221, bytes({0x50, 0x6f, 0x9a, 0x28, 1, 0}))), "123456"},
        {"psk-wfa-0x2c", beacon(psk_rsn + ie(221, bytes({0x50, 0x6f, 0x9a, 0x2c, 1, 0}))), "123456"},
        {"psk-wfa-short", beacon(psk_rsn + ie(221, bytes({0x50, 0x6f, 0x9a}))), "123456"},
        {"psk-other-oui", beacon(psk_rsn + ie(221, bytes({0x00, 0x50, 0xf2, 0x29, 1, 0}))), "123456"},
        // No beacon: only unassigned numbers
        {"probe-resp-only", bss_profile_flags(elements(ie(0, "x") + ie(48, rsn_akms({2}, 0x80))), false), ""},
        {"nothing", 0, ""},
    };

    for (const auto& c : cases) {
        for (auto alg : test_algs) {
            const auto f = client_removal_auth(alg, c.bss);
            client_removal_fault want = client_removal_fault::none;
            if (alg >= 10 && alg <= 0xfffe)
                want = client_removal_fault::unassigned_alg;
            else if (alg >= 1 && alg <= 6 && c.alerting.find(static_cast<char>('0' + alg)) != std::string_view::npos)
                want = alg == 1 ? client_removal_fault::shared_key : client_removal_fault::alg_not_offered;
            if (f != want)
                fprintf(stderr, "client_removal_auth(%u) to %s: %d, want %d\n", static_cast<unsigned int>(alg), c.name,
                        static_cast<int>(f), static_cast<int>(want));
            CHECK(f == want);
        }

        // Protected: an RSN network with a known, non-WEP group cipher
        const bool rsn_no_wep = c.alerting.find('1') != std::string_view::npos;
        CHECK((client_removal_protected(c.bss) == client_removal_fault::protected_auth) == rsn_no_wep);
    }

    // The BSS's profile, not a forged probe response after its beacon, decides
    const auto psk_bss = rsn_beacon(rsn_akms({2}, 0x80));
    const auto forged = elements(ie(0, "x") + ie(48, rsn_akms({8, 4, 14}, 0xc0)));
    CHECK(client_removal_auth(auth_alg_sae, next_bss_profile(psk_bss, forged, false, true, true)) ==
            client_removal_fault::alg_not_offered);
    CHECK(client_removal_auth(auth_alg_sae, next_bss_profile(psk_bss, forged, true, true, true)) ==
            client_removal_fault::none);

    // Compatibility mode: the override marks the AKMs unknown, so 2 and 3 are quiet and 1 alerts
    const auto compat_bss = beacon(compat);
    CHECK(compat_bss == (beaconed | rsn | akm_psk | mfpc | akm_unknown));
    CHECK(client_removal_auth(auth_alg_ft, compat_bss) == client_removal_fault::none);
    CHECK(client_removal_auth(auth_alg_sae, compat_bss) == client_removal_fault::none);
    CHECK(client_removal_auth(auth_alg_shared_key, compat_bss) == client_removal_fault::shared_key);
    CHECK(client_removal_protected(compat_bss) == client_removal_fault::protected_auth);
    // A probe response neither adds the override to a beaconed BSS nor takes it away; before a
    // beacon it sets it, and the next beacon replaces it
    const auto probe = [](const std::string& ies) { return elements(ie(0, "x") + ies); };
    CHECK(next_bss_profile(psk_bss, probe(compat), false, true, true) == psk_bss);
    CHECK(client_removal_auth(auth_alg_sae, next_bss_profile(psk_bss, probe(compat), false, true, true)) ==
            client_removal_fault::alg_not_offered);
    CHECK(next_bss_profile(compat_bss, probe(psk_rsn), false, true, true) == compat_bss);
    CHECK(next_bss_profile(0, probe(compat), false, true, true) == (rsn | akm_psk | mfpc | akm_unknown));
    CHECK(client_removal_auth(auth_alg_sae, next_bss_profile(0, probe(compat), false, true, true)) ==
            client_removal_fault::none);
    CHECK(client_removal_auth(auth_alg_sae, next_bss_profile(compat_bss, probe(psk_rsn), true, true, true)) ==
            client_removal_fault::alg_not_offered);
    // A cut beacon or one without a clean walk changes nothing
    CHECK(next_bss_profile(psk_bss, probe(compat), true, false, true) == psk_bss);
    CHECK(next_bss_profile(psk_bss, probe(compat), true, true, false) == psk_bss);

    // FT on an open network: the Mobility Domain element is beacon-only like the AKMs
    const auto open_bss = beacon("");
    const auto open_mde_bss = beacon(mde);
    CHECK(open_mde_bss == (beaconed | akm_ft));
    CHECK(bss_profile_flags(probe(mde), false) == akm_ft);
    CHECK(next_bss_profile(open_bss, probe(mde), false, true, true) == open_bss);
    CHECK(client_removal_auth(auth_alg_ft, next_bss_profile(open_bss, probe(mde), false, true, true)) ==
            client_removal_fault::alg_not_offered);
    CHECK(next_bss_profile(open_mde_bss, probe(""), false, true, true) == open_mde_bss);
    CHECK(client_removal_auth(auth_alg_ft, next_bss_profile(open_mde_bss, probe(""), true, true, true)) ==
            client_removal_fault::alg_not_offered);
    CHECK(next_bss_profile(0, probe(mde), false, true, true) == akm_ft);
    CHECK(client_removal_auth(auth_alg_ft, next_bss_profile(open_bss, probe(mde), true, true, true)) ==
            client_removal_fault::none);
    CHECK(client_removal_protected(open_mde_bss) == client_removal_fault::none);

    CHECK(auth_alg_name(auth_alg_fils_sk_pfs) == "FILS shared key with PFS");
    CHECK(auth_alg_name(auth_alg_8021x_auth_frames) == "802.1X over authentication frames");
    CHECK(auth_alg_name(auth_alg_eppke) == "EPPKE");
    CHECK(auth_alg_name(10) == "unassigned");
    CHECK(auth_alg_name(0x1234) == "unassigned");
}

static_assert(client_removal_auth(auth_alg_shared_key, bss_flag::beaconed | bss_flag::rsn) == client_removal_fault::shared_key);
static_assert(client_removal_auth(auth_alg_sae, 0) == client_removal_fault::none);
static_assert(client_removal_auth(auth_alg_8021x_auth_frames, 0) == client_removal_fault::none);
static_assert(client_removal_auth(auth_alg_eppke, bss_flag::beaconed | bss_flag::rsn) == client_removal_fault::none);
static_assert(client_removal_auth(0x000a, 0) == client_removal_fault::unassigned_alg);
static_assert(client_removal_protected(bss_flag::rsn) == client_removal_fault::none);

static void test_sae_nomfp() {
    using namespace bss_flag;

    const auto bss_of = [](const std::string& rsn_ie_body) {
        return bss_profile_flags(elements(ie(0, "x") + ie(48, rsn_ie_body)), true);
    };
    const uint16_t sae_only = bss_of(rsn_akms({8}, 0xc0));
    const uint16_t sae_only_mfpc = bss_of(rsn_akms({8}, 0x80));
    const uint16_t owe_only = bss_of(rsn_akms({18}, 0x80));
    const uint16_t psk_mfpr = bss_of(rsn_akms({2}, 0xc0));
    const uint16_t transition = bss_of(rsn_akms({2, 8}, 0x80));
    const uint16_t psk = bss_of(rsn_akms({2}, 0x80));
    const uint16_t open = bss_profile_flags(elements(ie(0, "x")), true);
    const uint16_t probed_sae = bss_profile_flags(elements(ie(0, "x") + ie(48, rsn_akms({8}, 0xc0))), false);

    // AKM lists by whether they select SAE alone, list SAE among several, or neither
    enum class shape { one_sae, several_sae, no_sae, owe };
    const struct {
        std::initializer_list<int> akms;
        shape s;
    } lists[] = {
        {{8}, shape::one_sae}, {{9}, shape::one_sae}, {{24}, shape::one_sae}, {{25}, shape::one_sae},
        {{2, 8}, shape::several_sae}, {{8, 24}, shape::several_sae}, {{2, 9}, shape::several_sae},
        {{8, 2, 1}, shape::several_sae},
        {{2}, shape::no_sae}, {{18}, shape::no_sae}, {{1, 4}, shape::no_sae},
        {{8, 18}, shape::owe}, {{18, 9}, shape::owe},
    };
    const struct {
        uint16_t bss;
        bool one_alerts;
    } bsss[] = {
        {sae_only, true}, {sae_only_mfpc, true}, {owe_only, true}, {psk_mfpr, true},
        {transition, false}, {psk, false}, {open, false}, {probed_sae, false}, {0, false},
    };

    for (const auto& l : lists) {
        for (int caps : {-1, 0, 0x80, 0xc0, 0x40, 0x3f}) {
            for (const auto& b : bsss) {
                const auto f = sae_assoc_without_mfpc(elements(ie(48, rsn_akms(l.akms, caps))), b.bss);
                // MFPC known and clear, SAE alone; several AKMs are MULTIAKMASSOC's
                const bool want = caps >= 0 && !(caps & 0x80) && l.s == shape::one_sae && b.one_alerts;
                CHECK(f == (want ? sae_nomfp_fault::one_akm : sae_nomfp_fault::none));
            }
        }
    }

    const auto sae0 = ie(48, rsn_akms({8}, 0));
    CHECK(sae_assoc_without_mfpc(elements(sae0), sae_only) == sae_nomfp_fault::one_akm);

    // A partial capability field, an AKM list the element can't hold, and an RSN element cut
    // at each byte (not whole, so not seen) say nothing
    CHECK(sae_assoc_without_mfpc(elements(ie(48, rsn_akms({8}) + bytes({0}))), sae_only) == sae_nomfp_fault::none);
    auto over = rsn_akms({8, 2}, 0);
    over[12] = 3;
    CHECK(sae_assoc_without_mfpc(elements(ie(48, over)), sae_only) == sae_nomfp_fault::none);
    for (size_t n = 0; n < sae0.size(); n++)
        CHECK(sae_assoc_without_mfpc(elements(sae0.substr(0, n)), sae_only) == sae_nomfp_fault::none);

    // A stray byte, a partial element or a cut after the whole RSN element doesn't hide it
    for (const auto& tail : {bytes({0xdd}), bytes({0x30}), bytes({0xff, 0x05}), bytes({0xdd, 0x04, 0, 0}),
            bytes({0xdd, 0x60}) + ie(127, bytes({4, 0, 8}))}) {
        CHECK(sae_assoc_without_mfpc(elements(sae0 + tail), sae_only) == sae_nomfp_fault::one_akm);
        CHECK(sae_assoc_without_mfpc(elements(ie(48, rsn_akms({2, 8}, 0)) + tail), sae_only) == sae_nomfp_fault::none);
    }

    // Only the first RSN element counts: a second one with SAE and MFPC clear is MTWIFIIELEN's
    CHECK(sae_assoc_without_mfpc(elements(ie(48, rsn_akms({2}, 0x80)) + sae0), sae_only) == sae_nomfp_fault::none);
    CHECK(sae_assoc_without_mfpc(elements(sae0 + ie(48, rsn_akms({2}, 0x80))), sae_only) == sae_nomfp_fault::one_akm);
    // No RSN element
    CHECK(sae_assoc_without_mfpc(elements(ie(0, "x")), sae_only) == sae_nomfp_fault::none);

    // Several AKMs with SAE or OWE, cut or not: MULTIAKMASSOC's alone
    for (const auto& l : {rsn_akms({8, 18}, 0), rsn_akms({2, 8}, 0), rsn_akms({8, 8}, 0)}) {
        const auto req = elements(ie(48, l));
        for (bool uncut : {true, false})
            CHECK(check_owe_assoc(req, uncut) == owe_assoc_fault::none);
        CHECK(sae_assoc_without_mfpc(req, sae_only) == sae_nomfp_fault::none);
        CHECK(check_multi_akm(req.rsn).severity == multi_akm_severity::high);
    }

    // A forged transition-mode probe response after an SAE-only beacon changes nothing
    const auto forged = elements(ie(0, "x") + ie(48, rsn_akms({2, 8}, 0x80)));
    CHECK(sae_assoc_without_mfpc(elements(sae0), next_bss_profile(sae_only, forged, false, true, true)) ==
            sae_nomfp_fault::one_akm);
    CHECK(bss_wpa3_only(sae_only) && bss_wpa3_only(psk_mfpr) && !bss_wpa3_only(transition) && !bss_wpa3_only(open));
}

static_assert(sae_assoc_without_mfpc(element_summary{}, bss_flag::beaconed | bss_flag::mfpr) == sae_nomfp_fault::none);
static_assert(check_multi_akm(rsn_summary{}).severity == multi_akm_severity::none);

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

// A measurement report body: category, action, dialog token, then a Measurement Report element
// with a basic report (token, mode, type, channel 52, start time, duration, map)
static std::string radar_element(int map = 0x08, int type = 0, int mode = 0, size_t extra = 0) {
    return ie(39, bytes({1, mode, type, 52}) + std::string(8, '\x11') + bytes({0x10, 0x00, map}) +
            std::string(extra, '\x22'));
}

static std::string radar_report(int category = 0, int action = 1) {
    return bytes({category, action, 7}) + radar_element();
}

static void test_radar_report() {
    auto frame = [](const std::string& body, bool uncut = true) {
        action_frame f = act(body, uncut);
        f.to_ap = true;
        f.a1_unicast = true;
        return f;
    };
    auto radar = [&](const std::string& body, bool uncut = true) {
        return check_action_frame(frame(body, uncut)).radar_report;
    };

    const auto report = radar_report();
    CHECK(report.size() == 20);
    auto r = check_action_frame(frame(report));
    CHECK(r.radar_report && r.len.fault == action_fault::none && !r.unprot_robust && !r.unprot_robust_len_fault);
    CHECK(check_radar_report(frame(report)));
    CHECK(measurement_report_radar(report));

    // Direction and addressing
    auto f = frame(report);
    f.to_ap = false;
    CHECK(!check_action_frame(f).radar_report);
    f = frame(report);
    f.a1_unicast = false;
    CHECK(!check_action_frame(f).radar_report);

    // The error-bit form is UNPROTROBUSTACTION's; other spectrum management actions and other
    // categories never count
    r = check_action_frame(frame(radar_report(0x80)));
    CHECK(!r.radar_report && r.unprot_robust);
    for (int a = 0; a < 256; a++)
        CHECK(radar(radar_report(0, a)) == (a == 1));
    for (int c = 1; c < 256; c++)
        CHECK(!radar(radar_report(c, 1)));

    // Every map value: only bit 3 counts; only basic reports (type 0) have the map there
    for (int m = 0; m < 256; m++) {
        const auto body = bytes({0, 1, 7}) + radar_element(m);
        CHECK(radar(body) == ((m & 0x08) != 0));
    }
    for (int t = 1; t < 256; t++)
        CHECK(!radar(bytes({0, 1, 7}) + radar_element(0xff, t)));

    // The report mode isn't read: a refused report carries no map, so its element is 3 bytes
    CHECK(radar(bytes({0, 1, 7}) + radar_element(0x08, 0, 0x04)));
    CHECK(!radar(bytes({0, 1, 7}) + ie(39, bytes({1, 0x04, 0}))));

    // An element one byte short of the map, followed by a byte with bit 3 set
    const auto short_element = bytes({0, 1, 7}) + ie(39, bytes({1, 0, 0, 52}) + std::string(10, '\x11')) +
        bytes({0x08, 0x08, 0x08});
    CHECK(!radar(short_element));

    // Longer elements, and a radar element after another element or a basic report without radar
    CHECK(radar(bytes({0, 1, 7}) + radar_element(0x08, 0, 0, 1)));
    CHECK(radar(bytes({0, 1, 7}) + radar_element(0x08, 0, 0, 200)));
    CHECK(radar(bytes({0, 1, 7}) + ie(221, "vendor") + radar_element()));
    CHECK(radar(bytes({0, 1, 7}) + radar_element(0x01) + radar_element(0x08)));
    CHECK(!radar(bytes({0, 1, 7}) + radar_element(0x01) + radar_element(0x02)));

    // A stray byte, a partial element or an overrunning one after the report doesn't hide it
    CHECK(radar(report + "\xdd"));
    CHECK(radar(report + bytes({0xdd, 0x04, 0x00})));
    CHECK(radar(report + bytes({0x27, 0xff})));

    // An element declaring more than the frame holds still counts when its map was captured
    auto overrun = report;
    overrun[4] = 40;
    CHECK(radar(overrun));
    CHECK(radar(overrun, false));

    // A frame cut anywhere before the map isn't one; from the map on it is, cut or not
    for (size_t n = 0; n <= report.size(); n++) {
        const auto part = report.substr(0, n);
        CHECK(radar(part, false) == (n == report.size()));
        CHECK(radar(part, true) == (n == report.size()));
    }

    // A radar element whose element header is where the dialog token should be isn't read
    CHECK(!radar(bytes({0, 1}) + radar_element()));
}

static_assert(measurement_report_radar(std::string_view("\x00\x01\x07\x27\x0f\x01\x00\x00\x34"
                "\x11\x11\x11\x11\x11\x11\x11\x11\x10\x00\x08", 20)));
static_assert(!measurement_report_radar(std::string_view("\x00\x01\x07\x27\x0f\x01\x00\x00\x34"
                "\x11\x11\x11\x11\x11\x11\x11\x11\x10\x00\x07", 20)));

static const std::string llc_eapol = bytes({0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8e});

static std::string snap(int ethertype, int oui_last = 0) {
    return bytes({0xaa, 0xaa, 0x03, 0x00, 0x00, oui_last, (ethertype >> 8) & 0xff, ethertype & 0xff});
}

// PoC 08's body: EAPOL-Start, then 20 zero bytes and 88 8e
static const std::string poc08_body = llc_eapol + bytes({1, 1, 0, 0}) + std::string(20, '\0') + bytes({0x88, 0x8e});

static data_frame four_addr(const std::string& body) {
    data_frame d;
    d.body = body;
    d.subtype = 8;
    d.to_ds = true;
    d.from_ds = true;
    d.a1_unicast = true;
    d.a3_is_a1 = true;
    d.a4_is_a2 = false;
    d.a4_individual = true;
    return d;
}

static data_frame to_ap(const std::string& body) {
    data_frame d;
    d.body = body;
    d.subtype = 0;
    d.to_ds = true;
    d.a1_unicast = true;
    return d;
}

static void test_snap_ethertype() {
    CHECK(snap_ethertype(snap(0x0806)) == uint16_t{0x0806});
    CHECK(snap_ethertype(snap(0x888e, 0xf8)) == uint16_t{0x888e});
    CHECK(snap_ethertype(llc_eapol) == ethertype_eapol);

    for (int o = 0; o < 256; o++)
        CHECK(snap_ethertype(snap(0x0800, o)).has_value() == (o == 0 || o == 0xf8));

    // Each LLC byte changed in turn
    for (size_t i = 0; i < 5; i++) {
        auto s = snap(0x0800);
        s[i] = static_cast<char>(s[i] ^ 0x01);
        CHECK(!snap_ethertype(s).has_value());
    }

    for (size_t n = 0; n <= 8; n++)
        CHECK(snap_ethertype(llc_eapol.substr(0, n)).has_value() == (n == 8));
    CHECK(snap_ethertype(llc_eapol + "\x01") == ethertype_eapol);
}

static void test_four_addr_eapol() {
    // PoC 08: QoS data, to-DS and from-DS, address 1 = 3 = BSSID, address 4 another client
    const auto poc = four_addr(poc08_body);
    CHECK(check_four_addr_eapol(poc));

    // Legitimate WDS, 4-address client and mesh EAPOL: the source is the transmitter
    auto d = poc;
    d.a4_is_a2 = true;
    CHECK(!check_four_addr_eapol(d));

    // A relay toward another destination (802.1X passthrough over a WDS bridge), a group
    // receiver, protected (02 --four-address), a later fragment
    d = poc;
    d.a3_is_a1 = false;
    CHECK(!check_four_addr_eapol(d));
    d = poc;
    d.a1_unicast = false;
    CHECK(!check_four_addr_eapol(d));
    d = poc;
    d.protected_frame = true;
    CHECK(!check_four_addr_eapol(d));
    d = poc;
    d.frag_number = 1;
    CHECK(!check_four_addr_eapol(d));

    // A zero or group source names no client to remove
    d = poc;
    d.a4_individual = false;
    CHECK(!check_four_addr_eapol(d));

    // Only 4-address frames
    for (int ds = 0; ds < 4; ds++) {
        d = poc;
        d.to_ds = ds & 1;
        d.from_ds = ds & 2;
        CHECK(check_four_addr_eapol(d) == (ds == 3));
    }

    // Every data subtype with a body; none of the null ones
    for (int st = 0; st < 16; st++) {
        d = poc;
        d.subtype = static_cast<uint8_t>(st);
        CHECK(check_four_addr_eapol(d) == ((st & 0x04) == 0));
    }

    // Other ethertypes; EAPOL in a bridge tunnel header; an EAPOL-Key frame with Key Ack
    const auto arp = snap(0x0806) + std::string(28, '\0');
    CHECK(!check_four_addr_eapol(four_addr(arp)));
    const auto preauth = snap(0x88c7) + bytes({1, 1, 0, 0});
    CHECK(!check_four_addr_eapol(four_addr(preauth)));
    const auto tunnel = snap(0x888e, 0xf8) + bytes({1, 1, 0, 0});
    CHECK(check_four_addr_eapol(four_addr(tunnel)));
    const auto m3 = eapol(0x13ca);
    CHECK(check_four_addr_eapol(four_addr(m3)));

    // Judged on the LLC/SNAP header alone: cut anywhere from the ethertype on, a stray byte, no
    // body after it
    for (size_t n = 0; n <= poc08_body.size(); n++) {
        const auto part = poc08_body.substr(0, n);
        CHECK(check_four_addr_eapol(four_addr(part)) == (n >= 8));
    }
    const auto tail = poc08_body + "\xdd";
    CHECK(check_four_addr_eapol(four_addr(tail)));
}

static void test_unprot_data() {
    constexpr uint16_t rsn_bss = bss_flag::beaconed | bss_flag::rsn;

    // PoC 04 / 01 --arp: ARP from a station to its AP, Protected clear
    const auto arp = snap(0x0806) + std::string(28, '\0');
    const auto d = to_ap(arp);
    CHECK(unprot_data_ethertype(d) == uint16_t{0x0806});
    CHECK(check_unprot_data(d, rsn_bss));

    // The BSS: a clean beacon with RSN, whatever else it says; not an open network, not a
    // profile from probe responses alone
    CHECK(check_unprot_data(d, rsn_bss | bss_flag::akm_sae | bss_flag::mfpr));
    CHECK(check_unprot_data(d, rsn_bss | bss_flag::akm_unread));
    CHECK(check_unprot_data(d, rsn_bss | bss_flag::group_wep));
    CHECK(!check_unprot_data(d, bss_flag::beaconed));
    CHECK(!check_unprot_data(d, bss_flag::beaconed | bss_flag::wps | bss_flag::akm_ft));
    CHECK(!check_unprot_data(d, bss_flag::rsn));
    CHECK(!check_unprot_data(d, 0));
    CHECK(check_unprot_data(d, merge_bss_profile(rsn_bss, bss_flag::beaconed, false)));

    // What stations send unencrypted to an RSN network
    for (int et : {0x888e, 0x88c7, 0x890d}) {
        const auto body = snap(et) + bytes({1, 0, 0, 0});
        CHECK(!unprot_data_ethertype(to_ap(body)).has_value());
        CHECK(!check_unprot_data(to_ap(body), rsn_bss));
    }
    for (int et : {0x0800, 0x86dd, 0x88b4, 0x888f, 0x88c8, 0x890c, 0x890e, 0x0000, 0xffff}) {
        const auto body = snap(et);
        CHECK(unprot_data_ethertype(to_ap(body)) == static_cast<uint16_t>(et));
    }

    // Only unprotected to-DS frames from a station, with a body starting with LLC/SNAP
    auto e = d;
    e.protected_frame = true;
    CHECK(!unprot_data_ethertype(e).has_value());
    for (int ds = 0; ds < 4; ds++) {
        e = d;
        e.to_ds = ds & 1;
        e.from_ds = ds & 2;
        CHECK(unprot_data_ethertype(e).has_value() == (ds == 1));
    }
    e = d;
    e.a2_is_a1 = true;
    CHECK(!unprot_data_ethertype(e).has_value());
    e = d;
    e.a1_unicast = false;
    CHECK(!unprot_data_ethertype(e).has_value());
    e = d;
    e.frag_number = 3;
    CHECK(!unprot_data_ethertype(e).has_value());
    for (int st = 0; st < 16; st++) {
        e = d;
        e.subtype = static_cast<uint8_t>(st);
        CHECK(unprot_data_ethertype(e).has_value() == ((st & 0x04) == 0));
    }
    const std::string raw = "not an llc header";
    CHECK(!unprot_data_ethertype(to_ap(raw)).has_value());

    // Cut at each byte, and a stray byte after the header
    for (size_t n = 0; n <= arp.size(); n++) {
        const auto part = arp.substr(0, n);
        CHECK(unprot_data_ethertype(to_ap(part)).has_value() == (n >= 8));
    }
    const auto tail = snap(0x0806) + "\xdd";
    CHECK(check_unprot_data(to_ap(tail), rsn_bss));

    // The 4-address check doesn't take to-DS frames, and this one doesn't take 4-address ones
    CHECK(!check_four_addr_eapol(to_ap(llc_eapol)));
    CHECK(!unprot_data_ethertype(four_addr(arp)).has_value());
}

static_assert(snap_ethertype(std::string_view("\xaa\xaa\x03\x00\x00\x00\x88\x8e", 8)) == ethertype_eapol);
static_assert([] {
    data_frame d;
    d.body = std::string_view("\xaa\xaa\x03\x00\x00\x00\x88\x8e", 8);
    d.subtype = 8;
    d.to_ds = d.from_ds = d.a1_unicast = d.a3_is_a1 = d.a4_individual = true;
    if (!check_four_addr_eapol(d) || unprot_data_ethertype(d).has_value())
        return false;
    d.a4_individual = false;
    return !check_four_addr_eapol(d);
}());
static_assert(!unprot_data_bss(bss_flag::rsn) && unprot_data_bss(bss_flag::beaconed | bss_flag::rsn));

// An RSN element body (version 1, group and one pairwise CCMP) with the given AKM suites as
// written, then capabilities when caps >= 0
static std::string rsn_suites(std::initializer_list<std::string> akms, int caps = -1) {
    std::string r = le16(1) + bytes({0, 0x0f, 0xac, 4}) + le16(1) + bytes({0, 0x0f, 0xac, 4});
    r += le16(static_cast<unsigned int>(akms.size()));
    for (const auto& a : akms)
        r += a;
    if (caps >= 0)
        r += le16(static_cast<unsigned int>(caps));
    return r;
}

static std::string ieee_akm(int type) {
    return bytes({0, 0x0f, 0xac, type});
}

static const std::string dpp_akm = bytes({0x50, 0x6f, 0x9a, 2});

// PoC 10's RSN elements: {PSK, DPP} and {PSK, OWE}, capabilities 0 or 0x0080
static const std::string poc_dpp = rsn_suites({ieee_akm(2), dpp_akm}, 0);
static const std::string poc_dpp_pmf = rsn_suites({ieee_akm(2), dpp_akm}, 0x80);
static const std::string poc_owe = rsn_suites({ieee_akm(2), ieee_akm(18)}, 0);
static const std::string poc_owe_mfpc = rsn_suites({ieee_akm(2), ieee_akm(18)}, 0x80);

static bool multi_is(const std::string& rsn, multi_akm_severity sev, bool dpp = false, bool owe = false,
        bool sae_nomfpc = false) {
    const auto c = check_multi_akm(summarize_rsn(rsn));
    return c.severity == sev && c.dpp == dpp && c.owe == owe && c.sae_nomfpc == sae_nomfpc;
}

static void test_multi_akm() {
    using enum multi_akm_severity;

    // The published element bytes
    CHECK(poc_dpp == std::string("\x01\x00\x00\x0f\xac\x04\x01\x00\x00\x0f\xac\x04\x02\x00\x00\x0f\xac\x02"
                "\x50\x6f\x9a\x02\x00\x00", 24));
    CHECK(multi_is(poc_dpp, high, true));
    CHECK(multi_is(poc_dpp_pmf, high, true));
    CHECK(multi_is(poc_owe, high, false, true));
    CHECK(multi_is(poc_owe_mfpc, high, false, true));

    // The SAEnguine primer {PSK, SAE} with capabilities 0, or none (all clear), and FT over SAE
    CHECK(multi_is(rsn_akms({2, 8}, 0), high, false, false, true));
    CHECK(multi_is(rsn_akms({2, 8}), high, false, false, true));
    CHECK(multi_is(rsn_akms({2, 9}, 0x40), high, false, false, true));
    CHECK(multi_is(rsn_akms({24, 2}, 0), high, false, false, true));
    // With MFPC, and other lists: low
    CHECK(multi_is(rsn_akms({2, 8}, 0x80), low));
    CHECK(multi_is(rsn_akms({24, 25}, 0xc0), low));
    CHECK(multi_is(rsn_akms({2, 6}, 0), low));
    CHECK(multi_is(rsn_akms({1, 3, 5}, 0), low));
    CHECK(multi_is(rsn_akms({2, 2}, 0), low));
    CHECK(multi_is(rsn_suites({ieee_akm(2), bytes({0x00, 0x40, 0x96, 0})}, 0), low));
    // Several reasons at once
    CHECK(multi_is(rsn_suites({dpp_akm, ieee_akm(18), ieee_akm(8)}, 0), high, true, true, true));

    // One AKM of each class, and none
    for (int t : {1, 2, 4, 6, 8, 9, 18, 24, 25, 0, 200})
        for (int caps : {-1, 0, 0x80, 0xc0})
            CHECK(multi_is(rsn_akms({t}, caps), none));
    CHECK(multi_is(rsn_suites({dpp_akm}, 0), none));
    CHECK(multi_is(rsn_suites({}, 0), none));

    // Cut at every byte: quiet until the AKM list is whole, then judged on what was read
    const size_t list_end = poc_dpp.size() - 2;
    for (size_t n = 0; n <= poc_dpp.size(); n++)
        CHECK(multi_is(poc_dpp.substr(0, n), n >= list_end ? high : none, n >= list_end));
    const auto primer = rsn_akms({2, 8}, 0x80);
    for (size_t n = 0; n <= primer.size(); n++) {
        // Without the capabilities the primer's MFPC isn't there
        const auto want = n < primer.size() - 2 ? none : n < primer.size() ? high : low;
        CHECK(multi_is(primer.substr(0, n), want, false, false, want == high));
    }

    // A stray trailing byte, PMKIDs and a group management cipher after the capabilities
    CHECK(multi_is(poc_dpp + bytes({0x00}), high, true));
    CHECK(multi_is(poc_dpp + le16(1) + std::string(16, 'p') + bytes({0, 0x0f, 0xac, 6}), high, true));

    // AKM counts the element can't hold: not read
    auto over = poc_dpp;
    over[12] = 3;
    CHECK(multi_is(over, none));
    over[12] = static_cast<char>(0xff);
    over[13] = static_cast<char>(0xff);
    CHECK(multi_is(over, none));

    // Through the element walk, with a stray byte after it, and only the first RSN element
    CHECK(check_multi_akm(elements(ie(48, poc_dpp) + bytes({0xdd})).rsn).severity == high);
    CHECK(check_multi_akm(elements(ie(48, rsn_akms({2}, 0)) + ie(48, poc_dpp)).rsn).severity == none);
    CHECK(check_multi_akm(elements(ie(48, poc_owe) + ie(255, owe(19, 32))).rsn).owe);
}

static void test_akm_suites_text() {
    CHECK(akm_suites_text(summarize_rsn(poc_dpp)) == "00-0F-AC:2, 50-6F-9A:2");
    CHECK(akm_suites_text(summarize_rsn(poc_owe)) == "00-0F-AC:2, 00-0F-AC:18");
    CHECK(akm_suites_text(summarize_rsn(rsn_akms({1, 2, 3, 4, 5, 6}, 0))) ==
            "00-0F-AC:1, 00-0F-AC:2, 00-0F-AC:3, 00-0F-AC:4 and 2 more");
    CHECK(akm_suites_text(summarize_rsn(rsn_suites({bytes({0xff, 0xfe, 0xab, 0xff})}, 0))) == "FF-FE-AB:255");
    // Not read: nothing, even with a count set
    auto over = poc_dpp;
    over[12] = 3;
    CHECK(akm_suites_text(summarize_rsn(over)).empty());
    CHECK(akm_suites_text(summarize_rsn(rsn_suites({}, 0))).empty());
    CHECK(!summarize_rsn(over).psk);

    // The longest list text
    std::string many;
    for (int i = 0; i < 60; i++)
        many += bytes({0xff, 0xff, 0xff, 0xff});
    auto r = summarize_rsn(le16(1) + bytes({0, 0x0f, 0xac, 4}) + le16(0) + le16(60) + many);
    CHECK(r.akms_read && r.akm_count == 60);
    CHECK(akm_suites_text(r) == "FF-FF-FF:255, FF-FF-FF:255, FF-FF-FF:255, FF-FF-FF:255 and 56 more");

    CHECK(summarize_rsn(poc_dpp).psk);
    CHECK(!summarize_rsn(rsn_akms({8, 18}, 0)).psk);
    // Anywhere in the list, past the four kept for the text
    CHECK(summarize_rsn(rsn_akms({1, 3, 5, 6, 2}, 0)).psk);
    CHECK(summarize_rsn(rsn_akms({8, 18, 1, 4, 3, 5, 2}, 0)).psk);
    CHECK(summarize_rsn(rsn_akms({1, 3, 5, 2, 6}, 0)).psk);
    // FT-PSK and PSK-SHA256 aren't PSK, nor is 00-0F-AC:2 under another OUI
    CHECK(!summarize_rsn(rsn_akms({4, 6}, 0)).psk);
    CHECK(!summarize_rsn(rsn_suites({bytes({0x00, 0x50, 0xf2, 2}), dpp_akm}, 0)).psk);
}

// DPP classes as akm_flag::other with no auth bit, so profiles don't change with the dpp bit
static void test_dpp_profile() {
    using namespace bss_flag;

    CHECK(classify_akm_suite(dpp_akm).akm == akm_flag::other && classify_akm_suite(dpp_akm).auth == 0);
    const auto dpp_only = elements(ie(0, "x") + ie(48, rsn_suites({dpp_akm}, 0x80)));
    const auto psk_dpp = elements(ie(0, "x") + ie(48, rsn_suites({ieee_akm(2), dpp_akm}, 0x80)));
    CHECK(dpp_only.rsn.dpp && psk_dpp.rsn.dpp && !elements(ie(48, rsn_akms({2}, 0))).rsn.dpp);
    CHECK(bss_profile_flags(dpp_only, true) == (beaconed | rsn | akm_other | mfpc));
    CHECK(bss_profile_flags(psk_dpp, true) == (beaconed | rsn | akm_psk | akm_other | mfpc));
    CHECK(bss_profile_flags(psk_dpp, false) == (rsn | akm_psk | akm_other | mfpc));
}

// An EAPOL-Key frame after the 802.11 header with a MIC of mic_len bytes; body_len overrides
// the EAPOL body length when >= 0
static std::string m2(unsigned int key_info, size_t mic_len, const std::string& key_data, int desc = 2,
        int body_len = -1, int key_data_len = -1) {
    std::string b = bytes({desc, static_cast<int>((key_info >> 8) & 0xff), static_cast<int>(key_info & 0xff)});
    b += bytes({0, 16});
    b += std::string(8, '\0');
    b += std::string(32, 'n');
    b += std::string(16, '\0');
    b += std::string(8, '\0');
    b += std::string(8, '\0');
    b += std::string(mic_len, 'm');
    const unsigned int kdl = key_data_len >= 0 ? static_cast<unsigned int>(key_data_len) :
        static_cast<unsigned int>(key_data.size());
    b += bytes({static_cast<int>(kdl >> 8), static_cast<int>(kdl & 0xff)});
    b += key_data;
    const unsigned int bl = body_len >= 0 ? static_cast<unsigned int>(body_len) : static_cast<unsigned int>(b.size());
    return bytes({0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8e, 2, 3, static_cast<int>(bl >> 8),
            static_cast<int>(bl & 0xff)}) + b;
}

// Fit n of the payload's key data readings is want, inside the payload
static bool key_data_fit(const eapol_m2& m, const std::string& payload, size_t n, std::string_view want) {
    if (n >= m.fits)
        return false;
    const auto k = m.key_data[n];
    return k == want && k.data() >= payload.data() && k.data() + k.size() <= payload.data() + payload.size();
}

// One MIC size fits, with this key data
static bool key_data_is(const std::string& payload, std::string_view want) {
    const auto m = eapol_key_data(payload);
    return m.has_value() && m->fits == 1 && key_data_fit(*m, payload, 0, want);
}

// Vendor elements of total bytes (at least 2) as key data padding
static std::string vendor_pad(size_t total) {
    std::string out;
    while (total > 0) {
        const size_t take = std::min<size_t>(total, 257);
        // Don't leave a single byte
        const size_t n = total - take == 1 ? take - 2 : take;
        out += ie(221, std::string(n - 2, 'v'));
        total -= n;
    }
    return out;
}

static multi_akm_severity m2_severity(const std::string& payload) {
    const auto m = eapol_key_data(payload);
    return m.has_value() ? check_m2_multi_akm(*m).check.severity : multi_akm_severity::none;
}

static void test_eapol_key_data() {
    const auto kd = ie(48, poc_dpp);

    // Message 2 with each MIC size, the PoC's key info (version 0), and an empty key data
    for (size_t mic : {16, 24, 32}) {
        CHECK(key_data_is(m2(0x010a, mic, kd), kd));
        CHECK(key_data_is(m2(0x0108, mic, kd), kd));
        CHECK(key_data_is(m2(0x010a, mic, ""), ""));
        // Bytes after the EAPOL body are padding
        CHECK(key_data_is(m2(0x010a, mic, kd) + bytes({0, 0, 0}), kd));
    }

    // Messages 1 and 3, and message 2 with Ack, Request or Encrypted Key Data set or MIC clear
    for (unsigned int ki : {0x008au, 0x13cau, 0x018au, 0x090au, 0x110au, 0x000au, 0x0b0au})
        CHECK(!eapol_key_data(m2(ki, 16, kd)).has_value());
    // Error, the reserved bits, Secure and Install don't matter here: an AP may tell message 2
    // by its state
    for (unsigned int ki : {0x050au, 0x013au, 0x030au, 0x0308u, 0x014au, 0x034au})
        CHECK(key_data_is(m2(ki, 16, kd), kd));
    CHECK(m2_severity(m2(0x0308, 16, kd)) == multi_akm_severity::high);
    // A normal message 4: Secure set, no key data
    const auto m4 = m2(0x030a, 16, "");
    CHECK(key_data_is(m4, ""));
    CHECK(m2_severity(m4) == multi_akm_severity::none);

    // WPA and unknown descriptors
    for (int desc : {254, 1, 0, 3})
        CHECK(!eapol_key_data(m2(0x010a, 16, kd, desc)).has_value());

    // Not EAPOL-Key, not 802.1X
    auto p = m2(0x010a, 16, kd);
    p[9] = 0;
    CHECK(!eapol_key_data(p).has_value());
    p = m2(0x010a, 16, kd);
    p[7] = static_cast<char>(0xc7);
    CHECK(!eapol_key_data(p).has_value());

    // Key data length past the body, short of it, and a body length past the capture or short
    // of the fields
    CHECK(!eapol_key_data(m2(0x010a, 16, kd, 2, -1, static_cast<int>(kd.size()) + 1)).has_value());
    CHECK(!eapol_key_data(m2(0x010a, 16, kd, 2, -1, static_cast<int>(kd.size()) - 1)).has_value());
    CHECK(!eapol_key_data(m2(0x010a, 16, kd, 2, -1, 0xffff)).has_value());
    const size_t whole = 77 + 16 + 2 + kd.size();
    CHECK(!eapol_key_data(m2(0x010a, 16, kd, 2, static_cast<int>(whole) + 1)).has_value());
    CHECK(!eapol_key_data(m2(0x010a, 16, kd, 2, 0xffff)).has_value());
    for (int bl : {0, 1, 3, 77, 92, 94})
        CHECK(!eapol_key_data(m2(0x010a, 16, kd, 2, bl)).has_value());

    // Cut at every byte: nothing until the whole body is captured
    const auto full = m2(0x010a, 16, kd);
    for (size_t n = 0; n < full.size(); n++)
        CHECK(!eapol_key_data(full.substr(0, n)).has_value());
    CHECK(key_data_is(full, kd));

    // No size fits, and two sizes fit: a 115-byte body reads key data lengths of 20 after a
    // 16-byte MIC and 12 after a 24-byte one
    std::string two(115 - 77 - 16, 'k');
    two[0] = 0;
    two[1] = 20;
    two[8] = 0;
    two[9] = 12;
    const auto both = m2(0x010a, 16, two.substr(2), 2, -1, 20);
    CHECK(both.size() == 12 + 115);
    const auto both_m = eapol_key_data(both);
    CHECK(both_m.has_value() && both_m->fits == 2);
    if (both_m.has_value()) {
        CHECK(key_data_fit(*both_m, both, 0, std::string_view(both).substr(12 + 95)));
        CHECK(key_data_fit(*both_m, both, 1, std::string_view(both).substr(12 + 103)));
        CHECK(both_m->key_data[2].empty());
    }
    // Only the 24-byte reading
    auto one = both;
    one[12 + 93] = 0;
    one[12 + 94] = 7;
    CHECK(key_data_is(one, one.substr(12 + 103)));
    auto neither = one;
    neither[12 + 102] = 13;
    CHECK(!eapol_key_data(neither).has_value());

    // The whole chain: the copy's RSN element lists several AKMs.  The views point into the
    // payload, which outlives them
    const auto poc_m2 = m2(0x0108, 16, kd + ie(221, bytes({0x00, 0x0f, 0xac, 1})));
    const auto kdata = eapol_key_data(poc_m2);
    CHECK(kdata.has_value() && kdata->key_info == 0x0108);
    if (kdata.has_value()) {
        const auto r = check_m2_multi_akm(*kdata);
        CHECK(r.check.severity == multi_akm_severity::high && r.check.dpp && r.rsn_elements == 1);
        CHECK(r.rsn.akm_count == 2 && r.rsn.psk);
    }
    // A normal client's single AKM
    const auto normal_m2 = m2(0x010a, 16, ie(48, rsn_akms({2}, 0)));
    CHECK(m2_severity(normal_m2) == multi_akm_severity::none);
    CHECK(m2_severity(m2(0x010a, 16, ie(48, rsn_akms({2, 6}, 0)))) == multi_akm_severity::low);

    // Two MIC sizes fit, by a vendor element whose bytes 6-7 read as a 24-byte MIC's key data
    // length (the audit's probe): the 16-byte reading still holds the list
    const size_t vend_kd = 8 + kd.size();
    const auto vend = bytes({0xdd, 0x06, 0x00, 0x11, 0x22, 0x01, static_cast<int>(kd.size() >> 8),
            static_cast<int>(kd.size() & 0xff)});
    const auto vend_m2 = m2(0x0108, 16, vend + kd);
    const auto vend_m = eapol_key_data(vend_m2);
    CHECK(vend_kd == vend.size() + kd.size() && vend_m.has_value() && vend_m->fits == 2);
    CHECK(m2_severity(vend_m2) == multi_akm_severity::high);

    // The RSN element's AKM count 02 00 read as a 32-byte MIC's key data length of 512, with
    // the key data padded to fit it
    const size_t pad_to = 32 - 16 + 512;
    const auto count_m2 = m2(0x0108, 16, kd + vendor_pad(pad_to - kd.size()));
    const auto count_m = eapol_key_data(count_m2);
    CHECK(count_m.has_value() && count_m->fits == 2);
    if (count_m.has_value())
        CHECK(key_data_fit(*count_m, count_m2, 1, std::string_view(count_m2).substr(12 + 77 + 32 + 2)));
    CHECK(m2_severity(count_m2) == multi_akm_severity::high);
    // A 32-byte MIC
    CHECK(m2_severity(m2(0x0108, 32, kd)) == multi_akm_severity::high);

    // Several RSN elements: each is judged, the worst reported with the count
    const auto one_psk = ie(48, rsn_akms({2}, 0));
    const std::array<std::pair<std::string, int>, 3> several{{
        {one_psk + kd, 2}, {kd + one_psk, 2}, {one_psk + ie(221, "v") + kd + one_psk, 3}}};
    for (const auto& [k2, count] : several) {
        const auto p2 = m2(0x010a, 16, k2);
        const auto m = eapol_key_data(p2);
        CHECK(m.has_value());
        if (!m.has_value())
            continue;
        const auto r = check_m2_multi_akm(*m);
        CHECK(r.check.severity == multi_akm_severity::high && r.rsn.dpp && r.rsn_elements == count);
    }
    // Low then high, high then low
    const auto low_rsn = ie(48, rsn_akms({2, 6}, 0));
    for (const auto& k2 : {low_rsn + kd, kd + low_rsn}) {
        const auto p2 = m2(0x010a, 16, k2);
        const auto m = eapol_key_data(p2);
        CHECK(m.has_value() && check_m2_multi_akm(*m).check.severity == multi_akm_severity::high &&
                check_m2_multi_akm(*m).rsn_elements == 2);
    }
    // A cut element ends the walk; the whole elements before it still count
    const auto cut_m2 = m2(0x010a, 16, kd + bytes({48, 30, 1, 0}));
    CHECK(m2_severity(cut_m2) == multi_akm_severity::high);
    CHECK(m2_severity(m2(0x010a, 16, one_psk + bytes({48, 30, 1, 0}))) == multi_akm_severity::none);
}

static void test_minute_slot() {
    std::atomic<uint64_t> last{0};
    CHECK(claim_minute_slot(last, 5));
    CHECK(!claim_minute_slot(last, 5));
    CHECK(claim_minute_slot(last, 6));
    CHECK(!claim_minute_slot(last, 6));
    CHECK(claim_minute_slot(last, 7) && last.load() == 7);
}

static void test_pmkid_count() {
    // Absent: ending after the capabilities, the AKM list, or a partial count
    CHECK(!summarize_rsn(rsn_akms({8}, 0xc0)).pmkid_count.has_value());
    CHECK(!summarize_rsn(rsn_akms({8})).pmkid_count.has_value());
    CHECK(!summarize_rsn(rsn_akms({8}, 0xc0) + bytes({1})).pmkid_count.has_value());
    CHECK(!summarize_rsn(rsn_akms({8}) + bytes({0xc0})).pmkid_count.has_value());

    CHECK(summarize_rsn(rsn_akms({8}, 0xc0, 0)).pmkid_count == 0);
    CHECK(summarize_rsn(rsn_akms({8}, 0xc0, 1)).pmkid_count == 1);
    CHECK(summarize_rsn(rsn_akms({8}, 0xc0, 2)).pmkid_count == 2);
    // A count the element can't hold, and a cut list: read, so the request names a PMKID
    CHECK(summarize_rsn(rsn_akms({8}, 0xc0) + le16(0xffff)).pmkid_count == 0xffff);
    const auto two = rsn_akms({8}, 0xc0, 2);
    CHECK(summarize_rsn(two.substr(0, two.size() - 1)).pmkid_count == 2);
    // A count of 0 and a group management cipher
    CHECK(summarize_rsn(rsn_akms({8}, 0xc0, 0) + bytes({0, 0x0f, 0xac, 6})).pmkid_count == 0);
    // The capabilities field cut: neither is read
    const auto cut = summarize_rsn(rsn_akms({8}, 0xc0, 0).substr(0, rsn_akms({8}).size() + 1));
    CHECK(!cut.capabilities.has_value() && !cut.pmkid_count.has_value());
}

static void test_packet_time() {
    constexpr int64_t wall = 1'800'000'000;
    CHECK(ids_packet_time_us(wall, 5, wall) == static_cast<uint64_t>(wall) * us_per_s + 5);
    CHECK(ids_packet_time_us(1, 0, wall) == us_per_s);
    CHECK(ids_packet_time_us(wall + ids_future_skew_s, 999'999, wall).has_value());
    CHECK(!ids_packet_time_us(wall + ids_future_skew_s + 1, 0, wall).has_value());
    CHECK(!ids_packet_time_us(0, 0, wall).has_value());
    CHECK(!ids_packet_time_us(-1, 0, wall).has_value());
    CHECK(!ids_packet_time_us(-(INT64_C(1) << 31), 0, wall).has_value());
    CHECK(!ids_packet_time_us(wall, -1, wall).has_value());
    CHECK(!ids_packet_time_us(wall, 1'000'000, wall).has_value());
    CHECK(!ids_packet_time_us(INT64_MAX - ids_future_skew_s, 0, wall).has_value());
    CHECK(!ids_packet_time_us(INT64_MAX, 0, INT64_MAX).has_value());
    CHECK(ids_packet_time_us(5, 0, INT64_MAX) == 5 * us_per_s);
    CHECK(!ids_packet_time_us(5, 0, INT64_MIN).has_value());
}

static void test_sae_open_login() {
    constexpr uint64_t s = us_per_s;
    constexpr uint64_t t_o = 1'800'000'000 * s;

    const auto opened = [&](uint64_t t) {
        sae_login_times x;
        note_open_auth(x, t);
        return x;
    };

    // The window edges: 0, 3 s, 3 s + 1 us; a request before the open authentication
    auto x = opened(t_o);
    CHECK(sae_open_login(x, t_o).fire && sae_open_login(x, t_o).delay_us == 0);
    CHECK(sae_open_login(x, t_o + 3 * s).fire && sae_open_login(x, t_o + 3 * s).delay_us == 3 * s);
    CHECK(!sae_open_login(x, t_o + 3 * s + 1).fire);
    CHECK(!sae_open_login(x, t_o - 1).fire);
    CHECK(!sae_open_login(sae_login_times{}, t_o).fire);
    CHECK(!sae_open_login(x, t_o).sae_before_us.has_value());

    // SAE authentication inside the window, at each edge, either way (the AP's frames count the
    // same), and in any order
    for (const uint64_t sae : {t_o, t_o + 1, t_o + 2 * s, t_o + 3 * s}) {
        x = opened(t_o);
        note_sae_auth(x, sae);
        CHECK(!sae_open_login(x, t_o + 3 * s).fire);

        sae_login_times y;
        note_sae_auth(y, sae);
        note_open_auth(y, t_o);
        CHECK(!sae_open_login(y, t_o + 3 * s).fire);
    }

    // An SAE frame in the window processed before a later one past the request still counts
    x = opened(t_o);
    note_sae_auth(x, t_o + s);
    note_sae_auth(x, t_o + 10 * s);
    CHECK(x.sae.since_open_us == t_o + s);
    CHECK(!sae_open_login(x, t_o + 2 * s).fire);
    // and in the other order
    x = opened(t_o);
    note_sae_auth(x, t_o + 10 * s);
    note_sae_auth(x, t_o + s);
    CHECK(!sae_open_login(x, t_o + 2 * s).fire);

    // SAE before the open authentication (the victim's own login): fires, naming it within 60 s
    x = sae_login_times{};
    note_sae_auth(x, t_o - 20 * s);
    note_open_auth(x, t_o);
    auto c = sae_open_login(x, t_o + s);
    CHECK(c.fire && c.sae_before_us == 20 * s && c.delay_us == s);
    x = sae_login_times{};
    note_sae_auth(x, t_o - 90 * s);
    note_open_auth(x, t_o);
    c = sae_open_login(x, t_o + s);
    CHECK(c.fire && c.sae_before_us == 90 * s && *c.sae_before_us > sae_login_prior_us);
    // SAE only after the request
    x = opened(t_o);
    note_sae_auth(x, t_o + 5 * s);
    CHECK(sae_open_login(x, t_o + s).fire);

    // A newer open authentication restarts the earliest SAE time; an older one changes nothing
    x = opened(t_o);
    note_sae_auth(x, t_o + s);
    note_open_auth(x, t_o + 10 * s);
    CHECK(x.sae.since_open_us == 0);
    CHECK(sae_open_login(x, t_o + 11 * s).fire);
    note_open_auth(x, t_o);
    CHECK(x.open_auth_us == t_o + 10 * s && sae_open_login(x, t_o + 11 * s).fire);
    // A newer open authentication processed after a later SAE frame keeps that frame
    x = opened(t_o);
    note_sae_auth(x, t_o + 11 * s);
    note_open_auth(x, t_o + 10 * s);
    CHECK(x.sae.since_open_us == t_o + 11 * s);
    CHECK(!sae_open_login(x, t_o + 12 * s).fire);

    // open(10) SAE(16) SAE(20) open(15) req(17): the SAE frame at 16 is in the later window, and
    // stays counted though the latest is at 20; every order agrees
    {
        const uint64_t o1 = t_o + 10 * s, a1 = t_o + 16 * s, a2 = t_o + 20 * s, o2 = t_o + 15 * s;
        const std::array<std::pair<bool, uint64_t>, 4> ev{{{true, o1}, {false, a1}, {false, a2}, {true, o2}}};
        std::array<size_t, 4> order{0, 1, 2, 3};
        do {
            sae_login_times y;
            for (const auto i : order) {
                if (ev[i].first)
                    note_open_auth(y, ev[i].second);
                else
                    note_sae_auth(y, ev[i].second);
            }
            CHECK(y.open_auth_us == o2 && y.sae.since_open_us == a1);
            CHECK(!sae_open_login(y, t_o + 17 * s).fire);
        } while (std::next_permutation(order.begin(), order.end()));
    }
    // The same for a PMKID request
    {
        sae_login_times y;
        note_open_auth(y, t_o + 10 * s);
        note_pmkid_assoc(y, t_o + 16 * s);
        note_pmkid_assoc(y, t_o + 20 * s);
        note_open_auth(y, t_o + 15 * s);
        CHECK(y.pmkid.since_open_us == t_o + 16 * s);
        CHECK(!sae_open_login(y, t_o + 17 * s).fire);
    }

    // Once per open authentication: a retry of the request doesn't fire again, a new open
    // authentication does
    x = opened(t_o);
    CHECK(sae_open_login(x, t_o + s).fire);
    note_login_alerted(x);
    CHECK(!sae_open_login(x, t_o + s).fire && !sae_open_login(x, t_o + 2 * s).fire);
    note_open_auth(x, t_o + 5 * s);
    CHECK(sae_open_login(x, t_o + 6 * s).fire);

    // A request naming a PMKID in the window (the PMKSA cache fallback with its SAE frames
    // missed), at each edge; before the window it doesn't count
    for (const uint64_t p : {t_o, t_o + s, t_o + 2 * s}) {
        x = opened(t_o);
        note_pmkid_assoc(x, p);
        CHECK(!sae_open_login(x, t_o + 2 * s).fire);
    }
    x = opened(t_o);
    note_pmkid_assoc(x, t_o - 1);
    CHECK(sae_open_login(x, t_o + s).fire);
    note_pmkid_assoc(x, t_o - 2);
    CHECK(x.pmkid.latest_us == t_o - 1);

    // A future-dated time is never stored (ids_packet_time_us); a late open authentication
    // after the request leaves it quiet
    x = opened(t_o + 5 * s);
    CHECK(!sae_open_login(x, t_o + s).fire);

    // Authentication frames: open sequence 1 to the BSSID only; SAE from the client in any
    // sequence and status; from the AP only a successful confirm; no other algorithm
    CHECK(classify_sae_login_auth(auth_alg_open, 1, 0, true, false) == sae_login_auth::open);
    CHECK(classify_sae_login_auth(auth_alg_open, 2, 0, true, false) == sae_login_auth::none);
    CHECK(classify_sae_login_auth(auth_alg_open, 2, 0, false, true) == sae_login_auth::none);
    CHECK(classify_sae_login_auth(auth_alg_open, 1, 0, false, false) == sae_login_auth::none);
    CHECK(classify_sae_login_auth(auth_alg_sae, 1, 0, true, false) == sae_login_auth::sae);
    CHECK(classify_sae_login_auth(auth_alg_sae, 2, 0, true, false) == sae_login_auth::sae);
    CHECK(classify_sae_login_auth(auth_alg_sae, 1, 77, true, false) == sae_login_auth::sae);
    CHECK(classify_sae_login_auth(auth_alg_sae, 2, 0, false, true) == sae_login_auth::sae);
    CHECK(classify_sae_login_auth(auth_alg_sae, 1, 0, false, true) == sae_login_auth::none);
    CHECK(classify_sae_login_auth(auth_alg_sae, 2, 1, false, true) == sae_login_auth::none);
    CHECK(classify_sae_login_auth(auth_alg_sae, 2, 77, false, true) == sae_login_auth::none);
    CHECK(classify_sae_login_auth(auth_alg_sae, 1, 0, false, false) == sae_login_auth::none);
    for (const uint16_t alg : {auth_alg_shared_key, auth_alg_ft, auth_alg_fils_sk, auth_alg_pasn, auth_alg_vendor,
            uint16_t{0x1234}}) {
        CHECK(classify_sae_login_auth(alg, 1, 0, true, false) == sae_login_auth::none);
        CHECK(classify_sae_login_auth(alg, 2, 0, false, true) == sae_login_auth::none);
    }
}

static void test_sae_login_request() {
    // SAE and SAE with extended key alone, PMKID count absent or 0
    for (int akm : {8, 24}) {
        CHECK(sae_login_request(elements(ie(48, rsn_akms({akm}, 0xc0)))));
        CHECK(sae_login_request(elements(ie(48, rsn_akms({akm}, 0xc0, 0)))));
        CHECK(sae_login_request(elements(ie(48, rsn_akms({akm})))));
        CHECK(!sae_login_request(elements(ie(48, rsn_akms({akm}, 0xc0, 1)))));
        CHECK(request_names_pmkid(elements(ie(48, rsn_akms({akm}, 0xc0, 1)))));
        CHECK(!request_names_pmkid(elements(ie(48, rsn_akms({akm}, 0xc0, 0)))));
    }

    // FT over SAE, PSK, OWE, several AKMs, no RSN element, a cut AKM list
    for (const auto& r : {rsn_akms({9}, 0xc0), rsn_akms({25}, 0xc0), rsn_akms({2}, 0xc0), rsn_akms({18}, 0xc0),
            rsn_akms({8, 2}, 0xc0), rsn_akms({8, 8}, 0xc0)})
        CHECK(!sae_login_request(elements(ie(48, r))));
    CHECK(!sae_login_request(elements(ie(221, bytes({0x50, 0x6f, 0x9a, 0x09})))));
    auto over = rsn_akms({8}, 0xc0);
    over[12] = 2;
    CHECK(!sae_login_request(elements(ie(48, over))));

    // A cut PMKID list names a PMKID; a stray byte where the capabilities or the PMKID count
    // would start leaves no count, as an AP reads it
    const auto two = rsn_akms({8}, 0xc0, 2);
    CHECK(request_names_pmkid(elements(ie(48, two.substr(0, two.size() - 3)))));
    CHECK(sae_login_request(elements(ie(48, rsn_akms({8}, 0xc0) + bytes({1})))));
    CHECK(!request_names_pmkid(elements(ie(48, rsn_akms({8}, 0xc0) + bytes({1})))));
    const auto caps = rsn_akms({8}, 0xc0);
    CHECK(sae_login_request(elements(ie(48, caps.substr(0, caps.size() - 1)))));
    CHECK(summarize_rsn(caps).pmkid_count_absent && !summarize_rsn(caps).pmkid_count.has_value());
    CHECK(summarize_rsn(rsn_akms({8})).pmkid_count_absent);
    CHECK(summarize_rsn(caps + bytes({1})).pmkid_count_absent);
    CHECK(summarize_rsn(caps.substr(0, caps.size() - 1)).pmkid_count_absent);
    CHECK(!summarize_rsn(rsn_akms({8}, 0xc0, 0)).pmkid_count_absent);
    CHECK(!summarize_rsn(two).pmkid_count_absent);

    // An RSN element the capture cut isn't walked, so nothing is judged
    const auto whole = ie(48, rsn_akms({8}, 0xc0));
    CHECK(!sae_login_request(elements(whole.substr(0, whole.size() - 1))));
    CHECK(!request_names_pmkid(elements(ie(48, two).substr(0, 20))));

    // The network: a clean beacon advertising SAE
    CHECK(sae_login_bss(bss_flag::beaconed | bss_flag::rsn | bss_flag::akm_sae));
    CHECK(!sae_login_bss(bss_flag::rsn | bss_flag::akm_sae));
    CHECK(!sae_login_bss(bss_flag::beaconed | bss_flag::rsn | bss_flag::akm_psk));
    CHECK(!sae_login_bss(bss_flag::beaconed | bss_flag::rsn | bss_flag::akm_owe));
}

static void test_assoc_ssid() {
    constexpr uint16_t beaconed = bss_flag::beaconed | bss_flag::rsn | bss_flag::akm_psk;

    const auto checkable = [](uint16_t bss, const std::string& ies) {
        const auto w = walk_ies(ies);
        return assoc_ssid_checkable(bss, w.ssid_count, w.clean);
    };

    // Any SSID element, or none in a clean walk
    for (const auto& s : {std::string("x"), std::string(32, 'n'), std::string(), std::string(33, 'n'),
            std::string(5, '\0')})
        CHECK(checkable(beaconed, ie(0, s)));
    CHECK(checkable(beaconed, ie(1, "x")));
    CHECK(checkable(beaconed, ""));
    // A probe response alone, or an S1G BSS, never sets beaconed
    CHECK(!checkable(bss_flag::rsn | bss_flag::akm_psk, ie(0, "x")));
    CHECK(!checkable(0, ie(0, "x")));

    CHECK(classify_assoc_ssid(std::string_view("x")) == assoc_ssid_name::named);
    CHECK(classify_assoc_ssid(std::string_view("\0x", 2)) == assoc_ssid_name::named);
    const std::string n32(32, 'n'), n33(33, 'n'), z5(5, '\0'), z33(33, '\0');
    CHECK(classify_assoc_ssid(std::string_view(n32)) == assoc_ssid_name::named);
    CHECK(classify_assoc_ssid(std::string_view(n33)) == assoc_ssid_name::oversized);
    CHECK(classify_assoc_ssid(std::string_view(z33)) == assoc_ssid_name::oversized);
    CHECK(classify_assoc_ssid(std::string_view()) == assoc_ssid_name::empty);
    CHECK(classify_assoc_ssid(std::string_view(z5)) == assoc_ssid_name::all_nul);
    CHECK(classify_assoc_ssid(std::nullopt) == assoc_ssid_name::missing);
    CHECK(assoc_ssid_label(assoc_ssid_name::empty) == "(empty)");
    CHECK(assoc_ssid_label(assoc_ssid_name::oversized) == "(over 32 bytes)");
    CHECK(assoc_ssid_label(assoc_ssid_name::missing) == "(no SSID element)");
    CHECK(assoc_ssid_label(assoc_ssid_name::named).empty());

    // The first and last SSID elements and their count; a bad element after them doesn't hide
    // them; a cut SSID element isn't read
    const std::string req = ie(0, "x") + ie(48, rsn_akms({2}, 0)) + ie(0, "mid") + ie(0, "second");
    auto w = walk_ies(req);
    CHECK(w.ssid == std::string_view("x") && w.ssid_last == std::string_view("second") && w.ssid_count == 3);
    const std::string one = ie(0, "x");
    w = walk_ies(one);
    CHECK(w.ssid == w.ssid_last && w.ssid_count == 1);
    const std::string tail = ie(0, "guest") + bytes({0xdd, 0x40, 1, 2});
    w = walk_ies(tail);
    CHECK(!w.clean && w.ssid == std::string_view("guest") && w.ssid_count == 1);
    CHECK(checkable(beaconed, tail));
    const std::string cut = ie(0, "guest").substr(0, 4);
    w = walk_ies(cut);
    CHECK(!w.ssid.has_value() && w.ssid_count == 0);
    CHECK(!checkable(beaconed, cut));
    // No SSID element and a bad tail: the AP may have read one past it
    CHECK(!checkable(beaconed, ie(48, rsn_akms({2}, 0)) + bytes({0xdd, 0x40, 1, 2})));
    std::string many;
    for (int i = 0; i < 300; i++)
        many += ie(0, "s");
    CHECK(walk_ies(many).ssid_count == UINT8_MAX);

    CHECK(assoc_ssid_mismatch({false, true}));
    CHECK(!assoc_ssid_mismatch({true, true}));
    CHECK(!assoc_ssid_mismatch({true, false}));
    // Nothing named: all hidden, or only empty names
    CHECK(!assoc_ssid_mismatch({false, false}));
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
    test_unprot_robust_action();
    test_rsn_counts();
    test_owe_dh();
    test_owe_dh_all();
    test_scan_owe_dh();
    test_walk_ies();
    test_presence();
    test_wps_attrs();
    test_rsn_summary();
    test_bss_profile();
    test_wps_assoc();
    test_owe_assoc();
    test_akm_auth_classes();
    test_client_removal();
    test_sae_nomfp();
    test_unclean_tail();
    test_eapol();
    test_fragments();
    test_radar_report();
    test_snap_ethertype();
    test_four_addr_eapol();
    test_unprot_data();
    test_multi_akm();
    test_akm_suites_text();
    test_dpp_profile();
    test_eapol_key_data();
    test_minute_slot();
    test_pmkid_count();
    test_packet_time();
    test_sae_open_login();
    test_sae_login_request();
    test_assoc_ssid();

    if (failures) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }

    printf("associds tests passed\n");
    return 0;
}
