/* Tests for decode_listreport (kis_external_listreport.h), the v3 LISTREPORT decoder the
 * server's datasources and kismet_list_sources share, without the server.
 *
 *   make test/external_listreport/listreport_test && test/external_listreport/listreport_test
 */

#include "config.h"

#include <cstdio>
#include <string>
#include <vector>

#include "kis_external_listreport.h"
#include "kis_external_packet.h"
#include "kis_external_text.h"
#include "util.h"

#include "mp_build.h"

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

using st = kis_listreport_status;

constexpr uint64_t k_seqno = KIS_EXTERNAL_V3_KDS_LISTREPORT_FIELD_SEQNO;
constexpr uint64_t k_iflist = KIS_EXTERNAL_V3_KDS_LISTREPORT_FIELD_IFLIST;
constexpr uint64_t k_msg = KIS_EXTERNAL_V3_KDS_LISTREPORT_FIELD_MSG;
constexpr uint64_t k_version = KIS_EXTERNAL_V3_KDS_LISTREPORT_FIELD_VERSION;
constexpr uint64_t k_iface = KIS_EXTERNAL_V3_KDS_SUB_INTERFACE_FIELD_IFACE;
constexpr uint64_t k_flags = KIS_EXTERNAL_V3_KDS_SUB_INTERFACE_FIELD_FLAGS;
constexpr uint64_t k_hw = KIS_EXTERNAL_V3_KDS_SUB_INTERFACE_FIELD_HW;
constexpr uint64_t k_capif = KIS_EXTERNAL_V3_KDS_SUB_INTERFACE_FIELD_CAPIFACE;
constexpr uint64_t k_hwid = KIS_EXTERNAL_V3_KDS_SUB_INTERFACE_FIELD_HWID;

// A map from already-encoded key/value pairs
static std::string mapof(const std::vector<std::pair<uint64_t, std::string>>& kv) {
    auto r = mp::map(kv.size());
    for (const auto& [k, v] : kv)
        r += mp::uint(k) + v;
    return r;
}

static std::string arrof(const std::vector<std::string>& items) {
    auto r = mp::arr(items.size());
    for (const auto& i : items)
        r += i;
    return r;
}

static std::string entry(const std::string& name) {
    return mapof({{k_iface, mp::str(name)}});
}

static std::string report(uint32_t seqno, const std::vector<std::string>& entries) {
    return mapof({{k_seqno, mp::uint(seqno)}, {k_iflist, arrof(entries)}});
}

static void test_valid() {
    auto p = mapof({
            {k_seqno, mp::uint(7)},
            {k_version, mp::str("2026-12-R1")},
            {k_iflist, arrof({
                mapof({{k_iface, mp::str("wlan9")}, {k_flags, mp::str("ht40,vht")},
                        {k_hw, mp::str("mt7921u")}, {k_capif, mp::str("wlan9mon")}}),
                entry("fake0"),
            })},
    });

    auto r = decode_listreport(p, 0);
    CHECK(r.status == st::ok);
    CHECK(r.seqno == 7);
    CHECK(r.version == "2026-12-R1");
    CHECK(r.msg.empty());
    CHECK(r.n_refused == 0);
    CHECK(r.ifaces.size() == 2);
    if (r.ifaces.size() != 2)
        return;

    CHECK(r.ifaces[0].iface == "wlan9");
    CHECK(r.ifaces[0].flags == "ht40,vht");
    CHECK(r.ifaces[0].hardware && *r.ifaces[0].hardware == "mt7921u");
    CHECK(r.ifaces[0].capif && *r.ifaces[0].capif == "wlan9mon");

    CHECK(r.ifaces[1].iface == "fake0");
    CHECK(r.ifaces[1].flags.empty());
    CHECK(!r.ifaces[1].hardware);
    CHECK(!r.ifaces[1].capif);

    // Large seqno, unknown keys in the report and in entries, key order, a present but empty
    // capture interface and hardware, bin strings
    p = mapof({
            {99, mp::str("future")},
            {k_iflist, arrof({mapof({{k_capif, mp::str("")}, {5, mp::str("6")}, {k_hw, mp::str("")},
                    {k_iface, mp::bin("usb0")}})})},
            {k_seqno, mp::uint(0xFFFFFFFFULL)},
    });
    r = decode_listreport(p, 0);
    CHECK(r.status == st::ok);
    CHECK(r.seqno == 0xFFFFFFFFU);
    CHECK(r.ifaces.size() == 1);
    if (r.ifaces.size() == 1) {
        CHECK(r.ifaces[0].iface == "usb0");
        CHECK(r.ifaces[0].capif && r.ifaces[0].capif->empty());
        CHECK(r.ifaces[0].hardware && r.ifaces[0].hardware->empty());
    }
}

static void test_empty_lists() {
    auto r = decode_listreport(report(3, {}), 0);
    CHECK(r.status == st::ok);
    CHECK(r.seqno == 3);
    CHECK(r.ifaces.empty());

    r = decode_listreport(mapof({{k_seqno, mp::uint(4)}}), 0);
    CHECK(r.status == st::ok);
    CHECK(r.seqno == 4);
    CHECK(r.ifaces.empty());

    // An entry with no fields is an empty name, which passes the id check as the server
    // always took it
    r = decode_listreport(report(5, {mp::map(0)}), 0);
    CHECK(r.status == st::ok);
    CHECK(r.ifaces.size() == 1 && r.ifaces[0].iface.empty());
}

static void test_unparseable() {
    CHECK(decode_listreport("", 0).status == st::unparseable);
    CHECK(decode_listreport(std::string(1, '\xc1'), 0).status == st::unparseable);

    // A map claiming two pairs with one present, and a string cut short
    CHECK(decode_listreport(mp::map(2) + mp::uint(k_seqno) + mp::uint(1), 0).status == st::unparseable);
    auto p = report(1, {entry("wlan9")});
    CHECK(decode_listreport(p.substr(0, p.length() - 1), 0).status == st::unparseable);

    // Every prefix of a good report is unparseable, never a partial list
    for (size_t i = 0; i < p.length(); i++) {
        auto r = decode_listreport(p.substr(0, i), 0);
        CHECK(r.status == st::unparseable);
        CHECK(r.ifaces.empty());
    }

    auto r = decode_listreport(std::string(1, '\xc1'), 0);
    CHECK(r.seqno == 0 && r.ifaces.empty() && r.msg.empty());
}

static void test_seqno() {
    CHECK(decode_listreport(mapof({{k_iflist, arrof({entry("wlan9")})}}), 0).status == st::no_seqno);
    CHECK(decode_listreport(mapof({{k_seqno, mp::str("1")}}), 0).status == st::no_seqno);
    CHECK(decode_listreport(mapof({{k_seqno, mp::uint(0x100000000ULL)}}), 0).status == st::no_seqno);
    CHECK(decode_listreport(mapof({{k_seqno, mp::negint(-1)}}), 0).status == st::no_seqno);
    CHECK(decode_listreport(mapof({{k_seqno, mp::nil()}}), 0).status == st::no_seqno);
    CHECK(decode_listreport(arrof({mp::uint(1)}), 0).status == st::no_seqno);
    CHECK(decode_listreport(mp::str("seqno"), 0).status == st::no_seqno);

    // A failure without a seqno is still no_seqno: nothing to answer
    auto r = decode_listreport(mapof({{k_msg, mp::str("no")}}), 1);
    CHECK(r.status == st::no_seqno);
    CHECK(r.seqno == 0);
    CHECK(r.msg.empty());
}

static void test_wrong_types() {
    // Report fields after the seqno
    auto r = decode_listreport(mapof({{k_seqno, mp::uint(9)}, {k_msg, mp::uint(1)}}), 0);
    CHECK(r.status == st::malformed);
    CHECK(r.seqno == 9);

    r = decode_listreport(mapof({{k_seqno, mp::uint(9)}, {k_version, mp::boolean(true)}}), 0);
    CHECK(r.status == st::malformed);
    CHECK(r.seqno == 9);

    r = decode_listreport(mapof({{k_seqno, mp::uint(9)}, {k_iflist, mapof({{1, mp::str("a")}})}}), 0);
    CHECK(r.status == st::malformed);

    r = decode_listreport(mapof({{k_seqno, mp::uint(9)}, {k_iflist, mp::str("wlan9")}}), 0);
    CHECK(r.status == st::malformed);

    // Each entry field, after two good entries: the good ones are kept
    const std::vector<std::string> bad_entries = {
        mp::str("not a map"),
        mp::uint(1),
        mapof({{k_iface, mp::uint(1)}}),
        mapof({{k_iface, mp::nil()}}),
        mapof({{k_iface, mp::str("wlan9")}, {k_flags, mp::nil()}}),
        mapof({{k_iface, mp::str("wlan9")}, {k_flags, arrof({mp::str("a")})}}),
        mapof({{k_iface, mp::str("wlan9")}, {k_capif, mp::boolean(false)}}),
        mapof({{k_iface, mp::str("wlan9")}, {k_hw, mp::uint(3)}}),
    };

    for (const auto& bad : bad_entries) {
        r = decode_listreport(report(11, {entry("fake0"), entry("fake1"), bad, entry("fake2")}), 0);
        CHECK(r.status == st::malformed);
        CHECK(r.seqno == 11);
        CHECK(r.ifaces.size() == 2);
        if (r.ifaces.size() == 2)
            CHECK(r.ifaces[0].iface == "fake0" && r.ifaces[1].iface == "fake1");
    }

    // Hardware isn't read for an entry already refused, so its type doesn't matter
    r = decode_listreport(report(12, {mapof({{k_iface, mp::str("bad\x01")}, {k_hw, mp::uint(3)}}),
                entry("fake0")}), 0);
    CHECK(r.status == st::ok);
    CHECK(r.n_refused == 1);
    CHECK(r.ifaces.size() == 1);

    // Refused entries before a malformed one are still counted
    r = decode_listreport(report(13, {entry("bad\x1b"), entry("fake0"), mp::uint(0)}), 0);
    CHECK(r.status == st::malformed);
    CHECK(r.n_refused == 1);
    CHECK(r.ifaces.size() == 1);
}

static void test_helper_error() {
    auto r = decode_listreport(mapof({{k_seqno, mp::uint(21)}, {k_msg, mp::str("no permission")}}), 1);
    CHECK(r.status == st::helper_error);
    CHECK(r.seqno == 21);
    CHECK(r.msg == "no permission");
    CHECK(r.ifaces.empty());

    r = decode_listreport(mapof({{k_seqno, mp::uint(22)}}), 5);
    CHECK(r.status == st::helper_error);
    CHECK(r.msg == kis_listreport_default_error);

    r = decode_listreport(mapof({{k_seqno, mp::uint(22)}, {k_msg, mp::str("")}}), 1);
    CHECK(r.status == st::helper_error);
    CHECK(r.msg == kis_listreport_default_error);

    // The msg is read before the code is looked at
    r = decode_listreport(mapof({{k_seqno, mp::uint(23)}, {k_msg, mp::uint(1)}}), 1);
    CHECK(r.status == st::malformed);
    CHECK(r.seqno == 23);

    // Nothing past the msg is decoded for a failure, not even a broken list
    r = decode_listreport(mapof({{k_seqno, mp::uint(24)}, {k_msg, mp::str("x\x1b[2J")},
                {k_version, mp::uint(1)}, {k_iflist, mp::uint(1)}}), 1);
    CHECK(r.status == st::helper_error);
    CHECK(r.msg == kis_external_text::clean_capture_text(std::string_view("x\x1b[2J")));
    CHECK(r.msg.find('\x1b') == std::string::npos);
    CHECK(r.version.empty());

    // And a list sent along with a failure isn't offered
    r = decode_listreport(mapof({{k_seqno, mp::uint(25)}, {k_iflist, arrof({entry("fake0")})}}), 1);
    CHECK(r.status == st::helper_error);
    CHECK(r.ifaces.empty());
}

static void test_lengths() {
    const std::string at_max(kis_external_text::capture_text_max_len, 'a');
    const std::string over_max(kis_external_text::capture_text_max_len + 1, 'a');

    auto r = decode_listreport(report(30, {entry(at_max)}), 0);
    CHECK(r.status == st::ok && r.ifaces.size() == 1 && r.n_refused == 0);

    r = decode_listreport(report(31, {entry(over_max)}), 0);
    CHECK(r.status == st::ok && r.ifaces.empty() && r.n_refused == 1);

    r = decode_listreport(report(32, {mapof({{k_iface, mp::str("a")}, {k_flags, mp::str(over_max)}})}), 0);
    CHECK(r.status == st::ok && r.ifaces.empty() && r.n_refused == 1);

    r = decode_listreport(report(33, {mapof({{k_iface, mp::str("a")}, {k_capif, mp::str(over_max)}})}), 0);
    CHECK(r.status == st::ok && r.ifaces.empty() && r.n_refused == 1);

    r = decode_listreport(report(34, {mapof({{k_iface, mp::str("a")}, {k_flags, mp::str(at_max)},
                    {k_capif, mp::str(at_max)}})}), 0);
    CHECK(r.status == st::ok && r.ifaces.size() == 1 && r.n_refused == 0);

    // Free text is cut, not refused
    const std::string long_text(5000, 'h');
    r = decode_listreport(mapof({{k_seqno, mp::uint(35)}, {k_version, mp::str(long_text)},
                {k_iflist, arrof({mapof({{k_iface, mp::str("a")}, {k_hw, mp::str(long_text)}})})}}), 0);
    CHECK(r.status == st::ok);
    CHECK(r.version == kis_external_text::clean_capture_text(long_text));
    CHECK(r.version.length() == kis_external_text::capture_text_max_len + 3);
    CHECK(r.ifaces.size() == 1 && r.ifaces[0].hardware &&
            *r.ifaces[0].hardware == kis_external_text::clean_capture_text(long_text));

    r = decode_listreport(mapof({{k_seqno, mp::uint(36)}, {k_msg, mp::str(long_text)}}), 1);
    CHECK(r.msg == kis_external_text::clean_capture_text(long_text));
}

static void test_ids_refused() {
    // Control characters, ESC, DEL, overlong forms, surrogates, past U+10FFFF, F5-F7 leads,
    // a cut sequence, bidi controls
    const std::vector<std::string> bad = {
        std::string("a\0b", 3), "a\x01", "\x1b[31m", "a\x7f", "a\n",
        "\xc0\x80", "\xe0\x80\xaf", "\xed\xa0\x80", "\xf4\x90\x80\x80", "\xf5\x80\x80\x80",
        "\xf7\xbf\xbf\xbf", "a\xe2\x82", "\xff", "a\xe2\x80\xae" "b",
    };

    for (const auto& b : bad) {
        for (auto key : {k_iface, k_flags, k_capif}) {
            std::vector<std::pair<uint64_t, std::string>> kv;
            if (key != k_iface)
                kv.push_back({k_iface, mp::str("wlan9")});
            kv.push_back({key, mp::str(b)});

            auto r = decode_listreport(report(40, {mapof(kv), entry("fake0")}), 0);
            CHECK(r.status == st::ok);
            CHECK(r.n_refused == 1);
            CHECK(r.ifaces.size() == 1 && r.ifaces[0].iface == "fake0");
        }
    }

    // Printable UTF-8 is used as sent
    const std::string utf8_name = "w\xc3\xa9lan \xe6\x97\xa5";
    auto r = decode_listreport(report(41, {entry(utf8_name)}), 0);
    CHECK(r.status == st::ok && r.ifaces.size() == 1 && r.ifaces[0].iface == utf8_name);
}

static void test_hostile_text() {
    const std::vector<std::string> hostile = {
        "\x1b]0;title\x07", std::string("nul\0nul", 7), "\xc0\x80", "\xf4\x90\x80\x80",
        "\xe2\x80\xae" "rtl", "<script>&\"'", "tab\there",
    };

    for (const auto& h : hostile) {
        auto r = decode_listreport(mapof({{k_seqno, mp::uint(50)}, {k_version, mp::str(h)},
                    {k_iflist, arrof({mapof({{k_iface, mp::str("a")}, {k_hw, mp::str(h)}})})}}), 0);
        CHECK(r.status == st::ok);
        CHECK(r.version == kis_external_text::clean_capture_text(h));
        CHECK(r.ifaces.size() == 1 && r.ifaces[0].hardware &&
                *r.ifaces[0].hardware == kis_external_text::clean_capture_text(h));

        for (auto c : r.version)
            CHECK(static_cast<unsigned char>(c) >= 0x20 && c != 0x7f);
        CHECK(is_valid_utf8(r.version));
    }
}

// Hardware ids group rows only: a bad one is dropped and counted, its row stays, and the
// rest of the report still decodes
static void test_hwid() {
    const auto hw = [](const std::string& name, const std::string& v) {
        return mapof({{k_iface, mp::str(name)}, {k_hwid, v}});
    };

    auto r = decode_listreport(report(80, {
                hw("a", mp::str("usb:1-2.3")),
                hw("b", mp::str("pci:0000:03:00.0")),
                hw("c", mp::str("sys:0123456789abcdef")),
                hw("d", mp::bin("usb:3-1")),
                entry("e"),
                }), 0);
    CHECK(r.status == st::ok);
    CHECK(r.n_hwid_ignored == 1);
    CHECK(r.ifaces.size() == 5);
    if (r.ifaces.size() == 5) {
        CHECK(r.ifaces[0].hw_id && *r.ifaces[0].hw_id == "usb:1-2.3");
        CHECK(r.ifaces[1].hw_id && *r.ifaces[1].hw_id == "pci:0000:03:00.0");
        CHECK(r.ifaces[2].hw_id && *r.ifaces[2].hw_id == "sys:0123456789abcdef");
        // Only a msgpack str is an id
        CHECK(!r.ifaces[3].hw_id);
        CHECK(!r.ifaces[4].hw_id);
    }

    // Wrong types and invalid text: every row listed, none with an id, the entry after still decoded
    r = decode_listreport(report(81, {
                hw("a", mp::uint(7)),
                hw("b", mp::nil()),
                hw("c", mp::arr(0)),
                hw("d", mp::str("usb:1-2/../3")),
                hw("e", mp::str("wifi:wlan0")),
                hw("f", mp::str("usb:1-2\x01")),
                hw("g", mp::str(std::string("sys:").append(80, 'a'))),
                hw("h", mp::str("")),
                hw("i", mp::str("usb:1-2.3")),
                }), 0);
    CHECK(r.status == st::ok);
    CHECK(r.n_hwid_ignored == 8);
    CHECK(r.ifaces.size() == 9);
    for (size_t i = 0; i < r.ifaces.size(); i++)
        CHECK(i == 8 ? r.ifaces[i].hw_id.has_value() : !r.ifaces[i].hw_id.has_value());

    // A row refused for its name is refused before its id is looked at
    r = decode_listreport(report(82, {hw("bad\x01", mp::str("x"))}), 0);
    CHECK(r.status == st::ok);
    CHECK(r.n_refused == 1);
    CHECK(r.n_hwid_ignored == 0);
    CHECK(r.ifaces.empty());

    // A duplicated key is a malformed map, as for the other fields
    r = decode_listreport(report(83, {entry("ok"),
                mapof({{k_iface, mp::str("x")}, {k_hwid, mp::str("usb:1-1")}, {k_hwid, mp::str("usb:1-2")}})}), 0);
    CHECK(r.status == st::malformed);
    CHECK(r.ifaces.size() == 1);
}

static void test_many() {
    std::vector<std::string> entries;
    for (unsigned int i = 0; i < 10000; i++) {
        std::string name = i % 1000 == 999 ? "bad\x01" : "if";
        if (i % 1000 != 999)
            name += std::to_string(i);
        entries.push_back(entry(name));
    }

    auto r = decode_listreport(report(60, entries), 0);
    CHECK(r.status == st::ok);
    CHECK(r.ifaces.size() == 9990);
    CHECK(r.n_refused == 10);
    CHECK(!r.ifaces.empty() && r.ifaces.back().iface == "if9998");

    // An array header claiming far more entries than the payload holds doesn't parse
    auto p = mapof({{k_seqno, mp::uint(61)}, {k_iflist, mp::arr(0xFFFFFFFF)}});
    CHECK(decode_listreport(p, 0).status == st::unparseable);
}

int main() {
    test_valid();
    test_empty_lists();
    test_unparseable();
    test_seqno();
    test_wrong_types();
    test_helper_error();
    test_lengths();
    test_ids_refused();
    test_hostile_text();
    test_hwid();
    test_many();

    if (failures) {
        fprintf(stderr, "listreport_test: %d failure(s)\n", failures);
        return 1;
    }

    printf("listreport_test: ok\n");
    return 0;
}
