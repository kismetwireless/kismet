/* Tests for datasource_hwid.h: the hardware id grammar the server accepts from capture tools,
 * and the opaque keys it shows for them.
 *
 *   make test/datasource_hwid/hwid_key_test && test/datasource_hwid/hwid_key_test
 */

#include "config.h"

#include <cstdio>
#include <set>
#include <string>

#include "datasource_hwid.h"

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

using datasource_hwid::hw_id_ok;
using datasource_hwid::hw_key;
using datasource_hwid::key_group;
using datasource_hwid::siphash24;

static void test_usb() {
    CHECK(hw_id_ok("usb:1-2"));
    CHECK(hw_id_ok("usb:1-2.3"));
    CHECK(hw_id_ok("usb:255-255.255.255.255.255.255.255"));
    CHECK(hw_id_ok("usb:10-1.10.100"));

    // Bus and ports are 1..255 without leading zeros, 1 to 7 ports
    CHECK(!hw_id_ok("usb:0-1"));
    CHECK(!hw_id_ok("usb:1-0"));
    CHECK(!hw_id_ok("usb:256-1"));
    CHECK(!hw_id_ok("usb:1-256"));
    CHECK(!hw_id_ok("usb:01-1"));
    CHECK(!hw_id_ok("usb:1-01"));
    CHECK(!hw_id_ok("usb:1000-1"));
    CHECK(!hw_id_ok("usb:1-1.2.3.4.5.6.7.8"));
    CHECK(hw_id_ok("usb:1-1.2.3.4.5.6.7"));

    // Root hubs, interfaces and anything after the path
    CHECK(!hw_id_ok("usb:1"));
    CHECK(!hw_id_ok("usb:1-"));
    CHECK(!hw_id_ok("usb:1-2."));
    CHECK(!hw_id_ok("usb:1-2..3"));
    CHECK(!hw_id_ok("usb:1-2.3:1.0"));
    CHECK(!hw_id_ok("usb:1-2 "));
    CHECK(!hw_id_ok("usb:-1"));
    CHECK(!hw_id_ok("usb:"));
    CHECK(!hw_id_ok("usb:usb1"));
    CHECK(!hw_id_ok(std::string("usb:1-2\0", 8)));
}

static void test_pci() {
    CHECK(hw_id_ok("pci:0000:03:00.0"));
    CHECK(hw_id_ok("pci:0000:ff:1f.7"));
    // VMD domains are wider
    CHECK(hw_id_ok("pci:10000:e1:00.0"));
    CHECK(hw_id_ok("pci:ffffffff:00:00.0"));

    CHECK(!hw_id_ok("pci:000:03:00.0"));
    CHECK(!hw_id_ok("pci:100000000:03:00.0"));
    CHECK(!hw_id_ok("pci:0000:3:00.0"));
    CHECK(!hw_id_ok("pci:0000:003:00.0"));
    CHECK(!hw_id_ok("pci:0000:03:0.0"));
    CHECK(!hw_id_ok("pci:0000:03:00.8"));
    CHECK(!hw_id_ok("pci:0000:03:00.07"));
    CHECK(!hw_id_ok("pci:0000:03:00"));
    CHECK(!hw_id_ok("pci:0000:03:00."));
    CHECK(!hw_id_ok("pci:0000:0A:00.0"));
    CHECK(!hw_id_ok("pci:0000:03:00.0:1"));
}

static void test_sys() {
    CHECK(hw_id_ok("sys:0123456789abcdef"));
    CHECK(!hw_id_ok("sys:0123456789abcde"));
    CHECK(!hw_id_ok("sys:0123456789abcdef0"));
    CHECK(!hw_id_ok("sys:0123456789ABCDEF"));
    CHECK(!hw_id_ok("sys:0123456789abcdeg"));
}

static void test_other() {
    CHECK(!hw_id_ok(""));
    CHECK(!hw_id_ok("usb"));
    CHECK(!hw_id_ok("USB:1-2"));
    CHECK(!hw_id_ok("serial:ABC"));
    CHECK(!hw_id_ok("wlan0"));
    CHECK(!hw_id_ok("../../etc"));
    CHECK(!hw_id_ok(std::string(65, 'a')));
    CHECK(!hw_id_ok("usb:1-2\n"));
    CHECK(!hw_id_ok("usb:1-2\xc3\xa9"));
}

// Reference SipHash-2-4 vectors: key 00..0f, message 00..len-1 (vectors.h, and the paper's
// 15-byte example a129ca6149be45e5); checked against OpenSSL's SIPHASH MAC
static void test_siphash() {
    const uint8_t key[datasource_hwid::siphash_key_len] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };

    struct { size_t len; uint64_t out; } vectors[] = {
        {0, 0x726fdb47dd0e0e31ULL},
        {1, 0x74f839c593dc67fdULL},
        {7, 0xab0200f58b01d137ULL},
        {8, 0x93f5f5799a932462ULL},
        {15, 0xa129ca6149be45e5ULL},
        {16, 0x3f2acc7f57c29bdbULL},
        {63, 0x958a324ceb064572ULL},
    };

    uint8_t msg[64];
    for (size_t i = 0; i < sizeof(msg); i++)
        msg[i] = static_cast<uint8_t>(i);

    for (const auto& v : vectors)
        CHECK(siphash24(key, msg, v.len) == v.out);
}

static void test_keys() {
    const auto k = hw_key("wifi", "usb:1-2.3");
    CHECK(k.size() == 16);
    for (char c : k)
        CHECK((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));

    // Stable within a run
    CHECK(hw_key("wifi", "usb:1-2.3") == k);

    // Different id or group, different key
    CHECK(hw_key("wifi", "usb:1-2.4") != k);
    CHECK(hw_key("rtlsdr", "usb:1-2.3") != k);
    CHECK(hw_key("wifi", "usb:12-3") != hw_key("wifi", "usb:1-23"));

    // Nothing to key
    CHECK(hw_key("", "usb:1-2.3").empty());
    CHECK(hw_key("wifi", "").empty());
    CHECK(hw_key("wifi", "wlan0").empty());

    // The id doesn't show through
    CHECK(k.find("usb") == std::string::npos);

    // Many devices, no collisions
    std::set<std::string> seen;
    for (unsigned int bus = 1; bus <= 8; bus++)
        for (unsigned int port = 1; port <= 255; port++)
            seen.insert(hw_key("wifi", "usb:" + std::to_string(bus) + "-" + std::to_string(port)));
    CHECK(seen.size() == 8 * 255);
}

static void test_group() {
    CHECK(key_group("wifi", "linuxwifi") == "wifi");
    CHECK(key_group("", "wired") == "wired");
    CHECK(key_group("", "").empty());
}

int main() {
    test_usb();
    test_pci();
    test_sys();
    test_other();
    test_siphash();
    test_keys();
    test_group();

    if (failures) {
        fprintf(stderr, "hwid_key_test: %d failure(s)\n", failures);
        return 1;
    }

    printf("hwid_key_test: ok\n");
    return 0;
}
