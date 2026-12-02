/* Tests for the RTLWIFIP2P check (CVE-2019-17666) on Wi-Fi P2P attributes and whole tagged
 * parameter blocks.
 *
 *   make test/dot11_p2p/noa_test && test/dot11_p2p/noa_test
 *   tools/unit.sh <tree> test/dot11_p2p/noa_test.cc [--flavor asan|ubsan|fuzz --time 60 -- -max_len=600]
 *
 * The reference follows rtlwifi's rtl_p2p_noa_ie (pointer walk to the frame end, low-byte bounds
 * check, full-length skip).  The fuzz flavor compares both on an exact-size copy, so ASan sees
 * any over-read. */

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <string_view>

#include "dot11_parsers/dot11_p2p_ie.h"

namespace {

using p2p = dot11_wfa_p2p_ie;

std::string attr(uint8_t id, const std::string& body, int declared = -1) {
    const auto len = declared < 0 ? body.size() : static_cast<size_t>(declared);
    std::string a{static_cast<char>(id), static_cast<char>(len & 0xff), static_cast<char>(len >> 8)};
    return a + body;
}

std::string ie(uint8_t id, const std::string& body) {
    return std::string{static_cast<char>(id), static_cast<char>(body.size())} + body;
}

std::string p2p_ie(const std::string& attrs) {
    return ie(221, std::string("\x50\x6f\x9a\x09", 4) + attrs);
}

std::string noa_body(size_t descriptors, size_t extra = 0) {
    return std::string("\x01\x8a", 2) + std::string(descriptors * 13 + extra, '\x11');
}

std::string noa(size_t descriptors) { return attr(12, noa_body(descriptors)); }

std::string capability() { return attr(2, std::string("\x25\x00", 2)); }
std::string device_id() { return attr(3, std::string("\x02\x00\x00\x00\x9a\x01", 6)); }
std::string head_ies() { return ie(0, "DIRECT-kt-p2ptest") + ie(1, std::string(8, '\x0c')) + ie(3, "\x06"); }

// rtl_p2p_noa_ie's two loops, on signed offsets; attrs_only starts in the attribute loop
bool reference(const uint8_t *d, size_t n, bool attrs_only) {
    const long end = static_cast<long>(n);
    long pos = 0, a = attrs_only ? 0 : -1;

    while (!attrs_only && pos + 1 < end) {
        if (pos + 2 + d[pos + 1] > end)
            return false;
        if (d[pos] == 221 && d[pos + 1] > 4 && d[pos + 2] == 0x50 && d[pos + 3] == 0x6f &&
                d[pos + 4] == 0x9a && d[pos + 5] == 0x09) {
            a = pos + 6;
            break;
        }
        pos += 2 + d[pos + 1];
    }
    if (a < 0)
        return false;

    while (a + 1 < end) {
        if (a + 3 + d[a + 1] > end)
            return false;
        const long noa_len = d[a + 1] | (d[a + 2] << 8);
        if (d[a] == 12 && noa_len >= 2 && (noa_len - 2) / 13 > 2)
            return true;
        a += 3 + noa_len;
    }
    return false;
}

int failures = 0;

void check(const char *name, bool got, bool ref, bool want) {
    if (got != want || ref != want) {
        fprintf(stderr, "FAIL %s: got %d, reference %d, expected %d\n", name, got, ref, want);
        failures++;
    }
}

void expect_attrs(const char *name, const std::string& attrs, bool want) {
    check(name, p2p::noa_exceeds_rtlwifi_max(attrs),
            reference(reinterpret_cast<const uint8_t *>(attrs.data()), attrs.size(), true), want);
}

void expect_frame(const char *name, const std::string& tagged, bool want) {
    check(name, p2p::rtlwifi_noa_overflow(tagged),
            reference(reinterpret_cast<const uint8_t *>(tagged.data()), tagged.size(), false), want);
}

}

static_assert(p2p::noa_descriptor_count(0) == 0);
static_assert(p2p::noa_descriptor_count(1) == 0);
static_assert(p2p::noa_descriptor_count(28) == 2);
static_assert(p2p::noa_descriptor_count(40) == 2);
static_assert(p2p::noa_descriptor_count(41) == 3);
static_assert(p2p::noa_descriptor_count(0xffff) == 5041);
static_assert(!p2p::noa_exceeds_rtlwifi_max(std::string_view{}));
static_assert(!p2p::rtlwifi_noa_overflow(std::string_view{}));

#ifdef KIS_UNIT_FUZZ
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    auto copy = std::make_unique<uint8_t[]>(size);
    if (size > 0)
        memcpy(copy.get(), data, size);
    const std::string_view bytes{reinterpret_cast<const char *>(copy.get()), size};
    if (p2p::noa_exceeds_rtlwifi_max(bytes) != reference(copy.get(), size, true))
        abort();
    if (p2p::rtlwifi_noa_overflow(bytes) != reference(copy.get(), size, false))
        abort();
    return 0;
}
#else
int main() {
    // attribute walk
    expect_attrs("empty", "", false);
    expect_attrs("short header", std::string("\x0c\x29", 2), false);
    expect_attrs("no NoA", capability() + device_id(), false);
    expect_attrs("NoA 0", capability() + noa(0), false);
    expect_attrs("NoA 1", capability() + noa(1), false);
    expect_attrs("NoA 2", capability() + device_id() + noa(2), false);
    expect_attrs("NoA 2 + junk (30)", attr(12, noa_body(2, 2)), false);
    expect_attrs("NoA 2 + junk (40)", attr(12, noa_body(2, 12)), false);
    expect_attrs("NoA length 0", attr(12, ""), false);
    expect_attrs("NoA length 1", attr(12, "\x01"), false);
    expect_attrs("long Device Info", capability() + attr(13, std::string(200, 'x')), false);
    expect_attrs("long attribute with id 12 inside", attr(13, noa(3)), false);
    expect_attrs("NoA 3", capability() + noa(3), true);
    expect_attrs("NoA 3 + junk (42)", attr(12, noa_body(3, 1)), true);
    expect_attrs("NoA 17", capability() + device_id() + noa(17), true);
    expect_attrs("NoA 3 after Device Info", attr(13, std::string(40, 'x')) + noa(3), true);
    expect_attrs("NoA 3, truncated trailer", noa(3) + attr(13, "\x02", 40), true);
    expect_attrs("NoA claims 3, body cut at the end", capability() + attr(12, noa_body(0), 41), false);
    expect_attrs("NoA claims 65535, body cut at the end", attr(12, noa_body(0), 0xffff), false);
    expect_attrs("NoA 0x0129, low byte fits", attr(12, noa_body(3), 0x0129), true);
    expect_attrs("NoA swallowed by an earlier length", attr(13, "\x02", 40) + noa(3), false);
    expect_attrs("full length past the end", attr(13, std::string(5, 'x'), 0x0105) + noa(3), false);
    expect_attrs("0x0101 skip onto a NoA", attr(13, "", 0x0101) + std::string(257, 'x') + noa(3), true);
    expect_attrs("second NoA oversized", noa(1) + noa(3), true);

    // whole tagged parameters, as rtlwifi reads them
    expect_frame("empty", "", false);
    expect_frame("one byte", "\xdd", false);
    expect_frame("no P2P IE", head_ies() + ie(48, std::string(20, 'r')), false);
    expect_frame("P2P NoA 2", head_ies() + p2p_ie(capability() + noa(2)), false);
    expect_frame("P2P NoA 2, long Device Info", head_ies() + p2p_ie(noa(2) + attr(13, std::string(60, 'd'))), false);
    expect_frame("P2P NoA 3", head_ies() + p2p_ie(capability() + noa(3)), true);
    expect_frame("P2P IE of the OUI type only", head_ies() + ie(221, std::string("\x50\x6f\x9a\x09", 4)) +
            ie(12, noa_body(3).substr(0, 1) + std::string(40, 'e')), false);
    expect_frame("NoA cut at the frame end", head_ies() + p2p_ie(capability() + attr(12, noa_body(0), 41)), false);
    // A: the walk leaves the P2P IE and reads EID 12 (EDCA) as a NoA attribute
    expect_frame("A: EID 12 after the P2P IE", head_ies() + p2p_ie(capability()) +
            ie(12, std::string(1, '\0') + std::string(40, 'e')) + ie(50, std::string(8, 'x')), true);
    // B: the last attribute runs into the next vendor IE, which holds the NoA
    expect_frame("B: attribute runs into the next IE", head_ies() + p2p_ie(capability() + attr(13, "", 6)) +
            ie(221, std::string("\x00\x11\x22\x01", 4) + noa(3)), true);
    expect_frame("B: NoA cut at the IE end", head_ies() + p2p_ie(capability() + attr(12, noa_body(0), 41)) +
            ie(50, std::string(8, 'x')) + ie(221, std::string(40, 'v')), true);
    // C: a 0x0101 length passes the low-byte check and skips into a later IE
    expect_frame("C: 0x0101 skip into a later IE", head_ies() + p2p_ie(capability() + attr(13, "", 0x0101)) +
            ie(221, std::string(250, 'f')) + ie(221, std::string("\x00\x11\x22", 3) + noa(3)), true);
    expect_frame("NoA 3, corrupt IE after it", head_ies() + p2p_ie(noa(3)) + std::string("\x30\x40\x01", 3), true);
    expect_frame("P2P IE after an overrunning IE", head_ies() + std::string("\x30\x7f\x01", 3) + p2p_ie(noa(3)), false);
    // NoA hidden in the TIM and QBSS bodies, which Kismet's beacon checksum leaves out
    expect_frame("TIM benign", head_ies() + p2p_ie(capability() + attr(13, "", 2)) +
            ie(5, std::string("\x00\x01\x00\x00", 4)), false);
    expect_frame("TIM holds the NoA", head_ies() + p2p_ie(capability() + attr(13, "", 2)) + ie(5, noa(3)), true);
    expect_frame("QBSS benign", head_ies() + p2p_ie(capability() + attr(13, "", 2)) +
            ie(11, std::string(noa(3).size(), '\0')), false);
    expect_frame("QBSS holds the NoA", head_ies() + p2p_ie(capability() + attr(13, "", 2)) + ie(11, noa(3)), true);
    expect_frame("only the first P2P IE counts", head_ies() + p2p_ie(noa(1)) + p2p_ie(noa(3)), false);

    if (failures) {
        fprintf(stderr, "noa_test: %d failures\n", failures);
        return 1;
    }
    printf("noa_test: pass\n");
    return 0;
}
#endif
