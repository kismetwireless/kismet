/* kis_external_uuid: the source UUID a capture tool reports in its open report (the same text
 * reaches the server from v3 msgpack and v2 protobuf) is used only if it parses and isn't all
 * zero; empty text is none sent.  Also the nrf_52840 helper's interface name and default UUID
 * formats, which space-padded the checksum and never parsed, and bladerf_wiphy's default UUID,
 * which was 34 characters long.
 *
 *   make test/external_uuid/reported_uuid_test && test/external_uuid/reported_uuid_test
 *   tools/unit.sh <tree> test/external_uuid/reported_uuid_test.cc uuid.cc --set util
 */

#include "config.h"

#include <cstdio>
#include <cstring>
#include <string>

#include "kis_external_uuid.h"
#include "uuid.h"

#include "capture_bladerf_wiphy/bladerf_wiphy_ids.h"
#include "capture_nrf_52840/nrf_52840_ids.h"

namespace {

int failures = 0;

void check(bool ok, const std::string& what) {
    if (!ok) {
        fprintf(stderr, "FAIL %s\n", what.c_str());
        failures++;
    }
}

const std::string good{"01234567-89AB-CDEF-0123-456789ABCDEF"};

void valid() {
    const auto r = kis_external_uuid::check_reported(good);
    check(r.value.has_value(), "valid: used");
    check(r.value.has_value() && r.value->uuid_to_string() == good, "valid: value");
    check(r.problem.empty(), "valid: no problem");

    const auto lower = kis_external_uuid::check_reported("01234567-89ab-cdef-0123-456789abcdef");
    check(lower.value.has_value() && lower.value->uuid_to_string() == good && lower.problem.empty(),
            "valid: lower case");

    // One non-zero bit anywhere is enough
    for (const auto& t : {"00000001-0000-0000-0000-000000000000", "00000000-0000-0000-0000-000000000001",
            "00000000-0000-0000-8000-000000000000", "00000000-0001-0000-0000-000000000000"}) {
        const auto n = kis_external_uuid::check_reported(t);
        check(n.value.has_value() && n.problem.empty(), std::string{"valid: near zero "} + t);
    }

    uuid gen;
    gen.generate_time_uuid((uint8_t *) "\x00\x00\x00\x00\x00\x00");
    check(kis_external_uuid::usable(gen), "valid: generated time uuid usable");

    // What the server makes for a source with no UUID of its own
    uuid rgen;
    rgen.generate_random_time_uuid();
    check(kis_external_uuid::usable(rgen), "valid: generated random-node time uuid usable");
}

void missing() {
    const auto r = kis_external_uuid::check_reported("");
    check(!r.value.has_value(), "missing: not used");
    check(r.problem.empty(), "missing: nothing to log");

    // The default uuid is the server's "no uuid yet"
    check(!kis_external_uuid::usable(uuid{}), "missing: default uuid not usable");
}

void all_zero() {
    const auto r = kis_external_uuid::check_reported("00000000-0000-0000-0000-000000000000");
    check(!r.value.has_value(), "all-zero: not used");
    check(r.problem == "an all-zero UUID", "all-zero: problem '" + r.problem + "'");

    check(!kis_external_uuid::usable(uuid{std::string{"00000000-0000-0000-0000-000000000000"}}),
            "all-zero: parsed uuid not usable");
}

void malformed() {
    // The nrf_52840 default before the fix
    const std::string padded{"1B2C03E5-0000-0000-0000-    0A1B2C3D"};
    auto r = kis_external_uuid::check_reported(padded);
    check(!r.value.has_value(), "malformed: padded not used");
    check(r.problem == "a malformed UUID '" + padded + "'", "malformed: padded problem '" + r.problem + "'");

    for (const auto& bad : {
            std::string{"kq7"},
            good + "0",
            good.substr(0, 35),
            std::string{"{"} + good + "}",
            std::string{"0x234567-89AB-CDEF-0123-456789ABCDEF"}}) {
        const auto b = kis_external_uuid::check_reported(bad);
        check(!b.value.has_value(), "malformed: '" + bad + "' not used");
        check(b.problem == "a malformed UUID '" + bad + "'", "malformed: '" + bad + "' problem '" + b.problem + "'");
    }

    // Controls are escaped and long text is cut before it reaches the log
    const std::string ctl{"\x1b[2J\n" + good};
    r = kis_external_uuid::check_reported(ctl);
    check(!r.value.has_value(), "malformed: control text not used");
    check(r.problem.find('\x1b') == std::string::npos && r.problem.find('\n') == std::string::npos,
            "malformed: controls escaped '" + r.problem + "'");

    r = kis_external_uuid::check_reported(std::string(100000, 'A'));
    check(!r.value.has_value(), "malformed: long not used");
    const auto prefix_len = std::strlen("a malformed UUID '");
    check(r.problem.size() <= prefix_len + kis_external_uuid::reported_uuid_log_len + 3 + 1,
            "malformed: long cut to " + std::to_string(r.problem.size()));

    r = kis_external_uuid::check_reported(std::string{"01234567-89AB-CDEF-0123\x00" "456789ABCDEF", 36});
    check(!r.value.has_value() && !r.problem.empty() && r.problem.find('\0') == std::string::npos,
            "malformed: embedded nul");
}

void nrf_formats() {
    const uint32_t name_csum = 0x1B2C03E5u;

    for (const uint32_t dev : {0x0u, 0x1u, 0xFFFu, 0x0A1B2C3Du, 0x80000000u, 0xFFFFFFFFu}) {
        char hex[16];
        snprintf(hex, sizeof(hex), "%08X", (unsigned int) dev);
        const std::string label{std::string{"nrf "} + hex};

        char ubuf[64];
        nrf52840_format_uuid(ubuf, sizeof(ubuf), name_csum, dev);
        const std::string us{ubuf};

        check(us == std::string{"1B2C03E5-0000-0000-0000-0000"} + hex, label + ": uuid text " + us);

        const auto r = kis_external_uuid::check_reported(us);
        check(r.value.has_value() && r.problem.empty(), label + ": uuid used");
        check(r.value.has_value() && r.value->uuid_to_string() == us, label + ": uuid round trip");

        char cap_if[32];
        nrf52840_format_capif(cap_if, sizeof(cap_if), dev);
        const std::string cs{cap_if};
        check(cs == std::string{"nrf52840-0000"} + hex, label + ": interface " + cs);
        check(cs.find(' ') == std::string::npos && cs.size() == 21, label + ": interface has no spaces");
    }

    // A device path whose checksum is zero still gets a non-zero uuid from the helper name
    char ubuf[64];
    nrf52840_format_uuid(ubuf, sizeof(ubuf), name_csum, 0);
    check(kis_external_uuid::check_reported(ubuf).value.has_value(), "nrf: zero device checksum usable");
}

void bladerf_formats() {
    const uint32_t name_csum = 0x4A2B07F1u;

    for (const uint32_t ifc : {0x0u, 0xFFFFu, 0x10000u, 0xFFFFFFFFu}) {
        char hex[16];
        snprintf(hex, sizeof(hex), "%08X", (unsigned int) ifc);
        const std::string label{std::string{"bladerf "} + hex};

        char ubuf[64];
        bladerf_wiphy_format_uuid(ubuf, sizeof(ubuf), name_csum, ifc);
        const std::string us{ubuf};

        check(us.size() == 36, label + ": uuid length " + std::to_string(us.size()));
        check(us == std::string{"4A2B07F1-0000-0000-0000-0000"} + hex, label + ": uuid text " + us);

        const auto r = kis_external_uuid::check_reported(us);
        check(r.value.has_value() && r.problem.empty(), label + ": uuid used");
        check(r.value.has_value() && r.value->uuid_to_string() == us, label + ": uuid round trip");
    }
}

}

int main() {
    valid();
    missing();
    all_zero();
    malformed();
    nrf_formats();
    bladerf_formats();

    if (failures != 0) {
        fprintf(stderr, "reported_uuid_test: %d failures\n", failures);
        return 1;
    }

    printf("reported_uuid_test: ok\n");
    return 0;
}
