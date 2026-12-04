/* libFuzzer harness for decode_listreport, the v3 LISTREPORT decoder.  The first byte picks
 * the report code, the rest is the msgpack payload.
 *
 *   SAN="-g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all"
 *   clang++ -std=c++20 $SAN -fsanitize=fuzzer -I. test/external_listreport/listreport_fuzz.cc \
 *       kis_external_listreport.cc datasource_hwid.cc util.cc mpack/mpack.c -o <scratch>/listreport_fuzz
 *   <scratch>/listreport_fuzz <corpus dir>
 *
 * Seed the corpus with reports like those in listreport_test.cc.
 *
 * Built without KIS_UNIT_FUZZ (make test/external_listreport/listreport_fuzz) it runs seeded
 * random reports instead, for the normal, asan and ubsan flavors.
 */

#include "config.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <random>
#include <string>

#include "datasource_hwid.h"
#include "kis_external_listreport.h"
#include "kis_external_packet.h"
#include "kis_external_text.h"
#include "util.h"

#include "mp_build.h"

using kis_external_text::capture_id_ok;
using kis_external_text::capture_text_max_len;

// munge_to_display writes at most 6 bytes per input byte (DEL as \u007f), plus "..."
constexpr size_t clean_max_len = capture_text_max_len * 6 + 3;

static void check_text(const std::string& t) {
    if (t.length() > clean_max_len || !is_printable_utf8(t))
        abort();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    static constexpr uint16_t codes[4] = {0, 1, 2, 0xFFFF};
    const uint16_t code = codes[data[0] % 4];

    // A copy of exactly the payload, so ASan sees any read past it
    const std::string payload(reinterpret_cast<const char *>(data) + 1, size - 1);

    const auto r = decode_listreport(payload, code);

    switch (r.status) {
        case kis_listreport_status::unparseable:
        case kis_listreport_status::no_seqno:
            if (r.seqno != 0 || !r.ifaces.empty() || !r.msg.empty() || !r.version.empty() || r.n_refused != 0)
                abort();
            break;
        case kis_listreport_status::helper_error:
            if (code == 0 || r.msg.empty() || !r.ifaces.empty() || !r.version.empty() || r.n_refused != 0)
                abort();
            break;
        case kis_listreport_status::ok:
            if (code != 0)
                abort();
            break;
        case kis_listreport_status::malformed:
            break;
    }

    check_text(r.msg);
    check_text(r.version);

    // Each listed or refused entry takes at least one byte of the payload
    if (r.ifaces.size() + r.n_refused > payload.size())
        abort();

    for (const auto& i : r.ifaces) {
        if (!capture_id_ok(i.iface, capture_text_max_len) || !capture_id_ok(i.flags, capture_text_max_len))
            abort();
        if (i.capif && !capture_id_ok(*i.capif, capture_text_max_len))
            abort();
        if (i.hardware)
            check_text(*i.hardware);
        if (i.hw_id && !datasource_hwid::hw_id_ok(*i.hw_id))
            abort();
    }

    return 0;
}

#ifndef KIS_UNIT_FUZZ
// Mostly well-formed reports with hostile and mistyped fields, sometimes cut short
static std::string random_text(std::mt19937& rng) {
    static const char pool[] = { 'a', 'Z', '0', ',', ' ', '\\', '"', 0x00, 0x1b, 0x07, 0x7f,
        static_cast<char>(0xc2), static_cast<char>(0x9b), static_cast<char>(0xe2), static_cast<char>(0x80),
        static_cast<char>(0xae), static_cast<char>(0xf4), static_cast<char>(0x90), static_cast<char>(0xff) };
    std::string s;
    const size_t n = rng() % 8 == 0 ? 1000 + rng() % 40 : rng() % 24;
    for (size_t i = 0; i < n; i++)
        s.push_back(pool[rng() % sizeof(pool)]);
    return s;
}

static std::string random_value(std::mt19937& rng) {
    switch (rng() % 10) {
        case 0: return mp::uint(rng());
        case 1: return mp::nil();
        case 2: return mp::bin(random_text(rng));
        case 3: return mp::arr(1) + mp::str("x");
        default: return mp::str(random_text(rng));
    }
}

int main(int argc, char **argv) {
    const unsigned runs = argc > 1 ? static_cast<unsigned>(atoi(argv[1])) : 20000;
    std::mt19937 rng(42);

    for (unsigned r = 0; r < runs; r++) {
        const size_t n_ifaces = rng() % 6;
        std::string iflist = mp::arr(n_ifaces);
        for (size_t i = 0; i < n_ifaces; i++) {
            static const char *ids[] = { "usb:1-2.3", "pci:0000:03:00.0", "sys:0123456789abcdef",
                "usb:0-1", "usb:1-2.3.4.5.6.7.8.9", "pci:0000:03:00.8" };
            iflist += mp::map(5);
            iflist += mp::uint(KIS_EXTERNAL_V3_KDS_SUB_INTERFACE_FIELD_IFACE) + random_value(rng);
            iflist += mp::uint(KIS_EXTERNAL_V3_KDS_SUB_INTERFACE_FIELD_FLAGS) + random_value(rng);
            iflist += mp::uint(KIS_EXTERNAL_V3_KDS_SUB_INTERFACE_FIELD_CAPIFACE) + random_value(rng);
            iflist += mp::uint(KIS_EXTERNAL_V3_KDS_SUB_INTERFACE_FIELD_HW) + random_value(rng);
            iflist += mp::uint(KIS_EXTERNAL_V3_KDS_SUB_INTERFACE_FIELD_HWID) +
                (rng() % 2 ? mp::str(ids[rng() % (sizeof(ids) / sizeof(ids[0]))]) : random_value(rng));
        }

        std::string payload = mp::map(4);
        payload += mp::uint(KIS_EXTERNAL_V3_KDS_LISTREPORT_FIELD_SEQNO) +
            (rng() % 10 == 0 ? random_value(rng) : mp::uint(rng() % 3));
        payload += mp::uint(KIS_EXTERNAL_V3_KDS_LISTREPORT_FIELD_MSG) + random_value(rng);
        payload += mp::uint(KIS_EXTERNAL_V3_KDS_LISTREPORT_FIELD_VERSION) + random_value(rng);
        payload += mp::uint(KIS_EXTERNAL_V3_KDS_LISTREPORT_FIELD_IFLIST) + iflist;

        if (rng() % 5 == 0)
            payload.resize(rng() % payload.size());

        std::string input(1, static_cast<char>(rng() % 4));
        input += payload;
        LLVMFuzzerTestOneInput(reinterpret_cast<const uint8_t *>(input.data()), input.size());
    }

    printf("listreport_fuzz: %u seeded runs passed\n", runs);
    return 0;
}
#endif
