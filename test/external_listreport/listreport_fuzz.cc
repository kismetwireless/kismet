/* libFuzzer harness for decode_listreport, the v3 LISTREPORT decoder.  The first byte picks
 * the report code, the rest is the msgpack payload.
 *
 *   SAN="-g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all"
 *   clang++ -std=c++20 $SAN -fsanitize=fuzzer -I. test/external_listreport/listreport_fuzz.cc \
 *       kis_external_listreport.cc util.cc mpack/mpack.c -o <scratch>/listreport_fuzz
 *   <scratch>/listreport_fuzz <corpus dir>
 *
 * Seed the corpus with reports like those in listreport_test.cc.
 */

#include "config.h"

#include <cstdint>
#include <cstdlib>
#include <string>

#include "kis_external_listreport.h"
#include "kis_external_text.h"
#include "util.h"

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
    }

    return 0;
}
