/* Fuzz harness for the text of a capture tool's v3 ERROR (kis_external_frame_text.h): any
 * content either can't be read or gives a view inside it and a cleaned text that is printable
 * UTF-8 without control bytes, within 6 bytes per byte of the 1024 byte cap.
 *
 * Built without KIS_UNIT_FUZZ it runs the seeds and seeded random frames instead, for the
 * normal, asan and ubsan flavors.
 */

#include "config.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <random>
#include <string>
#include <string_view>

#include "kis_external_frame_text.h"
#include "kis_external_packet.h"
#include "kis_external_text.h"
#include "util.h"

#include "../external_listreport/mp_build.h"

static void fail(const char *what) {
    fprintf(stderr, "error_text_fuzz: %s\n", what);
    abort();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    const std::string_view content(reinterpret_cast<const char *>(data), size);

    const auto view = kis_external_frame_text(content, KIS_EXTERNAL_V3_ERROR_FIELD_STRING);
    const auto text = kis_external_error_text_v3(content);

    if (view.has_value() != text.has_value())
        fail("view and text disagree");

    if (!text)
        return 0;

    if (!view->empty() && (view->data() < content.data() || view->data() + view->size() > content.data() + size))
        fail("view outside the content");

    if (text->size() > 6 * kis_external_text::capture_text_max_len + 3)
        fail("cleaned text over the cap");

    for (const auto c : *text) {
        const auto u = static_cast<unsigned char>(c);
        if (u < 0x20 || u == 0x7f)
            fail("control byte in the cleaned text");
    }

    if (!is_printable_utf8(*text))
        fail("cleaned text isn't printable UTF-8");

    return 0;
}

#ifndef KIS_UNIT_FUZZ
static void run(const std::string& s) {
    LLVMFuzzerTestOneInput(reinterpret_cast<const uint8_t *>(s.data()), s.size());
}

int main(int argc, char **argv) {
    const unsigned runs = argc > 1 ? static_cast<unsigned>(atoi(argv[1])) : 50000;
    const uint64_t f = KIS_EXTERNAL_V3_ERROR_FIELD_STRING;

    run(mp::map(0));
    run(mp::map(1) + mp::uint(f) + mp::str("decoder exited"));
    run(mp::map(1) + mp::uint(f) + mp::str(std::string(16000, '\xff')));
    run(mp::map(1) + mp::uint(f) + mp::bin("x"));
    run(mp::map(1) + mp::uint(f));

    std::mt19937 rng(42);
    static const char pieces[] = "\x80\x81\x01\xa3\xd9\xda\xc4\xc0\x90\x1b\xe2\x80\xae\xff\x00";

    for (unsigned r = 0; r < runs; r++) {
        std::string s;
        if (rng() % 2)
            s = mp::map(1 + rng() % 3) + mp::uint(rng() % 3);
        const size_t n = rng() % 48;
        for (size_t i = 0; i < n; i++)
            s.push_back(rng() % 2 ? pieces[rng() % (sizeof(pieces) - 1)] : static_cast<char>(rng()));
        if (rng() % 3 == 0)
            s = mp::map(1) + mp::uint(f) + mp::str(s);
        run(s);
    }

    printf("error text fuzz: %u random frames passed\n", runs);
    return 0;
}
#endif
