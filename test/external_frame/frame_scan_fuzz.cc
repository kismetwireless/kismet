/* Fuzz harness for kis_external_scan_frame and kis_external_scan_message (kis_external_frame.h):
 * no read past the input, accepted frames within the limits and inside the message, the message
 * walk ends and agrees with a frame by frame walk, and the scanner matches the stream reader and
 * handle_packet it replaced (frame_ref.h).
 *
 * Built without KIS_UNIT_FUZZ it runs the seeds and seeded random inputs instead, for the
 * normal, asan and ubsan flavors.
 */

#include "config.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <string>
#include <vector>

#include "kis_external_frame.h"
#include "frame_ref.h"

static void fail(const char *what) {
    fprintf(stderr, "frame_scan_fuzz: %s\n", what);
    abort();
}

static constexpr size_t max_frames = 256;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // A heap copy of exactly size bytes, so ASan sees any read past it
    std::vector<uint8_t> buf(data, data + size);
    const uint8_t *p = size ? buf.data() : nullptr;

    if (const auto why = frame_ref_compare(p != nullptr ? p : reinterpret_cast<const uint8_t *>(""), size))
        fail(why);

    const auto f = kis_external_scan_frame(p, size);
    if (f.status == kis_external_frame_status::complete) {
        if (f.length > size || f.length >= MAX_EXTERNAL_FRAME_LEN ||
                f.length < sizeof(kismet_external_frame_v3_t))
            fail("complete frame length out of range");
    }

    const auto m = kis_external_scan_message(p, size, max_frames);

    // The same walk, frame by frame
    size_t off = 0, frames = 0;
    auto status = kis_external_frame_status::need_more;
    while (off < size) {
        const auto s = kis_external_scan_frame(p + off, size - off);
        if (s.status != kis_external_frame_status::complete) {
            status = s.status;
            break;
        }
        if (++frames > max_frames) {
            status = kis_external_frame_status::too_many_frames;
            break;
        }
        if (s.length == 0 || s.length > size - off)
            fail("walk would not advance or would pass the end");
        off += s.length;
    }
    if (off == size && frames > 0 && frames <= max_frames)
        status = kis_external_frame_status::complete;

    if (status != m.status)
        fail("message scan disagrees with the frame walk");
    if (m.status == kis_external_frame_status::complete && (m.frames != frames || m.frames == 0))
        fail("message frame count");

    return 0;
}

#ifndef KIS_UNIT_FUZZ
static void be32(std::string& s, uint32_t v) {
    for (int sh = 24; sh >= 0; sh -= 8)
        s.push_back(static_cast<char>(v >> sh));
}

static std::string hdr(uint16_t sentinel, uint16_t version, uint32_t data_sz) {
    std::string s;
    be32(s, KIS_EXTERNAL_PROTO_SIG);
    s.push_back(static_cast<char>(sentinel >> 8));
    s.push_back(static_cast<char>(sentinel));
    s.push_back(static_cast<char>(version >> 8));
    s.push_back(static_cast<char>(version));
    be32(s, data_sz);
    return s;
}

static std::string v3(uint32_t n) {
    return hdr(KIS_EXTERNAL_V3_SIG, 3, n) + std::string(8, '\0') + std::string(n, '\x80');
}

static std::string v2(uint32_t n) {
    return hdr(KIS_EXTERNAL_V2_SIG, 2, n) + std::string(36, '\0') + std::string(n, '\x08');
}

static void run(const std::string& s) {
    LLVMFuzzerTestOneInput(reinterpret_cast<const uint8_t *>(s.data()), s.size());
}

int main(int argc, char **argv) {
    const unsigned runs = argc > 1 ? static_cast<unsigned>(atoi(argv[1])) : 50000;

    run("");
    run(v3(0));
    run(v3(5) + v3(0));
    run(v2(9) + v3(1));
    run(v3(3) + v3(9).substr(0, 15));
    run(v3(MAX_EXTERNAL_FRAME_LEN - 21));
    run(hdr(KIS_EXTERNAL_V3_SIG, 3, MAX_EXTERNAL_FRAME_LEN - 20));
    run(hdr(KIS_EXTERNAL_V3_SIG, 3, 0xffffffff));
    run(hdr(0x1234, 3, 4) + "abcd");

    std::string many;
    for (size_t i = 0; i <= max_frames; i++)
        many += v3(0);
    run(many);

    std::mt19937 rng(42);
    const uint32_t sizes[] = { 0, 1, 7, 8, 12, 19, 20, 47, 48, MAX_EXTERNAL_FRAME_LEN - 49,
        MAX_EXTERNAL_FRAME_LEN - 48, MAX_EXTERNAL_FRAME_LEN - 21, MAX_EXTERNAL_FRAME_LEN - 20,
        MAX_EXTERNAL_FRAME_LEN - 8, MAX_EXTERNAL_FRAME_LEN, MAX_EXTERNAL_FRAME_LEN + 1, 0xffffffe0, 0xffffffff };

    for (unsigned r = 0; r < runs; r++) {
        std::string s;
        const unsigned nframes = rng() % 4;
        for (unsigned f = 0; f < nframes; f++) {
            const uint32_t n = sizes[rng() % (sizeof(sizes) / sizeof(sizes[0]))];
            const uint32_t body = n < 64 ? n : rng() % 64;
            switch (rng() % 5) {
                case 0: s += hdr(KIS_EXTERNAL_V2_SIG, 2, n) + std::string(36, '\0'); break;
                case 1: s += hdr(KIS_EXTERNAL_V3_SIG, rng() % 5, n) + std::string(8, '\0'); break;
                case 2: s += hdr(static_cast<uint16_t>(rng()), 3, n); break;
                default: s += hdr(KIS_EXTERNAL_V3_SIG, 3, n) + std::string(8, '\0'); break;
            }
            s.append(body, static_cast<char>(rng()));
        }
        const size_t junk = rng() % 24;
        for (size_t i = 0; i < junk; i++)
            s.push_back(static_cast<char>(rng()));
        if (rng() % 4 == 0 && !s.empty())
            s.resize(rng() % s.size());
        run(s);
    }

    printf("frame scan fuzz: %u random inputs passed\n", runs);
    return 0;
}
#endif
