// kis_external_scan_frame and kis_external_scan_message (kis_external_frame.h): known frames,
// edge sizes and websocket messages, and the differential against the reader they replace.

#include "config.h"

#include <cstdint>
#include <cstdio>
#include <string>

#include "kis_external_frame.h"
#include "frame_ref.h"

static int failures = 0;

#define CHECK(cond, what) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d %s\n", __FILE__, __LINE__, what); \
        failures++; \
    } \
} while (0)

using st = kis_external_frame_status;

static void be32(std::string& s, uint32_t v) {
    s.push_back(static_cast<char>(v >> 24));
    s.push_back(static_cast<char>(v >> 16));
    s.push_back(static_cast<char>(v >> 8));
    s.push_back(static_cast<char>(v));
}

static void be16(std::string& s, uint16_t v) {
    s.push_back(static_cast<char>(v >> 8));
    s.push_back(static_cast<char>(v));
}

static std::string v3(uint32_t data_sz, size_t body = SIZE_MAX, uint16_t version = 3,
        uint32_t sig = KIS_EXTERNAL_PROTO_SIG) {
    std::string s;
    be32(s, sig);
    be16(s, KIS_EXTERNAL_V3_SIG);
    be16(s, version);
    be32(s, data_sz);
    be16(s, 16);  // pkt_type
    be16(s, 0);   // code
    be32(s, 1);   // seqno
    s.append(body == SIZE_MAX ? data_sz : body, '\x80');
    return s;
}

static std::string v2(uint32_t data_sz, size_t body = SIZE_MAX) {
    std::string s;
    be32(s, KIS_EXTERNAL_PROTO_SIG);
    be16(s, KIS_EXTERNAL_V2_SIG);
    be16(s, 2);
    be32(s, data_sz);
    s.append(32, '\0');
    s.replace(12, 13, "KDSDATAREPORT");
    be32(s, 1);
    s.append(body == SIZE_MAX ? data_sz : body, '\x08');
    return s;
}

static kis_external_frame_scan scan(const std::string& s) {
    return kis_external_scan_frame(s.data(), s.size());
}

static kis_external_message_scan msg(const std::string& s, size_t max_frames = 256) {
    return kis_external_scan_message(s.data(), s.size(), max_frames);
}

static void differential(const std::string& s) {
    for (size_t n = 0; n <= s.size(); n++) {
        const auto why = frame_ref_compare(reinterpret_cast<const uint8_t *>(s.data()), n);
        if (why != nullptr) {
            fprintf(stderr, "FAIL differential: %s (frame %zu bytes, first %zu)\n", why, s.size(), n);
            failures++;
            return;
        }
    }
}

int main() {
    constexpr size_t v3h = sizeof(kismet_external_frame_v3_t);
    constexpr size_t v2h = sizeof(kismet_external_frame_v2_t);
    constexpr uint32_t max3 = MAX_EXTERNAL_FRAME_LEN - v3h - 1;
    constexpr uint32_t max2 = MAX_EXTERNAL_FRAME_LEN - v2h - 1;

    CHECK(kis_external_scan_frame(nullptr, 0).status == st::need_more, "null");
    CHECK(scan("").status == st::need_more, "empty");
    CHECK(scan(std::string(1, '\xde')).status == st::need_more, "1 byte");
    CHECK(scan(v3(0).substr(0, sizeof(kismet_external_frame_stub_t) - 1)).status == st::need_more, "stub - 1");
    CHECK(scan(v3(0).substr(0, sizeof(kismet_external_frame_stub_t))).status == st::need_more, "stub only");

    {
        const auto r = scan(v3(0));
        CHECK(r.status == st::complete && r.length == v3h && !r.v2, "empty v3 frame");
    }
    {
        const auto r = scan(v3(5) + "trailing");
        CHECK(r.status == st::complete && r.length == v3h + 5, "v3 frame with bytes after it");
    }
    CHECK(scan(v3(5, 4)).status == st::need_more, "v3 frame one byte short");
    {
        const auto r = scan(v3(max3));
        CHECK(r.status == st::complete && r.length == MAX_EXTERNAL_FRAME_LEN - 1, "largest v3 frame");
    }
    {
        const auto r = scan(v3(max3 + 1, 0));
        CHECK(r.status == st::oversized && r.data_sz == max3 + 1, "v3 one past the limit, at the header");
    }
    CHECK(scan(v3(MAX_EXTERNAL_FRAME_LEN, 0)).status == st::oversized, "v3 data_sz at the frame limit");
    CHECK(scan(v3(0xffffffff, 0)).status == st::oversized, "v3 data_sz 0xffffffff");
    CHECK(scan(v3(0xffffffff - v3h + 1, 0)).status == st::oversized, "v3 data_sz that wraps with the header");
    CHECK(scan(v3(4, SIZE_MAX, 2)).status == st::unknown_protocol, "v3 sentinel, version 2");
    CHECK(scan(v3(4, SIZE_MAX, 4)).status == st::unknown_protocol, "v3 sentinel, version 4");
    CHECK(scan(v3(4, SIZE_MAX, 3, 0xdecafbae)).status == st::bad_signature, "bad signature");

    {
        std::string s = v3(4);
        s[4] = 0x12;
        CHECK(scan(s).status == st::unknown_protocol, "unknown sentinel");
    }

    {
        const auto r = scan(v2(10));
        CHECK(r.status == st::complete && r.length == v2h + 10 && r.v2, "v2 frame");
    }
    CHECK(scan(v2(max2)).status == st::complete, "largest v2 frame");
    CHECK(scan(v2(max2 + 1, 0)).status == st::oversized, "v2 one past the limit");
    CHECK(scan(v2(10, 9)).status == st::need_more, "v2 frame one byte short");

    // Packet storage ends at the last complete report, even on a short read.
    {
        const auto a = v3(3);
        const auto b = v3(17);
        const auto packets = a + b + a;
        for (size_t n = a.size(); n <= packets.size(); ++n) {
            const size_t expected = n == packets.size() ? n :
                (n < a.size() + b.size() ? a.size() : a.size() + b.size());
            CHECK(kis_external_packet_run(packets.data(), n, a.size()) == expected, "packet run prefix");
        }

        auto ping = v3(0);
        ping[offsetof(kismet_external_frame_v3_t, pkt_type) + 1] = KIS_EXTERNAL_V3_CMD_PING;
        for (const auto& stop : {ping, v2(0), v3(0xffffffff, 0), v3(0, 0, 4), v3(0, 0, 3, 0)}) {
            const auto stream = a + b + stop + a;
            CHECK(kis_external_packet_run(stream.data(), stream.size(), a.size()) == a.size() + b.size(),
                    "stop before control, legacy or malformed frame");
        }
        const auto full = a + v3(8192 - a.size() - v3h) + b;
        CHECK(kis_external_packet_run(full.data(), full.size(), a.size()) == 8192, "exact storage limit");
        const auto large = v3(max3);
        const auto stream = a + large + b;
        CHECK(kis_external_packet_run(stream.data(), stream.size(), a.size()) == a.size(), "overshoots limit");
        CHECK(kis_external_packet_run(stream.data() + a.size(), stream.size() - a.size(), large.size()) == large.size(),
                "large report has its own buffer");
    }

    // Websocket messages
    CHECK(msg("").status == st::need_more && msg("").frames == 0, "empty message");
    {
        const auto r = msg(v3(3));
        CHECK(r.status == st::complete && r.frames == 1, "one frame");
    }
    {
        const auto r = msg(v3(3) + v3(0) + v2(7));
        CHECK(r.status == st::complete && r.frames == 3, "three frames, v2 among them");
    }
    CHECK(msg(v3(3) + v3(9, 2)).status == st::need_more, "partial trailing frame");
    CHECK(msg(v3(3) + std::string(7, '\x01')).status == st::need_more, "trailing bytes shorter than a header");
    CHECK(msg(v3(3) + std::string(20, '\x01')).status == st::bad_signature, "trailing garbage");
    CHECK(msg(v3(3) + v3(max3 + 1, 0)).status == st::oversized, "oversized second frame");

    {
        std::string many;
        for (int i = 0; i < 256; i++)
            many += v3(0);
        const auto r = msg(many);
        CHECK(r.status == st::complete && r.frames == 256, "256 frames");
        CHECK(msg(many + v3(0)).status == st::too_many_frames, "257 frames");
        CHECK(msg(many, 255).status == st::too_many_frames, "over a smaller cap");
    }

    // Differential against the reader this replaces, every prefix of each frame
    differential(v3(0));
    differential(v3(17));
    differential(v3(max3));
    differential(v3(max3 + 1, 0));
    differential(v3(max3 + 13, 0));
    differential(v3(MAX_EXTERNAL_FRAME_LEN + 1, 0));
    differential(v3(0xffffffff, 0));
    differential(v3(4, SIZE_MAX, 2));
    differential(v2(0));
    differential(v2(max2));
    differential(v2(max2 + 1, 0));
    {
        std::string s = v3(4);
        s[4] = 0x12;
        differential(s);
        s = v3(2);
        s[4] = 0x12;
        s[11] = 3;
        differential(s);
    }

    if (failures) {
        fprintf(stderr, "frame_scan_test: %d failures\n", failures);
        return 1;
    }

    printf("frame_scan_test: all checks passed\n");
    return 0;
}
