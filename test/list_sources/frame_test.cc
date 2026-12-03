/* Tests for the kismet_list_sources frame builders and splitter (tools/list_sources_frame.h):
 * the frames match what the server builds, and the splitter takes what the server's reader takes.
 *
 *   make test/list_sources/frame_test && test/list_sources/frame_test
 */

#include "config.h"

#include <array>
#include <cstdio>
#include <cstring>
#include <string>

#include "endian_magic.h"
#include "kis_external_packet.h"
#include "../../tools/list_sources_frame.h"

#include "../external_listreport/mp_build.h"

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

using namespace list_sources;

template<size_t N>
static std::string as_string(const std::array<uint8_t, N>& a) {
    return std::string(reinterpret_cast<const char *>(a.data()), a.size());
}

// kis_external_interface::send_v2_probe_ping, field by field
static void test_v2_probe_ping() {
    std::array<char, sizeof(kismet_external_frame_v2_t)> buf{};
    auto f = reinterpret_cast<kismet_external_frame_v2_t *>(buf.data());
    f->signature = kis_hton32(KIS_EXTERNAL_PROTO_SIG);
    f->data_sz = 0;
    f->v2_sentinel = kis_hton16(KIS_EXTERNAL_V2_SIG);
    f->frame_version = kis_hton16(2);
    strncpy(f->command, "PING", 31);
    f->seqno = 0;

    CHECK(as_string(v2_probe_ping()) == std::string(buf.data(), buf.size()));
}

// kis_external_interface::send_packet_v3 with no content
static void test_v3_command() {
    std::array<char, sizeof(kismet_external_frame_v3_t)> buf{};
    auto f = reinterpret_cast<kismet_external_frame_v3_t *>(buf.data());
    f->signature = kis_hton32(KIS_EXTERNAL_PROTO_SIG);
    f->v3_sentinel = kis_hton16(KIS_EXTERNAL_V3_SIG);
    f->v3_version = kis_hton16(3);
    f->length = 0;
    f->pkt_type = kis_hton16(KIS_EXTERNAL_V3_KDS_LISTREQ);
    f->code = kis_hton16(1);
    f->seqno = kis_hton32(0x01020304);

    CHECK(as_string(v3_command(KIS_EXTERNAL_V3_KDS_LISTREQ, 0x01020304)) == std::string(buf.data(), buf.size()));
}

static std::string v3(uint16_t cmd, uint16_t code, uint32_t seqno, const std::string& content,
        uint32_t len_override = 0xFFFFFFFF, uint16_t version = 3) {
    std::string r = mp::tagged(0, KIS_EXTERNAL_PROTO_SIG, 4).substr(1);
    r += mp::tagged(0, KIS_EXTERNAL_V3_SIG, 2).substr(1);
    r += mp::tagged(0, version, 2).substr(1);
    r += mp::tagged(0, len_override == 0xFFFFFFFF ? content.size() : len_override, 4).substr(1);
    r += mp::tagged(0, cmd, 2).substr(1);
    r += mp::tagged(0, code, 2).substr(1);
    r += mp::tagged(0, seqno, 4).substr(1);
    return r + content;
}

static void test_split_whole() {
    const auto content = mp::map(0);
    const auto f = v3(KIS_EXTERNAL_V3_CMD_PONG, 7, 42, content);
    auto r = split_frame(f);
    CHECK(r.status == split_status::frame);
    CHECK(r.version == frame_version::v3);
    CHECK(r.frame_len == f.size());
    CHECK(r.cmd == KIS_EXTERNAL_V3_CMD_PONG);
    CHECK(r.code == 7);
    CHECK(r.seqno == 42);
    CHECK(r.content == content);
}

static void test_split_partial() {
    const auto f = v3(KIS_EXTERNAL_V3_CMD_MESSAGE, 0, 1, std::string(100, 'x'));
    // Every prefix short of the whole frame needs more, from an empty buffer on
    for (size_t i = 0; i < f.size(); i++)
        CHECK(split_frame(std::string_view(f).substr(0, i)).status == split_status::need_more);
    CHECK(split_frame(f).status == split_status::frame);
}

static void test_split_two() {
    const auto a = v3(KIS_EXTERNAL_V3_CMD_PING, 0, 1, "");
    const auto b = v3(KIS_EXTERNAL_V3_CMD_PONG, 0, 2, mp::map(0));
    const auto both = a + b;
    auto r = split_frame(both);
    CHECK(r.status == split_status::frame && r.frame_len == a.size() && r.seqno == 1);
    auto r2 = split_frame(std::string_view(both).substr(r.frame_len));
    CHECK(r2.status == split_status::frame && r2.frame_len == b.size() && r2.seqno == 2);
}

static void test_split_errors() {
    auto f = v3(KIS_EXTERNAL_V3_CMD_PING, 0, 1, "");
    auto bad_sig = f;
    bad_sig[0] = 0;
    CHECK(split_frame(bad_sig).status == split_status::error);

    // Signature only, wrong sentinel
    auto bad_sentinel = f;
    bad_sentinel[4] = 0x12;
    CHECK(split_frame(bad_sentinel).status == split_status::error);

    CHECK(split_frame(v3(KIS_EXTERNAL_V3_CMD_PING, 0, 1, "", 0xFFFFFFFF, 4)).status == split_status::error);
    // v3 sentinel with v2's version
    CHECK(split_frame(v3(KIS_EXTERNAL_V3_CMD_PING, 0, 1, "", 0xFFFFFFFF, 2)).status == split_status::error);
}

static void test_split_lengths() {
    constexpr size_t max_data = MAX_EXTERNAL_FRAME_LEN - v3_header_len;

    // The server refuses data_sz >= max - header; the largest accepted is one less
    auto ok = v3(KIS_EXTERNAL_V3_CMD_MESSAGE, 0, 1, std::string(max_data - 1, 'a'));
    CHECK(split_frame(ok).status == split_status::frame);

    auto at_max = v3(KIS_EXTERNAL_V3_CMD_MESSAGE, 0, 1, std::string(max_data, 'a'));
    CHECK(split_frame(at_max).status == split_status::error);

    auto over = v3(KIS_EXTERNAL_V3_CMD_MESSAGE, 0, 1, "", max_data + 1);
    CHECK(split_frame(over).status == split_status::error);

    // Refused from the header alone, before any data arrives, and without wrapping
    auto huge = v3(KIS_EXTERNAL_V3_CMD_MESSAGE, 0, 1, "", 0xFFFFFFFF - 1);
    CHECK(split_frame(huge).status == split_status::error);
    CHECK(split_frame(std::string_view(huge).substr(0, 12)).status == split_status::error);
    auto all_ones = huge;
    for (size_t i = 8; i < 12; i++)
        all_ones[i] = '\xff';
    CHECK(split_frame(all_ones).status == split_status::error);
}

static void test_split_v2() {
    auto ping = v2_probe_ping();
    auto r = split_frame(as_string(ping));
    CHECK(r.status == split_status::frame);
    CHECK(r.version == frame_version::v2);
    CHECK(r.frame_len == v2_header_len);

    // A v2 PONG as an old helper sends it, with a payload
    std::string pong = as_string(ping);
    memcpy(&pong[12], "PONG", 4);
    pong[11] = 3;
    pong += "abc";
    r = split_frame(pong);
    CHECK(r.status == split_status::frame && r.frame_len == v2_header_len + 3 && r.content == "abc");

    std::string big = as_string(ping);
    big[8] = '\x7f';
    CHECK(split_frame(big).status == split_status::error);
}

static void test_frame_text() {
    const uint64_t f = KIS_EXTERNAL_V3_MESSAGE_FIELD_STRING;
    CHECK(frame_text(mp::map(2) + mp::uint(1) + mp::uint(2) + mp::uint(f) + mp::str("hello"), f) ==
            std::string("hello"));
    // Absent: empty
    CHECK(frame_text(mp::map(1) + mp::uint(1) + mp::uint(2), f) == std::string());
    // Wrong type, not a map, truncated, empty
    CHECK(!frame_text(mp::map(1) + mp::uint(f) + mp::uint(5), f));
    CHECK(!frame_text(mp::map(1) + mp::uint(f) + mp::bin("x"), f));
    CHECK(!frame_text(mp::str("x"), f));
    CHECK(!frame_text(mp::map(1) + mp::uint(f) + mp::str("hello").substr(0, 3), f));
    CHECK(!frame_text("", f));
    // Bytes are passed as sent; the caller cleans them
    CHECK(frame_text(mp::map(1) + mp::uint(f) + mp::str("\x1b[2J"), f) == std::string("\x1b[2J"));
}

int main() {
    test_v2_probe_ping();
    test_v3_command();
    test_split_whole();
    test_split_partial();
    test_split_two();
    test_split_errors();
    test_split_lengths();
    test_split_v2();
    test_frame_text();

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    printf("list_sources frame tests passed\n");
    return 0;
}
