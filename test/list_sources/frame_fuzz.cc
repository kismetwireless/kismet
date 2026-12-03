/* Fuzz harness for the kismet_list_sources frame splitter and the per-tool state machine:
 * arbitrary bytes from a capture tool are split into frames and fed to helper_run, as the tool's
 * read loop does.  Frames stay inside the buffer and within the protocol's size, the outcome is
 * set once, and the kill always comes before the reap.
 *
 * Built without KIS_UNIT_FUZZ it runs seeded random frames instead, for the normal, asan and
 * ubsan flavors.
 */

#include "config.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <random>
#include <string>
#include <string_view>
#include <vector>

#include "../../tools/list_sources_frame.h"
#include "../../tools/list_sources_run.h"
#include "kis_external_packet.h"
#include "util.h"

using namespace list_sources;

static void fail(const char *what) {
    fprintf(stderr, "frame_fuzz: %s\n", what);
    abort();
}

static void check_actions(const actions& a, bool& killed, bool& reaped) {
    for (const auto& x : a) {
        if (x.kind == action_kind::kill_group)
            killed = true;
        if (x.kind == action_kind::reap) {
            if (!killed || reaped)
                fail("reap without a kill first, or twice");
            reaped = true;
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    const std::string buf(reinterpret_cast<const char *>(data), size);

    helper_run h(helper_result{}, 0, 10000);
    bool killed = false, reaped = false;
    int64_t now = 0;

    size_t used = 0;
    while (used <= buf.size()) {
        auto f = split_frame(std::string_view(buf).substr(used));

        if (f.status == split_status::need_more)
            break;

        if (f.status == split_status::error) {
            if (f.error.empty())
                fail("error without a reason");
            check_actions(h.on_ipc_error(outcome::protocol_error, f.error, now), killed, reaped);
            break;
        }

        if (f.frame_len == 0 || f.frame_len > buf.size() - used || f.frame_len >= MAX_EXTERNAL_FRAME_LEN)
            fail("frame length out of bounds");
        if (f.content.data() < buf.data() + used ||
                f.content.data() + f.content.size() > buf.data() + used + f.frame_len)
            fail("content outside the frame");

        used += f.frame_len;
        check_actions(h.on_frame(f, now), killed, reaped);
        now += 7;
    }

    const auto before = h.result().result;
    check_actions(h.on_ipc_eof(now), killed, reaped);
    check_actions(h.on_tick(now + 1000000), killed, reaped);
    check_actions(h.on_tick(now + 2000000), killed, reaped);
    check_actions(h.on_tick(now + 3000000), killed, reaped);

    if (before != outcome::pending && h.result().result != before)
        fail("outcome changed after it was set");
    if (h.state() != run_state::done || !reaped)
        fail("not done after the deadline");

    for (const auto& i : h.result().ifaces)
        if (!is_printable_utf8(i.iface))
            fail("unprintable interface");
    for (const auto& m : h.result().messages)
        if (!is_printable_utf8(m))
            fail("unprintable message");
    if (!is_printable_utf8(h.result().reason))
        fail("unprintable reason");
    if (h.result().messages.size() > max_messages)
        fail("too many messages");

    return 0;
}

#ifndef KIS_UNIT_FUZZ
static void put(std::string& s, uint64_t v, int n) {
    for (int i = n - 1; i >= 0; i--)
        s.push_back(static_cast<char>((v >> (i * 8)) & 0xFF));
}

int main(int argc, char **argv) {
    const unsigned runs = argc > 1 ? static_cast<unsigned>(atoi(argv[1])) : 50000;
    std::mt19937 rng(42);
    static const uint16_t cmds[] = { KIS_EXTERNAL_V3_CMD_PING, KIS_EXTERNAL_V3_CMD_PONG,
        KIS_EXTERNAL_V3_CMD_MESSAGE, KIS_EXTERNAL_V3_CMD_ERROR, KIS_EXTERNAL_V3_CMD_SHUTDOWN,
        KIS_EXTERNAL_V3_KDS_LISTREPORT, 99 };

    for (unsigned r = 0; r < runs; r++) {
        std::string s;
        const int frames = static_cast<int>(rng() % 5);
        for (int f = 0; f < frames; f++) {
            std::string content;
            const size_t clen = rng() % 64;
            for (size_t i = 0; i < clen; i++)
                content.push_back(static_cast<char>(rng() % 3 == 0 ? 0x80 + rng() % 0x20 : rng()));

            put(s, KIS_EXTERNAL_PROTO_SIG, 4);
            if (rng() % 20 == 0) {
                put(s, KIS_EXTERNAL_V2_SIG, 2);
                put(s, 2, 2);
            } else {
                put(s, KIS_EXTERNAL_V3_SIG, 2);
                put(s, rng() % 30 == 0 ? rng() : 3, 2);
            }
            put(s, rng() % 25 == 0 ? rng() : content.size(), 4);
            put(s, cmds[rng() % (sizeof(cmds) / sizeof(cmds[0]))], 2);
            put(s, rng() % 2, 2);
            put(s, rng() % 3, 4);
            s += content;
        }
        if (!s.empty() && rng() % 4 == 0)
            s.resize(rng() % s.size());

        LLVMFuzzerTestOneInput(reinterpret_cast<const uint8_t *>(s.data()), s.size());
    }

    printf("frame_fuzz: %u seeded runs passed\n", runs);
    return 0;
}
#endif
