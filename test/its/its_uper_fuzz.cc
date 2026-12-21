/* libFuzzer harness for its_uper, the ITS PDU header / CAM / DENM prefix decoder.  The first
 * input byte picks the BTP port (its_uper_fuzz_port), the rest is the PDU.  Checked on every
 * input:
 *
 *  - the its_uper_check.h invariants (bits read inside the input, each part only after the one
 *    before it, only whole containers kept, every value inside its range);
 *  - decoding is deterministic, and decode is decode_bits over the whole input;
 *  - cut where the decode stopped, the result is the same; cut one bit earlier, it is
 *    truncated.
 *
 * Seeds: gen_uper.py --seeds DIR.  Built without KIS_UNIT_FUZZ it runs seeded mutations of
 * the generated vectors instead, for the normal, asan, ubsan and msan flavors.
 */

#include "config.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <iterator>
#include <random>
#include <span>
#include <vector>

#include "its_uper.h"
#include "its_uper_check.h"

namespace {

// The ports the first byte picks from (gen_uper.py FUZZ_PORTS); the last one carries nothing
constexpr uint16_t ports[] = {2001, 2002, 2003, 2004, 2006, 2009, 2018, 3000};

void fail(const char *what, size_t size) {
    fprintf(stderr, "its_uper_fuzz: %s (%zu bytes)\n", what, size);
    abort();
}

bool same(const its_uper::result& a, const its_uper::result& b) {
    const auto& c = a.cam;
    const auto& d = b.cam;
    const auto& m = a.denm;
    const auto& n = b.denm;
    return a.st == b.st && a.kind == b.kind && a.header_valid == b.header_valid &&
        a.hdr.protocol_version == b.hdr.protocol_version && a.hdr.message_id == b.hdr.message_id &&
        a.hdr.station_id == b.hdr.station_id && a.stopped_at_extension == b.stopped_at_extension &&
        a.bits_read == b.bits_read && c.generation_valid == d.generation_valid &&
        c.generation_delta_time == d.generation_delta_time && c.basic_valid == d.basic_valid &&
        c.station_type == d.station_type && c.position.lat == d.position.lat &&
        c.position.lon == d.position.lon && c.position.altitude == d.position.altitude &&
        c.hf_valid == d.hf_valid && c.hf_vehicle == d.hf_vehicle && c.heading == d.heading &&
        c.speed == d.speed && m.management_valid == n.management_valid &&
        m.action_station_id == n.action_station_id && m.detection_time == n.detection_time &&
        m.reference_time == n.reference_time && m.event_position.lat == n.event_position.lat &&
        m.validity_duration == n.validity_duration && m.station_type == n.station_type &&
        m.situation_valid == n.situation_valid && m.cause == n.cause && m.subcause == n.subcause;
}

void run(const uint8_t *data, size_t size) {
    if (size == 0)
        return;

    const uint16_t port = ports[data[0] % std::size(ports)];

    // Exactly the PDU bytes, so a read past them is caught
    std::vector<uint8_t> pdu(data + 1, data + size);
    pdu.shrink_to_fit();
    const std::span<const uint8_t> s(pdu.data(), pdu.size());
    const size_t bits = s.size() * 8;

    const auto r = its_uper::decode(s, port);
    if (const char *e = uper_invariants(r, bits, port))
        fail(e, size);

    if (!same(r, its_uper::decode(s, port)))
        fail("not deterministic", size);
    if (!same(r, its_uper::decode_bits(s, bits, port)))
        fail("decode_bits over the whole input differs", size);

    const auto at = its_uper::decode_bits(s, r.bits_read, port);
    if (!same(r, at))
        fail("cut where the decode stopped changed the result", size);

    if (r.bits_read > 0) {
        const auto before = its_uper::decode_bits(s, r.bits_read - 1, port);
        if (before.st != its_uper::status::truncated)
            fail("cut before where the decode stopped isn't truncated", size);
        if (const char *e = uper_invariants(before, r.bits_read - 1, port))
            fail(e, size);
    }
}

}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    run(data, size);
    return 0;
}

#ifndef KIS_UNIT_FUZZ
#include "its_uper_vectors.h"

static std::vector<uint8_t> from_hex(const char *h) {
    std::vector<uint8_t> b;
    auto nib = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
    for (size_t i = 0; h[i] && h[i + 1]; i += 2)
        b.push_back(static_cast<uint8_t>((nib(h[i]) << 4) | nib(h[i + 1])));
    return b;
}

int main(int argc, char **argv) {
    const unsigned runs = argc > 1 ? static_cast<unsigned>(atoi(argv[1])) : 200000;
    std::mt19937 rng(42);

    std::vector<std::vector<uint8_t>> seeds;
    for (const auto& v : uper_vectors) {
        uint8_t sel = std::size(ports) - 1;
        for (size_t i = 0; i < std::size(ports); i++)
            if (ports[i] == v.port)
                sel = static_cast<uint8_t>(i);
        auto b = from_hex(v.pdu_hex);
        b.insert(b.begin(), sel);
        seeds.push_back(b);
    }

    // Bytes at the edges of the fields' ranges
    static const uint8_t pool[] = {0x00, 0x01, 0x02, 0x7f, 0x80, 0x81, 0xfe, 0xff};

    for (unsigned i = 0; i < runs; i++) {
        std::vector<uint8_t> buf = seeds[rng() % seeds.size()];
        const unsigned edits = 1 + rng() % 4;
        for (unsigned e = 0; e < edits && buf.size() > 1; e++) {
            const size_t at = 1 + rng() % (buf.size() - 1);
            switch (rng() % 4) {
                case 0:
                    buf[at] = pool[rng() % sizeof(pool)];
                    break;
                case 1:
                    buf[at] ^= static_cast<uint8_t>(1u << (rng() % 8));
                    break;
                case 2:
                    buf.resize(at);
                    break;
                default:
                    buf[at] = static_cast<uint8_t>(rng());
                    break;
            }
        }
        run(buf.data(), buf.size());
    }

    printf("its_uper_fuzz: %u inputs\n", runs);
    return 0;
}
#endif
