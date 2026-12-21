/* libFuzzer harness for its_geonet, the ITS-G5 GeoNetworking / BTP / IEEE 1609.2 envelope
 * parser.  The input is a GN packet from its basic header.  Checked on every input:
 *
 *  - the its_check.h invariants (payload and PDU inside the input and inside PL and the OER
 *    length, flags agree with their fields, attribution only for an ok result);
 *  - the same bytes behind an LLC/SNAP header give the same result with offsets moved by 8;
 *  - parsing is deterministic.
 *
 * Seeds: gen_its.py --seeds DIR.  Built without KIS_UNIT_FUZZ it runs seeded mutations of
 * the generated vectors instead, for the normal, asan, ubsan and msan flavors.
 */

#include "config.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <random>
#include <vector>

#include "its_check.h"
#include "its_geonet.h"

namespace {

void fail(const char *what, size_t size) {
    fprintf(stderr, "its_geonet_fuzz: %s (%zu bytes)\n", what, size);
    abort();
}

bool same(const its_gn::result& a, const its_gn::result& b, size_t shift) {
    return a.st == b.st && a.version == b.version && a.bh_nh == b.bh_nh && a.rhl == b.rhl &&
        a.sec == b.sec && a.sec_inner_wire == b.sec_inner_wire && a.sec_inner_cut == b.sec_inner_cut &&
        a.psid_valid == b.psid_valid && a.psid == b.psid && a.ht == b.ht && a.hst == b.hst &&
        a.pl_wire == b.pl_wire && a.mhl == b.mhl && a.so_pv_valid == b.so_pv_valid &&
        a.so_pv.mid == b.so_pv.mid && a.so_pv.lat == b.so_pv.lat && a.so_pv.lon == b.so_pv.lon &&
        a.so_pv.speed == b.so_pv.speed && a.so_pv.heading == b.so_pv.heading &&
        a.payload_len == b.payload_len && a.payload_cut == b.payload_cut &&
        (a.st != its_gn::status::ok || a.payload_offset + shift == b.payload_offset) &&
        a.btp == b.btp && a.btp_valid == b.btp_valid && a.btp_dst_port == b.btp_dst_port &&
        a.btp_src_port == b.btp_src_port && a.btp_dst_port_info == b.btp_dst_port_info &&
        a.pdu_len == b.pdu_len && (!a.btp_valid || a.pdu_offset + shift == b.pdu_offset);
}

void run(const uint8_t *data, size_t size) {
    // Exactly the captured bytes, so a read past them is caught
    std::vector<uint8_t> gn(data, data + size);
    gn.shrink_to_fit();
    const std::span<const uint8_t> s(gn.data(), gn.size());

    const its_gn::result r = its_gn::parse(s);
    if (const char *e = its_check(r, s))
        fail(e, size);

    if (!same(r, its_gn::parse(s), 0))
        fail("not deterministic", size);

    std::vector<uint8_t> llc{0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x89, 0x47};
    llc.insert(llc.end(), gn.begin(), gn.end());
    llc.shrink_to_fit();
    const std::span<const uint8_t> ls(llc.data(), llc.size());
    const its_gn::result l = its_gn::parse_llc(ls);
    if (const char *e = its_check(l, ls))
        fail(e, size);
    if (!same(r, l, its_gn::llc_snap_len))
        fail("parse_llc differs from parse", size);
}

}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    run(data, size);
    return 0;
}

#ifndef KIS_UNIT_FUZZ
#include "its_vectors.h"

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
    for (const auto& v : its_vectors) {
        auto b = from_hex(v.llc_hex);
        seeds.emplace_back(b.begin() + its_gn::llc_snap_len, b.end());
    }

    // Header bytes the parser branches on, and lengths at their edges
    static const uint8_t pool[] = {0x00, 0x01, 0x02, 0x03, 0x10, 0x11, 0x12, 0x20, 0x21, 0x50, 0x51,
        0x7f, 0x80, 0x81, 0x82, 0x83, 0xff};

    for (unsigned i = 0; i < runs; i++) {
        std::vector<uint8_t> buf = seeds[rng() % seeds.size()];
        const unsigned edits = 1 + rng() % 4;
        for (unsigned e = 0; e < edits && !buf.empty(); e++) {
            const size_t at = rng() % buf.size();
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

    printf("its_geonet_fuzz: %u inputs\n", runs);
    return 0;
}
#endif
