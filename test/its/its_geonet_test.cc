/* Tests for its_geonet, the ITS-G5 GeoNetworking / BTP / IEEE 1609.2 envelope parser.
 *
 *   make test/its/its_geonet_test && test/its/its_geonet_test
 *
 * The vectors come from test/its/gen_its.py, whose output check_tshark.py compares with
 * tshark.  Each vector is also parsed at every captured length and with every single bit
 * flipped, from an exact-size heap copy so ASan sees any read past the captured bytes.
 */

#include "config.h"

#include <algorithm>
#include <array>
#include <cstdio>
#include <optional>
#include <string_view>
#include <vector>

#include "its_check.h"
#include "its_geonet.h"
#include "its_vectors.h"

using namespace its_gn;
using bytes = std::vector<uint8_t>;

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

static void fail(const char *vec, const char *what, size_t at = 0) {
    fprintf(stderr, "FAIL %s: %s (%zu)\n", vec, what, at);
    failures++;
}

static bytes from_hex(const char *h) {
    bytes b;
    auto nib = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
    for (size_t i = 0; h[i] && h[i + 1]; i += 2)
        b.push_back(static_cast<uint8_t>((nib(h[i]) << 4) | nib(h[i + 1])));
    return b;
}

static int64_t mac_value(const std::array<uint8_t, 6>& m) {
    int64_t v = 0;
    for (auto b : m)
        v = (v << 8) | b;
    return v;
}

static std::optional<int64_t> field(const result& r, std::string_view k, const std::array<uint8_t, 6>& tx) {
    const auto& pv = r.so_pv;
    if (k == "st") return ev(r.st);
    if (k == "version") return r.version;
    if (k == "bh_nh") return r.bh_nh;
    if (k == "rhl") return r.rhl;
    if (k == "ch_nh") return r.ch_nh;
    if (k == "ht") return r.ht;
    if (k == "hst") return r.hst;
    if (k == "mhl") return r.mhl;
    if (k == "pl_wire") return r.pl_wire;
    if (k == "so_pv_valid") return r.so_pv_valid;
    if (k == "manual") return pv.manual;
    if (k == "station_type") return pv.station_type;
    if (k == "mid") return mac_value(pv.mid);
    if (k == "tst") return pv.tst;
    if (k == "lat") return pv.lat;
    if (k == "lon") return pv.lon;
    if (k == "pai") return pv.pai;
    if (k == "speed") return pv.speed;
    if (k == "heading") return pv.heading;
    if (k == "payload_offset") return static_cast<int64_t>(r.payload_offset);
    if (k == "payload_len") return static_cast<int64_t>(r.payload_len);
    if (k == "payload_cut") return r.payload_cut;
    if (k == "sec") return ev(r.sec);
    if (k == "hash_id") return r.hash_id;
    if (k == "sec_inner_wire") return static_cast<int64_t>(r.sec_inner_wire);
    if (k == "sec_inner_cut") return r.sec_inner_cut;
    if (k == "psid_valid") return r.psid_valid;
    if (k == "psid") return r.psid;
    if (k == "btp") return ev(r.btp);
    if (k == "btp_valid") return r.btp_valid;
    if (k == "btp_dst_port") return r.btp_dst_port;
    if (k == "btp_src_port") return r.btp_src_port;
    if (k == "btp_dst_port_info") return r.btp_dst_port_info;
    if (k == "pdu_offset") return static_cast<int64_t>(r.pdu_offset);
    if (k == "pdu_len") return static_cast<int64_t>(r.pdu_len);
    if (k == "origin") return ev(attribute(r, tx));
    return std::nullopt;
}

static result parse_copy(const bytes& b, size_t n) {
    bytes c(b.begin(), b.begin() + static_cast<std::ptrdiff_t>(n));
    c.shrink_to_fit();
    return parse(std::span<const uint8_t>(c.data(), c.size()));
}

static void check_invariants(const char *name, const result& r, std::span<const uint8_t> in, size_t at) {
    if (const char *e = its_check(r, in))
        fail(name, e, at);
}

// The expected fields of each generated vector, through parse and through parse_llc
static void test_vectors() {
    size_t n_ok = 0;
    for (const auto& v : its_vectors) {
        const bytes llc = from_hex(v.llc_hex);
        CHECK(llc.size() >= llc_snap_len);
        const bytes gn(llc.begin() + llc_snap_len, llc.end());

        const result r = parse_copy(gn, gn.size());
        check_invariants(v.name, r, gn, gn.size());
        const result l = parse_llc(std::span<const uint8_t>(llc.data(), llc.size()));
        check_invariants(v.name, l, llc, llc.size());

        // A not_gn vector is about its LLC header; the rest describe the GN packet
        const bool llc_case = std::string_view(v.name) == "wsmp_ethertype";
        for (const auto& e : v.expect) {
            const auto got = field(llc_case ? l : r, e.key, v.tx);
            if (!got) {
                fail(v.name, e.key);
            } else if (*got != e.value) {
                fprintf(stderr, "FAIL %s: %s = %lld, want %lld\n", v.name, e.key,
                        static_cast<long long>(*got), static_cast<long long>(e.value));
                failures++;
            }
        }
        if (r.st == status::ok)
            n_ok++;

        if (llc_case) {
            CHECK(l.st == status::not_gn);
            continue;
        }
        CHECK(l.st == r.st);
        if (l.st == status::ok) {
            CHECK(l.payload_offset == r.payload_offset + llc_snap_len);
            CHECK(l.payload_len == r.payload_len);
            CHECK(l.pdu_offset == (r.btp_valid ? r.pdu_offset + llc_snap_len : 0));
            CHECK(l.pdu_len == r.pdu_len);
            CHECK(l.psid_valid == r.psid_valid && l.psid == r.psid);
            CHECK(l.so_pv.mid == r.so_pv.mid && l.so_pv.lat == r.so_pv.lat);
        }
    }
    printf("vectors: %zu, %zu parse ok\n", its_vectors.size(), n_ok);
    CHECK(n_ok >= 30);
}

// Every captured length of every vector: headers cut short are truncated, never misread; once
// the headers fit, the payload is exactly what was captured of it
static void test_truncation() {
    size_t cuts = 0;
    for (const auto& v : its_vectors) {
        const bytes llc = from_hex(v.llc_hex);
        const bytes gn(llc.begin() + llc_snap_len, llc.end());
        const result full = parse_copy(gn, gn.size());

        for (size_t n = 0; n <= gn.size(); n++) {
            bytes c(gn.begin(), gn.begin() + static_cast<std::ptrdiff_t>(n));
            c.shrink_to_fit();
            const std::span<const uint8_t> s(c.data(), c.size());
            const result r = parse(s);
            check_invariants(v.name, r, s, n);
            cuts++;

            if (r.psid_valid && (!full.psid_valid || r.psid != full.psid))
                fail(v.name, "psid at a cut differs from the full packet", n);

            if (full.st != status::ok)
                continue;

            if (n < full.payload_offset) {
                if (r.st != status::truncated)
                    fail(v.name, "headers cut but not truncated", n);
                continue;
            }
            if (r.st != status::ok) {
                fail(v.name, "headers captured but not ok", n);
                continue;
            }
            const size_t got_payload = n - full.payload_offset;
            if (r.payload_offset != full.payload_offset ||
                    r.payload_len != std::min(full.payload_len, got_payload))
                fail(v.name, "payload at a cut", n);
            if (r.pl_wire != full.pl_wire || r.so_pv.lat != full.so_pv.lat || r.so_pv.mid != full.so_pv.mid ||
                    r.so_pv.heading != full.so_pv.heading || r.so_pv.speed != full.so_pv.speed)
                fail(v.name, "header field at a cut", n);
            if (r.btp_valid && (r.btp_dst_port != full.btp_dst_port || r.btp_src_port != full.btp_src_port))
                fail(v.name, "BTP port at a cut", n);
        }
    }
    printf("truncation: %zu cuts\n", cuts);
}

// Every single-bit flip of every vector keeps the invariants
static void test_bit_flips() {
    size_t flips = 0;
    size_t ok = 0;
    for (const auto& v : its_vectors) {
        const bytes llc = from_hex(v.llc_hex);
        const bytes gn(llc.begin() + llc_snap_len, llc.end());
        for (size_t i = 0; i < gn.size() * 8; i++) {
            bytes c = gn;
            c.shrink_to_fit();
            c[i / 8] ^= static_cast<uint8_t>(1u << (i % 8));
            const std::span<const uint8_t> s(c.data(), c.size());
            const result r = parse(s);
            check_invariants(v.name, r, s, i);
            flips++;
            if (r.st == status::ok)
                ok++;
        }
    }
    printf("bit flips: %zu, %zu still parse ok\n", flips, ok);
}

static const result& vector_result(const char *name, std::array<uint8_t, 6>& tx) {
    static result r;
    for (const auto& v : its_vectors) {
        if (std::string_view(v.name) != name)
            continue;
        const bytes llc = from_hex(v.llc_hex);
        r = parse(std::span<const uint8_t>(llc.data() + llc_snap_len, llc.size() - llc_snap_len));
        tx = v.tx;
        return r;
    }
    fail(name, "no such vector");
    r = result{};
    return r;
}

static void test_attribute() {
    std::array<uint8_t, 6> tx{};
    result r = vector_result("gbc_0", tx);
    CHECK(r.st == status::ok && r.rhl == 10 && r.mhl == 10);
    CHECK(attribute(r, tx) == origin::transmitter);

    // MID of another station, the same bytes but one bit off
    auto other = tx;
    other[5] ^= 0x01;
    CHECK(attribute(r, other) == origin::forwarded);
    other = tx;
    other[0] ^= 0x80;
    CHECK(attribute(r, other) == origin::forwarded);

    r.rhl = 9;
    CHECK(attribute(r, tx) == origin::forwarded);
    r.rhl = 0;
    CHECK(attribute(r, tx) == origin::forwarded);
    r.rhl = 11;
    CHECK(attribute(r, tx) == origin::invalid);
    r.rhl = 10;
    r.so_pv_valid = false;
    CHECK(attribute(r, tx) == origin::invalid);
    r.so_pv_valid = true;
    for (auto s : {status::not_gn, status::truncated, status::bad_version, status::secured_undecoded,
            status::unknown_header}) {
        r.st = s;
        CHECK(attribute(r, tx) == origin::invalid);
    }

    // The forwarded TSB and the GUC carry a DE PV of STA3; only the SO PV is ever used
    r = vector_result("tsb_multi_forwarded", tx);
    CHECK(attribute(r, tx) == origin::forwarded);
    r = vector_result("guc", tx);
    CHECK(attribute(r, tx) == origin::transmitter);
    CHECK(r.so_pv.mid == tx);
    r = vector_result("ls_reply", tx);
    CHECK(r.so_pv.mid == tx);
    r = vector_result("ls_request", tx);
    CHECK(r.so_pv.mid == tx);
}

static void test_speed() {
    CHECK(speed_from_wire(0x0000) == 0);
    CHECK(speed_from_wire(0x0001) == 1);
    CHECK(speed_from_wire(0x3fff) == 16383);
    CHECK(speed_from_wire(0x4000) == -16384);
    CHECK(speed_from_wire(0x7fff) == -1);
    CHECK(speed_from_wire(0x7f6a) == -150);
    // The PAI bit isn't part of the speed
    CHECK(speed_from_wire(0x8001) == 1);
    CHECK(speed_from_wire(0xffff) == -1);
    CHECK(speed_from_wire(0xc000) == -16384);
}

static void test_header_table() {
    size_t defined = 0;
    for (unsigned ht = 0; ht < 16; ht++) {
        for (unsigned hst = 0; hst < 16; hst++) {
            const size_t n = extended_header_len(static_cast<uint8_t>(ht), static_cast<uint8_t>(hst));
            if (n == 0)
                continue;
            defined++;
            CHECK(so_pv_offset(static_cast<uint8_t>(ht), static_cast<uint8_t>(hst)) + long_pv_len <= n);
        }
    }
    CHECK(defined == 12);
    CHECK(extended_header_len(ht_beacon, 0) == 24);
    CHECK(extended_header_len(ht_guc, 0) == 48);
    CHECK(extended_header_len(ht_gac, 2) == 44);
    CHECK(extended_header_len(ht_gbc, 1) == 44);
    CHECK(extended_header_len(ht_tsb, 0) == 28);
    CHECK(extended_header_len(ht_tsb, 1) == 28);
    CHECK(extended_header_len(ht_ls, 0) == 36);
    CHECK(extended_header_len(ht_ls, 1) == 48);
    CHECK(extended_header_len(ht_gbc, 3) == 0);
    CHECK(extended_header_len(0, 0) == 0);
    CHECK(extended_header_len(7, 0) == 0);
    CHECK(so_pv_offset(ht_tsb, 0) == 0 && so_pv_offset(ht_tsb, 1) == 4 && so_pv_offset(ht_beacon, 0) == 0);
}

static void test_llc() {
    const bytes snap_gn{0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x89, 0x47};
    for (size_t n = 0; n < snap_gn.size(); n++) {
        bytes c(snap_gn.begin(), snap_gn.begin() + static_cast<std::ptrdiff_t>(n));
        CHECK(parse_llc(std::span<const uint8_t>(c.data(), c.size())).st == status::not_gn);
    }
    // SNAP alone is a GN packet with no basic header
    CHECK(parse_llc(std::span<const uint8_t>(snap_gn.data(), snap_gn.size())).st == status::truncated);

    for (size_t i = 0; i < snap_gn.size(); i++) {
        bytes c = snap_gn;
        c[i] ^= 0x01;
        CHECK(parse_llc(std::span<const uint8_t>(c.data(), c.size())).st == status::not_gn);
    }
    // 802.1H bridge tunnel OUI and WSMP
    const bytes tunnel{0xaa, 0xaa, 0x03, 0x00, 0x00, 0xf8, 0x89, 0x47, 0x11, 0, 0, 1};
    CHECK(parse_llc(std::span<const uint8_t>(tunnel.data(), tunnel.size())).st == status::not_gn);
    const bytes wsmp{0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x88, 0xdc, 0x03, 0x00};
    CHECK(parse_llc(std::span<const uint8_t>(wsmp.data(), wsmp.size())).st == status::not_gn);

    CHECK(parse(std::span<const uint8_t>()).st == status::truncated);
}

int main() {
    test_vectors();
    test_truncation();
    test_bit_flips();
    test_attribute();
    test_speed();
    test_header_table();
    test_llc();

    if (failures) {
        printf("its_geonet_test: %d failures\n", failures);
        return 1;
    }
    printf("its_geonet_test: all passed\n");
    return 0;
}
