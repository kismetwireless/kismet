/* Tests for its_uper, the bounded UPER decoder of the ITS PDU header, CAM and DENM prefixes.
 *
 *   make test/its/its_uper_test && test/its/its_uper_test
 *
 * The vectors come from test/its/gen_uper.py, whose output check_tshark_uper.py compares with
 * tshark.  Each vector is also decoded cut at every bit, from exact-size heap copies cut at every
 * byte (so ASan sees any read past the end), and with every single bit flipped.
 */

#include "config.h"

#include <array>
#include <cstdio>
#include <optional>
#include <string_view>
#include <vector>

#include "its_uper.h"
#include "its_uper_check.h"
#include "its_uper_vectors.h"
#include "phy_80211_its.h"

using namespace its_uper;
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

static void put_pos(std::vector<std::pair<std::string_view, int64_t>>& f,
        const std::array<std::string_view, 7>& names, const reference_position& p) {
    const int64_t vals[] = {p.lat, p.lon, p.semi_major, p.semi_minor, p.semi_major_orientation,
        p.altitude, p.altitude_confidence};
    for (size_t i = 0; i < names.size(); i++)
        f.emplace_back(names[i], vals[i]);
}

constexpr std::array<std::string_view, 7> cam_pos_keys = {"cam_lat", "cam_lon", "cam_semi_major",
    "cam_semi_minor", "cam_semi_major_orientation", "cam_altitude", "cam_altitude_confidence"};
constexpr std::array<std::string_view, 7> denm_pos_keys = {"denm_event_lat", "denm_event_lon",
    "denm_event_semi_major", "denm_event_semi_minor", "denm_event_semi_major_orientation",
    "denm_event_altitude", "denm_event_altitude_confidence"};

// Every field of a result, by the generator's key names
static std::vector<std::pair<std::string_view, int64_t>> fields(const result& r) {
    const auto& c = r.cam;
    const auto& d = r.denm;
    std::vector<std::pair<std::string_view, int64_t>> f = {
        {"st", static_cast<int64_t>(r.st)}, {"kind", static_cast<int64_t>(r.kind)},
        {"header_valid", r.header_valid}, {"protocol_version", r.hdr.protocol_version},
        {"message_id", r.hdr.message_id}, {"station_id", r.hdr.station_id},
        {"stopped_at_extension", r.stopped_at_extension}, {"bits_read", static_cast<int64_t>(r.bits_read)},
        {"cam_generation_valid", c.generation_valid}, {"cam_generation_delta_time", c.generation_delta_time},
        {"cam_basic_valid", c.basic_valid}, {"cam_station_type", c.station_type},
        {"cam_hf_valid", c.hf_valid}, {"cam_hf_vehicle", c.hf_vehicle}, {"cam_heading", c.heading},
        {"cam_heading_confidence", c.heading_confidence}, {"cam_speed", c.speed},
        {"cam_speed_confidence", c.speed_confidence},
        {"denm_originator_valid", r.denm_originator_valid}, {"denm_originator", r.denm_originator},
        {"denm_management_valid", d.management_valid}, {"denm_action_station_id", d.action_station_id},
        {"denm_action_sequence", d.action_sequence},
        {"denm_detection_time", static_cast<int64_t>(d.detection_time)},
        {"denm_reference_time", static_cast<int64_t>(d.reference_time)},
        {"denm_termination_present", d.termination_present}, {"denm_termination", d.termination},
        {"denm_awareness_distance_present", d.awareness_distance_present},
        {"denm_awareness_distance", d.awareness_distance},
        {"denm_traffic_direction_present", d.traffic_direction_present},
        {"denm_traffic_direction", d.traffic_direction}, {"denm_validity_duration", d.validity_duration},
        {"denm_transmission_interval_present", d.transmission_interval_present},
        {"denm_transmission_interval", d.transmission_interval}, {"denm_station_type", d.station_type},
        {"denm_situation_present", d.situation_present}, {"denm_situation_valid", d.situation_valid},
        {"denm_information_quality", d.information_quality}, {"denm_cause", d.cause},
        {"denm_subcause", d.subcause},
    };
    put_pos(f, cam_pos_keys, c.position);
    put_pos(f, denm_pos_keys, d.event_position);
    return f;
}

static std::optional<int64_t> field(const result& r, const std::string_view& k) {
    for (const auto& [name, v] : fields(r))
        if (name == k)
            return v;
    return std::nullopt;
}

static bool same(const result& a, const result& b) {
    const auto fa = fields(a);
    const auto fb = fields(b);
    for (size_t i = 0; i < fa.size(); i++)
        if (fa[i].second != fb[i].second)
            return false;
    return true;
}

// Flags a vector must have only when it lists them
constexpr std::string_view flags[] = {"header_valid", "stopped_at_extension", "cam_generation_valid",
    "cam_basic_valid", "cam_hf_valid", "cam_hf_vehicle", "denm_management_valid", "denm_situation_valid"};

static void test_bit_reader() {
    const bytes b = {0xa5, 0x3c, 0xff, 0x00, 0x81, 0x7e, 0x12, 0x34};
    uint32_t v = 0;
    uint64_t w = 0;
    int64_t s = 0;

    bit_reader br(b);
    CHECK(br.bits_left() == 64);
    CHECK(br.read(0, v) == status::ok && v == 0 && br.position() == 0);
    CHECK(br.read(3, v) == status::ok && v == 0x5);
    // Across a byte boundary: 00101 0011
    CHECK(br.read(9, v) == status::ok && v == 0x53);
    CHECK(br.read(32, v) == status::ok && v == 0xcff00817u);
    CHECK(br.read(33, v) == status::bad_value && br.position() == 44);
    // 20 left: a read of 21 consumes nothing
    CHECK(br.read(21, v) == status::truncated && br.position() == 44);
    CHECK(br.read(20, v) == status::ok && v == 0xe1234u && br.bits_left() == 0);
    bool bit = true;
    CHECK(br.read_bit(bit) == status::truncated);

    // 32 bits ending exactly at the end
    bit_reader end(std::span<const uint8_t>(b).subspan(4));
    CHECK(end.read(32, v) == status::ok && v == 0x817e1234u && end.bits_left() == 0);

    // Wide reads: 42 bits as 10 + 32
    bit_reader wide(b);
    CHECK(wide.read_wide(42, w) == status::ok && w == 0x294f3fc0205ULL && wide.position() == 42);
    CHECK(wide.read_wide(23, w) == status::truncated && wide.position() == 42);
    CHECK(wide.read_wide(65, w) == status::bad_value);
    bit_reader wide64(b);
    CHECK(wide64.read_wide(64, w) == status::ok && w == 0xa53cff00817e1234ULL);

    // Limited to fewer bits than the span; a limit past the span is the span
    bit_reader lim(b, 5);
    CHECK(lim.bits_left() == 5 && lim.read(6, v) == status::truncated && lim.read(5, v) == status::ok && v == 0x14);
    bit_reader over(std::span<const uint8_t>(b).first(1), 1000);
    CHECK(over.bits_left() == 8);
    bit_reader empty(std::span<const uint8_t>{});
    CHECK(empty.bits_left() == 0 && empty.read(1, v) == status::truncated && empty.read(0, v) == status::ok);

    // Constrained: offsets from lb in bit_width(ub - lb) bits
    const bytes c = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    bit_reader one(c);
    CHECK(one.read_constrained(5, 5, s) == status::ok && s == 5 && one.position() == 0);
    // 0..2 in 2 bits: 3 is past the range, and still consumed
    CHECK(one.read_constrained(0, 2, s) == status::bad_value && one.position() == 2);
    CHECK(one.read_constrained(-1, 2, s) == status::ok && s == 2 && one.position() == 4);
    CHECK(one.read_constrained(3, 2, s) == status::bad_value && one.position() == 4);
    // 1..127: 7 bits, 127 offset is 128
    bit_reader conf(c);
    CHECK(conf.read_constrained(1, 127, s) == status::bad_value && conf.position() == 7);
    // Latitude: 31 bits; all ones is past 900000001
    bit_reader lat(c);
    CHECK(lat.read_constrained(latitude_min, latitude_max, s) == status::bad_value && lat.position() == 31);
    // Longitude: 32 bits; all ones is 2^32 - 1 - 1800000000, past 1800000001
    bit_reader lon(c);
    CHECK(lon.read_constrained(longitude_min, longitude_max, s) == status::bad_value && lon.position() == 32);
    const bytes z = {0x00, 0x00, 0x00, 0x00};
    bit_reader low(z);
    CHECK(low.read_constrained(longitude_min, longitude_max, s) == status::ok && s == longitude_min);
}

// TimestampIts: 42 bits, composed of a 10-bit and a 32-bit read
static void test_timestamps() {
    auto enc = [](uint64_t v) {
        // 42 bits, MSB first, then 6 bits of padding
        uint64_t x = v << 22;
        bytes b(6);
        for (size_t i = 0; i < b.size(); i++)
            b[i] = static_cast<uint8_t>(x >> (56 - 8 * i));
        return b;
    };

    for (uint64_t t : {uint64_t{0}, uint64_t{1}, uint64_t{1} << 32, (uint64_t{1} << 32) - 1,
            (uint64_t{1} << 32) + 1, uint64_t{0x0123456789}, (uint64_t{1} << 42) - 1}) {
        const auto b = enc(t);
        bit_reader br(b);
        int64_t v = -1;
        CHECK(br.read_constrained(0, timestamp_its_max, v) == status::ok);
        CHECK(static_cast<uint64_t>(v) == t);
        CHECK(br.position() == 42);

        bit_reader cut(b, 41);
        CHECK(cut.read_constrained(0, timestamp_its_max, v) == status::truncated && cut.position() == 0);
    }
}

static void test_vectors() {
    for (const auto& v : uper_vectors) {
        const auto pdu = from_hex(v.pdu_hex);
        const auto r = decode(pdu, v.port);

        if (const char *bad = uper_invariants(r, pdu.size() * 8, v.port))
            fail(v.name, bad);

        for (const auto& e : v.expect) {
            const auto got = field(r, e.key);
            if (!got.has_value()) {
                fprintf(stderr, "FAIL %s: unknown key %s\n", v.name, e.key);
                failures++;
            } else if (*got != e.value) {
                fprintf(stderr, "FAIL %s: %s = %lld, want %lld\n", v.name, e.key,
                        static_cast<long long>(*got), static_cast<long long>(e.value));
                failures++;
            }
        }

        for (auto f : flags) {
            bool listed = false;
            for (const auto& e : v.expect)
                if (e.key == f)
                    listed = true;
            if (!listed && field(r, f).value_or(0) != 0) {
                fprintf(stderr, "FAIL %s: %.*s set\n", v.name, static_cast<int>(f.size()), f.data());
                failures++;
            }
        }

        // decode is decode_bits over the whole span
        if (!same(r, decode_bits(pdu, pdu.size() * 8, v.port)))
            fail(v.name, "decode and decode_bits differ");
    }
}

// What a cut decode kept is what the whole decode has
static bool kept_subset(const result& cut, const result& full) {
    if (cut.header_valid && (!full.header_valid || cut.hdr.station_id != full.hdr.station_id))
        return false;

    const auto& c = cut.cam;
    const auto& f = full.cam;
    if (c.generation_valid && (!f.generation_valid || c.generation_delta_time != f.generation_delta_time))
        return false;
    if (c.basic_valid && (!f.basic_valid || c.station_type != f.station_type || c.position.lat != f.position.lat ||
            c.position.altitude != f.position.altitude))
        return false;
    if (c.hf_valid && (!f.hf_valid || c.heading != f.heading || c.speed != f.speed))
        return false;

    const auto& d = cut.denm;
    const auto& g = full.denm;
    if (cut.denm_originator_valid && (!full.denm_originator_valid || cut.denm_originator != full.denm_originator))
        return false;
    if (d.management_valid && (!g.management_valid || d.detection_time != g.detection_time ||
            d.reference_time != g.reference_time || d.station_type != g.station_type))
        return false;
    if (d.situation_valid && (!g.situation_valid || d.cause != g.cause || d.subcause != g.subcause))
        return false;

    return true;
}

static void test_truncation() {
    size_t cuts = 0;

    for (const auto& v : uper_vectors) {
        const auto pdu = from_hex(v.pdu_hex);
        const auto full = decode(pdu, v.port);

        // Every bit
        for (size_t n = 0; n <= pdu.size() * 8; n++) {
            const auto r = decode_bits(pdu, n, v.port);
            cuts++;

            if (const char *bad = uper_invariants(r, n, v.port)) {
                fail(v.name, bad, n);
                continue;
            }

            if (n >= full.bits_read) {
                if (!same(r, full))
                    fail(v.name, "cut after what was read changed the result", n);
            } else {
                if (r.st != status::truncated)
                    fail(v.name, "cut before the end not truncated", n);
                if (!kept_subset(r, full))
                    fail(v.name, "cut decode kept a value the whole one doesn't have", n);
            }
        }

        // Every byte, from an exact-size heap copy
        for (size_t n = 0; n <= pdu.size(); n++) {
            const bytes cut(pdu.begin(), pdu.begin() + static_cast<std::ptrdiff_t>(n));
            const auto r = decode(cut, v.port);
            if (!same(r, decode_bits(pdu, n * 8, v.port)))
                fail(v.name, "byte cut differs from bit cut", n);
        }
    }

    printf("truncation: %zu cuts\n", cuts);
}

static void test_bit_flips() {
    size_t flips = 0, ok = 0;

    for (const auto& v : uper_vectors) {
        const auto pdu = from_hex(v.pdu_hex);

        for (size_t i = 0; i < pdu.size() * 8; i++) {
            bytes b(pdu);
            b[i / 8] ^= static_cast<uint8_t>(0x80 >> (i % 8));
            const auto r = decode(b, v.port);
            flips++;
            if (r.st == status::ok)
                ok++;
            if (const char *bad = uper_invariants(r, b.size() * 8, v.port))
                fail(v.name, bad, i);
        }
    }

    printf("bit flips: %zu, %zu still decode ok\n", flips, ok);
}

// An unsigned CAM or DENM counts from its header on, wherever it's cut and whatever its version; a
// DENM repeated for another station stops counting once the originator is read
static void test_unsigned_cuts() {
    using dot11_its::summarize;
    using dot11_its::unsigned_message;
    constexpr auto none = its_gn::security::none;

    size_t own = 0, repeated = 0, versions = 0;

    for (const auto& v : uper_vectors) {
        const auto pdu = from_hex(v.pdu_hex);
        const auto full = decode(pdu, v.port);

        if (!full.header_valid || full.kind == message::other)
            continue;

        if (full.st == status::unknown_version)
            versions++;

        const bool other = full.denm_originator_valid && full.denm_originator != full.hdr.station_id;
        (other ? repeated : own)++;

        for (size_t n = 0; n <= pdu.size() * 8; n++) {
            const bool want = n >= 48 && !(other && n >= 89);
            if (unsigned_message(none, summarize(decode_bits(pdu, n, v.port))) != want)
                fail(v.name, "unsigned message", n);
        }

        // The same DENM with another originator: bits 57 to 88, all in a 16 byte prefix
        if (full.denm_originator_valid && !other) {
            bytes b(pdu);
            b[8] ^= 0xff;
            CHECK(!unsigned_message(none, summarize(decode(b, v.port))));
            CHECK(!unsigned_message(none, summarize(decode_bits(b, 89, v.port))));
            CHECK(unsigned_message(none, summarize(decode_bits(b, 88, v.port))));
        }
    }

    CHECK(own > 0 && versions > 0);
    printf("unsigned cuts: %zu own, %zu repeated, %zu of an unknown version\n", own, repeated, versions);
}

// Every port: the counted message (dot11_its) and the decoded header (its_uper) agree
static void test_ports() {
    for (unsigned int p = 0; p <= 0xffff; p++) {
        const auto port = static_cast<uint16_t>(p);
        const auto counted = dot11_its::message_from_port(port);
        const auto id = message_id_for_port(port);

        if ((counted == dot11_its::its_message::other) != (id == 0))
            fail("ports", "dot11_its and its_uper disagree", p);
    }

    CHECK(message_id_for_port(2001) == message_id_cam);
    CHECK(message_id_for_port(2002) == message_id_denm);
    CHECK(decode(bytes{}, 0).st == status::not_decoded);
}

int main() {
    test_bit_reader();
    test_timestamps();
    test_vectors();
    test_truncation();
    test_unsigned_cuts();
    test_bit_flips();
    test_ports();

    printf("vectors: %zu\n", uper_vectors.size());

    if (failures) {
        printf("its_uper_test: %d failures\n", failures);
        return 1;
    }
    printf("its_uper_test: all passed\n");
    return 0;
}
