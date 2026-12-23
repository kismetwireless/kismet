/* Tests for the OWE public key curve check and its budget (dot11_owe_point.h): the curve
 * tables and verdicts against OpenSSL's EC_GROUP and EC_POINT, edge values, the error queue,
 * concurrent checks, the per-second budget, the per-source budget table and its skip log, and a
 * micro-benchmark per group.
 *
 *   make test/dot11_mtwifi/owe_point_test && test/dot11_mtwifi/owe_point_test
 *   unit.sh <tree> test/dot11_mtwifi/owe_point_test.cc --src dot11_owe_point.cc --libs -lcrypto
 */

#include "config.h"

#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <memory>
#include <random>
#include <thread>
#include <vector>

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/obj_mac.h>

#include "dot11_owe_point.h"

using namespace dot11_ids;

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

using bytes = std::vector<uint8_t>;

struct test_group {
    uint16_t group;
    int nid;
    size_t len;
};

static constexpr test_group groups[] = {
    {19, NID_X9_62_prime256v1, 32},
    {20, NID_secp384r1, 48},
    {21, NID_secp521r1, 66},
};

struct ec_group_free { void operator()(EC_GROUP *g) const { EC_GROUP_free(g); } };
struct ec_point_free { void operator()(EC_POINT *p) const { EC_POINT_free(p); } };
struct bn_free { void operator()(BIGNUM *b) const { BN_free(b); } };
struct bn_ctx_free { void operator()(BN_CTX *c) const { BN_CTX_free(c); } };

using ec_group_ptr = std::unique_ptr<EC_GROUP, ec_group_free>;
using bn_ptr = std::unique_ptr<BIGNUM, bn_free>;

static bytes small(uint64_t v, size_t len) {
    bytes r(len, 0);
    for (size_t i = 0; i < 8 && i < len; i++)
        r[len - 1 - i] = static_cast<uint8_t>(v >> (8 * i));
    return r;
}

static bytes from_span(std::span<const uint8_t> s) {
    return bytes(s.begin(), s.end());
}

// v + d (d may be negative), big endian of the same size, wrapping
static bytes add(bytes v, int d) {
    if (d >= 0) {
        for (int k = 0; k < d; k++)
            for (size_t i = v.size(); i-- > 0; )
                if (++v[i] != 0)
                    break;
    } else {
        for (int k = 0; k < -d; k++)
            for (size_t i = v.size(); i-- > 0; )
                if (v[i]-- != 0)
                    break;
    }
    return v;
}

static bytes bn_bytes(const BIGNUM *b, size_t len) {
    bytes r(len, 0);
    if (BN_bn2binpad(b, r.data(), static_cast<int>(len)) != static_cast<int>(len))
        r.clear();
    return r;
}

// Whether a point with this x (below p) exists, by OpenSSL's point decompression
static bool ref_on_curve(const EC_GROUP *g, const bytes& x) {
    std::unique_ptr<BN_CTX, bn_ctx_free> ctx(BN_CTX_new());
    std::unique_ptr<EC_POINT, ec_point_free> pt(EC_POINT_new(g));
    bn_ptr bx(BN_bin2bn(x.data(), static_cast<int>(x.size()), nullptr));
    const bool on = EC_POINT_set_compressed_coordinates(g, pt.get(), bx.get(), 0, ctx.get()) == 1;
    ERR_clear_error();
    return on;
}

static owe_point_fault check(uint16_t group, const bytes& x) {
    return check_owe_point(group, std::span<const uint8_t>(x.data(), x.size()));
}

static void test_tables() {
    for (const auto& t : groups) {
        const auto c = owe_curve_for(t.group);
        CHECK(c.has_value());
        if (!c.has_value())
            continue;
        CHECK(c->p.size() == t.len && c->b.size() == t.len);

        ec_group_ptr g(EC_GROUP_new_by_curve_name(t.nid));
        bn_ptr p(BN_new()), a(BN_new()), b(BN_new()), p3(BN_new());
        CHECK(g && EC_GROUP_get_curve(g.get(), p.get(), a.get(), b.get(), nullptr) == 1);
        CHECK(bn_bytes(p.get(), t.len) == from_span(c->p));
        CHECK(bn_bytes(b.get(), t.len) == from_span(c->b));
        // a = -3
        CHECK(BN_copy(p3.get(), p.get()) != nullptr && BN_sub_word(p3.get(), 3) == 1 && BN_cmp(a.get(), p3.get()) == 0);
    }

    CHECK(!owe_curve_for(0).has_value());
    CHECK(!owe_curve_for(22).has_value());
    CHECK(!owe_curve_for(0xffff).has_value());
}

static void test_field_element() {
    static constexpr std::array<uint8_t, 2> p = {0x01, 0x00};
    static_assert(owe_x_is_field_element(std::array<uint8_t, 2>{0x00, 0xff}, p));
    static_assert(!owe_x_is_field_element(std::array<uint8_t, 2>{0x01, 0x00}, p));
    static_assert(!owe_x_is_field_element(std::array<uint8_t, 2>{0x01, 0x01}, p));
    static_assert(!owe_x_is_field_element(std::array<uint8_t, 1>{0x00}, p));
    static_assert(!owe_x_is_field_element(std::span<const uint8_t>(), std::span<const uint8_t>()));
}

static void test_known() {
    for (const auto& t : groups) {
        const auto c = *owe_curve_for(t.group);
        const auto p = from_span(c.p);

        // The generator's x
        ec_group_ptr g(EC_GROUP_new_by_curve_name(t.nid));
        bn_ptr gx(BN_new());
        CHECK(EC_POINT_get_affine_coordinates(g.get(), EC_GROUP_get0_generator(g.get()), gx.get(), nullptr,
                    nullptr) == 1);
        CHECK(check(t.group, bn_bytes(gx.get(), t.len)) == owe_point_fault::none);

        CHECK(check(t.group, p) == owe_point_fault::x_not_field_element);
        CHECK(check(t.group, add(p, 1)) == owe_point_fault::x_not_field_element);
        CHECK(check(t.group, bytes(t.len, 0xff)) == owe_point_fault::x_not_field_element);
        // b is a residue on all three
        CHECK(check(t.group, small(0, t.len)) == owe_point_fault::none);
    }

    // The PoC's x, the smallest x >= 5 off P-256; the other values from a Python reference
    CHECK(check(19, small(7, 32)) == owe_point_fault::not_on_curve);
    CHECK(check(19, small(10, 32)) == owe_point_fault::not_on_curve);
    CHECK(check(19, small(5, 32)) == owe_point_fault::none);
    CHECK(check(19, small(6, 32)) == owe_point_fault::none);
    CHECK(check(19, add(from_span(detail::p256_p), -1)) == owe_point_fault::not_on_curve);
    CHECK(check(19, add(from_span(detail::p256_p), -2)) == owe_point_fault::not_on_curve);
    CHECK(check(20, small(5, 48)) == owe_point_fault::not_on_curve);
    CHECK(check(20, small(2, 48)) == owe_point_fault::none);
    CHECK(check(20, add(from_span(detail::p384_p), -1)) == owe_point_fault::none);
    CHECK(check(20, add(from_span(detail::p384_p), -2)) == owe_point_fault::not_on_curve);
    CHECK(check(21, small(5, 66)) == owe_point_fault::not_on_curve);
    CHECK(check(21, small(1, 66)) == owe_point_fault::none);
    CHECK(check(21, add(from_span(detail::p521_p), -1)) == owe_point_fault::none);
    CHECK(check(21, add(from_span(detail::p521_p), -2)) == owe_point_fault::none);
    // P-521: a top byte above 1 is past p
    auto big = small(5, 66);
    big[0] = 0x02;
    CHECK(check(21, big) == owe_point_fault::x_not_field_element);
}

static void test_sizes() {
    CHECK(check(19, small(7, 31)) == owe_point_fault::check_failed);
    CHECK(check(19, small(7, 33)) == owe_point_fault::check_failed);
    CHECK(check(19, small(7, 48)) == owe_point_fault::check_failed);
    CHECK(check(20, small(5, 32)) == owe_point_fault::check_failed);
    CHECK(check(21, small(5, 65)) == owe_point_fault::check_failed);
    CHECK(check(22, small(7, 32)) == owe_point_fault::check_failed);
    CHECK(check(0, bytes()) == owe_point_fault::check_failed);
    CHECK(check(19, bytes()) == owe_point_fault::check_failed);
}

// Random x per group against point decompression
static void test_random() {
    std::mt19937_64 rng(0x6f7765);

    for (const auto& t : groups) {
        ec_group_ptr g(EC_GROUP_new_by_curve_name(t.nid));
        const auto p = from_span(owe_curve_for(t.group)->p);
        size_t on = 0, off = 0, mismatch = 0;

        for (int i = 0; i < 1000; i++) {
            bytes x(t.len);
            for (auto& v : x)
                v = static_cast<uint8_t>(rng());
            if (t.group == 21)
                x[0] &= 0x01;

            const auto f = check(t.group, x);

            if (!owe_x_is_field_element(x, p)) {
                mismatch += f != owe_point_fault::x_not_field_element;
                continue;
            }

            const bool ref = ref_on_curve(g.get(), x);
            on += ref;
            off += !ref;
            mismatch += f != (ref ? owe_point_fault::none : owe_point_fault::not_on_curve);
        }

        CHECK(mismatch == 0);
        // About half of all x have a point
        CHECK(on > 400 && off > 400);
    }
}

static void test_error_queue() {
    ERR_clear_error();
    for (const auto& t : groups) {
        check(t.group, small(5, t.len));
        check(t.group, from_span(owe_curve_for(t.group)->p));
        check(t.group, small(5, t.len - 1));
    }
    CHECK(ERR_peek_error() == 0);

    // An error queued before the call stays
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    ERR_raise(ERR_LIB_USER, 1);
#else
    ERR_put_error(ERR_LIB_USER, 0, 1, __FILE__, __LINE__);
#endif
    const auto before = ERR_peek_error();
    CHECK(before != 0);
    check(19, small(7, 32));
    CHECK(ERR_peek_error() == before && ERR_peek_last_error() == before);
    ERR_clear_error();
}

struct case_x {
    uint16_t group;
    bytes x;
    owe_point_fault want;
};

static void test_threads() {
    std::mt19937_64 rng(0x746872);
    std::vector<case_x> cases;

    for (const auto& t : groups) {
        for (int i = 0; i < 64; i++) {
            bytes x(t.len);
            for (auto& v : x)
                v = static_cast<uint8_t>(rng());
            if (t.group == 21)
                x[0] &= 0x01;
            cases.push_back({t.group, x, check(t.group, x)});
        }
    }

    std::atomic<int> bad{0};
    std::vector<std::thread> threads;

    for (int n = 0; n < 8; n++) {
        threads.emplace_back([&cases, &bad, n]() {
            for (int round = 0; round < 4; round++)
                for (size_t i = n; i < cases.size() + n; i++) {
                    const auto& c = cases[i % cases.size()];
                    if (check(c.group, c.x) != c.want)
                        bad.fetch_add(1);
                }
        });
    }

    for (auto& th : threads)
        th.join();

    CHECK(bad.load() == 0);
}

static void test_budget() {
    static_assert(owe_point_budget_take(0, 100, 1).allowed);
    static_assert(!owe_point_budget_take(0, 100, 0).allowed);

    // Off
    auto s = owe_point_budget_take(0, 100, 0);
    CHECK(!s.allowed && s.word == 0);

    // Three a second
    uint64_t w = 0;
    for (int i = 0; i < 3; i++) {
        s = owe_point_budget_take(w, 100, 3);
        CHECK(s.allowed);
        w = s.word;
    }
    CHECK(w == ((uint64_t{100} << 32) | 3));
    s = owe_point_budget_take(w, 100, 3);
    CHECK(!s.allowed && s.word == w);

    // The next second starts over
    s = owe_point_budget_take(w, 101, 3);
    CHECK(s.allowed && s.word == ((uint64_t{101} << 32) | 1));
    w = (uint64_t{101} << 32) | 3;

    // A thread that read the clock a second or two early counts against the newer second
    s = owe_point_budget_take(w, 100, 3);
    CHECK(!s.allowed && s.word == w);
    s = owe_point_budget_take(w, 99, 3);
    CHECK(!s.allowed && s.word == w);
    s = owe_point_budget_take((uint64_t{101} << 32) | 1, 99, 3);
    CHECK(s.allowed && s.word == ((uint64_t{101} << 32) | 2));

    // A wall clock set back further starts over at the older second
    s = owe_point_budget_take(w, 98, 3);
    CHECK(s.allowed && s.word == ((uint64_t{98} << 32) | 1));
    s = owe_point_budget_take(w, 0, 3);
    CHECK(s.allowed && s.word == 1);

    // The cap: exactly the limit, the count never passes it
    w = 0;
    size_t allowed = 0;
    for (int i = 0; i < 100'005; i++) {
        s = owe_point_budget_take(w, 7, 100'000);
        allowed += s.allowed;
        w = s.word;
    }
    CHECK(allowed == 100'000 && w == ((uint64_t{7} << 32) | 100'000));

    // No wrap at the top of the count or the clock
    s = owe_point_budget_take((uint64_t{5} << 32) | UINT32_MAX, 5, UINT32_MAX);
    CHECK(!s.allowed);
    s = owe_point_budget_take((uint64_t{5} << 32) | 3, UINT32_MAX, 3);
    CHECK(s.allowed && s.word == ((uint64_t{UINT32_MAX} << 32) | 1));
    s = owe_point_budget_take((uint64_t{UINT32_MAX} << 32) | 3, 0, 3);
    CHECK(s.allowed && s.word == 1);
}

// Eight threads on one word take exactly the limit in a second
static void test_budget_threads() {
    std::atomic<uint64_t> budget{0};
    std::atomic<size_t> allowed{0};
    std::vector<std::thread> threads;

    for (int n = 0; n < 8; n++) {
        threads.emplace_back([&budget, &allowed]() {
            for (int i = 0; i < 10'000; i++)
                if (owe_point_budget_try(budget, 500, 1000))
                    allowed.fetch_add(1);
        });
    }

    for (auto& th : threads)
        th.join();

    CHECK(allowed.load() == 1000);
    CHECK(budget.load() == ((uint64_t{500} << 32) | 1000));
    CHECK(!owe_point_budget_try(budget, 500, 1000));
    CHECK(owe_point_budget_try(budget, 501, 1000));
}

static void test_source_budgets() {
    constexpr auto overflow = owe_point_budgets::overflow_slot;

    // A flood on one source doesn't use up another's budget
    owe_point_budgets b;
    size_t a_allowed = 0;
    for (int i = 0; i < 10; i++)
        a_allowed += b.take(11, 100, 3).allowed;
    CHECK(a_allowed == 3);
    CHECK(b.take(12, 100, 3).allowed);
    CHECK(!b.take(11, 100, 3).allowed);
    CHECK(b.take(11, 101, 3).allowed);

    // A source keeps the slot it claimed
    const auto r1 = b.take(77, 100, 3);
    const auto r2 = b.take(77, 100, 3);
    CHECK(r1.claimed && !r2.claimed && r1.slot == r2.slot && r1.slot != overflow);

    // Keys equal mod the table size get slots of their own; past the table, sources share the
    // overflow slot
    owe_point_budgets c;
    std::vector<bool> used(owe_point_budgets::slot_count, false);
    size_t distinct = 0;
    for (uint32_t k = 0; k < owe_point_budgets::source_slots; k++) {
        const auto r = c.take(5 + k * owe_point_budgets::source_slots, 1, 1);
        CHECK(r.claimed && r.allowed && r.slot != overflow);
        distinct += !used[r.slot];
        used[r.slot] = true;
    }
    CHECK(distinct == owe_point_budgets::source_slots);
    const auto o1 = c.take(999'999, 1, 1);
    const auto o2 = c.take(123'456, 1, 1);
    CHECK(o1.slot == overflow && !o1.claimed && o1.allowed);
    CHECK(o2.slot == overflow && !o2.allowed);
    // An earlier source still finds its own slot
    CHECK(c.take(5, 2, 1).slot != overflow);

    // The ends of the key range
    owe_point_budgets d;
    const auto z = d.take(0, 1, 1);
    const auto m = d.take(UINT32_MAX, 1, 1);
    CHECK(z.claimed && m.claimed && z.slot != m.slot);
}

// Skipped checks are counted per slot, reported once each, and turned into the log line
static void test_skips() {
    owe_point_budgets b;
    for (int i = 0; i < 5; i++)
        b.take(11, 100, 2);
    b.take(12, 100, 2);

    auto s = b.skipped_since_last();
    CHECK(s.size() == 1);
    if (s.size() == 1) {
        CHECK(s[0].count == 3 && s[0].source_key == 11u);
        CHECK(owe_point_skip_text(s[0], "wlan0 (5FE308BD-0000-0000-0000-000000000001)", 2) ==
                "Wi-Fi skipped the OWE public key curve check of 3 requests from capture source wlan0 "
                "(5FE308BD-0000-0000-0000-000000000001), over its limit of 2 a second "
                "(dot11.ids.owe_point_checks); OWEDHBADPOINT can't report those.");
        CHECK(owe_point_skip_text(s[0], "", 2).find("from capture source with key 11,") != std::string::npos);
    }
    CHECK(b.skipped_since_last().empty());

    b.take(11, 100, 2);
    b.take(12, 100, 2);
    b.take(12, 100, 2);
    s = b.skipped_since_last();
    CHECK(s.size() == 2);
    uint64_t total = 0;
    for (const auto& k : s)
        total += k.count;
    CHECK(total == 2);

    // The overflow slot names no source
    owe_point_budgets c;
    for (uint32_t k = 0; k < owe_point_budgets::source_slots; k++)
        c.take(k, 1, 1);
    c.take(1000, 1, 1);
    c.take(1001, 1, 1);
    s = c.skipped_since_last();
    CHECK(s.size() == 1);
    if (s.size() == 1) {
        CHECK(s[0].slot == owe_point_budgets::overflow_slot && !s[0].source_key.has_value() && s[0].count == 1);
        CHECK(owe_point_skip_text(s[0], "", 1).find("from capture sources past the first 64,") != std::string::npos);
    }
}

// Two sources taken from by eight threads: each gets exactly its limit, and threads racing to
// claim one source end on one slot
static void test_source_threads() {
    owe_point_budgets b;
    std::atomic<size_t> allowed_a{0}, allowed_b{0};
    std::vector<size_t> slot_a(8, 0);
    std::vector<std::thread> threads;

    for (int n = 0; n < 8; n++) {
        threads.emplace_back([&b, &allowed_a, &allowed_b, &slot_a, n]() {
            const uint32_t key = n % 2 ? 7 : 7 + owe_point_budgets::source_slots;
            for (int i = 0; i < 10'000; i++) {
                const auto r = b.take(key, 500, 1000);
                if (r.allowed)
                    (n % 2 ? allowed_a : allowed_b).fetch_add(1);
                slot_a[n] = r.slot;
            }
        });
    }

    for (auto& th : threads)
        th.join();

    CHECK(allowed_a.load() == 1000 && allowed_b.load() == 1000);
    CHECK(slot_a[1] == slot_a[3] && slot_a[3] == slot_a[5] && slot_a[5] == slot_a[7]);
    CHECK(slot_a[0] == slot_a[2] && slot_a[2] == slot_a[4] && slot_a[4] == slot_a[6]);
    CHECK(slot_a[0] != slot_a[1]);

    uint64_t skipped = 0;
    for (const auto& k : b.skipped_since_last())
        skipped += k.count;
    CHECK(skipped == 8 * 10'000 - 2000);
}

static void bench() {
    std::mt19937_64 rng(0x62656e);

    for (const auto& t : groups) {
        std::vector<bytes> xs;
        for (int i = 0; i < 256; i++) {
            bytes x(t.len);
            for (auto& v : x)
                v = static_cast<uint8_t>(rng());
            if (t.group == 21)
                x[0] &= 0x01;
            xs.push_back(x);
        }

        constexpr int rounds = 8;
        size_t off = 0;
        const auto start = std::chrono::steady_clock::now();
        for (int r = 0; r < rounds; r++)
            for (const auto& x : xs)
                off += check(t.group, x) == owe_point_fault::not_on_curve;
        const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now() - start).count();

        printf("bench: group %u: %.2f us per check (%zu checks, %zu off the curve)\n",
                static_cast<unsigned int>(t.group),
                static_cast<double>(ns) / 1000.0 / (rounds * xs.size()), rounds * xs.size(), off);
    }
}

int main() {
    test_tables();
    test_field_element();
    test_known();
    test_sizes();
    test_random();
    test_error_queue();
    test_threads();
    test_budget();
    test_budget_threads();
    test_source_budgets();
    test_skips();
    test_source_threads();
    bench();

    if (failures) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }

    printf("owe_point_test: all tests passed\n");
    return 0;
}
