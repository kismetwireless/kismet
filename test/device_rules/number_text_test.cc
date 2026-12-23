/* Tests for integer fields read as decimal text by contains, icontains, startswith and
 * endswith in the device rules: every tracker integer width, signed and unsigned, single
 * fields and fields through a container, through the tree, VM and JIT backends with a
 * stand-in for the device tracker; == and the other comparisons stay numeric, decimal
 * numbers are refused.  Also decimal numbers used as true/false.  Synthetic values only.
 *
 *   make test/device_rules/number_text_test && test/device_rules/number_text_test
 */

#include "config.h"

#include <cstdio>
#include <cstring>
#include <deque>
#include <limits>
#include <map>
#include <string>
#include <vector>

#include "devicerules/dr_core.h"

using namespace devicerules;

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

/* The tracker element types an integer field can have */
enum class width : uint8_t { i8, u8, i16, u16, i32, u32, i64, u64 };

constexpr const char *f_i8 = "test.i8";
constexpr const char *f_u8 = "test.u8";
constexpr const char *f_i16 = "test.i16";
constexpr const char *f_u16 = "test.u16";
constexpr const char *f_i32 = "test.i32";
constexpr const char *f_u32 = "test.u32";
constexpr const char *f_i64 = "test.i64";
constexpr const char *f_u64 = "test.u64";
constexpr const char *f_real = "test.real";
constexpr const char *f_name = "kismet.device.base.name";
constexpr const char *station_id = "its.device/its.device.station_id";
/* An integer leaf under a container: one value per record */
constexpr const char *rec_id = "test.recs/test.rec.id";

static const std::map<std::string, width> widths = {
    {f_i8, width::i8}, {f_u8, width::u8}, {f_i16, width::i16}, {f_u16, width::u16},
    {f_i32, width::i32}, {f_u32, width::u32}, {f_i64, width::i64}, {f_u64, width::u64},
    {station_id, width::u32}, {rec_id, width::u16},
};

/* As kismet_resolver: every integer width up to 32 bits and int64 are integer, uint64 is
 * uinteger */
class test_resolver : public resolver {
public:
    int resolve(const std::string& name, ftype& t) override {
        static const std::map<std::string, ftype> fields = {
            {f_i8, ftype::integer}, {f_u8, ftype::integer}, {f_i16, ftype::integer},
            {f_u16, ftype::integer}, {f_i32, ftype::integer}, {f_u32, ftype::integer},
            {f_i64, ftype::integer}, {f_u64, ftype::uinteger}, {f_real, ftype::real},
            {f_name, ftype::string},
            {"its.device", ftype::map}, {"its.device.station_id", ftype::integer},
            {"test.recs", ftype::container}, {"test.rec.id", ftype::integer},
            {"test.tags", ftype::container},
        };
        auto f = fields.find(name);
        if (f == fields.end())
            return -1;
        t = f->second;
        return static_cast<int>(std::distance(fields.begin(), f)) + 1;
    }
};

/* Values are kept as the raw bits of their width: signed widths in s, unsigned in u */
struct num {
    int64_t s = 0;
    uint64_t u = 0;
};

struct test_device {
    std::map<std::string, num> ints;
    std::map<std::string, double> reals;
    std::map<std::string, std::string> strs;
    std::map<std::string, std::vector<num>> int_lists;
};

static bool is_signed(width w) {
    return w == width::i8 || w == width::i16 || w == width::i32 || w == width::i64;
}

/* As kismet_env::int_value_text */
static std::string_view text_of(const std::string& field, const num& n, int_text_buf& buf) {
    const auto w = widths.at(field);
    return is_signed(w) ? int_text(n.s, buf) : uint_text(n.u, buf);
}

/* As kismet_env::leaf: uint64 values past INT64_MAX are missing as numbers */
static bool number_of(const std::string& field, const num& n, value& out) {
    out = value{};
    if (is_signed(widths.at(field))) {
        out.i = n.s;
    } else {
        if (n.u > (uint64_t) INT64_MAX)
            return false;
        out.i = (int64_t) n.u;
    }
    out.valid = 1;
    return true;
}

class test_env : public env {
public:
    const test_device *d = nullptr;
    std::deque<int_text_buf> bufs;
    size_t used = 0;
    /* As kismet_env::load on a missing tracked field: out is left as it was */
    bool keep_on_miss = false;

    bool load(const field_slot& f, value& out) override {
        if (keep_on_miss && !exists(f))
            return false;
        out = value{};
        if (auto i = d->ints.find(f.text); i != d->ints.end()) {
            if (f.how != derive::int_text)
                return number_of(f.text, i->second, out);
            if (used == bufs.size())
                bufs.emplace_back();
            const auto t = text_of(f.text, i->second, bufs[used]);
            if (t.empty())
                return false;
            used++;
            out.s = t.data();
            out.len = static_cast<uint32_t>(t.size());
            out.valid = 1;
            return true;
        }
        if (auto r = d->reals.find(f.text); r != d->reals.end()) {
            out.f = r->second;
            out.valid = 1;
            return true;
        }
        if (auto s = d->strs.find(f.text); s != d->strs.end()) {
            out.s = s->second.c_str();
            out.len = static_cast<uint32_t>(s->second.size());
            out.valid = 1;
            return true;
        }
        return false;
    }

    bool any(const field_slot& f, bool (*fn)(const value&, const void *), const void *arg) override {
        auto l = d->int_lists.find(f.text);
        if (l == d->int_lists.end())
            return false;
        for (const auto& n : l->second) {
            value x{};
            int_text_buf buf;
            if (f.how == derive::int_text) {
                const auto t = text_of(f.text, n, buf);
                if (t.empty())
                    continue;
                x.s = t.data();
                x.len = static_cast<uint32_t>(t.size());
                x.valid = 1;
            } else if (!number_of(f.text, n, x)) {
                continue;
            }
            if (fn(x, arg))
                return true;
        }
        return false;
    }

    int64_t count(const field_slot& f) override {
        auto l = d->int_lists.find(f.text);
        return l == d->int_lists.end() ? 0 : static_cast<int64_t>(l->second.size());
    }

    bool exists(const field_slot& f) override {
        return d->ints.count(f.text) || d->reals.count(f.text) || d->strs.count(f.text) ||
            d->int_lists.count(f.text);
    }

    void reset() override {
        used = 0;
    }
};

static std::string build(ruleset& rs, const std::string& text,
        parse_source::block only = parse_source::block::filter) {
    try {
        rs.text_fields = {f_name, f_u32, station_id};
        parse_source src;
        src.origin = "filter";
        src.only = only;
        rs.parse(text, src);
        test_resolver res;
        rs.compile(res);
    } catch (const parse_error& e) {
        return e.what();
    }
    return "";
}

static bool fails_with(const std::string& text, const std::string& want) {
    ruleset rs;
    auto err = build(rs, text);
    if (err.find(want) == std::string::npos) {
        fprintf(stderr, "  filter: %s\n  wanted an error with '%s', got '%s'\n", text.c_str(), want.c_str(),
                err.c_str());
        return false;
    }
    return true;
}

/* The filter against each device through every backend; the backends must agree, and
 * match want */
static bool matches(const std::string& text, const std::vector<test_device>& devs, const std::vector<bool>& want,
        bool keep_on_miss = false) {
    ruleset rs;
    auto err = build(rs, text);
    if (!err.empty()) {
        fprintf(stderr, "  filter: %s\n  error: %s\n", text.c_str(), err.c_str());
        return false;
    }

    test_env e;
    e.keep_on_miss = keep_on_miss;
    eval_ctx ctx;
    ctx.bind(&rs, &e);

    std::vector<bool> tree, vm, jit;
    for (const auto& d : devs) {
        e.d = &d;
        ctx.next_device(0);
        tree.push_back(rs.eval_tree(ctx, 0));
        ctx.next_device(0);
        vm.push_back(rs.eval_vm(ctx, 0));
    }

    std::string jerr;
    if (rs.jit(jerr)) {
        uint8_t out = 0;
        for (const auto& d : devs) {
            e.d = &d;
            ctx.next_device(0);
            rs.eval_all(ctx, nullptr, &out);
            jit.push_back(out != 0);
        }
    } else {
        static bool told = false;
        if (!told)
            fprintf(stderr, "no JIT here (%s); checking the tree and VM only\n", jerr.c_str());
        told = true;
        jit = vm;
    }

    bool ok = tree == want && vm == want && jit == want;
    if (!ok) {
        fprintf(stderr, "  filter: %s\n", text.c_str());
        for (size_t i = 0; i < devs.size(); i++)
            fprintf(stderr, "    device %zu: want %d tree %d vm %d jit %d\n", i, (int) want[i],
                    (int) tree[i], (int) vm[i], (int) jit[i]);
    }
    return ok;
}

static num s(int64_t v) {
    num n;
    n.s = v;
    return n;
}

static num u(uint64_t v) {
    num n;
    n.u = v;
    return n;
}

static std::vector<test_device> devices() {
    std::vector<test_device> v(4);

    /* The largest magnitude of every width */
    v[0].ints[f_i8] = s(-128);
    v[0].ints[f_u8] = u(255);
    v[0].ints[f_i16] = s(-32768);
    v[0].ints[f_u16] = u(65535);
    v[0].ints[f_i32] = s(-2147483647 - 1);
    v[0].ints[f_u32] = u(4294967295U);
    v[0].ints[f_i64] = s(INT64_MIN);
    v[0].ints[f_u64] = u(UINT64_MAX);
    v[0].ints[station_id] = u(4294967295U);
    v[0].strs[f_name] = "station 123";

    /* Small values and zero */
    v[1].ints[f_i8] = s(127);
    v[1].ints[f_u8] = u(0);
    v[1].ints[f_i16] = s(1230);
    v[1].ints[f_u16] = u(123);
    v[1].ints[f_i32] = s(-123);
    v[1].ints[f_u32] = u(1123);
    v[1].ints[f_i64] = s(INT64_MAX);
    v[1].ints[f_u64] = u((uint64_t) INT64_MAX + 1);
    v[1].ints[station_id] = u(123);
    v[1].int_lists[rec_id] = {u(7), u(1234)};

    /* A station id with 123 inside */
    v[2].ints[station_id] = u(91238);
    v[2].int_lists[rec_id] = {u(0)};
    v[2].reals[f_real] = 123.0;

    /* Nothing */
    return v;
}

static std::string f(const char *field, const char *rest) {
    return std::string(field) + " " + rest;
}

static void test_text_helpers() {
    int_text_buf buf;
    CHECK(int_text(0, buf) == "0");
    CHECK(int_text(-1, buf) == "-1");
    CHECK(int_text(INT64_MIN, buf) == "-9223372036854775808");
    CHECK(int_text(INT64_MAX, buf) == "9223372036854775807");
    CHECK(uint_text(0, buf) == "0");
    CHECK(uint_text(4294967295U, buf) == "4294967295");
    CHECK(uint_text(UINT64_MAX, buf) == "18446744073709551615");
    /* The text is in the caller's buffer */
    auto t = uint_text(42, buf);
    CHECK(t.data() == buf.data());
}

static void test_widths() {
    const auto d = devices();

    CHECK(matches(f(f_i8, "contains \"-128\""), d, {true, false, false, false}));
    CHECK(matches(f(f_i8, "endswith \"27\""), d, {false, true, false, false}));
    CHECK(matches(f(f_u8, "== 255"), d, {true, false, false, false}));
    CHECK(matches(f(f_u8, "startswith \"25\""), d, {true, false, false, false}));
    CHECK(matches(f(f_u8, "contains \"0\""), d, {false, true, false, false}));
    CHECK(matches(f(f_i16, "startswith \"-3\""), d, {true, false, false, false}));
    CHECK(matches(f(f_i16, "contains \"123\""), d, {false, true, false, false}));
    CHECK(matches(f(f_u16, "contains \"5\""), d, {true, false, false, false}));
    CHECK(matches(f(f_u16, "endswith \"123\""), d, {false, true, false, false}));
    CHECK(matches(f(f_i32, "contains \"2147483648\""), d, {true, false, false, false}));
    CHECK(matches(f(f_i32, "startswith \"-12\""), d, {false, true, false, false}));
    CHECK(matches(f(f_u32, "icontains \"429496729\""), d, {true, false, false, false}));
    CHECK(matches(f(f_u32, "endswith \"123\""), d, {false, true, false, false}));
    CHECK(matches(f(f_i64, "contains \"-9223372036854775808\""), d, {true, false, false, false}));
    CHECK(matches(f(f_i64, "endswith \"807\""), d, {false, true, false, false}));

    /* uint64 past INT64_MAX is missing as a number but has its full text */
    CHECK(matches(f(f_u64, "contains \"18446744073709551615\""), d, {true, false, false, false}));
    CHECK(matches(f(f_u64, "startswith \"9223372036854775808\""), d, {false, true, false, false}));
    CHECK(matches(f(f_u64, "> 0"), d, {false, false, false, false}));
}

static void test_station_id() {
    const auto d = devices();

    /* The UI's stationid ~ 123 */
    CHECK(matches(f(station_id, "icontains \"123\""), d, {false, true, true, false}));
    CHECK(matches(f(station_id, "contains \"23\""), d, {false, true, true, false}));
    CHECK(matches(f(station_id, "startswith \"9\""), d, {false, false, true, false}));
    CHECK(matches(f(station_id, "endswith \"95\""), d, {true, false, false, false}));
    CHECK(matches(f(station_id, "contains \"x\""), d, {false, false, false, false}));
    /* Text that can't be part of a number, and an empty needle, which any value contains */
    CHECK(matches(f(station_id, "contains \"+123\""), d, {false, false, false, false}));
    CHECK(matches(f(station_id, "contains \" 123\""), d, {false, false, false, false}));
    CHECK(matches(f(station_id, "contains \"\""), d, {true, true, true, false}));
    CHECK(matches(f(station_id, "startswith \"\""), d, {true, true, true, false}));
#ifdef HAVE_LIBPCRE2
    CHECK(matches(f(station_id, "matches \"^12\""), d, {false, true, false, false}));
    CHECK(matches(f(station_id, "matches \"8$\""), d, {false, false, true, false}));
    CHECK(matches(f(f_i8, "matches \"^-1\""), d, {true, false, false, false}));
#endif

    /* Missing fields behave as they do for strings */
    CHECK(matches(std::string("not (") + station_id + " contains \"123\")", d, {true, false, false, true}));
    CHECK(matches(std::string("not (") + f_name + " contains \"zzz\")", d, {true, true, true, true}));

    /* == and the orderings stay numeric; the number and text slots are separate */
    CHECK(matches(f(station_id, "== 123"), d, {false, true, false, false}));
    CHECK(matches(f(station_id, "> 1000"), d, {true, false, true, false}));
    CHECK(matches(f(station_id, "in [123, 91238]"), d, {false, true, true, false}));
    CHECK(matches(f(station_id, "contains \"123\" and ") + station_id + " < 1000", d, {false, true, false, false}));
    CHECK(matches(f(station_id, "- 1 == 122"), d, {false, true, false, false}));
    ruleset rs;
    CHECK(build(rs, f(station_id, "contains \"1\" and ") + station_id + " == 123 and " + station_id +
                " startswith \"9\"") == "");
    int ints = 0, texts = 0;
    for (const auto& sl : rs.slots()) {
        if (sl.text != station_id)
            continue;
        if (sl.how == derive::int_text && sl.type == vtype::string)
            texts++;
        else if (sl.how == derive::none && sl.type == vtype::integer)
            ints++;
    }
    CHECK(ints == 1 && texts == 1);
}

static void test_multi() {
    const auto d = devices();

    /* Any record's id */
    CHECK(matches(f(rec_id, "contains \"23\""), d, {false, true, false, false}));
    CHECK(matches(f(rec_id, "== 0"), d, {false, false, true, false}));
    CHECK(matches(f(rec_id, "startswith \"0\""), d, {false, false, true, false}));
    CHECK(matches(f(rec_id, "endswith \"7\""), d, {false, true, false, false}));
}

static void test_refused() {
    /* Strings are still needed on the right, as a value */
    CHECK(fails_with(f(station_id, "contains 123"), "'contains' needs a string value on the right"));
    CHECK(fails_with(f(station_id, "contains test.u32"), "needs a string value on the right"));
    CHECK(fails_with(std::string("\"123\" contains ") + station_id, "'contains' needs a field on the left"));
    /* No text form for == or sets of strings */
    CHECK(fails_with(f(station_id, "== \"123\""), "can't compare integer to string"));
    CHECK(fails_with(f(station_id, "in [\"123\"]"), "a string in a set tested against a integer"));
    /* Strings can't be ordered, and a number isn't one */
    CHECK(fails_with(f(station_id, "< \"123\""), "can't compare integer to string"));
    /* Decimal numbers have no single text form */
    CHECK(fails_with(f(f_real, "contains \"123\""), "'contains' needs a string or a whole number on the left"));
    CHECK(fails_with(f(f_real, "startswith \"1\""), "not a decimal number"));
    /* Only plain fields read as text, not values worked out from them */
    CHECK(fails_with(f(station_id, "+ 1 contains \"2\""), "'contains' needs a string on the left"));
    CHECK(fails_with(std::string("count(") + rec_id + ") contains \"2\"", "'contains' needs a string on the left"));
    CHECK(fails_with("now contains \"2\"", "'contains' needs a string on the left"));
#ifdef HAVE_LIBPCRE2
    CHECK(fails_with(f(f_real, "matches \"^1\""), "not a decimal number"));
#endif
}

static void test_text_unchanged() {
    /* text() searches strings and IPv4 fields only; integer search fields are skipped */
    const auto d = devices();
    CHECK(matches("text(\"123\")", d, {true, false, false, false}));
    CHECK(matches("text(\"4294967295\")", d, {false, false, false, false}));
}

static void test_sort_unchanged() {
    /* A sort by the field stays numeric: 123 before 91238 before 4294967295 */
    ruleset rs;
    CHECK(build(rs, std::string("sort by_id { by ") + station_id + " }", parse_source::block::any) == "");
    CHECK(rs.sort_count() == 1);
    if (rs.sort_count() != 1)
        return;
    CHECK(rs.sort(0).keys[0].type == vtype::integer);

    const auto d = devices();
    test_env e;
    eval_ctx ctx;
    ctx.bind(&rs, &e);
    sort_table t(rs, 0);
    for (const auto& dev : d) {
        e.d = &dev;
        ctx.next_device(0);
        t.add(ctx);
    }
    auto order = t.order();
    CHECK(order.size() == d.size());
    if (order.size() == 4) {
        CHECK(order[0] == 1);
        CHECK(order[1] == 2);
        CHECK(order[2] == 0);
        CHECK(order[3] == 3);
    }
}

/* A bare decimal filter on a device without the field is false in every backend, also
 * negated and after a device that had the field (T-480) */
static void test_missing_real() {
    std::vector<test_device> v(4);
    v[0].reals[f_real] = 5.5;
    v[0].ints[f_i32] = s(3);
    v[2].reals[f_real] = -2.0;

    const std::vector<bool> has_real = {true, false, true, false};
    const std::vector<bool> none = {false, false, false, false};

    for (bool keep : {false, true}) {
        CHECK(matches(f_real, v, has_real, keep));
        CHECK(matches(std::string("-") + f_real, v, has_real, keep));
        CHECK(matches(std::string("--") + f_real, v, has_real, keep));
        CHECK(matches(std::string("---") + f_real, v, has_real, keep));
        CHECK(matches(std::string("-") + f_real + " == 0", v, none, keep));
        CHECK(matches(std::string("-") + f_real + " < 0", v, {true, false, false, false}, keep));
        CHECK(matches(std::string("-") + f_real + " > 0", v, {false, false, true, false}, keep));
        CHECK(matches(f(f_i32, "+ 0.5"), v, {true, false, false, false}, keep));
        CHECK(matches(std::string("-(") + f_i32 + " + 0.5)", v, {true, false, false, false}, keep));
    }
}

/* A decimal used as true/false is != 0: both zeros are false, NaN and infinities true, a
 * missing field false; bare, negated and multiplied alike (T-497) */
static void test_real_bool() {
    constexpr double nan = std::numeric_limits<double>::quiet_NaN();
    constexpr double inf = std::numeric_limits<double>::infinity();
    const double vals[] = {0.0, -0.0, nan, inf, -inf, 2.5};
    const size_t nvals = sizeof(vals) / sizeof(vals[0]);

    std::vector<test_device> v(nvals + 2);
    for (size_t i = 0; i < nvals; i++) {
        v[i].reals[f_real] = vals[i];
        v[i].ints[f_i32] = s(1);
    }
    /* Missing decimal after one that was set, and missing integer too */
    v[nvals].ints[f_i32] = s(1);

    const std::vector<bool> truthy = {false, false, true, true, true, true, false, false};
    const std::vector<bool> falsy = {true, true, false, false, false, false, true, true};
    const std::vector<bool> none(v.size(), false);

    for (bool keep : {false, true}) {
        CHECK(matches(f_real, v, truthy, keep));
        CHECK(matches(std::string("-") + f_real, v, truthy, keep));
        CHECK(matches(std::string("--") + f_real, v, truthy, keep));
        CHECK(matches(f(f_real, "* -1"), v, truthy, keep));
        CHECK(matches(f(f_real, "* 1"), v, truthy, keep));
        CHECK(matches(std::string("(") + f_real + ")", v, truthy, keep));
        CHECK(matches(f(f_real, "!= 0"), v, truthy, keep));
        /* not and and take it as integers do: not of a missing value is true */
        CHECK(matches(std::string("not ") + f_real, v, falsy, keep));
        CHECK(matches(std::string("not -") + f_real, v, falsy, keep));
        CHECK(matches(f(f_real, "and ") + f_i32, v, truthy, keep));
        CHECK(matches(f(f_real, "or 0.0"), v, truthy, keep));
        CHECK(matches(f(f_real, "and 0.0"), v, none, keep));
        CHECK(matches(f(f_real, "* 0 or ") + f_real, v, truthy, keep));
        /* Integers for comparison: 1 on every device but the last */
        CHECK(matches(std::string("not ") + f_i32, v, {false, false, false, false, false, false, false, true}, keep));
    }

    /* Decimal literals alone */
    CHECK(matches("0.0", v, none));
    CHECK(matches("-0.0", v, none));
    CHECK(matches("0.5", v, std::vector<bool>(v.size(), true)));
    CHECK(matches("0.5 * 0", v, none));

    /* A decimal is named as one in refusals */
    CHECK(fails_with(f(f_real, "== \"1\""), "can't compare decimal number to string"));
    CHECK(fails_with(f(f_real, "or ") + f_name, "expected a true/false value, not a string"));
}

static void test_rules() {
    /* Rule files take it too, not only device list filters */
    ruleset rs;
    CHECK(build(rs, std::string("rule r1 { when ") + station_id + " contains \"123\" tag \"a\" }\n",
                parse_source::block::any) == "");
    CHECK(rs.size() == 1);
}

int main() {
    test_text_helpers();
    test_widths();
    test_station_id();
    test_multi();
    test_refused();
    test_text_unchanged();
    test_sort_unchanged();
    test_missing_real();
    test_real_bool();
    test_rules();

    if (failures != 0) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }

    printf("device rules number text: all tests passed\n");
    return 0;
}
