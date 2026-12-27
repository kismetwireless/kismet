/* Tests for text() over search fields and for IPv4 fields in the device rules: text() across
 * containers and over IPv4 addresses, IPv4 fields compared as dotted text with strings and
 * as numbers with numbers, numeric sorts, and the cap on text() expansion; run through the
 * tree, VM and JIT backends with a stand-in for the device tracker.  Documentation
 * addresses and generic names only.
 *
 *   make test/device_rules/text_test && test/device_rules/text_test
 */

#include "config.h"

#include <array>
#include <cstdio>
#include <deque>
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

/* Paths under test: one IPv4 record outside any list, and Wi-Fi client records in a map */
constexpr const char *ip_addr = "test.ip/kismet.common.ipdata.address";
constexpr const char *ip_mask = "test.ip/kismet.common.ipdata.netmask";
constexpr const char *client_host = "dot11.device/dot11.device.client_map/dot11.client.dhcp_host";
constexpr const char *client_addr =
    "dot11.device/dot11.device.client_map/dot11.client.ipdata/kismet.common.ipdata.address";
constexpr const char *client_gw =
    "dot11.device/dot11.device.client_map/dot11.client.ipdata/kismet.common.ipdata.gateway";
constexpr const char *dev_name = "kismet.device.base.name";

/* Stored values, first octet in the top byte, as kis_dissector_ipdata keeps them */
constexpr int64_t addr(int a, int b, int c, int d) {
    return ((int64_t) a << 24) | ((int64_t) b << 16) | ((int64_t) c << 8) | d;
}

constexpr int64_t a_192_0_2_10 = 3221225994;
static_assert(addr(192, 0, 2, 10) == a_192_0_2_10, "the entity graph test's address");

/* The types the tracker gives these fields; kismet_resolver reports the ipdata integers
 * as ipv4 */
class test_resolver : public resolver {
public:
    int resolve(const std::string& name, ftype& t) override {
        static const std::map<std::string, ftype> fields = [] {
            std::map<std::string, ftype> m = {
                {"test.ip", ftype::map},
                {"kismet.common.ipdata.address", ftype::ipv4},
                {"kismet.common.ipdata.netmask", ftype::ipv4},
                {"kismet.common.ipdata.gateway", ftype::ipv4},
                {"dot11.device", ftype::map},
                {"dot11.device.client_map", ftype::container},
                {"dot11.client.dhcp_host", ftype::string},
                {"dot11.client.ipdata", ftype::map},
                {"kismet.device.base.name", ftype::string},
                {"kismet.device.base.macaddr", ftype::mac},
                {"test.other_mac", ftype::mac},
                {"kismet.device.base.packets.total", ftype::uinteger},
            };
            for (int i = 0; i < 64; i++)
                m["test.s" + std::to_string(i)] = ftype::string;
            return m;
        }();
        auto f = fields.find(name);
        if (f == fields.end())
            return -1;
        t = f->second;
        return static_cast<int>(std::distance(fields.begin(), f)) + 1;
    }
};

struct test_device {
    std::map<std::string, int64_t> ints;
    std::map<std::string, std::string> strs;
    /* Leaves of paths through the client map, one per client record */
    std::map<std::string, std::vector<int64_t>> int_lists;
    std::map<std::string, std::vector<std::string>> str_lists;
};

/* As kismet_env: 0 and anything wider than 32 bits are no address */
static bool v4_text(int64_t v, std::array<char, 16>& buf, value& out) {
    if (v <= 0 || v > (int64_t) UINT32_MAX)
        return false;
    int n = snprintf(buf.data(), buf.size(), "%u.%u.%u.%u", (unsigned) (v >> 24) & 0xFF,
            (unsigned) (v >> 16) & 0xFF, (unsigned) (v >> 8) & 0xFF, (unsigned) v & 0xFF);
    out = value{};
    out.s = buf.data();
    out.len = (uint32_t) n;
    out.valid = 1;
    return true;
}

class test_env : public env {
public:
    const test_device *d = nullptr;
    std::deque<std::array<char, 16>> bufs;
    size_t used = 0;

    bool load(const field_slot& f, value& out) override {
        out = value{};
        if (auto i = d->ints.find(f.text); i != d->ints.end()) {
            if (f.how == derive::ipv4_text) {
                if (used == bufs.size())
                    bufs.emplace_back();
                return v4_text(i->second, bufs[used++], out);
            }
            out.i = i->second;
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
        if (auto l = d->int_lists.find(f.text); l != d->int_lists.end()) {
            for (auto v : l->second) {
                value x{};
                std::array<char, 16> buf;
                if (f.how == derive::ipv4_text) {
                    if (!v4_text(v, buf, x))
                        continue;
                } else {
                    x.i = v;
                    x.valid = 1;
                }
                if (fn(x, arg))
                    return true;
            }
            return false;
        }
        if (auto l = d->str_lists.find(f.text); l != d->str_lists.end()) {
            for (const auto& s : l->second) {
                value x{};
                x.s = s.c_str();
                x.len = static_cast<uint32_t>(s.size());
                x.valid = 1;
                if (fn(x, arg))
                    return true;
            }
        }
        return false;
    }

    int64_t count(const field_slot& f) override {
        if (auto l = d->int_lists.find(f.text); l != d->int_lists.end())
            return static_cast<int64_t>(l->second.size());
        if (auto l = d->str_lists.find(f.text); l != d->str_lists.end())
            return static_cast<int64_t>(l->second.size());
        return 0;
    }

    bool exists(const field_slot& f) override {
        return d->ints.count(f.text) || d->strs.count(f.text) || d->int_lists.count(f.text) ||
            d->str_lists.count(f.text);
    }

    void reset() override {
        used = 0;
    }
};

/* Compile a device list filter (or rules, for block::any) with these text fields; returns
 * the error text, or "" */
static std::string build(ruleset& rs, const std::string& text, const std::vector<std::string>& text_fields,
        parse_source::block only = parse_source::block::filter) {
    try {
        rs.text_fields = text_fields;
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

static const std::vector<std::string> ui_fields = {
    dev_name, client_host, client_addr,
};

static bool fails_with(const std::string& text, const std::string& want,
        const std::vector<std::string>& text_fields = ui_fields) {
    ruleset rs;
    auto err = build(rs, text, text_fields);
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
        const std::vector<std::string>& text_fields = ui_fields) {
    ruleset rs;
    auto err = build(rs, text, text_fields);
    if (!err.empty()) {
        fprintf(stderr, "  filter: %s\n  error: %s\n", text.c_str(), err.c_str());
        return false;
    }

    test_env e;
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

static std::vector<test_device> devices() {
    std::vector<test_device> v(5);

    /* An Ethernet-like device with one address record */
    v[0].ints[ip_addr] = a_192_0_2_10;
    v[0].ints[ip_mask] = addr(255, 255, 255, 0);
    v[0].strs[dev_name] = "office printer";

    /* A Wi-Fi client of two APs */
    v[1].int_lists[client_addr] = {addr(198, 51, 100, 7), addr(203, 0, 113, 44)};
    v[1].int_lists[client_gw] = {addr(198, 51, 100, 1), 0};
    v[1].str_lists[client_host] = {"laptop-one", "Laptop-One"};
    v[1].strs[dev_name] = "client";

    /* A Wi-Fi client with no address yet, and one record wider than 32 bits */
    v[2].int_lists[client_addr] = {0, (int64_t) UINT32_MAX + 1};
    v[2].str_lists[client_host] = {"phone"};

    /* 192.0.2.9 sorts before 192.0.2.10 */
    v[3].ints[ip_addr] = addr(192, 0, 2, 9);

    /* Nothing */
    return v;
}

static void test_ipv4_compare() {
    const auto d = devices();

    /* Strings compare as dotted text */
    CHECK(matches(std::string(ip_addr) + " == \"192.0.2.10\"", d, {true, false, false, false, false}));
    CHECK(matches(std::string("\"192.0.2.10\" == ") + ip_addr, d, {true, false, false, false, false}));
    CHECK(matches(std::string(ip_addr) + " != \"192.0.2.10\"", d, {false, false, false, true, false}));
    CHECK(matches(std::string(ip_addr) + " icontains \"0.2.1\"", d, {true, false, false, false, false}));
    CHECK(matches(std::string(ip_addr) + " contains \"192.0.2\"", d, {true, false, false, true, false}));
    CHECK(matches(std::string(ip_addr) + " startswith \"192.0.2.\"", d, {true, false, false, true, false}));
    CHECK(matches(std::string(ip_addr) + " endswith \".9\"", d, {false, false, false, true, false}));
    CHECK(matches(std::string(ip_addr) + " in [\"192.0.2.9\", \"203.0.113.1\"]", d, {false, false, false, true, false}));
    CHECK(matches(std::string(ip_mask) + " == \"255.255.255.0\"", d, {true, false, false, false, false}));
#ifdef HAVE_LIBPCRE2
    CHECK(matches(std::string(ip_addr) + " matches \"^192\\\\.0\\\\.2\\\\.1\"", d, {true, false, false, false, false}));
#endif

    /* Numbers compare as numbers, as rules written for 2026-10-R1 do */
    CHECK(matches(std::string(ip_addr) + " == 3221225994", d, {true, false, false, false, false}));
    CHECK(matches(std::string(ip_addr) + " < 3221225994", d, {false, false, false, true, false}));
    CHECK(matches(std::string(ip_addr) + " >= 3221225993", d, {true, false, false, true, false}));
    CHECK(matches(std::string(ip_addr) + " in [3221225994, 1]", d, {true, false, false, false, false}));
    CHECK(matches(std::string(ip_addr) + " in [3221225994.0]", d, {true, false, false, false, false}));
    CHECK(matches(std::string("exists(") + ip_addr + ")", d, {true, false, false, true, false}));

    /* Through the client records */
    CHECK(matches(std::string(client_addr) + " == \"203.0.113.44\"", d, {false, true, false, false, false}));
    CHECK(matches(std::string(client_addr) + " startswith \"198.51.100.\"", d, {false, true, false, false, false}));
    CHECK(matches(std::string(client_gw) + " == \"198.51.100.1\"", d, {false, true, false, false, false}));
    CHECK(matches(std::string(client_addr) + " == 3221225994", d, {false, false, false, false, false}));
    CHECK(matches(std::string(client_addr) + " in [\"203.0.113.44\"]", d, {false, true, false, false, false}));
    CHECK(matches(std::string("count(") + client_addr + ") == 2", d, {false, true, true, false, false}));

    /* 0 and out of range values are no address */
    CHECK(matches(std::string(client_addr) + " contains \"0.0.0.0\"", d, {false, false, false, false, false}));
    CHECK(matches(std::string(client_addr) + " contains \".\"", d, {false, true, false, false, false}));

    /* Two fields can't be compared as strings, in either order */
    CHECK(fails_with(std::string(dev_name) + " == " + ip_addr, "can't compare string to integer"));
    CHECK(fails_with(std::string(ip_addr) + " == " + dev_name, "strings can only be compared to a string value"));

    /* Strings can't be ordered, IPv4 text or not */
    CHECK(fails_with(std::string(ip_addr) + " < \"192.0.2.10\"", "strings can't be ordered"));
    CHECK(fails_with(std::string(ip_addr) + " in [\"192.0.2.10\", 5]", "a integer in a set tested against a string"));
    /* Arithmetic stays numeric */
    CHECK(matches(std::string(ip_addr) + " - 1 == 3221225993", d, {true, false, false, false, false}));
}

static void test_text() {
    const auto d = devices();

    /* text() covers the client records and IPv4 fields as text, ignoring case */
    CHECK(matches("text(\"laptop\")", d, {false, true, false, false, false}));
    CHECK(matches("text(\"LAPTOP-ONE\")", d, {false, true, false, false, false}));
    CHECK(matches("text(\"203.0.113\")", d, {false, true, false, false, false}));
    CHECK(matches("text(\"printer\")", d, {true, false, false, false, false}));
    CHECK(matches("text(\"phone\") or text(\"printer\")", d, {true, false, true, false, false}));
    /* No address and wide values never show up as text */
    CHECK(matches("text(\"0.0.0.0\")", d, {false, false, false, false, false}));
    CHECK(matches("text(\"4294967296\")", d, {false, false, false, false, false}));

    /* A non-multi IPv4 field in the text fields */
    std::vector<std::string> with_ip = ui_fields;
    with_ip.push_back(ip_addr);
    CHECK(matches("text(\"192.0.2.1\")", d, {true, false, false, false, false}, with_ip));
    CHECK(matches("text(\"192.0.2\")", d, {true, false, false, true, false}, with_ip));
    /* Without it, nothing matches that address */
    CHECK(matches("text(\"192.0.2\")", d, {false, false, false, false, false}));

    /* Unknown, non-string and group fields are skipped; duplicates are searched once */
    std::vector<std::string> odd = {"no.such.field", "kismet.device.base.packets.total", "dot11.device",
        client_host, client_host, "dot11.device/no.such.field"};
    CHECK(matches("text(\"phone\")", d, {false, false, true, false, false}, odd));

    /* No string text fields at all: text() matches nothing */
    CHECK(matches("text(\"x\")", d, {false, false, false, false, false}, {"kismet.device.base.packets.total"}));

    /* text() needs text fields */
    CHECK(fails_with("text(\"x\")", "text() can only be used in device list filters", {}));
}

static void test_text_cap() {
    std::vector<std::string> many;
    for (int i = 0; i < 64; i++)
        many.push_back("test.s" + std::to_string(i));

    std::string f64, f65;
    for (int i = 0; i < 65; i++) {
        auto t = std::string(i == 0 ? "" : " or ") + "text(\"w" + std::to_string(i) + "\")";
        if (i < 64)
            f64 += t;
        f65 += t;
    }

    /* 64 x 64 = 4096 field tests is the most */
    ruleset ok;
    CHECK(build(ok, f64, many) == "");
    CHECK(fails_with(f65, "text() searches too many fields", many));

    /* Fields that aren't searched don't count: 120 x 1 tests, not 120 x 42 */
    std::vector<std::string> few = {"test.s0", "kismet.device.base.packets.total"};
    for (int i = 0; i < 40; i++)
        few.push_back("no.such.field" + std::to_string(i));
    std::string f120;
    for (int i = 0; i < 120; i++)
        f120 += std::string(i == 0 ? "" : " or ") + "text(\"w\")";
    ruleset ok2;
    auto err = build(ok2, f120, few);
    if (!err.empty())
        fprintf(stderr, "  120 text(): %s\n", err.c_str());
    CHECK(err == "");
}

static void test_sort() {
    /* Sorting by an IPv4 field stays numeric: 192.0.2.9 before 192.0.2.10 */
    ruleset rs;
    CHECK(build(rs, std::string("sort by_ip { by ") + ip_addr + " }", {}, parse_source::block::any) == "");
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
    if (order.size() >= 2) {
        CHECK(order[0] == 3);
        CHECK(order[1] == 0);
    }
}

static void test_rules_unchanged() {
    /* Rule files using the address as an integer keep loading */
    ruleset rs;
    CHECK(build(rs, std::string("rule r1 { when ") + ip_addr + " == 3221225994 tag \"a\" }\n"
                "rule r2 { when " + client_addr + " == 3221225994 tag \"b\" }\n", {},
                parse_source::block::any) == "");
    CHECK(rs.size() == 2);

    /* The string slot and the integer slot are separate */
    ruleset rs2;
    CHECK(build(rs2, std::string(ip_addr) + " == 3221225994 and " + ip_addr + " == \"192.0.2.10\"", ui_fields) == "");
    int ints = 0, texts = 0;
    for (const auto& f : rs2.slots()) {
        if (f.text != ip_addr)
            continue;
        if (f.how == derive::ipv4_text && f.type == vtype::string)
            texts++;
        else if (f.how == derive::none && f.type == vtype::integer)
            ints++;
    }
    CHECK(ints == 1 && texts == 1);

    const auto d = devices();
    CHECK(matches(std::string(ip_addr) + " == 3221225994 and " + ip_addr + " == \"192.0.2.10\"", d,
                {true, false, false, false, false}));
}

static void test_filter_mac() {
    auto check = [](const std::string& text, std::optional<uint64_t> expected) {
        ruleset rs;
        const auto err = build(rs, text, {});
        if (!err.empty() || rs.filter_mac() != expected) {
            fprintf(stderr, "unexpected MAC lookup for '%s' (%s)\n", text.c_str(), err.c_str());
            ++failures;
        }
    };
    constexpr uint64_t mac = 0x0200000000010000ULL;
    check("mac == 02:00:00:00:00:01", mac);
    check("02:00:00:00:00:01 == kismet.device.base.macaddr", mac);
    check("mac == 00:00:00:00:00:00", 0);
    check("mac == 02:00:00:00:00:01:02:03", 0x0200000000010203ULL);
    check("packets > 2 and (mac == 02:00:00:00:00:01 and packets < 11)", mac);
    check("(packets < 1 or packets > 2) and mac == 02:00:00:00:00:01", mac);
    check("mac == 02:00:00:00:00:01 or packets > 2", std::nullopt);
    check("not (mac == 02:00:00:00:00:01)", std::nullopt);
    check("mac != 02:00:00:00:00:01", std::nullopt);
    check("mac == 02:00:00", std::nullopt);
    check("mac == 02:00:00:00:00:01/48", std::nullopt);
    check("test.other_mac == 02:00:00:00:00:01", std::nullopt);
}

/* Rule regexes compile under the shared nesting limit (regex_limits.h) */
static void test_regex_nesting() {
#ifdef HAVE_LIBPCRE2
    const auto d = devices();
    const auto nest = [](size_t depth) {
        return std::string(depth, '(') + "^192\\\\.0\\\\.2\\\\.1" + std::string(depth, ')');
    };

    CHECK(matches(std::string(ip_addr) + " matches \"" + nest(kis_regex::max_nesting) + "\"", d,
                {true, false, false, false, false}));
    CHECK(fails_with(std::string(ip_addr) + " matches \"" + nest(kis_regex::max_nesting + 1) + "\"",
                "too deeply nested"));
    CHECK(fails_with(std::string(ip_addr) + " matches \"" + nest(200) + "\"", "too deeply nested"));
#endif
}

int main() {
    test_regex_nesting();
    test_filter_mac();
    test_ipv4_compare();
    test_text();
    test_text_cap();
    test_sort();
    test_rules_unchanged();

    if (failures != 0) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }

    printf("device rules text: all tests passed\n");
    return 0;
}
