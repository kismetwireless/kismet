/* Cross-check of the device rules sort keys: every key of every sort below is computed by the
 * checked tree (the reference, kept here rather than in the library), the VM and the JIT, and
 * the three must agree, as must the VM and JIT orders.  The sorts are the ones the other
 * device rules tests and the device list use, plus ties, missing fields, mixed integer and
 * real arithmetic, overflow, NaN and infinities, empty strings, sets, regexes and 'rule' keys.
 * Synthetic values only: locally administered MACs and documentation addresses.
 *
 *   make test/device_rules/sort_test && test/device_rules/sort_test
 */

#include "config.h"

#include <array>
#include <cmath>
#include <cstdio>
#include <deque>
#include <limits>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "devicerules/dr_core.h"
#include "devicerules/dr_tree.h"

using namespace devicerules;

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

/* Keys of sort s for the device ctx is on, from the checked tree: each expression key from
 * tree_eval, and a 'rule' key as the first rule that matches, or the rule count */
static void eval_sort_tree(const ruleset& rs, eval_ctx& ctx, size_t s, value *out) {
    tree_eval te{rs, ctx};
    const auto& sd = rs.sort(s);

    for (size_t k = 0; k < sd.keys.size(); k++) {
        if (sd.keys[k].expr != nullptr) {
            out[k] = te.eval(sd.keys[k].expr.get());
            continue;
        }

        value v{};
        v.i = static_cast<int64_t>(rs.size());
        v.valid = 1;
        for (size_t r = 0; r < rs.size(); r++)
            if (te.eval(rs.rules[r]->expr.get()).i != 0) {
                v.i = static_cast<int64_t>(r);
                break;
            }
        out[k] = v;
    }
}

constexpr const char *ip_addr = "test.ip/kismet.common.ipdata.address";
constexpr const char *client_host = "dot11.device/dot11.device.client_map/dot11.client.dhcp_host";
constexpr const char *geopoint =
    "kismet.device.base.location/kismet.common.location.avg_loc/kismet.common.location.geopoint";
constexpr const char *f_name = "kismet.device.base.commonname";
constexpr const char *f_type = "kismet.device.base.type";
constexpr const char *f_packets = "kismet.device.base.packets.total";
constexpr const char *f_mac = "kismet.device.base.macaddr";
constexpr const char *f_signal = "kismet.device.base.signal/kismet.common.signal.last_signal";
constexpr const char *f_freq = "kismet.device.base.frequency";
constexpr const char *f_first = "kismet.device.base.first_time";
constexpr const char *f_last = "kismet.device.base.last_time";
constexpr const char *f_int = "test.int";
constexpr const char *f_real = "test.real";

constexpr int64_t now = 5000;

/* As the parser stores them: first byte in the top byte */
constexpr uint64_t mac6(uint8_t a, uint8_t b, uint8_t c, uint8_t d, uint8_t e, uint8_t f) {
    return ((uint64_t) a << 56) | ((uint64_t) b << 48) | ((uint64_t) c << 40) | ((uint64_t) d << 32) |
        ((uint64_t) e << 24) | ((uint64_t) f << 16);
}

constexpr int64_t addr(int a, int b, int c, int d) {
    return ((int64_t) a << 24) | ((int64_t) b << 16) | ((int64_t) c << 8) | d;
}

class test_resolver : public resolver {
public:
    int resolve(const std::string& name, ftype& t) override {
        static const std::map<std::string, ftype> fields = {
            {"kismet.device.base.commonname", ftype::string},
            {"kismet.device.base.type", ftype::string},
            {"kismet.device.base.packets.total", ftype::uinteger},
            {"kismet.device.base.macaddr", ftype::mac},
            {"kismet.device.base.signal", ftype::map},
            {"kismet.common.signal.last_signal", ftype::integer},
            {"kismet.device.base.frequency", ftype::real},
            {"kismet.device.base.first_time", ftype::uinteger},
            {"kismet.device.base.last_time", ftype::uinteger},
            {"kismet.device.base.location", ftype::map},
            {"kismet.common.location.avg_loc", ftype::map},
            {"kismet.common.location.geopoint", ftype::real_list},
            {"kismet.device.base.tags", ftype::container},
            {"test.ip", ftype::map},
            {"kismet.common.ipdata.address", ftype::ipv4},
            {"dot11.device", ftype::map},
            {"dot11.device.client_map", ftype::container},
            {"dot11.client.dhcp_host", ftype::string},
            {"test.int", ftype::integer},
            {"test.real", ftype::real},
        };
        auto f = fields.find(name);
        if (f == fields.end())
            return -1;
        t = f->second;
        return static_cast<int>(std::distance(fields.begin(), f)) + 1;
    }
};

struct test_device {
    std::map<std::string, int64_t> ints;
    std::map<std::string, double> reals;
    std::map<std::string, std::string> strs;
    std::map<std::string, uint64_t> macs;
    /* [lon, lat] points */
    std::map<std::string, std::vector<double>> real_lists;
    /* Leaves of paths through the client map */
    std::map<std::string, std::vector<std::string>> str_lists;
    std::set<std::string> tags;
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
    std::deque<int_text_buf> int_bufs;
    size_t int_used = 0;

    bool load(const field_slot& f, value& out) override {
        out = value{};

        if (f.index >= 0) {
            auto l = d->real_lists.find(f.text);
            if (l == d->real_lists.end() || l->second.size() <= (size_t) f.index)
                return false;
            out.f = l->second[f.index];
            out.valid = 1;
            return true;
        }

        if (auto i = d->ints.find(f.text); i != d->ints.end()) {
            if (f.how == derive::ipv4_text) {
                if (used == bufs.size())
                    bufs.emplace_back();
                return v4_text(i->second, bufs[used++], out);
            }
            if (f.how == derive::int_text) {
                if (int_used == int_bufs.size())
                    int_bufs.emplace_back();
                const auto t = int_text(i->second, int_bufs[int_used++]);
                out.s = t.data();
                out.len = static_cast<uint32_t>(t.size());
                out.valid = 1;
                return true;
            }
            out.i = i->second;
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
        if (auto m = d->macs.find(f.text); m != d->macs.end()) {
            out.m = m->second;
            out.valid = 1;
            return true;
        }
        return false;
    }

    bool any(const field_slot& f, bool (*fn)(const value&, const void *), const void *arg) override {
        auto l = d->str_lists.find(f.text);
        if (l == d->str_lists.end())
            return false;
        for (const auto& s : l->second) {
            value x{};
            x.s = s.c_str();
            x.len = static_cast<uint32_t>(s.size());
            x.valid = 1;
            if (fn(x, arg))
                return true;
        }
        return false;
    }

    int64_t count(const field_slot& f) override {
        auto l = d->str_lists.find(f.text);
        return l == d->str_lists.end() ? 0 : static_cast<int64_t>(l->second.size());
    }

    bool exists(const field_slot& f) override {
        if (!f.key.empty())
            return d->tags.count(f.key) != 0;
        return d->ints.count(f.text) || d->reals.count(f.text) || d->strs.count(f.text) ||
            d->macs.count(f.text) || d->real_lists.count(f.text) || d->str_lists.count(f.text);
    }

    void reset() override {
        used = 0;
        int_used = 0;
    }
};

/* Rows are referred to by number in the expected orders below */
static std::vector<test_device> devices() {
    std::vector<test_device> v(8);
    constexpr double inf = std::numeric_limits<double>::infinity();

    v[0].strs[f_name] = "office printer";
    v[0].strs[f_type] = "AP";
    v[0].ints[f_packets] = 150;
    v[0].macs[f_mac] = mac6(0x02, 0, 0, 0, 0, 0x10);
    v[0].ints[f_signal] = -40;
    v[0].reals[f_freq] = 2412.0;
    v[0].ints[f_first] = 100;
    v[0].ints[f_last] = 1000;
    v[0].ints[ip_addr] = addr(192, 0, 2, 10);
    v[0].real_lists[geopoint] = {-140.5, -45.25};
    v[0].ints[f_int] = 5;
    v[0].reals[f_real] = 1.5;
    v[0].tags = {"watch"};

    /* Rows 1, 2 and 6 tie on name, packets, signal and frequency; 6 is a copy of 1 */
    v[1].strs[f_name] = "laptop";
    v[1].strs[f_type] = "client";
    v[1].ints[f_packets] = 5;
    v[1].macs[f_mac] = mac6(0x06, 0, 0, 0, 0, 0x01);
    v[1].ints[f_signal] = -70;
    v[1].reals[f_freq] = 5180.0;
    v[1].ints[f_first] = 1500;
    v[1].ints[f_last] = 2000;
    v[1].str_lists[client_host] = {"laptop-one", "Laptop-One"};
    v[1].ints[f_int] = INT64_MAX;
    v[1].reals[f_real] = inf;

    v[2].strs[f_name] = "laptop";
    v[2].strs[f_type] = "Client";
    v[2].ints[f_packets] = 5;
    v[2].macs[f_mac] = mac6(0x02, 0, 0, 0, 0, 0x02);
    v[2].ints[f_signal] = -70;
    v[2].reals[f_freq] = 5180.0;
    v[2].ints[f_first] = 1500;
    v[2].ints[f_last] = 2000;
    v[2].ints[ip_addr] = addr(192, 0, 2, 9);
    v[2].ints[f_int] = INT64_MIN;
    v[2].reals[f_real] = -inf;

    /* Empty name, no packets, NaN values */
    v[3].strs[f_name] = "";
    v[3].ints[f_packets] = 0;
    v[3].macs[f_mac] = mac6(0x0a, 0, 0, 0, 0, 0x03);
    v[3].reals[f_freq] = std::nan("");
    v[3].ints[f_last] = 0;
    v[3].ints[f_int] = -1;
    v[3].reals[f_real] = std::nan("");

    /* Row 4 has nothing */

    v[5].strs[f_name] = "dev12";
    v[5].ints[f_packets] = 2;
    v[5].ints[f_signal] = 0;
    v[5].reals[f_freq] = 0.0;
    v[5].ints[f_first] = 3000;
    v[5].ints[f_last] = 3000;
    v[5].ints[ip_addr] = (int64_t) UINT32_MAX + 1;
    /* A point with no latitude */
    v[5].real_lists[geopoint] = {-150.0};
    v[5].ints[f_int] = 0;
    v[5].reals[f_real] = -0.0;

    v[6] = v[1];

    v[7].strs[f_name] = "dev3";
    v[7].ints[f_packets] = 101;
    v[7].macs[f_mac] = mac6(0x02, 0, 0, 0, 0, 0x10);
    v[7].ints[f_last] = 4000;
    v[7].str_lists[client_host] = {"phone"};
    v[7].ints[f_int] = (int64_t) 1 << 62;
    v[7].reals[f_real] = 1e308;
    v[7].tags = {"other"};

    return v;
}

/* First-match rules for the 'rule' keys: an icase string test, a test over a multi path,
 * IPv4 text, a numeric test with a tag, and a MAC prefix */
static const std::string rule_corpus =
    "rule printer { when name icontains \"PRINTER\" tag \"p\" }\n"
    "rule client_one { when " + std::string(client_host) + " == \"laptop-one\" tag \"c\" }\n"
    "rule docnet { when " + std::string(ip_addr) + " startswith \"192.0.2.\" tag \"n\" }\n"
    "rule busy { when packets > 100 and not has_tag(\"other\") tag \"b\" }\n"
    "rule local { when mac == 02:00 tag \"l\" }\n";

struct sort_case {
    std::string text;
    /* Expected order, when the case pins one */
    std::vector<uint32_t> order;
};

static std::vector<sort_case> sort_corpus() {
    const std::string ip(ip_addr), host(client_host);

    std::vector<sort_case> c = {
        /* From baseline_test and text_test */
        {"sort by_packets { by packets desc }", {0, 7, 1, 2, 6, 5, 3, 4}},
        {"sort by_ip { by " + ip + " }", {2, 0, 5, 1, 3, 4, 6, 7}},

        /* The device list's columns; ties keep row order, missing values go last */
        {"sort by_name { by name }", {3, 5, 7, 1, 2, 6, 0, 4}},
        {"sort by_name_desc { by name desc }", {0, 1, 2, 6, 7, 5, 3, 4}},
        {"sort by_mac { by mac desc }", {3, 1, 6, 0, 7, 2, 4, 5}},
        {"sort by_signal { by signal desc, name }", {5, 0, 1, 2, 6, 3, 7, 4}},
        {"sort by_freq { by frequency, packets desc }", {5, 0, 1, 2, 6, 7, 3, 4}},
        {"sort by_last { by last_time desc }", {7, 5, 1, 2, 6, 0, 3, 4}},

        /* 'rule' keys */
        {"sort by_rule { by rule, name }", {0, 1, 6, 2, 7, 3, 5, 4}},
        {"sort by_rule_desc { by rule desc }", {}},

        /* Time */
        {"sort by_age { by age(last_time) }", {}},
        {"sort by_uptime { by now - first_time desc, uptime }", {}},
        {"sort by_now { by now }", {0, 1, 2, 3, 4, 5, 6, 7}},

        /* Mixed integer and real arithmetic */
        {"sort by_mixed { by packets + frequency }", {}},
        {"sort by_ratio { by test.real / packets, frequency / 2 }", {}},
        {"sort by_scaled { by packets * 1.5 desc, signal - 0.5 }", {}},

        /* Integer overflow and division make missing keys */
        {"sort by_overflow { by test.int + 1, test.int - 1, test.int * 2, -test.int }", {}},
        {"sort by_division { by test.int / packets, test.int % packets, test.int / -1, test.int % -1 }", {}},

        /* Booleans and predicates */
        {"sort by_bool { by packets > 100 desc, name icontains \"printer\", not exists(name) }", {}},
        {"sort by_mixed_compare { by packets > 2.5, signal <= -40.5, frequency == 5180 }", {}},
        {"sort by_ip_text { by " + ip + " == \"192.0.2.10\", " + ip + " contains \"0.2\" desc }", {}},
        {"sort by_set { by packets in [1, 5, 2.5], type in [\"ap\", \"client\"] desc, mac in [02:00:00:00:00:10] }", {}},
        {"sort by_strings { by name startswith \"dev\", name endswith \"top\", type == \"client\" }", {}},
        {"sort by_int_text { by packets contains \"5\" desc, signal startswith \"-4\", test.int endswith \"5\" desc }",
            {}},
        {"sort by_logic { by packets > 1 and signal < 0, packets > 100 or has_tag(\"watch\") }", {}},

        /* Locations, counts over a multi path, tags */
        {"sort by_location { by lat(location), lon(location) desc }", {}},
        {"sort by_count { by count(" + host + ") desc, exists(" + host + ") }", {}},
        {"sort by_tag { by has_tag(\"watch\") desc, name }", {}},

        /* NaN sorts as missing; infinities order; -0.0 equals 0.0 */
        {"sort by_nan { by test.real }", {2, 5, 0, 7, 1, 6, 3, 4}},
        {"sort by_nan_math { by test.real - test.real, test.real * 0.0, test.real * 10.0 }", {}},
        {"sort by_neg_real { by -test.real desc, -frequency }", {}},

        /* The most keys a sort can have */
        {"sort by_eight { by packets, name, mac, signal, frequency, rule, test.int, last_time desc }", {}},
    };

#ifdef HAVE_LIBPCRE2
    c.push_back({"sort by_regex { by name matches \"^dev[0-9]+$\" desc, name }", {5, 7, 3, 1, 2, 6, 0, 4}});
#endif

    return c;
}

/* A key copied out of the env's storage, for comparing after the env is reset */
struct key_copy {
    bool valid = false;
    int64_t i = 0;
    double f = 0;
    uint64_t m = 0;
    std::string s;
};

static key_copy copy_key(const value& v, vtype t) {
    key_copy k;
    k.valid = v.valid != 0;
    if (!k.valid)
        return k;

    switch (t) {
        case vtype::real:
            k.f = v.f;
            break;
        case vtype::mac:
            k.m = v.m;
            break;
        case vtype::string:
            if (v.s != nullptr)
                k.s.assign(v.s, v.len);
            else if (v.len != 0)
                k.s = "<null string with a length>";
            break;
        default:
            k.i = v.i;
            break;
    }
    return k;
}

/* Equal as the sort compares them, except that two NaNs are the same key here */
static bool same_key(const key_copy& a, const key_copy& b, vtype t) {
    if (a.valid != b.valid)
        return false;
    if (!a.valid)
        return true;

    switch (t) {
        case vtype::real:
            return a.f == b.f || (std::isnan(a.f) && std::isnan(b.f));
        case vtype::mac:
            return a.m == b.m;
        case vtype::string:
            return a.s == b.s;
        default:
            return a.i == b.i;
    }
}

static std::string show(const key_copy& k, vtype t) {
    if (!k.valid)
        return "missing";
    switch (t) {
        case vtype::real: return std::to_string(k.f);
        case vtype::mac: return std::to_string(k.m);
        case vtype::string: return "\"" + k.s + "\"";
        default: return std::to_string(k.i);
    }
}

static std::string build(ruleset& rs, const std::string& text) {
    try {
        parse_source src;
        src.origin = "test";
        rs.parse(text, src);
        test_resolver res;
        rs.compile(res);
    } catch (const parse_error& e) {
        return e.what();
    }
    return "";
}

using keys_t = std::vector<key_copy>;

enum class backend : uint8_t { tree, vm, jit };

static keys_t device_keys(const ruleset& rs, eval_ctx& ctx, test_env& e, const test_device& d, size_t s,
        backend b) {
    const auto& sd = rs.sort(s);
    std::vector<value> out(sd.keys.size());

    e.d = &d;
    ctx.next_device(now);

    switch (b) {
        case backend::tree: eval_sort_tree(rs, ctx, s, out.data()); break;
        case backend::vm: rs.eval_sort_vm(ctx, s, out.data()); break;
        case backend::jit: rs.eval_sort(ctx, s, out.data()); break;
    }

    keys_t k;
    for (size_t i = 0; i < out.size(); i++)
        k.push_back(copy_key(out[i], sd.keys[i].type));
    return k;
}

static std::vector<uint32_t> table_order(const ruleset& rs, eval_ctx& ctx, test_env& e,
        const std::vector<test_device>& devs, size_t s) {
    sort_table t(rs, s);
    t.reserve(devs.size());
    for (const auto& d : devs) {
        e.d = &d;
        ctx.next_device(now);
        t.add(ctx);
    }
    return t.order();
}

static std::string show_order(const std::vector<uint32_t>& o) {
    std::string r;
    for (auto i : o)
        r += (r.empty() ? "" : " ") + std::to_string(i);
    return r;
}

static size_t keys_compared = 0;
static bool jit_tested = false;

static void cross_check(const sort_case& c) {
    const std::string text = rule_corpus + c.text;

    /* One set stays on the VM, so its sort table orders by VM keys */
    ruleset rs_vm, rs_jit;
    auto err = build(rs_vm, text);
    if (err.empty())
        err = build(rs_jit, text);
    if (!err.empty()) {
        fprintf(stderr, "  sort: %s\n  error: %s\n", c.text.c_str(), err.c_str());
        failures++;
        return;
    }

    std::string jerr;
    const bool have_jit = rs_jit.jit(jerr);
    if (!have_jit) {
        static bool told = false;
        if (!told)
            fprintf(stderr, "no JIT here (%s); checking the tree and VM only\n", jerr.c_str());
        told = true;
    }
    jit_tested |= have_jit;

    test_env e_vm, e_jit;
    eval_ctx ctx_vm, ctx_jit;
    ctx_vm.bind(&rs_vm, &e_vm);
    ctx_jit.bind(&rs_jit, &e_jit);

    const auto devs = devices();
    const size_t s = rs_vm.sort_count() - 1;
    const auto& sd = rs_vm.sort(s);

    for (size_t di = 0; di < devs.size(); di++) {
        const auto tree = device_keys(rs_vm, ctx_vm, e_vm, devs[di], s, backend::tree);
        const auto vm = device_keys(rs_vm, ctx_vm, e_vm, devs[di], s, backend::vm);
        const auto vm2 = device_keys(rs_jit, ctx_jit, e_jit, devs[di], s, backend::vm);
        const auto jit = have_jit ? device_keys(rs_jit, ctx_jit, e_jit, devs[di], s, backend::jit) : vm;

        for (size_t k = 0; k < sd.keys.size(); k++) {
            const auto t = sd.keys[k].type;
            keys_compared++;
            if (same_key(tree[k], vm[k], t) && same_key(tree[k], vm2[k], t) && same_key(tree[k], jit[k], t))
                continue;
            fprintf(stderr, "  sort: %s\n    device %zu key %zu (%s): tree %s vm %s vm (jit set) %s jit %s\n",
                    c.text.c_str(), di, k, vtype_name(t), show(tree[k], t).c_str(), show(vm[k], t).c_str(),
                    show(vm2[k], t).c_str(), show(jit[k], t).c_str());
            failures++;
        }
    }

    const auto order_vm = table_order(rs_vm, ctx_vm, e_vm, devs, s);
    const auto order_jit = table_order(rs_jit, ctx_jit, e_jit, devs, s);

    if (order_vm != order_jit) {
        fprintf(stderr, "  sort: %s\n    vm order %s, jit order %s\n", c.text.c_str(), show_order(order_vm).c_str(),
                show_order(order_jit).c_str());
        failures++;
    }

    if (!c.order.empty() && order_vm != c.order) {
        fprintf(stderr, "  sort: %s\n    order %s, wanted %s\n", c.text.c_str(), show_order(order_vm).c_str(),
                show_order(c.order).c_str());
        failures++;
    }
}

static void test_corpus() {
    for (const auto& c : sort_corpus())
        cross_check(c);
}

/* The comparison itself must catch differences, or a broken backend would pass */
static void test_same_key() {
    key_copy a, b;
    a.valid = true;
    a.f = 1.0;
    CHECK(!same_key(a, b, vtype::real));
    b.valid = true;
    b.f = std::nan("");
    CHECK(!same_key(a, b, vtype::real));
    a.f = std::nan("");
    CHECK(same_key(a, b, vtype::real));
    a.f = -0.0;
    b.f = 0.0;
    CHECK(same_key(a, b, vtype::real));

    key_copy s1, s2;
    s1.valid = s2.valid = true;
    s1.s = std::string("ab\0", 3);
    s2.s = "ab";
    CHECK(!same_key(s1, s2, vtype::string));

    /* Payloads of missing keys don't matter */
    key_copy m1, m2;
    m1.i = 4;
    CHECK(same_key(m1, m2, vtype::integer));

    key_copy i1, i2;
    i1.valid = i2.valid = true;
    i1.i = 1;
    CHECK(!same_key(i1, i2, vtype::boolean));
}

/* The tree reference agrees with eval_tree on whole rules, so it evaluates what the
 * library's own reference does */
static void test_tree_matches_rules() {
    ruleset rs;
    auto err = build(rs, rule_corpus + "sort by_rule { by rule }");
    CHECK(err == "");
    if (!err.empty())
        return;

    test_env e;
    eval_ctx ctx;
    ctx.bind(&rs, &e);

    const std::vector<int64_t> want = {0, 1, 2, 5, 5, 5, 1, 4};
    const auto devs = devices();
    for (size_t di = 0; di < devs.size(); di++) {
        const auto k = device_keys(rs, ctx, e, devs[di], 0, backend::tree);
        CHECK(k.size() == 1 && k[0].valid && k[0].i == want[di]);

        e.d = &devs[di];
        ctx.next_device(now);
        int64_t first = static_cast<int64_t>(rs.size());
        for (size_t r = 0; r < rs.size(); r++)
            if (rs.eval_tree(ctx, r)) {
                first = static_cast<int64_t>(r);
                break;
            }
        CHECK(first == want[di]);
    }
}

int main() {
    test_same_key();
    test_tree_matches_rules();
    test_corpus();

    if (failures != 0) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }

    printf("device rules sort: all tests passed (%zu sorts, %zu keys compared, %s)\n", sort_corpus().size(),
            keys_compared, jit_tested ? "tree, VM and JIT" : "tree and VM; no JIT");
    return 0;
}
