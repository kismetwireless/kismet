/* The device rules regex time ceiling: a device whose regex tests take longer than 50 ms
 * (kis_regex::max_device_match_time) matches no rule with a regex test, a 'not' of one
 * included, but still matches a rule without one, through the tree (masked afterwards as
 * eval_all does), VM and JIT backends, for
 * every rule, the first-match search and sort keys (a regex key taken before the time ran out
 * is missing too), and stops soon after the ceiling; the next device starts over and matches.
 * Without PCRE2, 'matches' is refused.  Synthetic values only.
 *
 *   make test/device_rules/ceiling_test && test/device_rules/ceiling_test
 */

#include "config.h"

#include <time.h>

#include <chrono>
#include <cstdio>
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

constexpr const char *f_name = "kismet.device.base.commonname";

/* Rules of costly terms, a 'not' of a regex test, and a rule with no regex test */
constexpr size_t costly_rules = 16;
constexpr size_t terms_per_rule = 100;
constexpr size_t not_rule = costly_rules;
constexpr size_t cheap_rule = costly_rules + 1;

class test_resolver : public resolver {
public:
    int resolve(const std::string& name, ftype& t) override {
        if (name != f_name)
            return -1;
        t = ftype::string;
        return 1;
    }
};

class test_env : public env {
public:
    const std::string *name = nullptr;

    bool load(const field_slot& f, value& out) override {
        if (f.text != f_name || name == nullptr)
            return false;
        out = value{};
        out.s = name->c_str();
        out.len = static_cast<uint32_t>(name->size());
        out.valid = 1;
        return true;
    }

    bool any(const field_slot&, bool (*)(const value&, const void *), const void *) override {
        return false;
    }

    int64_t count(const field_slot&) override {
        return 0;
    }

    bool exists(const field_slot& f) override {
        return f.text == f_name && name != nullptr;
    }
};

/* terms_per_rule regex tests of the name, or'ed */
static std::string terms(const std::string& pattern) {
    std::string t;
    for (size_t i = 0; i < terms_per_rule; i++)
        t += std::string(i == 0 ? "" : " or ") + f_name + " matches \"" + pattern + "\"";
    return t;
}

static std::string rules_text() {
    std::string t;

    for (size_t r = 0; r < costly_rules; r++)
        t += "rule costly" + std::to_string(r) + " { when " + terms("^(a|aa)+$") + " tag \"c\" }\n";

    t += std::string("rule not_re { when not (") + f_name + " matches \"^(a|aa)+$\") tag \"n\" }\n";
    t += std::string("rule cheap { when ") + f_name + " endswith \"!\" tag \"e\" }\n";
    t += "sort by_rule { by rule }\n";
    /* A regex key taken before the rule key runs out of time, and a key with no regex */
    t += std::string("sort by_mix { by ") + f_name + " matches \"^a\", rule, " + f_name + " }\n";
    /* A rule key that finds a regex rule before costly keys run out of time (each about half the
     * ceiling); without the start optimizations the missing 'b' isn't found before matching */
    const auto late_key = terms("(*NO_START_OPT)^(a|aa)+b$");
    t += "sort by_late { by rule, " + late_key + ", " + late_key + ", " + late_key + " }\n";
    return t;
}

static std::string build(ruleset& rs) {
    try {
        rs.parse(rules_text());
        test_resolver res;
        rs.compile(res);
    } catch (const parse_error& e) {
        return e.what();
    }
    return "";
}

static std::chrono::nanoseconds thread_cpu() {
    struct timespec ts;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts);
    return std::chrono::seconds{ts.tv_sec} + std::chrono::nanoseconds{ts.tv_nsec};
}

enum class backend : uint8_t { tree, vm, jit };

static const char *backend_name(backend b) {
    switch (b) {
        case backend::tree: return "tree";
        case backend::vm: return "vm";
        default: return "jit";
    }
}

/* Which rules the device matches, through one backend */
static std::vector<uint8_t> eval_rules(const ruleset& rs, eval_ctx& ctx, backend b) {
    std::vector<uint8_t> out(rs.size(), 0);

    if (b == backend::tree) {
        for (size_t r = 0; r < rs.size(); r++)
            out[r] = rs.eval_tree(ctx, r);
        /* eval_tree judges one rule at a time; mask the regex rules afterwards as eval_all does */
        if (ctx.over)
            for (size_t r = 0; r < rs.size(); r++)
                if (rs.compiled[r].regex)
                    out[r] = 0;
    } else {
        rs.eval_all(ctx, nullptr, out.data());
    }

    return out;
}

/* Whether any rule with a regex test matched */
static bool regex_hit(const std::vector<uint8_t>& v) {
    for (size_t r = 0; r <= not_rule && r < v.size(); r++)
        if (v[r])
            return true;
    return false;
}

static void check_backend(const ruleset& rs, eval_ctx& ctx, test_env& e, backend b) {
    /* Each match runs to the match limit; a much longer name overflows the regex JIT's stack
     * at once instead */
    const std::string costly = std::string(30, 'a') + "!";
    /* Matches the costly rules' pattern at once */
    const std::string quick = "aa";

    /* The costly device, timed */
    e.name = &costly;
    ctx.next_device(0);
    const auto t0 = thread_cpu();
    const auto w0 = std::chrono::steady_clock::now();
    const auto hit = eval_rules(rs, ctx, b);
    const auto cpu_ms = std::chrono::duration_cast<std::chrono::milliseconds>(thread_cpu() - t0).count();
    const auto wall_ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - w0).count();
    printf("%s: costly device %s, %s the rule without one, after %lld ms CPU, %lld ms wall\n",
            backend_name(b), regex_hit(hit) ? "matched a regex rule" : "matched no regex rule",
            hit[cheap_rule] ? "matched" : "missed",
            (long long) cpu_ms, (long long) wall_ms);
    CHECK(hit.size() == rs.size() && !regex_hit(hit) && hit[cheap_rule]);
    /* The ceiling plus up to 4 matches, with room for sanitizer builds */
    CHECK(cpu_ms < 250);

    /* The next device starts over and matches the regex rules */
    e.name = &quick;
    ctx.next_device(0);
    const auto hit_quick = eval_rules(rs, ctx, b);
    CHECK(hit_quick.size() == rs.size() && hit_quick[0] && hit_quick[costly_rules - 1] &&
            !hit_quick[not_rule] && !hit_quick[cheap_rule]);

    if (b == backend::tree) {
        e.name = nullptr;
        return;
    }

    /* First match and a 'rule' sort key agree with the rules; the JIT finds the 'not' rule
     * first on the costly device, which doesn't count */
    e.name = &costly;
    ctx.next_device(0);
    CHECK(rs.first_match(ctx, nullptr) == cheap_rule);

    e.name = &quick;
    ctx.next_device(0);
    CHECK(rs.first_match(ctx, nullptr) == 0);

    value key{};
    e.name = &costly;
    ctx.next_device(0);
    if (b == backend::vm)
        rs.eval_sort_vm(ctx, 0, &key);
    else
        rs.eval_sort(ctx, 0, &key);
    CHECK(key.valid && key.i == (int64_t) cheap_rule);

    e.name = &quick;
    ctx.next_device(0);
    if (b == backend::vm)
        rs.eval_sort_vm(ctx, 0, &key);
    else
        rs.eval_sort(ctx, 0, &key);
    CHECK(key.valid && key.i == 0);

    /* Devices sorted by the key: the quick one first */
    std::vector<const std::string *> devs{&costly, &quick};
    sort_table table(rs, 0);
    for (auto d : devs) {
        e.name = d;
        ctx.next_device(0);
        table.add(ctx);
    }
    const auto order = table.order();
    CHECK(order.size() == 2 && order[0] == 1 && order[1] == 0);

    /* The costly device's regex key is missing, though it matched before the rule key ran out
     * of time; its other keys stay */
    sort_table mix(rs, 1);
    for (auto d : devs) {
        e.name = d;
        ctx.next_device(0);
        mix.add(ctx);
    }
    CHECK(mix.size() == 2);
    if (mix.size() == 2) {
        CHECK(!mix.key(0, 0).valid);
        CHECK(mix.key(0, 1).valid && mix.key(0, 1).i == (int64_t) cheap_rule);
        CHECK(mix.key(0, 2).valid && mix.key(0, 2).len == costly.size());
        CHECK(mix.key(1, 0).valid && mix.key(1, 0).i == 1);
        CHECK(mix.key(1, 1).valid && mix.key(1, 1).i == 0);
        CHECK(mix.key(1, 2).valid && mix.key(1, 2).len == quick.size());
    }

    /* The first rule matches this name at once, the late keys' pattern runs to the limit; once
     * the time is out the rule key is taken again and finds no rule without a regex test */
    const std::string late = std::string(30, 'a');
    sort_table late_table(rs, 2);
    e.name = &late;
    ctx.next_device(0);
    late_table.add(ctx);
    CHECK(late_table.size() == 1);
    if (late_table.size() == 1) {
        CHECK(late_table.key(0, 0).valid && late_table.key(0, 0).i == (int64_t) rs.size());
        for (size_t k = 1; k < 4; k++)
            CHECK(!late_table.key(0, k).valid);
    }

    e.name = nullptr;
}

int main() {
    setvbuf(stdout, nullptr, _IOLBF, 0);

#ifndef HAVE_LIBPCRE2
    ruleset refused;
    const auto err = build(refused);
    printf("ceiling_test: no PCRE2: %s\n", err.c_str());
    CHECK(err.find("'matches' needs Kismet built with pcre2") != std::string::npos);
#else
    ruleset rs_vm, rs_jit;
    auto err = build(rs_vm);
    if (err.empty())
        err = build(rs_jit);
    if (!err.empty()) {
        fprintf(stderr, "rules didn't build: %s\n", err.c_str());
        return 1;
    }

    test_env e_vm, e_jit;
    eval_ctx ctx_vm, ctx_jit;
    ctx_vm.bind(&rs_vm, &e_vm);

    check_backend(rs_vm, ctx_vm, e_vm, backend::tree);
    check_backend(rs_vm, ctx_vm, e_vm, backend::vm);

    std::string jerr;
    if (rs_jit.jit(jerr)) {
        ctx_jit.bind(&rs_jit, &e_jit);
        check_backend(rs_jit, ctx_jit, e_jit, backend::jit);
    } else {
        printf("no JIT here (%s); checked the tree and VM only\n", jerr.c_str());
    }
#endif

    if (failures != 0) {
        printf("ceiling_test: %d failures\n", failures);
        return 1;
    }

    printf("ceiling_test: PASS\n");
    return 0;
}
