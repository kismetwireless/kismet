/* The device rules regex time ceiling: a device whose regex tests take longer than 50 ms
 * (kis_regex::max_device_match_time) matches no rule with a regex test, a 'not' of one
 * included, but still matches a rule without one, through the tree (masked afterwards as
 * eval_all does), VM and JIT backends, for
 * every rule, the first-match search and sort keys (a regex key taken before the time ran out
 * is missing too), and stops soon after the ceiling; the next device starts over and matches.
 * Live passes hold off a device's regex tests for 60 s after it goes over, keeping its regex
 * rules' last result (regex_hold, on a fake clock).  Without PCRE2, 'matches' is refused.  Synthetic values only.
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

using hold_clock = regex_hold::clock;

/* The wanted rules, the others 0, through one backend */
static std::vector<uint8_t> eval_wanted(const ruleset& rs, eval_ctx& ctx, backend b, const std::vector<uint8_t>& want) {
    std::vector<uint8_t> out(rs.size(), 0);

    if (b == backend::tree) {
        for (size_t r = 0; r < rs.size(); r++)
            out[r] = want[r] && rs.eval_tree(ctx, r);
    } else {
        rs.eval_all(ctx, want.data(), out.data());
    }

    return out;
}

/* One live pass as device_rules::eval_device runs it, every rule live: a held device starts over
 * its regex time and only its rules without a regex test are evaluated, the others keep their
 * last result (prev); one that goes over in a pass that wasn't held starts the hold */
static std::vector<uint8_t> live_pass(const ruleset& rs, eval_ctx& ctx, backend b, regex_hold& hold,
        hold_clock::time_point now, const std::vector<uint8_t>& prev) {
    const bool held = hold.started() && hold.held(now);

    std::vector<uint8_t> want(rs.size(), 1);
    if (held)
        for (size_t r = 0; r < rs.size(); r++)
            want[r] = !rs.compiled[r].regex;

    ctx.next_device(0, held);
    auto out = eval_wanted(rs, ctx, b, want);
    for (size_t r = 0; r < rs.size(); r++)
        if (!want[r])
            out[r] = prev[r];

    if (!held && ctx.over)
        hold.start(now);
    return out;
}

/* A timer pass, which never reads the hold */
static std::vector<uint8_t> timer_pass(const ruleset& rs, eval_ctx& ctx, backend b) {
    ctx.next_device(0);
    return eval_rules(rs, ctx, b);
}

/* Live passes on a fake clock: after a device goes over, live passes run none of its regex tests
 * (no new over count) for regex_hold::hold_time and its regex rules keep their last result, so
 * live and timer passes interleaved during the hold don't flap; a held pass doesn't extend the
 * hold, the rule without a regex test is still evaluated, other devices aren't held, and the
 * regex rules are evaluated again once the hold is over */
static void check_live_hold(const ruleset& rs, eval_ctx& ctx, test_env& e, backend b) {
    const std::string costly = std::string(30, 'a') + "!";
    const std::string quick = "aa";
    const hold_clock::time_point t0{std::chrono::hours{1}};
    const auto hold_time = regex_hold::hold_time;
    const std::vector<uint8_t> none(rs.size(), 0);
    regex_hold hold, other;

    CHECK(!hold.started() && !hold.held(t0));
    ctx.over_count = 0;

    /* The pass that goes over reads the regex rules as missed and starts the hold */
    e.name = &costly;
    auto hit = live_pass(rs, ctx, b, hold, t0, none);
    CHECK(!regex_hit(hit) && hit[cheap_rule]);
    CHECK(ctx.over && ctx.over_count == 1);
    CHECK(hold.started() && hold.held(t0));

    /* Held: no regex test runs, so the costly device is quick and isn't counted again */
    const auto t_cpu = thread_cpu();
    hit = live_pass(rs, ctx, b, hold, t0 + std::chrono::seconds{1}, hit);
    const auto held_ms = std::chrono::duration_cast<std::chrono::milliseconds>(thread_cpu() - t_cpu).count();
    printf("%s: held costly device %s, %s the rule without one, after %lld ms CPU\n",
            backend_name(b), regex_hit(hit) ? "matched a regex rule" : "matched no regex rule",
            hit[cheap_rule] ? "matched" : "missed", (long long) held_ms);
    CHECK(!regex_hit(hit) && hit[cheap_rule]);
    CHECK(ctx.over && ctx.over_count == 1);
    CHECK(held_ms < 20);

    /* A timer pass on a name the regex rules match; held live passes after it keep that result,
     * whatever the name, and still evaluate the rule without a regex test */
    e.name = &quick;
    hit = timer_pass(rs, ctx, b);
    CHECK(hit[0] && hit[costly_rules - 1] && !hit[not_rule] && !hit[cheap_rule]);
    const auto timer_hit = hit;
    for (int i = 0; i < 4; i++) {
        e.name = (i & 1) ? &costly : &quick;
        hit = live_pass(rs, ctx, b, hold, t0 + hold_time / 2 + std::chrono::seconds{i}, hit);
        for (size_t r = 0; r <= not_rule; r++)
            CHECK(hit[r] == timer_hit[r]);
        CHECK(hit[cheap_rule] == ((i & 1) != 0));
    }
    CHECK(ctx.over_count == 1);

    /* A timer pass that goes over: the held live passes keep its misses */
    e.name = &costly;
    hit = timer_pass(rs, ctx, b);
    CHECK(!regex_hit(hit) && hit[cheap_rule] && ctx.over_count == 2);
    e.name = &quick;
    hit = live_pass(rs, ctx, b, hold, t0 + hold_time / 2 + std::chrono::seconds{10}, hit);
    CHECK(!regex_hit(hit) && !hit[cheap_rule]);

    /* Another device isn't held */
    hit = live_pass(rs, ctx, b, other, t0 + std::chrono::seconds{1}, none);
    CHECK(hit[0] && hit[costly_rules - 1] && !hit[not_rule] && !other.started());

    /* Still held just before the hold ends, which the held passes didn't extend */
    e.name = &costly;
    hit = live_pass(rs, ctx, b, hold, t0 + hold_time - std::chrono::milliseconds{1}, none);
    CHECK(!regex_hit(hit) && hit[cheap_rule] && ctx.over_count == 2);

    /* Evaluated again at hold_time; a device that keeps under the ceiling isn't held again */
    e.name = &quick;
    hit = live_pass(rs, ctx, b, hold, t0 + hold_time, hit);
    CHECK(hit[0] && hit[costly_rules - 1] && !hit[not_rule] && !ctx.over);
    CHECK(!hold.held(t0 + hold_time));

    /* Over again: a new hold from that pass */
    const auto t1 = t0 + hold_time + std::chrono::seconds{1};
    e.name = &costly;
    hit = live_pass(rs, ctx, b, hold, t1, hit);
    CHECK(!regex_hit(hit) && hit[cheap_rule] && ctx.over_count == 3);
    CHECK(hold.held(t1 + hold_time - std::chrono::milliseconds{1}) && !hold.held(t1 + hold_time));

    ctx.over_count = 0;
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
    check_live_hold(rs_vm, ctx_vm, e_vm, backend::tree);
    check_live_hold(rs_vm, ctx_vm, e_vm, backend::vm);

    std::string jerr;
    if (rs_jit.jit(jerr)) {
        ctx_jit.bind(&rs_jit, &e_jit);
        check_backend(rs_jit, ctx_jit, e_jit, backend::jit);
        check_live_hold(rs_jit, ctx_jit, e_jit, backend::jit);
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
