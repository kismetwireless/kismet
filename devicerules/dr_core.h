/*
    This file is part of Kismet

    Kismet is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

    Kismet is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with Kismet; if not, write to the Free Software
    Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
*/

#ifndef __DR_CORE_H__
#define __DR_CORE_H__

// Device rules: a small typed classification language compiled to a register
// bytecode, run by a VM or, where the platform allows it, native code from the JIT.
// The core knows nothing about tracked devices; field access goes through an env.

#include "config.h"

#include <stdint.h>

#include <array>
#include <chrono>
#include <deque>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "regex_filter.h"
#include "regex_limits.h"
#include "unordered_dense.h"

namespace devicerules {

enum class vtype : uint8_t {
    none,
    boolean,
    integer,
    real,
    string,
    mac,
};

const char *vtype_name(vtype t);

// Values the env works out from a field instead of reading it as it is
enum class derive : uint8_t {
    none,
    // tag_time(): a user tag's text read as a whole number
    tag_number,
    // hours_active: hours of the last 24 with packets, from the packet rate history
    hours_active,
    // days_active: days of the last 7 with packets, from the day presence record
    days_active,
    // in_baseline(): the device with this MAC is in the baseline
    baseline_mac,
    // An ipv4 field used as a string: its dotted text
    ipv4_text,
    // An integer field under contains, icontains, startswith or endswith: its decimal text
    int_text,
};

// When Kismet started, for start_time and uptime; set once at startup
void set_start_time(int64_t t);
int64_t start_time();

// Field types the env reports for a resolved path element
enum class ftype : uint8_t {
    unsupported,
    integer,
    uinteger,
    real,
    string,
    mac,
    map,
    container,
    // Containers of plain values
    string_list,
    real_list,
    // An IPv4 address held as an integer, first octet in the top byte: compared as a
    // number with numbers, and as dotted text with strings and in text()
    ipv4,
};

struct value {
    union {
        int64_t i;
        double f;
        uint64_t m;
        const char *s;
    };
    uint32_t len;
    uint8_t valid;
};

static_assert(sizeof(value) == 16, "value must stay two words for the jit");

class parse_error : public std::runtime_error {
public:
    parse_error(const std::string& msg, size_t line, size_t col) :
        std::runtime_error(msg), line{line}, col{col} { }

    size_t line, col;
    // File the text came from, when known
    std::string origin;
};

// Where rule text comes from, and what it may hold
struct parse_source {
    enum class block : uint8_t {
        // Any number of rules, sorts and includes
        any,
        // One rule, sort or baseline filter without its leading keyword, as written on a
        // config line
        rule,
        sort,
        baseline,
        // A device list filter: one expression, which becomes the rule 'filter'
        filter,
        // The keys of a sort, without 'by' or braces, which become the sort 'filter'
        sort_keys,
    };

    std::string origin;
    // Added to line numbers, and to columns on the first line, for text taken from
    // the middle of a file
    size_t line_base = 0;
    size_t col_base = 0;
    block only = block::any;

    // Called for each 'include "path"'; includes are refused without it
    std::function<void(const std::string& path, size_t line, size_t col)> include;
};

// A resolved field path; slot is its index in the ruleset
struct field_slot {
    std::string text;
    std::vector<int> path;
    // Path elements after which the path crosses a container
    std::vector<bool> fanout;
    vtype type;
    ftype leaf;
    bool multi;
    // lat() and lon(): the element of a [lon, lat] list, or -1 for the whole field
    int index = -1;
    // has_tag(): the key looked up in the string map at the end of the path
    std::string key;
    derive how = derive::none;
    // First of this path's entries, one per element, in a table an env may keep
    uint32_t hint = 0;
};

// Resolves names to field ids and types; the kismet side uses the entry tracker
class resolver {
public:
    virtual ~resolver() { }

    // Return the field id and type for a name, or a negative id when unknown
    virtual int resolve(const std::string& name, ftype& type) = 0;
};

// Device field access for one evaluation
class env {
public:
    virtual ~env() { }

    // Load a scalar field; false when any part of the path is missing.  Strings
    // must stay valid until reset().
    virtual bool load(const field_slot& f, value& out) = 0;

    // Call fn for each leaf along a multi path until it returns true
    virtual bool any(const field_slot& f, bool (*fn)(const value&, const void *), const void *arg) = 0;

    // Number of leaves along the path, or the size of a container leaf
    virtual int64_t count(const field_slot& f) = 0;

    // Whether the path leads anywhere, through any branch of a multi path; with a key,
    // whether the string map it leads to holds that key
    virtual bool exists(const field_slot& f) = 0;

    // Drop anything held for the last device
    virtual void reset() { }

    // The evaluation's 'now', for derived values that age with time
    int64_t now = 0;
};

enum class op : uint8_t {
    // integer and real arithmetic
    add, sub, mul, div, mod, neg,
    // comparisons
    eq, ne, lt, le, gt, ge,
    // string predicates
    contains, icontains, startswith, endswith, matches,
    // membership
    in,
    // logic
    land, lor, lnot,
};

const char *op_name(op o);

enum class nkind : uint8_t {
    literal,
    field,
    now,
    unary,
    binary,
    exists,
    count,
    // text("s"), expanded into icontains over the ruleset's text fields
    text,
};

struct node {
    nkind kind;
    op o;
    vtype type;
    size_t line, col;

    value lit;
    uint64_t mask;
    std::string str;
    // has_tag(): the tag name
    std::string key;
    derive how = derive::none;
    int slot;
    int aux;
    // String == != and 'in' ignore case
    bool icase;

    std::unique_ptr<node> a, b;
    std::vector<std::unique_ptr<node>> set;
};

// When a rule's webhook sends for a device
enum class hook_trigger : uint8_t {
    // The device starts matching
    match,
    // A device first seen after the rule loaded starts matching, once per device
    new_device,
    // The first device to match, once per rule
    once,
    // While the device matches and is updated, at most once per interval
    every,
    // Listed fields change while the device matches, at most once per limit
    change,
};

const char *hook_trigger_name(hook_trigger t);

// Limits on webhook terms; repeating triggers can't be set below these
constexpr int64_t hook_min_every = 10;
constexpr int64_t hook_min_limit = 1;
constexpr int64_t hook_max_duration = 86400;
constexpr uint32_t hook_max_rate = 10000;
constexpr int64_t hook_max_batch = 600;
constexpr uint32_t hook_max_batch_events = 1000;
constexpr size_t hook_max_fields = 32;
constexpr size_t hook_max_change_fields = 8;
constexpr size_t hook_max_per_rule = 4;

struct webhook_def {
    std::string endpoint;
    hook_trigger trigger = hook_trigger::match;
    // Seconds: 'every' interval, or the 'change' limit
    int64_t interval = 0;
    std::vector<std::string> change_fields;
    std::vector<std::string> fields;
    // Also send when a device stops matching
    bool stop = false;
    // Seconds a device must keep matching before it's sent ('for')
    int64_t hold = 0;
    // Events per period, with a burst; burst 0 is the rate
    uint32_t rate = 10;
    int64_t rate_period = 60;
    uint32_t burst = 0;
    // Seconds to hold events to send together, and the most in one call
    int64_t batch = 0;
    uint32_t batch_max = 100;
    // Send for devices that already match when the rule loads
    bool fire_existing = false;
    size_t line = 0, col = 0;
};

struct rule_def {
    std::string name;
    std::string source;
    std::string origin;
    size_t line;
    std::unique_ptr<node> expr;

    std::string description;
    std::vector<std::string> tags;
    std::string color;
    bool view;
    std::string view_desc;
    bool alert;
    bool live;
    // Leaves matching devices out of the default view
    bool exclude;
    bool uses_now;
    // Device-list requests can plan the evaluation order of their predicates.
    bool request_filter{false};
    // Seconds between checks of devices that haven't changed, for rules using 'now'; 0
    // uses device_rules.full_interval
    uint32_t recheck{0};
    std::vector<webhook_def> webhooks;

    // A baseline filter: on its own schedule, every device matching it gains (or with
    // 'remove' loses) the "baseline" tag, instead of the rule actions above
    bool baseline{false};
    bool remove{false};
    bool ephemeral{false};
    // Seconds between runs, and for add filters how long the tag lasts (0 for good)
    uint32_t every{0};
    uint32_t expire{0};
};

// Bounds of a rule's 'recheck'
constexpr int64_t recheck_min = 1;
constexpr int64_t recheck_max = 7 * 86400;

// Bounds of a baseline filter's 'every' and 'expire'
constexpr int64_t baseline_every_min = 10;
constexpr int64_t baseline_every_default = 60;
constexpr int64_t baseline_every_max = 7 * 86400;
constexpr int64_t baseline_expire_min = 60;
constexpr int64_t baseline_expire_max = 365 * 86400;

// The field path of a short name such as 'signal', or null
const char *field_alias(const std::string& name);

// The device's user tags, which has_tag() looks in
constexpr const char *user_tags_field = "kismet.device.base.tags";
// Packet rate history, which hours_active reads, and the day presence record kept
// for days_active
constexpr const char *packets_rrd_field = "kismet.device.base.packets.rrd";
constexpr const char *day_presence_field = "kismet.device.base.days_seen";
constexpr size_t max_tag_name = 256;

struct compiled_rule {
    size_t entry;
    size_t len;
    uint16_t nregs;
    // Has a regex test, which a device over its regex time doesn't match
    bool regex = false;
};

// One 'by' of a sort; a null expr is 'by rule', the index of the first matching rule
struct sort_key {
    std::unique_ptr<node> expr;
    bool desc;
    vtype type;
    compiled_rule cr;
};

struct sort_def {
    std::string name;
    std::string source;
    std::string origin;
    std::vector<sort_key> keys;
    bool uses_now;
    size_t line, col;
};

constexpr size_t max_sorts = 256;
constexpr size_t max_sort_keys = 8;

// Lets string sets be searched with a view of a field, without copying it
struct string_view_hash {
    using is_transparent = void;
    using is_avalanching = void;

    uint64_t operator()(std::string_view s) const noexcept {
        return ankerl::unordered_dense::hash<std::string_view>{}(s);
    }
};

// Constant sets for 'in'
struct value_set {
    vtype type;
    ankerl::unordered_dense::set<int64_t> ints;
    std::vector<double> reals;
    ankerl::unordered_dense::set<std::string, string_view_hash, std::equal_to<>> strings;
    // Longest string in the set; nothing longer can be in it
    size_t max_str = 0;
    ankerl::unordered_dense::set<uint64_t> macs;
    // Masked macs, mac then mask
    std::vector<std::pair<uint64_t, uint64_t>> masked;
};

struct regex_ent {
    std::string pattern;
#ifdef HAVE_LIBPCRE2
    pcre2_code *re;
#endif
};

// Field tests every text() in a ruleset may expand to, together
constexpr size_t max_text_terms = 4096;
constexpr size_t max_regs = 4096;

// Bytecode
enum class bc : uint8_t {
    ldi, ldf, lds, ldm,
    ki, kf, ks, km,
    now,
    i2f,
    addi, subi, muli, divi, modi, negi,
    addf, subf, mulf, divf, negf,
    eqi, nei, lti, lei, gti, gei,
    eqf, nef, ltf, lef, gtf, gef,
    seq, sne, scont, sicont, spre, ssuf, sre, sieq, sine,
    ini, inf, ins, inm, insi,
    meq, mne,
    mpred,
    exists, count,
    lnot,
    jf, jt, jmp,
    ret,
};

struct insn {
    bc o;
    uint8_t pad;
    uint16_t a;
    uint32_t b;
    uint32_t c;
    uint32_t pad2;
};

static_assert(sizeof(insn) == 16, "insn layout");

// Predicate on each leaf of a multi path: leaf <op> constant
struct mpred_ent {
    uint32_t slot;
    bc o;
    // Integer leaves tested against a real constant
    bool i2f;
    uint32_t k;
};

class ruleset;

// A device that went over its regex time in a live (per-packet) pass: live passes run none of
// its regex tests for hold_time and keep its regex rules' last result, then try them again.  A
// held pass doesn't extend the hold.
class regex_hold {
public:
    using clock = std::chrono::steady_clock;
    static constexpr std::chrono::seconds hold_time{60};

    bool started() const noexcept {
        return set;
    }

    bool held(clock::time_point now) const noexcept {
        return set && now - since < hold_time;
    }

    void start(clock::time_point now) noexcept {
        since = now;
        set = true;
    }

private:
    clock::time_point since{};
    bool set = false;
};

// Per-thread evaluation state; one per evaluating thread
struct eval_ctx {
    const ruleset *rs;
    env *e;
    int64_t now;

    std::vector<value> regs;
    // Raw views of regs and cache for the jit
    value *rp;

    // Leaf loads cached for the device being evaluated
    struct cache_ent {
        uint32_t gen;
        uint8_t ok;
        value v;
    };
    std::vector<cache_ent> cache;
    cache_ent *cp;
    uint32_t gen;

#ifdef HAVE_LIBPCRE2
    pcre2_match_data *md;
#endif

    eval_ctx();
    ~eval_ctx();
    eval_ctx(const eval_ctx&) = delete;
    eval_ctx& operator=(const eval_ctx&) = delete;

    void bind(const ruleset *in_rs, env *in_e);

    // Start a new device; previous loads are dropped.  A held device starts over its regex
    // time, without counting in over_count.
    void next_device(int64_t in_now, bool regex_held = false) {
        now = in_now;
        if (++gen == 0) {
            for (auto& c : cache)
                c.gen = 0;
            gen = 1;
        }
        if (e != nullptr) {
            e->reset();
            e->now = in_now;
        }
        budget.start();
        over = regex_held;
    }

    // The device's regex time; once over it the device's regex tests stop and no rule or sort
    // key with a regex test matches it, while the others still do.  over_count counts such
    // devices until the caller takes it.  Members after
    // the ones the JIT reads, which it locates on a live instance.
    kis_regex::device_budget budget;
    bool over = false;
    uint32_t over_count = 0;

    // After each regex test that didn't match
    void regex_missed() noexcept {
        if (!over && !budget.end_match()) {
            over = true;
            over_count++;
        }
    }

    // Code with a regex test doesn't count for a device over its regex time
    bool skips(const compiled_rule& cr) const noexcept {
        return over && cr.regex;
    }
};

// Evaluate every rule with a nonzero want (or all, when want is null) into out
using jit_all_fn = void (*)(eval_ctx *, const uint8_t *, uint8_t *);
// Index of the first wanted rule that matches, or the rule count
using jit_first_fn = intptr_t (*)(eval_ctx *, const uint8_t *);
// Every key of one sort into out
using jit_sort_fn = void (*)(eval_ctx *, value *);

class ruleset {
public:
    ruleset();
    ~ruleset();
    ruleset(const ruleset&) = delete;
    ruleset& operator=(const ruleset&) = delete;

    // Parse rule blocks, appending to the set; throws parse_error
    void parse(const std::string& text) {
        parse(text, parse_source{});
    }

    // Parse more rules into the set.  A rule or sort with the name of one from another
    // origin replaces it in place; the same name twice from one origin is an error.
    void parse(const std::string& text, const parse_source& src);

    // Drop a rule or sort by name before compiling; false when there's none
    bool remove_rule(const std::string& name);
    // Take a rule out of the set before compiling, keeping it; null when there's none.
    // pos is its place among the rules.
    std::unique_ptr<rule_def> take_rule(const std::string& name, size_t& pos);
    bool remove_sort(const std::string& name);

    // Rules and sorts replaced by later definitions while parsing, and the origin
    // that replaced each
    struct replacement {
        std::string by;
        std::string text;
    };
    std::vector<replacement> replaced;

    // Resolve fields, type check and generate bytecode; throws parse_error
    void compile(resolver& r);

    // Build native code for the set; false leaves the VM in use, with the reason
    bool jit(std::string& err);
    bool is_jit() const { return jit_all != nullptr; }

    size_t size() const { return rules.size(); }
    const rule_def& rule(size_t i) const { return *rules[i]; }

    // A device MAC required by the compiled list filter, if there's an exact
    // equality we can use to look up candidates. Still evaluate the whole filter.
    std::optional<uint64_t> filter_mac() const;

    const std::vector<field_slot>& slots() const { return fields; }
    bool uses_now() const { return any_now; }

    bool eval_tree(eval_ctx& ctx, size_t r) const;
    bool eval_vm(eval_ctx& ctx, size_t r) const;

    // Rules are evaluated a device at a time; call ctx.next_device() first
    void eval_all(eval_ctx& ctx, const uint8_t *want, uint8_t *out) const;

    // Stop at the first wanted rule that matches; returns its index, or size()
    size_t first_match(eval_ctx& ctx, const uint8_t *want) const;

    size_t sort_count() const { return sorts.size(); }
    const sort_def& sort(size_t i) const { return *sorts[i]; }

    // Keys of sort s for the current device into out, one per 'by'.  String keys
    // point into the env and are only good until it's reset.
    void eval_sort(eval_ctx& ctx, size_t s, value *out) const;
    void eval_sort_vm(eval_ctx& ctx, size_t s, value *out) const;

    // One non-control instruction, for the VM and the JIT slow path
    void step(eval_ctx& ctx, const insn *pc) const;

    // Shared by every backend
    bool load_cached(eval_ctx& ctx, uint32_t slot, value& out) const;
    bool leaf_test(eval_ctx& ctx, bc o, const value& v, uint32_t k) const;
    bool run_mpred(eval_ctx& ctx, uint32_t idx) const;
    int64_t run_count(eval_ctx& ctx, uint32_t slot) const;
    bool run_exists(eval_ctx& ctx, uint32_t slot) const;

    std::vector<std::unique_ptr<rule_def>> rules;
    std::vector<std::unique_ptr<sort_def>> sorts;
    std::vector<field_slot> fields;
    // Path elements over every field
    uint32_t hint_count;
    // Fields text() searches; text() is an error when there are none
    std::vector<std::string> text_fields;
    std::vector<value> consts;
    std::vector<std::string> const_strings;
    // mac, mask
    std::vector<std::pair<uint64_t, uint64_t>> const_macs;
    std::vector<value_set> sets;
    std::vector<regex_ent> regexes;
    std::vector<mpred_ent> mpreds;
    std::vector<insn> code;
    std::vector<compiled_rule> compiled;
    uint16_t nregs_max;
    bool any_now;
    bool compiled_ok;

#ifdef HAVE_LIBPCRE2
    pcre2_match_context *mctx;
#endif

protected:
    jit_all_fn jit_all;
    jit_first_fn jit_first;
    void *jit_code;
    void *jit_first_code;
    std::vector<jit_sort_fn> jit_sorts;
    std::vector<void *> jit_sort_code;

    // Run compiled code to its ret and return the value it returns
    const value& run_vm(eval_ctx& ctx, const compiled_rule& cr) const;

    friend class compiler;
    friend class jit_builder;
};

// ASCII compare helpers shared by the backends, ignoring case; the needle of
// str_icontains must already be lower case
bool str_icontains(const char *h, size_t hl, const char *n, size_t nl);
bool str_ieq(const char *a, size_t al, const char *b, size_t bl);

// Decimal text of an integer field for derive::int_text, in a buffer the caller keeps
// as long as the text is used; holds any int64 or uint64
using int_text_buf = std::array<char, 24>;
std::string_view int_text(int64_t v, int_text_buf& buf);
std::string_view uint_text(uint64_t v, int_text_buf& buf);

// Sort keys of many devices, captured one device at a time, then ordered.  Missing
// keys sort last in either direction; ties keep the order rows were added.
class sort_table {
public:
    sort_table(const ruleset& rs, size_t sort);

    void reserve(size_t rows);

    // Capture the keys of the device ctx is on; call after next_device, before the
    // env is reset.  Strings are copied.
    void add(eval_ctx& ctx);

    size_t size() const { return rows; }

    // Row numbers in sorted order.  With first below the row count only that many
    // leading rows are in order, which is all a page of a list needs; the rest
    // follow in no order.
    std::vector<uint32_t> order(size_t first = SIZE_MAX) const;

    // -1, 0 or 1 as row a sorts before, with or after row b, ignoring the tie break
    int compare(uint32_t a, uint32_t b) const;

    const value& key(uint32_t row, size_t k) const { return keys[row * nk + k]; }

private:
    const ruleset& rs;
    const sort_def& sd;
    size_t si;
    size_t nk;
    size_t rows;
    std::vector<value> keys;
    // A deque never moves its strings, so keys can point at them
    std::deque<std::string> strs;
};

}

#endif
