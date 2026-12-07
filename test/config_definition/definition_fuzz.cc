/* libFuzzer harness for config_definition::from_line and assemble_config_definitions.
 *
 * The input as one definition line, checked on every input:
 *
 *  - line() is the input byte for byte;
 *  - the header is everything before the first ':', and the options text everything after;
 *  - elements() is what string_to_opts gives for the options text, name, value and quoted;
 *  - first(), all(), last_wins_map() and last_wins() give what the util.h lookups and the
 *    datasource's lowercased map give, for every element name and other cases of it;
 *  - config_definition_redacted() and config_definition_display_value() are printable UTF-8;
 *  - config_definition_secrets_redacted() is the input byte for byte when it has no '@' and no
 *    secret option with a value, and redacts something when it has such an option;
 *  - neither config_definition_secrets_redacted() nor config_definition_redacted() changes
 *    when a secret option's value is replaced (the round-1 audit's secrets_diff_fuzz).
 *
 * The same input as a set of config lines under kismet.source (one per '\n'; the first byte of
 * each picks a one-line value, a bare line or key=value, and its load position), assembled with
 * a line limit taken from the first byte, checked on every input:
 *
 *  - no error or fatal message holds any part of a value (every value carries a byte no key or
 *    file can);
 *  - at most one message per line plus three, each of bounded length;
 *  - fatal messages only under reject_fatal, and there every group left out is one (only a
 *    repeated root line stays an error);
 *  - one-line values come back byte for byte, everything in load order;
 *  - each group has a valid label, a header with no ':', options sorted by name, fits the
 *    line limit, and reads back from its own line() to the same header and options.
 *
 * Built without KIS_UNIT_FUZZ it runs seeded random inputs instead, for the normal, asan
 * and ubsan flavors.
 */

#include "config.h"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <iterator>
#include <map>
#include <random>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "config_definition.h"
#include "config_names.h"
#include "util.h"

namespace {

void fail(const char *what, std::string_view s) {
    fprintf(stderr, "definition_fuzz: %s (%zu bytes)\n", what, s.size());
    abort();
}

// An element of string_to_opts with where its raw value (quotes included) lies in the options
// text; written separately from config_definition.cc's split
struct value_span {
    std::string opt;
    std::string val;
    size_t begin = 0;
    size_t end = 0;
};

std::vector<value_span> split_spans(const std::string& in) {
    std::vector<value_span> r;
    value_span o;
    bool in_tag = true;
    bool in_quote = false;

    for (size_t x = 0; x < in.size(); x++) {
        if (in_tag) {
            if (in[x] == '=') {
                in_tag = false;
                o.begin = x + 1;
            } else {
                o.opt += in[x];
            }
            continue;
        }

        if (in[x] == '"') {
            in_quote = !in_quote;
            continue;
        }

        if (!in_quote && in[x] == ',') {
            o.end = x;
            r.push_back(o);
            o = value_span{};
            in_tag = true;
            continue;
        }

        o.val += in[x];
    }

    if (!in_tag && !o.opt.empty() && !o.val.empty()) {
        o.end = in.size();
        r.push_back(o);
    }

    return r;
}

// Neither redaction may depend on a secret value: replacing one (its raw span, so the split
// doesn't move) gives the same text
void check_secret_independence(const std::string& in, size_t cpos, const std::vector<opt_pair>& opts) {
    const auto text = in.substr(cpos + 1);
    const auto spans = split_spans(text);

    if (spans.size() != opts.size())
        fail("span split disagrees with string_to_opts", in);

    for (size_t i = 0; i < spans.size(); i++) {
        if (spans[i].opt != opts[i].opt || spans[i].val != opts[i].val)
            fail("span split disagrees with string_to_opts", in);
    }

    const auto secrets = config_definition_secrets_redacted(in);
    const auto redacted = config_definition_redacted(in);

    for (const auto& s : spans) {
        if (s.val.empty() || !config_definition_secret_option(s.opt))
            continue;

        for (const char *alt : {"Q", "zz9", "x@y:z", "a://b", "@"}) {
            const auto in2 = in.substr(0, cpos + 1) + text.substr(0, s.begin) + alt + text.substr(s.end);

            if (config_definition_secrets_redacted(in2) != secrets)
                fail("secrets_redacted depends on a secret value", in);
            if (config_definition_redacted(in2) != redacted)
                fail("redacted depends on a secret value", in);
        }
    }
}

void run(const uint8_t *data, size_t size) {
    const std::string in(reinterpret_cast<const char *>(data), size);
    const auto d = config_definition::from_line(in);

    if (d.line() != in)
        fail("line() differs from the input", in);

    const auto cpos = in.find(':');
    std::vector<opt_pair> opts;

    if (cpos == std::string::npos) {
        if (d.header() != in || d.has_options() || !d.options_text().empty())
            fail("split without ':'", in);
    } else {
        if (d.header() != in.substr(0, cpos) || !d.has_options() || d.options_text() != in.substr(cpos + 1))
            fail("split at the first ':'", in);
        string_to_opts(in.substr(cpos + 1), ",", &opts);
    }

    const auto& e = d.elements();

    if (e.size() != opts.size())
        fail("element count", in);

    for (size_t i = 0; i < e.size(); i++) {
        if (e[i].opt != opts[i].opt || e[i].val != opts[i].val || e[i].quoted != opts[i].quoted)
            fail("element differs", in);
    }

    std::set<std::string> keys{"", "type", "uuid", "name"};
    for (const auto& o : opts) {
        keys.insert(o.opt);
        keys.insert(str_lower(o.opt));
        keys.insert(str_upper(o.opt));
    }

    for (const auto& k : keys) {
        if (d.first(k, "\x01") != fetch_opt(k, &opts, "\x01"))
            fail("first", k);
        if (d.all(k) != fetch_opt_vec(k, &opts))
            fail("all", k);
    }

    std::map<std::string, std::string> m;
    for (const auto& o : opts)
        m[str_lower(o.opt)] = o.val;

    if (d.last_wins_map() != m)
        fail("last_wins_map", in);

    for (const auto& k : keys) {
        const auto mi = m.find(str_lower(k));
        if (d.last_wins(k, "\x01") != (mi == m.end() ? std::string{"\x01"} : mi->second))
            fail("last_wins", k);
    }

    if (!is_printable_utf8(config_definition_redacted(in)))
        fail("redacted not printable", in);

    if (!is_printable_utf8(config_definition_display_value(in)))
        fail("display value not printable", in);

    // Without a secret the UUID text is the input byte for byte
    const auto secrets = config_definition_secrets_redacted(in);
    const bool secret = in.find('@') != std::string::npos ||
        std::any_of(opts.begin(), opts.end(), [](const opt_pair& o) {
                return !o.val.empty() && config_definition_secret_option(o.opt);
            });

    if (!secret && secrets != in)
        fail("secrets_redacted changed a definition with no secret", in);

    if (secret && secrets.find("<redacted>") == std::string::npos && in.find('@') == std::string::npos)
        fail("secrets_redacted kept a secret option value", in);

    if (cpos != std::string::npos)
        check_secret_independence(in, cpos, opts);
}

constexpr char value_mark = '\x01';
const std::string root{"kismet.source"};

// The per-root rules, picked by the second byte: label_names, implicit_root, and an option list
// (with name listed whenever label_names is set, as every table row must)
config_group_root rules_of(uint8_t in_b) {
    config_group_root r;
    r.label_names = (in_b & 1) != 0;
    r.implicit_root = (in_b & 2) != 0;
    r.reject_fatal = (in_b & 8) != 0;

    if (in_b & 4) {
        if (r.label_names)
            r.options = {"channels", "name", "type"};
        else
            r.options = {"channels", "type"};
    }

    return r;
}

void run_groups(const uint8_t *data, size_t size) {
    const std::string in(reinterpret_cast<const char *>(data), size);
    const size_t line_len = 16 + (size > 0 ? data[0] : 0) * 4;
    const size_t cap = line_len - root.size() - 3;
    const auto rules = rules_of(size > 1 ? data[1] : 0);

    if (!config_names_detail::group_root_options_valid(rules))
        fail("rules_of made a list no row may have", in);

    std::vector<config_definition_entry> entries;
    // One-line values with their load position
    std::vector<std::pair<uint64_t, std::string>> one_line;
    size_t pos = 0;

    while (pos < in.size() && entries.size() < 4096) {
        auto nl = in.find('\n', pos);
        if (nl == std::string::npos)
            nl = in.size();

        const auto l = in.substr(pos, nl - pos);
        pos = nl + 1;

        if (l.empty())
            continue;

        const auto k = static_cast<uint8_t>(l[0]);
        const auto text = l.substr(1);

        config_definition_entry e;
        e.where = {"f", static_cast<int>(entries.size() + 1)};
        e.seq = (static_cast<uint64_t>(k >> 2) << 20) | entries.size();

        if (k % 3 == 0) {
            e.key = root;
            e.value = value_mark + text;
            one_line.emplace_back(e.seq, e.value);
        } else if (k % 3 == 1) {
            // Bare: the parser stores the label as written
            e.key = root + "." + str_lower(text);
            e.key_as_written = root + "." + text;
            e.value = text;
            e.bare = true;
        } else {
            const auto eq = text.find('=');
            const auto kt = text.substr(0, eq);
            e.key = root + "." + str_lower(kt);
            e.key_as_written = root + "." + kt;
            e.value = value_mark + (eq == std::string::npos ? std::string{} : text.substr(eq + 1));

            // A line the parser couldn't read: a marker with no value
            if (k >= 0xf0) {
                e.overlong = true;
                e.value.clear();
            }
        }

        entries.push_back(std::move(e));
    }

    std::stable_sort(one_line.begin(), one_line.end(),
            [](const auto& a, const auto& b) { return a.first < b.first; });

    // Bare labels hold no value mark, so a valid one may be echoed; nothing else may be
    const auto lines = entries.size();
    const auto s = assemble_config_definitions(root, std::move(entries), line_len, rules);

    if (s.errors.size() + s.fatal.size() > lines + 3)
        fail("more errors than lines", in);

    // Under reject_fatal every group left out is fatal, and only a repeated root line is an error
    if (!rules.reject_fatal && !s.fatal.empty())
        fail("fatal without reject_fatal", in);

    for (const auto& e : s.fatal) {
        if (e.find(value_mark) != std::string::npos)
            fail("a value in a fatal message", e);
        if (e.size() > 1024)
            fail("fatal message length", e);
        // A label may spell anything in [a-z0-9_-], so only the message's own words are checked
        if ((e.compare(0, 8, "Invalid ") != 0 && e.compare(0, 10, "More than ") != 0) ||
                e.find("; ignoring the rest") != std::string::npos)
            fail("a fatal message that says ignoring", e);
    }

    for (const auto& e : s.errors) {
        if (e.find(value_mark) != std::string::npos)
            fail("a value in an error", e);
        if (e.size() > 1024)
            fail("error length", e);
        // Every group with options stands alone when the root needs no root line
        if (rules.implicit_root && e.find("with options but no") != std::string::npos)
            fail("a group with no root line under implicit_root", e);
        if (rules.reject_fatal && e.find("set more than once") == std::string::npos)
            fail("a group left out as an error under reject_fatal", e);
    }

    uint64_t last = 0;
    size_t lines_seen = 0;
    size_t groups = 0;

    for (const auto& d : s.definitions) {
        if (d.seq() < last)
            fail("load order", d.line());
        last = d.seq();

        if (d.last_seq() < d.seq())
            fail("last_seq before seq", d.line());

        if (d.get_origin() == config_definition::origin::line) {
            if (lines_seen >= one_line.size() || d.line() != one_line[lines_seen].second)
                fail("one-line value changed", d.line());
            if (d.last_seq() != d.seq())
                fail("one-line last_seq", d.line());
            lines_seen++;
            continue;
        }

        // A listed root's groups hold only listed names
        for (const auto& o : d.elements()) {
            if (!rules.allows_option(o.opt))
                fail("an option the root doesn't list", d.line());
        }

        // With label_names off, a group's name= can only be one written as an option
        if (!rules.label_names && d.first("name") == d.label() && !d.label().empty() &&
                d.first("name").find(value_mark) == std::string::npos)
            fail("name= added with label_names off", d.line());

        groups++;

        if (!config_group_label_valid(str_lower(d.label())))
            fail("group label", d.label());
        if (d.header().find(':') != std::string::npos || d.line().size() > cap)
            fail("group header or length", d.line());

        const auto r = config_definition::from_line(d.line());

        if (r.header() != d.header() || r.elements().size() != d.elements().size())
            fail("group read back", d.line());

        for (size_t i = 0; i < r.elements().size(); i++) {
            const auto& a = r.elements()[i];
            const auto& b = d.elements()[i];

            if (a.opt != b.opt || a.val != b.val || a.quoted != b.quoted)
                fail("group option read back", d.line());
            if (i > 0 && d.elements()[i - 1].opt > b.opt)
                fail("group options not sorted", d.line());
            if (!config_group_option_valid(b.opt) || b.val.empty())
                fail("group option", d.line());
        }
    }

    if (lines_seen != one_line.size() || groups > max_config_definition_groups)
        fail("definition count", in);
}

}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    run(data, size);
    run_groups(data, size);
    return 0;
}

#ifndef KIS_UNIT_FUZZ
int main(int argc, char **argv) {
    const unsigned runs = argc > 1 ? static_cast<unsigned>(atoi(argv[1])) : 200000;
    std::mt19937 rng(42);
    std::vector<uint8_t> buf;

    // Bytes weighted toward the ones the split reacts to, and case and encoding edges
    static const uint8_t pool[] = {':', ':', ',', ',', '=', '=', '"', '"', 'a', 'A', 'b', 'T', 't',
        ' ', '\t', 0x00, 0x7f, 0x80, 0xc3, 0xa9, 0xff, '@', '/', '/'};

    for (unsigned i = 0; i < runs; i++) {
        buf.resize(rng() % 96);
        for (auto& b : buf)
            b = rng() % 8 == 0 ? static_cast<uint8_t>(rng()) : pool[rng() % sizeof(pool)];
        run(buf.data(), buf.size());
        run_groups(buf.data(), buf.size());
    }

    // Line sets built from labels and options that mostly form groups, so the group checks see
    // good groups as well as broken ones
    static const char *labels[] = {"wlan0", "Wlan0", "a", "_x", "rtl433-0", "0a", "a b", "a.b", "", "\xc3\xa9"};
    static const char *options[] = {"", ".name", ".channels", ".type", ".x.y", ".B-c", ".uuid", "."};
    static const char *values[] = {"1", "x,y", "\"q\"", "\"\"", "h:p", "a\"b\"c", " s ", "=", ""};
    std::string text;

    for (unsigned i = 0; i < runs / 4; i++) {
        text.clear();
        text += static_cast<char>(rng());

        for (unsigned n = rng() % 12; n > 0; n--) {
            text += static_cast<char>(rng());
            text += labels[rng() % std::size(labels)];
            text += options[rng() % std::size(options)];
            text += '=';
            text += values[rng() % std::size(values)];
            text += '\n';
        }

        run_groups(reinterpret_cast<const uint8_t *>(text.data()), text.size());
    }

    // Lines built from tokens, so secret options, URIs and userinfo meet in one definition
    static const char *tokens[] = {"x:", "tcp://", "uri=", "password=", "Key=", "name=", "host=", "u:p", "@", "@h",
        ",", "=", "\"", "://", "h/", "a"};

    for (unsigned i = 0; i < runs / 4; i++) {
        text.clear();

        for (unsigned n = 1 + rng() % 10; n > 0; n--)
            text += tokens[rng() % std::size(tokens)];

        run(reinterpret_cast<const uint8_t *>(text.data()), text.size());
    }

    printf("definition_fuzz: %u inputs, %u group sets, %u token lines\n", runs, runs / 4, runs / 4);
    return 0;
}
#endif
