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
 *  - config_definition_secrets_redacted() is the input byte for byte when it has no '@', no
 *    secret option with a value and no stray after a secret option, and redacts something when
 *    it has such an option;
 *  - neither config_definition_secrets_redacted() nor config_definition_redacted() nor the
 *    stray warning changes when a secret option's value, or a stray after a secret option, is
 *    replaced (the round-1 audit's secrets_diff_fuzz), except that an '@', ':' or '/' in a
 *    stray or in the value of a name secret only through a stray ("19,key") may still move
 *    userinfo across options as before; such a stray never shows;
 *  - strays() and stray_count() are those of a separate walk of the names (T-371), as are
 *    spaced_names() and spaced_name_count() (T-403), and the stray warning is printable, at
 *    most max_config_stray_message_len, and present only with strays or spaced names.
 *
 * The input also drives a definition with a marker in every secret place (secret values, also
 * of names with spaces around them, strays after secret options, URI userinfo and
 * user:pass@host split by commas); neither the warning nor either redaction may hold it.
 *
 * And it drives a definition of option names, separators and numbered markers: no marker the
 * redaction hid before strays were masked (a546b319a, copied here), nor one it hid after them
 * (T-371, 9e7dc7dd3, copied here), may show in either redaction, and the warning shows no
 * marker the redaction hides (the round-1 audit's redact_diff; T-402 and T-403 only add masks).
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
#include <optional>
#include <random>
#include <set>
#include <string>
#include <string_view>
#include <utility>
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

// A secret option name as the redaction read it before strays (T-371): the whole name, with no
// ','-separated parts; written separately from config_definition.cc
bool whole_name_secret(const std::string& in_name) {
    const auto k = str_lower(in_name);

    for (const char *s : {"password", "passwd", "secret", "token", "psk", "apikey", "api_key"}) {
        if (k.find(s) != std::string::npos)
            return true;
    }

    if (k == "key" || k == "pass" || k == "pw")
        return true;

    for (const std::string s : {"_key", "_pass", "_pw"}) {
        if (k.size() > s.size() && k.compare(k.size() - s.size(), s.size(), s) == 0)
            return true;
    }

    return false;
}

// Text that can start or end a userinfo span (://, '@', and ':' for user:pass@)
bool steers_userinfo(std::string_view in) {
    return in.find_first_of("@:/") != std::string_view::npos;
}

// Neither redaction may depend on a secret value: replacing one (its raw span, so the split
// doesn't move) gives the same text.  The value of a name secret only through a stray read into
// it ("19,key") is redacted, but its '@' or :// still bounds userinfo across options as it did
// before strays were masked, so only replacements that can't move that are checked for it.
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
    const auto warning = config_definition_stray_message(config_definition::from_line(in), "h");
    for (const auto& s : spans) {
        if (s.val.empty() || !config_definition_secret_option(s.opt))
            continue;

        const bool whole = whole_name_secret(s.opt);

        if (!whole && steers_userinfo(text.substr(s.begin, s.end - s.begin)))
            continue;

        for (const char *alt : {"Q", "zz9", "x@y:z", "a://b", "@"}) {
            if (!whole && steers_userinfo(alt))
                continue;

            const auto in2 = in.substr(0, cpos + 1) + text.substr(0, s.begin) + alt + text.substr(s.end);

            if (config_definition_secrets_redacted(in2) != secrets)
                fail("secrets_redacted depends on a secret value", in);
            if (config_definition_redacted(in2) != redacted)
                fail("redacted depends on a secret value", in);
            if (config_definition_stray_message(config_definition::from_line(in2), "h") != warning)
                fail("stray message depends on a secret value", in);
        }
    }
}

// A name in the options text, to the next '=' or the end, as the redaction walks them;
// written separately from config_definition.cc's stray scan
struct name_span {
    size_t at = 0;
    size_t len = 0;
    bool trailing = false;
    size_t value_at = 0;
    size_t value_len = 0;
};

std::vector<name_span> split_names(std::string_view in) {
    std::vector<name_span> r;
    size_t pos = 0;

    while (true) {
        const auto eq = in.find('=', pos);

        if (eq == std::string_view::npos) {
            r.push_back({pos, in.size() - pos, true, 0, 0});
            return r;
        }

        auto end = eq + 1;
        bool quoted = false;

        for (; end < in.size(); end++) {
            if (in[end] == '"')
                quoted = !quoted;
            else if (!quoted && in[end] == ',')
                break;
        }

        r.push_back({pos, eq - pos, false, eq + 1, end - eq - 1});

        if (end >= in.size())
            return r;

        pos = end + 1;
    }
}

struct ref_stray {
    size_t at = 0;
    size_t len = 0;
    size_t run = 0;
    bool has_after = false;
    std::string after;
    std::string after_value;
    bool after_secret = false;
    bool trailing = false;
    std::string swallowed;
};

// Every ','-separated part of a name before its last ',', and every non-empty part of a name
// that ends the options; after_secret when the whole name before it is secret
std::vector<ref_stray> ref_strays(std::string_view opts) {
    std::vector<ref_stray> r;
    const auto names = split_names(opts);
    bool prev_secret = false;
    size_t run = 0;

    for (size_t i = 0; i < names.size(); i++) {
        const auto& n = names[i];
        const auto name = opts.substr(n.at, n.len);
        std::vector<std::pair<size_t, size_t>> parts;

        for (size_t s = 0; ; ) {
            const auto c = name.find(',', s);
            parts.emplace_back(s, (c == std::string_view::npos ? name.size() : c) - s);
            if (c == std::string_view::npos)
                break;
            s = c + 1;
        }

        const size_t before = n.trailing ? parts.size() : parts.size() - 1;
        bool any = false;

        for (size_t p = 0; p < before; p++) {
            if (n.trailing && parts[p].second == 0)
                continue;

            ref_stray s;
            s.at = n.at + parts[p].first;
            s.len = parts[p].second;
            s.run = run;
            s.trailing = n.trailing;
            s.after_secret = prev_secret;
            s.has_after = i > 0;

            if (i > 0) {
                const auto pn = opts.substr(names[i - 1].at, names[i - 1].len);
                const auto pc = pn.rfind(',');
                s.after = std::string{pc == std::string_view::npos ? pn : pn.substr(pc + 1)};
                s.after_value = std::string{opts.substr(names[i - 1].value_at, names[i - 1].value_len)};
            }

            if (!n.trailing)
                s.swallowed = std::string{name.substr(parts.back().first)};

            r.push_back(s);
            any = true;
        }

        if (any)
            run++;

        if (!n.trailing)
            prev_secret = config_definition_secret_option(std::string{name});
    }

    return r;
}

// The part of each name with a '=' after its last ',', with spaces or tabs (or \r\n\v\f)
// before or after it and something else in it: where that something starts and its length
std::vector<std::pair<size_t, size_t>> ref_spaced_names(std::string_view opts) {
    std::vector<std::pair<size_t, size_t>> r;
    const auto space = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f'; };

    for (const auto& n : split_names(opts)) {
        if (n.trailing)
            continue;

        const auto name = opts.substr(n.at, n.len);
        const auto c = name.rfind(',');
        const size_t meant = c == std::string_view::npos ? 0 : c + 1;
        size_t b = meant;
        size_t e = name.size();

        while (b < e && space(name[b]))
            b++;
        while (e > b && space(name[e - 1]))
            e--;

        if (b < e && (b > meant || e < name.size()))
            r.emplace_back(n.at + b, e - b);
    }

    return r;
}

std::string cut(const std::string& in) {
    return in.substr(0, std::min(in.size(), max_config_stray_text_len + 1));
}

// The strays found are those of the reference walk, the warning is bounded, printable and
// present only with strays, and nothing a stray after a secret option holds changes the
// warning or either redaction
void check_strays(const std::string& in, size_t cpos, const config_definition& d) {
    const auto msg = config_definition_stray_message(d, config_definition_remote_quote_hint);

    if (msg.size() > max_config_stray_message_len || !is_printable_utf8(msg))
        fail("stray message unbounded or not printable", in);

    if (msg.empty() != (d.stray_count() == 0 && d.spaced_name_count() == 0))
        fail("stray message without strays or spaced names, or those without one", in);

    if (cpos == std::string::npos) {
        if (d.stray_count() != 0 || d.spaced_name_count() != 0)
            fail("strays without options", in);
        return;
    }

    const auto opts = in.substr(cpos + 1);
    const auto want = ref_strays(opts);
    const auto spaced = ref_spaced_names(opts);

    if (d.spaced_name_count() != spaced.size() || d.spaced_names().size() != std::min(spaced.size(), max_config_strays))
        fail("spaced name count", in);

    for (size_t i = 0; i < d.spaced_names().size(); i++) {
        const auto& n = d.spaced_names()[i];

        if (n.at != spaced[i].first || n.len != spaced[i].second || n.text != cut(opts.substr(n.at, n.len)))
            fail("spaced name", in);
    }

    if (d.stray_count() != want.size() || d.strays().size() != std::min(want.size(), max_config_strays))
        fail("stray count", in);

    for (size_t i = 0; i < d.strays().size(); i++) {
        const auto& s = d.strays()[i];
        const auto& w = want[i];

        if (s.token.at != w.at || s.token.len != w.len || s.token.text != cut(opts.substr(w.at, w.len)))
            fail("stray token", in);
        if (s.run != w.run || s.trailing != w.trailing || s.has_after != w.has_after || s.after_secret != w.after_secret)
            fail("stray position", in);
        if (s.after.text != cut(w.after) || s.after_value.text != cut(w.after_value) || s.swallowed.text != cut(w.swallowed))
            fail("stray neighbours", in);
        if (opts.substr(s.after.at, s.after.len) != w.after || opts.substr(s.swallowed.at, s.swallowed.len) != w.swallowed)
            fail("stray neighbour offsets", in);
    }

    const auto secrets = config_definition_secrets_redacted(in);
    const auto redacted = config_definition_redacted(in);

    // A stray that is itself a secret name makes the option it was read into secret, so only
    // the others are swapped.  An '@' or :// in a stray still bounds userinfo across options as
    // it did before strays were masked, so swaps that can move that are only checked for not
    // showing.
    const bool marked = in.find("Wq") != std::string::npos;

    for (const auto& w : want) {
        if (!w.after_secret || w.len == 0 || config_definition_secret_option(opts.substr(w.at, w.len)))
            continue;

        const auto swapped = [&](std::string_view alt) {
            return in.substr(0, cpos + 1) + opts.substr(0, w.at) + std::string{alt} + opts.substr(w.at + w.len);
        };

        if (!marked) {
            const auto in2 = swapped("Wq3@Wq4:/");
            const auto d2 = config_definition::from_line(in2);

            for (const auto& out : {config_definition_secrets_redacted(in2), config_definition_redacted(in2),
                    config_definition_stray_message(d2, config_definition_remote_quote_hint)}) {
                if (out.find("Wq") != std::string::npos)
                    fail("a stray after a secret shows", in);
            }
        }

        if (steers_userinfo(opts.substr(w.at, w.len)))
            continue;

        for (const char *alt : {"Q", "zz9"}) {
            const auto in2 = swapped(alt);

            if (config_definition_secrets_redacted(in2) != secrets)
                fail("secrets_redacted depends on a stray after a secret", in);
            if (config_definition_redacted(in2) != redacted)
                fail("redacted depends on a stray after a secret", in);
            if (config_definition_stray_message(config_definition::from_line(in2), config_definition_remote_quote_hint) != msg)
                fail("stray message depends on a stray after a secret", in);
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

    // Without a secret (counting a stray after a secret option) the UUID text is the input byte
    // for byte
    const auto secrets = config_definition_secrets_redacted(in);
    const auto refs = cpos == std::string::npos ? std::vector<ref_stray>{} : ref_strays(in.substr(cpos + 1));
    const bool secret = in.find('@') != std::string::npos ||
        std::any_of(opts.begin(), opts.end(), [](const opt_pair& o) {
                return !o.val.empty() && config_definition_secret_option(o.opt);
            }) ||
        std::any_of(refs.begin(), refs.end(), [](const ref_stray& s) { return s.after_secret && s.len > 0; });

    if (!secret && secrets != in)
        fail("secrets_redacted changed a definition with no secret", in);

    if (secret && secrets.find("<redacted>") == std::string::npos && in.find('@') == std::string::npos)
        fail("secrets_redacted kept a secret option value", in);

    if (cpos != std::string::npos)
        check_secret_independence(in, cpos, opts);

    check_strays(in, cpos, d);
}

// A definition built from the input with a marker in every secret place: secret option values,
// strays after secret options, and URI userinfo split by commas.  Neither the warning nor
// either redaction may hold the marker.
void run_planted(const uint8_t *data, size_t size) {
    static const char *secret_names[] = {"password", "Key", "tls_keyfile_pw", "19,key", "api_token", "ws_pass", ",pw",
        " key", "19, key", "pw\t", "\tKey "};
    static const char *plain_names[] = {"name", "channels", "protocols", "type", "host", "a b", "uri", ""};
    static const char *plain_values[] = {"1", "x", "\"6,11\"", "", "h.example", "a/b"};
    static const char *plain_strays[] = {"6", "", "19", "q q", "-", "\xff"};
    const std::string mark{"Qz7"};

    size_t i = 0;
    const auto next = [&]() -> uint8_t { return i < size ? data[i++] : 0; };

    std::string line{"src:"};

    for (unsigned n = next() % 6 + 1; n > 0; n--) {
        if (line.back() != ':')
            line += ',';

        switch (next() % 5) {
            case 0:
                line += secret_names[next() % std::size(secret_names)];
                line += '=';
                line += (next() & 1) ? "\"" + mark + "a," + mark + "b\"" : mark + "v";

                for (unsigned s = next() % 4; s > 0; s--)
                    line += "," + mark + (s == 2 ? "" : "s");
                break;
            case 1:
                line += plain_names[next() % std::size(plain_names)];
                line += '=';
                line += plain_values[next() % std::size(plain_values)];

                for (unsigned s = next() % 3; s > 0; s--) {
                    line += ',';
                    line += plain_strays[next() % std::size(plain_strays)];
                }
                break;
            case 2:
                line += "uri=tcp://u:" + mark + "," + mark + "@192.0.2.1";
                break;
            case 3:
                // user:pass@host cut by unquoted commas, with or without an option after it (T-402)
                line += "host=u:" + mark + "," + mark + "s,x@192.0.2.1";
                break;
            default:
                line += "uri=ws://" + mark + "," + mark + "x,y@192.0.2.1/p";
                break;
        }
    }

    const auto d = config_definition::from_line(line);

    // Written back from the options as a source writes it (strays lost), with the redacted
    // values in, then redacted
    const auto red = config_definition_redacted_values(d);
    std::string written{"src:"};

    for (const auto& [k, v] : d.last_wins_map()) {
        const auto r = red.find(k);
        const auto& w = r == red.end() ? v : r->second;
        written += (written.back() == ':' ? "" : ",") + k + "=" + (w.find(',') != std::string::npos ? "\"" + w + "\"" : w);
    }

    for (const auto& out : {config_definition_stray_message(d, config_definition_local_quote_hint),
            config_definition_redacted(line), config_definition_secrets_redacted(line), config_definition_redacted(written)}) {
        if (out.find(mark) != std::string::npos)
            fail("a planted secret shows", line);
    }
}

// The redaction as it was before strays were masked (a546b319a), as the differential reference:
// T-371 may only redact more
namespace before_strays {

enum class rule { uri_only, value, before_at };

std::optional<std::pair<size_t, size_t>> userinfo(std::string_view in, rule in_rule) {
    const auto at = in.rfind('@');

    if (at == std::string_view::npos)
        return std::nullopt;

    const auto s = in.find("://");

    if (s != std::string_view::npos && s + 3 <= at)
        return std::make_pair(s + 3, at);

    if (in_rule == rule::uri_only || (in_rule == rule::value && in.substr(0, at).find(':') == std::string_view::npos))
        return std::nullopt;

    return std::make_pair(size_t{0}, at);
}

std::string redact(std::string_view in, rule in_rule) {
    const auto u = userinfo(in, in_rule);

    if (!u)
        return std::string{in};

    return std::string{in.substr(0, u->first)} + "<redacted>" + std::string{in.substr(u->second)};
}

void mark(std::vector<bool>& io_mask, size_t in_offset, std::string_view in, rule in_rule) {
    if (const auto u = userinfo(in, in_rule))
        std::fill(io_mask.begin() + in_offset + u->first, io_mask.begin() + in_offset + u->second, true);
}

std::string secrets_redacted(const std::string& in) {
    const auto colon = in.find(':');

    if (colon == std::string::npos)
        return in;

    const auto base = colon + 1;
    const std::string_view opts = std::string_view{in}.substr(base);
    std::vector<bool> mask(in.size(), false);
    std::string unsecret{in};
    size_t pos = 0;

    while (true) {
        const auto eq = opts.find('=', pos);

        if (eq == std::string_view::npos) {
            mark(mask, base + pos, opts.substr(pos), rule::before_at);
            break;
        }

        auto end = eq + 1;
        bool quoted = false;

        for (; end < opts.size(); end++) {
            if (opts[end] == '"')
                quoted = !quoted;
            else if (!quoted && opts[end] == ',')
                break;
        }

        const auto name = opts.substr(pos, eq - pos);
        const auto value = opts.substr(eq + 1, end - eq - 1);
        const auto value_at = base + eq + 1;

        mark(mask, base + pos, name, rule::before_at);

        if (value.find_first_not_of('"') != std::string_view::npos && whole_name_secret(std::string{name})) {
            std::fill(mask.begin() + value_at, mask.begin() + value_at + value.size(), true);
            std::fill(unsecret.begin() + value_at, unsecret.begin() + value_at + value.size(), '\0');
        } else {
            mark(mask, value_at, value, rule::value);
        }

        if (end >= opts.size())
            break;

        pos = end + 1;
    }

    mark(mask, 0, unsecret, rule::uri_only);

    std::string r;

    for (size_t i = 0; i < in.size(); ) {
        if (!mask[i]) {
            r += in[i++];
            continue;
        }

        r += "<redacted>";

        while (i < in.size() && mask[i])
            i++;
    }

    return r;
}

std::string redacted(const std::string& in) {
    const auto as_written = config_definition::from_line(in);

    if (!as_written.has_options())
        return config_definition_display(in);

    if (!as_written.options_split())
        return config_definition_display(as_written.header() + ":<redacted>");

    const auto def = config_definition::from_line(secrets_redacted(in));

    if (!def.options_split())
        return config_definition_display(def.header() + ":<redacted>");

    std::string r{def.header() + ":"};

    for (size_t i = 0; i < def.elements().size(); i++) {
        const auto& o = def.elements()[i];

        if (i > 0)
            r += ',';

        r += redact(o.opt, rule::before_at) + "=";

        if (whole_name_secret(o.opt)) {
            r += "<redacted>";
            continue;
        }

        const auto v = redact(o.val, rule::value);
        r += v.find(',') != std::string::npos ? "\"" + v + "\"" : v;
    }

    return config_definition_display(r);
}

}

// The redaction as T-371 left it (9e7dc7dd3), as the second differential reference: T-402's
// userinfo across strays and T-403's spaced secret names may only redact more
namespace base_t371 {

using before_strays::rule;
using before_strays::mark;

bool secret_option(const std::string& in_name) {
    if (whole_name_secret(in_name))
        return true;

    const auto k = str_lower(in_name);
    size_t start = 0;

    for (auto c = k.find(','); c != std::string::npos; c = k.find(',', start)) {
        if (whole_name_secret(k.substr(start, c - start)))
            return true;
        start = c + 1;
    }

    return start > 0 && whole_name_secret(k.substr(start));
}

std::vector<bool> mask_of(const std::string& in, size_t colon) {
    const auto base = colon + 1;
    const std::string_view opts = std::string_view{in}.substr(base);
    std::vector<bool> mask(in.size(), false);
    std::string unsecret{in};
    std::string values_only{in};
    size_t pos = 0;
    bool prev_secret = false;

    const auto mask_strays = [&](size_t at, size_t len) {
        if (std::string_view{in}.substr(at, len).find_first_not_of(',') == std::string_view::npos)
            return;
        std::fill(mask.begin() + at, mask.begin() + at + len, true);
        std::fill(unsecret.begin() + at, unsecret.begin() + at + len, '\0');
    };

    while (true) {
        const auto eq = opts.find('=', pos);

        if (eq == std::string_view::npos) {
            if (prev_secret)
                mask_strays(base + pos, opts.size() - pos);
            else
                mark(mask, base + pos, opts.substr(pos), rule::before_at);
            break;
        }

        if (prev_secret) {
            const auto comma = opts.substr(pos, eq - pos).rfind(',');
            if (comma != std::string_view::npos)
                mask_strays(base + pos, comma);
        }

        auto end = eq + 1;
        bool quoted = false;

        for (; end < opts.size(); end++) {
            if (opts[end] == '"')
                quoted = !quoted;
            else if (!quoted && opts[end] == ',')
                break;
        }

        const auto name = std::string{opts.substr(pos, eq - pos)};
        const auto value = opts.substr(eq + 1, end - eq - 1);
        const auto value_at = base + eq + 1;

        mark(mask, base + pos, name, rule::before_at);
        prev_secret = secret_option(name);

        const bool has_value = value.find_first_not_of('"') != std::string_view::npos;

        if (has_value && prev_secret) {
            std::fill(mask.begin() + value_at, mask.begin() + value_at + value.size(), true);
            std::fill(unsecret.begin() + value_at, unsecret.begin() + value_at + value.size(), '\0');
        } else {
            mark(mask, value_at, value, rule::value);
        }

        if (has_value && whole_name_secret(name))
            std::fill(values_only.begin() + value_at, values_only.begin() + value_at + value.size(), '\0');

        if (end >= opts.size())
            break;

        pos = end + 1;
    }

    mark(mask, 0, unsecret, rule::uri_only);
    mark(mask, 0, values_only, rule::uri_only);

    return mask;
}

std::string secrets_redacted(const std::string& in) {
    const auto colon = in.find(':');

    if (colon == std::string::npos)
        return in;

    const auto mask = mask_of(in, colon);
    std::string r;

    for (size_t i = 0; i < in.size(); ) {
        if (!mask[i]) {
            r += in[i++];
            continue;
        }

        r += "<redacted>";

        while (i < in.size() && mask[i])
            i++;
    }

    return r;
}

}

// Markers in a text, "M<n>_"
std::set<std::string> markers(const std::string& in) {
    std::set<std::string> r;

    for (auto m = in.find('M'); m != std::string::npos; m = in.find('M', m + 1)) {
        const auto u = in.find('_', m);

        if (u != std::string::npos && u > m + 1 && u - m <= 4 &&
                std::all_of(in.begin() + m + 1, in.begin() + u, [](char c) { return c >= '0' && c <= '9'; }))
            r.insert(in.substr(m, u - m + 1));
    }

    return r;
}

bool subset(const std::set<std::string>& a, const std::set<std::string>& b) {
    return std::includes(b.begin(), b.end(), a.begin(), a.end());
}

// A definition of option names, separators and numbered markers from the input: no marker the
// redaction hid before T-371 may show in either redaction or the warning (the round-1 audit's
// redact_diff)
void run_differential(const uint8_t *data, size_t size) {
    static const char *names[] = {"password", "key", "psk", "token", "name", "uri", "host", "user", "api_key", "my_key",
        "Secret", "type", "channels", "x", " key", "pw\t", "host=u:"};
    static const char *seps[] = {",", "=", "@", "://", ":", "\"", ",", ",", "=", "/", " "};

    std::string line{"src:"};
    unsigned n = 0;

    for (size_t i = 0; i + 1 < size && n < 100; i += 2, n++) {
        const auto k = data[i + 1];

        switch (data[i] % 4) {
            case 0:
                line += names[k % std::size(names)];
                break;
            case 1:
                line += seps[k % std::size(seps)];
                break;
            default:
                line += "M" + std::to_string(n) + "_";
                break;
        }
    }

    const auto before = markers(before_strays::secrets_redacted(line));
    const auto base = markers(base_t371::secrets_redacted(line));
    const auto now = markers(config_definition_secrets_redacted(line));

    if (!subset(now, before))
        fail("secrets_redacted shows what it hid before", line);
    if (!subset(now, base))
        fail("secrets_redacted shows what T-371 hid", line);

    // Against the old byte classification, not the old re-parsed text: a stray odd quote left
    // in the old masked text could swallow the rest of the line on re-parse by accident
    const auto redacted = markers(config_definition_redacted(line));

    if (!subset(redacted, before))
        fail("redacted shows what it hid before", line);
    if (!subset(redacted, base))
        fail("redacted shows what T-371 hid", line);

    const auto warning = markers(config_definition_stray_message(config_definition::from_line(line),
                config_definition_local_quote_hint));

    if (!subset(warning, now))
        fail("stray message shows what the redaction hides", line);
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
    run_planted(data, size);
    run_differential(data, size);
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

    // Lines built from tokens, so secret options, URIs, userinfo and strays meet in one definition
    static const char *tokens[] = {"x:", "tcp://", "uri=", "password=", "Key=", "name=", "host=", "u:p", "@", "@h",
        ",", "=", "\"", "://", "h/", "a", ",19", ",,", "19,key=", ",6,11", " key=", ", ", "\t", ",x@h"};

    for (unsigned i = 0; i < runs / 4; i++) {
        text.clear();

        for (unsigned n = 1 + rng() % 10; n > 0; n--)
            text += tokens[rng() % std::size(tokens)];

        run(reinterpret_cast<const uint8_t *>(text.data()), text.size());
    }

    // Definitions with planted secrets, driven by random bytes
    for (unsigned i = 0; i < runs / 4; i++) {
        buf.resize(rng() % 48);
        for (auto& b : buf)
            b = static_cast<uint8_t>(rng());
        run_planted(buf.data(), buf.size());
    }

    // A stray odd quote the old redaction left standing, which hid the rest of its re-parsed line
    static const uint8_t odd_quote[] = {
        0x00, 0xa3, 0x91, 0x0a, 0x6e, 0x69, 0x3a, 0x78, 0x77, 0x0a, 0xb6, 0x61, 0x6e, 0x0a, 0x6e, 0x69,
        0x27, 0x6e, 0x69, 0x31, 0x0a, 0x6e, 0x69, 0x4a, 0x0a, 0x61, 0x66, 0x0a, 0x6e, 0x69, 0x0a, 0x6e,
        0x69, 0x30, 0x0a, 0x6e, 0x32, 0x0a, 0x69, 0x69, 0x6e, 0x0a, 0x6d, 0x2c, 0x0a, 0x7a, 0x69, 0x34,
        0x69, 0x36, 0x0a, 0x7a, 0x69, 0x69, 0x0a, 0x69, 0x61, 0x6e, 0x0a, 0x6e, 0x69, 0x7a, 0x0a, 0x7a,
        0x70, 0x31, 0x79, 0x33, 0x69, 0x6e, 0x69, 0x61, 0x6e, 0x4a, 0x6e, 0x69, 0x0a, 0x7a, 0xe6, 0x31,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x69, 0x0a, 0x6e, 0x6e, 0x69, 0x69, 0x3a, 0xff, 0x11, 0x0a, 0x61, 0x77, 0x78, 0x0a, 0x6e, 0x69,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a, 0x0a, 0x61, 0x66, 0x0a, 0x6e, 0x69, 0x0a, 0x6e,
        0x69, 0x31, 0x0a, 0x6e, 0x69, 0xfc, 0x6e, 0x69, 0x32, 0x0a, 0x6d, 0x2c, 0x0a, 0x7a, 0x69, 0x34,
        0x69, 0x0a, 0x7a, 0x69, 0x36, 0x69, 0x0a, 0x69, 0x61, 0x6e, 0x0a, 0x6e, 0x69, 0x0a, 0x7a, 0x70,
        0x61, 0x7a, 0x79, 0x33, 0x69, 0x0a, 0x00};
    run_differential(odd_quote, sizeof(odd_quote));

    // Marker lines against the redaction as it was before strays were masked; long lines too,
    // since a stray quote needs many pieces to meet a secret and an '@'
    for (unsigned i = 0; i < runs / 2; i++) {
        buf.resize(4 + rng() % 200);
        for (auto& b : buf)
            b = static_cast<uint8_t>(rng());
        run_differential(buf.data(), buf.size());
    }

    printf("definition_fuzz: %u inputs, %u group sets, %u token lines, %u planted, %u differential\n", runs, runs / 4,
            runs / 4, runs / 4, runs / 2);
    return 0;
}
#endif
