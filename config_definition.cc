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

#include "config.h"

#include <algorithm>
#include <array>
#include <optional>
#include <set>
#include <utility>
#include <vector>

#include "config_definition.h"
#include "config_names.h"

config_definition config_definition::from_line(std::string in_line, std::string in_file, int in_file_line) {
    config_definition d;

    d.line_text = std::move(in_line);
    d.source_file = std::move(in_file);
    d.source_line = in_file_line;

    const auto cpos = d.line_text.find(':');

    if (cpos == std::string::npos) {
        d.header_text = d.line_text;
        return d;
    }

    d.header_text = d.line_text.substr(0, cpos);
    d.options_raw = d.line_text.substr(cpos + 1);
    d.options_present = true;

    d.options_ok = string_to_opts(d.options_raw, ",", &d.option_elements) >= 0;

    d.find_strays();

    return d;
}

namespace {

config_definition_text_ref stray_text_ref(std::string_view in_opts, size_t in_at, size_t in_len) {
    config_definition_text_ref r;
    r.text = std::string{in_opts.substr(in_at, std::min(in_len, max_config_stray_text_len + 1))};
    r.at = in_at;
    r.len = in_len;
    return r;
}

constexpr std::string_view name_spaces{" \t\r\n\v\f"};

// Where in_text is once the spaces around it are taken off: its start and length, the length
// 0 when it is all spaces
std::pair<size_t, size_t> trimmed_span(std::string_view in_text) {
    const auto first = in_text.find_first_not_of(name_spaces);

    if (first == std::string_view::npos)
        return {0, 0};

    return {first, in_text.find_last_not_of(name_spaces) - first + 1};
}

std::string_view trimmed(std::string_view in_text) {
    const auto [at, len] = trimmed_span(in_text);
    return in_text.substr(at, len);
}

}

void config_definition::find_strays() {
    // Split as string_to_opts splits: a name runs to the next '=', commas and quotes included,
    // and a value to the next ',' outside quotes.  Every ',' in a name follows a stray.
    const std::string_view opts{options_raw};

    // The option read last: its name and value spans, and whether its whole name is secret
    bool have_prev = false;
    size_t prev_name_at = 0;
    size_t prev_name_len = 0;
    size_t prev_value_at = 0;
    size_t prev_value_len = 0;
    bool prev_secret = false;
    size_t runs = 0;

    // Returns whether the option named there is secret
    const auto name_done = [&](size_t in_at, size_t in_len, bool in_trailing) -> bool {
        const auto name = opts.substr(in_at, in_len);
        const auto last = name.rfind(',');

        const bool secret = !in_trailing && config_definition_secret_option(std::string{name});

        // The name meant, after any stray, with spaces around it
        if (!in_trailing) {
            const size_t meant_at = last == std::string_view::npos ? 0 : last + 1;
            const auto meant = name.substr(meant_at);
            const auto [t_at, t_len] = trimmed_span(meant);

            if (t_len > 0 && t_len != meant.size()) {
                spaced_total++;

                if (spaced_list.size() < max_config_strays)
                    spaced_list.push_back(stray_text_ref(opts, in_at + meant_at + t_at, t_len));
            }
        }

        // A name with no ',' is an option, unless nothing follows it
        if (!in_trailing && last == std::string_view::npos)
            return secret;

        config_definition_stray s;
        s.run = runs;
        s.trailing = in_trailing;
        s.has_after = have_prev;
        s.after_secret = prev_secret;

        if (have_prev) {
            const auto pname = opts.substr(prev_name_at, prev_name_len);
            const auto pc = pname.rfind(',');
            const size_t meant = pc == std::string_view::npos ? 0 : pc + 1;

            s.after = stray_text_ref(opts, prev_name_at + meant, prev_name_len - meant);
            s.after_value = stray_text_ref(opts, prev_value_at, prev_value_len);
        }

        if (!in_trailing)
            s.swallowed = stray_text_ref(opts, in_at + last + 1, in_len - last - 1);

        // Every part before the last ',', and the last too when nothing follows; empty parts
        // at the end lose nothing, so only those before a name count
        bool any = false;
        size_t start = 0;

        while (start <= name.size()) {
            auto end = name.find(',', start);

            if (end == std::string_view::npos) {
                if (!in_trailing)
                    break;
                end = name.size();
            }

            if (!in_trailing || end > start) {
                stray_total++;
                any = true;

                if (stray_list.size() < max_config_strays) {
                    s.token = stray_text_ref(opts, in_at + start, end - start);
                    stray_list.push_back(s);
                }
            }

            start = end + 1;
        }

        if (any)
            runs++;

        return secret;
    };

    bool in_tag = true;
    bool in_quote = false;
    size_t tag_at = 0;

    for (size_t x = 0; x < opts.size(); x++) {
        const auto c = opts[x];

        if (in_tag) {
            if (c == '=') {
                prev_secret = name_done(tag_at, x - tag_at, false);
                have_prev = true;
                prev_name_at = tag_at;
                prev_name_len = x - tag_at;
                prev_value_at = x + 1;
                in_tag = false;
            }

            continue;
        }

        if (c == '"') {
            in_quote = !in_quote;
            continue;
        }

        if (!in_quote && c == ',') {
            prev_value_len = x - prev_value_at;
            in_tag = true;
            tag_at = x + 1;
        }
    }

    if (in_tag)
        name_done(tag_at, opts.size() - tag_at, true);
}

std::string config_definition::first(const std::string& in_key, const std::string& in_dfl) const {
    return fetch_opt(in_key, option_elements, in_dfl);
}

std::vector<std::string> config_definition::all(const std::string& in_key) const {
    return fetch_opt_vec(in_key, option_elements);
}

std::map<std::string, std::string> config_definition::last_wins_map() const {
    std::map<std::string, std::string> r;

    for (const auto& e : option_elements)
        r[str_lower(e.opt)] = e.val;

    return r;
}

std::string config_definition::last_wins(const std::string& in_key, const std::string& in_dfl) const {
    const auto key = str_lower(in_key);

    for (auto e = option_elements.rbegin(); e != option_elements.rend(); ++e) {
        if (str_lower(e->opt) == key)
            return e->val;
    }

    return in_dfl;
}

namespace {

// Bytes over 0x7f are left as they are
std::string ascii_lowered(const std::string& in) {
    std::string r{in};

    for (auto& c : r) {
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c - 'A' + 'a');
    }

    return r;
}

constexpr std::string_view redacted_text{"<redacted>"};

// What counts as userinfo when there is no :// before the last '@'
enum class userinfo_rule : uint8_t {
    uri_only,
    // user:pass@host: everything before the '@' when that holds a ':'
    value,
    // everything before the '@'
    before_at,
};

struct text_span {
    size_t begin = 0;
    size_t end = 0;
};

// URI userinfo: from the first :// to the last '@' in the text, so a password holding '/', '@'
// or :// is covered (a later URI in the same text is redacted with it); otherwise as in_rule says
std::optional<text_span> userinfo_span(std::string_view in_text, userinfo_rule in_rule) {
    constexpr std::string_view sep{"://"};

    const auto at = in_text.rfind('@');

    if (at == std::string_view::npos)
        return std::nullopt;

    const auto s = in_text.find(sep);

    if (s != std::string_view::npos && s + sep.size() <= at)
        return text_span{s + sep.size(), at};

    if (in_rule == userinfo_rule::uri_only ||
            (in_rule == userinfo_rule::value && in_text.substr(0, at).find(':') == std::string_view::npos))
        return std::nullopt;

    return text_span{0, at};
}

std::string redact_userinfo(std::string_view in_text, userinfo_rule in_rule) {
    const auto u = userinfo_span(in_text, in_rule);

    if (!u.has_value())
        return std::string{in_text};

    std::string r{in_text.substr(0, u->begin)};
    r.append(redacted_text);
    r.append(in_text.substr(u->end));
    return r;
}

// Option names never hold an '@' legitimately; one that does may be a URI split at its ':'
// (tcp://user:pass@host gives the header tcp and the name //user:pass@host)
std::string redact_option_name(std::string_view in_name) {
    return redact_userinfo(in_name, userinfo_rule::before_at);
}

// Marks a span of in_text (at in_offset in the mask) for redaction
void mark_userinfo(std::vector<bool>& io_mask, size_t in_offset, std::string_view in_text, userinfo_rule in_rule) {
    const auto u = userinfo_span(in_text, in_rule);

    if (!u.has_value())
        return;

    std::fill(io_mask.begin() + in_offset + u->begin, io_mask.begin() + in_offset + u->end, true);
}

}

namespace {

// k is lowercased, and taken as it is
bool exact_secret_name(std::string_view k) {
    for (const std::string_view s : {"password", "passwd", "secret", "token", "psk", "apikey", "api_key"}) {
        if (k.find(s) != std::string_view::npos)
            return true;
    }

    if (k == "key" || k == "pass" || k == "pw")
        return true;

    // Suffixes, so "passive" or "keyword" don't match (tls_keyfile_pw, ws_pass)
    for (const std::string_view s : {"_key", "_pass", "_pw"}) {
        if (k.size() > s.size() && k.compare(k.size() - s.size(), s.size(), s) == 0)
            return true;
    }

    return false;
}

// k is lowercased; spaces around it don't hide it (T-403)
bool secret_name(std::string_view k) {
    return exact_secret_name(trimmed(k));
}

}

bool config_definition_secret_option(const std::string& in_name) {
    const auto k = ascii_lowered(in_name);

    if (secret_name(k))
        return true;

    // A stray read into the name ("19,key") hides key from the exact and suffix rules
    const std::string_view kv{k};
    size_t start = 0;

    for (auto c = kv.find(','); c != std::string_view::npos; c = kv.find(',', start)) {
        if (secret_name(kv.substr(start, c - start)))
            return true;
        start = c + 1;
    }

    return start > 0 && secret_name(kv.substr(start));
}

std::string config_definition_display(const std::string& in_text) {
    return munge_to_display(in_text, in_text.size());
}

std::string config_definition_display_value(const std::string& in_value) {
    return config_definition_display(redact_userinfo(in_value, userinfo_rule::before_at));
}

namespace {

// What config_definition_secrets_redacted() removes from a line with options (in_colon is its
// first ':'): mask marks each byte; unsecret is the line with secret values and the strays
// after secret options blanked, and values_only the line with only the values of options whose
// whole name, spaces included, is secret blanked, for userinfo searches across options
struct secret_marks {
    std::vector<bool> mask;
    std::string unsecret;
    std::string values_only;
};

secret_marks mark_secrets(const std::string& in_line, size_t in_colon) {
    const auto base = in_colon + 1;
    const std::string_view opts = std::string_view{in_line}.substr(base);
    secret_marks marks{std::vector<bool>(in_line.size(), false), in_line, in_line};
    auto& mask = marks.mask;
    auto& unsecret = marks.unsecret;
    auto& values_only = marks.values_only;
    size_t pos = 0;
    bool prev_secret = false;

    // Strays after a secret option may be the rest of its unquoted value: the part of a name
    // before its last ',', or the whole tail after the last option.  Masked as one run, so the
    // count isn't shown; commas alone (empty strays) are no secret.
    const auto mask_strays = [&](size_t in_at, size_t in_len) {
        if (std::string_view{in_line}.substr(in_at, in_len).find_first_not_of(',') == std::string_view::npos)
            return;

        std::fill(mask.begin() + in_at, mask.begin() + in_at + in_len, true);
        std::fill(unsecret.begin() + in_at, unsecret.begin() + in_at + in_len, '\0');
    };

    // Split as string_to_opts splits: the name runs to the first '=', commas included, and the
    // value to the next ',' outside quotes
    while (true) {
        const auto eq = opts.find('=', pos);

        if (eq == std::string_view::npos) {
            if (prev_secret)
                mask_strays(base + pos, opts.size() - pos);
            else
                mark_userinfo(mask, base + pos, opts.substr(pos), userinfo_rule::before_at);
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

        const auto name = opts.substr(pos, eq - pos);
        const auto value = opts.substr(eq + 1, end - eq - 1);
        const auto value_at = base + eq + 1;

        mark_userinfo(mask, base + pos, name, userinfo_rule::before_at);

        prev_secret = config_definition_secret_option(std::string{name});

        // Quotes aren't part of the value; one that is only quotes is empty, as in elements()
        const bool has_value = value.find_first_not_of('"') != std::string_view::npos;

        if (has_value && prev_secret) {
            std::fill(mask.begin() + value_at, mask.begin() + value_at + value.size(), true);
            std::fill(unsecret.begin() + value_at, unsecret.begin() + value_at + value.size(), '\0');
        } else {
            mark_userinfo(mask, value_at, value, userinfo_rule::value);

            // An unquoted comma may have cut the value short, so userinfo also runs on through
            // the strays and the next name to the next '=' (host=user:pw,x@h, T-402).  Both are
            // marked: a :// after the value's own '@' moves the longer span past it.
            if (end < opts.size()) {
                const auto next_eq = opts.find('=', end + 1);
                const auto run_end = next_eq == std::string_view::npos ? opts.size() : next_eq;
                mark_userinfo(mask, value_at, opts.substr(eq + 1, run_end - eq - 1), userinfo_rule::value);
            }
        }

        // As T-371 blanked them, spaces and all, so the span found here is the one it redacted
        if (has_value && exact_secret_name(ascii_lowered(std::string{name})))
            std::fill(values_only.begin() + value_at, values_only.begin() + value_at + value.size(), '\0');

        if (end >= opts.size())
            break;

        pos = end + 1;
    }

    // A password holding ',' or '=' splits its URI across options, so userinfo also runs from
    // the first :// in the line to the last '@'.  Secret values are blanked for the search, so
    // an '@' in one never leaves its tail behind and they never move the span.  The header
    // holds no ':', so the span starts at or after the first option.
    mark_userinfo(mask, 0, unsecret, userinfo_rule::uri_only);

    // Blanking strays, the values of names a stray was read into and those of names with spaces
    // around them can take the last '@' or first :// out of that search, so the span found
    // without them is redacted too: masking more never shows userinfo that was hidden before
    // (T-371 audit)
    mark_userinfo(mask, 0, values_only, userinfo_rule::uri_only);

    return marks;
}

}

std::string config_definition_secrets_redacted(const std::string& in_line) {
    const auto colon = in_line.find(':');

    if (colon == std::string::npos)
        return in_line;

    const auto mask = mark_secrets(in_line, colon).mask;

    // Every byte not marked is copied; each marked run becomes one <redacted>
    std::string r;
    r.reserve(in_line.size());

    for (size_t i = 0; i < in_line.size(); ) {
        if (!mask[i]) {
            r += in_line[i++];
            continue;
        }

        r.append(redacted_text);

        while (i < in_line.size() && mask[i])
            i++;
    }

    return r;
}

std::string config_definition_redacted(const std::string& in_line) {
    const auto as_written = config_definition::from_line(in_line);

    if (!as_written.has_options())
        return config_definition_display(in_line);

    // Never echo options we can't split; they might hold a secret
    if (!as_written.options_split())
        return config_definition_display(as_written.header() + ":<redacted>");

    // Secrets and userinfo come out of the text as written first, so a password holding ',' or
    // '=' can't split its URI across options; the header is never changed
    const auto def = config_definition::from_line(config_definition_secrets_redacted(in_line));

    if (!def.options_split())
        return config_definition_display(def.header() + ":<redacted>");

    std::string r{def.header()};
    r += ':';

    // In the order written, duplicates kept
    for (size_t i = 0; i < def.elements().size(); i++) {
        const auto& o = def.elements()[i];

        if (i > 0)
            r += ',';

        r.append(redact_option_name(o.opt)).append("=");

        if (config_definition_secret_option(o.opt)) {
            r.append(redacted_text);
            continue;
        }

        const auto v = redact_userinfo(o.val, userinfo_rule::value);

        if (v.find(',') != std::string::npos)
            r.append("\"").append(v).append("\"");
        else
            r.append(v);
    }

    return config_definition_display(r);
}

std::map<std::string, std::string> config_definition_redacted_values(const config_definition& in_def) {
    std::map<std::string, std::string> r;

    if (!in_def.has_options())
        return r;

    const auto red = config_definition::from_line(config_definition_secrets_redacted(in_def.line()));

    const auto counts = [](const config_definition& d) {
        std::map<std::string, size_t> n;
        for (const auto& e : d.elements())
            n[str_lower(e.opt)]++;
        return n;
    };

    const auto n_def = counts(in_def);
    const auto n_red = counts(red);
    const auto red_map = red.last_wins_map();

    for (const auto& [k, v] : in_def.last_wins_map()) {
        const auto c = n_red.find(k);

        // Merged into another option, so which one is last can't be told
        if (c == n_red.end() || c->second != n_def.at(k)) {
            r[k] = std::string{redacted_text};
            continue;
        }

        const auto& rv = red_map.at(k);

        if (rv != v)
            r[k] = rv;
    }

    return r;
}

std::string config_definition_display_option(const std::string& in_line, const std::string& in_key,
        const std::string& in_fallback) {
    const auto def = config_definition::from_line(in_line);
    const auto key = str_lower(in_key);
    const auto map = def.last_wins_map();
    const auto v = map.find(key);

    if (v == map.end())
        return config_definition_display_value(in_fallback);

    const auto red = config_definition_redacted_values(def);
    const auto rv = red.find(key);

    return config_definition_display_value(rv == red.end() ? v->second : rv->second);
}

namespace {

constexpr std::string_view not_shown_text{"<not shown>"};

// Strays echoed in a message, before what follows them is left out; the first is always shown
constexpr size_t stray_message_budget = 360;

// The longest quoted value a suggestion spells out
constexpr size_t max_stray_suggestion_len = 2 * max_config_stray_text_len;

constexpr bool stray_char_shown(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
        c == '.' || c == '_' || c == '+' || c == '-';
}

// What a message may echo of a definition: never after a secret option, nothing the redaction
// removes, nor anything in the options before the last '@' of userinfo, found with secrets
// blanked so they can't move it
class stray_echo {
public:
    explicit stray_echo(const config_definition& in_def) {
        if (!in_def.has_options())
            return;

        const auto at = in_def.header().size() + 1;
        const auto marks = mark_secrets(in_def.line(), at - 1);
        hidden[0] = userinfo_span(std::string_view{marks.unsecret}.substr(at), userinfo_rule::value);
        hidden[1] = userinfo_span(std::string_view{marks.values_only}.substr(at), userinfo_rule::value);
        redacted.assign(marks.mask.begin() + at, marks.mask.end());
    }

    bool shown(const config_definition_text_ref& in_ref) const {
        if (in_ref.len == 0 || in_ref.len > max_config_stray_text_len || in_ref.text.size() != in_ref.len)
            return false;

        if (in_ref.at > redacted.size() || in_ref.len > redacted.size() - in_ref.at)
            return false;

        for (const auto& h : hidden) {
            if (h.has_value() && in_ref.at < h->end && in_ref.at + in_ref.len > h->begin)
                return false;
        }

        const auto r = redacted.begin() + in_ref.at;

        if (std::find(r, r + in_ref.len, true) != r + in_ref.len)
            return false;

        return std::all_of(in_ref.text.begin(), in_ref.text.end(), stray_char_shown);
    }

    // Shown, or empty
    bool shown_or_empty(const config_definition_text_ref& in_ref) const {
        return in_ref.len == 0 || shown(in_ref);
    }

    std::string text(const config_definition_text_ref& in_ref) const {
        return shown(in_ref) ? in_ref.text : std::string{not_shown_text};
    }

    std::string token(const config_definition_stray& in_stray) const {
        if (in_stray.token.len == 0)
            return "''";

        if (in_stray.after_secret || !shown(in_stray.token))
            return std::string{not_shown_text};

        return fmt::format("'{}'", in_stray.token.text);
    }

private:
    std::array<std::optional<text_span>, 2> hidden;
    // The bytes of the options text config_definition_secrets_redacted() removes
    std::vector<bool> redacted;
};

// One run of strays: what they are, where, and what Kismet made of them
std::string stray_run_text(const stray_echo& in_echo, const config_definition_stray *in_run, size_t in_n) {
    const auto& first = in_run[0];
    std::string r;

    const bool all_empty = std::all_of(in_run, in_run + in_n,
            [](const config_definition_stray& s) { return s.token.len == 0; });

    if (all_empty) {
        r = in_n == 1 ? "an empty option" : fmt::format("{} empty options", in_n);
    } else {
        for (size_t i = 0; i < in_n; i++) {
            if (i > 0)
                r += i + 1 == in_n ? " and " : ", ";
            r += in_echo.token(in_run[i]);
        }
    }

    if (first.has_after)
        r += fmt::format(" after {}=", in_echo.text(first.after));
    else
        r += " at the start";

    const bool one = in_n == 1;

    if (first.trailing) {
        r += one ? " has no '=' and was ignored" : " have no '=' and were ignored";
        return r;
    }

    if (all_empty)
        r += " made Kismet read '";
    else
        r += one ? " has no '=', so Kismet read '" : " have no '=', so Kismet read '";

    // The name Kismet read, when every part of it may be echoed
    std::string glued;
    bool glue_shown = !first.after_secret && in_echo.shown_or_empty(first.swallowed);

    for (size_t i = 0; glue_shown && i < in_n; i++) {
        glue_shown = in_echo.shown_or_empty(in_run[i].token);
        glued += in_run[i].token.text;
        glued += ',';
    }

    glued += first.swallowed.text;

    r += glue_shown && glued.size() <= max_stray_suggestion_len ? glued : std::string{not_shown_text};
    r += "' as one option name";

    if (first.swallowed.len == 0)
        return r;

    if (first.after_secret || !in_echo.shown(first.swallowed))
        r += " and the option after it was not set";
    else
        r += fmt::format(" and {}= was not set", first.swallowed.text);

    return r;
}

// How to quote the value of the first run that follows an option
std::string stray_suggestion(const stray_echo& in_echo, const std::vector<config_definition_stray>& in_strays) {
    constexpr std::string_view general{"quote a value that holds commas"};

    if (std::all_of(in_strays.begin(), in_strays.end(), [](const config_definition_stray& s) { return s.token.len == 0; }))
        return "remove the extra ','";

    auto first = std::find_if(in_strays.begin(), in_strays.end(),
            [](const config_definition_stray& s) { return s.has_after && s.token.len > 0; });

    if (first == in_strays.end() || !in_echo.shown(first->after))
        return std::string{general};

    // From the start of its run, empty strays included
    const auto run = first->run;
    first = std::find_if(in_strays.begin(), first, [run](const config_definition_stray& s) { return s.run == run; });

    if (first->after_secret)
        return fmt::format("quote the value of {}=", first->after.text);

    bool spelled = in_echo.shown(first->after_value);
    auto value = first->after_value.text;

    for (auto s = first; spelled && s != in_strays.end() && s->run == first->run; ++s) {
        spelled = in_echo.shown_or_empty(s->token);
        value += ',';
        value += s->token.text;
    }

    if (!spelled || value.size() > max_stray_suggestion_len)
        value = "...";

    return fmt::format("{}, as {}=\"{}\"", general, first->after.text, value);
}

// The option names with spaces around them; at most max_config_strays names of up to
// max_config_stray_text_len, so about 260 bytes
std::string spaced_names_text(const stray_echo& in_echo, const config_definition& in_def) {
    const auto& names = in_def.spaced_names();

    if (names.empty())
        return "";

    if (in_def.spaced_name_count() == 1) {
        if (!in_echo.shown(names[0]))
            return fmt::format("option name {} has spaces around it, so it was not set; remove the spaces", not_shown_text);

        return fmt::format("option name '{}' has spaces around it, so {}= was not set; remove the spaces",
                names[0].text, names[0].text);
    }

    std::string list;

    for (size_t i = 0; i < names.size(); i++) {
        if (i > 0)
            list += i + 1 == names.size() ? " and " : ", ";
        list += in_echo.shown(names[i]) ? fmt::format("'{}'", names[i].text) : std::string{not_shown_text};
    }

    if (in_def.spaced_name_count() > names.size())
        list += fmt::format(" have spaces around them (and {} more)", in_def.spaced_name_count() - names.size());
    else
        list += " have spaces around them";

    return fmt::format("option names {}, so they were not set; remove the spaces", list);
}

}

std::string config_definition_stray_message(const config_definition& in_def, std::string_view in_hint) {
    const auto& strays = in_def.strays();

    if (strays.empty() && in_def.spaced_names().empty())
        return "";

    const stray_echo echo{in_def};
    const auto spaced = spaced_names_text(echo, in_def);
    std::string body;
    size_t described = 0;

    for (size_t i = 0; i < strays.size(); ) {
        size_t n = 1;

        while (i + n < strays.size() && strays[i + n].run == strays[i].run)
            n++;

        const auto run = stray_run_text(echo, &strays[i], n);

        if (i > 0 && body.size() + 2 + run.size() > stray_message_budget)
            break;

        if (i > 0)
            body += "; ";

        body += run;
        described += n;
        i += n;
    }

    if (!strays.empty()) {
        if (in_def.stray_count() > described)
            body += fmt::format(" (and {} more with no '=')", in_def.stray_count() - described);

        body += "; ";
        body += stray_suggestion(echo, strays);
    }

    // Where to quote is only for strays.  Everything above is ASCII, so a cut can't split a
    // character; only the stray part is cut, which leaves it at least 200 bytes.
    std::string_view hint;

    if (!strays.empty())
        hint = in_hint.substr(0, std::min(in_hint.size(), max_config_stray_message_len / 4));

    const size_t room = max_config_stray_message_len - (hint.empty() ? 0 : hint.size() + 2) -
        (spaced.empty() ? 0 : spaced.size() + 2);

    if (body.size() > room)
        body = body.substr(0, room - 3) + "...";

    if (!spaced.empty()) {
        if (!body.empty())
            body += "; ";
        body += spaced;
    }

    if (!hint.empty())
        body.append("; ").append(hint);

    return config_definition_display(body);
}

std::string config_definition_message_name(const config_definition& in_def) {
    auto name = in_def.last_wins("name");

    if (name.empty())
        name = in_def.header();

    // Cut after the redaction, so the cut can't take the '@' that ends userinfo
    name = redact_userinfo(name, userinfo_rule::before_at);

    if (name.size() > 2 * max_config_stray_text_len)
        name.resize(2 * max_config_stray_text_len);

    return config_definition_display(name);
}

std::string config_locations_text(const std::vector<config_location>& in_where, size_t in_total) {
    const auto shown = std::min({in_where.size(), in_total, max_reported_config_locations});

    if (shown == 0)
        return fmt::format("{} line{}", in_total, in_total == 1 ? "" : "s");

    std::string r;

    for (size_t i = 0; i < shown; i++)
        r += fmt::format("{}{}:{}", i == 0 ? "" : ", ", in_where[i].file, in_where[i].line);

    if (in_total > shown)
        r += fmt::format(", and {} more", in_total - shown);

    return r;
}

namespace {

// Explicit ASCII ranges; bytes over 0x7f are never letters
constexpr bool ascii_lower(char c) { return c >= 'a' && c <= 'z'; }
constexpr bool ascii_digit(char c) { return c >= '0' && c <= '9'; }

}

bool config_group_label_valid(std::string_view in_label) {
    if (in_label.empty() || in_label.size() > max_config_group_label_len)
        return false;

    if (!ascii_lower(in_label[0]) && in_label[0] != '_')
        return false;

    return std::all_of(in_label.begin(), in_label.end(),
            [](char c) { return ascii_lower(c) || ascii_digit(c) || c == '_' || c == '-'; });
}

bool config_group_option_valid(std::string_view in_name) {
    return config_group_option_name_valid(in_name);
}

namespace {

// Why a group is left out; reported in this order
enum class group_problem : uint8_t {
    bad_header,
    bad_option,
    unknown_option,
    empty_value,
    too_long,
    unrepresentable,
};

constexpr size_t group_problem_count = 6;

struct pending_group {
    std::vector<const config_definition_entry *> roots;
    std::vector<const config_definition_entry *> options;
    // Under a root with implicit_root, the bare root line made up for a group written without one
    std::optional<config_definition_entry> implicit;
};

// "burst, limit"; names in the table are checked option names, safe to echo
std::string allowed_options_text(const config_group_root& in_rules) {
    std::string r;

    for (const auto o : in_rules.options) {
        if (o.empty())
            continue;

        if (!r.empty())
            r += ", ";

        r += o;
    }

    return r;
}

struct group_problems {
    std::array<std::vector<config_location>, group_problem_count> where;

    void add(group_problem p, const config_location& l) {
        where[static_cast<size_t>(p)].push_back(l);
    }

    bool empty() const {
        return std::all_of(where.begin(), where.end(), [](const auto& w) { return w.empty(); });
    }
};

std::string problem_text(group_problem p, std::string_view root, std::string_view label, size_t cap,
        std::string_view allowed) {
    switch (p) {
        case group_problem::bad_header:
            return fmt::format("the value of {}.{} is empty or holds a ':'", root, label);
        case group_problem::bad_option:
            return fmt::format("an option name isn't one level of a-z, 0-9 and _ (at most {})",
                    max_config_group_option_len);
        case group_problem::unknown_option:
            return fmt::format("an option name isn't one of {}", allowed);
        case group_problem::empty_value:
            return "an option value is empty";
        case group_problem::too_long:
            return fmt::format("it is longer than {} characters as one {}= line", cap, root);
        case group_problem::unrepresentable:
            return fmt::format("it can't be written as one {}= line", root);
    }

    return "";
}

// One message for every problem in a group, with at most max_reported_config_locations lines in it
std::string group_problems_text(std::string_view in_verb, const group_problems& in_problems, std::string_view root,
        std::string_view label, size_t cap, std::string_view allowed) {
    auto r = fmt::format("{} config group {}.{}:", in_verb, root, label);
    auto budget = max_reported_config_locations;
    bool first = true;

    for (size_t i = 0; i < group_problem_count; i++) {
        const auto& w = in_problems.where[i];

        if (w.empty())
            continue;

        const auto n = std::min(budget, w.size());
        budget -= n;

        r += fmt::format("{} {} ({})", first ? "" : ";", problem_text(static_cast<group_problem>(i), root, label, cap, allowed),
                config_locations_text(std::vector<config_location>(w.begin(), w.begin() + static_cast<std::ptrdiff_t>(n)), w.size()));
        first = false;
    }

    return r;
}

// Groups that share one message: the first few labels and lines, and how many in all
struct reported_groups {
    size_t groups = 0;
    size_t lines = 0;
    std::vector<std::string> labels;
    std::vector<config_location> where;

    // Lines from in_skip on are reported; labels are already checked and safe to echo
    void add(const std::string& in_label, const std::vector<const config_definition_entry *>& in_entries,
            size_t in_skip) {
        if (labels.size() < max_reported_config_groups)
            labels.push_back(in_label);
        groups++;

        for (size_t i = in_skip; i < in_entries.size(); i++) {
            if (where.size() < max_reported_config_locations)
                where.push_back(in_entries[i]->where);
            lines++;
        }
    }

    std::string labels_text() const {
        std::string r;

        for (const auto& l : labels) {
            if (!r.empty())
                r += ", ";
            r += l;
        }

        if (groups > labels.size())
            r += fmt::format(", and {} more", groups - labels.size());

        return r;
    }
};

// The label with the case of the root line, when the file gave one
std::string label_as_written(const config_definition_entry& in_root, size_t in_prefix_len,
        const std::string& in_label) {
    const auto& w = in_root.key_as_written;

    if (w.size() != in_root.key.size())
        return in_label;

    auto r = w.substr(in_prefix_len, in_label.size());

    if (str_lower(r) != in_label)
        return in_label;

    return r;
}

// The bare root line a group with only options reads as: at its first option in load order, with
// the label as that option spelled it
config_definition_entry implicit_root_line(const config_definition_entry& in_first, const std::string& in_prefix,
        const std::string& in_label) {
    config_definition_entry r;

    r.key = in_prefix + in_label;

    // Cut to the key's length, so label_as_written can take the label's case from it
    if (in_first.key_as_written.size() > r.key.size())
        r.key_as_written = in_first.key_as_written.substr(0, r.key.size());

    r.value = label_as_written(r, in_prefix.size(), in_label);
    r.bare = true;
    r.where = in_first.where;
    r.seq = in_first.seq;

    return r;
}

bool needs_quotes(const opt_pair& in_opt) {
    return in_opt.quoted || in_opt.val.find(',') != std::string::npos;
}

}

config_definition_set assemble_config_definitions(std::string_view in_root,
        std::vector<config_definition_entry> in_entries, size_t in_max_line_len) {
    return assemble_config_definitions(in_root, std::move(in_entries), in_max_line_len, default_config_group_rules);
}

config_definition_set assemble_config_definitions(std::string_view in_root,
        std::vector<config_definition_entry> in_entries, size_t in_max_line_len,
        const config_group_root& in_rules) {
    config_definition_set ret;
    std::vector<config_definition> defs;

    const std::string root{in_root};
    const std::string prefix = root + ".";
    const auto allowed = allowed_options_text(in_rules);

    // Groups left out: errors, or under reject_fatal the problems that stop Kismet
    auto& left_out = in_rules.reject_fatal ? ret.fatal : ret.errors;
    const std::string_view verb = in_rules.reject_fatal ? "Invalid" : "Ignoring";

    // A group fits in one root=line, with its newline and fgets' terminator
    const size_t cap = in_max_line_len > root.size() + 3 ? in_max_line_len - root.size() - 3 : 0;

    std::map<std::string, pending_group> groups;
    std::vector<config_location> bad_labels;
    size_t bad_label_count = 0;

    for (auto& e : in_entries) {
        if (e.key == root) {
            auto d = config_definition::from_line(std::move(e.value), std::move(e.where.file), e.where.line);
            d.load_seq = e.seq;
            d.last_load_seq = e.seq;
            defs.push_back(std::move(d));
            continue;
        }

        if (e.key.compare(0, prefix.size(), prefix) != 0)
            continue;

        const auto rest = std::string_view{e.key}.substr(prefix.size());
        const auto dot = rest.find('.');
        const auto label = rest.substr(0, dot);

        // An invalid label may be anything typed on the line, so it's never echoed
        if (!config_group_label_valid(label)) {
            if (bad_labels.size() < max_reported_config_locations)
                bad_labels.push_back(e.where);
            bad_label_count++;
            continue;
        }

        auto& g = groups[std::string{label}];

        if (dot == std::string_view::npos)
            g.roots.push_back(&e);
        else
            g.options.push_back(&e);
    }

    if (bad_label_count > 0) {
        left_out.push_back(fmt::format("{} config lines under {}. whose label isn't 1-{} of a-z, 0-9, _ "
                    "and -, starting with a letter or _ ({})", verb, root, max_config_group_label_len,
                    config_locations_text(bad_labels, bad_label_count)));
    }

    const auto by_seq = [](const config_definition_entry *a, const config_definition_entry *b) {
        return a->seq < b->seq;
    };

    // Groups with a root line (written, or implicit), in the order of their first one
    std::vector<std::pair<const std::string *, pending_group *>> rooted;

    // Groups with no root line, and groups set more than once, each get one message per root
    reported_groups no_root;
    reported_groups twice;

    for (auto& [label, g] : groups) {
        std::stable_sort(g.roots.begin(), g.roots.end(), by_seq);
        std::stable_sort(g.options.begin(), g.options.end(), by_seq);

        if (g.roots.empty() && in_rules.implicit_root && !g.options.empty()) {
            g.implicit = implicit_root_line(*g.options[0], prefix, label);
            g.roots.push_back(&*g.implicit);
        }

        if (g.roots.empty()) {
            no_root.add(label, g.options, 0);
            continue;
        }

        // The first in load order wins, as for any option set twice; its line is listed first
        if (g.roots.size() > 1)
            twice.add(label, g.roots, 0);

        rooted.emplace_back(&label, &g);
    }

    if (no_root.groups > 0) {
        left_out.push_back(fmt::format("{} config group{} under {} with options but no {}.<label> line: {} ({})",
                    verb, no_root.groups == 1 ? "" : "s", root, root, no_root.labels_text(),
                    config_locations_text(no_root.where, no_root.lines)));
    }

    if (twice.groups > 0) {
        ret.errors.push_back(fmt::format("Config group{} under {} {} set more than once, using the first line "
                    "of each: {} ({})", twice.groups == 1 ? "" : "s", root, twice.groups == 1 ? "is" : "are",
                    twice.labels_text(), config_locations_text(twice.where, twice.lines)));
    }

    std::stable_sort(rooted.begin(), rooted.end(), [](const auto& a, const auto& b) {
            return a.second->roots[0]->seq < b.second->roots[0]->seq;
        });

    if (rooted.size() > max_config_definition_groups) {
        std::vector<config_location> over;

        for (size_t i = max_config_definition_groups; i < rooted.size() && over.size() < max_reported_config_locations; i++)
            over.push_back(rooted[i].second->roots[0]->where);

        left_out.push_back(fmt::format("More than {} config groups under {}{} ({})",
                    max_config_definition_groups, root, in_rules.reject_fatal ? "" : "; ignoring the rest",
                    config_locations_text(over, rooted.size() - max_config_definition_groups)));

        rooted.resize(max_config_definition_groups);
    }

    for (const auto& [label_p, g] : rooted) {
        const auto& label = *label_p;
        const auto& r = *g->roots[0];
        const auto& header = r.value;
        group_problems problems;

        if (r.overlong)
            problems.add(group_problem::too_long, r.where);
        else if (header.find(':') != std::string::npos || header.find_first_not_of('"') == std::string::npos)
            problems.add(group_problem::bad_header, r.where);

        std::vector<opt_pair> opts;
        bool named = false;

        for (const auto o : g->options) {
            const auto name = o->key.substr(prefix.size() + label.size() + 1);

            if (o->overlong) {
                problems.add(group_problem::too_long, o->where);
                continue;
            }

            if (!config_group_option_valid(name)) {
                problems.add(group_problem::bad_option, o->where);
                continue;
            }

            if (!in_rules.allows_option(name)) {
                problems.add(group_problem::unknown_option, o->where);
                continue;
            }

            // The same quote handling as an option in one line: every '"' is dropped
            opt_pair p;
            p.opt = name;
            p.quoted = o->value.find('"') != std::string::npos;
            p.val.reserve(o->value.size());

            for (const auto c : o->value) {
                if (c != '"')
                    p.val += c;
            }

            if (p.val.empty()) {
                problems.add(group_problem::empty_value, o->where);
                continue;
            }

            named = named || p.opt == "name";
            opts.push_back(std::move(p));
        }

        const auto written_label = label_as_written(r, prefix.size(), label);

        // A label given with an explicit header names the source
        if (problems.empty() && !r.bare && !named && in_rules.label_names)
            opts.push_back({"name", written_label, 0});

        // Duplicates of one name keep their load order
        std::stable_sort(opts.begin(), opts.end(),
                [](const opt_pair& a, const opt_pair& b) { return a.opt < b.opt; });

        if (problems.empty()) {
            // Each length is under the parser's line limit, so the sum stops well before it can wrap
            size_t total = header.size();

            for (size_t i = 0; i < opts.size() && total <= cap; i++)
                total += 1 + opts[i].opt.size() + 1 + opts[i].val.size() + (needs_quotes(opts[i]) ? 2 : 0);

            if (total > cap)
                problems.add(group_problem::too_long, r.where);
        }

        if (!problems.empty()) {
            left_out.push_back(group_problems_text(verb, problems, root, label, cap, allowed));
            continue;
        }

        std::string line = header;

        for (size_t i = 0; i < opts.size(); i++) {
            line += i == 0 ? ':' : ',';
            line += opts[i].opt;
            line += '=';

            if (needs_quotes(opts[i]))
                line.append("\"").append(opts[i].val).append("\"");
            else
                line += opts[i].val;
        }

        // Read back the way every consumer reads it; it must give the same header and options
        auto d = config_definition::from_line(std::move(line), r.where.file, r.where.line);

        bool same = d.header() == header && d.elements().size() == opts.size();

        for (size_t i = 0; same && i < opts.size(); i++) {
            const auto& e = d.elements()[i];
            same = e.opt == opts[i].opt && e.val == opts[i].val && (e.quoted != 0) == needs_quotes(opts[i]);
        }

        if (!same) {
            problems.add(group_problem::unrepresentable, r.where);
            left_out.push_back(group_problems_text(verb, problems, root, label, cap, allowed));
            continue;
        }

        d.def_origin = config_definition::origin::group;
        d.group_label = written_label;
        d.load_seq = r.seq;
        d.last_load_seq = g->options.empty() ? r.seq : std::max(r.seq, g->options.back()->seq);
        defs.push_back(std::move(d));
    }

    // One-line definitions and groups launch in the order they were written
    std::stable_sort(defs.begin(), defs.end(),
            [](const config_definition& a, const config_definition& b) { return a.load_seq < b.load_seq; });

    ret.definitions = std::move(defs);

    return ret;
}

std::vector<std::string> group_override_drops(std::string_view in_root,
        const std::vector<config_override_key>& in_override, const std::vector<std::string>& in_base_keys) {
    const std::string prefix = std::string{in_root} + ".";

    // The root line key of the group a key under the root belongs to: prefix + label
    const auto group_of = [&prefix](const std::string& k) -> std::optional<std::string> {
        if (k.compare(0, prefix.size(), prefix) != 0)
            return std::nullopt;

        return k.substr(0, k.find('.', prefix.size()));
    };

    // A root= line (not +=) replaces the whole list, groups included
    const bool replaces_all = std::any_of(in_override.begin(), in_override.end(),
            [in_root](const config_override_key& k) { return k.key == in_root && k.replaces; });

    // Groups whose root line the override sets, with = or +=
    std::set<std::string> replaced;

    for (const auto& k : in_override) {
        if (k.key.compare(0, prefix.size(), prefix) == 0 && k.key.find('.', prefix.size()) == std::string::npos)
            replaced.insert(k.key);
    }

    std::vector<std::string> drops;

    for (const auto& b : in_base_keys) {
        const auto g = group_of(b);

        if (g && (replaces_all || replaced.count(*g) > 0))
            drops.push_back(b);
    }

    return drops;
}

void drop_overridden_stray_lines(std::string_view in_root, const std::vector<config_override_key>& in_override,
        uint64_t in_override_seq, std::vector<config_stray_line>& io_lines) {
    const auto earlier = [in_override_seq](const config_stray_line& l) { return l.seq < in_override_seq; };

    std::vector<std::string> base;

    for (const auto& l : io_lines) {
        if (earlier(l))
            base.push_back(l.key);
    }

    const auto drop_list = group_override_drops(in_root, in_override, base);
    const std::set<std::string> drops(drop_list.begin(), drop_list.end());

    std::erase_if(io_lines, [&](const config_stray_line& l) { return earlier(l) && drops.count(l.key) > 0; });
}
