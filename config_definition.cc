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

    return d;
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

std::string redact_uri_userinfo(const std::string& in_value) {
    constexpr std::string_view sep{"://"};
    constexpr std::string_view redacted{"<redacted>"};

    std::string r;
    size_t pos = 0;

    while (pos < in_value.size()) {
        const auto s = in_value.find(sep, pos);

        if (s == std::string::npos)
            break;

        // Up to the next URI in the value; the last '@' in that span ends the userinfo, so a
        // password holding '/' or '@' is still covered
        const auto start = s + sep.size();
        const auto next = in_value.find(sep, start);
        const auto span = std::string_view{in_value}.substr(start,
                next == std::string::npos ? std::string::npos : next - start);
        const auto at = span.rfind('@');

        r.append(in_value, pos, start - pos);

        if (at != std::string_view::npos) {
            r.append(redacted);
            pos = start + at;
        } else {
            pos = start;
        }
    }

    r.append(in_value, pos, std::string::npos);
    return r;
}

}

bool config_definition_secret_option(const std::string& in_name) {
    const auto k = ascii_lowered(in_name);

    for (const auto s : {"password", "passwd", "secret", "token", "psk", "apikey", "api_key"}) {
        if (k.find(s) != std::string::npos)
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

std::string config_definition_display(const std::string& in_text) {
    return munge_to_display(in_text, in_text.size());
}

std::string config_definition_redacted(const std::string& in_line) {
    const auto def = config_definition::from_line(in_line);

    if (!def.has_options())
        return config_definition_display(in_line);

    // Never echo options we can't split; they might hold a secret
    if (!def.options_split())
        return config_definition_display(def.header() + ":<redacted>");

    std::string r{def.header()};
    r += ':';

    // In the order written, duplicates kept
    for (size_t i = 0; i < def.elements().size(); i++) {
        const auto& o = def.elements()[i];

        if (i > 0)
            r += ',';

        r.append(o.opt).append("=");

        if (config_definition_secret_option(o.opt)) {
            r.append("<redacted>");
            continue;
        }

        const auto v = redact_uri_userinfo(o.val);

        if (v.find(',') != std::string::npos)
            r.append("\"").append(v).append("\"");
        else
            r.append(v);
    }

    return config_definition_display(r);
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
