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

#include <array>
#include <cerrno>
#include <climits>
#include <cstdlib>
#include <map>

#include "alert_config.h"
#include "config_definition.h"
#include "regex_filter.h"
#include "util.h"

bool alert_name_valid(std::string_view in_name) {
    if (in_name.empty() || in_name.size() > max_alert_name_len)
        return false;

    for (const auto c : in_name) {
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'))
            return false;
    }

    return true;
}

namespace {

struct unit_name {
    std::string_view name;
    alert_time_unit unit;
};

constexpr unit_name unit_names[] = {
    {"sec", sat_second}, {"second", sat_second},
    {"min", sat_minute}, {"minute", sat_minute},
    {"hr", sat_hour}, {"hour", sat_hour},
    {"day", sat_day},
};

std::string ascii_lower(std::string in_text) {
    for (auto& c : in_text) {
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c - 'A' + 'a');
    }

    return in_text;
}

config_location location_of(const config_definition& in_def) {
    return {in_def.file(), in_def.file_line()};
}

// Definitions that share one message: the first few names and locations, and how many in all
struct reported_names {
    size_t count = 0;
    size_t lines = 0;
    std::vector<std::string> names;
    std::vector<config_location> where;

    // in_name is only listed when it's safe to show
    void add(const std::string& in_name, const std::vector<config_location>& in_where) {
        if (alert_name_valid(in_name) && names.size() < max_reported_config_groups)
            names.push_back(in_name);
        count++;

        for (const auto& w : in_where) {
            if (where.size() < max_reported_config_locations)
                where.push_back(w);
            lines++;
        }
    }

    // "A, B, and 3 more", or "2 alerts" when no name can be shown
    std::string names_text(std::string_view in_noun) const {
        if (names.empty())
            return fmt::format("{} {}{}", count, in_noun, count == 1 ? "" : "s");

        std::string r;

        for (const auto& n : names) {
            if (!r.empty())
                r += ", ";
            r += n;
        }

        if (count > names.size())
            r += fmt::format(", and {} more", count - names.size());

        return r;
    }

    std::string where_text() const {
        return config_locations_text(where, lines);
    }
};

std::string rate_error_text(const std::string& in_what, std::string_view in_field) {
    return fmt::format("{}: the {} isn't N or N/unit (sec, min, hr, day), N a whole number from 0", in_what, in_field);
}

constexpr std::string_view units_error_text = "the burst time unit is longer than the limit time unit";

// "Invalid alerts.rate for NAME (file:line)" for a one-line rate, or "at file:line" when the
// name can't be shown
std::string line_what(const config_definition& in_def) {
    const auto where = config_locations_text({location_of(in_def)}, 1);
    const auto fields = str_tokenize(in_def.line(), ",");
    const auto name = fields.empty() ? std::string{} : str_upper(fields[0]);

    if (alert_name_valid(name))
        return fmt::format("Invalid alerts.rate for {} ({})", name, where);

    return fmt::format("Invalid alerts.rate at {}", where);
}

// "Invalid alerts.rate.<label> (file:line)" for a group, naming the alert when a valued root
// names another; only for a group whose header passed alert_name_valid
std::string group_what(const config_definition& in_def) {
    const auto where = config_locations_text({location_of(in_def)}, 1);
    const auto name = str_upper(in_def.header());

    if (name == str_upper(in_def.label()))
        return fmt::format("Invalid alerts.rate.{} ({})", in_def.label(), where);

    return fmt::format("Invalid alerts.rate.{} for {} ({})", in_def.label(), name, where);
}

// A one-line rate that doesn't parse, for the fatal message
std::string line_error_text(alert_rate_line_error in_error, const config_definition& in_def) {
    if (in_error == alert_rate_line_error::fields)
        return fmt::format("Invalid alerts.rate at {}: expected NAME,limit,burst",
                config_locations_text({location_of(in_def)}, 1));

    return rate_error_text(line_what(in_def), in_error == alert_rate_line_error::limit ? "limit" : "burst");
}

// What a definition gives for one alert name before the winners are picked
struct rate_candidate {
    const config_definition *def = nullptr;
    std::string name;
    // As read; for a group, with what it takes from the one-line rate or the defaults
    alert_rate_line rate;
    // For a group, the fields it sets, as written
    std::optional<std::string> limit_text;
    std::optional<std::string> burst_text;
};

bool is_group(const config_definition& in_def) {
    return in_def.get_origin() == config_definition::origin::group;
}

// The last value of each field a group sets; empty when any value doesn't fit, used or not
// (fatal, in out_fatal)
std::optional<rate_candidate> group_candidate(const config_definition& in_def, reported_names& io_twice,
        std::string& out_fatal) {
    rate_candidate c;
    c.def = &in_def;
    c.name = str_upper(in_def.header());

    const auto what = group_what(in_def);
    bool twice = false;

    for (const auto& e : in_def.elements()) {
        // The alerts.rate row allows only these two, so the assembler never passes another
        if (e.opt != "limit" && e.opt != "burst")
            continue;

        // Duplicates arrive in load order, so the last one assigned wins
        auto& slot = e.opt == "limit" ? c.limit_text : c.burst_text;

        if (slot)
            twice = true;

        // Its one-line spelling would have more than three fields, which is fatal too
        if (e.val.find(',') != std::string::npos) {
            out_fatal = fmt::format("{}: the {} holds a ','", what, e.opt);
            return std::nullopt;
        }

        if (!parse_alert_rate(e.val)) {
            out_fatal = rate_error_text(what, e.opt);
            return std::nullopt;
        }

        slot = e.val;
    }

    if (twice)
        io_twice.add(in_def.label(), {location_of(in_def)});

    return c;
}

// Why an SSID rule is left out, in the order the one-line readers checked
enum class rule_problem : uint8_t { none, no_options, no_ssid, no_validmacs, bad_mac, bad_regex, count };

static_assert(kis_regex::max_pattern_len == 4096 && kis_regex::max_nesting == 32, "update the bad_regex text");

constexpr std::string_view rule_problem_text(rule_problem in_problem) {
    switch (in_problem) {
        case rule_problem::no_options:
            return "no ':' after the rule name";
        case rule_problem::no_ssid:
            return "no ssid";
        case rule_problem::no_validmacs:
            return "no validmacs";
        case rule_problem::bad_mac:
            return "validmacs holds a bad MAC address";
        case rule_problem::bad_regex:
            return "the ssid isn't a valid regular expression within the regex limits "
                "(4096 bytes, groups nested 32 deep)";
        default:
            return "";
    }
}

// Every value a group sets for in_opt, in load order (the assembler lowercases option names); a
// one-line rule's first, as master's readers took it
std::vector<std::string> rule_values(const config_definition& in_def, const std::string& in_opt) {
    if (!is_group(in_def))
        return {in_def.first(in_opt)};

    std::vector<std::string> r;

    for (const auto& e : in_def.elements()) {
        if (e.opt == in_opt)
            r.push_back(e.val);
    }

    return r;
}

// Every value is checked and the last is used; out_repeated when a group sets ssid or validmacs
// more than once
rule_problem check_ssid_rule(const config_definition& in_def, bool in_need_macs, alert_ssid_rule& out_rule,
        bool& out_repeated) {
    // A group always has its options; one with none set has no ssid
    if (!is_group(in_def) && !in_def.has_options())
        return rule_problem::no_options;

    auto ssids = rule_values(in_def, "ssid");

    if (ssids.empty())
        return rule_problem::no_ssid;

    for (const auto& s : ssids) {
        if (s.empty())
            return rule_problem::no_ssid;
    }

    std::vector<mac_addr> macs;
    size_t mac_values = 0;

    if (in_need_macs) {
        const auto values = rule_values(in_def, "validmacs");

        if (values.empty())
            return rule_problem::no_validmacs;

        for (const auto& v : values) {
            macs.clear();

            for (const auto& m : str_tokenize(v, ",", true)) {
                mac_addr ma(m);

                if (ma.error())
                    return rule_problem::bad_mac;

                macs.push_back(ma);
            }

            if (macs.empty())
                return rule_problem::no_validmacs;
        }

        mac_values = values.size();
    }

    for (const auto& s : ssids) {
        if (!kis_regex::pattern_valid(s))
            return rule_problem::bad_regex;
    }

    out_repeated = ssids.size() > 1 || mac_values > 1;

    out_rule.name = in_def.header();
    out_rule.ssid = std::move(ssids.back());
    out_rule.validmacs = std::move(macs);
    out_rule.file = in_def.file();
    out_rule.line = in_def.file_line();

    return rule_problem::none;
}

}

std::optional<alert_rate> parse_alert_rate(const std::string& in_text) {
    // The same split alerts.rate has always used: "10/" is 10 a minute, "10/min/x" an error
    const auto parts = str_tokenize(ascii_lower(in_text), "/");

    if (parts.empty() || parts.size() > 2)
        return std::nullopt;

    alert_rate r;

    if (parts.size() == 2) {
        bool found = false;

        for (const auto& u : unit_names) {
            if (parts[1] == u.name) {
                r.unit = u.unit;
                found = true;
                break;
            }
        }

        if (!found)
            return std::nullopt;
    }

    const char *start = parts[0].c_str();
    char *end = nullptr;

    errno = 0;
    const long n = std::strtol(start, &end, 10);

    if (end == start || errno == ERANGE || n < 0 || n > INT_MAX)
        return std::nullopt;

    r.count = static_cast<int>(n);

    return r;
}

alert_rate_line_error parse_alert_rate_line(const std::string& in_line, alert_rate_line& out_rate) {
    const auto fields = str_tokenize(in_line, ",");

    if (fields.size() != 3)
        return alert_rate_line_error::fields;

    const auto limit = parse_alert_rate(fields[1]);

    if (!limit)
        return alert_rate_line_error::limit;

    const auto burst = parse_alert_rate(fields[2]);

    if (!burst)
        return alert_rate_line_error::burst;

    out_rate.name = str_upper(fields[0]);
    out_rate.limit = *limit;
    out_rate.burst = *burst;

    return alert_rate_line_error::none;
}

alert_rate_set resolve_alert_rates(const std::vector<config_definition>& in_defs) {
    alert_rate_set ret;
    std::vector<rate_candidate> cands;

    reported_names twice;

    for (const auto& d : in_defs) {
        if (!is_group(d)) {
            rate_candidate c;
            c.def = &d;

            const auto e = parse_alert_rate_line(d.line(), c.rate);

            if (e != alert_rate_line_error::none) {
                ret.fatal = line_error_text(e, d);
                return ret;
            }

            c.name = c.rate.name;
            cands.push_back(std::move(c));
            continue;
        }

        // A valued root names the alert; anything else there (a rate, a ',' that would split the
        // rebuilt NAME,limit,burst line) is a mistake.  A bare or implicit root is its label,
        // which always passes.
        if (!alert_name_valid(d.header())) {
            ret.fatal = fmt::format("Invalid alerts.rate.{} ({}): its value isn't an alert name, 1-{} of A-Z, a-z, "
                    "0-9, _ and -", d.label(), config_locations_text({location_of(d)}, 1), max_alert_name_len);
            return ret;
        }

        auto c = group_candidate(d, twice, ret.fatal);

        if (!c)
            return ret;

        cands.push_back(std::move(*c));
    }

    // Per name: the winner (latest line; a later definition wins a tie), the latest one-line
    // value (by its own line) to fill a group from, and everything that defined it
    struct name_state {
        size_t winner = 0;
        std::optional<size_t> line_fill;
        size_t lines = 0;
        size_t groups = 0;
        std::vector<config_location> where;
    };

    std::map<std::string, name_state> names;

    for (size_t i = 0; i < cands.size(); i++) {
        const auto& c = cands[i];
        auto [it, added] = names.try_emplace(c.name);
        auto& s = it->second;

        if (added || c.def->last_seq() >= cands[s.winner].def->last_seq())
            s.winner = i;

        if (is_group(*c.def)) {
            s.groups++;
        } else {
            s.lines++;

            if (!s.line_fill || c.def->seq() >= cands[*s.line_fill].def->seq())
                s.line_fill = i;
        }

        s.where.push_back(location_of(*c.def));
    }

    // One-line rates repeated, or groups repeated (through valued roots): only the last counts
    reported_names repeated;

    for (const auto& [name, s] : names) {
        if (s.lines > 1 || s.groups > 1)
            repeated.add(name, s.where);
    }

    // Every definition, used or not, in load order: a group with what it takes from the latest
    // one-line rate or the defaults, and the burst unit no longer than the limit's (register_alert
    // would refuse the alert, so it would never fire)
    for (auto& c : cands) {
        if (is_group(*c.def)) {
            const auto& s = names[c.name];

            // The fields the group leaves out, as the one-line rate spells them
            std::vector<std::string> fill;

            if (s.line_fill)
                fill = str_tokenize(cands[*s.line_fill].def->line(), ",");

            const auto field = [&fill](const std::optional<std::string>& in_own, size_t in_pos, std::string_view in_dfl) {
                if (in_own)
                    return *in_own;
                if (fill.size() == 3)
                    return fill[in_pos];
                return std::string{in_dfl};
            };

            // Read back as the one-line value it spells, so both forms parse the same way
            const auto line = fmt::format("{},{},{}", c.def->header(), field(c.limit_text, 1, alert_default_limit_text),
                    field(c.burst_text, 2, alert_default_burst_text));

            if (parse_alert_rate_line(line, c.rate) != alert_rate_line_error::none) {
                ret.fatal = fmt::format("{}: it can't be read as one alerts.rate= line", group_what(*c.def));
                return ret;
            }
        }

        if (!alert_rate_units_valid(c.rate.limit, c.rate.burst)) {
            ret.fatal = fmt::format("{}: {}", is_group(*c.def) ? group_what(*c.def) : line_what(*c.def), units_error_text);
            return ret;
        }
    }

    for (size_t i = 0; i < cands.size(); i++) {
        const auto& c = cands[i];

        if (names[c.name].winner != i)
            continue;

        alert_rate_config rc;
        rc.rate = c.rate;
        rc.file = c.def->file();
        rc.line = c.def->file_line();
        ret.rates.push_back(std::move(rc));
    }

    if (twice.count > 0) {
        ret.errors.push_back(fmt::format("alerts.rate group{} {} limit or burst more than once, using the "
                    "last: {} ({})", twice.count == 1 ? "" : "s", twice.count == 1 ? "sets" : "set",
                    twice.names_text("group"), twice.where_text()));
    }

    if (repeated.count > 0) {
        ret.errors.push_back(fmt::format("Duplicate alerts.rate for {}, using the last one of each ({})",
                    repeated.names_text("alert"), repeated.where_text()));
    }

    return ret;
}

alert_ssid_rule_set resolve_alert_ssid_rules(std::string_view in_root, const std::vector<config_definition>& in_defs,
        bool in_need_macs) {
    alert_ssid_rule_set ret;

    struct rule_candidate {
        const config_definition *def = nullptr;
        alert_ssid_rule rule;
        // The rule name, ASCII lowercased
        std::string key;
    };

    std::vector<rule_candidate> cands;
    std::array<reported_names, static_cast<size_t>(rule_problem::count)> problems;
    reported_names twice;

    for (const auto& d : in_defs) {
        rule_candidate c;
        c.def = &d;

        bool repeated_options = false;
        const auto p = check_ssid_rule(d, in_need_macs, c.rule, repeated_options);

        if (p != rule_problem::none) {
            // With no ':' the header is the whole line, values and all
            problems[static_cast<size_t>(p)].add(p == rule_problem::no_options ? std::string{} : d.header(),
                    {location_of(d)});
            continue;
        }

        if (repeated_options)
            twice.add(d.label(), {location_of(d)});

        c.key = ascii_lower(c.rule.name);
        cands.push_back(std::move(c));
    }

    // Per name: the winner (latest line; a later definition wins a tie), and everything that
    // defined it
    struct name_state {
        size_t winner = 0;
        size_t lines = 0;
        size_t groups = 0;
        std::vector<config_location> where;
    };

    std::map<std::string, name_state> names;

    for (size_t i = 0; i < cands.size(); i++) {
        const auto& c = cands[i];
        auto [it, added] = names.try_emplace(c.key);
        auto& s = it->second;

        if (added || c.def->last_seq() >= cands[s.winner].def->last_seq())
            s.winner = i;

        if (is_group(*c.def))
            s.groups++;
        else
            s.lines++;

        s.where.push_back(location_of(*c.def));
    }

    // A group replacing a one-line rule (or the other way) is what groups are for; one-line rules
    // repeated, or groups repeated through valued roots, are reported
    reported_names repeated;

    for (const auto& [key, s] : names) {
        if (s.lines > 1 || s.groups > 1)
            repeated.add(cands[s.winner].rule.name, s.where);
    }

    // Definitions are in load order, so each winner stands at its own position
    for (size_t i = 0; i < cands.size(); i++) {
        if (names[cands[i].key].winner == i)
            ret.rules.push_back(std::move(cands[i].rule));
    }

    for (size_t p = 0; p < problems.size(); p++) {
        const auto& r = problems[p];

        if (r.count > 0) {
            ret.errors.push_back(fmt::format("Ignoring {} {}: {} ({})", in_root, r.names_text("rule"),
                        rule_problem_text(static_cast<rule_problem>(p)), r.where_text()));
        }
    }

    if (twice.count > 0) {
        ret.errors.push_back(fmt::format("{} group{} {} {} more than once, using the last: {} ({})", in_root,
                    twice.count == 1 ? "" : "s", twice.count == 1 ? "sets" : "set",
                    in_need_macs ? "ssid or validmacs" : "ssid", twice.names_text("group"), twice.where_text()));
    }

    if (repeated.count > 0) {
        ret.errors.push_back(fmt::format("Duplicate {} for {}, using the last one of each ({})", in_root,
                    repeated.names_text("rule"), repeated.where_text()));
    }

    return ret;
}
