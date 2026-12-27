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

#ifndef __ALERT_CONFIG_H__
#define __ALERT_CONFIG_H__

// Alert rates and SSID rules as the config gives them: one-line alerts.rate=NAME,limit,burst
// values and alerts.rate.<alert>.limit / .burst groups, and the APSPOOF and SSIDCANARY rules in
// both forms.  No Kismet state and no messages, so the tests and fuzzers build it alone (with
// config_definition.cc and util.cc).

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "macaddr.h"

class config_definition;

// Plain, not enum class: plugins use these through alertracker.h
enum alert_time_unit {
    sat_second, sat_minute, sat_hour, sat_day
};

// Seconds in each alert_time_unit
inline constexpr int alert_time_unit_conv[] = {
    1, 60, 3600, 86400
};

struct alert_rate {
    alert_time_unit unit = sat_minute;
    int count = 0;
};

// An alert with no configured rate: at most 10 a minute, 1 a second
inline constexpr std::string_view alert_default_limit_text = "10/min";
inline constexpr std::string_view alert_default_burst_text = "1/sec";
inline constexpr alert_rate alert_default_limit{sat_minute, 10};
inline constexpr alert_rate alert_default_burst{sat_second, 1};

// An alert name a group's valued root, a message or the REST API may give: 1-64 of A-Z, a-z,
// 0-9, _ and -
inline constexpr size_t max_alert_name_len = 64;

bool alert_name_valid(std::string_view in_name);

// The burst time unit is no longer than the limit's; register_alert refuses an alert otherwise
[[nodiscard]] constexpr bool alert_rate_units_valid(const alert_rate& in_limit, const alert_rate& in_burst) noexcept {
    return in_burst.unit <= in_limit.unit;
}

// "N" (per minute) or "N/unit", unit sec, second, min, minute, hr, hour or day in any case.  N
// reads as sscanf("%d") read it before (leading space and a sign allowed, anything after the
// number ignored), except that past INT_MAX, where that was undefined, it's refused; never
// negative.
std::optional<alert_rate> parse_alert_rate(const std::string& in_text);

enum class alert_rate_line_error : uint8_t { none, fields, limit, burst };

struct alert_rate_line {
    // The first field, uppercased as every alert name is
    std::string name;
    alert_rate limit;
    alert_rate burst;
};

// NAME,limit,burst
alert_rate_line_error parse_alert_rate_line(const std::string& in_line, alert_rate_line& out_rate);

struct alert_rate_config {
    alert_rate_line rate;
    // Where the definition that set it is (a group's root line, or its first option)
    std::string file;
    int line = 0;
};

struct alert_rate_set {
    // One per alert name, in load order
    std::vector<alert_rate_config> rates;
    // Definitions left unused (repeated names, a field a group sets twice); they name alerts,
    // groups, files and lines, never a value
    std::vector<std::string> errors;
    // The problem that stops Kismet, in the same form; empty when there's none, and then no rates
    std::string fatal;
};

// Every alerts.rate definition the assembler kept (config_file::fetch_opt_definitions), in load
// order; a group line it can't read is fatal there, before this.  For each alert name the
// definition with the latest line wins, one-line or group.  A group takes a value it doesn't set
// from the latest one-line rate for its name, else the default; a field it sets twice takes the
// last.  Fatal, for every definition whether it wins or not:
//  - a one-line value that isn't NAME,limit,burst, or whose limit or burst doesn't parse;
//  - a group whose valued root isn't an alert name (1-64 of A-Z, a-z, 0-9, _ and -), or with a
//    limit or burst, replaced or not, that doesn't parse or holds a ',';
//  - then, in load order, a burst time unit longer than the limit's: a one-line rate's, or a
//    group's with the values it takes.
// Only the first is reported.
alert_rate_set resolve_alert_rates(const std::vector<config_definition>& in_defs);

// An alerts.apspoof.rule or alerts.ssidcanary.rule: name:ssid=<regex>[,validmacs=<macs>], or
// the group alerts.<x>.rule.<name>.ssid / .validmacs
struct alert_ssid_rule {
    std::string name;
    // A PCRE regex found anywhere in the SSID; it compiles under the regex limits (kis_regex::pattern_valid)
    std::string ssid;
    // The MACs allowed to advertise it (apspoof); masks allowed; empty for a canary
    std::vector<mac_addr> validmacs;
    // Where the definition that set it is (a group's root line, or its first option)
    std::string file;
    int line = 0;
};

struct alert_ssid_rule_set {
    // One per rule name, in rule order (each where its definition stands, seq())
    std::vector<alert_ssid_rule> rules;
    // Definitions left out (a missing or bad value, a repeated name); they name rules, files and
    // lines, never a value
    std::vector<std::string> errors;
};

// Every definition of in_root (alerts.apspoof.rule or alerts.ssidcanary.rule) the assembler kept,
// in load order; a group line it can't read is fatal there, before this.  A definition, one-line
// or group, is left out with an error when it has no ':' after the name, no ssid, a regex that
// doesn't compile, or (in_need_macs, apspoof) no validmacs or a bad MAC in them; a group isn't
// filled in from a one-line rule.  A one-line rule uses the first ssid and validmacs it gives,
// unchecked past that; a group that sets one more than once uses the last, every value is
// checked, and that is reported.  Of the rest, for each name (ASCII case-insensitive) the
// definition with the latest line (last_seq()) wins, and stands at its own position (seq()).
alert_ssid_rule_set resolve_alert_ssid_rules(std::string_view in_root, const std::vector<config_definition>& in_defs,
        bool in_need_macs);

#endif
