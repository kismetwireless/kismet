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

#ifndef __ALERT_API_H__
#define __ALERT_API_H__

// The bodies of the alert REST endpoints (define_alert, raise_alerts, alerts_view), read without
// changing them: every field is looked up with find() and type-checked.  No Kismet state, so the
// tests build it with alert_config.cc, config_definition.cc and util.cc.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "alert_config.h"
#include "json_number.h"
#include "macaddr.h"
#include "nlohmann/json.hpp"

// A description goes out with every alert of its kind, and the text with every raised alert
inline constexpr size_t max_alert_description_len = 1024;

// Longer than any phy name
inline constexpr size_t max_alert_phyname_len = 64;

// Longer than any channel a source reports
inline constexpr size_t max_alert_channel_len = 64;

// The kis_alert_severity levels, which alertracker.cc checks against the enum
inline constexpr std::array<unsigned int, 5> alert_api_severities{0, 5, 10, 15, 20};

struct alert_api_definition {
    // As given (alert_name_valid); the tracker keeps it uppercased
    std::string name;
    // The same rule as the name
    std::string alertclass;
    // Up to max_alert_description_len bytes, no control characters
    std::string description;
    // One of alert_api_severities
    unsigned int severity = 0;
    alert_rate limit;
    alert_rate burst;
    // Empty or "any" for every phy; up to max_alert_phyname_len bytes, no control characters
    std::string phyname;
};

// A POST to /alerts/raise_alerts
struct alert_api_raise {
    // As given (alert_name_valid); the tracker looks it up uppercased
    std::string name;
    // Up to max_alert_description_len bytes, no control characters
    std::string text;
    // Up to max_alert_channel_len bytes, no control characters
    std::string channel;
    // Unset (zero) when missing or empty, otherwise AA:BB:CC:DD:EE:FF
    mac_addr bssid;
    mac_addr source;
    mac_addr dest;
    mac_addr other;
};

// The "fields" of a POST to an alerts_view: a path and its rename, empty when not renamed
using alert_api_fields = std::vector<std::pair<std::string, std::string>>;

namespace alert_api_detail {
    // A string member, or nullptr when it's missing or another type
    inline const std::string *string_field(const nlohmann::json& in_json, const char *in_field) {
        const auto f = in_json.find(in_field);

        if (f == in_json.end() || !f->is_string())
            return nullptr;

        return f->get_ptr<const std::string *>();
    }

    inline std::string name_rule_text(const char *in_field) {
        return std::string{"'"} + in_field + "' must be 1-" + std::to_string(max_alert_name_len) +
            " of A-Z, a-z, 0-9, _ and -";
    }

    inline std::string rate_rule_text(const char *in_field) {
        return std::string{"'"} + in_field + "' must be N or N/unit (sec, min, hr, day), N a whole number from 0";
    }

    // Empty when in_text is at most in_max bytes with no control characters
    inline std::string text_rule_error(const std::string& in_text, const char *in_field, size_t in_max) {
        if (in_text.size() > in_max)
            return std::string{"'"} + in_field + "' must be at most " + std::to_string(in_max) + " bytes";

        if (std::any_of(in_text.begin(), in_text.end(),
                    [](char c) { return static_cast<unsigned char>(c) < 0x20 || c == 0x7f; }))
            return std::string{"'"} + in_field + "' must not hold control characters";

        return {};
    }

    // An optional string member checked by text_rule_error; empty when missing
    inline std::string optional_text(const nlohmann::json& in_json, const char *in_field, size_t in_max,
            std::string& out_text) {
        const auto f = in_json.find(in_field);

        if (f == in_json.end())
            return {};

        if (!f->is_string())
            return std::string{"non-string '"} + in_field + "'";

        const auto& text = f->get_ref<const std::string&>();
        auto e = text_rule_error(text, in_field, in_max);
        if (e.empty())
            out_text = text;

        return e;
    }

    constexpr bool hex_digit(char c) noexcept {
        return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f');
    }

    // Exactly six hex octets separated by ':'; mac_addr's own parser takes masks, short
    // addresses and stray characters
    constexpr bool mac_text_valid(std::string_view in_text) noexcept {
        constexpr size_t mac_text_len = 17;

        if (in_text.size() != mac_text_len)
            return false;

        for (size_t i = 0; i < in_text.size(); i++) {
            if (i % 3 == 2) {
                if (in_text[i] != ':')
                    return false;
            } else if (!hex_digit(in_text[i])) {
                return false;
            }
        }

        return true;
    }

    // An optional MAC member; missing or empty leaves out_mac unset
    inline std::string optional_mac(const nlohmann::json& in_json, const char *in_field, mac_addr& out_mac) {
        const auto f = in_json.find(in_field);

        if (f == in_json.end())
            return {};

        if (!f->is_string())
            return std::string{"non-string '"} + in_field + "'";

        const auto& text = f->get_ref<const std::string&>();

        if (text.empty())
            return {};

        if (!mac_text_valid(text))
            return std::string{"'"} + in_field + "' must be a MAC address, AA:BB:CC:DD:EE:FF";

        out_mac = mac_addr(text);
        return {};
    }
}

// Empty when in_json is a valid definition, which fills out_def; otherwise what's wrong with it.
// Messages name the field, never its value.
[[nodiscard]] inline std::string read_alert_api_definition(const nlohmann::json& in_json,
        alert_api_definition& out_def) {
    using alert_api_detail::string_field;

    if (!in_json.is_object())
        return "expected a JSON object";

    const auto name = string_field(in_json, "name");
    if (name == nullptr)
        return "missing or non-string 'name'";
    if (!alert_name_valid(*name))
        return alert_api_detail::name_rule_text("name");

    const auto alertclass = string_field(in_json, "class");
    if (alertclass == nullptr)
        return "missing or non-string 'class'";
    if (!alert_name_valid(*alertclass))
        return alert_api_detail::name_rule_text("class");

    const auto description = string_field(in_json, "description");
    if (description == nullptr)
        return "missing or non-string 'description'";
    if (auto e = alert_api_detail::text_rule_error(*description, "description", max_alert_description_len); !e.empty())
        return e;

    const auto sev_f = in_json.find("severity");
    if (sev_f == in_json.end())
        return "missing 'severity'";
    const auto severity = json_number::unsigned_integer(*sev_f, alert_api_severities.back());
    if (!severity || std::find(alert_api_severities.begin(), alert_api_severities.end(), *severity) ==
            alert_api_severities.end())
        return "'severity' must be 0, 5, 10, 15 or 20";

    const auto throttle = string_field(in_json, "throttle");
    if (throttle == nullptr)
        return "missing or non-string 'throttle'";
    const auto limit = parse_alert_rate(*throttle);
    if (!limit)
        return alert_api_detail::rate_rule_text("throttle");

    const auto burst_text = string_field(in_json, "burst");
    if (burst_text == nullptr)
        return "missing or non-string 'burst'";
    const auto burst = parse_alert_rate(*burst_text);
    if (!burst)
        return alert_api_detail::rate_rule_text("burst");

    if (!alert_rate_units_valid(*limit, *burst))
        return "the burst time unit must not be longer than the throttle time unit";

    std::string phyname;
    if (auto e = alert_api_detail::optional_text(in_json, "phyname", max_alert_phyname_len, phyname); !e.empty())
        return e;

    out_def.name = *name;
    out_def.alertclass = *alertclass;
    out_def.description = *description;
    out_def.severity = static_cast<unsigned int>(*severity);
    out_def.limit = *limit;
    out_def.burst = *burst;
    out_def.phyname = std::move(phyname);

    return {};
}

// Empty when in_json is a valid raise_alerts body, which fills out_raise; otherwise what's wrong
// with it, naming the field and never its value.  Whether the alert exists is the caller's check.
[[nodiscard]] inline std::string read_alert_api_raise(const nlohmann::json& in_json, alert_api_raise& out_raise) {
    using alert_api_detail::string_field;

    if (!in_json.is_object())
        return "expected a JSON object";

    const auto name = string_field(in_json, "name");
    if (name == nullptr)
        return "missing or non-string 'name'";
    if (!alert_name_valid(*name))
        return alert_api_detail::name_rule_text("name");

    const auto text = string_field(in_json, "text");
    if (text == nullptr)
        return "missing or non-string 'text'";
    if (auto e = alert_api_detail::text_rule_error(*text, "text", max_alert_description_len); !e.empty())
        return e;

    alert_api_raise r;

    if (auto e = alert_api_detail::optional_text(in_json, "channel", max_alert_channel_len, r.channel); !e.empty())
        return e;

    for (const auto& [field, mac] : {std::pair{"bssid", &r.bssid}, std::pair{"source", &r.source},
            std::pair{"dest", &r.dest}, std::pair{"other", &r.other}}) {
        if (auto e = alert_api_detail::optional_mac(in_json, field, *mac); !e.empty())
            return e;
    }

    r.name = *name;
    r.text = *text;
    out_raise = std::move(r);

    return {};
}

// Empty when the "fields" of an alerts_view body are valid, which fills out_fields; otherwise
// what's wrong with them.  A missing body or "fields" asks for every field.
[[nodiscard]] inline std::string read_alert_api_fields(const nlohmann::json& in_json, alert_api_fields& out_fields) {
    out_fields.clear();

    if (in_json.is_null())
        return {};

    if (!in_json.is_object())
        return "expected a JSON object";

    const auto f = in_json.find("fields");
    if (f == in_json.end())
        return {};

    if (!f->is_array())
        return "'fields' must be an array of field names or [field, rename] pairs";

    alert_api_fields fields;

    // Other entries are skipped, as before: the legacy UI sends a column object for a hidden
    // column with a renamed field
    for (const auto& i : *f) {
        if (i.is_string()) {
            fields.emplace_back(i.get<std::string>(), std::string{});
        } else if (i.is_array()) {
            if (i.size() != 2 || !i[0].is_string() || !i[1].is_string())
                return "'fields' must be an array of field names or [field, rename] pairs";
            fields.emplace_back(i[0].get<std::string>(), i[1].get<std::string>());
        }
    }

    out_fields = std::move(fields);
    return {};
}

#endif
