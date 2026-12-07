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

// The body of a POST to /alerts/definitions/define_alert, read without changing it: every field
// is looked up with find() and type-checked.  No Kismet state, so the tests build it with
// alert_config.cc, config_definition.cc and util.cc.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>

#include "alert_config.h"
#include "json_number.h"
#include "nlohmann/json.hpp"

// A description goes out with every alert of its kind
inline constexpr size_t max_alert_description_len = 1024;

// Above every kis_alert_severity; int_to_alert_severity takes only the defined levels
inline constexpr uint64_t max_alert_api_severity = 255;

struct alert_api_definition {
    // As given (alert_name_valid); the tracker keeps it uppercased
    std::string name;
    // The same rule as the name
    std::string alertclass;
    // Up to max_alert_description_len bytes, no control characters
    std::string description;
    unsigned int severity = 0;
    alert_rate limit;
    alert_rate burst;
    // Empty or "any" for every phy
    std::string phyname;
};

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
    if (description->size() > max_alert_description_len)
        return "'description' must be at most " + std::to_string(max_alert_description_len) + " bytes";
    if (std::any_of(description->begin(), description->end(),
                [](char c) { return static_cast<unsigned char>(c) < 0x20 || c == 0x7f; }))
        return "'description' must not hold control characters";

    const auto sev_f = in_json.find("severity");
    if (sev_f == in_json.end())
        return "missing 'severity'";
    const auto severity = json_number::unsigned_integer(*sev_f, max_alert_api_severity);
    if (!severity)
        return "'severity' must be a whole number from 0 to " + std::to_string(max_alert_api_severity);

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
    const auto phy_f = in_json.find("phyname");
    if (phy_f != in_json.end()) {
        if (!phy_f->is_string())
            return "non-string 'phyname'";
        phyname = phy_f->get<std::string>();
    }

    out_def.name = *name;
    out_def.alertclass = *alertclass;
    out_def.description = *description;
    out_def.severity = static_cast<unsigned int>(*severity);
    out_def.limit = *limit;
    out_def.burst = *burst;
    out_def.phyname = std::move(phyname);

    return {};
}

#endif
