/* The alerts.rate readers as master had them before alert_config (alertracker.cc at 77b22539b),
 * with the messages left out, for the old-vs-new tests: parse_alert_str, parse_rate_unit and the
 * first-wins loop of parse_alert_config.
 */

#ifndef __TEST_ALERT_CONFIG_RATE_ORACLE_H__
#define __TEST_ALERT_CONFIG_RATE_ORACLE_H__

#include <cstdio>
#include <map>
#include <string>
#include <vector>

#include "alert_config.h"
#include "util.h"

namespace rate_oracle {

inline int parse_rate_unit(std::string in_ru, alert_time_unit *ret_unit, int *ret_rate) {
    std::vector<std::string> units = str_tokenize(in_ru, "/");

    if (units.empty() || units.size() > 2)
        return -1;

    if (units.size() == 1) {
        (*ret_unit) = sat_minute;
    } else {
        if (units[1] == "sec" || units[1] == "second") {
            (*ret_unit) = sat_second;
        } else if (units[1] == "min" || units[1] == "minute") {
            (*ret_unit) = sat_minute;
        } else if (units[1] == "hr" || units[1] == "hour") {
            (*ret_unit) = sat_hour;
        } else if (units[1] == "day") {
            (*ret_unit) = sat_day;
        } else {
            return -1;
        }
    }

    if (sscanf(units[0].c_str(), "%d", ret_rate) != 1 || *ret_rate < 0)
        return -1;

    return 1;
}

inline int parse_alert_str(std::string alert_str, std::string *ret_name,
        alert_time_unit *ret_limit_unit, int *ret_limit_rate,
        alert_time_unit *ret_limit_burst, int *ret_burst_rate) {
    std::vector<std::string> tokens = str_tokenize(alert_str, ",");

    if (tokens.size() != 3)
        return -1;

    (*ret_name) = str_upper(tokens[0]);

    if (parse_rate_unit(str_lower(tokens[1]), ret_limit_unit, ret_limit_rate) != 1 ||
        parse_rate_unit(str_lower(tokens[2]), ret_limit_burst, ret_burst_rate) != 1)
        return -1;

    return 1;
}

// One rate line through the old reader; false when it was fatal
inline bool parse_line(const std::string& in_line, alert_rate_line& out) {
    return parse_alert_str(in_line, &out.name, &out.limit.unit, &out.limit.count,
            &out.burst.unit, &out.burst.count) == 1;
}

// The old parse_alert_config over fetch_opt_vec("alerts.rate"): the first rate of a name wins;
// false when a line was fatal
inline bool read_rates(const std::vector<std::string>& in_lines, std::map<std::string, alert_rate_line>& out) {
    for (const auto& l : in_lines) {
        alert_rate_line r;

        if (!parse_line(l, r))
            return false;

        out.emplace(r.name, r);
    }

    return true;
}

}

#endif
