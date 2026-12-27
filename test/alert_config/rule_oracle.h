/* The alerts.apspoof.rule and alerts.ssidcanary.rule readers as master had them before
 * alert_config read them (the kis_80211_phy constructor, phy_80211.cc at 402b58a23), without the
 * tracker and with the messages left out, for the old-vs-new tests.  set_regex's compile is
 * regex_string_compare's, which throws the same way, plus the regex limits set_regex compiles
 * under since T-588.
 */

#ifndef __TEST_ALERT_CONFIG_RULE_ORACLE_H__
#define __TEST_ALERT_CONFIG_RULE_ORACLE_H__

#include <stdexcept>
#include <string>
#include <vector>

#include "macaddr.h"
#include "regex_filter.h"
#include "util.h"

namespace rule_oracle {

struct rule {
    std::string name;
    std::string ssid;
    std::vector<mac_addr> macs;
};

// Every APSPOOF rule kept, in order; duplicate names all kept
inline std::vector<rule> read_apspoof(const std::vector<std::string>& in_lines) {
    std::vector<rule> ret;

    for (const auto& l : in_lines) {
        size_t cpos = l.find(':');

        if (cpos == std::string::npos)
            continue;

        std::string name = l.substr(0, cpos);

        std::vector<opt_pair> optvec;
        string_to_opts(l.substr(cpos + 1, l.length()), ",", &optvec);

        std::string ssid = fetch_opt("ssid", &optvec);

        if (ssid.length() == 0)
            continue;

        std::vector<mac_addr> macvec;
        for (const auto& m : str_tokenize(fetch_opt("validmacs", &optvec), ",", true)) {
            mac_addr ma(m);

            if (ma.state.error) {
                macvec.clear();
                break;
            }

            macvec.push_back(ma);
        }

        if (macvec.size() == 0)
            continue;

        try {
            regex_string_compare(ssid, "");
        } catch (const std::runtime_error&) {
            continue;
        }

        if (!kis_regex::pattern_valid(ssid))
            continue;

        ret.push_back({name, ssid, macvec});
    }

    return ret;
}

// The canary map: the first rule of each exact name is kept (the map insert doesn't replace),
// listed in the order inserted; the regex is never checked
inline std::vector<rule> read_canary(const std::vector<std::string>& in_lines) {
    std::vector<rule> ret;

    for (const auto& l : in_lines) {
        size_t cpos = l.find(':');

        if (cpos == std::string::npos)
            continue;

        std::string name = l.substr(0, cpos);

        std::vector<opt_pair> optvec;
        string_to_opts(l.substr(cpos + 1, l.length()), ",", &optvec);

        std::string ssid = fetch_opt("ssid", &optvec);

        if (ssid.length() == 0)
            continue;

        bool have = false;

        for (const auto& r : ret)
            have = have || r.name == name;

        if (!have)
            ret.push_back({name, ssid, {}});
    }

    return ret;
}

}

#endif
