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

#ifndef __DATASOURCE_CHANNELS_H__
#define __DATASOURCE_CHANNELS_H__

#include "config.h"

#include <cerrno>
#include <cmath>
#include <cstdlib>
#include <string>
#include <vector>

#include "util.h"

// Channel strings in source definitions, shared by the datasource and the per-type defaults
// that count them; no Kismet state, so the unit tests build them with util.cc alone.
namespace datasource_channels {
    // A channels=, add_channels= or block_channels= option, split on commas with surrounding
    // spaces and tabs removed; empty entries are dropped
    inline std::vector<std::string> definition_channel_list(const std::string& in_list) {
        std::vector<std::string> ret;

        for (const auto& c : str_tokenize(in_list, ",")) {
            const auto b = c.find_first_not_of(" \t");

            if (b == std::string::npos)
                continue;

            ret.push_back(c.substr(b, c.find_last_not_of(" \t") - b + 1));
        }

        return ret;
    }

    // A channel named as a frequency, such as 433.92MHz, 1090MHz or 915000kHz, in kHz; a bare
    // number is kHz.  0 if it isn't one.
    inline double channel_frequency_khz(const std::string& in_channel) {
        const char *start = in_channel.c_str();
        char *end = nullptr;

        errno = 0;
        double v = strtod(start, &end);

        if (end == start || errno != 0 || !std::isfinite(v) || v <= 0)
            return 0;

        std::string unit(end);

        if (unit.empty() || iequals(unit, "khz"))
            return v;
        if (iequals(unit, "mhz"))
            return v * 1000;
        if (iequals(unit, "ghz"))
            return v * 1000 * 1000;
        if (iequals(unit, "hz"))
            return v / 1000;

        return 0;
    }
}

#endif
