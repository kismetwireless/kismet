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
#include <set>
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

    // Merging a source's channel lists: two channels are the same when their keys are equal.
    // The usual key is the text in ASCII lower case, strcasecmp's equality; a source type
    // that can write one channel several ways keys by what it means (rtl433: the frequency).
    inline std::string channel_text_key(const std::string& in_channel) {
        std::string k(in_channel);

        for (auto& c : k) {
            if (c >= 'A' && c <= 'Z')
                c = static_cast<char>(c - 'A' + 'a');
        }

        return k;
    }

    // Appends, in order, each source entry whose key isn't in the destination yet, nor
    // earlier in the source (string_vector_merge by key, without its n^2 compares)
    template <class S, class D, class K>
    void merge_channels(const S& in_source, D& in_dest, const K& in_key) {
        std::set<std::string> have;

        for (const auto& d : in_dest)
            have.insert(in_key(d));

        for (const auto& s : in_source) {
            if (have.insert(in_key(s)).second)
                in_dest.push_back(s);
        }
    }

    // Removes every destination entry whose key is one of the filter's, keeping the order
    template <class D, class F, class K>
    void filter_channels(D& in_dest, const F& in_filter, const K& in_key) {
        if (in_filter.size() == 0)
            return;

        std::set<std::string> drop;
        for (const auto& f : in_filter)
            drop.insert(in_key(f));

        std::vector<std::string> keep;
        for (const auto& d : in_dest) {
            if (drop.count(in_key(d)) == 0)
                keep.push_back(d);
        }

        if (keep.size() == in_dest.size())
            return;

        in_dest.clear();
        for (auto& k : keep)
            in_dest.push_back(std::move(k));
    }
}

#endif
