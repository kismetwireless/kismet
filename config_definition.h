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

#ifndef __CONFIG_DEFINITION_H__
#define __CONFIG_DEFINITION_H__

// A definition written header:key=value,... (a data source, a GPS), split the way every
// reader of one splits it: the header is everything before the first ':', and the rest goes
// through string_to_opts.  line() gives back what the code that opens it reads.
// No Kismet state, so the tests and fuzzers build it alone (with util.cc).

#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "util.h"

class config_definition {
public:
    enum class origin : uint8_t { line, group };

    // Never fails, and keeps the line byte for byte.  in_file and in_file_line say where it
    // was defined; empty for -c and the REST API.
    static config_definition from_line(std::string in_line, std::string in_file = "",
            int in_file_line = 0);

    const std::string& header() const { return header_text; }

    // A ':' was present
    bool has_options() const { return options_present; }

    // Everything after the first ':', as written
    const std::string& options_text() const { return options_raw; }

    // In the order written, with duplicates and the quoted flag kept
    const std::vector<opt_pair>& elements() const { return option_elements; }

    // The definition to hand to the code that opens it
    const std::string& line() const { return line_text; }

    // The three ways readers look options up: the first match with the key as given
    // (fetch_opt), every match of the lowercased key against the names as written
    // (fetch_opt_vec), and a map of lowercased names where the last duplicate wins (the
    // datasource and the GPS)
    std::string first(const std::string& in_key, const std::string& in_dfl = "") const;
    std::vector<std::string> all(const std::string& in_key) const;
    std::map<std::string, std::string> last_wins_map() const;

    origin get_origin() const { return def_origin; }

    // The group label as written; empty for a one-line definition
    const std::string& label() const { return group_label; }

    const std::string& file() const { return source_file; }
    int file_line() const { return source_line; }

private:
    config_definition() = default;

    std::string line_text;
    std::string header_text;
    std::string options_raw;
    bool options_present = false;
    std::vector<opt_pair> option_elements;

    origin def_origin = origin::line;
    std::string group_label;
    std::string source_file;
    int source_line = 0;
};

#endif
