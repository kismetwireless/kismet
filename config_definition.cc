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

#include <utility>

#include "config_definition.h"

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

    string_to_opts(d.options_raw, ",", &d.option_elements);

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
