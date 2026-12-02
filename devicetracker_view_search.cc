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

#include <algorithm>

#include "devicetracker_view_search.h"

bool parse_search_fields(const nlohmann::json& j, std::vector<std::string>& out, std::string& err) {
    out.clear();

    if (!j.is_array()) {
        err = "search_fields must be a list of field names";
        return false;
    }

    if (j.size() > max_search_fields) {
        err = "search_fields takes at most " + std::to_string(max_search_fields) + " fields";
        return false;
    }

    std::vector<std::string> fields;

    for (const auto& f : j) {
        if (!f.is_string()) {
            err = "search_fields must be a list of field names";
            return false;
        }

        const auto& s = f.get_ref<const std::string&>();

        if (s.empty() || s.size() > max_search_field_len) {
            err = "search_fields names must be 1 to " + std::to_string(max_search_field_len) + " bytes";
            return false;
        }

        if (std::find(fields.begin(), fields.end(), s) == fields.end())
            fields.push_back(s);
    }

    out = std::move(fields);
    return true;
}
