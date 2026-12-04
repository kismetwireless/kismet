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

#include <cctype>
#include <utility>

#include "kis_net_httpd_decode.h"

namespace {
    // A repeated name replaces the earlier value, as it always has; only new names count
    bool add_entry(kis_httpd_decode::var_map_t& var_map, std::string name, std::string value,
            size_t max_entries) {
        auto k = var_map.find(name);

        if (k != var_map.end()) {
            k->second = std::move(value);
            return true;
        }

        if (var_map.size() >= max_entries)
            return false;

        var_map.emplace(std::move(name), std::move(value));
        return true;
    }

    constexpr bool is_ows(char c) {
        return c == ' ' || c == '\t';
    }
}

std::string kis_httpd_decode::uri(std::string_view in, bool query) {
    std::string ret;
    ret.reserve(in.length());

    std::string::size_type p = 0;

    while (p < in.length()) {
        if (in[p] == '%' && (p + 2) < in.length() &&
                std::isxdigit(static_cast<unsigned char>(in[p+1])) &&
                std::isxdigit(static_cast<unsigned char>(in[p+2]))) {
            char c1 = in[p+1] - (in[p+1] <= '9' ? '0' : (in[p+1] <= 'F' ? 'A' : 'a') - 10);
            char c2 = in[p+2] - (in[p+2] <= '9' ? '0' : (in[p+2] <= 'F' ? 'A' : 'a') - 10);
            ret += char(16 * c1 + c2);
            p += 3;
            continue;
        }

        // Plusses are spaces in queries but not URIs
        if (query && in[p] == '+') {
            ret += ' ';
            p++;
            continue;
        }

        ret += in[p++];
    }

    return ret;
}

// Split on the raw text and decode each name and value after, so an encoded & or = stays
// part of its value instead of starting another variable
bool kis_httpd_decode::variables(std::string_view raw, var_map_t& var_map, bool query,
        size_t max_entries) {
    std::string_view::size_type pos = 0;
    while (pos != std::string_view::npos) {
        auto next = raw.find('&', pos);

        std::string_view varline;

        if (next == std::string_view::npos) {
            varline = raw.substr(pos);
            pos = next;
        } else {
            varline = raw.substr(pos, next - pos);
            pos = next + 1;
        }

        auto eqpos = varline.find('=');

        bool added;

        if (eqpos == std::string_view::npos)
            added = add_entry(var_map, uri(varline, query), "", max_entries);
        else
            added = add_entry(var_map, uri(varline.substr(0, eqpos), query),
                    uri(varline.substr(eqpos + 1), query), max_entries);

        if (!added)
            return false;
    }

    return true;
}

// Like variables, split the raw header and decode each name and value after
bool kis_httpd_decode::cookies(std::string_view raw, var_map_t& cookie_map, size_t max_entries) {
    std::string_view::size_type pos = 0;
    while (pos != std::string_view::npos && pos < raw.length()) {
        if (raw[pos] == ' ') {
            pos++;
            continue;
        }

        auto eq = raw.find('=', pos);

        if (eq == std::string_view::npos)
            break;

        auto end = raw.find(';', eq);

        if (end == std::string_view::npos)
            end = raw.length();

        if (!add_entry(cookie_map, uri(raw.substr(pos, eq - pos), true),
                    uri(raw.substr(eq + 1, end - (eq + 1)), true), max_entries))
            return false;

        pos = end + 1;
    }

    return true;
}

std::string kis_httpd_decode::collapse_slashes(std::string_view path) {
    std::string ret;
    ret.reserve(path.length());

    for (size_t i = 0; i < path.length(); i++) {
        if (path[i] == '/' && i > 0 && path[i - 1] == '/')
            continue;

        ret += path[i];
    }

    return ret;
}

bool kis_httpd_decode::is_media_type(std::string_view content_type, std::string_view media_type) {
    auto type = content_type.substr(0, content_type.find(';'));

    while (!type.empty() && is_ows(type.front()))
        type.remove_prefix(1);
    while (!type.empty() && is_ows(type.back()))
        type.remove_suffix(1);

    if (type.size() != media_type.size())
        return false;

    for (size_t i = 0; i < type.size(); i++) {
        if (std::tolower(static_cast<unsigned char>(type[i])) !=
                std::tolower(static_cast<unsigned char>(media_type[i])))
            return false;
    }

    return true;
}
