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

#include "kis_net_httpd_decode.h"

namespace {
    constexpr bool is_ows(char c) {
        return c == ' ' || c == '\t';
    }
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
