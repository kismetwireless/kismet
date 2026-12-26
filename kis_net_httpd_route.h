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

#ifndef __KIS_NET_HTTPD_ROUTE_H__
#define __KIS_NET_HTTPD_ROUTE_H__

#include "config.h"

#include <array>
#include <stddef.h>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

// Web server route patterns, apart from the server so they can be tested alone.  A route is
// literal text with :name parameters; a parameter runs to the next '/' of the route and
// matches one or more characters other than '/'.  A route with extensions ends in '.' and
// one of them, or any [A-Za-z0-9]+ when the list is empty.  Any route may be followed by a
// '?' tail with no CR or LF.  Matching is one pass over the path with no recursion, as
// every request is matched before its login is checked.
namespace kis_httpd_route {
    // More than any built-in route has; a route with more is refused when it is compiled
    constexpr size_t max_params = 16;

    struct pattern {
        // The literal text before each parameter, then the text after the last one
        std::vector<std::string> literals{std::string{}};
        // Parameter names as written in the route, ":name"
        std::vector<std::string> keys;
        bool has_extension = false;
        std::vector<std::string> extensions;
    };

    struct match_result {
        // One per key, viewing the matched path
        std::array<std::string_view, max_params> values{};
        std::string_view extension;
        // The '?' tail, '?' included, or empty
        std::string_view query;
    };

    // Throws std::invalid_argument for a route with more than max_params parameters
    pattern compile(std::string_view route, bool has_extension,
            const std::vector<std::string>& extensions = {});

    // False when path doesn't match; out is only meaningful when it does
    [[nodiscard]] bool match(const pattern& p, std::string_view path, match_result& out);

    using param_map_t = std::unordered_map<std::string, std::string>;

    // Adds a match's keys, then FILETYPE (routes with extensions) and GETVARS, to params; a
    // key already there keeps its value
    void add_params(const pattern& p, const match_result& m, param_map_t& params);
}

#endif
