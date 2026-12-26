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

#include <stdexcept>

#include "kis_net_httpd_route.h"

namespace {
    constexpr bool ext_char(char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
    }

    // Where a '?' tail may start: after the last CR or LF in path
    size_t query_floor(std::string_view path) {
        const auto lf = path.find_last_of("\r\n");
        return lf == std::string_view::npos ? 0 : lf + 1;
    }

    struct suffix {
        const kis_httpd_route::pattern& p;
        std::string_view path;
        size_t floor;

        bool tail_at(size_t q, kis_httpd_route::match_result& out) const {
            if (q != path.size() && (path[q] != '?' || q < floor))
                return false;

            out.query = path.substr(q);
            return true;
        }

        // The extension, when the route has them, then the tail, from q to the end of path
        bool at(size_t q, kis_httpd_route::match_result& out) const {
            if (!p.has_extension)
                return tail_at(q, out);

            if (q >= path.size() || path[q] != '.')
                return false;

            q++;

            if (p.extensions.empty()) {
                auto e = q;
                while (e < path.size() && ext_char(path[e]))
                    e++;

                // A shorter run leaves an extension character where the tail must start
                if (e == q || !tail_at(e, out))
                    return false;

                out.extension = path.substr(q, e - q);
                return true;
            }

            // In list order, as the alternation was
            for (const auto& x : p.extensions) {
                if (path.compare(q, x.size(), x) == 0 && tail_at(q + x.size(), out)) {
                    out.extension = path.substr(q, x.size());
                    return true;
                }
            }

            return false;
        }
    };
}

kis_httpd_route::pattern kis_httpd_route::compile(std::string_view route, bool has_extension,
        const std::vector<std::string>& extensions) {
    pattern p;
    p.has_extension = has_extension;
    p.extensions = extensions;
    p.literals.clear();

    std::string lit;
    size_t i = 0;

    // A parameter is ':' and the rest of the route up to the next '/', so the text after
    // each one starts with '/' or ends the route
    while (i < route.size()) {
        if (route[i] != ':') {
            lit += route[i++];
            continue;
        }

        auto end = route.find('/', i);
        if (end == std::string_view::npos)
            end = route.size();

        p.literals.emplace_back(std::move(lit));
        lit.clear();
        p.keys.emplace_back(route.substr(i, end - i));
        i = end;
    }

    p.literals.emplace_back(std::move(lit));

    if (p.keys.size() > max_params)
        throw std::invalid_argument("route has too many parameters");

    return p;
}

bool kis_httpd_route::match(const pattern& p, std::string_view path, match_result& out) {
    out = match_result{};

    const auto& lits = p.literals;
    const auto n = p.keys.size();

    if (lits.size() != n + 1 || n > max_params)
        return false;

    if (path.compare(0, lits[0].size(), lits[0]) != 0)
        return false;

    size_t pos = lits[0].size();

    // A parameter followed by "/..." takes everything up to the next '/'; the regex this
    // replaced had no other way to match it
    for (size_t k = 0; k < n; k++) {
        const auto& next = lits[k + 1];

        if (next.empty()) {
            if (k + 1 != n)
                return false;
            break;
        }

        const auto slash = path.find('/', pos);
        if (slash == std::string_view::npos || slash == pos)
            return false;

        out.values[k] = path.substr(pos, slash - pos);
        pos = slash;

        if (path.compare(pos, next.size(), next) != 0)
            return false;

        pos += next.size();
    }

    const suffix rest{p, path, query_floor(path)};

    if (n == 0 || !lits[n].empty())
        return rest.at(pos, out);

    // A parameter that ends the route takes the shortest run of non-'/' characters that
    // the extension and tail can follow
    for (auto q = pos; q < path.size() && path[q] != '/'; ) {
        q++;

        if (rest.at(q, out)) {
            out.values[n - 1] = path.substr(pos, q - pos);
            return true;
        }
    }

    return false;
}

void kis_httpd_route::add_params(const pattern& p, const match_result& m, param_map_t& params) {
    for (size_t k = 0; k < p.keys.size() && k < max_params; k++)
        params.emplace(p.keys[k], std::string(m.values[k]));

    if (p.has_extension)
        params.emplace("FILETYPE", std::string(m.extension));

    params.emplace("GETVARS", std::string(m.query));
}
