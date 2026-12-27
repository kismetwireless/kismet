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

#include "base64.h"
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

    // ASCII only, whatever the locale
    constexpr char ascii_lower(char c) {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
    }

    constexpr bool is_alpha(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
    }

    constexpr bool is_digit(char c) {
        return c >= '0' && c <= '9';
    }

    constexpr bool is_hex(char c) {
        return is_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }

    // Registered names and IPv4 addresses; IPv6 literals are bracketed
    constexpr bool is_host_char(char c) {
        return is_alpha(c) || is_digit(c) || c == '-' || c == '.' || c == '_' || c == '~' || c == '%';
    }

    constexpr bool is_scheme_char(char c) {
        return is_alpha(c) || is_digit(c) || c == '+' || c == '-' || c == '.';
    }

    std::string lower(std::string_view s) {
        std::string ret(s);

        for (auto& c : ret)
            c = ascii_lower(c);

        return ret;
    }

    bool iequals(std::string_view a, std::string_view b) {
        if (a.length() != b.length())
            return false;

        for (size_t i = 0; i < a.length(); i++) {
            if (ascii_lower(a[i]) != ascii_lower(b[i]))
                return false;
        }

        return true;
    }

    constexpr uint32_t default_port(std::string_view scheme) {
        if (scheme == "http" || scheme == "ws")
            return 80;
        if (scheme == "https" || scheme == "wss")
            return 443;
        return 0;
    }

    struct host_port {
        std::string host;
        uint32_t port = 0;
    };

    // host[:port] as in a Host header or an origin, the host lowercased and the port filled in
    // from default_port; nullopt for anything else, such as a path, user info or an empty port
    std::optional<host_port> parse_authority(std::string_view auth, uint32_t default_port) {
        constexpr size_t max_port_digits = 5;
        constexpr uint32_t max_port = 65535;

        std::string_view host;
        std::string_view port;
        bool has_port = false;

        if (!auth.empty() && auth.front() == '[') {
            auto close = auth.find(']');
            if (close == std::string_view::npos || close < 2)
                return std::nullopt;

            for (auto c : auth.substr(1, close - 1)) {
                if (!is_hex(c) && c != ':' && c != '.')
                    return std::nullopt;
            }

            host = auth.substr(0, close + 1);
            auto rest = auth.substr(close + 1);

            if (!rest.empty()) {
                if (rest.front() != ':')
                    return std::nullopt;
                port = rest.substr(1);
                has_port = true;
            }
        } else {
            auto colon = auth.find(':');
            host = auth.substr(0, colon);

            if (colon != std::string_view::npos) {
                port = auth.substr(colon + 1);
                has_port = true;
            }

            if (host.empty())
                return std::nullopt;

            for (auto c : host) {
                if (!is_host_char(c))
                    return std::nullopt;
            }
        }

        uint32_t port_n = default_port;

        if (has_port) {
            if (port.empty() || port.length() > max_port_digits)
                return std::nullopt;

            port_n = 0;
            for (auto c : port) {
                if (!is_digit(c))
                    return std::nullopt;
                port_n = port_n * 10 + static_cast<uint32_t>(c - '0');
            }

            if (port_n == 0 || port_n > max_port)
                return std::nullopt;
        }

        return host_port{lower(host), port_n};
    }

    struct origin_parts {
        std::string scheme;
        host_port authority;
    };

    // scheme://host[:port], as browsers send it; "null" and anything with a path don't parse
    std::optional<origin_parts> parse_origin(std::string_view origin) {
        auto sep = origin.find("://");
        if (sep == std::string_view::npos || sep == 0 || !is_alpha(origin.front()))
            return std::nullopt;

        auto scheme = origin.substr(0, sep);
        for (auto c : scheme) {
            if (!is_scheme_char(c))
                return std::nullopt;
        }

        auto scheme_l = lower(scheme);
        auto authority = parse_authority(origin.substr(sep + 3), default_port(scheme_l));
        if (!authority.has_value())
            return std::nullopt;

        return origin_parts{std::move(scheme_l), std::move(*authority)};
    }

    bool same_parts(const origin_parts& a, const origin_parts& b) {
        return a.scheme == b.scheme && a.authority.host == b.authority.host &&
            a.authority.port == b.authority.port;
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

std::optional<kis_httpd_decode::basic_credentials> kis_httpd_decode::basic_auth(std::string_view authorization) {
    const auto sp = authorization.find(' ');

    if (sp == std::string_view::npos || authorization.substr(0, sp) != "Basic")
        return std::nullopt;

    const auto decoded = base64::decode(authorization.substr(sp + 1));

    const auto cp = decoded.find(':');
    if (cp == std::string::npos)
        return std::nullopt;

    return basic_credentials{decoded.substr(0, cp), decoded.substr(cp + 1)};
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

kis_httpd_decode::request_site kis_httpd_decode::classify_site(std::optional<std::string_view> sec_fetch_site,
        std::optional<std::string_view> origin, std::string_view scheme, std::string_view host) {
    // Browsers send it on every request; any value but these two is another site
    if (sec_fetch_site.has_value()) {
        if (iequals(*sec_fetch_site, "same-origin") || iequals(*sec_fetch_site, "none"))
            return request_site::same_origin;
        return request_site::foreign;
    }

    if (!origin.has_value())
        return request_site::unknown;

    auto o = parse_origin(*origin);
    if (!o.has_value())
        return request_site::foreign;

    auto own_scheme = lower(scheme);
    auto own_authority = parse_authority(host, default_port(own_scheme));
    if (!own_authority.has_value())
        return request_site::foreign;

    if (same_parts(*o, origin_parts{std::move(own_scheme), std::move(*own_authority)}))
        return request_site::same_origin;

    return request_site::foreign;
}

bool kis_httpd_decode::same_origin(std::string_view a, std::string_view b) {
    if (!a.empty() && a.back() == '/')
        a.remove_suffix(1);
    if (!b.empty() && b.back() == '/')
        b.remove_suffix(1);

    auto pa = parse_origin(a);
    auto pb = parse_origin(b);

    return pa.has_value() && pb.has_value() && same_parts(*pa, *pb);
}

bool kis_httpd_decode::helper_websocket_origin(std::string_view origin, std::string_view host) {
    constexpr std::string_view http_prefix = "http://";

    // Any port, including the default one, means a browser or another client
    constexpr uint32_t no_port = 0;
    auto authority = parse_authority(host, no_port);
    if (!authority.has_value() || authority->port != no_port)
        return false;

    if (!origin.starts_with(http_prefix))
        return false;

    origin.remove_prefix(http_prefix.size());

    return origin == host;
}
