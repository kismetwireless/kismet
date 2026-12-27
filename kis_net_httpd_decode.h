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

#ifndef __KIS_NET_HTTPD_DECODE_H__
#define __KIS_NET_HTTPD_DECODE_H__

#include "config.h"

#include <stddef.h>
#include <stdint.h>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>

// Decoding of request URIs, query and form variables, cookies, content types and the site a
// request came from, apart from the web server so it can be tested alone.  Both maps are
// filled before the login is checked, so each holds a bounded number of entries.
namespace kis_httpd_decode {
    using var_map_t = std::unordered_map<std::string, std::string>;

    // Query and form variables together; Kismet's own forms send a few
    constexpr size_t max_variables = 256;
    // Browsers send every cookie for the host, whatever the port; Chrome keeps up to 180
    constexpr size_t max_cookies = 180;

    // Percent-decodes in; query maps '+' to space
    std::string uri(std::string_view in, bool query);

    // Adds the name=value pairs of raw (split on '&', then each decoded) to var_map.  False,
    // with var_map holding at most max_entries, when raw would add more names than that.
    [[nodiscard]] bool variables(std::string_view raw, var_map_t& var_map, bool query,
            size_t max_entries = max_variables);

    // Adds the cookies of a Cookie header to cookie_map, with the same limit as variables
    [[nodiscard]] bool cookies(std::string_view raw, var_map_t& cookie_map,
            size_t max_entries = max_cookies);

    // path with each run of slashes made one, so double slashes don't break route matching
    std::string collapse_slashes(std::string_view path);

    struct basic_credentials {
        std::string user;
        std::string password;
    };

    // The user and password of an Authorization header value: the scheme before the first
    // space is exactly "Basic" and the rest base64 decodes to user:password, split at the first
    // ':'.  nullopt otherwise (another scheme, no colon).
    std::optional<basic_credentials> basic_auth(std::string_view authorization);

    // Whether a Content-Type header is media_type, ignoring case, whitespace and parameters
    bool is_media_type(std::string_view content_type, std::string_view media_type);

    // Where a browser says a request came from
    enum class request_site : uint8_t {
        // No Sec-Fetch-Site or Origin: not a browser, or a browser's own navigation
        unknown,
        same_origin,
        // Another origin: another host, port or scheme, an opaque ("null") origin, or a
        // header that doesn't parse
        foreign,
    };

    // A request's site from its Sec-Fetch-Site and Origin headers (nullopt when absent), the
    // scheme the server was reached with ("http" or "https") and its Host header.  Sec-Fetch-Site
    // wins when present, since a reverse proxy may change the Host and scheme the server sees;
    // same-site counts as foreign, since it includes other ports on the same host.
    request_site classify_site(std::optional<std::string_view> sec_fetch_site,
            std::optional<std::string_view> origin, std::string_view scheme, std::string_view host);

    // Whether two serialized origins (scheme://host[:port]) are the same, ignoring case, default
    // ports and one trailing slash; false when either doesn't parse
    bool same_origin(std::string_view a, std::string_view b);

    // Whether a websocket handshake's Origin and Host are the ones a libwebsockets 4.3 remote
    // capture helper sends over TLS: a Host with no port, and an Origin of exactly http:// and
    // that Host, which classify_site calls foreign on a TLS server.  Over plain HTTP, or with
    // https://, such a helper is already the same origin.
    bool helper_websocket_origin(std::string_view origin, std::string_view host);
}

#endif
