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

#ifndef __KIS_NET_WEB_ERRORS_H__
#define __KIS_NET_WEB_ERRORS_H__

#include "config.h"

#include <stdexcept>
#include <string>

#include "fmt.h"
#include "nlohmann/json.hpp"

// Errors an endpoint throws for the web server to answer; kept apart from the server so
// request parsers can be tested without it

// A request an endpoint refuses (a field missing or of the wrong type): a 400 with this text,
// which names the problem and never echoes the request
struct kis_net_web_request_error : public std::runtime_error {
    using std::runtime_error::runtime_error;
};

// A well-formed key, id or name in a request that matches nothing: a 404 with this text,
// which never echoes the request
struct kis_net_web_not_found_error : public std::runtime_error {
    using std::runtime_error::runtime_error;
};

// A request that conflicts with the current state (already running, already paused, already
// exists): a 409 with this text, which never echoes the request
struct kis_net_web_conflict_error : public std::runtime_error {
    using std::runtime_error::runtime_error;
};

// The string field in_key of a request's JSON; a kis_net_web_request_error when the JSON isn't
// an object, or the field is missing or not a string
inline std::string kis_net_web_request_string(const nlohmann::json& in_json, const std::string& in_key) {
    const auto f = in_json.find(in_key);

    if (f == in_json.end() || !f->is_string())
        throw kis_net_web_request_error(fmt::format("'{}' must be a string", in_key));

    return f->get<std::string>();
}

#endif
