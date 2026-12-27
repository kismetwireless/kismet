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

#ifndef __KIS_NET_HTTPD_READ_ERROR_H__
#define __KIS_NET_HTTPD_READ_ERROR_H__

#include "config.h"

#include <stdint.h>

#include <boost/beast/http/error.hpp>
#include <boost/system/error_code.hpp>

// What the web server answers when reading a request fails
enum class read_error_reply : uint8_t {
    // No reply: a timeout, the client closing early, a TLS error, or a server-side failure
    close,
    // 400: the client sent something the HTTP parser can't read
    bad_request,
    // 431
    header_too_large,
    // 413
    body_too_large,
};

// An allowlist of beast's request parse errors, so any other error, or one beast adds later,
// closes quietly
inline read_error_reply read_error_reply_for(const boost::system::error_code& ec) {
    using boost::beast::http::error;

    if (!ec || ec.category() != boost::beast::http::make_error_code(error::bad_method).category())
        return read_error_reply::close;

    // Every enumerator is listed, so -Wswitch names any new one
    switch (static_cast<error>(ec.value())) {
        case error::bad_line_ending:
        case error::bad_method:
        case error::bad_target:
        case error::bad_version:
        case error::bad_field:
        case error::bad_value:
        case error::bad_content_length:
        case error::bad_transfer_encoding:
        case error::bad_chunk:
        case error::bad_chunk_extension:
        case error::bad_obs_fold:
        case error::multiple_content_length:
            return read_error_reply::bad_request;

        case error::header_limit:
        case error::header_field_name_too_large:
        case error::header_field_value_too_large:
            return read_error_reply::header_too_large;

        case error::body_limit:
            return read_error_reply::body_too_large;

        // Out of memory and full buffers are the server's, the rest aren't parse errors of a
        // request
        case error::end_of_stream:
        case error::partial_message:
        case error::need_more:
        case error::unexpected_body:
        case error::need_buffer:
        case error::end_of_chunk:
        case error::buffer_overflow:
        case error::bad_alloc:
        case error::bad_status:
        case error::bad_reason:
        case error::stale_parser:
        case error::short_read:
            return read_error_reply::close;
    }

    return read_error_reply::close;
}

#endif
