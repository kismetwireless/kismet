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

#ifndef __KIS_EXTERNAL_TEXT_H__
#define __KIS_EXTERNAL_TEXT_H__

#include "config.h"

#include <cstddef>
#include <string>
#include <string_view>

#include "util.h"

// The rules for text a capture tool or remote peer sends, shared by the server
// (kis_external_interface) and the tools that speak the capture protocol without it
namespace kis_external_text {
    // Text from a capture tool or remote peer is cut and cleaned before it reaches logs,
    // messages or tracked fields; the C helpers build theirs in STATUS_MAX (1024) buffers
    constexpr size_t capture_text_max_len = 1024;

    inline std::string clean_capture_text(std::string_view in_text) {
        return munge_to_display(in_text, capture_text_max_len);
    }

    inline std::string clean_capture_text(const char *in_text, size_t in_len) {
        if (in_text == nullptr)
            return "";
        return clean_capture_text(std::string_view(in_text, in_len));
    }

    // Interface names, flags and channels go back to the capture tool and are matched
    // against other sources, so they are used as sent or refused, never escaped
    inline bool capture_id_ok(std::string_view in_id, size_t in_max_len) {
        return in_id.length() <= in_max_len && is_printable_utf8(in_id);
    }

    inline bool capture_id_ok(const char *in_id, size_t in_len, size_t in_max_len) {
        if (in_id == nullptr)
            return in_len == 0;
        return capture_id_ok(std::string_view(in_id, in_len), in_max_len);
    }
}

#endif
