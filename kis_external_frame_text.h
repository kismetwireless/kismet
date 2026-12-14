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

#ifndef __KIS_EXTERNAL_FRAME_TEXT_H__
#define __KIS_EXTERNAL_FRAME_TEXT_H__

#include "config.h"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

// The text field of a v3 MESSAGE, ERROR or SHUTDOWN, shared by the server and
// kismet_list_sources; pure, links only mpack and util

// The field as sent, pointing into content.  nullopt when content isn't a msgpack map or the
// field isn't a string; an absent field is an empty view.
std::optional<std::string_view> kis_external_frame_text(std::string_view content, uint64_t field);

// The text of a v3 ERROR, cleaned with clean_capture_text: cut to capture_text_max_len (1024)
// bytes, then control, bidi and invalid UTF-8 escaped, so it grows by up to 6 bytes per input
// byte (a control byte becomes \u00XX): 6147 bytes at most.  Empty when the field is absent
// (cf_send_error with no message), nullopt when the frame can't be read.
std::optional<std::string> kis_external_error_text_v3(std::string_view content);

#endif
