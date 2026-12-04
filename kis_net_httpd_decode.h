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
#include <string>
#include <string_view>

namespace kis_httpd_decode {
    // path with each run of slashes made one, so double slashes don't break route matching
    std::string collapse_slashes(std::string_view path);

    // Whether a Content-Type header is media_type, ignoring case, whitespace and parameters
    bool is_media_type(std::string_view content_type, std::string_view media_type);
}

#endif
