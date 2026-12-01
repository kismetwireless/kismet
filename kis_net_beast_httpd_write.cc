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

#include "kis_net_beast_httpd.h"

boost::beast::error_code kis_net_beast_httpd_connection::write_string_response(string_response_t& res) {
    return write_timeout(res);
}

boost::beast::error_code kis_net_beast_httpd_connection::write_chunked(chunked_serializer_t& sr) {
    return write_timeout(sr);
}

boost::beast::error_code kis_net_beast_httpd_connection::write_chunked_header(chunked_serializer_t& sr) {
    return write_header_timeout(sr);
}
