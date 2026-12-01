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

#include "util.h"

#include "dot11_ie_221_vendor.h"

void dot11_ie_221_vendor::parse(std::shared_ptr<kaitai::kstream> p_io) {
    m_vendor_oui = p_io->read_bytes(3);
    m_vendor_tag = p_io->read_bytes_full();

    m_vendor_oui_type = m_vendor_tag.empty() ? 0 : static_cast<uint8_t>(m_vendor_tag[0]);
}

void dot11_ie_221_vendor::parse(const std::string& data) {
	membuf d_membuf(data.data(), data.data() + data.length());
	std::istream is(&d_membuf);
	kaitai::kstream p_io(&is);

    m_vendor_oui = p_io.read_bytes(3);
    m_vendor_tag = p_io.read_bytes_full();

    m_vendor_oui_type = m_vendor_tag.empty() ? 0 : static_cast<uint8_t>(m_vendor_tag[0]);

}
