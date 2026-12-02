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

#include <stdexcept>

#include "util.h"
#include "dot11_ie.h"

void dot11_ie::parse(std::shared_ptr<kaitai::kstream> p_io) {
    parse(*p_io);
}

void dot11_ie::parse(kaitai::kstream& p_io) {
    try {
        while (!p_io.is_eof()) {
            auto& tag = m_tags.emplace_back();
            tag.parse(p_io);

            m_tags_map[tag.tag_num()] = &tag;
        }
    } catch (...) {
        reset();
        throw;
    }
}

void dot11_ie::parse(const std::string& data) {
    parse_bytes(data);
}

void dot11_ie::parse_bytes(std::string_view data) {
    while (data.size() >= 2) {
        const auto len = static_cast<uint8_t>(data[1]);
        if (len > data.size() - 2)
            break;

        auto& tag = m_tags.emplace_back();
        tag.m_tag_num = static_cast<uint8_t>(data[0]);
        tag.m_tag_len = len;
        tag.m_tag_data.assign(data.data() + 2, len);
        m_tags_map[tag.tag_num()] = &tag;
        data.remove_prefix(2 + len);
    }

    if (!data.empty()) {
        reset();
        throw std::runtime_error("truncated IE tag list");
    }
}

void dot11_ie::dot11_ie_tag::parse(std::shared_ptr<kaitai::kstream> p_io) {
    m_tag_num = p_io->read_u1();
    m_tag_len = p_io->read_u1();
    m_tag_data = p_io->read_bytes(tag_len());
}

void dot11_ie::dot11_ie_tag::parse(kaitai::kstream& p_io) {
    m_tag_num = p_io.read_u1();
    m_tag_len = p_io.read_u1();
    m_tag_data = p_io.read_bytes(tag_len());
}

