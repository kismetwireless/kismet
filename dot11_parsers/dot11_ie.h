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

#ifndef __DOT11_IE_H__
#define __DOT11_IE_H__

/* Parse a dot11 ie stream into individual objects.
 *
 * This uses the kaitai stream buffer from the kaitai runtime as it is a 
 * solid implementation of buffer-bounded operations and data extraction.
 *
 * Much of this is modeled on how kaitai generates parsers.
 *
 */

#include <string>
#include <string_view>
#include <memory>
#include <list>
#include <unordered_map>
#include <kaitai/kaitaistream.h>
#include "multi_constexpr.h"

class dot11_ie {
public:
    class dot11_ie_tag;

    dot11_ie() { }
    ~dot11_ie() { }

    // A truncated or malformed tag list throws and leaves no tags, so a partial list is never
    // mistaken for the frame's tags
    void parse(std::shared_ptr<kaitai::kstream> p_io);
    void parse(kaitai::kstream& p_io);
    void parse(const std::string& data);
    void parse_bytes(std::string_view data);

    const std::list<dot11_ie_tag>& tags() const {
        return m_tags;
    }

    const std::unordered_map<uint8_t, dot11_ie_tag*>& tags_map() const {
        return m_tags_map;
    }

    void reset() {
        m_tags.clear();
        m_tags_map.clear();
    }

    const size_t size() const {
        return m_tags_map.size();
    }

protected:
    std::list<dot11_ie_tag> m_tags;
    std::unordered_map<uint8_t, dot11_ie_tag *> m_tags_map;

public:
    class dot11_ie_tag {
        friend class dot11_ie;

    public:
        dot11_ie_tag() { }

        dot11_ie_tag(dot11_ie_tag& a) :
            m_tag_num{a.m_tag_num},
            m_tag_len{a.m_tag_len},
            m_tag_data{a.m_tag_data} { }

        ~dot11_ie_tag() { }

        void parse(std::shared_ptr<kaitai::kstream> p_io);
        void parse(kaitai::kstream& p_io);

        constexpr17 uint8_t tag_num() const {
            return m_tag_num;
        }

        constexpr17 uint8_t tag_len() const {
            return m_tag_len;
        }

        const std::string& tag_data() const {
            return m_tag_data;
        }

        void reset() {
            m_tag_num = 0;
            m_tag_len = 0;
            m_tag_data = "";
        }

    protected:
        uint8_t m_tag_num = 0;
        uint8_t m_tag_len = 0;
        std::string m_tag_data;
    };

};


#endif

