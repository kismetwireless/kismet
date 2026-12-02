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

#ifndef __DOT11_WFA_P2P_IE_H__
#define __DOT11_WFA_P2P_IE_H__

/*
 * Handle the alternate IE tags found in a dot11 IE 221 WFA P2P frame, consisting of
 * 1 byte ID
 * 2 byte length 
 * N byte body
 */

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <memory>
#include <vector>
#include <kaitai/kaitaistream.h>
#include "multi_constexpr.h"

class dot11_wfa_p2p_ie {
public:
    class dot11_wfa_p2p_ie_tag;
    typedef std::vector<std::shared_ptr<dot11_wfa_p2p_ie_tag> > shared_ie_tag_vector;

    dot11_wfa_p2p_ie() { }
    ~dot11_wfa_p2p_ie() { }

    void parse(std::shared_ptr<kaitai::kstream> p_io);
	void parse(const std::string& data);

    std::shared_ptr<shared_ie_tag_vector> tags() const {
        return m_tags;
    }

    void reset() {
        if (m_tags != nullptr)
            m_tags->clear();
    }

    static constexpr size_t attr_header_len = 3;
    static constexpr uint8_t attr_notice_of_absence = 12;
    // NoA body: index and CTWindow/OppPS bytes, then 13-byte descriptors
    static constexpr size_t noa_fixed_len = 2;
    static constexpr size_t noa_descriptor_len = 13;
    // rtlwifi P2P_MAX_NOA_NUM; more descriptors overflowed its arrays (CVE-2019-17666)
    static constexpr size_t rtlwifi_max_noa_descriptors = 2;

    static constexpr uint8_t vendor_ie_tag = 221;
    static constexpr std::string_view p2p_oui_type{"\x50\x6f\x9a\x09", 4};

    // What rtlwifi takes for a P2P IE: a vendor IE of more than 4 bytes starting with the P2P OUI
    // and type; its attributes follow at body + 4
    static constexpr bool is_rtlwifi_p2p_ie(uint8_t tag, std::string_view body) {
        return tag == vendor_ie_tag && body.size() > p2p_oui_type.size() &&
            body.substr(0, p2p_oui_type.size()) == p2p_oui_type;
    }

    static constexpr size_t noa_descriptor_count(size_t attr_len) {
        return attr_len < noa_fixed_len ? 0 : (attr_len - noa_fixed_len) / noa_descriptor_len;
    }

    // Walks P2P attributes the way rtlwifi does (rtl_p2p_noa_ie): from the first attribute of
    // the P2P IE to the end of the tagged parameters, bounding each attribute by the low byte
    // of its length but skipping the full 16-bit length.  True if it meets an oversized NoA:
    // more descriptors than rtlwifi holds, whatever the remainder.
    static constexpr bool noa_exceeds_rtlwifi_max(std::string_view attrs) {
        size_t pos = 0;

        while (attrs.size() - pos >= attr_header_len) {
            const auto id = static_cast<uint8_t>(attrs[pos]);
            const auto len_low = static_cast<size_t>(static_cast<uint8_t>(attrs[pos + 1]));
            const size_t len = len_low | (static_cast<size_t>(static_cast<uint8_t>(attrs[pos + 2])) << 8);
            const size_t remaining = attrs.size() - pos - attr_header_len;

            if (len_low > remaining)
                return false;

            if (id == attr_notice_of_absence && noa_descriptor_count(len) > rtlwifi_max_noa_descriptors)
                return true;

            if (len > remaining)
                return false;

            pos += attr_header_len + len;
        }

        return false;
    }

    // True if the tagged parameters of a frame would overflow rtlwifi: the first P2P vendor IE,
    // found as rtlwifi finds it (stopping at the first IE that overruns), starts a NoA walk
    // that runs to the end of the tagged parameters.
    static constexpr bool rtlwifi_noa_overflow(std::string_view tagged) {
        size_t pos = 0;

        while (tagged.size() - pos >= 2) {
            const auto ie_len = static_cast<size_t>(static_cast<uint8_t>(tagged[pos + 1]));

            if (ie_len > tagged.size() - pos - 2)
                return false;

            if (is_rtlwifi_p2p_ie(static_cast<uint8_t>(tagged[pos]), tagged.substr(pos + 2, ie_len)))
                return noa_exceeds_rtlwifi_max(tagged.substr(pos + 2 + p2p_oui_type.size()));

            pos += 2 + ie_len;
        }

        return false;
    }

protected:
    std::shared_ptr<shared_ie_tag_vector> m_tags;

public:
    class dot11_wfa_p2p_ie_tag {
    public:
        dot11_wfa_p2p_ie_tag() { } 
        ~dot11_wfa_p2p_ie_tag() { }

        void parse(kaitai::kstream& p_io);

        constexpr17 uint8_t tag_num() const {
            return m_tag_num;
        }

        constexpr17 uint16_t tag_len() const {
            return m_tag_len;
        }

        constexpr17 const std::string& tag_data() const {
            return m_tag_data;
        }

        void reset() {
            m_tag_num = 0;
            m_tag_len = 0;
            m_tag_data = "";
        }

    protected:
        uint8_t m_tag_num = 0;
        uint16_t m_tag_len = 0;
        std::string m_tag_data;
    };
};


#endif

