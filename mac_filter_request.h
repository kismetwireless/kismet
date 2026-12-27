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

#ifndef __MAC_FILTER_REQUEST_H__
#define __MAC_FILTER_REQUEST_H__

#include "config.h"

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "nlohmann/json.hpp"

#include "kis_net_web_errors.h"
#include "macaddr.h"

// The class and packet MAC filter set and remove requests, checked in full before anything is
// applied, so a request with one bad entry changes nothing.  Errors are 400s whose text never
// repeats the request.

inline constexpr const char *mac_filter_set_shape_error =
    "'filter' must be an object of MAC addresses and true or false";
inline constexpr const char *mac_filter_remove_shape_error = "'filter' must be an array of MAC addresses";
inline constexpr const char *mac_filter_invalid_mac_error = "invalid MAC address in filter";
inline constexpr const char *mac_filter_value_error = "filter values must be true or false";
inline constexpr const char *mac_filter_phy_name_error = "invalid phy name";
inline constexpr const char *mac_filter_unknown_block_error =
    "unknown filter block; expected source, destination, network, other or any";

// Longest MAC text: 8 bytes and an 8-byte mask, with separators, is 47
inline constexpr size_t mac_filter_max_mac_len = 64;
inline constexpr size_t mac_filter_max_phy_name_len = 64;

enum class mac_filter_block : uint8_t {
    source, destination, network, other, any
};

inline constexpr std::array<mac_filter_block, 5> mac_filter_blocks{mac_filter_block::source,
    mac_filter_block::destination, mac_filter_block::network, mac_filter_block::other,
    mac_filter_block::any};

inline std::optional<mac_filter_block> mac_filter_block_from(std::string_view in_block) {
    if (in_block == "source")
        return mac_filter_block::source;
    if (in_block == "destination")
        return mac_filter_block::destination;
    if (in_block == "network")
        return mac_filter_block::network;
    if (in_block == "other")
        return mac_filter_block::other;
    if (in_block == "any")
        return mac_filter_block::any;
    return std::nullopt;
}

// 1 to 64 bytes of [A-Za-z0-9._-], which every phy name is (IEEE802.11, 802.15.4, Z-Wave...).
// Route parameters aren't percent-decoded, so an encoded name fails on its '%'.
constexpr bool mac_filter_phy_name_ok(std::string_view in_name) {
    if (in_name.empty() || in_name.size() > mac_filter_max_phy_name_len)
        return false;

    for (const char c : in_name) {
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '.' || c == '_' || c == '-';
        if (!ok)
            return false;
    }

    return true;
}

constexpr bool mac_filter_mac_text_ok(std::string_view in_text) {
    if (in_text.empty() || in_text.size() > mac_filter_max_mac_len || in_text[0] == ':' ||
            in_text[0] == '/' || in_text[0] == '*')
        return false;

    unsigned int separators = 0;

    for (const char c : in_text) {
        if (c == '/' || c == '*') {
            if (++separators > 1)
                return false;
            continue;
        }

        const bool ok = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f') || c == ':';
        if (!ok)
            return false;
    }

    return true;
}

// Hex digits, ':' and one '/' or '*' before the mask, as mac_addr and the config parser take:
// mac_addr's parser stops at a NUL, skips the second character of a pair it can't read ("0g"),
// and takes an empty string as a zero address
inline mac_addr mac_filter_parse_mac(const std::string& in_text) {
    if (!mac_filter_mac_text_ok(in_text))
        throw kis_net_web_request_error(mac_filter_invalid_mac_error);

    const mac_addr m{in_text};

    if (m.error())
        throw kis_net_web_request_error(mac_filter_invalid_mac_error);

    return m;
}

inline void mac_filter_check_phy_name(std::string_view in_name) {
    if (!mac_filter_phy_name_ok(in_name))
        throw kis_net_web_request_error(mac_filter_phy_name_error);
}

inline mac_filter_block mac_filter_parse_block(std::string_view in_block) {
    const auto b = mac_filter_block_from(in_block);

    if (!b)
        throw kis_net_web_request_error(mac_filter_unknown_block_error);

    return *b;
}

// {"filter": {"mac": true|false, ...}}; JSON booleans only, as before
inline std::vector<std::pair<mac_addr, bool>> mac_filter_set_entries(const nlohmann::json& in_body) {
    if (!in_body.is_object())
        throw kis_net_web_request_error(mac_filter_set_shape_error);

    const auto f = in_body.find("filter");

    if (f == in_body.end() || !f->is_object())
        throw kis_net_web_request_error(mac_filter_set_shape_error);

    std::vector<std::pair<mac_addr, bool>> entries;
    entries.reserve(f->size());

    for (const auto& i : f->items()) {
        const auto m = mac_filter_parse_mac(i.key());

        if (!i.value().is_boolean())
            throw kis_net_web_request_error(mac_filter_value_error);

        entries.emplace_back(m, i.value().get<bool>());
    }

    return entries;
}

// {"filter": ["mac", ...]}
inline std::vector<mac_addr> mac_filter_remove_entries(const nlohmann::json& in_body) {
    if (!in_body.is_object())
        throw kis_net_web_request_error(mac_filter_remove_shape_error);

    const auto f = in_body.find("filter");

    if (f == in_body.end() || !f->is_array())
        throw kis_net_web_request_error(mac_filter_remove_shape_error);

    std::vector<mac_addr> macs;
    macs.reserve(f->size());

    for (const auto& v : *f) {
        if (!v.is_string())
            throw kis_net_web_request_error(mac_filter_invalid_mac_error);

        macs.push_back(mac_filter_parse_mac(v.get_ref<const std::string&>()));
    }

    return macs;
}

#endif
