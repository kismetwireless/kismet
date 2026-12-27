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
#include <map>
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
inline constexpr const char *mac_filter_unknown_default_error = "unknown filter default; expected pass or block";

// Longest MAC text: 8 bytes and an 8-byte mask, with separators, is 47
inline constexpr size_t mac_filter_max_mac_len = 64;
inline constexpr size_t mac_filter_max_phy_name_len = 64;

enum class mac_filter_block : uint8_t {
    source, destination, network, other, any
};

inline constexpr std::array<mac_filter_block, 5> mac_filter_blocks{mac_filter_block::source,
    mac_filter_block::destination, mac_filter_block::network, mac_filter_block::other,
    mac_filter_block::any};

// Index of a block in mac_filter_blocks
constexpr size_t mac_filter_block_index(mac_filter_block in_block) {
    return static_cast<size_t>(in_block);
}

static_assert(mac_filter_block_index(mac_filter_blocks[0]) == 0 && mac_filter_block_index(mac_filter_blocks[4]) == 4);

constexpr const char *mac_filter_block_name(mac_filter_block in_block) {
    switch (in_block) {
        case mac_filter_block::source:
            return "source";
        case mac_filter_block::destination:
            return "destination";
        case mac_filter_block::network:
            return "network";
        case mac_filter_block::other:
            return "other";
        case mac_filter_block::any:
            return "any";
    }
    return "any";
}

// A lone '*' is every MAC of the phy: a zero-bit mask, which mac_addr's parser refuses.  It
// can't go in an address map either, where it would compare equal to every key, so the
// filters keep it apart (mac_filter_entries).
inline constexpr std::string_view mac_filter_phy_wide_text = "*";

constexpr mac_addr mac_filter_phy_wide_mac() {
    mac_addr m{};
    m.maskbits = 0;
    return m;
}

constexpr bool mac_filter_is_phy_wide(const mac_addr& in_mac) {
    return in_mac.maskbits == 0 && !in_mac.error();
}

// One phy's entries in a class filter, or in one block of a packet filter: exact and masked
// addresses, and the phy-wide entry, which applies only when no address entry matches
struct mac_filter_entries {
    std::map<mac_addr, bool> macs;
    std::optional<bool> phy_wide;

    void set(const std::vector<std::pair<mac_addr, bool>>& in_entries) {
        for (const auto& [m, v] : in_entries) {
            if (mac_filter_is_phy_wide(m))
                phy_wide = v;
            else
                macs[m] = v;
        }
    }

    void remove(const std::vector<mac_addr>& in_macs) {
        for (const auto& m : in_macs) {
            if (mac_filter_is_phy_wide(m))
                phy_wide.reset();
            else
                macs.erase(m);
        }
    }

    // Entries cached before the phy registered; the ones already here win
    void merge(const mac_filter_entries& in_cached) {
        macs.insert(in_cached.macs.begin(), in_cached.macs.end());

        if (!phy_wide)
            phy_wide = in_cached.phy_wide;
    }

    std::optional<bool> address_match(const mac_addr& in_mac) const {
        const auto i = macs.find(in_mac);

        if (i == macs.end())
            return std::nullopt;

        return i->second;
    }

    // Address entry, then the phy-wide entry, then in_default
    bool verdict(const mac_addr& in_mac, bool in_default) const {
        if (const auto a = address_match(in_mac))
            return *a;

        return phy_wide.value_or(in_default);
    }
};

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
// and takes an empty string as a zero address.  A lone '*' is the phy-wide entry.
inline mac_addr mac_filter_parse_mac(const std::string& in_text) {
    if (in_text == mac_filter_phy_wide_text)
        return mac_filter_phy_wide_mac();

    if (!mac_filter_mac_text_ok(in_text))
        throw kis_net_web_request_error(mac_filter_invalid_mac_error);

    const mac_addr m{in_text};

    if (m.error())
        throw kis_net_web_request_error(mac_filter_invalid_mac_error);

    return m;
}

// A config file filter MAC: a lone '*' is the phy-wide entry; anything else takes the REST
// check before mac_addr reads it, so '*FF' isn't read as a mask.  The caller checks error()
inline mac_addr mac_filter_config_mac(const std::string& in_text) {
    if (in_text == mac_filter_phy_wide_text)
        return mac_filter_phy_wide_mac();

    if (!mac_filter_mac_text_ok(in_text)) {
        mac_addr m{};
        m.set_error(true);
        return m;
    }

    return mac_addr{in_text};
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

constexpr bool mac_filter_word_is(std::string_view in_text, std::string_view in_word) {
    if (in_text.size() != in_word.size())
        return false;

    for (size_t i = 0; i < in_text.size(); i++) {
        auto c = in_text[i];
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c - 'A' + 'a');
        if (c != in_word[i])
            return false;
    }

    return true;
}

// The set_default words, in any case: true blocks, false passes
constexpr std::optional<bool> mac_filter_default_from(std::string_view in_value) {
    constexpr std::array<std::string_view, 7> blocking{"1", "true", "t", "reject", "deny", "filter", "block"};
    constexpr std::array<std::string_view, 6> passing{"0", "false", "f", "pass", "allow", "accept"};

    for (const auto w : blocking)
        if (mac_filter_word_is(in_value, w))
            return true;

    for (const auto w : passing)
        if (mac_filter_word_is(in_value, w))
            return false;

    return std::nullopt;
}

// {"default": "block"}
inline bool mac_filter_parse_default(const nlohmann::json& in_body) {
    const auto d = mac_filter_default_from(kis_net_web_request_string(in_body, "default"));

    if (!d)
        throw kis_net_web_request_error(mac_filter_unknown_default_error);

    return *d;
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
