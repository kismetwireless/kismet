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

#include "config.h"

#include "dhcp_name.h"

#include <algorithm>
#include <array>
#include <optional>

#include "util.h"

namespace {

// Code point of a sequence already known to be well-formed; n is its length
uint32_t code_point(const unsigned char *s, size_t n) {
    switch (n) {
        case 1:
            return s[0];
        case 2:
            return ((s[0] & 0x1fu) << 6) | (s[1] & 0x3fu);
        case 3:
            return ((s[0] & 0x0fu) << 12) | ((s[1] & 0x3fu) << 6) | (s[2] & 0x3fu);
        default:
            return ((s[0] & 0x07u) << 18) | ((s[1] & 0x3fu) << 12) | ((s[2] & 0x3fu) << 6) | (s[3] & 0x3fu);
    }
}

constexpr size_t sequence_len(unsigned char lead) {
    return lead < 0x80 ? 1 : lead < 0xe0 ? 2 : lead < 0xf0 ? 3 : 4;
}

// Beyond what is_printable_utf8 refuses: format characters, fillers and selectors that show
// nothing, private use, U+FFFC/FFFD, and noncharacters
constexpr bool refused_code_point(uint32_t cp) {
    return (cp >= 0x600 && cp <= 0x605) || cp == 0x6dd || cp == 0x70f || cp == 0x8e2 ||
        cp == 0x34f || cp == 0x115f || cp == 0x1160 || cp == 0x17b4 || cp == 0x17b5 ||
        (cp >= 0x180b && cp <= 0x180f) || cp == 0x3164 || (cp >= 0xfe00 && cp <= 0xfe0f) ||
        cp == 0xffa0 || cp == 0xfffc || cp == 0xfffd || cp == 0x110bd || cp == 0x110cd ||
        (cp >= 0x13430 && cp <= 0x1343f) || (cp >= 0x1bca0 && cp <= 0x1bca3) ||
        (cp >= 0x1d173 && cp <= 0x1d17a) || (cp >= 0xe0100 && cp <= 0xe01ef) ||
        (cp >= 0xe000 && cp <= 0xf8ff) || cp >= 0xf0000 ||
        (cp >= 0xfdd0 && cp <= 0xfdef) || (cp & 0xfffe) == 0xfffe;
}

constexpr bool space_code_point(uint32_t cp) {
    return cp == 0x20 || cp == 0xa0 || cp == 0x1680 || (cp >= 0x2000 && cp <= 0x200a) ||
        cp == 0x202f || cp == 0x205f || cp == 0x3000;
}

constexpr bool hex_digit(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

constexpr char lower(char c) {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

// The 12 hex digits of a MAC written as aabbccddeeff, aa:bb:cc:dd:ee:ff, aa-bb-cc-dd-ee-ff or
// aabb.ccdd.eeff, lower case
std::optional<std::array<char, 12>> mac_digits(std::string_view s) {
    size_t group;
    char sep = 0;

    if (s.size() == 12) {
        group = 12;
    } else if (s.size() == 17 && (s[2] == ':' || s[2] == '-')) {
        group = 2;
        sep = s[2];
    } else if (s.size() == 14 && s[4] == '.') {
        group = 4;
        sep = '.';
    } else {
        return std::nullopt;
    }

    std::array<char, 12> r;
    size_t n = 0;

    for (size_t i = 0; i < s.size(); i++) {
        // Every group + 1th character is the separator
        if (group != 12 && i % (group + 1) == group) {
            if (s[i] != sep)
                return std::nullopt;
            continue;
        }

        if (!hex_digit(s[i]) || n >= r.size())
            return std::nullopt;

        r[n++] = lower(s[i]);
    }

    if (n != r.size())
        return std::nullopt;

    return r;
}

}

namespace dhcp_name {

bool usable(std::string_view name) {
    if (name.empty() || name.size() > max_len || !is_printable_utf8(name))
        return false;

    const auto *s = reinterpret_cast<const unsigned char *>(name.data());
    bool shown = false;

    for (size_t i = 0; i < name.size(); ) {
        const auto n = sequence_len(s[i]);
        // is_printable_utf8 checked every sequence is complete
        const auto cp = code_point(s + i, n);

        if (refused_code_point(cp))
            return false;

        if (!space_code_point(cp))
            shown = true;

        i += n;
    }

    return shown;
}

bool blank(std::string_view name) {
    if (name.empty())
        return true;

    if (!is_printable_utf8(name))
        return false;

    const auto *s = reinterpret_cast<const unsigned char *>(name.data());

    for (size_t i = 0; i < name.size(); ) {
        const auto n = sequence_len(s[i]);

        if (!space_code_point(code_point(s + i, n)))
            return false;

        i += n;
    }

    return true;
}

std::string_view first_label(std::string_view name) {
    const auto dot = name.find('.');

    if (dot == std::string_view::npos)
        return name;

    return name.substr(0, dot);
}

candidate pick(std::string_view hostname, std::string_view fqdn, std::string_view v6fqdn, int64_t ts) {
    // The hostname is a name as the user typed it ("Mr. Smith's PC"); FQDNs give their host
    if (usable(hostname))
        return candidate{hostname, source::dhcp_hostname, ts};

    const std::array<std::pair<std::string_view, source>, 2> fqdns{{
        {fqdn, source::dhcp_fqdn},
        {v6fqdn, source::dhcpv6_fqdn},
    }};

    for (const auto& [text, src] : fqdns) {
        const auto label = first_label(text);
        if (usable(label))
            return candidate{label, src, ts};
    }

    return candidate{};
}

int64_t packet_time(int64_t tv_sec, int64_t now) {
    if (tv_sec < 0 && tv_sec >= -(INT64_C(1) << 31))
        tv_sec += INT64_C(1) << 32;

    if (tv_sec <= 0 || tv_sec > now + max_future_skew_s)
        return 0;

    return tv_sec;
}

bool same_name(std::string_view a, std::string_view b) {
    return compare_names(a, b) == 0;
}

int compare_names(std::string_view a, std::string_view b) {
    const auto n = std::min(a.size(), b.size());

    for (size_t i = 0; i < n; i++) {
        const auto x = static_cast<unsigned char>(lower(a[i]));
        const auto y = static_cast<unsigned char>(lower(b[i]));
        if (x != y)
            return x < y ? -1 : 1;
    }

    if (a.size() == b.size())
        return 0;

    return a.size() < b.size() ? -1 : 1;
}

update decide(const candidate& c, std::string_view cur_name, source cur_src, int64_t cur_ts) {
    if (c.src == source::none || c.name.empty())
        return update::none;

    if (cur_src == source::none)
        return update::name;

    // Ordered by time, then source rank, then name ignoring case
    const bool later = c.ts != cur_ts ? c.ts > cur_ts : c.src > cur_src;
    const auto order = compare_names(c.name, cur_name);

    if (order == 0)
        return later ? update::time : update::none;

    if (c.ts != cur_ts || c.src != cur_src)
        return later ? update::name : update::none;

    return order < 0 ? update::name : update::none;
}

inherit decide_inherit(const name_state& wifi, bool wired_present, const name_state& wired, bool link_ok) {
    if (wifi.real_name)
        return inherit::none;

    const bool give = wired_present && link_ok && !wired.real_name && own_source(wired.src) && !wired.name.empty();

    if (wifi.src == source::linked_dhcp) {
        // The Ethernet record expired: nothing contradicts the name, so it stays
        if (!wired_present)
            return inherit::none;
        if (!give)
            return inherit::clear;
        return (wifi.name != wired.name || wifi.ts != wired.ts) ? inherit::set : inherit::none;
    }

    if (!give)
        return inherit::none;

    if (wifi.src == source::none)
        return inherit::set;

    if (same_name(wifi.name, wired.name))
        return inherit::none;

    return wired.ts > wifi.ts ? inherit::set : inherit::none;
}

bool is_mac_name(std::string_view name, std::string_view mac) {
    const auto n = mac_digits(name);

    if (!n)
        return false;

    const auto m = mac_digits(mac);

    return m && *n == *m;
}

}
