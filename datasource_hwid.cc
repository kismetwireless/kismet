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

#include <cerrno>
#include <cstdint>

#include <fcntl.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <sys/random.h>
#endif

#include "datasource_hwid.h"

namespace {
    constexpr std::string_view usb_prefix = "usb:";
    constexpr std::string_view pci_prefix = "pci:";
    constexpr std::string_view sys_prefix = "sys:";

    // libusb_get_port_numbers gives at most 7 (USB 3 tiers)
    constexpr size_t usb_max_ports = 7;

    constexpr bool is_digit(char c) {
        return c >= '0' && c <= '9';
    }

    constexpr bool is_lower_hex(char c) {
        return is_digit(c) || (c >= 'a' && c <= 'f');
    }

    // A decimal 1..255 without leading zeros, taken from the front of s
    bool take_usb_number(std::string_view& s) {
        size_t n = 0;
        unsigned int v = 0;

        while (n < s.size() && n < 3 && is_digit(s[n])) {
            v = v * 10 + static_cast<unsigned int>(s[n] - '0');
            n++;
        }

        if (n == 0 || s[0] == '0' || v > 255 || (n < s.size() && is_digit(s[n])))
            return false;

        s.remove_prefix(n);
        return true;
    }

    bool usb_ok(std::string_view s) {
        if (!take_usb_number(s) || s.empty() || s[0] != '-')
            return false;
        s.remove_prefix(1);

        for (size_t ports = 1; ; ports++) {
            if (ports > usb_max_ports || !take_usb_number(s))
                return false;
            if (s.empty())
                return true;
            if (s[0] != '.')
                return false;
            s.remove_prefix(1);
        }
    }

    bool take_hex(std::string_view& s, size_t min, size_t max) {
        size_t n = 0;

        while (n < s.size() && n < max && is_lower_hex(s[n]))
            n++;

        if (n < min || (n < s.size() && is_lower_hex(s[n])))
            return false;

        s.remove_prefix(n);
        return true;
    }

    bool take_char(std::string_view& s, char c) {
        if (s.empty() || s[0] != c)
            return false;
        s.remove_prefix(1);
        return true;
    }

    // Linux PCI names: domain (4 digits, more behind a VMD bridge), bus, device, function
    bool pci_ok(std::string_view s) {
        return take_hex(s, 4, 8) && take_char(s, ':') && take_hex(s, 2, 2) && take_char(s, ':') &&
            take_hex(s, 2, 2) && take_char(s, '.') && s.size() == 1 && s[0] >= '0' && s[0] <= '7';
    }

    bool sys_ok(std::string_view s) {
        return take_hex(s, 16, 16) && s.empty();
    }

    struct process_key {
        bool ok = false;
        uint8_t key[datasource_hwid::siphash_key_len] = {};
    };

    bool urandom_fill(uint8_t *out, size_t len) {
        int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
        if (fd < 0)
            return false;

        size_t got = 0;
        while (got < len) {
            auto r = read(fd, out + got, len - got);
            if (r < 0 && errno == EINTR)
                continue;
            if (r <= 0)
                break;
            got += static_cast<size_t>(r);
        }

        close(fd);
        return got == len;
    }

    // Drawn once per process and never logged or shown; with no CSPRNG there are no keys
    const process_key& get_process_key() {
        static const process_key pk = [] {
            process_key k;
            k.ok = getentropy(k.key, sizeof(k.key)) == 0 || urandom_fill(k.key, sizeof(k.key));
            return k;
        }();
        return pk;
    }

    constexpr uint64_t rotl(uint64_t x, int b) {
        return (x << b) | (x >> (64 - b));
    }

    constexpr uint64_t load_le64(const uint8_t *p) {
        uint64_t v = 0;
        for (int i = 7; i >= 0; i--)
            v = (v << 8) | p[i];
        return v;
    }

    struct sip_state {
        uint64_t v0, v1, v2, v3;

        void round() {
            v0 += v1; v1 = rotl(v1, 13); v1 ^= v0; v0 = rotl(v0, 32);
            v2 += v3; v3 = rotl(v3, 16); v3 ^= v2;
            v0 += v3; v3 = rotl(v3, 21); v3 ^= v0;
            v2 += v1; v1 = rotl(v1, 17); v1 ^= v2; v2 = rotl(v2, 32);
        }

        void compress(uint64_t m) {
            v3 ^= m;
            round();
            round();
            v0 ^= m;
        }
    };
}

uint64_t datasource_hwid::siphash24(const uint8_t (&in_key)[siphash_key_len], const void *in_data, size_t in_len) {
    const auto k0 = load_le64(in_key);
    const auto k1 = load_le64(in_key + 8);
    const auto *p = static_cast<const uint8_t *>(in_data);

    sip_state s{k0 ^ 0x736f6d6570736575ULL, k1 ^ 0x646f72616e646f6dULL,
        k0 ^ 0x6c7967656e657261ULL, k1 ^ 0x7465646279746573ULL};

    const size_t full = in_len - (in_len % 8);
    for (size_t i = 0; i < full; i += 8)
        s.compress(load_le64(p + i));

    // Last block: the remaining bytes, little-endian, with the length's low byte on top
    uint64_t b = static_cast<uint64_t>(in_len & 0xff) << 56;
    for (size_t i = 0; i < in_len % 8; i++)
        b |= static_cast<uint64_t>(p[full + i]) << (8 * i);
    s.compress(b);

    s.v2 ^= 0xff;
    for (int i = 0; i < 4; i++)
        s.round();

    return s.v0 ^ s.v1 ^ s.v2 ^ s.v3;
}

bool datasource_hwid::hw_id_ok(std::string_view in_id) {
    if (in_id.size() > hw_id_max_len)
        return false;

    if (in_id.substr(0, usb_prefix.size()) == usb_prefix)
        return usb_ok(in_id.substr(usb_prefix.size()));

    if (in_id.substr(0, pci_prefix.size()) == pci_prefix)
        return pci_ok(in_id.substr(pci_prefix.size()));

    if (in_id.substr(0, sys_prefix.size()) == sys_prefix)
        return sys_ok(in_id.substr(sys_prefix.size()));

    return false;
}

std::string datasource_hwid::hw_key(std::string_view in_group, std::string_view in_id) {
    if (in_group.empty() || !hw_id_ok(in_id))
        return {};

    const auto& pk = get_process_key();
    if (!pk.ok)
        return {};

    std::string material;
    material.reserve(in_group.size() + 1 + in_id.size());
    material.append(in_group);
    material.push_back('\0');
    material.append(in_id);

    uint64_t h = siphash24(pk.key, material.data(), material.size());

    static constexpr char hex[] = "0123456789abcdef";
    std::string r(16, '0');
    for (size_t i = 0; i < 16; i++) {
        r[15 - i] = hex[h & 0xf];
        h >>= 4;
    }

    return r;
}
