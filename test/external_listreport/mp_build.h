/* A tiny msgpack writer for building well-formed and broken LISTREPORT payloads in tests;
 * mpack's own writer won't write the broken ones.
 */

#ifndef __TEST_EXTERNAL_LISTREPORT_MP_BUILD_H__
#define __TEST_EXTERNAL_LISTREPORT_MP_BUILD_H__

#include <cstdint>
#include <string>
#include <string_view>

// Built by appending to a typed prefix: gcc 12 -O3 warns falsely (-Wrestrict) on "lit" + string
namespace mp {
    inline std::string tagged(uint8_t tag, uint64_t v, int n) {
        std::string r(1, static_cast<char>(tag));
        for (int i = n - 1; i >= 0; i--)
            r.push_back(static_cast<char>((v >> (i * 8)) & 0xFF));
        return r;
    }

    inline std::string uint(uint64_t v) {
        if (v < 128)
            return std::string(1, static_cast<char>(v));
        if (v < 0x10000)
            return tagged(0xcd, v, 2);
        if (v < 0x100000000ULL)
            return tagged(0xce, v, 4);
        return tagged(0xcf, v, 8);
    }

    inline std::string negint(int8_t v) {
        return tagged(0xd0, static_cast<uint8_t>(v), 1);
    }

    inline std::string str(std::string_view s) {
        const auto n = s.length();
        std::string r;
        if (n < 32)
            r.push_back(static_cast<char>(0xa0 | n));
        else if (n < 256)
            r = tagged(0xd9, n, 1);
        else if (n < 65536)
            r = tagged(0xda, n, 2);
        else
            r = tagged(0xdb, n, 4);
        r.append(s);
        return r;
    }

    inline std::string bin(std::string_view s) {
        auto r = tagged(0xc6, s.length(), 4);
        r.append(s);
        return r;
    }

    inline std::string map(size_t n) {
        if (n < 16)
            return std::string(1, static_cast<char>(0x80 | n));
        return tagged(0xdf, n, 4);
    }

    inline std::string arr(size_t n) {
        if (n < 16)
            return std::string(1, static_cast<char>(0x90 | n));
        return tagged(0xdd, n, 4);
    }

    inline std::string nil() { return std::string(1, '\xc0'); }
    inline std::string boolean(bool b) { return std::string(1, b ? '\xc3' : '\xc2'); }
}

#endif
