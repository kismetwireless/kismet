/* rtl_433 records built from arbitrary bytes (keys and strings of any bytes, any int, any
 * double bit pattern, arrays of every element type, nesting past the limit) through the
 * helper's JSON writer (rtl433_output.c) into buffers of any size: the result fits, is NUL
 * terminated and strictly parses, or the record is dropped whole.  When the record holds
 * nothing upstream mishandles, the bytes equal upstream's.
 *
 *   tools/unit.sh <tree> test/rtl433_vendor/output_fuzz.cc --src test/rtl433_vendor/upstream_ref.c \
 *       capture_sdr_rtl433_v2/rtl433_engine.c capture_sdr_rtl433_v2/rtl433_output.c \
 *       --cflags "-Icapture_sdr_rtl433_v2/rtl_433/include -Icapture_sdr_rtl433_v2" \
 *       --libs "<out>/fuzz/librtl433v.a -lrtlsdr -lusb-1.0" --flavor fuzz --out <out>
 *
 * with the archive from vendored_archive.sh (here).
 *
 * Built without KIS_UNIT_FUZZ it runs seeded random inputs instead.
 */

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <string>
#include <vector>

#include "nlohmann/json.hpp"

extern "C" {
#include "data.h"
}

#include "rtl433_output.h"
#include "upstream_ref.h"

namespace {

struct reader {
    const uint8_t *p;
    size_t n;
    bool plain = true;
    int max_depth = 0;

    uint8_t byte() {
        if (n == 0)
            return 0;
        n--;
        return *p++;
    }

    uint64_t u64() {
        uint64_t v = 0;
        for (int i = 0; i < 8; i++)
            v = (v << 8) | byte();
        return v;
    }

    std::string str() {
        size_t len = byte() % 48;
        std::string s;
        for (size_t i = 0; i < len && n > 0; i++) {
            char c = static_cast<char>(byte());
            if (c == 0)
                c = 'z';
            s.push_back(c);
        }
        /* Upstream copies "{...}" verbatim and passes control and non-ASCII bytes */
        if (!s.empty() && s.front() == '{' && s.back() == '}')
            plain = false;
        for (unsigned char c : s)
            if ((c < 0x20 && c != '\r' && c != '\n' && c != '\t') || c >= 0x7F)
                plain = false;
        return s;
    }

    double dbl() {
        uint64_t b = u64();
        double d;
        memcpy(&d, &b, sizeof(d));
        if (!std::isfinite(d))
            plain = false;
        return d;
    }
};

data_t *build(reader &r, int depth);

data_array_t *build_array(reader &r, int depth) {
    if (depth > r.max_depth)
        r.max_depth = depth;

    int count = r.byte() % 5;
    switch (r.byte() % 5) {
        case 0: {
            std::vector<int> v;
            for (int i = 0; i < count; i++)
                v.push_back(static_cast<int>(r.u64()));
            return data_array(count, DATA_INT, v.data());
        }
        case 1: {
            std::vector<double> v;
            for (int i = 0; i < count; i++)
                v.push_back(r.dbl());
            return data_array(count, DATA_DOUBLE, v.data());
        }
        case 2: {
            std::vector<std::string> s;
            std::vector<const char *> v;
            for (int i = 0; i < count; i++)
                s.push_back(r.str());
            for (auto &x : s)
                v.push_back(x.c_str());
            return data_array(count, DATA_STRING, v.data());
        }
        case 3: {
            std::vector<data_t *> v;
            for (int i = 0; i < count; i++)
                v.push_back(depth < 24 ? build(r, depth + 1) : nullptr);
            /* A NULL element: upstream's writer doesn't take it */
            for (auto x : v)
                if (x == nullptr)
                    r.plain = false;
            return data_array(count, DATA_DATA, v.data());
        }
        default: {
            std::vector<data_array_t *> v;
            for (int i = 0; i < count && depth < 24; i++)
                v.push_back(build_array(r, depth + 1));
            return data_array(static_cast<int>(v.size()), DATA_ARRAY, v.data());
        }
    }
}

data_t *build(reader &r, int depth) {
    data_t *d = nullptr;
    int fields = 1 + r.byte() % 6;

    for (int i = 0; i < fields && r.n > 0; i++) {
        std::string key = r.str();
        switch (r.byte() % 5) {
            case 0:
                d = data_int(d, key.c_str(), "", nullptr, static_cast<int>(r.u64()));
                break;
            case 1:
                d = data_dbl(d, key.c_str(), "", nullptr, r.dbl());
                break;
            case 2: {
                std::string v = r.str();
                d = data_str(d, key.c_str(), "", nullptr, v.c_str());
                break;
            }
            case 3:
                if (depth < 24) {
                    data_t *sub = build(r, depth + 1);
                    if (sub != nullptr)
                        d = data_dat(d, key.c_str(), "", nullptr, sub);
                }
                break;
            default:
                if (depth < 24)
                    d = data_ary(d, key.c_str(), "", nullptr, build_array(r, depth + 1));
                break;
        }
    }

    /* Only an object that is written counts toward the depth */
    if (d != nullptr && depth > r.max_depth)
        r.max_depth = depth;

    return d;
}

}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    reader r{ data, size };
    size_t bufsz = 1 + (static_cast<size_t>(r.byte()) << 8 | r.byte()) % (KIS_RTL433_JSON_MAX + 64);
    data_t *d = build(r, 0);

    if (d == nullptr)
        return 0;

    std::vector<char> buf(bufsz + 1, 'X');
    int len = kis_rtl433_json_write(d, buf.data(), bufsz);

    if (buf[bufsz] != 'X')
        abort();

    if (len >= 0) {
        if (static_cast<size_t>(len) >= bufsz || strlen(buf.data()) != static_cast<size_t>(len))
            abort();
        if (r.max_depth > KIS_RTL433_JSON_DEPTH)
            abort();

        nlohmann::json j;
        try {
            j = nlohmann::json::parse(std::string(buf.data(), static_cast<size_t>(len)));
        } catch (const std::exception &) {
            abort();
        }
        if (!j.is_object())
            abort();

        if (r.plain) {
            char *u = ref_upstream_json(d);
            if (u == nullptr || std::string(buf.data(), static_cast<size_t>(len)) + "\n" != u)
                abort();
            free(u);
        }
    } else if (buf[0] != '\0') {
        abort();
    }

    data_free(d);
    return 0;
}

#ifndef KIS_UNIT_FUZZ
int main() {
    std::mt19937_64 rng(0x6f7574ULL);
    std::vector<uint8_t> in;

    for (int i = 0; i < 20000; i++) {
        in.resize(rng() % 2048);
        for (auto &b : in) {
            /* Mostly printable, so many records are plain and compared to upstream */
            uint64_t v = rng();
            b = (v & 0x300) ? static_cast<uint8_t>(0x20 + v % 0x5F) : static_cast<uint8_t>(v);
        }
        LLVMFuzzerTestOneInput(in.data(), in.size());
    }

    printf("output_fuzz: ok\n");
    return 0;
}
#endif
