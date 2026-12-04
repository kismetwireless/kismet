#include "config.h"

#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <random>
#include <regex>
#include <string>
#include <string_view>
#include <vector>

#include "kis_net_httpd_decode.h"

namespace {

void fail(const char *what, std::string_view s) {
    fprintf(stderr, "decode_fuzz: %s (%zu bytes)\n", what, s.size());
    abort();
}

bool ref_media_type(std::string_view ct, std::string_view mt) {
    auto semi = ct.find(';');
    std::string t(ct.substr(0, semi));

    while (!t.empty() && (t.front() == ' ' || t.front() == '\t'))
        t.erase(0, 1);
    while (!t.empty() && (t.back() == ' ' || t.back() == '\t'))
        t.pop_back();

    for (auto& c : t)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));

    return t == mt;
}

void run(const uint8_t *data, size_t size) {
    if (size < 1)
        return;

    const std::string_view in(reinterpret_cast<const char *>(data + 1), size - 1);

    for (auto mt : {"application/json", "application/x-www-form-urlencoded"})
        if (kis_httpd_decode::is_media_type(in, mt) != ref_media_type(in, mt))
            fail("media type", in);

    // The regex the path was cleaned with before; inputs stay short enough for its recursion
    static const std::regex slashes_re("/+/");
    if (kis_httpd_decode::collapse_slashes(in) != std::regex_replace(std::string(in), slashes_re, "/"))
        fail("collapse slashes", in);
}

}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    run(data, size);
    return 0;
}

#ifndef KIS_UNIT_FUZZ
int main(int argc, char **argv) {
    const unsigned runs = argc > 1 ? static_cast<unsigned>(atoi(argv[1])) : 200000;
    std::mt19937 rng(42);
    std::vector<uint8_t> buf;

    static const uint8_t pool[] = {'a', 'b', 'A', '0', '1', 'f', 'F', 'g', '%', '+', '&', '=',
        ';', ' ', '\t', '/', 0x00, 0x7f, 0x80, 0xff};
    static const char *types[] = {"application/json", "application/x-www-form-urlencoded",
        " Application/JSON ;charset=UTF-8", "application/x-www-form-urlencoded;charset=UTF-8"};

    for (unsigned i = 0; i < runs; i++) {
        buf.clear();
        buf.push_back(static_cast<uint8_t>(rng()));

        if (rng() % 8 == 0) {
            const std::string t = types[rng() % 4];
            buf.insert(buf.end(), t.begin(), t.end());
        }

        const size_t n = rng() % 160;
        for (size_t j = 0; j < n; j++)
            buf.push_back(rng() % 8 == 0 ? static_cast<uint8_t>(rng()) : pool[rng() % sizeof(pool)]);

        run(buf.data(), buf.size());
    }

    printf("decode_fuzz: %u inputs\n", runs);
    return 0;
}
#endif
