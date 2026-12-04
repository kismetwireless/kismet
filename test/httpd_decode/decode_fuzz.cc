#include "config.h"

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

void run(const uint8_t *data, size_t size) {
    if (size < 1)
        return;

    const std::string_view in(reinterpret_cast<const char *>(data + 1), size - 1);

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

    for (unsigned i = 0; i < runs; i++) {
        buf.clear();
        buf.push_back(static_cast<uint8_t>(rng()));

        const size_t n = rng() % 160;
        for (size_t j = 0; j < n; j++)
            buf.push_back(rng() % 8 == 0 ? static_cast<uint8_t>(rng()) : pool[rng() % sizeof(pool)]);

        run(buf.data(), buf.size());
    }

    printf("decode_fuzz: %u inputs\n", runs);
    return 0;
}
#endif
