/* ns per its_uper decode of the generated CAM and DENM vectors; built on request.
 *   make test/its/its_uper_bench && test/its/its_uper_bench
 */

#include "config.h"

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <span>
#include <string_view>
#include <vector>

#include "its_uper.h"
#include "its_uper_vectors.h"

static std::vector<uint8_t> from_hex(const char *h) {
    std::vector<uint8_t> b;
    auto nib = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
    for (size_t i = 0; h[i] && h[i + 1]; i += 2)
        b.push_back(static_cast<uint8_t>((nib(h[i]) << 4) | nib(h[i + 1])));
    return b;
}

int main() {
    constexpr int rounds = 2'000'000;

    for (const std::string_view want : {"cam_v1_vehicle", "cam_v2_vehicle", "denm_v1_full", "denm_v2_full"}) {
        for (const auto& v : uper_vectors) {
            if (want != v.name)
                continue;

            const auto b = from_hex(v.pdu_hex);
            const std::span<const uint8_t> pdu(b.data(), b.size());
            volatile size_t sink = 0;

            const auto t0 = std::chrono::steady_clock::now();
            for (int i = 0; i < rounds; i++)
                sink = sink + its_uper::decode(pdu, v.port).bits_read;
            const auto t1 = std::chrono::steady_clock::now();

            printf("%-16s %3zu bytes %6.1f ns/decode\n", v.name, b.size(),
                    std::chrono::duration<double, std::nano>(t1 - t0).count() / rounds);
        }
    }

    return 0;
}
