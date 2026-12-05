/* Data frame header lengths: the fourth address, QoS Control, and HT Control only in QoS frames
 * with Order set (802.11-2020 9.2.4.1.10, 9.3.2.1); known frames, then every frame control value.
 * make test/dot11_data_htc/header_test && test/dot11_data_htc/header_test
 */

#include <cstdint>
#include <cstdio>
#include <stdexcept>
#include <string>

#include "packet_ieee80211.h"

namespace {

void require(bool value, const std::string& description) {
    if (!value)
        throw std::runtime_error(description);
}

std::size_t data_len(uint8_t fc0, uint8_t fc1) {
    const uint8_t fc[2] = {fc0, fc1};
    return dot11_data_header::len(dot11_frame_control(fc));
}

struct known {
    uint8_t fc0;
    uint8_t fc1;
    std::size_t len;
    const char *what;
};

// Frame control bytes as they appear on the air
constexpr known known_frames[] = {
    {0x08, 0x01, 24, "data to-DS"},
    {0x08, 0x81, 24, "data to-DS, Order (StrictlyOrdered, no HT Control)"},
    {0x48, 0x82, 24, "null from-DS, Order"},
    {0x08, 0x83, 30, "data WDS"},
    {0x08, 0x83 | 0x40, 30, "protected data WDS, Order"},
    {0x88, 0x01, 26, "QoS data to-DS"},
    {0x88, 0x81, 30, "QoS data to-DS, HT Control"},
    {0x88, 0xc2, 30, "protected QoS data from-DS, HT Control"},
    {0x88, 0x80, 30, "QoS data ad hoc, HT Control"},
    {0x88, 0x03, 32, "QoS data WDS"},
    {0x88, 0x83, 36, "QoS data WDS, HT Control"},
    {0xc8, 0x01, 26, "QoS null"},
    {0xc8, 0x81, 30, "QoS null, HT Control"},
    {0x98, 0x82, 30, "QoS data CF-Ack, HT Control"},
    {0xf8, 0x83, 36, "QoS CF-Ack+CF-Poll WDS, HT Control"},
};

}

int main() {
    try {
        for (const auto& k : known_frames)
            require(data_len(k.fc0, k.fc1) == k.len, std::string(k.what) + ": " +
                    std::to_string(data_len(k.fc0, k.fc1)));

        unsigned int checked = 0;

        for (unsigned int raw = 0; raw <= 0xffff; raw++) {
            const uint8_t fc0 = raw & 0xff;
            const uint8_t fc1 = raw >> 8;
            const uint8_t fc[2] = {fc0, fc1};
            const dot11_frame_control f(fc);

            if (f.type() != 2)
                continue;

            const bool qos = fc0 & 0x80;
            const bool wds = (fc1 & 0x03) == 0x03;
            const std::size_t base = 24 + (wds ? 6 : 0) + (qos ? 2 : 0);
            const auto len = data_len(fc0, fc1);
            const auto without_order = data_len(fc0, fc1 & 0x7f);

            require(without_order == base, "fc " + std::to_string(raw) + " without Order");
            require(len == base + ((qos && (fc1 & 0x80)) ? 4 : 0), "fc " + std::to_string(raw));
            checked++;
        }

        require(checked == 0x4000, "data frame control values: " + std::to_string(checked));
    } catch (const std::exception& e) {
        fprintf(stderr, "FAIL: %s\n", e.what());
        return 1;
    }

    printf("PASS\n");
    return 0;
}
