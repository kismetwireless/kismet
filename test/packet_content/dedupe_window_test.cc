// Differential check of indexed candidate selection, ring replacement and sweep removal.
// Link with packetchain.cc and packet.cc via the focused unit runner:
//   tools/unit.sh <tree> test/packet_content/dedupe_window_test.cc packetchain.cc packet.cc --flavor asan
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <vector>

#include "packet.h"

struct test_chain : packet_chain {
    using packet_chain::dedupe_list_sz;
    using packet_chain::dedupe_max_age_us;
    using packet_chain::dedupe_window;
};

int main() {
    test_chain::dedupe_window indexed;
    indexed.bucket_seed = 0x426a90c3ef557896ULL;
    std::array<std::vector<uint32_t>, 4> collisions;
    for (uint32_t key = 0; ; ++key) {
        auto bucket = indexed.bucket_for(key);
        if (bucket < collisions.size() && collisions[bucket].size() < 17)
            collisions[bucket].push_back(key);
        if (std::all_of(collisions.begin(), collisions.end(),
                    [](const auto& keys) { return keys.size() == 17; }))
            break;
    }
    std::array<std::shared_ptr<kis_packet>, test_chain::dedupe_list_sz> ring{};
    std::vector<std::shared_ptr<kis_packet>> actual, expected;
    std::array<int, 3> sources{};
    size_t pos = 0;
    size_t matches = 0;
    uint32_t random = 11;

    for (uint32_t step = 0; step < 8192; ++step) {
        random = random * 1664525u + 1013904223u;
        auto packet = std::make_shared<kis_packet>();
        packet->arrival_no = step;
        packet->arrival_us = step * 400;
        packet->dedupe_source = &sources[0];
        packet->hash = 0;

        if (step >= 1536) {
            // Different hashes collide in the index; equal hashes can come from any source.
            packet->hash = collisions[random % 4][(random >> 8) % 17];
            auto source = (random >> 16) % 4;
            packet->dedupe_source = source < sources.size() ? &sources[source] : nullptr;
            // A spilled worker may examine packets in either arrival order.
            packet->arrival_no += (random >> 18) % 1536;
            packet->arrival_us += (random >> 4) % 1600000;
        }

        expected.clear();
        for (const auto& other : ring) {
            if (!other || other->hash != packet->hash ||
                    (packet->dedupe_source && other->dedupe_source == packet->dedupe_source))
                continue;

            const auto no = packet->arrival_no;
            const auto diff = no > other->arrival_no ? no - other->arrival_no : other->arrival_no - no;
            const auto age = std::abs(packet->arrival_us - other->arrival_us);
            if (diff <= test_chain::dedupe_list_sz && age <= test_chain::dedupe_max_age_us)
                expected.push_back(other);
        }

        actual.clear();
        indexed.find_candidates(*packet, actual);
        std::sort(actual.begin(), actual.end());
        std::sort(expected.begin(), expected.end());
        if (actual != expected) {
            std::fprintf(stderr, "Candidate mismatch at step %u\n", step);
            return 1;
        }
        matches += actual.size();

        if (indexed.insert(packet) != ring[pos])
            return 1;
        ring[pos] = packet;
        pos = (pos + 1) % ring.size();

        if (step % 23 == 0) {
            // A sweep can leave holes anywhere, including a bucket's head or tail.
            for (size_t slot = (random >> 19) % 29; slot < ring.size(); slot += 29) {
                if (indexed.remove_slot(slot) != ring[slot])
                    return 1;
                ring[slot].reset();
            }
        }
    }

    std::printf("8192 candidate sets and replacements matched, %zu matching candidates\n", matches);
    return matches == 0;
}
