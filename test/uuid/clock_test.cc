/* Time UUIDs made on many threads at once: all distinct, with the zero node the server once
 * used for datasources and with the random node, and each thread's UUIDs ordered by time
 * within a clock sequence (a microsecond's ticks never run into the next microsecond's).
 * Run under tsan too: the clock state is shared by every thread.
 *
 *   tools/unit.sh <tree> test/uuid/clock_test.cc uuid.cc --set util --libs -lpthread [--flavor tsan]
 */

#include "config.h"

#include <atomic>
#include <cstdio>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

#include "uuid.h"

namespace {

constexpr unsigned int num_threads = 8;
constexpr unsigned int per_thread = 20000;

int failures = 0;

void check(bool ok, const std::string& what) {
    if (!ok) {
        fprintf(stderr, "FAIL %s\n", what.c_str());
        failures++;
    }
}

uint64_t timestamp(const uuid& u) {
    return (static_cast<uint64_t>(u.time_hi & 0x0FFF) << 48) | (static_cast<uint64_t>(u.time_mid) << 32) |
        u.time_low;
}

enum class node_kind : uint8_t { zero, random };

void run(node_kind kind, const std::string& label) {
    std::vector<std::vector<uuid>> out(num_threads);
    std::atomic<bool> go{false};
    std::vector<std::thread> threads;

    for (unsigned int t = 0; t < num_threads; t++) {
        threads.emplace_back([&out, &go, kind, t]() {
            out[t].reserve(per_thread);

            while (!go.load())
                std::this_thread::yield();

            for (unsigned int i = 0; i < per_thread; i++) {
                uuid u;

                if (kind == node_kind::zero)
                    u.generate_time_uuid((uint8_t *) "\x00\x00\x00\x00\x00\x00");
                else
                    u.generate_random_time_uuid();

                out[t].push_back(u);
            }
        });
    }

    go = true;

    for (auto& t : threads)
        t.join();

    std::unordered_set<uuid> seen;
    size_t dups = 0, bad = 0, unordered = 0, unicast = 0;

    for (const auto& v : out) {
        for (size_t i = 0; i < v.size(); i++) {
            if (!seen.insert(v[i]).second)
                dups++;

            // RFC 4122 4.5: a random node sets the multicast bit, the LSB of the first printed
            // node octet, so it can never equal a real interface MAC
            if (kind == node_kind::random &&
                    (std::stoul(v[i].uuid_to_string().substr(24, 2), nullptr, 16) & 0x01) == 0)
                unicast++;

            if (v[i].error || (v[i].time_hi & 0xF000) != 0x1000 || (v[i].clock_seq & 0xC000) != 0x8000)
                bad++;

            if (i > 0 && v[i].clock_seq == v[i - 1].clock_seq && timestamp(v[i]) <= timestamp(v[i - 1]))
                unordered++;
        }
    }

    printf("%s: %u generated, %zu duplicates, %zu malformed, %zu out of order", label.c_str(),
            num_threads * per_thread, dups, bad, unordered);
    if (kind == node_kind::random)
        printf(", %zu without the multicast bit", unicast);
    printf("\n");

    check(dups == 0, label + ": no duplicates");
    check(bad == 0, label + ": version 1, RFC 4122 variant");
    check(unordered == 0, label + ": time ordered per thread");
    if (kind == node_kind::random)
        check(unicast == 0, label + ": multicast bit set in the node");
}

}

int main() {
    run(node_kind::zero, "zero node");
    run(node_kind::random, "random node");

    if (failures != 0) {
        fprintf(stderr, "clock_test: %d failures\n", failures);
        return 1;
    }

    printf("clock_test: PASS\n");
    return 0;
}
