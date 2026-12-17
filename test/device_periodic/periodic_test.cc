// make test/device_periodic/periodic_test && test/device_periodic/periodic_test

#include "device_periodic.h"

#include <cstdio>
#include <cstdlib>
#include <random>

static void check(bool ok, int line) {
    if (!ok) {
        fprintf(stderr, "periodic device check failed at line %d\n", line);
        exit(1);
    }
}

#define CHECK(test) check((test), __LINE__)

static void queues() {
    device_periodic::pending<int, 2> channels, log;
    std::vector<int> keys;
    CHECK(channels.take(keys));
    CHECK(log.take(keys));
    channels.push(1);
    log.push(1);
    CHECK(!channels.take(keys) && keys == std::vector<int>{1});
    CHECK(!channels.take(keys) && keys.empty());
    log.push(2);
    log.push(3);
    log.push(4);
    CHECK(log.take(keys) && keys.empty());
    log.push(5);
    CHECK(!log.take(keys) && keys == std::vector<int>{5});
    log.invalidate();
    CHECK(log.take(keys));
}

static void boundaries() {
    device_periodic::channel_counts<int> counts;
    CHECK(counts.needs_rebuild(100));
    counts.begin(100, true);
    counts.update(1, 2437000, 100);
    counts.update(2, 2437000, 101);
    CHECK(counts.finish().at(2437000) == 1);
    counts.begin(101, false);
    CHECK(counts.finish().at(2437000) == 0);
    counts.begin(101, false);
    counts.update(1, 2412000, 103);
    counts.remove(2);
    counts.remove(2);
    auto samples = counts.finish();
    CHECK(samples.size() == 1 && samples.at(2412000) == 1);
    CHECK(counts.needs_rebuild(99));
    counts.begin(99, true);
    CHECK(counts.finish().empty());
    counts.begin(99, false);
    counts.update(1, 2437000, -1);
    CHECK(counts.finish().at(2437000) == 0);
    CHECK(counts.needs_rebuild(-2));
    counts.begin(-2, true);
    counts.update(1, 2437000, -1);
    CHECK(counts.finish().at(2437000) == 1);
    counts.begin(-1, false);
    CHECK(counts.finish().at(2437000) == 0);
}

static void compare_scans() {
    std::mt19937 rng(907);
    struct observation {
        double freq;
        time_t last;
    };
    std::unordered_map<int, observation> view;
    device_periodic::channel_counts<int> counts;
    device_periodic::pending<int, 32> queue;
    time_t cutoff = 1000;
    for (int pass = 0; pass < 5000; ++pass) {
        cutoff += rng() % 4;
        if (pass % 97 == 0)
            cutoff -= 15;
        int changes = pass % 29 == 0 ? 40 : rng() % 10;
        for (int i = 0; i < changes; ++i) {
            int key = rng() % 300;
            if (rng() % 5 == 0)
                view.erase(key);
            else
                view[key] = {2412000.0 + 5000 * (rng() % 11), cutoff + static_cast<int>(rng() % 50) - 10};
            queue.push(key);
        }

        std::vector<int> keys;
        bool full = queue.take(keys) || counts.needs_rebuild(cutoff);
        counts.begin(cutoff, full);
        if (full) {
            for (const auto& [key, obs] : view)
                counts.update(key, obs.freq, obs.last);
        } else {
            for (int key : keys) {
                auto it = view.find(key);
                if (it == view.end())
                    counts.remove(key);
                else
                    counts.update(key, it->second.freq, it->second.last);
            }
        }
        std::unordered_map<double, unsigned int> expected;
        for (const auto& [key, obs] : view)
            expected[obs.freq] += obs.last > cutoff;
        CHECK(counts.finish() == expected);
    }
}

int main() {
    queues();
    boundaries();
    compare_scans();
    puts("periodic device tests passed");
}
