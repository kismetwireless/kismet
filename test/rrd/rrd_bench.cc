/* Compare trackedrrd.h and rrd_v2.h on identical packet counter workloads.
 *   make test/rrd/rrd_bench && test/rrd/rrd_bench
 *
 * Each trial has one writer and one prefilled RRD. Update rows time add_sample,
 * including rollups on second changes. Any final deferred rollup is flushed
 * outside that timing. The JSON row times repeated reads of a fixed snapshot.
 */

#include "config.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

#include "entrytracker.h"
#include "globalregistry.h"
#include "json_adapter.h"
#include "nlohmann/json.hpp"
#include "rrd_v2.h"
#include "trackedrrd.h"

namespace {

constexpr time_t start = 2 * 86400;
constexpr size_t repeats = 5;
constexpr int updates = 200000;

// Multiples of 60 * 60 keep both levels of averages integral, so we can
// compare serialized values exactly despite different JSON float formats.
constexpr double sample = 3600;

struct workload {
    const char *name;
    int count;
    time_t (*timestamp)(int); // null for serialization
};

constexpr workload workloads[] = {
    {"same second", updates, [](int) { return start; }},
    {"128 per second", updates, [](int i) { return start + i / 128; }},
    {"next second", updates, [](int i) { return start + i + 1; }},
    {"backfill 1-59s", updates, [](int i) { return start - 1 - i % 59; }},
    {"stale 60s", updates, [](int) { return start - 60; }},
    {"gap 61s", updates, [](int i) { return start + (i + 1) * 61; }},
    {"gap 3601s", updates, [](int i) { return start + (i + 1) * 3601; }},
    // Keep the last timestamp in range even on a 32-bit time_t.
    {"gap 86401s", 16000, [](int i) { return start + (i + 1) * 86401; }},
    {"JSON", 2000, nullptr},
};

struct result {
    double ns_per_op;
    nlohmann::json state;
};

template<typename Rrd, bool Deferred = false>
result measure(const workload& work, const std::vector<time_t>& times) {
    auto rrd = std::make_shared<Rrd>();
    if constexpr (Deferred)
        rrd->defer_same_second_rollups();

    // Fill the rings and warm up the update path before starting the clock.
    for (time_t t = start - 23 * 3600; t < start - 3600; t += 3600)
        rrd->add_sample(sample, t);
    for (time_t t = start - 3600; t <= start; ++t)
        rrd->add_sample(sample, t);

    std::ostringstream out;
    json_adapter_v2::opts opts{false, [](const std::string& key) { return "\"" + key + "\""; }, false, {}};
    auto serialize = [&]() {
        if constexpr (std::is_base_of_v<tracker_component, Rrd>)
            json_adapter::pack(out, rrd);
        else
            rrd->as_json(out, &opts);
    };

    using clock = std::chrono::steady_clock;
    clock::duration elapsed;
    if (work.timestamp) {
        const auto begin = clock::now();
        for (time_t t : times)
            rrd->add_sample(sample, t);
        elapsed = clock::now() - begin;
        serialize();
    } else {
        // Read the same snapshot each time. Reuse the buffer after the first write.
        serialize();
        const auto begin = clock::now();
        for (int i = 0; i < work.count; ++i) {
            out.seekp(0);
            serialize();
        }
        elapsed = clock::now() - begin;
    }

    // Consume the actual output of every trial outside the timed region.
    return {std::chrono::duration<double, std::nano>(elapsed).count() / work.count,
        nlohmann::json::parse(out.str())};
}

// The v2 default averages two samples in the same second. Its sum aggregator
// matches the packet counters in both tracked RRDs.
constexpr std::array runners = {
    measure<kis_tracked_rrd<>>,
    measure<kis_tracked_rrd<>, true>,
    measure<kis_rrd_v2<kis_rrd_v2_sum_aggregator>>,
    measure<kis_tracked_minute_rrd<>>,
    measure<kis_minute_rrd_v2<kis_rrd_v2_sum_aggregator>>,
};

void benchmark(const workload& work) {
    std::vector<time_t> times;
    time_t newest = start;
    if (work.timestamp) {
        times.reserve(work.count);
        for (int i = 0; i < work.count; ++i) {
            times.push_back(work.timestamp(i));
            newest = std::max(newest, times.back());
        }
    }
    // Neither serializer should advance past the input.
    Globalreg::globalreg->last_tv_sec = newest;

    std::array<std::array<double, repeats>, runners.size()> costs{};
    for (size_t trial = 0; trial < repeats; ++trial) {
        std::array<nlohmann::json, runners.size()> states;
        // Rotate which implementation runs first.
        for (size_t pos = 0; pos < runners.size(); ++pos) {
            const size_t i = (trial + pos) % runners.size();
            auto r = runners[i](work, times);
            costs[i][trial] = r.ns_per_op;
            states[i] = std::move(r.state);
        }

        const auto& full = states[0];
        if (full.at("kismet.common.rrd.last_time") != newest ||
                full.at("kismet.common.rrd.minute_vec").size() != 60 ||
                full.at("kismet.common.rrd.hour_vec").size() != 60 ||
                full.at("kismet.common.rrd.day_vec").size() != 24 ||
                full != states[1] || full != states[2])
            throw std::runtime_error(std::string(work.name) + " full RRD mismatch");

        auto minute = full;
        minute.erase("kismet.common.rrd.hour_vec");
        minute.erase("kismet.common.rrd.day_vec");
        if (minute != states[3] || minute != states[4])
            throw std::runtime_error(std::string(work.name) + " minute RRD mismatch");
    }

    std::printf("%-16s %8d", work.name, work.count);
    for (auto& values : costs) {
        std::sort(values.begin(), values.end());
        std::printf(" %13.1f", values[repeats / 2]);
    }
    std::puts("");
}

}

int main() {
    global_registry registry;
    Globalreg::globalreg = &registry;
    auto tracker = entry_tracker::create_entrytracker();
    int status = 0;
    try {
        std::printf("Median ns/op over %zu trials, sum per second (lower is faster)\n", repeats);
        std::puts("Updates time add_sample. JSON times one serialization. The 60s columns are minute-only RRDs.");
        std::printf("%-16s %8s %13s %13s %13s %13s %13s\n", "Workload", "Ops",
                "tracked", "deferred", "v2", "tracked 60s", "v2 60s");
        for (const auto& work : workloads)
            benchmark(work);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "rrd_bench failed: %s\n", e.what());
        status = 1;
    }

    registry.shutdown_deferred();
    registry.delete_lifetime_globals();
    registry.remove_global(entry_tracker::global_name());
    return status;
}
