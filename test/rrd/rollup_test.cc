/* Compare the packet-chain RRDs with the eager rollups, including reads between packets.
 *   make test/rrd/rollup_test && test/rrd/rollup_test
 */

#include "entrytracker.h"
#include "globalregistry.h"
#include "trackedrrd.h"

#include <cstdio>
#include <sstream>

template<typename Rrd>
static bool check_rollups() {
    auto eager = std::make_shared<Rrd>();
    auto deferred = std::make_shared<Rrd>();
    deferred->defer_same_second_rollups();

    auto sample = [&](double v, time_t t) {
        eager->add_sample(v, t);
        deferred->add_sample(v, t);
    };
    auto same_field = [&](const char *name) {
        const auto id = Globalreg::globalreg->entrytracker->get_field_id(name);
        return eager->template get_sub_as<tracker_element_vector_double>(id)->get() ==
            deferred->template get_sub_as<tracker_element_vector_double>(id)->get();
    };
    auto same_json = [&]() {
        std::ostringstream left, right;
        eager->as_json(left);
        deferred->as_json(right);
        return left.str() == right.str();
    };

    constexpr time_t start = 20000 * 86400;
    // Ring boundaries, backfills at 1, 60 and 61 seconds, and long idle periods.
    for (int offset : {0, 1, 58, 59, 60, 59, 120, 60, 121, 60,
            3599, 3600, 3601, 7201, 10802, 86400, 172800, 259201}) {
        const auto t = start + offset;
        sample(0, t);
        for (int i = 0; i < 100; ++i)
            sample(i % 13 - 2, t);

        if (eager->get_last_value() != deferred->get_last_value() ||
                eager->get_last_value_n1() != deferred->get_last_value_n1() ||
                eager->get_last_time() != deferred->get_last_time())
            return false;

        for (const char *field : {"kismet.common.rrd.minute_vec", "kismet.common.rrd.hour_vec",
                "kismet.common.rrd.day_vec"}) {
            sample(7, t);
            if (!same_field(field))
                return false;
        }

        sample(2, t);
        if (eager->active_hours(t) != deferred->active_hours(t))
            return false;
        sample(3, t);
        if (!same_json())
            return false;

        for (bool advance : {false, true}) {
            Globalreg::globalreg->last_tv_sec = t + 1;
            eager->update_before_serialize(advance);
            deferred->update_before_serialize(advance);
            sample(4, t);
            eager->pre_serialize();
            deferred->pre_serialize();
            const bool equal = same_json() && eager->get_serial_time() == deferred->get_serial_time();
            deferred->post_serialize();
            eager->post_serialize();
            if (!equal)
                return false;
        }

        // Leave pending work across the next timestamp, without reading a vector.
        sample(8, t);
        sample(9, t);
        sample(1, -1);
    }
    return same_json();
}

int main() {
    Globalreg::globalreg = new global_registry;
    auto entrytracker = entry_tracker::create_entrytracker();

    using peak = kis_tracked_rrd<kis_tracked_rrd_default_aggregator,
          kis_tracked_rrd_prev_pos_extreme_aggregator, kis_tracked_rrd_prev_pos_extreme_aggregator>;
    if (!check_rollups<kis_tracked_rrd<>>() || !check_rollups<peak>() ||
            !check_rollups<kis_tracked_rrd<kis_tracked_rrd_extreme_aggregator>>()) {
        std::fprintf(stderr, "deferred packet RRD differs from eager rollup\n");
        return 1;
    }
    std::puts("packet RRD rollups passed");
    return 0;
}
