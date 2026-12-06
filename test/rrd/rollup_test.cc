/* Compare the packet-chain RRDs with the eager rollups, including reads between packets.
 *   make test/rrd/rollup_test && test/rrd/rollup_test
 */

#include "entrytracker.h"
#include "globalregistry.h"
#include "trackedrrd.h"

#include <cstdio>
#include <sstream>
#include <tuple>
#include <type_traits>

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

static int failures = 0;

static void expect(bool ok, const char *rrd, const char *what, time_t t) {
    if (ok)
        return;
    std::fprintf(stderr, "%s: %s (t %% 60 = %ld)\n", rrd, what, (long) (t % 60));
    failures++;
}

static std::vector<double> vec_field(const std::shared_ptr<tracker_element_map>& r, const char *name) {
    const auto id = Globalreg::globalreg->entrytracker->get_field_id(name);
    auto v = r->get_sub_as<tracker_element_vector_double>(id);
    return v == nullptr ? std::vector<double>{} : v->get();
}

struct rrd_state {
    time_t last_time;
    double last_value;
    double last_value_n1;
    std::vector<double> minute, hour, day;

    bool operator==(const rrd_state& o) const {
        return std::tie(last_time, last_value, last_value_n1, minute, hour, day) ==
            std::tie(o.last_time, o.last_value, o.last_value_n1, o.minute, o.hour, o.day);
    }
};

template<typename Rrd>
static rrd_state state_of(const std::shared_ptr<Rrd>& r) {
    return rrd_state{r->get_last_time(), r->get_last_value(), r->get_last_value_n1(),
        vec_field(r, "kismet.common.rrd.minute_vec"), vec_field(r, "kismet.common.rrd.hour_vec"),
        vec_field(r, "kismet.common.rrd.day_vec")};
}

// Late samples land in their own second without moving the newest second; samples
// outside the minute ring, and serializing with a clock behind the samples, change nothing.
template<typename Rrd, typename Agg, typename HAgg = Agg, typename DAgg = Agg>
static void check_backfill(const char *name, bool rollups, bool defer, time_t t) {
    auto r = std::make_shared<Rrd>();
    if (defer) {
        if constexpr (std::is_same_v<Rrd, kis_tracked_rrd<Agg, HAgg, DAgg>>)
            r->defer_same_second_rollups();
    }

    constexpr double a = -40, b = -60, c = -55, d = -70, e = -65, f = -50, g = -45;
    r->add_sample(a, t - 3);
    for (double v : {b, c, d, e})
        r->add_sample(v, t);

    const auto at_t = Agg::combine_element(Agg::combine_element(Agg::combine_element(b, c), d), e);
    const auto before = state_of(r);

    r->add_sample(f, t - 5);
    const auto after = state_of(r);
    expect(after.last_time == t, name, "backfill moved last_time", t);
    expect(after.last_value == at_t && after.last_value_n1 == before.last_value_n1, name,
            "backfill changed last_value", t);
    expect(after.minute[(t - 5) % 60] == Agg::combine_element(Agg::default_val(), f), name,
            "backfill not stored in its second", t);
    expect(after.minute[t % 60] == at_t && after.minute[(t - 3) % 60] == a, name,
            "backfill changed other seconds", t);

    if (rollups) {
        const size_t min_b = (t / 60) % 60, hour_b = (t / 3600) % 24;
        auto hour = before.hour, day = before.day;
        hour[min_b] = HAgg::combine_vector(after.minute);
        day[hour_b] = DAgg::combine_vector(hour);
        expect(after.hour == hour && after.day == day, name, "backfill rollups wrong", t);
    }

    r->add_sample(g, t);
    const auto next = state_of(r);
    expect(next.minute[(t - 5) % 60] == after.minute[(t - 5) % 60] &&
            next.minute[(t - 3) % 60] == a, name, "sample after backfill cleared seconds", t);
    expect(next.minute[t % 60] == Agg::combine_element(at_t, g), name,
            "sample after backfill lost the current second", t);
    expect(next.last_value == Agg::combine_element(at_t, g) && next.last_value_n1 == at_t, name,
            "sample after backfill has wrong last_value", t);

    for (time_t stale : {t - 60, t - 61, t - 120, t - 86400}) {
        r->add_sample(99, stale);
        expect(state_of(r) == next, name, "sample outside the minute ring changed the rrd", t);
    }

    r->update_before_serialize(true);
    for (time_t now : {t - 2, t - 100}) {
        Globalreg::globalreg->last_tv_sec = now;
        r->pre_serialize();
        r->post_serialize();
        expect(state_of(r) == next, name, "serializing behind the samples changed the rrd", t);
    }
}

// The first sample after a gap of more than a minute is kept
template<typename Rrd, typename Agg>
static void check_gap(const char *name, time_t t) {
    for (time_t gap : {61, 100, 3601, 90000}) {
        auto r = std::make_shared<Rrd>();
        r->add_sample(-40, t);
        r->add_sample(-60, t + gap);

        const auto s = state_of(r);
        bool rest_empty = true;
        for (size_t i = 0; i < s.minute.size(); i++) {
            if (i != (size_t) ((t + gap) % 60) && s.minute[i] != Agg::default_val())
                rest_empty = false;
        }
        expect(s.minute[(t + gap) % 60] == -60 && rest_empty, name, "sample after a gap lost", t + gap);
        expect(s.last_time == t + gap && s.last_value == -60 && s.last_value_n1 == -40, name,
                "sample after a gap has wrong last values", t + gap);
    }
}

template<typename M, typename H = M, typename D = M>
static void check_rrd(const char *name, time_t t) {
    check_backfill<kis_tracked_rrd<M, H, D>, M, H, D>(name, true, false, t);
    check_backfill<kis_tracked_rrd<M, H, D>, M, H, D>(name, true, true, t);
    check_gap<kis_tracked_rrd<M, H, D>, M>(name, t);
}

template<typename A>
static void check_minute_rrd(const char *name, time_t t) {
    check_backfill<kis_tracked_minute_rrd<A>, A>(name, false, false, t);
    check_gap<kis_tracked_minute_rrd<A>, A>(name, t);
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

    // Mid-minute, and backfills into the previous minute and hour
    for (time_t t : {(time_t) 20000 * 86400 + 30, (time_t) 20000 * 86400 + 3600 + 2}) {
        check_rrd<kis_tracked_rrd_default_aggregator>("rrd default", t);
        check_rrd<kis_tracked_rrd_default_aggregator, kis_tracked_rrd_prev_pos_extreme_aggregator,
            kis_tracked_rrd_prev_pos_extreme_aggregator>("rrd peak", t);
        check_rrd<kis_tracked_rrd_extreme_aggregator>("rrd extreme", t);
        check_rrd<kis_tracked_rrd_peak_signal_aggregator>("rrd peak signal", t);
        check_rrd<kis_tracked_rrd_max_signal_aggregator>("rrd max signal", t);
        check_rrd<kis_tracked_rrd_signal_range_aggregator<false>>("rrd min signal", t);
        check_rrd<kis_tracked_rrd_gauge_aggregator>("rrd gauge", t);

        check_minute_rrd<kis_tracked_rrd_default_aggregator>("minute rrd default", t);
        check_minute_rrd<kis_tracked_rrd_peak_signal_aggregator>("minute rrd peak signal", t);
        check_minute_rrd<kis_tracked_rrd_extreme_aggregator>("minute rrd extreme", t);
        check_minute_rrd<kis_tracked_rrd_gauge_aggregator>("minute rrd gauge", t);
    }

    if (failures != 0) {
        std::fprintf(stderr, "%d rrd backfill checks failed\n", failures);
        return 1;
    }
    std::puts("rrd backfill checks passed");
    return 0;
}
