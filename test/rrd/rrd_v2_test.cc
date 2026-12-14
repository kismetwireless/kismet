/* Late, stale and negative-time samples against a per-second model, deferred v2 rollups
 * against the eager history, and copies and moves of deferred histories.
 *   make test/rrd/rrd_v2_test && test/rrd/rrd_v2_test
 */

#include "globalregistry.h"
#include "rrd_v2.h"

#include <atomic>
#include <thread>

#include <cstdio>
#include <limits>
#include <map>
#include <random>
#include <sstream>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

static int failures = 0;

static void expect(bool ok, const char *rrd, const char *what, long detail) {
    if (ok)
        return;
    std::fprintf(stderr, "%s: %s (%ld)\n", rrd, what, detail);
    failures++;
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

template<typename M, typename H = M, typename D = M>
class rrd_probe : public kis_rrd_v2<M, H, D> {
public:
    using agg = M;
    static constexpr bool rollups = true;

    bool pending() const { return this->rollup_pending; }

    rrd_state state() const {
        return rrd_state{this->last_time, this->last_value, this->last_value_n1,
            {this->m_array.begin(), this->m_array.end()}, {this->h_array.begin(), this->h_array.end()},
            {this->d_array.begin(), this->d_array.end()}};
    }

    // The newest second's minute and hour are the rollups of the level below
    bool rollups_current() const {
        const auto t = this->last_time;
        return this->h_array[(t / 60) % 60] == M::combine(this->m_array.begin(), this->m_array.end()) &&
            this->d_array[(t / 3600) % 24] == H::combine(this->h_array.begin(), this->h_array.end());
    }
};

template<typename M>
class minute_probe : public kis_minute_rrd_v2<M> {
public:
    using agg = M;
    static constexpr bool rollups = false;

    rrd_state state() const {
        return rrd_state{this->last_time, this->last_value, this->last_value_n1,
            {this->m_array.begin(), this->m_array.end()}, {}, {}};
    }

    bool rollups_current() const { return true; }
};

template<typename Rrd>
static std::string serialize(Rrd& r, bool filtered = false) {
    json_adapter_v2::opts opts{false, [](const std::string& n) { return "\"" + n + "\""; }, false, {}};
    std::ostringstream os;
    if (filtered) {
        json_adapter_v2::field_group_map fields;
        fields["kismet.common.rrd.hour_vec"].rename = "hour";
        fields["kismet.common.rrd.day_vec"].rename = "day";
        r.filtered_as_json(os, &opts, fields);
    } else {
        r.as_json(os, &opts);
    }
    return os.str();
}

// Cross midnight with repeated or late samples still pending. Check raw
// history before any read can hide a missing flush at a bucket boundary.
template<typename Rrd>
static void check_deferred(const char *name) {
    constexpr time_t t = (time_t) 20000 * 86400 - 1;
    for (time_t lag : {0, 1, 59}) {
        Rrd eager, deferred;
        deferred.defer_same_second_rollups();
        eager.add_sample(1, t);
        deferred.add_sample(1, t);
        const auto before = deferred.state();
        for (double value : {4, 9}) {
            eager.add_sample(value, t - lag);
            deferred.add_sample(value, t - lag);
        }
        deferred.add_sample(99, t - 60);
        deferred.add_sample(99, -1);

        const auto expected = eager.state();
        const auto pending = deferred.state();
        expect(pending.minute == expected.minute && pending.last_time == expected.last_time &&
                pending.last_value == expected.last_value && pending.last_value_n1 == expected.last_value_n1,
                name, "deferral changed seconds or last values", lag);
        expect(deferred.pending() && pending.hour == before.hour && pending.day == before.day &&
                !deferred.rollups_current(),
                name, "rollups were not deferred", lag);

        for (time_t gap : {1, 60, 61, 3600, 3601, 86400, 86401}) {
            Rrd a, b;
            a = eager;
            b = deferred;
            a.add_sample(3, t + gap);
            b.add_sample(3, t + gap);
            expect(!b.pending() && a.state() == b.state(), name, "lost pending rollup on advance", gap);
        }

        for (time_t offset : {-1, 0, 1}) {
            Globalreg::globalreg->last_tv_sec = t + offset;
            for (bool filtered : {false, true}) {
                Rrd a, b;
                a = eager;
                b.defer_same_second_rollups();
                b = deferred;
                Rrd moved(std::move(b));
                expect(serialize(a, filtered) == serialize(moved, filtered),
                        name, "deferred JSON differs", offset);
                expect(!moved.pending() && a.state() == moved.state(), name, "stale rollups after read", offset);
                moved.add_sample(99, moved.state().last_time);
                expect(!moved.rollups_current(), name, "deferral lost after move or read", offset);
            }
        }

        eager.reset();
        deferred.reset();
        expect(!deferred.pending() && deferred.state() == eager.state(), name, "reset kept pending data", lag);
        for (double value : {1, 9}) {
            eager.add_sample(value, t);
            deferred.add_sample(value, t);
        }
        expect(!deferred.rollups_current(), name, "reset lost deferral", lag);
        expect(serialize(eager) == serialize(deferred) && eager.state() == deferred.state(),
                name, "read after reset lost pending data", lag);
    }
}

// Late samples land in their own second without moving the newest second; samples a minute
// or more old, negative times, and serializing with a clock behind the samples change nothing.
template<typename Rrd>
static void check_backfill(const char *name, time_t t) {
    using Agg = typename Rrd::agg;
    Rrd r;

    constexpr double a = 40, b = 60, c = 55, d = 70, e = 65, f = 50, g = 45;
    r.add_sample(a, t - 3);
    for (double v : {b, c, d, e})
        r.add_sample(v, t);

    const auto at_t = Agg::combine(Agg::combine(Agg::combine(b, c), d), e);
    const auto before = r.state();

    r.add_sample(f, t - 5);
    const auto after = r.state();
    expect(after.last_time == t, name, "backfill moved last_time", t % 60);
    expect(after.last_value == at_t && after.last_value_n1 == before.last_value_n1, name,
            "backfill changed last_value", t % 60);
    expect(after.minute[(t - 5) % 60] == Agg::combine(Agg::default_value(), f), name,
            "backfill not stored in its second", t % 60);
    expect(after.minute[t % 60] == at_t && after.minute[(t - 3) % 60] == a, name,
            "backfill changed other seconds", t % 60);
    expect(r.rollups_current(), name, "backfill rollups wrong", t % 60);

    r.add_sample(g, t);
    const auto next = r.state();
    expect(next.minute[(t - 5) % 60] == after.minute[(t - 5) % 60] &&
            next.minute[(t - 3) % 60] == a, name, "sample after backfill cleared seconds", t % 60);
    expect(next.minute[t % 60] == Agg::combine(at_t, g), name,
            "sample after backfill lost the current second", t % 60);
    expect(next.last_value == Agg::combine(at_t, g) && next.last_value_n1 == at_t, name,
            "sample after backfill has wrong last_value", t % 60);

    for (time_t stale : {t - 60, t - 61, t - 120, t - 86400}) {
        r.add_sample(99, stale);
        expect(r.state() == next, name, "sample a minute or more old changed the rrd", t - stale);
    }

    for (time_t now : {t - 2, t - 100}) {
        Globalreg::globalreg->last_tv_sec = now;
        serialize(r);
        expect(r.state() == next, name, "serializing behind the samples changed the rrd", t - now);
    }

    for (time_t neg : {(time_t) -1, (time_t) -59, std::numeric_limits<time_t>::min()}) {
        r.add_sample(99, neg);
        expect(r.state() == next, name, "negative time changed the rrd", (long) (neg % 60));
    }
}

// The first sample after a gap of more than a minute is kept
template<typename Rrd>
static void check_gap(const char *name, time_t t) {
    using Agg = typename Rrd::agg;

    for (time_t gap : {61, 100, 3601, 90000}) {
        Rrd r;
        r.add_sample(40, t);
        r.add_sample(60, t + gap);

        const auto s = r.state();
        bool rest_empty = true;
        for (size_t i = 0; i < s.minute.size(); i++) {
            if (i != (size_t) ((t + gap) % 60) && s.minute[i] != Agg::default_value())
                rest_empty = false;
        }
        expect(s.minute[(t + gap) % 60] == 60 && rest_empty, name, "sample after a gap lost", gap);
        expect(s.last_time == t + gap && s.last_value == 60 && s.last_value_n1 == 40, name,
                "sample after a gap has wrong last values", gap);
    }
}

// Random in-order, late, stale and gapped samples against a model keyed by absolute second
template<typename Rrd>
static void check_random(const char *name, unsigned seed) {
    using Agg = typename Rrd::agg;
    constexpr time_t window_s = 60;

    Rrd r;
    std::mt19937_64 rng(seed);
    std::map<time_t, double> secs;
    time_t newest = 0, t = (time_t) 20000 * 86400 + 17;
    double lv = Agg::default_value(), lv_n1 = Agg::default_value();
    const int failures_before = failures;

    for (int i = 0; i < 20000; i++) {
        const int k = (int) (rng() % 100);
        time_t st;
        if (k < 40) {
            st = t;
        } else if (k < 70) {
            t += (time_t) (rng() % 3);
            st = t;
        } else if (k < 88) {
            st = t - (time_t) (rng() % 70);
        } else if (k < 94) {
            t += (time_t) (rng() % 200);
            st = t;
        } else if (k < 97) {
            t += (time_t) (rng() % 5000);
            st = t;
        } else if (k < 99) {
            st = t - (time_t) (rng() % 90000);
        } else {
            t += 90000 + (time_t) (rng() % 10);
            st = t;
        }

        const double v = (double) (rng() % 90);
        r.add_sample(v, st);

        if (st < newest) {
            if (newest - st < window_s) {
                auto s = secs.find(st);
                secs[st] = Agg::combine(s == secs.end() ? Agg::default_value() : s->second, v);
            }
        } else if (st == newest) {
            auto s = secs.find(st);
            secs[st] = Agg::combine(s == secs.end() ? Agg::default_value() : s->second, v);
            lv_n1 = lv;
            lv = Agg::combine(lv, v);
        } else {
            secs[st] = v;
            newest = st;
            lv_n1 = lv;
            lv = v;
        }

        while (!secs.empty() && secs.begin()->first <= newest - window_s)
            secs.erase(secs.begin());

        const auto s = r.state();
        std::vector<double> minute(60, Agg::default_value());
        for (const auto& [sec, val] : secs)
            minute[sec % 60] = val;

        expect(s.last_time == newest, name, "last_time differs from the model", i);
        expect(s.last_value == lv && s.last_value_n1 == lv_n1, name, "last values differ from the model", i);
        expect(s.minute == minute, name, "minute differs from the model", i);
        expect(r.rollups_current(), name, "newest rollups stale", i);

        // Stop at the first divergence; later steps would only repeat it
        if (failures != failures_before)
            return;
    }
}

// Assignment keeps the target's deferral, and an eager target finishes a rollup the source
// still owed; a move takes the source's deferral and pending rollup.
template<typename Rrd>
static void check_assign(const char *name) {
    constexpr time_t t = (time_t) 20000 * 86400 + 30;
    Rrd eager, deferred;
    deferred.defer_same_second_rollups();
    for (double value : {1, 4}) {
        eager.add_sample(value, t);
        deferred.add_sample(value, t);
    }
    expect(deferred.pending(), name, "source rollup not pending", 0);

    Rrd to_eager;
    to_eager = deferred;
    expect(!to_eager.pending() && to_eager.state() == eager.state(), name, "eager target kept a pending rollup", 0);
    to_eager.add_sample(9, t);
    expect(to_eager.rollups_current(), name, "assignment turned on deferral", 0);

    Rrd to_deferred;
    to_deferred.defer_same_second_rollups();
    to_deferred = eager;
    to_deferred.add_sample(9, t);
    expect(to_deferred.pending() && !to_deferred.rollups_current(), name, "assignment turned off deferral", 0);

    const auto before_self = to_deferred.state();
    Rrd& self = to_deferred;
    to_deferred = self;
    expect(to_deferred.pending() && to_deferred.state() == before_self, name, "self-assignment changed history", 0);

    Rrd carried;
    carried.defer_same_second_rollups();
    carried = deferred;
    expect(carried.pending() && carried.state() == deferred.state(), name, "deferred target lost the pending rollup", 0);

    Rrd moved(std::move(carried));
    expect(moved.pending() && moved.state() == deferred.state(), name, "move lost the pending rollup", 0);
    moved.add_sample(3, t + 1);
    eager.add_sample(3, t + 1);
    expect(!moved.pending() && moved.state() == eager.state(), name, "carried rollup differs", 0);
    moved.add_sample(9, t + 1);
    expect(!moved.rollups_current(), name, "move lost deferral", 0);
}

// Copies and moves lock their source, and opposite assignments between two histories can't
// deadlock.  Run under TSan.
static void check_concurrent_copy() {
    using Rrd = rrd_probe<kis_rrd_v2_sum_aggregator>;
    constexpr time_t t = (time_t) 20000 * 86400;
    constexpr int samples = 20000;
    Rrd a, b, c;
    a.defer_same_second_rollups();
    std::atomic<bool> stop{false};

    std::thread writer([&]() {
        for (int i = 0; i < samples; ++i)
            a.add_sample(1, t + i / 8);
        stop = true;
    });
    std::thread forward([&]() {
        while (!stop) {
            b = a;
            c = b;
        }
    });
    std::thread backward([&]() {
        while (!stop) {
            b = c;
            Rrd moved(std::move(a));
            serialize(moved);
        }
    });
    writer.join();
    forward.join();
    backward.join();

    b = a;
    expect(serialize(a) == serialize(b), "rrd sum", "concurrent copy differs", 0);
}

template<typename Rrd>
static void check_all(const char *name) {
    if constexpr (Rrd::rollups) {
        check_deferred<Rrd>(name);
        check_assign<Rrd>(name);
    }

    // Mid-minute, and backfills into the previous minute and hour
    for (time_t t : {(time_t) 20000 * 86400 + 30, (time_t) 20000 * 86400 + 3600 + 2}) {
        check_backfill<Rrd>(name, t);
        check_gap<Rrd>(name, t);
    }

    for (unsigned seed : {1u, 2u, 3u})
        check_random<Rrd>(name, seed);
}

int main() {
    Globalreg::globalreg = new global_registry;

    check_all<rrd_probe<kis_rrd_v2_default_aggregator>>("rrd default");
    check_all<rrd_probe<kis_rrd_v2_sum_aggregator>>("rrd sum");
    check_all<rrd_probe<kis_rrd_v2_peak_aggregator>>("rrd peak");
    check_all<minute_probe<kis_rrd_v2_default_aggregator>>("minute rrd default");
    check_all<minute_probe<kis_rrd_v2_sum_aggregator>>("minute rrd sum");
    check_all<minute_probe<kis_rrd_v2_peak_aggregator>>("minute rrd peak");
    check_concurrent_copy();

    if (failures != 0) {
        std::fprintf(stderr, "%d rrd_v2 checks failed\n", failures);
        return 1;
    }
    std::puts("rrd_v2 checks passed");
    return 0;
}
