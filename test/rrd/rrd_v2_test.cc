/* Late, stale and negative-time samples in the v2 RRDs, against a per-second model.
 *   make test/rrd/rrd_v2_test && test/rrd/rrd_v2_test
 */

#include "globalregistry.h"
#include "rrd_v2.h"

#include <cstdio>
#include <limits>
#include <map>
#include <random>
#include <sstream>
#include <tuple>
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
static void serialize(Rrd& r) {
    json_adapter_v2::opts opts{false, [](const std::string& n) { return "\"" + n + "\""; }, false, {}};
    std::ostringstream os;
    r.as_json(os, &opts);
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

template<typename Rrd>
static void check_all(const char *name) {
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

    if (failures != 0) {
        std::fprintf(stderr, "%d rrd_v2 checks failed\n", failures);
        return 1;
    }
    std::puts("rrd_v2 checks passed");
    return 0;
}
