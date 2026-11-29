/* libFuzzer harness for the client rate history cap and its reclaim (dot11_rate_history.h:
 * dot11_rate_holders, dot11_rate_state, dot11_rate_reclaim), modelled on the phy's packet path
 * and reclaim timer.  The input is a cap byte and a list of 3 byte records: an operation (an HT
 * frame from a client, a removed client, a reclaim pass, or a pass whose victims are freed
 * after later records, as when packet threads change devices between the pick and the free),
 * a client and a capture time step.  After every record: the cap count equals the histories
 * held and never exceeds the cap, every history has a live holder entry (adds never refuse; a
 * full list prunes inline), the holder list stays within twice the cap, and every pass picks the least recently active holders and frees only
 * the history it picked.
 *
 *   tools/unit.sh <tree> test/dot11_rate/evict_fuzz.cc dot11_rate_history.cc dot11_phy_rate.cc --flavor fuzz --time 60
 *
 * Built without KIS_UNIT_FUZZ it runs seeded random inputs instead, for the normal, asan and
 * ubsan flavors.
 */

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cerrno>
#include <cstdlib>
#include <memory>
#include <random>
#include <vector>

#include "dot11_rate_history.h"

namespace {

void fail(const char *what) {
    fprintf(stderr, "evict_fuzz: %s\n", what);
    abort();
}

constexpr size_t record_len = 3;
constexpr size_t clients = 32;
constexpr int64_t t0 = 1767225600;
constexpr int64_t now = t0 + int64_t{86400} * 2;

using holders_t = dot11_rate_holders<uint64_t>;

struct model {
    size_t cap = 1;
    std::atomic<size_t> counter{0};
    std::array<std::unique_ptr<dot11_rate_state>, clients> devices;
    holders_t holders;
    bool refused = false;
    uint64_t evicted = 0;

    dot11_phy_rate rate() const {
        dot11_phy_rate r;
        r.mode = dot11_phy_mode::ht;
        r.mcs = 7;
        r.nss = 1;
        r.bw_mhz = 20;
        r.rate_kbps = 65000;
        return r;
    }

    void frame(size_t c, int64_t ts, bool downlink) {
        auto& st = devices[c];

        if (st == nullptr) {
            auto t = dot11_rate_cap_token::acquire(counter, cap);

            if (!t) {
                if (counter.load() < cap)
                    fail("refused under the cap");
                refused = true;
                return;
            }

            auto s = std::make_unique<dot11_rate_state>(std::move(*t));

            // Never refuses: a full list prunes inline
            const auto live_before = holders.live();
            holders.add(c, s->activity);
            if (holders.live() != live_before + 1)
                fail("holder add did not list the client");

            st = std::move(s);
        }

        const auto before = st->activity->last_time.load();
        st->add(downlink ? dot11_rate_dir::downlink : dot11_rate_dir::uplink, rate(), ts, now);
        const auto after = st->activity->last_time.load();

        if (after < before)
            fail("activity went backwards");
        if (after != std::max(st->uplink.get_last_time(), st->downlink.get_last_time()))
            fail("activity is not the newest frame of either direction");
    }

    std::vector<holders_t::entry> pick() {
        const bool r = refused;
        refused = false;

        holders.prune();

        const auto n = dot11_rate_reclaim::to_free(r, counter.load(), cap);

        if (n == 0) {
            if (r && counter.load() >= cap)
                fail("refused with the cap full but nothing freed");
            return {};
        }

        if (!r || counter.load() < cap)
            fail("freeing with no refusal or with free slots");

        auto v = holders.oldest(n);

        // Against every live history: the picks are the n oldest
        std::vector<uint64_t> live_times;
        uint64_t newest_pick = 0;

        for (const auto& d : devices)
            if (d != nullptr)
                live_times.push_back(d->activity->last_time.load());

        if (v.size() != std::min(n, live_times.size()))
            fail("wrong number of victims");

        for (const auto& e : v) {
            if (e.key >= clients || devices[e.key] == nullptr || devices[e.key]->activity != e.activity)
                fail("victim is not a live history");
            newest_pick = std::max(newest_pick, e.activity->last_time.load());
        }

        size_t older = 0;
        for (auto t : live_times)
            if (t < newest_pick)
                older++;

        if (older >= v.size() && !v.empty())
            fail("a newer history was picked over an older one");

        return v;
    }

    void apply(const std::vector<holders_t::entry>& victims) {
        for (const auto& v : victims) {
            auto& d = devices[v.key];

            if (d == nullptr || d->activity != v.activity)
                continue;

            d.reset();
            evicted++;

            if (v.activity->held.load())
                fail("freed history still held");
        }
    }

    void check() {
        size_t held = 0;

        for (const auto& d : devices) {
            if (d == nullptr)
                continue;

            held++;

            if (!d->activity->held.load())
                fail("live history not held");
        }

        if (counter.load() != held)
            fail("cap count does not match histories");
        if (held > cap)
            fail("over the cap");
        if (holders.size() > cap * 2)
            fail("holder list over twice the cap");

        // Every live history has an entry: none is lost from the reclaim
        if (holders.live() != held)
            fail("holder entries do not match histories");
    }
};

void run(const uint8_t *data, size_t size) {
    if (size < 1)
        return;

    model m;
    m.cap = 1 + data[0] % 12;
    m.holders.set_max(m.cap * 2);
    data++;
    size--;

    int64_t ts = t0;
    std::vector<holders_t::entry> pending;
    size_t pending_left = 0;

    for (size_t off = 0; off + record_len <= size; off += record_len) {
        const uint8_t *p = data + off;
        const size_t c = p[1] % clients;

        // Mostly forward, sometimes back, as packet threads reorder frames
        ts += static_cast<int8_t>(p[2]);
        if (ts < t0)
            ts = t0;

        switch (p[0] % 8) {
            case 0:
            case 1:
            case 2:
            case 3:
                m.frame(c, ts, p[0] & 0x80);
                break;
            case 4:
                m.devices[c].reset();
                break;
            case 5:
                m.apply(m.pick());
                break;
            case 6:
                if (pending.empty()) {
                    pending = m.pick();
                    pending_left = p[1] % 8;
                }
                break;
            default:
                m.holders.prune();
                break;
        }

        if (!pending.empty() && pending_left-- == 0) {
            m.apply(pending);
            pending.clear();
        }

        m.check();
    }

    m.apply(pending);
    m.check();

    for (auto& d : m.devices)
        d.reset();

    if (m.counter.load() != 0)
        fail("cap count left after every device is removed");

    m.holders.prune();
    if (m.holders.size() != 0)
        fail("holder entries left after every device is removed");
}

}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    run(data, size);
    return 0;
}

#ifndef KIS_UNIT_FUZZ
int main(int argc, char **argv) {
    unsigned long runs = 20000;

    if (argc > 1) {
        char *end = nullptr;
        errno = 0;
        runs = strtoul(argv[1], &end, 10);
        if (errno != 0 || end == argv[1] || *end != '\0' || runs > 100'000'000) {
            fprintf(stderr, "evict_fuzz: run count must be a number up to 100000000\n");
            return 2;
        }
    }

    // Fixed seed: the same inputs every run, so a failure reproduces
    std::mt19937 rng(42);  // NOLINT(cert-msc32-c,cert-msc51-cpp)
    std::vector<uint8_t> buf;

    for (unsigned long i = 0; i < runs; i++) {
        buf.resize(1 + record_len * (rng() % 256));
        for (auto& b : buf)
            b = static_cast<uint8_t>(rng());

        run(buf.data(), buf.size());
    }

    printf("evict_fuzz: %lu random inputs passed\n", runs);
    return 0;
}
#endif
