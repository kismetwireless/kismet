/*
    This file is part of Kismet

    Kismet is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

    Kismet is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with Kismet; if not, write to the Free Software
    Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
*/

#ifndef __DOT11_RATE_HISTORY_H__
#define __DOT11_RATE_HISTORY_H__

// Per-client history of the PHY rates of data frames, uplink (sent by the client to its AP)
// and downlink (sent by the AP to the client): the last hour by minute and the last day by
// hour, keyed by capture time.  Frames may arrive in any order within the last day (packet
// threads and sensors reorder them).  Fixed size, no allocation after construction.

#include "config.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <type_traits>
#include <utility>
#include <vector>

#include "dot11_phy_rate.h"
#include "macaddr.h"
#include "packet_ieee80211.h"

enum class dot11_rate_dir : uint8_t {
    none = 0, uplink = 1, downlink = 2,
};

// The parts of an 802.11 frame that decide which direction it counts in
struct dot11_rate_frame {
    ieee_80211_disttype distrib = distrib_unknown;
    int type = packet_unknown;
    int subtype = packet_sub_unknown;
    bool retry = false;
    mac_addr source;
    mac_addr dest;
    mac_addr bssid;
};

// Unicast data frames between a client and the AP the frame names: uplink when the client
// sent it to the DS, downlink when the AP sent it to the client.  Null data, retries,
// management, control, group addressed downlink, WDS and ad-hoc frames don't count.  ap is
// the device the caller pairs the client with, which must be the frame's BSSID.
dot11_rate_dir dot11_rate_direction(const dot11_rate_frame& f, const mac_addr& client, const mac_addr& ap);

// A client gets a history on its first rated HT or later frame; legacy only clients never do
bool dot11_rate_allocates(const dot11_phy_rate& r);

namespace dot11_rate_key_bits {
    constexpr unsigned int mode_shift = 0;
    constexpr uint32_t mode_mask = 0x07;
    constexpr unsigned int mcs_shift = 3;
    constexpr uint32_t mcs_mask = 0x0f;
    constexpr unsigned int nss_shift = 7;
    constexpr uint32_t nss_mask = 0x1f;
    constexpr unsigned int bw_shift = 12;
    constexpr uint32_t bw_mask = 0x0f;
    constexpr unsigned int gi_shift = 16;
    constexpr uint32_t gi_mask = 0x03;
    constexpr unsigned int ru_shift = 18;
    constexpr uint32_t ru_mask = 0x1f;
    constexpr uint32_t ht_mcs32 = 1U << 23;
    constexpr uint32_t dcm = 1U << 24;

    // Channel widths by key code; 0 is unknown
    constexpr std::array<uint16_t, 11> bw_by_code = {{ 0, 1, 2, 4, 8, 16, 20, 40, 80, 160, 320 }};

    constexpr uint32_t max_mode = static_cast<uint32_t>(dot11_phy_mode::s1g);
    constexpr uint32_t max_ru = static_cast<uint32_t>(dot11_ru::mru3x996_484);

    static_assert(bw_by_code.size() <= bw_mask + 1);
    static_assert(max_mode <= mode_mask);
    static_assert(max_ru <= ru_mask);
    static_assert(static_cast<uint32_t>(dot11_gi::gi_3_2) <= gi_mask);

    constexpr uint32_t bw_code(uint16_t bw_mhz) {
        for (size_t i = 1; i < bw_by_code.size(); i++)
            if (bw_by_code[i] == bw_mhz)
                return static_cast<uint32_t>(i);
        return 0;
    }
}

// Mode, MCS, streams, width, GI, RU and the HT MCS 32 and DCM flags packed in 25 bits; 0 for
// mode none or a mode out of range, which the history doesn't count
constexpr uint32_t dot11_rate_key(const dot11_phy_rate& r) {
    using namespace dot11_rate_key_bits;

    const auto mode = static_cast<uint32_t>(r.mode);

    if (mode == 0 || mode > max_mode)
        return 0;

    // Out of range RUs are the full channel, as unkey reads them
    const auto ru = static_cast<uint32_t>(r.ru_code) <= max_ru ? static_cast<uint32_t>(r.ru_code) : 0;

    uint32_t k = mode << mode_shift;

    k |= (uint32_t{r.mcs} & mcs_mask) << mcs_shift;
    k |= (uint32_t{r.nss} & nss_mask) << nss_shift;
    k |= bw_code(r.bw_mhz) << bw_shift;
    k |= (static_cast<uint32_t>(r.gi_code) & gi_mask) << gi_shift;
    k |= ru << ru_shift;

    if (r.flags & dot11_phy_flag::ht_mcs32)
        k |= ht_mcs32;
    if (r.flags & dot11_phy_flag::dcm)
        k |= dcm;

    return k;
}

// The rate fields of a key; rate_kbps is 0
constexpr dot11_phy_rate dot11_rate_unkey(uint32_t key) {
    using namespace dot11_rate_key_bits;

    dot11_phy_rate r;

    const auto mode = (key >> mode_shift) & mode_mask;

    if (mode > max_mode)
        return r;

    const auto ru = (key >> ru_shift) & ru_mask;
    const auto bw = (key >> bw_shift) & bw_mask;

    r.mode = static_cast<dot11_phy_mode>(mode);
    r.mcs = static_cast<uint8_t>((key >> mcs_shift) & mcs_mask);
    r.nss = static_cast<uint8_t>((key >> nss_shift) & nss_mask);
    r.bw_mhz = bw < bw_by_code.size() ? bw_by_code[bw] : 0;
    r.gi_code = static_cast<dot11_gi>((key >> gi_shift) & gi_mask);
    r.ru_code = ru <= max_ru ? static_cast<dot11_ru>(ru) : dot11_ru::full;

    if (key & ht_mcs32)
        r.flags |= dot11_phy_flag::ht_mcs32;
    if (key & dcm)
        r.flags |= dot11_phy_flag::dcm;

    return r;
}

static_assert(dot11_rate_key(dot11_phy_rate{}) == 0);
static_assert(dot11_rate_key(dot11_rate_unkey(dot11_rate_key_bits::mode_mask)) == 0);

struct dot11_rate_bucket {
    uint32_t frames = 0;
    uint32_t mean_kbps = 0;
    uint32_t max_kbps = 0;
    // dot11_rate_key of the most common rate
    uint32_t modal = 0;
};

static_assert(sizeof(dot11_rate_bucket) == 16);

enum class dot11_rate_added : uint8_t {
    // Counted, and the newest frame so far by capture time
    newest,
    counted,
    // Before the hour ring: more than hour_slots - 1 hours before the newest frame's hour
    late,
    // More than future_slack_s past wall time
    future,
    // At or before 2000-01-01
    invalid,
    // No rate (unknown or reserved MCS, more than one user)
    unrated,
};

class dot11_rate_history {
public:
    static constexpr size_t minute_slots = 60;
    static constexpr size_t hour_slots = 24;
    static constexpr uint64_t minute_s = 60;
    static constexpr uint64_t hour_s = 3600;
    static constexpr int64_t min_valid_ts = 946684800;
    static constexpr uint64_t future_slack_s = 300;
    static constexpr size_t modal_slots = 8;

    static_assert(minute_slots > 0 && hour_slots > 0);
    static_assert(hour_s % minute_s == 0);

    // At or before 2000-01-01; also catches negative times, such as a remote's 64-bit
    // seconds above 2^63
    static constexpr bool time_invalid(int64_t ts) {
        return ts <= min_valid_ts;
    }

    // More than future_slack_s past the server's wall time; a server whose own clock isn't
    // set can't tell
    static constexpr bool time_future(int64_t ts, int64_t now) {
        return now > min_valid_ts && ts > min_valid_ts &&
            static_cast<uint64_t>(ts) > static_cast<uint64_t>(now) + future_slack_s;
    }

    // A capture time add() can count
    static constexpr bool time_ok(int64_t ts, int64_t now) {
        return !time_invalid(ts) && !time_future(ts, now);
    }

    // ts is the capture time, now the server's wall time (0 or invalid skips the future check).
    // Any rated frame counts, legacy ones included; only creating a history needs HT or later
    // (dot11_rate_allocates).  Frames out of order count as they would in capture order: in
    // their minute while it's in the minute ring, and in their hour while it's in the hour
    // ring, with exact frames, mean and max.  The most common rate of a bucket that was
    // already closed is a majority vote (stored_bucket), so it may be approximate.
    dot11_rate_added add(const dot11_phy_rate& r, int64_t ts, int64_t now);

    struct view_t {
        // Seconds of the first bucket; 0 when nothing was counted
        uint64_t minute_start = 0;
        uint64_t hour_start = 0;
        // Oldest first, ending at the minute and hour of the newest counted frame (capture
        // time), not at the server's time: an idle client keeps its last hour and day
        std::array<dot11_rate_bucket, minute_slots> minutes{};
        std::array<dot11_rate_bucket, hour_slots> hours{};
    };

    // The rings with the open minutes and hour folded in
    view_t view() const;

    uint64_t get_last_time() const { return last_time; }
    uint64_t get_late() const { return late; }
    uint64_t get_future() const { return future; }
    uint64_t get_invalid() const { return invalid; }
    uint64_t get_unrated() const { return unrated; }

    // Misra-Gries summary of the most common rate keys
    struct modal_table {
        struct entry {
            uint32_t key = 0;
            uint32_t count = 0;
        };

        std::array<entry, modal_slots> e{};

        void add(uint32_t key, uint64_t weight);
        // 0 when every count was cancelled out
        uint32_t top() const;
    };

    // A closed bucket, with the remainder of its rate sum over its frames so later frames keep
    // the mean exact, and a Boyer-Moore vote count for its most common rate: a bucket that
    // closed with frames keeps its rate unless later frames outnumber them, and one that
    // closed empty reports any strict majority of its later frames
    struct stored_bucket {
        dot11_rate_bucket b;
        uint32_t rem_kbps = 0;
        uint32_t modal_votes = 0;

        void add_frame(uint32_t kbps, uint32_t key);
    };

    struct accum {
        uint64_t slot = 0;
        uint64_t frames = 0;
        uint64_t sum_kbps = 0;
        uint32_t max_kbps = 0;
        uint32_t last_key = 0;
        modal_table modal;

        void add_frame(uint32_t kbps, uint32_t key);
        // A closed minute into an hour
        void merge(const accum& m);
        dot11_rate_bucket bucket() const;
        stored_bucket stored() const;
    };

private:
    void close_minute(const accum& m);
    void close_hour();
    // The open hour for hour h, closing the open one and opening h when h is newer; nullptr
    // when h is already closed into the hour ring
    accum *hour_for(uint64_t h);
    // A frame older than the open minutes; false when its hour is before the hour ring
    bool add_closed(uint64_t minute, uint32_t kbps, uint32_t key);

    std::array<stored_bucket, minute_slots> minute_ring{};
    std::array<stored_bucket, hour_slots> hour_ring{};

    // Open minutes: cur and the one before it; older minutes in the ring take frames too
    accum cur;
    accum prev;
    accum hour;

    // Slot numbers of the newest closed minute and hour in the rings
    uint64_t minute_newest = 0;
    uint64_t hour_newest = 0;

    uint64_t last_time = 0;
    uint64_t late = 0;
    uint64_t future = 0;
    uint64_t invalid = 0;
    uint64_t unrated = 0;

    bool started = false;
    bool minute_ring_used = false;
    bool hour_ring_used = false;
    bool hour_open = false;
};

// Copied freely by readers; holds no ownership
static_assert(std::is_trivially_copyable_v<dot11_rate_history>);
static_assert(sizeof(dot11_rate_history) <= 2400);

// One count of the process-wide number of clients with a history.  Acquire refuses at the
// cap; the count is released once, when the token holding it is destroyed.
class dot11_rate_cap_token {
public:
    static std::optional<dot11_rate_cap_token> acquire(std::atomic<size_t>& counter, size_t cap);

    dot11_rate_cap_token(const dot11_rate_cap_token&) = delete;
    dot11_rate_cap_token& operator=(const dot11_rate_cap_token&) = delete;

    dot11_rate_cap_token(dot11_rate_cap_token&& o) noexcept :
        counter{o.counter} {
        o.counter = nullptr;
    }

    dot11_rate_cap_token& operator=(dot11_rate_cap_token&& o) noexcept {
        if (this != &o) {
            release();
            counter = o.counter;
            o.counter = nullptr;
        }
        return *this;
    }

    ~dot11_rate_cap_token() {
        release();
    }

private:
    explicit dot11_rate_cap_token(std::atomic<size_t>& c) :
        counter{&c} { }

    void release() noexcept {
        // Release pairs with acquire(): a reused slot sees the old state's held=false, so a
        // prune never keeps more live entries than the cap
        if (counter != nullptr)
            counter->fetch_sub(1, std::memory_order_release);
        counter = nullptr;
    }

    std::atomic<size_t> *counter = nullptr;
};

// Clients holding a history, server wide
std::atomic<size_t>& dot11_rate_clients();

// Capture time of the newest frame a client's history counted in either direction, shared
// with the list of history holders so the cap can pick the least recently active clients
// without taking their device locks.  Written under the device lock; held goes false when
// the history is freed.  Relaxed: a stale value only changes which client is picked, and the
// device's own state is checked under its lock before it's freed.
struct dot11_rate_activity {
    std::atomic<uint64_t> last_time{0};
    std::atomic<bool> held{true};

    // One writer at a time, the device lock holder
    void note(uint64_t t) {
        if (t > last_time.load(std::memory_order_relaxed))
            last_time.store(t, std::memory_order_relaxed);
    }
};

struct dot11_rate_state {
    explicit dot11_rate_state(dot11_rate_cap_token&& t) :
        token{std::move(t)},
        activity{std::make_shared<dot11_rate_activity>()} { }

    ~dot11_rate_state() {
        activity->held.store(false, std::memory_order_relaxed);
    }

    dot11_rate_state(const dot11_rate_state&) = delete;
    dot11_rate_state& operator=(const dot11_rate_state&) = delete;

    // Counts the frame in dir's history and notes it in activity when it's that direction's
    // newest; dir is uplink or downlink
    dot11_rate_added add(dot11_rate_dir dir, const dot11_phy_rate& r, int64_t ts, int64_t now);

    dot11_rate_cap_token token;
    // Never null
    const std::shared_ptr<dot11_rate_activity> activity;
    dot11_rate_history uplink;
    dot11_rate_history downlink;
};

namespace dot11_rate_reclaim {
    // Histories freed per reclaim pass once the cap is hit, as a percentage of the cap: enough
    // for new clients to get one within a pass or two, few enough that a burst of new clients
    // doesn't wipe the histories of clients that are still active
    constexpr size_t batch_pct = 2;

    constexpr size_t batch(size_t cap) {
        return std::max<size_t>(1, cap / 100 * batch_pct + cap % 100 * batch_pct / 100);
    }

    // Histories a pass frees: none unless a client was refused one since the last pass (a full
    // cap with no new clients keeps every history) and every slot is still taken (slots freed
    // since the refusal, such as by device expiry, go to the refused clients first).  How many
    // clients wait isn't counted, as that would write per refused frame, so a full cap frees
    // the batch.
    constexpr size_t to_free(bool refused, size_t holders, size_t cap) {
        return refused && holders >= cap ? batch(cap) : 0;
    }

    static_assert(batch(0) == 1 && batch(3) == 1 && batch(50) == 1 && batch(100) == 2);
    static_assert(batch(5000) == 100 && batch(1'000'000) == 20'000);
    static_assert(batch(std::numeric_limits<size_t>::max()) > 0);
}

// Clients holding a history, keyed by K (the device key), for the cap to free the least
// recently active ones.  Not thread safe: the owner locks it.  Entries whose history was freed
// (device removed, or evicted) stay until prune().  Both buffers are reserved for max_entries
// up front; the owner sizes max_entries above the most histories that can be held at once
// (twice the cap), so a full list always prunes to below it and neither add() nor prune()
// allocates.
template<typename K>
class dot11_rate_holders {
public:
    struct entry {
        K key;
        std::shared_ptr<dot11_rate_activity> activity;
    };

    explicit dot11_rate_holders(size_t max = 0) {
        set_max(max);
    }

    dot11_rate_holders(const dot11_rate_holders&) = delete;
    dot11_rate_holders& operator=(const dot11_rate_holders&) = delete;

    void set_max(size_t max) {
        max_entries = max;
        entries.reserve(max);
        spare.reserve(max);
    }

    // Always lists the entry.  A full list is pruned first: with at most half its entries held,
    // that frees at least half, so the prune runs at most once per max_entries / 2 adds
    // (amortized O(1)).  Only a list holding max_entries live histories, which the owner's
    // sizing rules out, would grow past its reserve and allocate.
    void add(const K& key, std::shared_ptr<dot11_rate_activity> a) {
        if (entries.size() >= max_entries)
            prune();

        entries.push_back(entry{key, std::move(a)});
    }

    // Drops entries whose history was freed, keeping the order; returns how many.  Moved into
    // the spare buffer rather than erased in place, as device_key has no copy assignment of
    // its own.
    size_t prune() {
        const auto before = entries.size();

        if (std::all_of(entries.begin(), entries.end(), held))
            return 0;

        spare.clear();

        for (auto& e : entries)
            if (held(e))
                spare.emplace_back(std::move(e));

        entries.swap(spare);
        spare.clear();

        return before - entries.size();
    }

    // Up to n entries that still hold a history, least recently active first; ties in list
    // order.  Times are copied first, since writers may change them while this sorts.
    std::vector<entry> oldest(size_t n) const {
        std::vector<std::pair<uint64_t, size_t>> order;
        order.reserve(entries.size());

        for (size_t i = 0; i < entries.size(); i++) {
            if (held(entries[i]))
                order.emplace_back(entries[i].activity->last_time.load(std::memory_order_relaxed), i);
        }

        n = std::min(n, order.size());

        std::partial_sort(order.begin(), order.begin() + static_cast<std::ptrdiff_t>(n), order.end());

        std::vector<entry> ret;
        ret.reserve(n);

        for (size_t i = 0; i < n; i++)
            ret.push_back(entries[order[i].second]);

        return ret;
    }

    size_t size() const {
        return entries.size();
    }

    // Entries that still hold a history
    size_t live() const {
        return static_cast<size_t>(std::count_if(entries.begin(), entries.end(), held));
    }

private:
    static bool held(const entry& e) {
        return e.activity != nullptr && e.activity->held.load(std::memory_order_relaxed);
    }

    size_t max_entries = 0;
    std::vector<entry> entries;
    std::vector<entry> spare;
};

#endif
