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

#include "config.h"

#include <algorithm>
#include <limits>

#include "dot11_rate_history.h"

namespace {
    // The I/G bit of the first address byte, where mac_addr keeps it
    constexpr uint64_t mac_group_bit = uint64_t{1} << ((MAC_LEN_MAX - 1) * 8);

    constexpr bool is_group(const mac_addr& m) {
        return (m.longmac & mac_group_bit) != 0;
    }

    // Data subtypes with a frame body; null data and the CF-only subtypes have none
    constexpr bool carries_data(int subtype) {
        switch (subtype) {
            case packet_sub_data:
            case packet_sub_data_cf_ack:
            case packet_sub_data_cf_poll:
            case packet_sub_data_cf_ack_poll:
            case packet_sub_data_qos_data:
            case packet_sub_data_qos_data_cf_ack:
            case packet_sub_data_qos_data_cf_poll:
            case packet_sub_data_qos_data_cf_ack_poll:
                return true;
            default:
                return false;
        }
    }

    constexpr uint64_t sat_add(uint64_t a, uint64_t b) {
        const auto r = a + b;
        return r < a ? std::numeric_limits<uint64_t>::max() : r;
    }

    constexpr uint32_t sat_add32(uint32_t a, uint32_t b) {
        const uint64_t r = uint64_t{a} + b;
        return static_cast<uint32_t>(std::min<uint64_t>(r, std::numeric_limits<uint32_t>::max()));
    }

    using stored_bucket = dot11_rate_history::stored_bucket;

    // Close slot into a ring whose newest slot is newest, clearing the skipped ones (at most
    // the ring's size); a slot at or before the newest is never written
    template<size_t N>
    bool ring_close(std::array<stored_bucket, N>& ring, uint64_t& newest, bool& used,
            uint64_t slot, const stored_bucket& b) {
        if (used) {
            if (slot <= newest)
                return false;

            const auto n = std::min<uint64_t>(slot - newest - 1, N);

            for (uint64_t i = 1; i <= n; i++)
                ring[(slot - i) % N] = {};
        }

        ring[slot % N] = b;
        newest = slot;
        used = true;

        return true;
    }

    // A frame for slot: in place when the ring holds it, or closed as the new newest slot
    // when it's after the newest; false when it's older than the ring
    template<size_t N>
    bool ring_add(std::array<stored_bucket, N>& ring, uint64_t& newest, bool& used,
            uint64_t slot, uint32_t kbps, uint32_t key) {
        if (used && slot <= newest) {
            if (newest - slot >= N)
                return false;

            ring[slot % N].add_frame(kbps, key);
            return true;
        }

        stored_bucket b;
        b.add_frame(kbps, key);

        return ring_close(ring, newest, used, slot, b);
    }

    // The N slots ending at end, oldest first
    template<size_t N>
    void ring_view(const std::array<stored_bucket, N>& ring, uint64_t newest, bool used,
            uint64_t end, std::array<dot11_rate_bucket, N>& out) {
        out.fill({});

        if (!used)
            return;

        for (size_t i = 0; i < N; i++) {
            if (end + i < N - 1)
                continue;

            const uint64_t s = end + i - (N - 1);

            if (s <= newest && newest - s < N)
                out[i] = ring[s % N].b;
        }
    }
}

dot11_rate_dir dot11_rate_direction(const dot11_rate_frame& f, const mac_addr& client, const mac_addr& ap) {
    if (f.type != packet_data || f.retry || !carries_data(f.subtype))
        return dot11_rate_dir::none;

    if (ap != f.bssid || client == f.bssid || is_group(client))
        return dot11_rate_dir::none;

    if (f.distrib == distrib_to && f.source == client)
        return dot11_rate_dir::uplink;

    if (f.distrib == distrib_from && f.dest == client)
        return dot11_rate_dir::downlink;

    return dot11_rate_dir::none;
}

bool dot11_rate_allocates(const dot11_phy_rate& r) {
    if (r.rate_kbps == 0)
        return false;

    switch (r.mode) {
        case dot11_phy_mode::ht:
        case dot11_phy_mode::vht:
        case dot11_phy_mode::he:
        case dot11_phy_mode::eht:
        case dot11_phy_mode::s1g:
            return true;
        default:
            return false;
    }
}

void dot11_rate_history::modal_table::add(uint32_t key, uint64_t weight) {
    if (key == 0 || weight == 0)
        return;

    auto w = static_cast<uint32_t>(std::min<uint64_t>(weight, std::numeric_limits<uint32_t>::max()));

    for (auto& x : e) {
        if (x.count != 0 && x.key == key) {
            x.count = sat_add32(x.count, w);
            return;
        }
    }

    for (auto& x : e) {
        if (x.count == 0) {
            x = {key, w};
            return;
        }
    }

    // Full: take the smallest count (or the whole weight) off every entry and the new key;
    // what remains of the new key's weight takes a slot that reached 0
    uint32_t smallest = e[0].count;
    for (const auto& x : e)
        smallest = std::min(smallest, x.count);

    const auto d = std::min(smallest, w);

    for (auto& x : e)
        x.count -= d;

    w -= d;

    if (w == 0)
        return;

    for (auto& x : e) {
        if (x.count == 0) {
            x = {key, w};
            return;
        }
    }
}

uint32_t dot11_rate_history::modal_table::top() const {
    uint32_t key = 0;
    uint32_t count = 0;

    for (const auto& x : e) {
        if (x.count > count) {
            key = x.key;
            count = x.count;
        }
    }

    return key;
}

void dot11_rate_history::accum::add_frame(uint32_t kbps, uint32_t key) {
    frames = sat_add(frames, 1);
    sum_kbps = sat_add(sum_kbps, kbps);
    max_kbps = std::max(max_kbps, kbps);
    last_key = key;
    modal.add(key, 1);
}

void dot11_rate_history::accum::merge(const accum& m) {
    if (m.frames == 0)
        return;

    frames = sat_add(frames, m.frames);
    sum_kbps = sat_add(sum_kbps, m.sum_kbps);
    max_kbps = std::max(max_kbps, m.max_kbps);
    last_key = m.last_key;

    // The whole table, so an hour with at most modal_slots rates has exact counts
    for (const auto& x : m.modal.e)
        if (x.count != 0)
            modal.add(x.key, x.count);
}

dot11_rate_bucket dot11_rate_history::accum::bucket() const {
    dot11_rate_bucket b;

    if (frames == 0)
        return b;

    b.frames = static_cast<uint32_t>(std::min<uint64_t>(frames, std::numeric_limits<uint32_t>::max()));
    // Only a saturated sum could put the mean over the max
    b.mean_kbps = static_cast<uint32_t>(std::min<uint64_t>(sum_kbps / frames, max_kbps));
    b.max_kbps = max_kbps;

    const auto t = modal.top();
    b.modal = t != 0 ? t : last_key;

    return b;
}

dot11_rate_history::stored_bucket dot11_rate_history::accum::stored() const {
    stored_bucket s;

    s.b = bucket();

    // Only when the mean is the exact quotient; a saturated count or sum has none
    if (frames != 0 && frames == s.b.frames && sum_kbps / frames == s.b.mean_kbps)
        s.rem_kbps = static_cast<uint32_t>(sum_kbps % frames);

    s.modal_votes = s.b.frames;

    return s;
}

void dot11_rate_history::stored_bucket::add_frame(uint32_t kbps, uint32_t key) {
    if (b.frames == 0) {
        b = {1, kbps, kbps, key};
        rem_kbps = 0;
        modal_votes = 1;
        return;
    }

    if (key == b.modal) {
        modal_votes = sat_add32(modal_votes, 1);
    } else if (modal_votes == 0) {
        b.modal = key;
        modal_votes = 1;
    } else {
        modal_votes--;
    }

    b.max_kbps = std::max(b.max_kbps, kbps);

    if (b.frames == std::numeric_limits<uint32_t>::max())
        return;

    // At most 2^32 frames of max_phy_rate_kbps, well inside 64 bits
    const uint64_t sum = uint64_t{b.mean_kbps} * b.frames + rem_kbps + kbps;

    b.frames++;
    b.mean_kbps = static_cast<uint32_t>(std::min<uint64_t>(sum / b.frames, b.max_kbps));
    rem_kbps = static_cast<uint32_t>(sum % b.frames);
}

dot11_rate_history::accum *dot11_rate_history::hour_for(uint64_t h) {
    if (hour_open && h > hour.slot)
        close_hour();

    if (!hour_open) {
        if (hour_ring_used && h <= hour_newest)
            return nullptr;

        hour = accum{};
        hour.slot = h;
        hour_open = true;
    }

    return h == hour.slot ? &hour : nullptr;
}

void dot11_rate_history::close_minute(const accum& m) {
    if (!ring_close(minute_ring, minute_newest, minute_ring_used, m.slot, m.stored()))
        return;

    if (m.frames == 0)
        return;

    // The open minutes are never older than the open hour
    if (auto *a = hour_for(m.slot / (hour_s / minute_s)))
        a->merge(m);
}

void dot11_rate_history::close_hour() {
    ring_close(hour_ring, hour_newest, hour_ring_used, hour.slot, hour.stored());
    hour_open = false;
}

bool dot11_rate_history::add_closed(uint64_t minute, uint32_t kbps, uint32_t key) {
    constexpr uint64_t per_hour = hour_s / minute_s;

    const uint64_t h = minute / per_hour;

    if (h + (hour_slots - 1) < cur.slot / per_hour)
        return false;

    if (auto *a = hour_for(h))
        a->add_frame(kbps, key);
    else if (!ring_add(hour_ring, hour_newest, hour_ring_used, h, kbps, key))
        return false;

    // A minute before the minute ring counts only in its hour, as it would in capture order
    if (minute + (minute_slots - 1) >= cur.slot)
        ring_add(minute_ring, minute_newest, minute_ring_used, minute, kbps, key);

    return true;
}

dot11_rate_added dot11_rate_history::add(const dot11_phy_rate& r, int64_t ts, int64_t now) {
    const auto key = dot11_rate_key(r);

    if (r.rate_kbps == 0 || key == 0) {
        unrated++;
        return dot11_rate_added::unrated;
    }

    if (time_invalid(ts)) {
        invalid++;
        return dot11_rate_added::invalid;
    }

    if (time_future(ts, now)) {
        future++;
        return dot11_rate_added::future;
    }

    const auto t = static_cast<uint64_t>(ts);

    const uint64_t minute = t / minute_s;

    if (!started) {
        cur = accum{};
        cur.slot = minute;
        prev = accum{};
        prev.slot = minute - 1;
        started = true;
    } else if (minute > cur.slot) {
        close_minute(prev);

        if (minute == cur.slot + 1) {
            prev = cur;
        } else {
            close_minute(cur);
            prev = accum{};
            prev.slot = minute - 1;
        }

        cur = accum{};
        cur.slot = minute;
    }

    accum *a = nullptr;

    if (minute == cur.slot)
        a = &cur;
    else if (minute == prev.slot)
        a = &prev;

    const auto kbps = std::min(r.rate_kbps, max_phy_rate_kbps);

    // Older than the open minutes, so older than the newest frame too
    if (a == nullptr) {
        if (!add_closed(minute, kbps, key)) {
            late++;
            return dot11_rate_added::late;
        }

        return dot11_rate_added::counted;
    }

    a->add_frame(kbps, key);

    const bool is_newest = t >= last_time;
    last_time = std::max(last_time, t);

    return is_newest ? dot11_rate_added::newest : dot11_rate_added::counted;
}

dot11_rate_history::view_t dot11_rate_history::view() const {
    view_t v;

    if (!started)
        return v;

    auto f = *this;

    f.close_minute(f.prev);
    f.close_minute(f.cur);

    if (f.hour_open)
        f.close_hour();

    const uint64_t end_minute = cur.slot;
    const uint64_t end_hour = cur.slot / (hour_s / minute_s);

    ring_view(f.minute_ring, f.minute_newest, f.minute_ring_used, end_minute, v.minutes);
    ring_view(f.hour_ring, f.hour_newest, f.hour_ring_used, end_hour, v.hours);

    // Capture times are past 2000, so the rings never start before 0
    v.minute_start = (end_minute - (minute_slots - 1)) * minute_s;
    v.hour_start = (end_hour - (hour_slots - 1)) * hour_s;

    return v;
}

std::optional<dot11_rate_cap_token> dot11_rate_cap_token::acquire(std::atomic<size_t>& counter, size_t cap) {
    auto n = counter.load(std::memory_order_relaxed);

    do {
        if (n >= cap)
            return std::nullopt;
    } while (!counter.compare_exchange_weak(n, n + 1, std::memory_order_acquire, std::memory_order_relaxed));

    return dot11_rate_cap_token{counter};
}

dot11_rate_added dot11_rate_state::add(dot11_rate_dir dir, const dot11_phy_rate& r, int64_t ts, int64_t now) {
    auto& h = dir == dot11_rate_dir::uplink ? uplink : downlink;

    const auto added = h.add(r, ts, now);

    if (added == dot11_rate_added::newest)
        activity->note(h.get_last_time());

    return added;
}

std::atomic<size_t>& dot11_rate_clients() {
    static std::atomic<size_t> clients{0};
    return clients;
}
