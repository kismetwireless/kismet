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

#ifndef __ITS_HAZARD_H__
#define __ITS_HAZARD_H__

// DENM hazard warnings (EN 302 637-3) heard on the air, one per actionId: active, or ended by a
// cancellation, a negation, the end of their validity, their station being dropped as spoofed,
// or eviction from a full table.  Anyone can send any actionId (signatures aren't verified), so
// the table is capped per sending station and in total, and every change is queued as an event
// for the owner to publish.
//
// Times are packet times in unix microseconds.  Expiry runs on an ITS clock: the newest packet
// time heard, advanced by steady time since, so a fast replay expires warnings as its packet
// times pass them and an idle live server as wall time does.
//
// Pure: no tracker, no globals, no locking; the owner serializes every call.  The station key is
// the owner's device key type, compared only with <=>.

#include <algorithm>
#include <array>
#include <compare>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <map>
#include <set>
#include <string_view>
#include <utility>
#include <vector>

namespace its_hazard {

using mac = std::array<uint8_t, 6>;

constexpr uint64_t usec_per_ms = 1'000;
constexpr uint64_t usec_per_s = 1'000'000;

// TimestampIts (TS 102 894-2): ms since 2004-01-01 00:00:00 UTC, counting the leap seconds since
// then (TAI - UTC grew by 5 s from 2004 to 2017), 42 bits
constexpr uint64_t its_epoch_unix_s = 1072915200;
constexpr uint64_t its_leap_s = 5;
constexpr uint64_t timestamp_its_max = 4398046511103;
constexpr uint64_t validity_max_s = 86400;

// How far a sender's clock and the capture clock may disagree
constexpr uint64_t skew_usec = 60 * usec_per_s;
// Ended warnings are kept this long, so late repetitions don't raise them again
constexpr uint64_t ended_retain_usec = 60 * usec_per_s;
// Warnings one station may have created and that are still in the table
constexpr size_t max_per_station = 32;
// Events waiting for the owner; the owner drains them once a second.  New and changed events
// stop at max_pending_events; ended ones may use max_pending_ended more, so a flood of new
// warnings never drops an end
constexpr size_t max_pending_events = 1024;
constexpr size_t max_pending_ended = 1024;
constexpr size_t default_max_entries = 1024;
constexpr size_t limit_max_entries = 65536;
// An event position moving less than this updates the warning without a changed event
constexpr double change_move_m = 50.0;

// A TimestampIts in unix microseconds; past timestamp_its_max saturates (never a valid time)
constexpr uint64_t its_to_unix_usec(uint64_t its_ms) {
    if (its_ms > timestamp_its_max)
        return std::numeric_limits<uint64_t>::max();

    return its_ms * usec_per_ms + (its_epoch_unix_s - its_leap_s) * usec_per_s;
}

// Whether a DENM can be tracked, and when it ends
enum class freshness : uint8_t {
    ok,
    // Its reference or detection time is past its packet time by more than the skew
    future,
    // Its validity ended before it was heard: replayed, or very late
    stale,
};

struct timing {
    freshness f = freshness::stale;
    // When the warning ends, in packet time; valid with freshness::ok
    uint64_t end_usec = 0;
};

// The validity of a DENM heard at pkt_usec.  validityDuration counts from detectionTime
// (EN 302 637-3 V1.3.1 clause 8.2.1.5).  The time left is taken on the sender's own clock
// (detection + validity - reference) so an offset between its clock and the capture's cancels;
// when the two agree, the end is also held to the absolute one.
timing denm_timing(uint64_t detection_ms, uint64_t reference_ms, uint32_t validity_s, uint64_t pkt_usec);

// Distance in metres between two positions in 1/10 micro degree (short-range approximation)
double distance_m(int32_t lat1, int32_t lon1, int32_t lat2, int32_t lon2);

enum class state : uint8_t {
    active,
    cancelled,
    negated,
    expired,
    // Its station was dropped as a spoofed ITS station
    revoked,
    // Pushed out of a full table
    evicted,
};

constexpr std::string_view state_name(state s) {
    switch (s) {
        case state::active:
            return "active";
        case state::cancelled:
            return "cancelled";
        case state::negated:
            return "negated";
        case state::expired:
            return "expired";
        case state::revoked:
            return "revoked";
        case state::evicted:
            return "evicted";
    }

    return "";
}

enum class change : uint8_t {
    added,
    changed,
    ended,
};

constexpr std::string_view change_name(change c) {
    switch (c) {
        case change::added:
            return "new";
        case change::changed:
            return "changed";
        case change::ended:
            return "ended";
    }

    return "";
}

// its.denm.termination values (dot11_its::denm_termination)
constexpr uint8_t termination_none = 0;
constexpr uint8_t termination_cancel = 1;
constexpr uint8_t termination_negate = 2;

// The fields of a DENM the table keeps, raw units
struct denm_in {
    uint32_t originator = 0;
    uint16_t sequence = 0;
    uint8_t termination = termination_none;
    uint64_t detection_time = 0;
    uint64_t reference_time = 0;
    uint32_t validity_s = 0;
    bool cause_valid = false;
    uint8_t cause = 0;
    uint8_t subcause = 0;
    bool event_position_valid = false;
    int32_t event_lat = 0;
    int32_t event_lon = 0;
};

// The station that sent a DENM, and its own position when it did
template<typename Key>
struct station {
    Key key{};
    mac addr{};
    uint8_t type = 0;
    bool position_valid = false;
    int32_t lat = 0;
    int32_t lon = 0;
};

template<typename Key>
struct hazard {
    uint32_t originator = 0;
    uint16_t sequence = 0;
    state st = state::active;

    // The newest DENM applied (for an ended warning, the terminating DENM's reference time)
    uint64_t detection_time = 0;
    uint64_t reference_time = 0;
    uint32_t validity_s = 0;
    bool cause_valid = false;
    uint8_t cause = 0;
    uint8_t subcause = 0;
    bool event_position_valid = false;
    int32_t event_lat = 0;
    int32_t event_lon = 0;

    // The event position in the last new or changed event; moves are measured from it, so
    // small steps add up to a change
    bool announced_position_valid = false;
    int32_t announced_lat = 0;
    int32_t announced_lon = 0;

    // Packet times: first and last heard, when this reference time was first heard, when it
    // ends (or ended)
    uint64_t first_usec = 0;
    uint64_t last_usec = 0;
    uint64_t anchor_usec = 0;
    uint64_t end_usec = 0;

    // The station of the newest DENM applied, and that DENM's packet time
    station<Key> link;
    uint64_t link_usec = 0;

    // The station whose DENM created it, for the per-station cap
    Key creator{};

    bool terminated = false;
    mac terminated_by{};

    // Changed events so far
    uint32_t revision = 0;
};

template<typename Key>
struct event {
    change what = change::added;
    hazard<Key> h;
};

struct counters {
    // New warnings refused by the per-station cap
    uint64_t refused = 0;
    // Active warnings pushed out of a full table
    uint64_t evicted = 0;
    uint64_t stale = 0;
    uint64_t future = 0;
    // DENMs older than the warning's newest (reference time), ignored
    uint64_t older = 0;
    // Cancellations and negations of warnings not active here
    uint64_t unmatched = 0;
    uint64_t events_dropped = 0;
};

struct action_key {
    uint32_t originator = 0;
    uint16_t sequence = 0;

    friend auto operator<=>(const action_key&, const action_key&) = default;
};

template<typename Key>
    requires std::totally_ordered<Key> && std::copyable<Key> && std::default_initializable<Key>
class table {
public:
    // max_entries 0 tracks nothing
    explicit table(size_t max_entries) :
        max_entries_{std::min(max_entries, limit_max_entries)} { }

    size_t max_entries() const {
        return max_entries_;
    }

    size_t size() const {
        return entries_.size();
    }

    size_t active_count() const {
        return active_end_.size();
    }

    const counters& stats() const {
        return stats_;
    }

    // The ITS clock at steady time steady_usec; 0 until a packet moved it
    uint64_t clock_now(uint64_t steady_usec) const {
        if (clock_base_ == 0)
            return 0;

        const uint64_t elapsed = steady_usec > clock_steady_ ? steady_usec - clock_steady_ : 0;
        return clock_base_ + elapsed;
    }

    // A packet heard at pkt_usec moves the clock up to it, never back
    void advance(uint64_t pkt_usec, uint64_t steady_usec) {
        if (pkt_usec == 0)
            return;

        clock_base_ = std::max(clock_now(steady_usec), pkt_usec);
        clock_steady_ = std::max(clock_steady_, steady_usec);
    }

    // A DENM from a station's own packet
    void apply(const denm_in& d, const station<Key>& from, uint64_t pkt_usec, uint64_t steady_usec) {
        if (pkt_usec == 0 || max_entries_ == 0)
            return;

        advance(pkt_usec, steady_usec);
        const uint64_t now = clock_now(steady_usec);
        expire(now);

        const auto t = denm_timing(d.detection_time, d.reference_time, d.validity_s, pkt_usec);

        if (t.f == freshness::future) {
            stats_.future++;
            return;
        }

        if (t.f == freshness::stale) {
            stats_.stale++;
            return;
        }

        const action_key k{d.originator, d.sequence};
        auto it = entries_.find(k);

        if (d.termination != termination_none) {
            terminate(it, d, from, pkt_usec, now);
            return;
        }

        // Already over by the clock other packets set (a replay mixed with live capture, or this
        // station's packet thread behind another's in a fast replay): kept as history, it ends
        // at once, and is never served as active
        if (it == entries_.end()) {
            create(k, d, from, pkt_usec, t.end_usec, now);
            expire(now);
            return;
        }

        auto& e = it->second;

        if (e.h.st != state::active) {
            // Heard again after it ended: only a newer DENM raises it again
            if (d.reference_time <= e.h.reference_time) {
                stats_.older++;
                return;
            }

            unindex(ended_until_, {e.end_until, k});
            const auto creator = e.h.creator;
            e.h = hazard<Key>{};
            e.h.creator = creator;
            fill(e.h, k, d, from, pkt_usec, t.end_usec);
            index_active(k, e.h);
            push(change::added, e.h);
            expire(now);
            return;
        }

        auto& h = e.h;

        if (d.reference_time < h.reference_time) {
            stats_.older++;
            return;
        }

        const uint64_t was_end = h.end_usec;
        const uint64_t was_last = h.last_usec;

        if (d.reference_time == h.reference_time) {
            // A repetition: the same DENM again
            heard(h, from, pkt_usec);
            reindex(active_heard_, {was_last, k}, {h.last_usec, k});
            return;
        }

        const bool changed = h.cause_valid != d.cause_valid || h.cause != d.cause ||
            h.subcause != d.subcause || h.validity_s != d.validity_s || moved(h, d);

        set_fields(h, d);
        h.anchor_usec = pkt_usec;
        h.end_usec = t.end_usec;
        heard(h, from, pkt_usec);
        reindex(active_end_, {was_end, k}, {h.end_usec, k});
        reindex(active_heard_, {was_last, k}, {h.last_usec, k});

        // A change only counts as announced when its event is queued
        if (changed && pending_open_ < max_pending_events) {
            h.revision++;
            announce(h);
            push(change::changed, h);
        } else if (changed) {
            stats_.events_dropped++;
        }

        expire(now);
    }

    // End active warnings whose time is up, and forget ended ones past retention
    void expire(uint64_t now) {
        while (!active_end_.empty() && active_end_.begin()->first <= now) {
            const auto k = active_end_.begin()->second;
            end(k, entries_.at(k), state::expired, now);
        }

        while (!ended_until_.empty() && ended_until_.begin()->first <= now)
            erase(ended_until_.begin()->second);
    }

    // The station's warnings end as revoked (its ITS record was dropped as spoofed)
    void end_station(const Key& key, uint64_t steady_usec) {
        const uint64_t now = clock_now(steady_usec);

        std::vector<action_key> ks;
        for (const auto& [k, e] : entries_) {
            if (e.h.st == state::active && e.h.link.key == key)
                ks.push_back(k);
        }

        for (const auto& k : ks)
            end(k, entries_.at(k), state::revoked, now);
    }

    std::vector<hazard<Key>> active() const {
        std::vector<hazard<Key>> r;
        r.reserve(active_end_.size());

        for (const auto& [k, e] : entries_) {
            if (e.h.st == state::active)
                r.push_back(e.h);
        }

        return r;
    }

    // The queued events, oldest first
    std::vector<event<Key>> take_events() {
        std::vector<event<Key>> r;
        take_events(r);
        return r;
    }

    // The same into the caller's buffer, swapped so neither side allocates once warmed up
    void take_events(std::vector<event<Key>>& into) {
        into.clear();
        std::swap(into, events_);
        pending_open_ = 0;
    }

private:
    struct entry {
        hazard<Key> h;
        // Retention deadline of an ended warning
        uint64_t end_until = 0;
    };

    using deadline = std::pair<uint64_t, action_key>;

    static constexpr size_t spare_nodes = 8;

    size_t creator_count(const Key& key) const {
        auto it = per_station_.find(key);
        return it == per_station_.end() ? 0 : it->second;
    }

    static bool moved(const hazard<Key>& h, const denm_in& d) {
        if (h.announced_position_valid != d.event_position_valid)
            return true;

        if (!h.announced_position_valid)
            return false;

        return distance_m(h.announced_lat, h.announced_lon, d.event_lat, d.event_lon) > change_move_m;
    }

    static void announce(hazard<Key>& h) {
        h.announced_position_valid = h.event_position_valid;
        h.announced_lat = h.event_lat;
        h.announced_lon = h.event_lon;
    }

    static void set_fields(hazard<Key>& h, const denm_in& d) {
        h.detection_time = d.detection_time;
        h.reference_time = d.reference_time;
        h.validity_s = d.validity_s;
        h.cause_valid = d.cause_valid;
        h.cause = d.cause;
        h.subcause = d.subcause;
        h.event_position_valid = d.event_position_valid;
        h.event_lat = d.event_lat;
        h.event_lon = d.event_lon;
    }

    // Heard at pkt_usec: first and last times, and the station link follows the newest packet
    static void heard(hazard<Key>& h, const station<Key>& from, uint64_t pkt_usec) {
        h.first_usec = std::min(h.first_usec, pkt_usec);
        h.last_usec = std::max(h.last_usec, pkt_usec);

        if (pkt_usec >= h.link_usec) {
            h.link = from;
            h.link_usec = pkt_usec;
        }
    }

    static void fill(hazard<Key>& h, const action_key& k, const denm_in& d, const station<Key>& from,
            uint64_t pkt_usec, uint64_t end_usec) {
        h.originator = k.originator;
        h.sequence = k.sequence;
        h.st = state::active;
        set_fields(h, d);
        announce(h);
        h.first_usec = pkt_usec;
        h.last_usec = pkt_usec;
        h.anchor_usec = pkt_usec;
        h.end_usec = end_usec;
        h.link = from;
        h.link_usec = pkt_usec;
    }

    void index_active(const action_key& k, const hazard<Key>& h) {
        index(active_end_, {h.end_usec, k});
        index(active_heard_, {h.last_usec, k});
    }

    void unindex_active(const action_key& k, const hazard<Key>& h) {
        unindex(active_end_, {h.end_usec, k});
        unindex(active_heard_, {h.last_usec, k});
    }

    void count_station(const Key& key) {
        auto it = per_station_.find(key);
        if (it != per_station_.end()) {
            it->second++;
            return;
        }

        if (spare_station_.empty()) {
            per_station_.emplace(key, 1);
            return;
        }

        spare_station_.key() = key;
        spare_station_.mapped() = 1;
        per_station_.insert(std::move(spare_station_));
    }

    entry& insert_entry(const action_key& k, entry&& e) {
        if (spare_entry_.empty())
            return entries_.emplace(k, std::move(e)).first->second;

        spare_entry_.key() = k;
        spare_entry_.mapped() = std::move(e);
        return entries_.insert(std::move(spare_entry_)).position->second;
    }

    void create(const action_key& k, const denm_in& d, const station<Key>& from, uint64_t pkt_usec,
            uint64_t end_usec, uint64_t now) {
        if (creator_count(from.key) >= max_per_station) {
            stats_.refused++;
            return;
        }

        if (entries_.size() >= max_entries_)
            make_room(now);

        entry e;
        e.h.creator = from.key;
        fill(e.h, k, d, from, pkt_usec, end_usec);

        index_active(k, e.h);
        count_station(from.key);
        const auto& h = insert_entry(k, std::move(e)).h;
        push(change::added, h);
    }

    // The oldest retained ended warning goes first, else the active one heard least recently
    void make_room(uint64_t now) {
        if (!ended_until_.empty()) {
            erase(ended_until_.begin()->second);
            return;
        }

        if (active_heard_.empty())
            return;

        const auto k = active_heard_.begin()->second;
        end(k, entries_.at(k), state::evicted, now);
        stats_.evicted++;
        erase(k);
    }

    void end(const action_key& k, entry& e, state why, uint64_t now) {
        unindex_active(k, e.h);
        e.h.st = why;
        if (why != state::cancelled && why != state::negated)
            e.h.end_usec = std::min(e.h.end_usec, now);
        e.end_until = now + ended_retain_usec;
        index(ended_until_, {e.end_until, k});
        push(change::ended, e.h);
    }

    void erase(const action_key& k) {
        auto it = entries_.find(k);
        if (it == entries_.end())
            return;

        auto& e = it->second;

        if (e.h.st == state::active)
            unindex_active(k, e.h);
        else
            unindex(ended_until_, {e.end_until, k});

        auto c = per_station_.find(e.h.creator);
        if (c != per_station_.end() && --c->second == 0)
            spare_station_ = per_station_.extract(c);

        spare_entry_ = entries_.extract(it);
    }

    void terminate(typename std::map<action_key, entry>::iterator it, const denm_in& d,
            const station<Key>& from, uint64_t pkt_usec, uint64_t now) {
        if (it == entries_.end()) {
            stats_.unmatched++;
            remember_termination(d, from, pkt_usec, now);
            return;
        }

        if (it->second.h.st != state::active) {
            stats_.unmatched++;
            return;
        }

        auto& h = it->second.h;

        if (d.reference_time < h.reference_time) {
            stats_.older++;
            return;
        }

        // The reference time is kept, so an older update heard later doesn't raise it again
        unindex_active(it->first, h);
        h.reference_time = d.reference_time;
        h.last_usec = std::max(h.last_usec, pkt_usec);
        h.end_usec = pkt_usec;
        h.terminated = true;
        h.terminated_by = from.addr;

        end(it->first, it->second, d.termination == termination_cancel ? state::cancelled : state::negated, now);
    }

    // A termination of a warning not heard yet: packets of different stations are handled on
    // different threads, so the event can arrive after its cancellation or negation.  Kept as
    // an ended entry with no event, so the older DENM is ignored when it comes; only in room
    // that ended entries free up, never pushing out an active warning.
    // One dated after its own packet isn't kept, or it could suppress a warning not raised yet.
    void remember_termination(const denm_in& d, const station<Key>& from, uint64_t pkt_usec, uint64_t now) {
        if (its_to_unix_usec(d.reference_time) > pkt_usec)
            return;

        if (creator_count(from.key) >= max_per_station)
            return;

        if (entries_.size() >= max_entries_) {
            if (ended_until_.empty())
                return;
            erase(ended_until_.begin()->second);
        }

        const action_key k{d.originator, d.sequence};

        entry e;
        e.h.creator = from.key;
        fill(e.h, k, d, from, pkt_usec, pkt_usec);
        e.h.st = d.termination == termination_cancel ? state::cancelled : state::negated;
        e.h.terminated = true;
        e.h.terminated_by = from.addr;
        e.end_until = now + ended_retain_usec;

        index(ended_until_, {e.end_until, k});
        count_station(from.key);
        insert_entry(k, std::move(e));
    }

    // When full, new and changed events are dropped before ended ones (they have a reserve)
    void push(change what, const hazard<Key>& h) {
        if (what == change::ended) {
            if (events_.size() >= max_pending_events + max_pending_ended) {
                stats_.events_dropped++;
                return;
            }
        } else {
            if (pending_open_ >= max_pending_events) {
                stats_.events_dropped++;
                return;
            }
            pending_open_++;
        }

        events_.push_back({what, h});
    }

    // Set nodes reused by the indexes, so updating a warning doesn't allocate
    void index(std::set<deadline>& s, const deadline& v) {
        if (spare_.empty()) {
            s.insert(v);
            return;
        }

        auto n = std::move(spare_.back());
        spare_.pop_back();
        n.value() = v;
        s.insert(std::move(n));
    }

    void unindex(std::set<deadline>& s, const deadline& v) {
        auto n = s.extract(v);
        if (!n.empty() && spare_.size() < spare_.capacity())
            spare_.push_back(std::move(n));
    }

    void reindex(std::set<deadline>& s, const deadline& from, const deadline& to) {
        if (from == to)
            return;

        auto n = s.extract(from);
        if (n.empty()) {
            index(s, to);
            return;
        }

        n.value() = to;
        s.insert(std::move(n));
    }

    size_t max_entries_ = 0;

    std::map<action_key, entry> entries_;
    // Active warnings by end time and by last heard; ended ones by retention deadline
    std::set<deadline> active_end_;
    std::set<deadline> active_heard_;
    std::set<deadline> ended_until_;
    // Entries per creating station, erased at zero
    std::map<Key, size_t> per_station_;

    std::vector<event<Key>> events_;
    // New and changed events queued
    size_t pending_open_ = 0;
    counters stats_;

    std::vector<typename std::set<deadline>::node_type> spare_ = [] {
        std::vector<typename std::set<deadline>::node_type> v;
        v.reserve(spare_nodes);
        return v;
    }();
    typename std::map<action_key, entry>::node_type spare_entry_;
    typename std::map<Key, size_t>::node_type spare_station_;

    uint64_t clock_base_ = 0;
    uint64_t clock_steady_ = 0;
};

}

#endif
