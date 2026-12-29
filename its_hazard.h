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
// time heard, but never later than wall time, advanced by steady time since, so a fast replay
// expires warnings as its packet times pass them and an idle live server as wall time does.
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
#include <optional>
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
// How far the ITS clock may be ahead of wall time (rounding, a slew, a leap second) before wall
// time is taken to have stepped back
constexpr uint64_t clock_tolerance_usec = 2 * usec_per_s;
// New and changed events waiting for the owner, which drains them once a second; both events of
// a warning already over when it was heard count too.  Other ended events are never dropped:
// each is for a warning whose new event was queued, so at most the table's size plus
// max_pending_events of them wait
constexpr size_t max_pending_events = 1024;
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

    // The station whose DENM raised it (or the termination kept for it): the per-station cap
    // and revocation go by it
    Key creator{};

    bool terminated = false;
    mac terminated_by{};

    // The station it was revoked with, valid with state::revoked
    Key revoked{};

    // Its new event was queued; without one, no other event of it is sent
    bool announced = false;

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
    // DENMs already over, with no warning to end or remember
    uint64_t stale = 0;
    uint64_t future = 0;
    // DENMs older than the warning's newest (reference time), ignored
    uint64_t older = 0;
    // Cancellations and negations of warnings not active here
    uint64_t unmatched = 0;
    // New and changed ones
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

    // A packet heard at pkt_usec moves the clock up to it, never back, and never past wall time:
    // one packet from a clock ahead of ours would keep it ahead for good
    void advance(uint64_t pkt_usec, uint64_t steady_usec, uint64_t wall_usec) {
        if (pkt_usec == 0)
            return;

        clock_base_ = std::max(sync(steady_usec, wall_usec), std::min(pkt_usec, wall_usec));
        clock_steady_ = std::max(clock_steady_, steady_usec);
    }

    // The ITS clock, taken back to wall time first when wall time stepped back behind it; the
    // warnings move with it, so each keeps the time it has left
    uint64_t sync(uint64_t steady_usec, uint64_t wall_usec) {
        const uint64_t now = clock_now(steady_usec);
        if (now <= wall_usec || now - wall_usec <= clock_tolerance_usec)
            return now;

        shift_back(now - wall_usec);
        clock_base_ = wall_usec;
        clock_steady_ = std::max(clock_steady_, steady_usec);
        return wall_usec;
    }

    // A DENM from a station's own packet, heard at heard_usec by its capture's clock.  A time past
    // wall time counts as wall time, so a source whose clock is ahead can't make a DENM look
    // over, stretch a warning or hold its station link
    void apply(const denm_in& d, const station<Key>& from, uint64_t heard_usec, uint64_t steady_usec,
            uint64_t wall_usec) {
        const uint64_t pkt_usec = std::min(heard_usec, wall_usec);
        if (pkt_usec == 0 || max_entries_ == 0)
            return;

        advance(pkt_usec, steady_usec, wall_usec);
        const uint64_t now = clock_now(steady_usec);
        expire(now);

        const auto t = denm_timing(d.detection_time, d.reference_time, d.validity_s, pkt_usec);

        if (t.f == freshness::future) {
            stats_.future++;
            return;
        }

        const action_key k{d.originator, d.sequence};
        auto it = entries_.find(k);

        if (t.f == freshness::stale) {
            apply_over(it, d, from, pkt_usec, now);
            return;
        }

        if (d.termination != termination_none) {
            terminate(it, d, from, pkt_usec, now);
            return;
        }

        // Already over by the clock other packets set (a replay mixed with live capture, or this
        // station's packet thread behind another's in a fast replay): kept as history when
        // there's room, it ends at once, and is never served as active
        if (it == entries_.end()) {
            create(k, d, from, pkt_usec, t.end_usec, now);
            return;
        }

        auto& e = it->second;

        if (e.h.st != state::active) {
            // Heard again after it ended: only a newer DENM raises it again, or the same one
            // from another station than the revoked one it ended with
            const bool still_sent = e.h.st == state::revoked && from.key != e.h.revoked &&
                d.reference_time == e.h.reference_time;

            if (d.reference_time <= e.h.reference_time && !still_sent) {
                stats_.older++;
                return;
            }

            if (e.h.creator != from.key) {
                if (creator_count(from.key) >= max_per_station) {
                    stats_.refused++;
                    return;
                }

                uncount_station(e.h.creator);
                count_station(from.key);
            }

            unindex(ended_index(e.h), {e.end_until, k});
            e.h = hazard<Key>{};
            e.h.creator = from.key;
            fill(e.h, k, d, from, pkt_usec, t.end_usec);
            raise(k, e, now);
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
            // Its new event was dropped: sent once there's room
            if (!h.announced && pending_open_ < max_pending_events)
                push_new(h);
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

        // A change only counts as announced when its event is queued.  When the new event was
        // dropped, this is the first one sent, so it's the new one
        if (!h.announced) {
            push_new(h);
        } else if (changed && pending_open_ < max_pending_events) {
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

        for (auto *s : {&ended_until_, &terminated_until_}) {
            while (!s->empty() && s->begin()->first <= now)
                erase(s->begin()->second);
        }
    }

    // The warnings the station raised, or sent the newest DENM of, end as revoked (its ITS record
    // was dropped as spoofed)
    void end_station(const Key& key, uint64_t steady_usec) {
        const uint64_t now = clock_now(steady_usec);

        std::vector<action_key> ks;
        for (const auto& [k, e] : entries_) {
            if (e.h.st == state::active && (e.h.creator == key || e.h.link.key == key))
                ks.push_back(k);
        }

        for (const auto& k : ks) {
            auto& e = entries_.at(k);
            e.h.revoked = key;
            end(k, e, state::revoked, now);
        }
    }

    // Appends the active warnings among the next max_scan entries past the cursor (from the
    // start when it's empty) and moves it there; false once the end is reached.  Lets the owner
    // copy a large table in short steps, unlocked in between.
    bool active_chunk(std::optional<action_key>& cursor, size_t max_scan, std::vector<hazard<Key>>& into) const {
        auto it = cursor.has_value() ? entries_.upper_bound(*cursor) : entries_.begin();

        for (size_t n = 0; n < max_scan && it != entries_.end(); n++, ++it) {
            if (it->second.h.st == state::active)
                into.push_back(it->second.h);
            cursor = it->first;
        }

        return it != entries_.end();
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

    // Retained cancelled, negated and revoked warnings are indexed apart: a full table drops them
    // after the others, as they stop a warning that would otherwise come back
    std::set<deadline>& ended_index(const hazard<Key>& h) {
        return h.st == state::cancelled || h.st == state::negated || h.st == state::revoked ?
            terminated_until_ : ended_until_;
    }

    void uncount_station(const Key& key) {
        auto c = per_station_.find(key);
        if (c != per_station_.end() && --c->second == 0)
            spare_station_ = per_station_.extract(c);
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

        if (entries_.size() >= max_entries_ && !make_room(end_usec <= now, now)) {
            stats_.stale++;
            return;
        }

        entry e;
        e.h.creator = from.key;
        fill(e.h, k, d, from, pkt_usec, end_usec);

        count_station(from.key);
        raise(k, insert_entry(k, std::move(e)), now);
    }

    // A filled entry, not indexed yet, becomes active; or ended when it's already over
    void raise(const action_key& k, entry& e, uint64_t now) {
        if (e.h.end_usec > now) {
            index_active(k, e.h);
            push_new(e.h);
            return;
        }

        push_over(e.h);
        e.h.st = state::expired;
        e.end_until = now + ended_retain_usec;
        index(ended_index(e.h), {e.end_until, k});
    }

    // The oldest retained ended warning goes first, then the oldest terminated or revoked one
    // (without it a repetition of its DENM raises it again), then the active one heard least
    // recently.  A warning that's already over only replaces the first kind.
    bool make_room(bool over, uint64_t now) {
        if (!ended_until_.empty()) {
            erase(ended_until_.begin()->second);
            return true;
        }

        if (over)
            return false;

        if (!terminated_until_.empty()) {
            erase(terminated_until_.begin()->second);
            return true;
        }

        if (active_heard_.empty())
            return false;

        const auto k = active_heard_.begin()->second;
        end(k, entries_.at(k), state::evicted, now);
        stats_.evicted++;
        erase(k);
        return true;
    }

    void end(const action_key& k, entry& e, state why, uint64_t now) {
        unindex_active(k, e.h);
        e.h.st = why;
        if (why != state::cancelled && why != state::negated)
            e.h.end_usec = std::min(e.h.end_usec, now);
        e.end_until = now + ended_retain_usec;
        index(ended_index(e.h), {e.end_until, k});
        if (e.h.announced)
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
            unindex(ended_index(e.h), {e.end_until, k});

        uncount_station(e.h.creator);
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
            forget_older(it->second.h, d, pkt_usec);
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

    // An ended warning's reference time moves on to a newer DENM's that doesn't raise it, so
    // what's older than that doesn't either; not to one dated after its own packet, as in
    // remember_termination
    static void forget_older(hazard<Key>& h, const denm_in& d, uint64_t pkt_usec) {
        if (its_to_unix_usec(d.reference_time) <= pkt_usec)
            h.reference_time = std::max(h.reference_time, d.reference_time);
    }

    // A DENM whose validity was already over when it was heard.  A termination counts all the
    // same; a newer one ends the active warning it updates, whatever end the older one gave
    void apply_over(typename std::map<action_key, entry>::iterator it, const denm_in& d,
            const station<Key>& from, uint64_t pkt_usec, uint64_t now) {
        if (d.termination != termination_none) {
            terminate(it, d, from, pkt_usec, now);
            return;
        }

        if (it == entries_.end() || it->second.h.st != state::active ||
                d.reference_time <= it->second.h.reference_time) {
            stats_.stale++;
            if (it != entries_.end() && it->second.h.st != state::active)
                forget_older(it->second.h, d, pkt_usec);
            return;
        }

        auto& h = it->second.h;

        unindex_active(it->first, h);
        set_fields(h, d);
        heard(h, from, pkt_usec);
        h.end_usec = std::min(h.end_usec, pkt_usec);
        end(it->first, it->second, state::expired, now);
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
            const auto& s = ended_until_.empty() ? terminated_until_ : ended_until_;
            if (s.empty())
                return;
            erase(s.begin()->second);
        }

        const action_key k{d.originator, d.sequence};

        entry e;
        e.h.creator = from.key;
        fill(e.h, k, d, from, pkt_usec, pkt_usec);
        e.h.st = d.termination == termination_cancel ? state::cancelled : state::negated;
        e.h.terminated = true;
        e.h.terminated_by = from.addr;
        e.end_until = now + ended_retain_usec;

        index(ended_index(e.h), {e.end_until, k});
        count_station(from.key);
        insert_entry(k, std::move(e));
    }

    // The new event of an active warning, with the position it announces
    void push_new(hazard<Key>& h) {
        h.announced = pending_open_ < max_pending_events;
        announce(h);
        push(change::added, h);
    }

    // The new and ended events of a warning that was over when it was heard: both or neither
    void push_over(hazard<Key>& h) {
        if (pending_open_ + 2 > max_pending_events) {
            stats_.events_dropped += 2;
            return;
        }

        h.announced = true;
        events_.push_back({change::added, h});
        events_.push_back({change::ended, h});
        events_.back().h.st = state::expired;
        pending_open_ += 2;
    }

    // New and changed events are dropped when too many wait, ended ones never
    void push(change what, const hazard<Key>& h) {
        if (what != change::ended) {
            if (pending_open_ >= max_pending_events) {
                stats_.events_dropped++;
                return;
            }
            pending_open_++;
        }

        events_.push_back({what, h});
    }

    // Every time the table keeps moves back with the clock; rare, so the indexes are rebuilt
    void shift_back(uint64_t by) {
        const auto back = [by](uint64_t& v) { v = v > by ? v - by : 0; };

        active_end_.clear();
        active_heard_.clear();
        ended_until_.clear();
        terminated_until_.clear();

        for (auto& [k, e] : entries_) {
            back(e.h.first_usec);
            back(e.h.last_usec);
            back(e.h.anchor_usec);
            back(e.h.end_usec);
            back(e.h.link_usec);
            back(e.end_until);

            if (e.h.st == state::active)
                index_active(k, e.h);
            else
                index(ended_index(e.h), {e.end_until, k});
        }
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
    // Active warnings by end time and by last heard; ended ones by retention deadline, the
    // cancelled, negated and revoked ones in terminated_until_
    std::set<deadline> active_end_;
    std::set<deadline> active_heard_;
    std::set<deadline> ended_until_;
    std::set<deadline> terminated_until_;
    // Entries per creating station, erased at zero
    std::map<Key, size_t> per_station_;

    std::vector<event<Key>> events_;
    // New and changed events queued, and both events of warnings already over when heard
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
