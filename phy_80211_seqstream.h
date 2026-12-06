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

#ifndef __PHY_80211_SEQSTREAM_H__
#define __PHY_80211_SEQSTREAM_H__

#include "config.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <ctime>
#include <limits>
#include <optional>
#include <tuple>
#include <utility>
#include <vector>

// Shared sequence counter detection: one radio beaconing as many BSSIDs (a karma tool
// injecting a pool of fake access points, on hardware which numbers the frames itself) puts
// all their beacons in one stream of 802.11 sequence numbers.  A stream is such a counter, and
// the BSSIDs seen on it are its members.  Times are capture times in microseconds, so replays
// and several sources agree; nothing here depends on the tracker.
namespace dot11_seqstream {

// 12 bit sequence numbers (802.11-2020 9.2.4.4.2)
inline constexpr unsigned int seq_mod = 4096;

// How far sequence number a is ahead of b
constexpr unsigned int seq_diff(uint16_t a, uint16_t b) {
    return (static_cast<unsigned int>(a) + seq_mod - (b & (seq_mod - 1))) & (seq_mod - 1);
}

// A BSSID joins a stream, or two start one, when its frame is at most join_step sequence
// numbers and join_window_us after the other: a pool beaconing each of 10 networks at least
// once a second sends a frame every 100 ms or sooner
inline constexpr unsigned int join_step = 8;
inline constexpr int64_t join_window_us = 100'000;

// A member's frame up to max_ahead ahead of the newest of its stream continues it (lost
// frames); ring_span sequence numbers behind the newest are remembered, for frames read out of
// order or from several sources
inline constexpr unsigned int max_ahead = 128;
inline constexpr unsigned int ring_span = 256;
static_assert((ring_span & (ring_span - 1)) == 0 && max_ahead + ring_span < seq_mod);

// A member's frames interleave with the others' when under half the sequence space and
// member_gap_us apart, so large pools and hopping sources still count
inline constexpr unsigned int max_member_gap = seq_mod / 2 - 1;
inline constexpr int64_t member_gap_us = 10'000'000;

// A stream without frames for stale_us (a hopping source away on other channels) starts over
// at the next frame of a member, keeping its members
inline constexpr int64_t stale_us = 1'000'000;
inline constexpr int64_t member_expire_us = 60'000'000;
inline constexpr int64_t stream_expire_us = 120'000'000;
inline constexpr int64_t prune_interval_us = 1'000'000;

// A member's frames interleave with the others' when at least min_between of their frames
// came between two of its own: a pool member's come between N - 1 others, while an
// independent counter has a chance neighbour now and then in dense air.  One between counts
// neither way.  A member counts once its interleaved frames outnumber the others by
// min_member_hits.
inline constexpr unsigned int min_between = 2;
inline constexpr uint8_t min_member_hits = 5;

inline constexpr size_t max_streams = 64;
inline constexpr size_t max_members = 64;
static_assert(max_members < 0xff);

// Members a stream needs to alert (dot11.karma.seq_min_bssids).  In simulated busy air (up to
// 1000 independent APs on one channel, each beacon after a few unseen frames) chance members
// counted reached 4, so the threshold stays above that.
inline constexpr unsigned int default_min_bssids = 10;
inline constexpr unsigned int min_min_bssids = 6;

constexpr unsigned int clamp_min_bssids(unsigned int v) {
    return std::clamp<unsigned int>(v, min_min_bssids, max_members);
}

// A rate limited alert is tried again no sooner than this
inline constexpr int64_t alert_retry_us = 1'000'000;

// Stream ids are opaque, not secret: a random start per run, then one more per stream, so no
// id depends on a MAC and none is handed out twice while a device can still hold it (a pool
// found again takes back its own, below).  They stay below 2^53,
// exact as JSON numbers in JavaScript; a start below first_id_span leaves at least 2^52
// streams before the ids wrap to 1.
inline constexpr uint64_t max_stream_id = (1ULL << 53) - 1;
inline constexpr uint64_t first_id_span = 1ULL << 52;

constexpr uint64_t first_stream_id(uint64_t random) {
    return random % first_id_span + 1;
}

// A pool whose counter was lost (its stream ended) and found again keeps its id: BSSIDs which
// carried a stream's id are remembered as they leave it, max_former of them (four full
// streams), for former_keep_us after their last frame.  A stream's first report takes the id
// most of its BSSIDs carried, when no running stream has it.  Only BSSIDs which carried the id
// before are remembered with it again, so an id never spreads to BSSIDs of another pool.
inline constexpr size_t max_former = 256;
inline constexpr int64_t former_keep_us = 600'000'000;

// Capture time in microseconds, the seconds clamped to 1970-2100 as karma detection does
// (dot11_karma::sane_time), so hostile times can't overflow
inline constexpr int64_t max_capture_s =
    std::min<int64_t>(4'102'444'800, std::numeric_limits<time_t>::max());

constexpr int64_t capture_us(int64_t sec, int64_t usec) {
    return std::clamp<int64_t>(sec, 1, max_capture_s) * 1'000'000 + std::clamp<int64_t>(usec, 0, 999'999);
}

constexpr int64_t abs_diff(int64_t a, int64_t b) {
    return a > b ? a - b : b - a;
}

// The receiver's frequency, as kHz, keys the streams: one radio's frames are on its channel,
// and keying cuts chance neighbours in busy air by the channels in use.  0 is unknown;
// NaN, negative and out of range values (from a remote source) are unknown too.
constexpr uint32_t freq_key(double khz) {
    return khz >= 1 && khz < 100'000'000 ? static_cast<uint32_t>(khz) : 0;
}

inline constexpr uint8_t no_member = 0xff;

struct member {
    uint64_t mac = 0;
    int64_t last_us = 0;
    uint16_t last_seq = 0;
    uint8_t hits = 0;
    // Its device took the stream's id from a report (tracker::carried), so it's remembered
    // with it when it leaves
    bool marked = false;
};

struct stream {
    std::array<member, max_members> members;
    // Member index + 1 of the frame at each sequence number up to ring_span behind newest
    std::array<uint8_t, ring_span> ring;
    int64_t last_us = 0;
    int64_t prune_us = 0;
    int64_t retry_us = 0;
    // Set when the stream starts, and at its first report to the id of an ended stream most
    // of its BSSIDs carried (adopt_id); kept when it starts over (resync)
    uint64_t id = 0;
    uint32_t freq = 0;
    uint16_t newest = 0;
    uint8_t count = 0;
    // Members with min_member_hits
    uint8_t qualified = 0;
    uint8_t newest_owner = no_member;
    bool used = false;
    bool alerted = false;
    // A report has named the stream's id; it no longer changes
    bool reported = false;
    // The id is an ended stream's, taken back at the first report
    bool adopted = false;
};

// What a frame did: an alert to raise, or BSSIDs to flag on a stream which already alerted.
// The caller passes back the BSSIDs whose devices took stream_id (tracker::carried).
struct report {
    uint64_t stream_id = 0;
    // Qualified members of the stream
    unsigned int bssids = 0;
    bool alert = false;
    // With an alert, every qualified member; otherwise the one which just qualified
    std::vector<uint64_t> macs;
};

// The caller serializes calls
class tracker {
public:
    // Stream ids start at first_id (first_stream_id of a random value), 1 for 0
    explicit tracker(unsigned int min_bssids, uint64_t first_id = 1) :
        min_bssids_{clamp_min_bssids(min_bssids)},
        next_id_{std::clamp<uint64_t>(first_id, 1, max_stream_id)},
        streams_(max_streams),
        slots_(seq_mod),
        formers_(max_former) { }

    // A broadcast beacon from BSSID mac (longmac, non-zero) with sequence number seq at
    // capture time us (capture_us), received on freq (freq_key).  A BSSID is a member of at
    // most one stream per frequency.
    std::optional<report> observe(uint64_t mac, uint16_t seq, int64_t us, uint32_t freq) {
        seq &= seq_mod - 1;

        if (mac == 0)
            return std::nullopt;

        std::optional<report> r;
        bool placed = false;

        if (auto [si, mi] = find_member(mac, freq); si < streams_.size()) {
            auto& s = streams_[si];
            bool hit = false;

            // A member which started out paired with a chance neighbour moves to a stream its
            // frame fits, when its own frame isn't near the others' and that stream is as big
            // or bigger: a pool gathers into one stream, and a member of the pool's stream
            // never moves to a smaller one
            if (nearness(s, seq, us, freq, mi) == 0) {
                const auto ji = joinable(seq, us, freq);

                if (ji < streams_.size() && ji != si && streams_[ji].count >= s.count) {
                    remove_member(s, mi);
                    place(streams_[ji], add_member(streams_[ji], mac), seq, us);
                    slots_[seq] = slot{mac, us, freq};
                    return std::nullopt;
                }
            }

            switch (const auto p = member_frame(s, mi, seq, us, hit)) {
                case placement::ignored:
                    return std::nullopt;
                case placement::recorded:
                case placement::resynced:
                    placed = true;
                    r = after_frame(s, mi, hit, us, p == placement::resynced);
                    break;
                case placement::left:
                    remove_member(s, mi);
                    break;
            }
        }

        if (!placed) {
            if (auto ji = joinable(seq, us, freq); ji < streams_.size()) {
                auto& s = streams_[ji];
                place(s, add_member(s, mac), seq, us);
            } else {
                pair(mac, seq, us, freq);
            }
        }

        slots_[seq] = slot{mac, us, freq};
        return r;
    }

    // The alert of stream id wasn't raised (rate limited or suppressed); it's tried again on a
    // later frame, no sooner than alert_retry_us after the last try
    void alert_failed(uint64_t id) {
        for (auto& s : streams_) {
            if (s.used && s.id == id) {
                s.alerted = false;
                return;
            }
        }
    }

    // The devices of BSSIDs macs, named in a report of stream id at capture time us, took the
    // id.  Only these are remembered with it when they leave the stream, so a BSSID without a
    // device, or whose device kept another stream's larger id, never votes for it (adopt_id).
    // A BSSID which left the stream since the report isn't remembered.
    void carried(uint64_t id, const std::vector<uint64_t>& macs, int64_t us) {
        if (macs.empty())
            return;

        for (auto& s : streams_) {
            if (!s.used || s.id != id)
                continue;

            for (const auto mac : macs)
                for (uint8_t m = 0; m < s.count; m++)
                    if (s.members[m].mac == mac)
                        mark(s, s.members[m], us);

            return;
        }
    }

    unsigned int min_bssids() const {
        return min_bssids_;
    }

    const std::vector<stream>& streams() const {
        return streams_;
    }

private:
    enum class placement : uint8_t {
        recorded,
        // Recorded, and the stream started over at it (resync)
        resynced,
        // A copy (another source, a retry) of a frame already recorded, or a late frame
        ignored,
        // Out of the stream's range: not on this counter
        left,
    };

    struct slot {
        uint64_t mac = 0;
        int64_t us = 0;
        uint32_t freq = 0;
    };

    // A BSSID which left a stream it was named on: the stream's id and the BSSID's last frame
    struct former {
        uint64_t mac = 0;
        uint64_t id = 0;
        int64_t us = 0;
        uint32_t freq = 0;
    };

    static constexpr size_t npos = std::numeric_limits<size_t>::max();

    // Behind us only: a frame with a skewed or hostile capture time, on any frequency, must not
    // free the streams.  A stream a far future frame moved ahead starts over at its next
    // member frame (member_frame) instead.
    static bool expired(const stream& s, int64_t us) {
        return us - s.last_us > stream_expire_us;
    }

    static uint8_t& ring_at(stream& s, uint16_t seq) {
        return s.ring[seq & (ring_span - 1)];
    }

    // The stream on freq and member index of mac
    std::pair<size_t, uint8_t> find_member(uint64_t mac, uint32_t freq) const {
        for (size_t i = 0; i < streams_.size(); i++) {
            const auto& s = streams_[i];

            if (!s.used || s.freq != freq)
                continue;

            for (uint8_t m = 0; m < s.count; m++)
                if (s.members[m].mac == mac)
                    return {i, m};
        }

        return {npos, 0};
    }

    bool is_member(uint64_t mac, uint32_t freq) const {
        return find_member(mac, freq).first < streams_.size();
    }

    enum class interleave : uint8_t {
        // No earlier frame of the member to compare with
        unknown,
        // Another member's frame came between this member's last one and this one
        hit,
        // None did: the member numbers its frames on its own
        miss,
    };

    // Whether another member's frame came between member mi's last frame and seq: one counter
    // numbers both.  Within the ring any frame between counts; further apart, the newest of
    // the stream, when it's another member's.
    static interleave judge(const stream& s, uint8_t mi, uint16_t seq, int64_t us) {
        const auto& m = s.members[mi];

        if (m.last_us == 0 || abs_diff(us, m.last_us) > member_gap_us)
            return interleave::unknown;

        const auto gap = seq_diff(seq, m.last_seq);

        if (gap == 0 || gap > max_member_gap)
            return interleave::unknown;

        const auto before = seq_diff(s.newest, m.last_seq);

        // Slots past the newest still hold frames from a lap of the ring ago
        if (gap <= ring_span && before < ring_span) {
            unsigned int others = 0;

            for (unsigned int d = 1; d < gap && d <= before && others < min_between; d++) {
                const auto r = s.ring[(m.last_seq + d) & (ring_span - 1)];

                if (r != 0 && r != mi + 1)
                    others++;
            }

            return others >= min_between ? interleave::hit :
                others == 0 ? interleave::miss : interleave::unknown;
        }

        return s.newest_owner != mi && before >= 1 && before < gap ? interleave::hit : interleave::miss;
    }

    // Hits less misses, at least 0: a pool member's frames interleave nearly every time, an
    // independent counter's only by chance now and then
    static bool score(stream& s, member& m, interleave v) {
        if (v == interleave::hit) {
            if (m.hits < std::numeric_limits<uint8_t>::max() && ++m.hits == min_member_hits)
                s.qualified++;
            return true;
        }

        if (v == interleave::miss && m.hits > 0 && m.hits-- == min_member_hits)
            s.qualified--;

        return false;
    }

    // Records a frame of member mi ahead of the newest of the stream
    static void advance(stream& s, uint8_t mi, uint16_t seq, int64_t us) {
        const auto n = std::min(seq_diff(seq, s.newest), ring_span);

        for (unsigned int i = 1; i <= n; i++)
            ring_at(s, static_cast<uint16_t>(s.newest + i)) = 0;

        ring_at(s, seq) = mi + 1;
        s.newest = seq;
        s.newest_owner = mi;
        s.members[mi].last_seq = seq;
        s.members[mi].last_us = us;
        s.last_us = std::max(s.last_us, us);
    }

    // Starts the stream over at a frame of member mi, keeping the members and their hits; its
    // clock goes back too when the frame is older (a far future frame moved it ahead)
    static void resync(stream& s, uint8_t mi, uint16_t seq, int64_t us) {
        s.ring.fill(0);
        s.newest = seq;
        s.last_us = us;
        s.prune_us = std::min(s.prune_us, us);
        s.retry_us = std::min(s.retry_us, us + alert_retry_us);
        advance(s, mi, seq, us);
    }

    static void clear_hits(stream& s, member& m) {
        if (m.hits >= min_member_hits)
            s.qualified--;
        m.hits = 0;
    }

    placement member_frame(stream& s, uint8_t mi, uint16_t seq, int64_t us, bool& hit) {
        auto& m = s.members[mi];

        // Further from the stream's newest frame than stream_expire_us, either way (a skewed
        // or hostile capture time): its ring doesn't apply
        if (abs_diff(us, s.last_us) > stream_expire_us) {
            resync(s, mi, seq, us);
            return placement::resynced;
        }

        const auto ahead = seq_diff(seq, s.newest);

        if (ahead >= 1 && ahead <= max_ahead) {
            const auto v = judge(s, mi, seq, us);
            advance(s, mi, seq, us);
            hit = score(s, m, v);

            return placement::recorded;
        }

        const int64_t gap_us = us - s.last_us;

        // The ring holds the stream's recent frames; after a long pause the counter may have
        // wrapped, so it no longer applies
        if (seq_diff(s.newest, seq) < ring_span && gap_us <= stale_us)
            return ring_frame(s, mi, seq, us, hit);

        // Out of range, and older than the stream's newest frame: a late frame from a lagging
        // source tells nothing
        if (gap_us <= 0)
            return placement::ignored;

        // Out of range after a pause in reception (a hopping source back on the channel)
        // starts the stream over.  After a short pause only a member which counts, or any
        // while none does, can, so a chance member can't push out the ones which count.
        if (gap_us > stale_us ||
                (gap_us > join_window_us && (m.hits >= min_member_hits || s.qualified == 0))) {
            resync(s, mi, seq, us);
            return placement::resynced;
        }

        return placement::left;
    }

    // A frame of member mi up to ring_span behind the newest of the stream
    static placement ring_frame(stream& s, uint8_t mi, uint16_t seq, int64_t us, bool& hit) {
        auto& m = s.members[mi];
        auto& r = ring_at(s, seq);

        if (r == mi + 1)
            return placement::ignored;

        // A real shared counter never numbers two BSSIDs' frames alike; the member with fewer
        // hits is taken for the one which isn't on it
        if (r != 0) {
            auto& o = s.members[r - 1];

            if (m.hits <= o.hits) {
                clear_hits(s, m);
                return placement::recorded;
            }

            clear_hits(s, o);
        }

        const auto v = judge(s, mi, seq, us);
        r = mi + 1;
        hit = score(s, m, v);

        const auto newer = seq_diff(seq, m.last_seq);

        if (newer >= 1 && newer <= max_member_gap) {
            m.last_seq = seq;
            m.last_us = us;
        }

        s.last_us = std::max(s.last_us, us);
        return placement::recorded;
    }

    static uint8_t add_member(stream& s, uint64_t mac) {
        const auto mi = s.count++;
        s.members[mi] = member{};
        s.members[mi].mac = mac;
        return mi;
    }

    // Remembers a member leaving the stream when it carries the stream's id, in place of an
    // older entry for it, else in the oldest entry
    void remember(const stream& s, const member& m) {
        if (!m.marked)
            return;

        for (auto& f : formers_)
            if (f.mac == m.mac && f.freq == s.freq)
                f = former{};

        formers_[former_next_] = former{m.mac, s.id, m.last_us, s.freq};
        former_next_ = (former_next_ + 1) % max_former;
    }

    // Removes member mi, moving the last member into its place; a stream left with one
    // member is freed
    void remove_member(stream& s, uint8_t mi) {
        const uint8_t last = s.count - 1;

        remember(s, s.members[mi]);

        for (auto& r : s.ring) {
            if (r == mi + 1)
                r = 0;
            else if (r == last + 1)
                r = mi + 1;
        }

        clear_hits(s, s.members[mi]);
        s.members[mi] = s.members[last];
        s.count--;

        if (s.newest_owner == mi)
            s.newest_owner = no_member;
        else if (s.newest_owner == last)
            s.newest_owner = mi;

        if (s.count < 2) {
            if (s.count == 1)
                remember(s, s.members[0]);
            s.used = false;
        }
    }

    // Drops members without frames for member_expire_us, at most once per prune_interval_us
    void prune(stream& s, int64_t us) {
        if (us - s.prune_us < prune_interval_us)
            return;

        s.prune_us = us;

        for (uint8_t m = s.count; m > 0 && s.used; m--)
            if (us - s.members[m - 1].last_us > member_expire_us)
                remove_member(s, static_cast<uint8_t>(m - 1));
    }

    // After a recorded frame of member mi: the alert once enough members count, or the member
    // to flag when it starts to count on a stream which alerted.  A frame the stream started
    // over at doesn't prune: its time may be a skewed sensor's, which would drop every other
    // member; the next frame prunes.
    std::optional<report> after_frame(stream& s, uint8_t mi, bool hit, int64_t us, bool resynced) {
        const uint64_t mac = s.members[mi].mac;
        const bool just_qualified = hit && s.members[mi].hits == min_member_hits;

        if (!resynced)
            prune(s, us);

        if (!s.used)
            return std::nullopt;

        if (s.alerted) {
            if (!just_qualified)
                return std::nullopt;

            return report{s.id, s.qualified, false, {mac}};
        }

        if (s.qualified < min_bssids_ || us < s.retry_us)
            return std::nullopt;

        s.alerted = true;
        s.retry_us = us + alert_retry_us;

        report r{0, s.qualified, true, {}};
        r.macs.reserve(s.qualified);

        for (uint8_t m = 0; m < s.count; m++)
            if (s.members[m].hits >= min_member_hits)
                r.macs.push_back(s.members[m].mac);

        if (!s.reported)
            adopt_id(s, r.macs, us);

        s.reported = true;
        r.stream_id = s.id;
        return r;
    }

    // Whether a running stream has id
    bool id_running(uint64_t id) const {
        return std::any_of(streams_.begin(), streams_.end(),
                [id](const stream& s) { return s.used && s.id == id; });
    }

    // The entry of mac on freq whose BSSID's last frame is within former_keep_us of us
    const former* former_of(uint64_t mac, uint32_t freq, int64_t us) const {
        const auto f = std::find_if(formers_.begin(), formers_.end(), [&](const former& x) {
                return x.mac == mac && x.freq == freq && abs_diff(us, x.us) <= former_keep_us;
            });

        return f == formers_.end() ? nullptr : &*f;
    }

    // A member whose device took the stream's id (carried).  On a stream which took back an
    // ended stream's id only a BSSID which carried that id before is remembered with it, so
    // spoofed frames mixing a pool's BSSIDs with others can't pass the pool's id on to the
    // others.
    void mark(const stream& s, member& m, int64_t us) const {
        if (m.marked)
            return;

        if (!s.adopted) {
            m.marked = true;
            return;
        }

        const auto f = former_of(m.mac, s.freq, us);
        m.marked = f != nullptr && f->id == s.id;
    }

    // At a stream's first report, the id more than half its BSSIDs (macs) carried on a stream
    // which ended within former_keep_us, when none runs with it: the most carried, then the
    // newest of those.  The report names only the first min_bssids_ to count, so this can't
    // ask for most of a big pool.  Once per stream; no id is ever on two running streams.
    void adopt_id(stream& s, const std::vector<uint64_t>& macs, int64_t us) {
        std::array<std::pair<uint64_t, unsigned int>, max_members> votes{};
        size_t nvotes = 0;

        for (const auto mac : macs) {
            const auto f = former_of(mac, s.freq, us);

            if (f == nullptr)
                continue;

            const auto v = std::find_if(votes.begin(), votes.begin() + nvotes,
                    [&](const auto& x) { return x.first == f->id; });

            if (v != votes.begin() + nvotes)
                v->second++;
            else if (nvotes < votes.size())
                votes[nvotes++] = {f->id, 1};
        }

        std::sort(votes.begin(), votes.begin() + nvotes, [](const auto& a, const auto& b) {
                return std::tie(a.second, a.first) > std::tie(b.second, b.first);
            });

        for (size_t i = 0; i < nvotes && votes[i].second * 2 > macs.size(); i++) {
            if (!id_running(votes[i].first)) {
                s.id = votes[i].first;
                s.adopted = true;
                return;
            }
        }
    }

    // How far seq is from the nearest recorded frame of a member of the stream other than
    // self (1..join_step), for a frame on its frequency within join_window_us of its last one
    // and no further ahead than join_step; 0 when none is that near.  Frames are handled out of
    // order (worker threads, several sources), so neighbours behind count as well as ahead.
    static unsigned int nearness(const stream& s, uint16_t seq, int64_t us, uint32_t freq, uint8_t self) {
        if (s.freq != freq || abs_diff(us, s.last_us) > join_window_us)
            return 0;

        if (seq_diff(seq, s.newest) > join_step && seq_diff(s.newest, seq) >= ring_span)
            return 0;

        for (unsigned int d = 1; d <= join_step; d++) {
            for (const auto x : {static_cast<uint16_t>(seq + seq_mod - d), static_cast<uint16_t>(seq + d)}) {
                // Only slots at or behind the newest hold this lap's frames
                if (seq_diff(s.newest, x) >= ring_span)
                    continue;

                const auto r = s.ring[x & (ring_span - 1)];

                if (r != 0 && r != self + 1)
                    return d;
            }
        }

        return 0;
    }

    // The stream a non-member's frame fits: near another member's frame, on a number nobody
    // used, and the nearest of those
    size_t joinable(uint16_t seq, int64_t us, uint32_t freq) const {
        size_t best = npos;
        unsigned int best_near = join_step + 1;

        for (size_t i = 0; i < streams_.size(); i++) {
            const auto& s = streams_[i];

            if (!s.used || s.count >= max_members)
                continue;

            const auto n = nearness(s, seq, us, freq, no_member);

            if (n == 0 || n >= best_near)
                continue;

            if (seq_diff(s.newest, seq) < ring_span && s.ring[seq & (ring_span - 1)] != 0)
                continue;

            best = i;
            best_near = n;
        }

        return best;
    }

    // Records the first frame of a member which just joined
    static void place(stream& s, uint8_t mi, uint16_t seq, int64_t us) {
        const auto ahead = seq_diff(seq, s.newest);

        if (ahead >= 1 && ahead <= max_ahead) {
            advance(s, mi, seq, us);
            return;
        }

        ring_at(s, seq) = mi + 1;
        s.members[mi].last_seq = seq;
        s.members[mi].last_us = us;
        s.last_us = std::max(s.last_us, us);
    }

    // Starts a stream with the nearest recent frame on freq of another BSSID which isn't a
    // member there, join_step either side
    void pair(uint64_t mac, uint16_t seq, int64_t us, uint32_t freq) {
        for (unsigned int d = 1; d <= join_step; d++) {
            for (const auto other : {static_cast<uint16_t>((seq + seq_mod - d) & (seq_mod - 1)),
                    static_cast<uint16_t>((seq + d) & (seq_mod - 1))}) {
                const auto sl = slots_[other];

                if (sl.mac == 0 || sl.mac == mac || sl.freq != freq || abs_diff(us, sl.us) > join_window_us)
                    continue;

                if (!is_member(sl.mac, freq))
                    create(freq, sl.mac, other, sl.us, mac, seq, us);

                return;
            }
        }
    }

    void create(uint32_t freq, uint64_t mac_a, uint16_t seq_a, int64_t us_a,
            uint64_t mac_b, uint16_t seq_b, int64_t us_b) {
        auto& s = streams_[victim(std::max(us_a, us_b))];

        if (s.used)
            for (uint8_t m = 0; m < s.count; m++)
                remember(s, s.members[m]);

        s.freq = freq;
        s.ring.fill(0);
        s.count = 0;
        s.qualified = 0;
        s.used = true;
        s.alerted = false;
        s.reported = false;
        s.adopted = false;
        s.retry_us = 0;
        s.id = next_id_;
        next_id_ = next_id_ >= max_stream_id ? 1 : next_id_ + 1;
        s.last_us = std::max(us_a, us_b);
        s.prune_us = s.last_us;

        // The older frame first, so the newer one advances the stream
        if (seq_diff(seq_a, seq_b) <= join_step) {
            std::swap(mac_a, mac_b);
            std::swap(seq_a, seq_b);
            std::swap(us_a, us_b);
        }

        s.newest = seq_a;
        advance(s, add_member(s, mac_a), seq_a, us_a);
        advance(s, add_member(s, mac_b), seq_b, us_b);
    }

    // A free stream, else an expired one, else the one with the fewest qualified members, then
    // the fewest members, then the oldest: a growing pool outlasts pairs of chance neighbours.
    // Free first, so a frame far ahead (a sensor with a skewed clock) takes no running stream
    // while one is free.
    size_t victim(int64_t us) const {
        for (size_t i = 0; i < streams_.size(); i++)
            if (!streams_[i].used)
                return i;

        size_t v = 0;

        for (size_t i = 0; i < streams_.size(); i++) {
            const auto& s = streams_[i];

            if (expired(s, us))
                return i;

            const auto& b = streams_[v];

            if (std::make_tuple(s.qualified, s.count, s.last_us) < std::make_tuple(b.qualified, b.count, b.last_us))
                v = i;
        }

        return v;
    }

    unsigned int min_bssids_;
    // The id the next stream gets
    uint64_t next_id_;
    std::vector<stream> streams_;
    // The last beacon at each sequence number, for starting streams
    std::vector<slot> slots_;
    // BSSIDs which left a stream they were named on, for adopt_id; the next entry to write
    std::vector<former> formers_;
    size_t former_next_ = 0;
};

}

#endif
