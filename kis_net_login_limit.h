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

#ifndef __KIS_NET_LOGIN_LIMIT_H__
#define __KIS_NET_LOGIN_LIMIT_H__

#include "config.h"

#include <array>
#include <chrono>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <stddef.h>
#include <stdint.h>
#include <string>
#include <utility>

// Failed web login passwords per client address.  max_failures failures within window lock
// the address out for lockout, doubled for each further lockout of it up to max_lockout.
// An address's lockout history is kept for max_lockout after its last lockout ends, so it
// keeps doubling; a successful login clears the failure count but not that history, so
// someone logging in from a shared address can't reset another client's escalation.
//
// The table holds at most max_addrs addresses.  When it's full, expired ones are dropped
// (at most once a second), then the oldest address with no lockout goes, then the one whose
// lockout ended longest ago, and only then the locked out address whose lockout ends
// soonest, so a flood of new addresses can't cheaply clear a lockout.
//
// Not thread safe; the owner holds a lock around every call.
class login_failure_limit {
public:
    using clock = std::chrono::steady_clock;

    static constexpr unsigned int default_max_failures = 10;
    static constexpr std::chrono::seconds default_window{60};
    static constexpr std::chrono::seconds default_lockout{30};
    static constexpr std::chrono::seconds default_max_lockout{15 * 60};
    static constexpr size_t default_max_addrs = 4096;
    static constexpr std::chrono::seconds sweep_interval{1};

    struct settings {
        // 0 turns the limit off
        unsigned int max_failures = default_max_failures;
        std::chrono::seconds window = default_window;
        std::chrono::seconds lockout = default_lockout;
        std::chrono::seconds max_lockout = default_max_lockout;
        size_t max_addrs = default_max_addrs;
    };

    // A lockout started by a failure
    struct lockout {
        unsigned int failures = 0;
        std::chrono::seconds length{0};
    };

    login_failure_limit() = default;
    explicit login_failure_limit(const settings& s) { configure(s); }

    login_failure_limit(const login_failure_limit&) = delete;
    login_failure_limit& operator=(const login_failure_limit&) = delete;

    // Lengths are kept within a second to a week, and max_lockout at least lockout
    void configure(const settings& s);
    const settings& config() const { return settings_; }

    bool enabled() const { return settings_.max_failures > 0; }

    // The key a client address is counted under: an IPv4 address (also from a v4-mapped
    // IPv6 one) or ::1 as is, any other IPv6 address as its /64 (with its scope, if any),
    // since one IPv6 client usually has a whole /64 to pick from
    static std::string addr_key(const std::string& addr);

    // Time left on key's lockout rounded up to a second, or 0 when it isn't locked out
    std::chrono::seconds locked_for(const std::string& key, clock::time_point now) const;

    // Counts a failed password from key, which must not be locked out; returns the lockout
    // when this failure starts one
    std::optional<lockout> failed(const std::string& key, clock::time_point now);

    // A correct password from key clears its failure count; its lockout history stays
    void succeeded(const std::string& key, clock::time_point now);

    size_t size() const { return addrs_.size(); }

protected:
    struct record {
        clock::time_point window_start;
        clock::time_point last_failure;
        clock::time_point locked_until;
        unsigned int failures = 0;
        unsigned int lockouts = 0;
    };

    using record_map = std::map<std::string, record, std::less<>>;

    // Eviction order, (time, key in addrs_); map nodes don't move, so the key pointer stays
    // valid until its record is erased
    using index_entry = std::pair<clock::time_point, const std::string *>;
    struct index_less {
        bool operator()(const index_entry& a, const index_entry& b) const {
            if (a.first != b.first)
                return a.first < b.first;
            return *a.second < *b.second;
        }
    };

    settings settings_;

    // Ordered rather than hashed: the keys are client addresses, which an IPv6 client can
    // pick freely, and a tree has no hash to collide
    record_map addrs_;

    // Records with no lockout by last failure, and those with one by when it ends; a record
    // is in exactly one
    std::set<index_entry, index_less> no_lockout_;
    std::set<index_entry, index_less> by_lockout_end_;

    clock::time_point last_sweep_{};

    bool expired(const record& r, clock::time_point now) const;
    std::chrono::seconds lockout_length(unsigned int lockouts) const;

    void index(record_map::iterator i);
    void unindex(record_map::iterator i);
    void erase(record_map::iterator i);

    // Makes room for one more address
    void evict(clock::time_point now);
};

// Where a web login password came from; each kind is counted and locked out apart.  websocket
// is a URI password on a websocket upgrade, as remote capture helpers send.
enum class login_password_kind : uint8_t { basic, uri, websocket };

// One login_failure_limit per login_password_kind, all with the same settings.
//
// Not thread safe; the owner holds a lock around every call.
class login_failure_limits {
public:
    // websocket must stay the last kind
    static constexpr size_t kinds = static_cast<size_t>(login_password_kind::websocket) + 1;

    login_failure_limits() = default;

    login_failure_limits(const login_failure_limits&) = delete;
    login_failure_limits& operator=(const login_failure_limits&) = delete;

    void configure(const login_failure_limit::settings& s) {
        for (auto& l : limits_)
            l.configure(s);
    }

    login_failure_limit& operator[](login_password_kind kind) {
        return limits_[static_cast<size_t>(kind)];
    }

    const login_failure_limit& operator[](login_password_kind kind) const {
        return limits_[static_cast<size_t>(kind)];
    }

protected:
    std::array<login_failure_limit, kinds> limits_;
};

// Rate limits the log line for web login passwords refused unchecked because another site
// sent them: one line per address key (login_failure_limit::addr_key) per interval, and at
// most max_lines_per_interval lines in all, so rotating addresses can't flood the log.
// Holds at most max_addrs keys, dropping the longest-logged ones first.
//
// Not thread safe; the owner holds a lock around every call.
class login_refusal_log {
public:
    using clock = std::chrono::steady_clock;

    static constexpr std::chrono::seconds interval{60};
    static constexpr unsigned int max_lines_per_interval = 10;

    login_refusal_log() = default;

    login_refusal_log(const login_refusal_log&) = delete;
    login_refusal_log& operator=(const login_refusal_log&) = delete;

    // At least 1
    void set_max_addrs(size_t max_addrs);

    // Whether to log a refusal from key now; when it is, unlogged is the number of refusals
    // not logged since the last line
    bool admit(const std::string& key, clock::time_point now, unsigned int& unlogged);

    size_t size() const { return addrs_.size(); }

protected:
    // Key to when its last line was logged
    using addr_map = std::map<std::string, clock::time_point, std::less<>>;

    // Map nodes don't move, so the key pointer stays valid until its entry is erased
    using index_entry = std::pair<clock::time_point, const std::string *>;
    struct index_less {
        bool operator()(const index_entry& a, const index_entry& b) const {
            if (a.first != b.first)
                return a.first < b.first;
            return *a.second < *b.second;
        }
    };

    size_t max_addrs_ = login_failure_limit::default_max_addrs;

    // Ordered for the same reason as login_failure_limit
    addr_map addrs_;
    std::set<index_entry, index_less> by_logged_;

    clock::time_point interval_start_{};
    unsigned int lines_ = 0;
    unsigned int unlogged_ = 0;

    void erase(addr_map::iterator i);
};

#endif
