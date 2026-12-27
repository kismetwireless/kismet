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
#include <string.h>

#include <arpa/inet.h>
#include <netinet/in.h>

#include "kis_net_login_limit.h"

void login_failure_limit::configure(const settings& s) {
    constexpr std::chrono::seconds min_length{1};
    // Keeps time_point sums far from overflowing
    constexpr std::chrono::seconds max_length{7 * 24 * 60 * 60};

    settings_ = s;
    settings_.window = std::clamp(settings_.window, min_length, max_length);
    settings_.lockout = std::clamp(settings_.lockout, min_length, max_length);
    settings_.max_lockout = std::clamp(settings_.max_lockout, settings_.lockout, max_length);
    settings_.max_addrs = std::max(settings_.max_addrs, size_t{1});
}

std::string login_failure_limit::addr_key(const std::string& addr) {
    if (addr.find(':') == std::string::npos)
        return addr;

    auto scope_pos = addr.find('%');
    auto base = addr.substr(0, scope_pos);

    struct in6_addr a6;
    if (inet_pton(AF_INET6, base.c_str(), &a6) != 1)
        return addr;

    char text[INET6_ADDRSTRLEN];

    if (IN6_IS_ADDR_V4MAPPED(&a6)) {
        struct in_addr a4;
        memcpy(&a4, &a6.s6_addr[12], sizeof(a4));
        if (inet_ntop(AF_INET, &a4, text, sizeof(text)) == nullptr)
            return addr;
        return text;
    }

    if (IN6_IS_ADDR_LOOPBACK(&a6))
        return "::1";

    memset(&a6.s6_addr[8], 0, 8);
    if (inet_ntop(AF_INET6, &a6, text, sizeof(text)) == nullptr)
        return addr;

    auto key = std::string(text) + "/64";

    // Link-local /64s on different interfaces are different networks
    if (scope_pos != std::string::npos)
        key += addr.substr(scope_pos);

    return key;
}

bool login_failure_limit::expired(const record& r, clock::time_point now) const {
    if (now < r.window_start + settings_.window)
        return false;

    return r.lockouts == 0 || now >= r.locked_until + settings_.max_lockout;
}

std::chrono::seconds login_failure_limit::lockout_length(unsigned int lockouts) const {
    // Stops doubling at max_lockout, so this runs at most about 32 times
    auto length = settings_.lockout;

    for (unsigned int i = 1; i < lockouts && length < settings_.max_lockout; i++)
        length = std::min(length * 2, settings_.max_lockout);

    return std::min(length, settings_.max_lockout);
}

void login_failure_limit::index(record_map::iterator i) {
    if (i->second.lockouts == 0)
        no_lockout_.emplace(i->second.last_failure, &i->first);
    else
        by_lockout_end_.emplace(i->second.locked_until, &i->first);
}

void login_failure_limit::unindex(record_map::iterator i) {
    if (i->second.lockouts == 0)
        no_lockout_.erase(index_entry{i->second.last_failure, &i->first});
    else
        by_lockout_end_.erase(index_entry{i->second.locked_until, &i->first});
}

void login_failure_limit::erase(record_map::iterator i) {
    unindex(i);
    addrs_.erase(i);
}

std::chrono::seconds login_failure_limit::locked_for(const std::string& key, clock::time_point now) const {
    auto i = addrs_.find(key);

    if (i == addrs_.end() || now >= i->second.locked_until)
        return std::chrono::seconds{0};

    return std::chrono::ceil<std::chrono::seconds>(i->second.locked_until - now);
}

std::optional<login_failure_limit::lockout> login_failure_limit::failed(const std::string& key,
        clock::time_point now) {
    if (!enabled())
        return std::nullopt;

    auto i = addrs_.find(key);

    if (i != addrs_.end() && expired(i->second, now)) {
        erase(i);
        i = addrs_.end();
    }

    if (i == addrs_.end()) {
        if (addrs_.size() >= settings_.max_addrs)
            evict(now);

        i = addrs_.emplace(key, record{}).first;
        i->second.window_start = now;
    } else {
        // Not checked while locked out, so there's nothing to count
        if (now < i->second.locked_until)
            return std::nullopt;

        unindex(i);
    }

    auto& r = i->second;
    std::optional<lockout> ret;

    if (now >= r.window_start + settings_.window) {
        r.window_start = now;
        r.failures = 0;
    }

    r.last_failure = now;
    r.failures++;

    if (r.failures >= settings_.max_failures) {
        if (r.lockouts < std::numeric_limits<unsigned int>::max())
            r.lockouts++;

        ret = lockout{r.failures, lockout_length(r.lockouts)};

        r.locked_until = now + ret->length;
        // The next window starts when the lockout ends
        r.window_start = r.locked_until;
        r.failures = 0;
    }

    index(i);

    return ret;
}

void login_failure_limit::succeeded(const std::string& key, clock::time_point now) {
    auto i = addrs_.find(key);

    if (i == addrs_.end())
        return;

    if (i->second.lockouts == 0) {
        erase(i);
        return;
    }

    // Neither index key changes; the window is left alone so steady logins can't keep the
    // history from expiring
    i->second.failures = 0;
}

void login_failure_limit::evict(clock::time_point now) {
    if (now - last_sweep_ >= sweep_interval || now < last_sweep_) {
        last_sweep_ = now;

        for (auto i = addrs_.begin(); i != addrs_.end(); ) {
            auto next = std::next(i);
            if (expired(i->second, now))
                erase(i);
            i = next;
        }
    }

    // Records with no lockout, oldest failure first, are never locked out; then by when
    // their lockout ends, so ones that ended come before ones still running
    while (addrs_.size() >= settings_.max_addrs) {
        const auto& order = !no_lockout_.empty() ? no_lockout_ : by_lockout_end_;
        if (order.empty())
            break;

        auto victim = addrs_.find(*order.begin()->second);
        if (victim == addrs_.end())
            break;

        erase(victim);
    }
}

void login_refusal_log::set_max_addrs(size_t max_addrs) {
    max_addrs_ = std::max(max_addrs, size_t{1});

    while (addrs_.size() > max_addrs_ && !by_logged_.empty())
        erase(addrs_.find(*by_logged_.begin()->second));
}

void login_refusal_log::erase(addr_map::iterator i) {
    if (i == addrs_.end())
        return;

    by_logged_.erase(index_entry{i->second, &i->first});
    addrs_.erase(i);
}

bool login_refusal_log::admit(const std::string& key, clock::time_point now, unsigned int& unlogged) {
    unlogged = 0;

    if (now - interval_start_ >= interval || now < interval_start_) {
        interval_start_ = now;
        lines_ = 0;
    }

    auto i = addrs_.find(key);
    const bool due = i == addrs_.end() || now - i->second >= interval || now < i->second;

    // A key held back by the overall cap isn't recorded, so it logs once there's room
    if (!due || lines_ >= max_lines_per_interval) {
        if (unlogged_ < std::numeric_limits<unsigned int>::max())
            unlogged_++;
        return false;
    }

    if (i != addrs_.end()) {
        by_logged_.erase(index_entry{i->second, &i->first});
        i->second = now;
    } else {
        // Oldest first: anything logged an interval ago is due again anyway, then whatever
        // it takes to fit
        while (!by_logged_.empty() && (addrs_.size() >= max_addrs_ ||
                    now - by_logged_.begin()->first >= interval))
            erase(addrs_.find(*by_logged_.begin()->second));

        i = addrs_.emplace(key, now).first;
    }

    by_logged_.emplace(i->second, &i->first);

    lines_++;
    unlogged = std::exchange(unlogged_, 0);

    return true;
}
