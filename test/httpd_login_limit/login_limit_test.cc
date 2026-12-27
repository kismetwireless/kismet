/* Tests for the per-address limit on failed web login passwords: the failure count and
 * window, lockout doubling and its cap, success clearing an address, record expiry, the
 * disabled limit, and the bounded table's eviction order.  Also the rate limit on the log line
 * for cross-site passwords: per key, the overall cap, the saturating count and its bounded table.
 * And the per-kind tables (Basic, URI, websocket URI): apart from each other, all configured,
 * and each bounded.
 *
 *   make test/httpd_login_limit/login_limit_test && test/httpd_login_limit/login_limit_test
 */

#include "config.h"

#include <chrono>
#include <cstdio>
#include <iterator>
#include <limits>
#include <string>

#include "kis_net_login_limit.h"

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

using namespace std::chrono_literals;
using clk = login_failure_limit::clock;

static login_failure_limit::settings small_settings() {
    login_failure_limit::settings s;
    s.max_failures = 3;
    s.window = 10s;
    s.lockout = 4s;
    s.max_lockout = 20s;
    s.max_addrs = 8;
    return s;
}

// Fails addr until it's locked out; returns the lockout length, or 0 if none started.  Not
// named lock: libc++ finds std::lock for these arguments by ADL
static std::chrono::seconds lock_out(login_failure_limit& l, const std::string& addr, clk::time_point now) {
    for (unsigned int i = 0; i < l.config().max_failures; i++) {
        auto r = l.failed(addr, now);
        if (r.has_value()) {
            CHECK(i + 1 == l.config().max_failures);
            CHECK(r->failures == l.config().max_failures);
            return r->length;
        }
    }
    return 0s;
}

static void test_defaults() {
    login_failure_limit l;
    CHECK(l.enabled());
    CHECK(l.config().max_failures == 10);
    CHECK(l.config().window == 60s);
    CHECK(l.config().lockout == 30s);
    CHECK(l.config().max_lockout == 900s);
    CHECK(l.config().max_addrs == 4096);

    auto t = clk::time_point{} + 1000s;
    for (int i = 0; i < 9; i++)
        CHECK(!l.failed("192.0.2.1", t).has_value());
    auto r = l.failed("192.0.2.1", t);
    CHECK(r.has_value() && r->failures == 10 && r->length == 30s);
    CHECK(l.locked_for("192.0.2.1", t) == 30s);
}

static void test_count_and_window() {
    login_failure_limit l(small_settings());
    auto t = clk::time_point{} + 1000s;

    CHECK(!l.failed("192.0.2.1", t).has_value());
    CHECK(!l.failed("192.0.2.1", t + 1s).has_value());
    CHECK(l.locked_for("192.0.2.1", t + 1s) == 0s);

    // The window passed, so the count starts over
    CHECK(!l.failed("192.0.2.1", t + 11s).has_value());
    CHECK(!l.failed("192.0.2.1", t + 12s).has_value());
    auto r = l.failed("192.0.2.1", t + 13s);
    CHECK(r.has_value() && r->length == 4s);

    CHECK(l.locked_for("192.0.2.1", t + 13s) == 4s);
    // Rounded up to whole seconds
    CHECK(l.locked_for("192.0.2.1", t + 13s + 500ms) == 4s);
    CHECK(l.locked_for("192.0.2.1", t + 16s + 1ms) == 1s);
    CHECK(l.locked_for("192.0.2.1", t + 17s) == 0s);

    // Failures while locked out aren't counted
    CHECK(!l.failed("192.0.2.1", t + 14s).has_value());
    CHECK(l.locked_for("192.0.2.1", t + 14s) == 3s);

    // Other addresses, IPv4 and IPv6 loopback among them, are separate
    CHECK(l.locked_for("192.0.2.2", t + 13s) == 0s);
    CHECK(lock_out(l, "127.0.0.1", t) == 4s);
    CHECK(l.locked_for("::1", t) == 0s);
    CHECK(lock_out(l, "::1", t) == 4s);
}

static void test_doubling_and_cap() {
    login_failure_limit l(small_settings());
    auto t = clk::time_point{} + 1000s;

    std::chrono::seconds expect[] = {4s, 8s, 16s, 20s, 20s, 20s};
    for (auto e : expect) {
        auto len = lock_out(l, "198.51.100.7", t);
        CHECK(len == e);
        CHECK(l.locked_for("198.51.100.7", t) == e);
        // Locked until the end, then the next failures count again
        CHECK(l.locked_for("198.51.100.7", t + len - 1s) == 1s);
        t += len;
        CHECK(l.locked_for("198.51.100.7", t) == 0s);
    }

    // Many lockouts never overflow the length
    for (int i = 0; i < 200; i++) {
        auto len = lock_out(l, "198.51.100.7", t);
        CHECK(len == 20s);
        t += len;
    }

    // A correct password clears the count but keeps the history, so the escalation stays
    CHECK(!l.failed("198.51.100.7", t).has_value());
    CHECK(!l.failed("198.51.100.7", t).has_value());
    l.succeeded("198.51.100.7", t);
    CHECK(l.size() == 1);
    CHECK(lock_out(l, "198.51.100.7", t) == 20s);
    t += 20s;

    // Polling with the right password doesn't reset it either; only the history expiring does
    for (int i = 0; i < 19; i++)
        l.succeeded("198.51.100.7", t + std::chrono::seconds{i});
    CHECK(lock_out(l, "198.51.100.7", t + 19s) == 20s);
    t += 19s + 20s;
    CHECK(lock_out(l, "198.51.100.7", t + 20s) == 4s);

    // With no lockout yet, success forgets the address
    login_failure_limit m(small_settings());
    CHECK(!m.failed("198.51.100.8", t).has_value());
    CHECK(!m.failed("198.51.100.8", t).has_value());
    m.succeeded("198.51.100.8", t);
    CHECK(m.size() == 0);
    CHECK(lock_out(m, "198.51.100.8", t) == 4s);
    m.succeeded("198.51.100.9", t);
    CHECK(m.size() == 1);
}

static void test_history_expiry() {
    login_failure_limit l(small_settings());
    auto t = clk::time_point{} + 1000s;

    CHECK(lock_out(l, "203.0.113.5", t) == 4s);
    t += 4s;
    // The history lasts max_lockout after the lockout ends
    CHECK(lock_out(l, "203.0.113.5", t + 19s) == 8s);
    t += 19s + 8s;
    CHECK(lock_out(l, "203.0.113.5", t + 20s) == 4s);

    // Failures without a lockout expire with their window
    login_failure_limit m(small_settings());
    t = clk::time_point{} + 1000s;
    CHECK(!m.failed("203.0.113.6", t).has_value());
    CHECK(!m.failed("203.0.113.6", t).has_value());
    CHECK(!m.failed("203.0.113.6", t + 10s).has_value());
    CHECK(!m.failed("203.0.113.6", t + 10s).has_value());
    CHECK(m.failed("203.0.113.6", t + 10s).has_value());

    // Logging in correctly every 5s, well inside each window, doesn't keep the history alive
    login_failure_limit p(small_settings());
    t = clk::time_point{} + 1000s;
    CHECK(lock_out(p, "203.0.113.7", t) == 4s);
    t += 4s;
    for (int i = 0; i <= 60; i += 5)
        p.succeeded("203.0.113.7", t + std::chrono::seconds{i});
    CHECK(lock_out(p, "203.0.113.7", t + 60s) == 4s);
}

static void test_disabled() {
    auto s = small_settings();
    s.max_failures = 0;
    login_failure_limit l(s);
    auto t = clk::time_point{} + 1000s;

    CHECK(!l.enabled());
    for (int i = 0; i < 1000; i++)
        CHECK(!l.failed("192.0.2.9", t).has_value());
    CHECK(l.locked_for("192.0.2.9", t) == 0s);
    CHECK(l.size() == 0);
}

static void test_sanitized_settings() {
    login_failure_limit::settings s;
    s.window = 0s;
    s.lockout = 0s;
    s.max_lockout = 0s;
    s.max_addrs = 0;
    login_failure_limit l(s);
    CHECK(l.config().window == 1s);
    CHECK(l.config().lockout == 1s);
    CHECK(l.config().max_lockout == 1s);
    CHECK(l.config().max_addrs == 1);

    s.lockout = 100s;
    s.max_lockout = 50s;
    l.configure(s);
    CHECK(l.config().max_lockout == 100s);

    // Huge values are capped so time arithmetic can't overflow
    s.window = std::chrono::seconds{4294967295LL};
    s.lockout = std::chrono::seconds{4294967295LL};
    s.max_lockout = std::chrono::seconds{4294967295LL};
    s.max_failures = 1;
    l.configure(s);
    CHECK(l.config().max_lockout == std::chrono::seconds{7 * 24 * 3600});
    auto t = clk::now();
    auto r = l.failed("192.0.2.10", t);
    CHECK(r.has_value() && r->length == l.config().max_lockout);
    CHECK(l.locked_for("192.0.2.10", t) == l.config().max_lockout);
    CHECK(l.locked_for("192.0.2.10", t + l.config().max_lockout) == 0s);
}

static std::string addr_n(int n) {
    return "2001:db8::" + std::to_string(n);
}

static void test_eviction() {
    auto s = small_settings();
    s.max_addrs = 4;
    auto t = clk::time_point{} + 1000s;

    // A flood of new addresses never grows the table past its cap
    {
        login_failure_limit l(s);
        for (int i = 0; i < 1000; i++) {
            l.failed(addr_n(i), t + std::chrono::seconds{i % 5});
            CHECK(l.size() <= 4);
        }
    }

    // Expired records go first
    {
        login_failure_limit l(s);
        CHECK(lock_out(l, addr_n(0), t) == 4s);
        l.failed(addr_n(1), t);
        l.failed(addr_n(2), t);
        l.failed(addr_n(3), t);
        // 1-3 expire with their window; 0 keeps its lockout history
        l.failed(addr_n(4), t + 11s);
        CHECK(l.size() == 2);
        CHECK(lock_out(l, addr_n(0), t + 11s) == 8s);
    }

    // Unlocked addresses with no lockout are evicted before locked ones, oldest first
    {
        login_failure_limit l(s);
        CHECK(lock_out(l, addr_n(0), t) == 4s);
        CHECK(lock_out(l, addr_n(1), t) == 4s);
        l.failed(addr_n(2), t + 2s);
        l.failed(addr_n(3), t + 1s);
        l.failed(addr_n(4), t + 3s);
        CHECK(l.size() == 4);
        // 3 was the oldest unlocked
        CHECK(!l.failed(addr_n(2), t + 3s).has_value());
        CHECK(l.failed(addr_n(2), t + 3s).has_value());
        CHECK(l.locked_for(addr_n(0), t + 3s) == 1s);
        CHECK(l.locked_for(addr_n(1), t + 3s) == 1s);

        // A flood of new addresses can't clear a lockout while unlocked records remain
        for (int i = 100; i < 200; i++)
            l.failed(addr_n(i), t + 3s);
        CHECK(l.locked_for(addr_n(0), t + 3s) == 1s);
        CHECK(l.locked_for(addr_n(1), t + 3s) == 1s);
        CHECK(l.locked_for(addr_n(2), t + 3s) == 4s);
    }

    // Addresses whose lockout ended go before those still locked out
    {
        login_failure_limit l(s);
        CHECK(lock_out(l, addr_n(0), t) == 4s);
        CHECK(lock_out(l, addr_n(1), t + 5s) == 4s);
        CHECK(lock_out(l, addr_n(2), t + 5s) == 4s);
        CHECK(lock_out(l, addr_n(3), t + 6s) == 4s);
        // 0's lockout ended at t + 4
        l.failed(addr_n(4), t + 6s);
        CHECK(l.size() == 4);
        CHECK(l.locked_for(addr_n(1), t + 6s) == 3s);
        CHECK(l.locked_for(addr_n(2), t + 6s) == 3s);
        CHECK(l.locked_for(addr_n(3), t + 6s) == 4s);
        CHECK(lock_out(l, addr_n(0), t + 6s) == 4s);
    }

    // With every record locked out, the one ending soonest goes
    {
        login_failure_limit l(s);
        CHECK(lock_out(l, addr_n(0), t + 1s) == 4s);
        CHECK(lock_out(l, addr_n(1), t) == 4s);
        CHECK(lock_out(l, addr_n(2), t + 2s) == 4s);
        CHECK(lock_out(l, addr_n(3), t + 3s) == 4s);
        l.failed(addr_n(4), t + 3s);
        CHECK(l.size() == 4);
        CHECK(l.locked_for(addr_n(1), t + 3s) == 0s);
        CHECK(l.locked_for(addr_n(0), t + 3s) == 2s);
    }
}

// The table and its two eviction indexes agree: every record is in exactly one, at its time
struct probe : public login_failure_limit {
    using login_failure_limit::login_failure_limit;

    bool has(const std::string& key) const {
        return addrs_.count(key) == 1;
    }

    bool consistent() const {
        if (no_lockout_.size() + by_lockout_end_.size() != addrs_.size())
            return false;
        for (const auto& [k, r] : addrs_) {
            auto& idx = r.lockouts == 0 ? no_lockout_ : by_lockout_end_;
            auto t = r.lockouts == 0 ? r.last_failure : r.locked_until;
            if (idx.count(index_entry{t, &k}) != 1)
                return false;
        }
        return true;
    }
};

static void test_addr_key() {
    auto k = login_failure_limit::addr_key;
    CHECK(k("192.0.2.1") == "192.0.2.1");
    CHECK(k("::ffff:192.0.2.1") == "192.0.2.1");
    CHECK(k("::1") == "::1");
    CHECK(k("2001:db8:1:2::5") == "2001:db8:1:2::/64");
    CHECK(k("2001:db8:1:2:abcd:ef01:2345:6789") == "2001:db8:1:2::/64");
    CHECK(k("2001:db8:1:2::5") == k("2001:db8:1:2:ffff:ffff:ffff:ffff"));
    CHECK(k("2001:db8:1:3::5") == "2001:db8:1:3::/64");
    CHECK(k("2001:db8:1:3::5") != k("2001:db8:1:2::5"));
    CHECK(k("2001:db8::1") == "2001:db8::/64");
    CHECK(k("fe80::1%eth0") == "fe80::/64%eth0");
    CHECK(k("fe80::abcd:1%eth0") == k("fe80::2%eth0"));
    CHECK(k("fe80::1%eth0") != k("fe80::1%eth1"));
    CHECK(k("fe80::1%3") == "fe80::/64%3");
    CHECK(k("") == "");
    CHECK(k("not:an:address") == "not:an:address");
    CHECK(k("::") == "::/64");
}

static void test_sweep_throttle() {
    auto s = small_settings();
    s.max_addrs = 4;
    probe l(s);
    auto t = clk::time_point{} + 1000s;

    l.failed("192.0.2.1", t);
    l.failed("192.0.2.2", t);
    l.failed("192.0.2.3", t + 500ms);
    l.failed("192.0.2.4", t + 500ms);

    // The sweep drops the two that expired at t + 10
    l.failed("192.0.2.11", t + 10200ms);
    CHECK(l.size() == 3);
    CHECK(!l.has("192.0.2.1") && !l.has("192.0.2.2"));
    l.failed("192.0.2.12", t + 10200ms);
    CHECK(l.size() == 4);

    // 3 and 4 expire at t + 10.5, but no sweep for a second; one is evicted, oldest first
    l.failed("192.0.2.13", t + 10700ms);
    CHECK(l.size() == 4);
    CHECK(!l.has("192.0.2.3") && l.has("192.0.2.4"));
    CHECK(l.consistent());

    // A second on, the sweep takes the expired one and nothing newer
    l.failed("192.0.2.14", t + 11300ms);
    CHECK(l.size() == 4);
    CHECK(!l.has("192.0.2.4"));
    CHECK(l.has("192.0.2.11") && l.has("192.0.2.12") && l.has("192.0.2.13") && l.has("192.0.2.14"));
    CHECK(l.consistent());
}

// Random failures, successes and time steps keep the indexes consistent and the table bounded
static void test_random_consistency() {
    auto s = small_settings();
    s.max_addrs = 16;
    probe l(s);
    auto t = clk::time_point{} + 1000s;
    unsigned int seed = 12345;
    auto next = [&seed]() {
        seed = seed * 1103515245 + 12345;
        return (seed >> 16) & 0x7fff;
    };

    for (int i = 0; i < 200000; i++) {
        auto key = addr_n(static_cast<int>(next() % 40));
        auto op = next() % 10;
        t += std::chrono::milliseconds{next() % 400};
        if (op == 0)
            l.succeeded(key, t);
        else if (l.locked_for(key, t) == 0s)
            l.failed(key, t);
        if (l.size() > 16 || (i % 1000 == 0 && !l.consistent())) {
            CHECK(false);
            break;
        }
    }
    CHECK(l.consistent());
}

// The refusal log's table and its index agree, and it can be probed by key
struct refusal_probe : public login_refusal_log {
    bool has(const std::string& key) const {
        return addrs_.count(key) == 1;
    }

    bool consistent() const {
        if (by_logged_.size() != addrs_.size())
            return false;
        for (const auto& [k, t] : addrs_) {
            if (by_logged_.count(index_entry{t, &k}) != 1)
                return false;
        }
        return true;
    }

    void set_unlogged(unsigned int n) { unlogged_ = n; }
};

static void test_refusal_per_key() {
    refusal_probe l;
    auto t = clk::time_point{} + 1000s;
    unsigned int unlogged = 99;

    CHECK(l.admit("192.0.2.1", t, unlogged));
    CHECK(unlogged == 0);

    // Held back within the interval, and counted
    CHECK(!l.admit("192.0.2.1", t + 1s, unlogged));
    CHECK(unlogged == 0);
    CHECK(!l.admit("192.0.2.1", t + 59s, unlogged));

    // Another key is independent
    CHECK(l.admit("192.0.2.2", t + 59s, unlogged));
    CHECK(unlogged == 2);

    CHECK(!l.admit("192.0.2.1", t + 59s + 999ms, unlogged));
    CHECK(l.admit("192.0.2.1", t + 60s, unlogged));
    CHECK(unlogged == 1);
    CHECK(l.size() == 2);
    CHECK(l.consistent());

    // One IPv6 /64 is one key
    auto k1 = login_failure_limit::addr_key("2001:db8:1:2::5");
    auto k2 = login_failure_limit::addr_key("2001:db8:1:2:ffff::9");
    CHECK(l.admit(k1, t + 61s, unlogged));
    CHECK(!l.admit(k2, t + 62s, unlogged));
    CHECK(l.size() == 3);
}

static void test_refusal_overall_cap() {
    refusal_probe l;
    auto t = clk::time_point{} + 1000s;
    unsigned int unlogged = 0;

    for (int i = 0; i < 10; i++)
        CHECK(l.admit(addr_n(i), t + std::chrono::seconds{i}, unlogged));

    // The 11th new key in the interval is held by the overall cap, and not recorded as logged
    CHECK(!l.admit(addr_n(10), t + 10s, unlogged));
    CHECK(!l.has(addr_n(10)));
    CHECK(!l.admit(addr_n(11), t + 30s, unlogged));
    CHECK(l.size() == 10);

    // Once the interval rolls over, the held key logs, with the held refusals counted
    CHECK(l.admit(addr_n(10), t + 60s, unlogged));
    CHECK(unlogged == 2);
    CHECK(l.has(addr_n(10)));
    CHECK(l.consistent());
}

static void test_refusal_unlogged_saturates() {
    refusal_probe l;
    auto t = clk::time_point{} + 1000s;
    unsigned int unlogged = 0;

    CHECK(l.admit("192.0.2.1", t, unlogged));
    l.set_unlogged(std::numeric_limits<unsigned int>::max() - 1);
    CHECK(!l.admit("192.0.2.1", t + 1s, unlogged));
    CHECK(!l.admit("192.0.2.1", t + 2s, unlogged));
    CHECK(!l.admit("192.0.2.1", t + 3s, unlogged));
    CHECK(l.admit("192.0.2.1", t + 61s, unlogged));
    CHECK(unlogged == std::numeric_limits<unsigned int>::max());

    CHECK(!l.admit("192.0.2.1", t + 62s, unlogged));
    CHECK(l.admit("192.0.2.2", t + 62s, unlogged));
    CHECK(unlogged == 1);
}

static void test_refusal_bounded() {
    refusal_probe l;
    l.set_max_addrs(8);
    auto t = clk::time_point{} + 1000s;
    unsigned int unlogged = 0;
    unsigned int logged = 0;

    // 10000 keys over 10000 s: at most 10 lines a minute, never more than 8 keys held
    for (int i = 0; i < 10000; i++) {
        if (l.admit(addr_n(i), t + std::chrono::seconds{i}, unlogged))
            logged++;
        if (l.size() > 8) {
            CHECK(false);
            break;
        }
    }
    CHECK(l.consistent());
    CHECK(logged <= (10000 / 60 + 1) * 10);

    // With the table full of recent keys, the oldest goes first
    refusal_probe f;
    f.set_max_addrs(4);
    for (int i = 0; i < 4; i++)
        CHECK(f.admit(addr_n(i), t + std::chrono::seconds{i}, unlogged));
    CHECK(f.admit(addr_n(4), t + 5s, unlogged));
    CHECK(f.size() == 4);
    CHECK(!f.has(addr_n(0)) && f.has(addr_n(1)) && f.has(addr_n(4)));
    CHECK(f.consistent());

    // Keys logged an interval ago are dropped before any recent one
    CHECK(f.admit(addr_n(5), t + 62s, unlogged));
    CHECK(f.size() <= 4);
    CHECK(!f.has(addr_n(1)) && f.has(addr_n(5)));
    CHECK(f.consistent());

    // Shrinking drops the oldest; 0 is taken as 1
    f.set_max_addrs(0);
    CHECK(f.size() == 1);
    CHECK(f.has(addr_n(5)));
    CHECK(f.consistent());
}

// Random keys and time steps keep the index consistent, the table bounded and the line cap
static void test_refusal_random() {
    refusal_probe l;
    l.set_max_addrs(16);
    auto t = clk::time_point{} + 1000s;
    unsigned int seed = 54321;
    auto next = [&seed]() {
        seed = seed * 1103515245 + 12345;
        return (seed >> 16) & 0x7fff;
    };
    unsigned int unlogged = 0;
    auto interval_start = t;
    unsigned int lines = 0;

    for (int i = 0; i < 200000; i++) {
        t += std::chrono::milliseconds{next() % 400};
        if (t - interval_start >= 60s) {
            interval_start = t;
            lines = 0;
        }
        if (l.admit(addr_n(static_cast<int>(next() % 40)), t, unlogged))
            lines++;
        if (l.size() > 16 || lines > 10 || (i % 1000 == 0 && !l.consistent())) {
            CHECK(false);
            break;
        }
    }
    CHECK(l.consistent());
}

static constexpr login_password_kind all_kinds[] = {
    login_password_kind::basic, login_password_kind::uri, login_password_kind::websocket,
};

static_assert(std::size(all_kinds) == login_failure_limits::kinds);

// Each kind's lockout leaves the other kinds' alone, from the same address
static void test_kinds_apart() {
    for (const auto locked : all_kinds) {
        login_failure_limits ls;
        ls.configure(small_settings());

        auto t = clk::time_point{} + 1000s;
        CHECK(lock_out(ls[locked], "192.0.2.7", t) == 4s);

        for (const auto other : all_kinds) {
            if (other == locked) {
                CHECK(ls[other].locked_for("192.0.2.7", t) == 4s);
                CHECK(ls[other].size() == 1);
            } else {
                CHECK(ls[other].locked_for("192.0.2.7", t) == 0s);
                CHECK(ls[other].size() == 0);
                // A full count of its own still to go
                CHECK(!ls[other].failed("192.0.2.7", t).has_value());
                CHECK(!ls[other].failed("192.0.2.7", t).has_value());
                CHECK(ls[other].failed("192.0.2.7", t).has_value());
            }
        }
    }

    // A success in one kind doesn't clear another's count
    login_failure_limits ls;
    ls.configure(small_settings());
    auto t = clk::time_point{} + 1000s;
    CHECK(!ls[login_password_kind::uri].failed("192.0.2.8", t).has_value());
    CHECK(!ls[login_password_kind::uri].failed("192.0.2.8", t).has_value());
    ls[login_password_kind::websocket].succeeded("192.0.2.8", t);
    ls[login_password_kind::basic].succeeded("192.0.2.8", t);
    CHECK(ls[login_password_kind::uri].failed("192.0.2.8", t).has_value());
}

// configure reaches every kind, and a default table uses the defaults
static void test_kinds_configure() {
    login_failure_limits ls;
    for (const auto k : all_kinds) {
        CHECK(ls[k].config().max_failures == login_failure_limit::default_max_failures);
        CHECK(ls[k].config().max_addrs == login_failure_limit::default_max_addrs);
    }

    ls.configure(small_settings());
    for (const auto k : all_kinds) {
        CHECK(ls[k].config().max_failures == 3);
        CHECK(ls[k].config().window == 10s);
        CHECK(ls[k].config().lockout == 4s);
        CHECK(ls[k].config().max_lockout == 20s);
        CHECK(ls[k].config().max_addrs == 8);
    }

    auto off = small_settings();
    off.max_failures = 0;
    ls.configure(off);
    for (const auto k : all_kinds)
        CHECK(!ls[k].enabled());

    // The same object through the const and non-const index
    const auto& cls = ls;
    for (const auto k : all_kinds)
        CHECK(&cls[k] == &ls[k]);
    CHECK(&ls[login_password_kind::basic] != &ls[login_password_kind::uri]);
    CHECK(&ls[login_password_kind::uri] != &ls[login_password_kind::websocket]);
}

// A flood of new addresses in every kind keeps each table at max_addrs
static void test_kinds_bounded() {
    login_failure_limits ls;
    auto s = small_settings();
    s.max_addrs = 64;
    ls.configure(s);

    auto t = clk::time_point{} + 1000s;
    for (int i = 0; i < 5000; i++) {
        const auto key = "198.18." + std::to_string(i / 250) + "." + std::to_string(i % 250);
        for (const auto k : all_kinds) {
            // Some addresses locked out, so eviction has both sets to work through
            const int n = (i % 7 == 0) ? 3 : 1;
            for (int f = 0; f < n; f++)
                if (ls[k].locked_for(key, t) == 0s)
                    ls[k].failed(key, t);
        }
        if (i % 500 == 0)
            t += 1s;
    }

    for (const auto k : all_kinds)
        CHECK(ls[k].size() <= 64 && ls[k].size() > 0);
}

int main() {
    test_kinds_apart();
    test_kinds_configure();
    test_kinds_bounded();
    test_refusal_per_key();
    test_refusal_overall_cap();
    test_refusal_unlogged_saturates();
    test_refusal_bounded();
    test_refusal_random();
    test_addr_key();
    test_sweep_throttle();
    test_random_consistency();
    test_defaults();
    test_count_and_window();
    test_doubling_and_cap();
    test_history_expiry();
    test_disabled();
    test_sanitized_settings();
    test_eviction();

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    printf("login limit tests passed\n");
    return 0;
}
