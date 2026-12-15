/* Tests for the external protocol command policy and the checks on plugin web routes and
 * response headers.
 *
 *   make test/external_policy/policy_test && test/external_policy/policy_test
 */

#include "config.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <mutex>
#include <regex>
#include <string>
#include <thread>
#include <vector>

#include "kis_external_packet.h"
#include "kis_external_policy.h"

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

static bool route_ok(const std::string& p) {
    return external_route_problem(p).empty();
}

static bool header_ok(const std::string& n, const std::string& v) {
    return external_header_problem(n, v).empty();
}

static void test_commands() {
    CHECK(kis_external_v3_server_api_cmd(KIS_EXTERNAL_V3_WEB_REGISTERURI) == "WEB_REGISTERURI");
    CHECK(kis_external_v3_server_api_cmd(KIS_EXTERNAL_V3_WEB_RESPONSE) == "WEB_RESPONSE");
    CHECK(kis_external_v3_server_api_cmd(KIS_EXTERNAL_V3_EVT_REGISTER) == "EVT_REGISTER");
    CHECK(kis_external_v3_server_api_cmd(KIS_EXTERNAL_V3_EVT_PUBLISH) == "EVT_PUBLISH");

    // Web login tokens are server API too: plugins only
    CHECK(kis_external_v3_server_api_cmd(KIS_EXTERNAL_V3_WEB_AUTHREQ) == "WEB_AUTHREQ");

    for (const auto c : {KIS_EXTERNAL_V3_CMD_PING, KIS_EXTERNAL_V3_CMD_PONG, KIS_EXTERNAL_V3_CMD_MESSAGE,
            KIS_EXTERNAL_V3_CMD_SHUTDOWN, KIS_EXTERNAL_V3_KDS_PACKET, KIS_EXTERNAL_V3_KDS_OPENREPORT,
            KIS_EXTERNAL_V3_KDS_NEWSOURCE, KIS_EXTERNAL_V3_EVT_EVENT, KIS_EXTERNAL_V3_WEB_REQUEST, 0, 0xffff})
        CHECK(kis_external_v3_server_api_cmd(c).empty());

    CHECK(kis_external_v2_server_api_cmd("HTTPREGISTERURI"));
    CHECK(kis_external_v2_server_api_cmd("HTTPRESPONSE"));
    CHECK(kis_external_v2_server_api_cmd("EVENTBUSREGISTER"));
    CHECK(kis_external_v2_server_api_cmd("EVENTBUSPUBLISH"));
    CHECK(kis_external_v2_server_api_cmd("HTTPAUTHREQ"));
    CHECK(!kis_external_v2_server_api_cmd("PING"));
    CHECK(!kis_external_v2_server_api_cmd(""));
    CHECK(!kis_external_v2_server_api_cmd("httpregisteruri"));
    CHECK(!kis_external_v2_server_api_cmd("HTTPREGISTERURIX"));

    for (const auto c : {KIS_EXTERNAL_V3_CMD_PING, KIS_EXTERNAL_V3_CMD_PONG, KIS_EXTERNAL_V3_CMD_MESSAGE,
            KIS_EXTERNAL_V3_CMD_SHUTDOWN, KIS_EXTERNAL_V3_KDS_NEWSOURCE})
        CHECK(kis_external_v3_remote_handshake_cmd(c));

    for (const auto c : {KIS_EXTERNAL_V3_WEB_REGISTERURI, KIS_EXTERNAL_V3_WEB_RESPONSE,
            KIS_EXTERNAL_V3_WEB_AUTHREQ, KIS_EXTERNAL_V3_EVT_REGISTER, KIS_EXTERNAL_V3_EVT_PUBLISH,
            KIS_EXTERNAL_V3_KDS_PACKET, KIS_EXTERNAL_V3_KDS_OPENREPORT, KIS_EXTERNAL_V3_KDS_PROBEREPORT,
            KIS_EXTERNAL_V3_KDS_TIMESYNCREQ, KIS_EXTERNAL_V3_KDS_ENVREPORT, KIS_EXTERNAL_V3_CMD_REGISTER,
            KIS_EXTERNAL_V3_CMD_ERROR, 0, 0xffff})
        CHECK(!kis_external_v3_remote_handshake_cmd(c));

    for (const auto c : {"PING", "PONG", "MESSAGE", "SHUTDOWN", "KDSNEWSOURCE"})
        CHECK(kis_external_v2_remote_handshake_cmd(c));

    for (const auto c : {"HTTPREGISTERURI", "HTTPRESPONSE", "HTTPAUTHREQ", "EVENTBUSREGISTER",
            "EVENTBUSPUBLISH", "KDSDATAREPORT", "KDSOPENSOURCEREPORT", "", "ping", "KDSNEWSOURCE2"})
        CHECK(!kis_external_v2_remote_handshake_cmd(c));
}

static void test_routes() {
    // The in-tree demo plugin's routes
    CHECK(route_ok("/proxytest/python.html"));
    CHECK(route_ok("/proxytest/python_get.html"));
    CHECK(route_ok("/proxytest/python_post.html"));
    CHECK(route_ok("/proxytest/stream.raw"));

    CHECK(route_ok("/plugin/demo/status.json"));
    CHECK(route_ok("/a"));
    CHECK(route_ok("/a-b_c~d.e/f/"));
    CHECK(route_ok(std::string("/") + std::string(kis_external_max_route_len - 1, 'a')));

    CHECK(!route_ok(""));
    CHECK(!route_ok("/"));
    CHECK(!route_ok("a/b"));
    CHECK(!route_ok(std::string("/") + std::string(kis_external_max_route_len, 'a')));
    CHECK(!route_ok("/.*"));
    CHECK(!route_ok("/(a+)+$"));
    CHECK(!route_ok("/("));
    CHECK(!route_ok("/a|b"));
    CHECK(!route_ok("/a[bc]"));
    CHECK(!route_ok("/a?b"));
    CHECK(!route_ok("/a*"));
    CHECK(!route_ok("/a+"));
    CHECK(!route_ok("/a{2}"));
    CHECK(!route_ok("/a^"));
    CHECK(!route_ok("/a$"));
    CHECK(!route_ok("/a\\d"));
    CHECK(!route_ok("/devices/:key/x"));
    CHECK(!route_ok("/a b"));
    CHECK(!route_ok("/a%2e"));
    CHECK(!route_ok("//a"));
    CHECK(!route_ok("/a//b"));
    CHECK(!route_ok("/../etc"));
    CHECK(!route_ok("/a/../b"));
    CHECK(!route_ok("/a/./b"));
    CHECK(!route_ok("/.hidden"));
    CHECK(!route_ok("/a/."));
    CHECK(!route_ok(std::string("/a\0b", 4)));
    CHECK(!route_ok("/a\r\n"));
    CHECK(!route_ok("/caf\xc3\xa9"));

    CHECK(external_route_verb_ok("GET"));
    CHECK(external_route_verb_ok("POST"));
    CHECK(external_route_verb_ok("PUT"));
    CHECK(external_route_verb_ok("DELETE"));
    CHECK(!external_route_verb_ok("get"));
    CHECK(!external_route_verb_ok(""));
    CHECK(!external_route_verb_ok("OPTIONS"));
    CHECK(!external_route_verb_ok("GET "));

    CHECK(external_route_pattern("/proxytest/python.html") == "/proxytest/python\\.html");
    CHECK(external_route_pattern("/a.b.c") == "/a\\.b\\.c");
    CHECK(external_route_pattern("/a-b_c~d") == "/a-b_c~d");

    // The pattern matches its own path, with or without a query, and nothing else
    const auto re = std::regex("^" + external_route_pattern("/proxytest/python.html") + "(\\?.*?)?$");
    CHECK(std::regex_match("/proxytest/python.html", re));
    CHECK(std::regex_match("/proxytest/python.html?a=1", re));
    CHECK(!std::regex_match("/proxytest/pythonXhtml", re));
    CHECK(!std::regex_match("/proxytest/python.html/x", re));
    CHECK(!std::regex_match("/index.html", re));
    CHECK(!std::regex_match("/", re));

    // A long path compiles and matches quickly; no peer-chosen regex reaches std::regex
    const auto longpath = std::string("/") + std::string(kis_external_max_route_len - 1, 'a');
    const auto t0 = std::chrono::steady_clock::now();
    const auto lre = std::regex("^" + external_route_pattern(longpath) + "(\\?.*?)?$");
    CHECK(std::regex_match(longpath, lre));
    CHECK(!std::regex_match(longpath + "b", lre));
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    CHECK(ms < 1000);
}

static void test_route_clash() {
    const auto a = next_external_route_owner();
    const auto b = next_external_route_owner();
    CHECK(a != 0);
    CHECK(b != a);

    // One plugin serves a path with each verb once
    CHECK(external_route_clash(a, "POST", a, "GET").empty());
    CHECK(external_route_clash(a, "PUT", a, "POST").empty());
    CHECK(external_route_clash(a, "GET", a, "GET") == "path and method are already registered");

    // Another plugin gets none of that path, whatever the verb
    CHECK(external_route_clash(b, "GET", a, "GET") == "path is already registered by another plugin");
    CHECK(external_route_clash(b, "DELETE", a, "GET") == "path is already registered by another plugin");
}

static void test_headers() {
    CHECK(header_ok("Content-Type", "text/html"));
    CHECK(header_ok("Cache-Control", "no-cache, no-store"));
    CHECK(header_ok("X-Plugin", "a\tb"));
    CHECK(header_ok("X-Plugin", ""));
    CHECK(header_ok("X-Utf8", "caf\xc3\xa9"));
    CHECK(header_ok("!#$%&'*+-.^_`|~", "x"));
    CHECK(header_ok(std::string(kis_external_max_header_name_len, 'a'), "x"));
    CHECK(header_ok("X", std::string(kis_external_max_header_value_len, 'v')));

    CHECK(!header_ok("", "x"));
    CHECK(!header_ok(std::string(kis_external_max_header_name_len + 1, 'a'), "x"));
    CHECK(!header_ok("X", std::string(kis_external_max_header_value_len + 1, 'v')));
    CHECK(!header_ok("X-A:B", "x"));
    CHECK(!header_ok("X A", "x"));
    CHECK(!header_ok("X\r\nSet-Cookie", "x"));
    CHECK(!header_ok(std::string("X\0", 2), "x"));
    CHECK(!header_ok("X(", "x"));
    CHECK(!header_ok("X\"", "x"));
    CHECK(!header_ok("X\xc3\xa9", "x"));

    CHECK(!header_ok("X", "a\r\nSet-Cookie: KISMET=x"));
    CHECK(!header_ok("X", "a\rb"));
    CHECK(!header_ok("X", "a\nb"));
    CHECK(!header_ok("X", std::string("a\0b", 3)));
    CHECK(!header_ok("X", "a\x01"));
    CHECK(!header_ok("X", "a\x1f"));
    CHECK(!header_ok("X", "a\x7f"));

    for (const auto h : {"Content-Length", "content-length", "TRANSFER-ENCODING", "Connection",
            "Keep-Alive", "Upgrade", "TE", "Trailer", "Proxy-Connection"})
        CHECK(!header_ok(h, "x"));

    CHECK(header_ok("Content-Lengthx", "1"));
    CHECK(header_ok("X-Connection", "close"));
}

static void test_log_limiter() {
    kis_log_limiter lim{10};

    CHECK(lim.due(100) == 0);
    CHECK(!lim.due(100));
    CHECK(!lim.due(105));
    CHECK(!lim.due(109));
    CHECK(lim.due(110) == 3);
    CHECK(!lim.due(110));
    CHECK(lim.due(500) == 1);
    CHECK(lim.due(510) == 0);

    // A clock behind the last line (another thread's later now) never passes, but is counted
    CHECK(!lim.due(400));
    CHECK(!lim.due(519));
    CHECK(lim.due(520) == 2);

    kis_log_limiter each{1};
    CHECK(each.due(1) == 0);
    CHECK(!each.due(1));
    CHECK(each.due(2) == 1);

    // Each limiter counts on its own
    kis_log_limiter a{10}, b{10};
    CHECK(a.due(100) == 0);
    CHECK(b.due(100) == 0);
    CHECK(!a.due(101));
    CHECK(!a.due(102));
    CHECK(b.due(110) == 0);
    CHECK(a.due(110) == 2);

    // The clock overload: one line, then quiet within the interval
    kis_log_limiter mono{3600};
    CHECK(mono.due() == 0);
    CHECK(!mono.due());
    CHECK(!mono.due());

    // Static and namespace scope limiters are constant initialized
    static constinit kis_log_limiter at_load{10};
    CHECK(at_load.due(1) == 0);
    static constinit kis_log_limiter burst_at_load{10, 3};
    CHECK(burst_at_load.due(1) == 0);

    // A burst: that many lines per interval, then counted until the next interval
    kis_log_limiter burst{10, 3};
    CHECK(burst.due(100) == 0);
    CHECK(burst.due(101) == 0);
    CHECK(burst.due(109) == 0);
    CHECK(!burst.due(109));
    CHECK(!burst.due(109));
    CHECK(burst.due(110) == 2);
    CHECK(burst.due(110) == 0);
    CHECK(burst.due(119) == 0);
    CHECK(!burst.due(119));
    CHECK(burst.due(500) == 1);
    // A clock behind the interval's start counts as inside it
    CHECK(burst.due(400) == 0);
    CHECK(burst.due(501) == 0);
    CHECK(!burst.due(502));
    CHECK(!burst.due(509));
    CHECK(burst.due(510) == 2);

    // A burst of 0 acts as 1: the line that opens an interval always goes out
    kis_log_limiter zero{10, 0};
    CHECK(zero.due(100) == 0);
    CHECK(!zero.due(100));
    CHECK(zero.due(110) == 1);

    CHECK(kis_log_suppressed_note(0).empty());
    CHECK(kis_log_suppressed_note(1) == " (1 similar suppressed)");
    CHECK(kis_log_suppressed_note(199) == " (199 similar suppressed)");
    CHECK(kis_log_suppressed_note(UINT64_MAX) == " (18446744073709551615 similar suppressed)");
}

// A source's own gate held back lines before the cross-source limiter sees one: the limiter's
// note counts them whether it passes that line or holds it too
static void test_log_limiter_after_held() {
    kis_log_limiter lim{10};

    CHECK(lim.due_after_held(3, 100) == 3);
    CHECK(!lim.due_after_held(5, 101));
    CHECK(!lim.due_after_held(0, 102));
    CHECK(!lim.due(103));
    // 5 + its own line, the next line, and the plain one
    CHECK(lim.due_after_held(2, 110) == 10);
    CHECK(lim.due_after_held(0, 120) == 0);
    CHECK(lim.due(130) == 0);

    kis_log_limiter burst{10, 2};
    CHECK(burst.due_after_held(1, 100) == 1);
    CHECK(burst.due_after_held(4, 101) == 4);
    CHECK(!burst.due_after_held(7, 102));
    CHECK(burst.due_after_held(0, 110) == 8);

    kis_log_limiter mono{3600};
    CHECK(mono.due_after_held(9) == 9);
    CHECK(!mono.due_after_held(9));
}

// Every line asked for is either logged or counted in a later logged line, exactly once
static void test_log_limiter_threads() {
    constexpr int n_threads = 8;
    constexpr int per_thread = 20000;

    // Same second: exactly one line, and the flush line carries the rest
    kis_log_limiter same{10};
    std::atomic<int> passed{0};
    std::atomic<uint64_t> counted{0};
    std::vector<std::thread> threads;

    for (int t = 0; t < n_threads; t++) {
        threads.emplace_back([&]() {
            for (int i = 0; i < per_thread; i++) {
                if (auto n = same.due(1000)) {
                    passed++;
                    counted += *n;
                }
            }
        });
    }

    for (auto& t : threads)
        t.join();
    threads.clear();

    CHECK(passed.load() == 1);
    auto flush = same.due(2000);
    CHECK(flush.has_value());
    CHECK(counted.load() + flush.value_or(0) == n_threads * per_thread - 1);

    // Same second with a burst: exactly the burst passes
    kis_log_limiter same_burst{10, 5};
    passed = 0;
    counted = 0;

    for (int t = 0; t < n_threads; t++) {
        threads.emplace_back([&]() {
            for (int i = 0; i < per_thread; i++) {
                if (auto n = same_burst.due(1000)) {
                    passed++;
                    counted += *n;
                }
            }
        });
    }

    for (auto& t : threads)
        t.join();
    threads.clear();

    CHECK(passed.load() == 5);
    flush = same_burst.due(2000);
    CHECK(flush.has_value());
    CHECK(counted.load() + flush.value_or(0) == n_threads * per_thread - 5);

    // The clock moving on while threads race: lines + counts + the flush add up to every call
    kis_log_limiter moving{2};
    std::atomic<uint64_t> lines{0};
    counted = 0;

    for (int t = 0; t < n_threads; t++) {
        threads.emplace_back([&]() {
            for (int i = 0; i < per_thread; i++) {
                if (auto n = moving.due(1 + i / 100)) {
                    lines++;
                    counted += *n;
                }
            }
        });
    }

    for (auto& t : threads)
        t.join();

    flush = moving.due(1000000);
    CHECK(flush.has_value());
    CHECK(lines.load() >= 1);
    CHECK(lines.load() + 1 + counted.load() + flush.value_or(0) == n_threads * per_thread + 1);
}

// One source's repeated error: logged at once, then at most once a minute with the count
// held back; a new reason at once; after an open that lasted a minute, at once again
static void test_repeat_gate() {
    const std::string busy = "could not open rtl-sdr device 0: in use by another program";
    const std::string gone = "could not open rtl-sdr device 0: it was removed";

    {
        kis_repeat_log_gate g;
        CHECK(g.due(busy, 1000) == std::optional<uint64_t>(0));

        // Every 5.5 s retry inside the minute is held
        for (int t = 1005; t < 1060; t += 5)
            CHECK(!g.due(busy, t));
        CHECK(g.due(busy, 1060) == std::optional<uint64_t>(11));
        CHECK(!g.due(busy, 1061));
        CHECK(!g.due(busy, 1119));
        CHECK(g.due(busy, 1120) == std::optional<uint64_t>(2));

        // Flat: the next minute again, never longer
        for (int t = 1125; t < 1180; t += 5)
            CHECK(!g.due(busy, t));
        CHECK(g.due(busy, 1180) == std::optional<uint64_t>(11));
        CHECK(g.due(busy, 1300) == std::optional<uint64_t>(0));

        // A new reason at once; the old one's held count doesn't carry over
        CHECK(!g.due(busy, 1301));
        CHECK(g.due(gone, 1302) == std::optional<uint64_t>(0));
        CHECK(!g.due(gone, 1303));
        // and back: a change again
        CHECK(g.due(busy, 1304) == std::optional<uint64_t>(0));
        CHECK(!g.due(busy, 1305));

        g.reset();
        CHECK(g.due(busy, 1306) == std::optional<uint64_t>(0));
    }

    // A source that opened and stayed up a minute logs its next error at once; one that
    // flapped (up less than a minute) stays held
    {
        kis_repeat_log_gate g;
        CHECK(g.due(busy, 0) == std::optional<uint64_t>(0));
        g.opened(5);
        CHECK(!g.due(busy, 30));
        g.opened(35);
        CHECK(!g.due(busy, 59));
        CHECK(g.due(busy, 60) == std::optional<uint64_t>(2));

        g.opened(100);
        CHECK(g.due(busy, 160) == std::optional<uint64_t>(0));
        CHECK(!g.due(busy, 161));
        CHECK(g.due(busy, 220) == std::optional<uint64_t>(1));
    }

    // An open counts for the first error after it only
    {
        kis_repeat_log_gate g(100, 10);
        CHECK(g.due(busy, 0) == std::optional<uint64_t>(0));
        g.opened(1);
        CHECK(!g.due(busy, 2));
        CHECK(!g.due(busy, 50));
        g.opened(51);
        g.opened(60);
        CHECK(!g.due(busy, 65));
        g.opened(66);
        CHECK(g.due(busy, 76) == std::optional<uint64_t>(0));
    }

    // A monotonic clock that goes backwards (or a caller with a different epoch) logs
    {
        kis_repeat_log_gate g;
        CHECK(g.due(busy, 500) == std::optional<uint64_t>(0));
        CHECK(!g.due(busy, 510));
        CHECK(g.due(busy, 499) == std::optional<uint64_t>(1));
        CHECK(!g.due(busy, 500));

        g.opened(1000);
        CHECK(g.due(busy, 900) == std::optional<uint64_t>(0));
    }

    // Compared by the first max_reason_len bytes and the length; nothing kept past that
    {
        kis_repeat_log_gate g;
        std::string a(4096, 'x'), b(4096, 'x'), c(4097, 'x');
        b[4000] = 'y';
        CHECK(g.due(a, 0) == std::optional<uint64_t>(0));
        CHECK(!g.due(b, 1));
        CHECK(g.due(c, 2) == std::optional<uint64_t>(0));

        std::string p(kis_repeat_log_gate::max_reason_len - 1, 'q'), q = p + "r";
        CHECK(g.due(p, 3) == std::optional<uint64_t>(0));
        CHECK(g.due(q, 4) == std::optional<uint64_t>(0));
        CHECK(!g.due(q, 5));

        // Empty and embedded NUL reasons are reasons like any other
        CHECK(g.due("", 6) == std::optional<uint64_t>(0));
        CHECK(!g.due("", 7));
        CHECK(g.due(std::string_view("a\0b", 3), 8) == std::optional<uint64_t>(0));
        CHECK(g.due(std::string_view("a\0c", 3), 9) == std::optional<uint64_t>(0));
    }

    // Intervals other than the default
    {
        kis_repeat_log_gate g(10, 0);
        CHECK(g.due(busy, 0) == std::optional<uint64_t>(0));
        CHECK(!g.due(busy, 9));
        CHECK(g.due(busy, 10) == std::optional<uint64_t>(1));
        g.opened(11);
        CHECK(g.due(busy, 11) == std::optional<uint64_t>(0));
    }

    // The monotonic forms
    {
        kis_repeat_log_gate g;
        CHECK(g.due(busy) == std::optional<uint64_t>(0));
        CHECK(!g.due(busy));
        g.opened();
        CHECK(!g.due(busy));
    }
}

static void test_open_window() {
    kis_open_window w;

    // No open, or an open already counted: not up
    CHECK(!w.stayed_up(100));
    w.opened(100);
    CHECK(!w.stayed_up(159));
    CHECK(!w.stayed_up(1000));

    w.opened(200);
    CHECK(w.stayed_up(260));
    CHECK(!w.stayed_up(400));

    // The last open is the one timed
    w.opened(300);
    w.opened(390);
    CHECK(!w.stayed_up(400));

    // A clock that went backwards counts as up
    w.opened(500);
    CHECK(w.stayed_up(499));

    kis_open_window z(0);
    z.opened(10);
    CHECK(z.stayed_up(10));

    kis_open_window m;
    CHECK(!m.stayed_up());
    m.opened();
    CHECK(!m.stayed_up());
}

// The retry count and delay as handle_source_error keeps them: a source that opens and fails
// within seconds keeps backing off, one that stayed up a minute starts again at 5 seconds
static void test_retry_backoff() {
    struct source {
        kis_open_window w;
        unsigned int failures{0};

        unsigned int fail(int64_t now_s, unsigned int max_s) {
            if (w.stayed_up(now_s))
                failures = 0;
            return kis_source_retry_delay_s(++failures, max_s);
        }
    };

    {
        source s;
        int64_t t = 1000;
        std::vector<unsigned int> delays;

        delays.push_back(s.fail(t, 60));
        for (int i = 0; i < 6; i++) {
            t += delays.back();
            s.w.opened(t);
            t += 2;
            delays.push_back(s.fail(t, 60));
        }

        CHECK((delays == std::vector<unsigned int>{5, 10, 20, 40, 60, 60, 60}));
        CHECK(s.failures == 7);

        // Up just under a minute: still backing off
        t += delays.back();
        s.w.opened(t);
        CHECK(s.fail(t + 59, 60) == 60);
        CHECK(s.failures == 8);

        // Up a minute or more: the count and the delay start again
        s.w.opened(t + 100);
        CHECK(s.fail(t + 160, 60) == 5);
        CHECK(s.failures == 1);

        s.w.opened(t + 165);
        CHECK(s.fail(t + 167, 60) == 10);
        CHECK(s.failures == 2);
        s.w.opened(t + 177);
        CHECK(s.fail(t + 177 + 3600, 60) == 5);
        CHECK(s.failures == 1);
    }

    // The default fixed 5 seconds is unchanged however the source flaps
    {
        source s;
        for (int64_t t = 0; t < 600; t += 7) {
            CHECK(s.fail(t, 5) == 5);
            s.w.opened(t + 5);
        }
    }

    // A failure with no open between (the re-open failed) counts too
    {
        source s;
        CHECK(s.fail(0, 3600) == 5);
        CHECK(s.fail(5, 3600) == 10);
        CHECK(s.fail(15, 3600) == 20);
    }
}

// A remote whose open fails reconnects as a new source object every time; the gates kept by
// key carry the limit across those connects
static void test_repeat_registry() {
    using kind = kis_repeat_gate_kind;
    const std::string key = kis_remote_repeat_key("5A5A5A5A-0000-0000-0000-0000000000B1", "rtl433", "rtl433-0",
            "192.0.2.1");
    const std::string busy = "could not open rtl-sdr device 0: in use by another program";

    {
        kis_repeat_log_registry r;

        // The R-32 pattern: a failed open every 5.5 s, each from a new source object
        CHECK(r.due(key, kind::error_line, busy, 1000) == std::optional<uint64_t>(0));
        CHECK(r.due(key, kind::source_error, busy, 1000) == std::optional<uint64_t>(0));
        CHECK(r.due(key, kind::connect_error, busy, 1000) == std::optional<uint64_t>(0));

        int held = 0;
        for (int t = 1005; t < 1060; t += 5) {
            CHECK(!r.due(key, kind::error_line, busy, t));
            CHECK(!r.due(key, kind::source_error, busy, t));
            CHECK(!r.due(key, kind::connect_error, busy, t));
            held++;
        }

        CHECK(r.due(key, kind::error_line, busy, 1060) == std::optional<uint64_t>(held));
        CHECK(r.due(key, kind::source_error, busy, 1060) == std::optional<uint64_t>(held));
        CHECK(r.due(key, kind::connect_error, busy, 1060) == std::optional<uint64_t>(held));
        CHECK(r.size() == 1);

        // Each kind keeps its own reason
        CHECK(r.due(key, kind::source_error, "rewritten", 1061) == std::optional<uint64_t>(0));
        CHECK(!r.due(key, kind::error_line, busy, 1061));

        // Another source is gated on its own
        const auto other = kis_remote_repeat_key("5A5A5A5A-0000-0000-0000-0000000000B2", "", "", "");
        CHECK(r.due(other, kind::error_line, busy, 1062) == std::optional<uint64_t>(0));
        CHECK(r.size() == 2);
    }

    // Up a minute after an open: the next error at once; flapping stays held.  An open of a
    // key with no errors adds nothing.
    {
        kis_repeat_log_registry r;

        r.opened(key, 0);
        CHECK(r.size() == 0);

        CHECK(r.due(key, kind::error_line, busy, 10) == std::optional<uint64_t>(0));
        r.opened(key, 15);
        CHECK(!r.due(key, kind::error_line, busy, 40));
        r.opened(key, 100);
        CHECK(r.due(key, kind::error_line, busy, 160) == std::optional<uint64_t>(0));
        CHECK(!r.due(key, kind::error_line, busy, 161));
    }

    // Bounded: an entry that can't hold anything back goes first, then the one used longest ago
    {
        kis_repeat_log_registry r(4, 60, 60);

        for (int i = 0; i < 4; i++)
            CHECK(r.due("k" + std::to_string(i), kind::error_line, busy, 100 + i) == std::optional<uint64_t>(0));
        CHECK(r.size() == 4);

        // k1 holds a line back, so it isn't idle; k0, k2, k3 are idle by 170
        CHECK(!r.due("k1", kind::error_line, busy, 150));
        CHECK(r.due("k4", kind::error_line, busy, 170) == std::optional<uint64_t>(0));
        CHECK(r.size() == 2);
        CHECK(r.due("k1", kind::error_line, busy, 171) == std::optional<uint64_t>(1));

        // Full of entries holding lines back: the least recently used goes
        kis_repeat_log_registry f(3, 60, 60);
        for (int i = 0; i < 3; i++) {
            CHECK(f.due("h" + std::to_string(i), kind::error_line, busy, 0) == std::optional<uint64_t>(0));
            CHECK(!f.due("h" + std::to_string(i), kind::error_line, busy, 1 + i));
        }
        CHECK(!f.due("h0", kind::error_line, busy, 10));
        CHECK(f.due("h3", kind::error_line, busy, 11) == std::optional<uint64_t>(0));
        CHECK(f.size() == 3);
        // h1 was evicted: it starts over
        CHECK(f.due("h1", kind::error_line, busy, 12) == std::optional<uint64_t>(0));
        CHECK(f.size() == 3);
        CHECK(!f.due("h0", kind::error_line, busy, 13));

        // A held count left an hour gives way too
        kis_repeat_log_registry o(2, 60, 60);
        CHECK(o.due("a", kind::error_line, busy, 0) == std::optional<uint64_t>(0));
        CHECK(!o.due("a", kind::error_line, busy, 1));
        CHECK(o.due("b", kind::error_line, busy, 2) == std::optional<uint64_t>(0));
        CHECK(!o.due("b", kind::error_line, busy, 3));
        CHECK(o.due("c", kind::error_line, busy, 3602) == std::optional<uint64_t>(0));
        CHECK(o.size() == 2);
        CHECK(o.due("b", kind::error_line, busy, 3603) == std::optional<uint64_t>(1));
    }

    // A hostile remote minting keys never grows it past the cap
    {
        kis_repeat_log_registry r;

        for (int i = 0; i < 5000; i++) {
            const auto k = kis_remote_repeat_key(std::to_string(i), "", "", "");
            CHECK(r.due(k, kind::error_line, busy, 1) == std::optional<uint64_t>(0));
            CHECK(!r.due(k, kind::error_line, busy, 2));
        }
        CHECK(r.size() == kis_repeat_log_registry::default_max_entries);

        // Keys longer than the cap compare by their first max_key_len bytes
        std::string a(1000, 'a'), b = a;
        b[900] = 'b';
        CHECK(r.due(a, kind::error_line, busy, 3) == std::optional<uint64_t>(0));
        CHECK(!r.due(b, kind::error_line, busy, 4));
    }

    // The monotonic forms
    {
        kis_repeat_log_registry r;
        CHECK(r.due(key, kind::error_line, busy) == std::optional<uint64_t>(0));
        CHECK(!r.due(key, kind::error_line, busy));
        r.opened(key);
        CHECK(!r.due(key, kind::error_line, busy));
    }
}

static void test_remote_repeat_key() {
    // The UUID and peer address when there is a UUID: the definition can change, and one
    // UUID announced from two hosts (serial-derived UUIDs collide) gets two gates
    CHECK(kis_remote_repeat_key("AA", "rtl433", "rtl433-0", "192.0.2.1") ==
            kis_remote_repeat_key("AA", "adsb", "x", "192.0.2.1"));
    CHECK(kis_remote_repeat_key("AA", "rtl433", "rtl433-0", "192.0.2.1") !=
            kis_remote_repeat_key("AA", "rtl433", "rtl433-0", "198.51.100.7"));
    CHECK(kis_remote_repeat_key("AA", "", "", "") != kis_remote_repeat_key("AB", "", "", ""));
    CHECK(kis_remote_repeat_key("AA", "", "", "1") != kis_remote_repeat_key("AA1", "", "", ""));

    // Without one: type, interface and peer, none of them able to pose as another
    const auto k = kis_remote_repeat_key("", "rtl433", "rtl433-0", "192.0.2.1");
    CHECK(k == kis_remote_repeat_key("", "rtl433", "rtl433-0", "192.0.2.1"));
    CHECK(k != kis_remote_repeat_key("", "rtl433", "rtl433-0", "192.0.2.2"));
    CHECK(k != kis_remote_repeat_key("", "rtl433", "rtl433-1", "192.0.2.1"));
    CHECK(k != kis_remote_repeat_key("", "rtl433x", "rtl433-0", "192.0.2.1"));
    CHECK(kis_remote_repeat_key("", "a|b", "c", "d") != kis_remote_repeat_key("", "a", "b|c", "d"));
    CHECK(kis_remote_repeat_key("", "ab", "", "") != kis_remote_repeat_key("", "a", "b", ""));
    CHECK(k != kis_remote_repeat_key("uuid:", "", "", ""));

    // Capped, whatever the parts hold
    const std::string huge(100000, 'z');
    CHECK(kis_remote_repeat_key(huge, "", "", "").size() <= kis_repeat_log_registry::max_key_len);
    CHECK(kis_remote_repeat_key(huge, huge, huge, huge).size() <= kis_repeat_log_registry::max_key_len);
    CHECK(kis_remote_repeat_key("", huge, huge, huge).size() <= kis_repeat_log_registry::max_key_len);
    CHECK(kis_remote_repeat_key(std::string_view("a\0b", 3), "", "", "") !=
            kis_remote_repeat_key(std::string_view("a\0c", 3), "", "", ""));
}

// Two source objects of one remote, as two connections at once, use the gates through their
// owner's lock: the counts add up whichever thread sees each error
static void test_repeat_registry_threads() {
    kis_repeat_log_registry r;
    std::mutex m;
    std::atomic<uint64_t> logged{0}, held{0};

    auto worker = [&]() {
        for (int i = 0; i < 1000; i++) {
            std::lock_guard<std::mutex> lk(m);
            if (r.due("same", kis_repeat_gate_kind::error_line, "busy", 5))
                logged++;
            else
                held++;
        }
    };

    std::thread a(worker), b(worker);
    a.join();
    b.join();

    CHECK(logged == 1 && held == 1999);
    CHECK(r.due("same", kis_repeat_gate_kind::error_line, "busy", 65) == std::optional<uint64_t>(1999));
}

// The remote SOURCEERROR path: each remote's gate, then one limit across remotes (60 s, burst
// 10, as kis_datasource uses).  A remote minting a new UUID per connect gets at most the burst
// per interval, the held ones counted into the next alert; one remote failing alone still alerts.
static void test_remote_alert_limit() {
    kis_repeat_log_registry gates;
    kis_log_limiter shared{60, 10};
    const std::string busy = "busy";
    uint64_t raised = 0, counted = 0;

    for (int i = 0; i < 380; i++) {
        const auto key = kis_remote_repeat_key("uuid-" + std::to_string(i), "", "", "");
        if (const auto repeat = gates.due(key, kis_repeat_gate_kind::source_error, busy, 1000 + i / 10)) {
            if (const auto held = shared.due_after_held(*repeat, 1000 + i / 10)) {
                raised++;
                counted += *held;
            }
        }
    }

    // 380 connects over 38 s, inside one interval
    CHECK(raised == 10);
    CHECK(counted == 0);

    // The next interval's first alert carries all of them
    const auto key = kis_remote_repeat_key("uuid-late", "", "", "");
    const auto repeat = gates.due(key, kis_repeat_gate_kind::source_error, busy, 1060);
    CHECK(repeat == std::optional<uint64_t>(0));
    CHECK(shared.due_after_held(*repeat, 1060) == std::optional<uint64_t>(370));

    // One remote failing every 5 s: its own gate keeps it to once a minute, the shared limit
    // lets that through
    kis_repeat_log_registry one;
    kis_log_limiter quiet{60, 10};
    raised = 0;
    for (int t = 0; t < 120; t += 5) {
        if (const auto r = one.due("uuid:same", kis_repeat_gate_kind::source_error, busy, 5000 + t))
            if (quiet.due_after_held(*r, 5000 + t))
                raised++;
    }
    CHECK(raised == 2);
}

// The definition warning's gate (T-371) is its own: a warning held back doesn't hold back an
// error of the same key, nor the other way round, and it is kept across reconnects like them
static void test_definition_warning_gate() {
    kis_repeat_log_registry r;
    const std::string warn = "'19' after protocols= has no '='";

    CHECK(r.due("uuid:a", kis_repeat_gate_kind::definition_warning, warn, 100) == std::optional<uint64_t>(0));
    CHECK(!r.due("uuid:a", kis_repeat_gate_kind::definition_warning, warn, 110));
    CHECK(!r.due("uuid:a", kis_repeat_gate_kind::definition_warning, warn, 120));

    for (const auto k : {kis_repeat_gate_kind::error_line, kis_repeat_gate_kind::source_error,
            kis_repeat_gate_kind::connect_error, kis_repeat_gate_kind::helper_error}) {
        CHECK(r.due("uuid:a", k, warn, 121) == std::optional<uint64_t>(0));
        CHECK(!r.due("uuid:a", k, warn, 122));
    }

    CHECK(!r.due("uuid:a", kis_repeat_gate_kind::definition_warning, warn, 130));

    // Another key, or another warning, is logged at once
    CHECK(r.due("uuid:b", kis_repeat_gate_kind::definition_warning, warn, 130) == std::optional<uint64_t>(0));
    CHECK(r.due("uuid:a", kis_repeat_gate_kind::definition_warning, warn + "x", 131) == std::optional<uint64_t>(0));

    // After the interval, the line carries the count held back for that warning
    CHECK(r.due("uuid:a", kis_repeat_gate_kind::definition_warning, warn, 200) == std::optional<uint64_t>(0));
    CHECK(!r.due("uuid:a", kis_repeat_gate_kind::definition_warning, warn, 201));
    CHECK(r.due("uuid:a", kis_repeat_gate_kind::definition_warning, warn, 261) == std::optional<uint64_t>(1));

    // An entry holding only a warning count isn't dropped as idle
    kis_repeat_log_registry small{4};
    CHECK(small.due("k0", kis_repeat_gate_kind::definition_warning, warn, 10) == std::optional<uint64_t>(0));
    CHECK(small.due("k1", kis_repeat_gate_kind::definition_warning, warn, 10) == std::optional<uint64_t>(0));
    CHECK(!small.due("k1", kis_repeat_gate_kind::definition_warning, warn, 11));
    CHECK(small.due("k2", kis_repeat_gate_kind::error_line, "e", 80) == std::optional<uint64_t>(0));
    CHECK(small.size() == 2);
    CHECK(small.due("k1", kis_repeat_gate_kind::definition_warning, warn, 81) == std::optional<uint64_t>(1));
}

int main() {
    test_commands();
    test_routes();
    test_route_clash();
    test_headers();
    test_log_limiter();
    test_log_limiter_after_held();
    test_log_limiter_threads();
    test_repeat_gate();
    test_open_window();
    test_retry_backoff();
    test_repeat_registry();
    test_remote_repeat_key();
    test_repeat_registry_threads();
    test_remote_alert_limit();
    test_definition_warning_gate();

    if (failures != 0) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }

    printf("external_policy: all tests passed\n");
    return 0;
}
