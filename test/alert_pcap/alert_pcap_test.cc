/* Tests for kismetdb_packet_query.h: the alert pcap request parsers, the time window and
 * coverage, address matching, and the batched scan against the real packets table and its
 * time index in sqlite, including the longest single step and batch over a busy window and a
 * WAL checkpoint while a download is stalled.
 *
 *   make test/alert_pcap/alert_pcap_test && test/alert_pcap/alert_pcap_test
 *   tools/unit.sh <tree> test/alert_pcap/alert_pcap_test.cc kismetdb_packet_query.cc macaddr.cc \
 *       --libs -lsqlite3
 */

#include "config.h"

#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <set>
#include <string>
#include <vector>

#include <sqlite3.h>
#include <unistd.h>

#include "kismetdb_packet_query.h"

using namespace kismetdb_packet_query;

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define KIS_TEST_SANITIZED 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer) || \
    __has_feature(memory_sanitizer) || __has_feature(undefined_behavior_sanitizer)
#define KIS_TEST_SANITIZED 1
#endif
#endif

static void test_parse() {
    CHECK(parse_alert_id("0") == 0u);
    CHECK(parse_alert_id("1") == 1u);
    CHECK(parse_alert_id("4294967295") == 4294967295u);
    CHECK(!parse_alert_id("4294967296"));
    CHECK(!parse_alert_id(""));
    CHECK(!parse_alert_id("+1"));
    CHECK(!parse_alert_id("-1"));
    CHECK(!parse_alert_id(" 1"));
    CHECK(!parse_alert_id("1 "));
    CHECK(!parse_alert_id("1a"));
    CHECK(!parse_alert_id("0x10"));
    CHECK(!parse_alert_id("%31"));
    CHECK(!parse_alert_id("00000000001"));
    CHECK(parse_alert_id("0000000001") == 1u);
    CHECK(!parse_alert_id(std::string("1\0", 2)));
    CHECK(!parse_alert_id(std::string(4096, '9')));

    CHECK(parse_half_window("1", 300) == 1u);
    CHECK(parse_half_window("300", 300) == 300u);
    CHECK(!parse_half_window("301", 300));
    CHECK(!parse_half_window("0", 300));
    CHECK(!parse_half_window("", 300));
    CHECK(!parse_half_window("-1", 300));
    CHECK(!parse_half_window("1.5", 300));
    CHECK(!parse_half_window("1e3", 300));
    CHECK(!parse_half_window("99999999999999999999", 300));

    CHECK(parse_alert_filter("devices") == alert_filter::devices);
    CHECK(parse_alert_filter("all") == alert_filter::all);
    CHECK(!parse_alert_filter(""));
    CHECK(!parse_alert_filter("DEVICES"));
    CHECK(!parse_alert_filter("all "));
    CHECK(!parse_alert_filter("garbage"));

    CHECK(parse_decimal("0", 12, 1024) == 0u);
    CHECK(parse_decimal("1024", 12, 1024) == 1024u);
    CHECK(!parse_decimal("1025", 12, 1024));
    CHECK(!parse_decimal("10s", 12, 1024));
    CHECK(!parse_decimal("0000000000001", 12, std::numeric_limits<uint64_t>::max()));
    CHECK(parse_decimal("18446744073709551615", 20, std::numeric_limits<uint64_t>::max()) == std::nullopt);
    CHECK(parse_decimal("9999999999999999999", 20, std::numeric_limits<uint64_t>::max()) ==
            9999999999999999999ull);
}

static void test_window() {
    // Live alert: centred on the alert, end clamped to now
    auto w = alert_window(1764800000.25, 10, 1764800003);
    CHECK(w && w->start == 1764799990 && w->end == 1764800003 && w->clamped);

    // An old alert's window is whole
    w = alert_window(1764800000.999999, 10, 1764900000);
    CHECK(w && w->start == 1764799990 && w->end == 1764800010 && !w->clamped);

    // A future packet time keeps its own second
    w = alert_window(1764900000.5, 10, 1764800000);
    CHECK(w && w->start == 1764899990 && w->end == 1764900000 && w->clamped);

    w = alert_window(5.0, 10, 100);
    CHECK(w && w->start == 0 && w->end == 15);

    w = alert_window(1764800000.0, 4294967295u, 1764800000);
    CHECK(w && w->start == 0 && w->end == 1764800000);

    CHECK(!alert_window(0.0, 10, 100));
    CHECK(!alert_window(-1.0, 10, 100));
    CHECK(!alert_window(std::nan(""), 10, 100));
    CHECK(!alert_window(std::numeric_limits<double>::infinity(), 10, 100));
    CHECK(!alert_window(1e300, 10, 100));
    CHECK(!alert_window(max_centre_ts, 10, 100));

    // Packet time wins when the alert has one: a 2020 replay raised in 2026
    CHECK(alert_centre(1600000000.5, 1764800000.0) == 1600000000.5);
    CHECK(alert_centre(0.0, 1764800000.0) == 1764800000.0);
    CHECK(alert_centre(-5.0, 1764800000.0) == 1764800000.0);
    CHECK(alert_centre(std::nan(""), 1764800000.0) == 1764800000.0);
    CHECK(alert_centre(std::numeric_limits<double>::infinity(), 1764800000.0) == 1764800000.0);
}

static void test_coverage() {
    const int64_t opened = 1764800000;

    // Empty file: from when it opened
    CHECK(coverage_start(std::nullopt, opened, false, 0) == opened);
    CHECK(coverage_start(std::nullopt, opened, true, 0) == opened);
    // First file: its oldest packet, even well before it opened (a replay)
    CHECK(coverage_start(1600000000, opened, false, 0) == 1600000000);
    CHECK(coverage_start(opened - 5, opened, false, 0) == opened - 5);
    CHECK(coverage_start(0, opened, false, 0) == 0);
    // Rotated: what was logged before the switch is in the old file, whatever the oldest row
    // says (packets still queued for the old file, a replay, a ts_sec of 0)
    CHECK(coverage_start(opened - 5, opened, true, 0) == opened);
    CHECK(coverage_start(opened - 3600, opened, true, 0) == opened);
    CHECK(coverage_start(1600000000, opened, true, 0) == opened);
    CHECK(coverage_start(0, opened, true, 0) == opened);
    CHECK(coverage_start(opened + 7, opened, true, 0) == opened + 7);
    // Expired: the cutoff, whatever the oldest row says
    CHECK(coverage_start(opened, opened, false, opened + 100) == opened + 100);
    CHECK(coverage_start(std::nullopt, opened, false, opened + 100) == opened + 100);
    CHECK(coverage_start(1600000000, opened, false, opened + 100) == opened + 100);
    CHECK(coverage_start(0, opened, true, opened + 100) == opened + 100);
    CHECK(coverage_start(opened + 200, opened, false, opened + 100) == opened + 200);

    static_assert(gone_before(100, false, 0) == 0);
    static_assert(gone_before(100, true, 0) == 100);
    static_assert(gone_before(100, true, 150) == 150);
    static_assert(gone_before(100, false, 50) == 50);

    // 410 only for a window that ends before coverage and has nothing in the file
    const int64_t c = opened;
    CHECK(window_covered({c - 40, c - 20, false}, c, false) == window_coverage::gone);
    CHECK(window_covered({c - 40, c - 20, false}, c, true) == window_coverage::partial);
    CHECK(window_covered({c - 40, c, false}, c, false) == window_coverage::partial);
    CHECK(window_covered({c - 40, c + 20, false}, c, false) == window_coverage::partial);
    CHECK(window_covered({c, c + 20, false}, c, false) == window_coverage::full);
    CHECK(window_covered({c + 1, c + 20, false}, c, true) == window_coverage::full);
}

// The file's coverage and the endpoint's answer, as the endpoint works them out; nullopt is
// its 503 for a read error
static std::optional<window_coverage> endpoint_coverage(sqlite3 *db, const time_window& w,
        int64_t opened, bool rotated, int64_t expired_before) {
    const auto covered = coverage_start(oldest_packet(db), opened, rotated, expired_before);
    std::optional<bool> has_packets = false;
    if (w.end < covered)
        has_packets = window_has_packets(db, w);
    if (!has_packets)
        return std::nullopt;
    return window_covered(w, covered, *has_packets);
}

// status.json's reason list: "", kismetdb_off, packets_off, index_off, in that precedence
static void test_reasons() {
    CHECK(!source_unavailable(true, true, true));

    const auto off = source_unavailable(false, true, true);
    CHECK(off && off->reason == "kismetdb_off" && !off->text.empty());
    CHECK(source_unavailable(false, false, false)->reason == "kismetdb_off");

    const auto pk = source_unavailable(true, false, true);
    CHECK(pk && pk->reason == "packets_off" && pk->text.find("logging.kismetdb.packets") != std::string_view::npos);
    CHECK(source_unavailable(true, false, false)->reason == "packets_off");

    const auto ix = source_unavailable(true, true, false);
    CHECK(ix && ix->reason == "index_off" &&
            ix->text.find("logging.kismetdb.packet_time_index") != std::string_view::npos);
}

// A deadline timer that fires after the scan finished doesn't make it a deadline stop
static void test_deadline() {
    static_assert(stopped_by_deadline(scan_stop::cancelled, true));
    static_assert(!stopped_by_deadline(scan_stop::cancelled, false));

    for (auto s : {scan_stop::done, scan_stop::packets, scan_stop::bytes, scan_stop::rows,
            scan_stop::error})
        CHECK(!stopped_by_deadline(s, true));
}

static void test_macs() {
    const mac_addr zero(0);
    const mac_addr bcast("FF:FF:FF:FF:FF:FF");
    const mac_addr a("02:00:00:00:00:0A");
    const mac_addr b("02:00:00:00:00:0B");

    auto m = alert_match_macs({zero, zero, zero, zero});
    CHECK(m.count == 0);

    m = alert_match_macs({bcast, a, zero, a});
    CHECK(m.count == 1 && m.mac[0] == "02:00:00:00:00:0A");

    m = alert_match_macs({a, b, bcast, b});
    CHECK(m.count == 2);
    CHECK(m.matches("02:00:00:00:00:0B"));
    CHECK(!m.matches("02:00:00:00:00:0b"));
    CHECK(!m.matches("02:00:00:00:00:0B "));
    CHECK(!m.matches("%"));
    CHECK(!m.matches(""));

    m = alert_match_macs({a, b, mac_addr("02:00:00:00:00:0C"), mac_addr("02:00:00:00:00:0D")});
    CHECK(m.count == 4);

    CHECK(row_matches(m, "x", "y", "02:00:00:00:00:0D"));
    CHECK(row_matches(m, "02:00:00:00:00:0A", "y", "z"));
    CHECK(!row_matches(m, "x", "y", "z"));

    CHECK(byte_cap_allows(0, 10, 10));
    CHECK(!byte_cap_allows(1, 10, 10));
    CHECK(byte_cap_allows(5, 0, 5));
    CHECK(!byte_cap_allows(6, 0, 5));
    CHECK(!byte_cap_allows(std::numeric_limits<uint64_t>::max() - 1, 2, std::numeric_limits<uint64_t>::max()));
    CHECK(byte_cap_allows(std::numeric_limits<uint64_t>::max() - 2, 2, std::numeric_limits<uint64_t>::max()));
}

// The server's table and index from the shared DDL text
static sqlite3 *open_db() {
    sqlite3 *db = nullptr;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_exec(db, packets_table_sql, nullptr, nullptr, nullptr) == SQLITE_OK);
    CHECK(sqlite3_exec(db, packets_ts_index_sql, nullptr, nullptr, nullptr) == SQLITE_OK);
    return db;
}

struct test_row {
    int64_t ts_sec;
    int64_t ts_usec;
    std::string src, dst, trans;
    std::string packet;
    int64_t dlt = 127;
};

static void insert(sqlite3 *db, const std::vector<test_row>& rows) {
    sqlite3_stmt *s = nullptr;
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO packets (ts_sec, ts_usec, sourcemac, destmac, transmac, "
                "devkey, datasource, dlt, packet) VALUES (?, ?, ?, ?, ?, '0', "
                "'5fe308bd-0000-0000-0000-000000000001', ?, ?)", -1, &s, nullptr) == SQLITE_OK);
    sqlite3_exec(db, "BEGIN", nullptr, nullptr, nullptr);
    for (const auto& r : rows) {
        sqlite3_reset(s);
        sqlite3_bind_int64(s, 1, r.ts_sec);
        sqlite3_bind_int64(s, 2, r.ts_usec);
        sqlite3_bind_text(s, 3, r.src.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(s, 4, r.dst.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(s, 5, r.trans.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(s, 6, r.dlt);
        sqlite3_bind_blob(s, 7, r.packet.data(), static_cast<int>(r.packet.size()), SQLITE_TRANSIENT);
        CHECK(sqlite3_step(s) == SQLITE_DONE);
    }
    sqlite3_exec(db, "COMMIT", nullptr, nullptr, nullptr);
    sqlite3_finalize(s);
}

static std::string plan(sqlite3 *db, const char *sql) {
    std::string r;
    sqlite3_stmt *s = nullptr;
    CHECK(sqlite3_prepare_v2(db, (std::string("EXPLAIN QUERY PLAN ") + sql).c_str(), -1, &s, nullptr) == SQLITE_OK);
    while (sqlite3_step(s) == SQLITE_ROW) {
        auto t = reinterpret_cast<const char *>(sqlite3_column_text(s, 3));
        r += t != nullptr ? t : "";
        r += "; ";
    }
    sqlite3_finalize(s);
    return r;
}

static bool plan_has(const std::string& p, const char *what, const char *sql) {
    if (p.find(what) != std::string::npos)
        return true;
    fprintf(stderr, "plan for %s: %s (no %s)\n", sql, p.c_str(), what);
    return false;
}

static void test_plans() {
    auto db = open_db();

    // Each batch seeks: the cursor's second by (ts_sec, rowid), later seconds by range, both in
    // index order with no sort
    auto p = plan(db, window_same_second_sql);
    CHECK(plan_has(p, "INDEX packets_ts (ts_sec=? AND rowid>?)", window_same_second_sql));
    CHECK(p.find("TEMP B-TREE") == std::string::npos);

    p = plan(db, window_later_sql);
    CHECK(plan_has(p, "INDEX packets_ts (ts_sec>? AND ts_sec<?)", window_later_sql));
    CHECK(p.find("TEMP B-TREE") == std::string::npos);

    p = plan(db, window_has_packets_sql);
    CHECK(plan_has(p, "INDEX packets_ts", window_has_packets_sql));

    p = plan(db, oldest_packet_sql);
    CHECK(p.find("INDEX packets_ts") != std::string::npos);

    // The packet timeout's delete
    p = plan(db, "DELETE FROM packets WHERE ts_sec < 100");
    CHECK(p.find("INDEX packets_ts") != std::string::npos);

    sqlite3_close(db);

    // logging.kismetdb.packet_time_index=false: every query a download would run scans the table, which
    // is why index_off refuses downloads instead of running them
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_exec(db, packets_table_sql, nullptr, nullptr, nullptr) == SQLITE_OK);
    for (auto sql : {window_same_second_sql, window_later_sql, window_has_packets_sql, oldest_packet_sql}) {
        p = plan(db, sql);
        // sqlite calls the MIN() walk "SEARCH packets"; without an index it still reads every row
        const bool scans = p.find("packets") != std::string::npos && p.find("INDEX") == std::string::npos;
        CHECK(scans);
        if (!scans)
            fprintf(stderr, "unindexed plan for %s: %s\n", sql, p.c_str());
    }
    sqlite3_close(db);
}

static const std::string A = "02:00:00:00:00:0A";
static const std::string B = "02:00:00:00:00:0B";
static const std::string C = "02:00:00:00:00:0C";
static const std::string Z = "00:00:00:00:00:00";

static alert_macs macs_ab() {
    return alert_match_macs({mac_addr(A), mac_addr(B), mac_addr(0), mac_addr(0)});
}

struct collected {
    std::vector<std::string> packets;
    std::vector<uint64_t> ts;
};

static scan_result run(sqlite3 *db, time_window w, alert_filter f, const alert_macs& m,
        scan_limits lim, collected& out, const running_check& running = [] { return true; }) {
    return scan_window(db, w, f, m, lim, running, [&out](const packet_row& p) {
        out.packets.emplace_back(p.packet);
        out.ts.push_back(p.ts_sec * 1000000 + p.ts_usec);
        return 1;
    });
}

static constexpr scan_limits lim(uint64_t packets, uint64_t bytes, uint64_t rows, batch_limits b = {}) {
    return scan_limits{packets, bytes, rows, b};
}

static constexpr scan_limits big = lim(1000000, 1ull << 30, 5000000);

// Batch sizes the scan results must not depend on: a row or a packet's bytes at a time, odd
// sizes, and the default
static const std::vector<batch_limits> batch_sizes = {
    {1, batch_max_bytes}, {2, batch_max_bytes}, {3, batch_max_bytes}, {batch_max_rows, 1},
    {batch_max_rows, 15}, {0, 0}, {}
};

static scan_limits with_batch(scan_limits l, batch_limits b) {
    l.batch = b;
    return l;
}

static void test_scan_batches() {
    for (const auto& bl : batch_sizes) {
        auto db = open_db();

        insert(db, {
            {99, 0, A, B, B, "before"},
            {100, 5, A, Z, Z, "edge-start-src"},
            {100, 1, C, B, C, "dst"},
            {101, 0, C, C, C, "none"},
            {102, 0, C, C, A, "trans-only"},
            {103, 0, C, "02:00:00:00:00:0A ", "%", "hostile"},
            {104, 0, "02:00:00:00:00:0a", C, C, "lowercase"},
            {105, 999999, C, A, C, "edge-end"},
            {106, 0, A, A, A, "after"},
            {104, -1, A, A, A, "bad-usec"},
            {104, 0, A, A, A, "bad-dlt", -1},
        });

        collected out;
        auto r = run(db, {100, 105, false}, alert_filter::devices, macs_ab(), with_batch(big, bl), out);
        CHECK(r.stop == scan_stop::done);
        CHECK((out.packets == std::vector<std::string>{"edge-start-src", "dst", "trans-only", "edge-end"}));
        CHECK(r.packets == 4 && r.rows == 9 && r.bytes == 14 + 3 + 10 + 8);
        CHECK(r.batches >= 1);
        if (bl.rows == 1)
            CHECK(r.batches == 10);

        out = {};
        r = run(db, {100, 105, false}, alert_filter::all, macs_ab(), with_batch(big, bl), out);
        CHECK(r.stop == scan_stop::done && r.packets == 7 && r.rows == 9);
        CHECK((out.packets == std::vector<std::string>{"edge-start-src", "dst", "none", "trans-only",
                    "hostile", "lowercase", "edge-end"}));

        out = {};
        r = run(db, {100, 105, false}, alert_filter::devices, macs_ab(), lim(2, 1ull << 30, 5000000, bl), out);
        CHECK(r.stop == scan_stop::packets && r.packets == 2);
        CHECK((out.packets == std::vector<std::string>{"edge-start-src", "dst"}));

        out = {};
        r = run(db, {100, 105, false}, alert_filter::devices, macs_ab(), lim(100, 17, 5000000, bl), out);
        CHECK(r.stop == scan_stop::bytes && r.packets == 2 && r.bytes == 17);

        out = {};
        r = run(db, {100, 105, false}, alert_filter::devices, macs_ab(), lim(100, 1ull << 30, 3, bl), out);
        CHECK(r.stop == scan_stop::rows && r.rows == 3 && r.packets == 2);

        out = {};
        r = run(db, {0, 1000, false}, alert_filter::devices, alert_macs{}, with_batch(big, bl), out);
        CHECK(r.stop == scan_stop::done && r.packets == 0 && r.rows == 11);

        sqlite3_close(db);
    }
}

// Appended, not "p" + to_string(): gcc 12 gives a false -Wrestrict on that
static std::string dense_name(int i) {
    std::string s{"p"};
    s += std::to_string(i);
    return s;
}

// Many rows in one second, read across batches from the cursor: each once, in insert order,
// and a REAL ts_sec (which no Kismet writer stores) neither read twice nor skipped
static void test_scan_dense_second() {
    auto db = open_db();

    std::vector<test_row> rows;
    for (int i = 0; i < 1000; i++)
        rows.push_back({200, (i * 7919) % 1000000, A, B, C, dense_name(i)});
    rows.push_back({199, 0, A, A, A, "early"});
    rows.push_back({201, 0, A, A, A, "late"});
    insert(db, rows);
    sqlite3_exec(db, "INSERT INTO packets (ts_sec, ts_usec, sourcemac, destmac, transmac, datasource, dlt, packet) "
            "VALUES (200.5, 0, 'x', 'x', 'x', 'u', 127, CAST('real-a' AS BLOB)), "
            "(200.5, 1, 'x', 'x', 'x', 'u', 127, CAST('real-b' AS BLOB)), "
            "(200, 2, 'x', 'x', 'x', 'u', 127, CAST('p1000' AS BLOB))", nullptr, nullptr, nullptr);

    for (const auto& bl : batch_sizes) {
        collected out;
        auto r = run(db, {200, 200, false}, alert_filter::all, macs_ab(), with_batch(big, bl), out);
        CHECK(r.stop == scan_stop::done);
        CHECK(out.packets.size() == 1001);
        bool order = out.packets.size() == 1001;
        for (size_t i = 0; order && i < out.packets.size(); i++)
            order = out.packets[i] == dense_name(static_cast<int>(i));
        CHECK(order);

        // 200.5 sorts between 200 and 201; read_packet takes its whole second
        out = {};
        r = run(db, {200, 201, false}, alert_filter::all, macs_ab(), with_batch(big, bl), out);
        CHECK(r.stop == scan_stop::done && out.packets.size() == 1004);
        CHECK(out.packets.size() == 1004 && out.packets[1001] == "real-a" && out.packets[1002] == "real-b" &&
                out.packets[1003] == "late");
        CHECK(std::set<std::string>(out.packets.begin(), out.packets.end()).size() == out.packets.size());
    }

    sqlite3_close(db);
}

// No statement of the connection is open while the scan writes
static bool no_open_statement(sqlite3 *db) {
    for (auto s = sqlite3_next_stmt(db, nullptr); s != nullptr; s = sqlite3_next_stmt(db, s))
        if (sqlite3_stmt_busy(s))
            return false;
    return true;
}

static void test_scan() {
    auto db = open_db();

    insert(db, {
        {99, 0, A, B, B, "before"},
        {100, 5, A, Z, Z, "edge-start-src"},
        {100, 1, C, B, C, "dst"},
        {101, 0, C, C, C, "none"},
        {102, 0, C, C, A, "trans-only"},
        {103, 0, C, "02:00:00:00:00:0A ", "%", "hostile"},
        {104, 0, "02:00:00:00:00:0a", C, C, "lowercase"},
        {105, 999999, C, A, C, "edge-end"},
        {106, 0, A, A, A, "after"},
        {104, -1, A, A, A, "bad-usec"},
        {104, 0, A, A, A, "bad-dlt", -1},
    });

    collected out;
    auto r = run(db, {100, 105, false}, alert_filter::devices, macs_ab(), big, out);
    CHECK(r.stop == scan_stop::done);
    CHECK((out.packets == std::vector<std::string>{"edge-start-src", "dst", "trans-only", "edge-end"}));
    CHECK(r.packets == 4);
    CHECK(r.rows == 9);
    CHECK(r.bytes == 14 + 3 + 10 + 8);

    // Every row of the window
    out = {};
    r = run(db, {100, 105, false}, alert_filter::all, macs_ab(), big, out);
    CHECK(r.stop == scan_stop::done && r.packets == 7);
    CHECK(out.packets.size() == 7 && out.packets.front().rfind("edge-start", 0) == 0 && out.packets.back() == "edge-end");

    // Second order
    for (size_t i = 1; i < out.ts.size(); i++)
        CHECK(out.ts[i] / 1000000 >= out.ts[i - 1] / 1000000);

    // Old SQL OR filter and the per-row match agree on the matched rows
    {
        collected dev;
        run(db, {0, 1000, false}, alert_filter::devices, macs_ab(), big, dev);
        const std::multiset<std::string> cpp_set(dev.packets.begin(), dev.packets.end());
        std::multiset<std::string> sql_set;
        sqlite3_stmt *s = nullptr;
        CHECK(sqlite3_prepare_v2(db, "SELECT packet FROM packets WHERE ts_sec >= 0 AND ts_sec <= 1000 AND "
                    "(sourcemac IN (?1, ?2) OR destmac IN (?1, ?2) OR transmac IN (?1, ?2)) "
                    "AND ts_usec >= 0 AND ts_usec <= 999999 AND dlt >= 0", -1, &s, nullptr) == SQLITE_OK);
        sqlite3_bind_text(s, 1, A.c_str(), -1, SQLITE_STATIC);
        sqlite3_bind_text(s, 2, B.c_str(), -1, SQLITE_STATIC);
        while (sqlite3_step(s) == SQLITE_ROW)
            sql_set.emplace(reinterpret_cast<const char *>(sqlite3_column_blob(s, 0)),
                    static_cast<size_t>(sqlite3_column_bytes(s, 0)));
        sqlite3_finalize(s);
        CHECK(sql_set == cpp_set);
        CHECK(cpp_set.size() == 6);
    }

    // Packet cap keeps the earliest
    out = {};
    r = run(db, {100, 105, false}, alert_filter::devices, macs_ab(), lim(2, 1ull << 30, 5000000), out);
    CHECK(r.stop == scan_stop::packets && r.packets == 2);
    CHECK((out.packets == std::vector<std::string>{"edge-start-src", "dst"}));

    // Byte cap: stops before the packet that would go over
    out = {};
    r = run(db, {100, 105, false}, alert_filter::devices, macs_ab(), lim(100, 17, 5000000), out);
    CHECK(r.stop == scan_stop::bytes && r.packets == 2 && r.bytes == 17);
    out = {};
    r = run(db, {100, 105, false}, alert_filter::devices, macs_ab(), lim(100, 16, 5000000), out);
    CHECK(r.stop == scan_stop::bytes && r.packets == 1 && r.bytes == 14);

    // Rows cap counts non-matching rows too
    out = {};
    r = run(db, {100, 105, false}, alert_filter::devices, macs_ab(), lim(100, 1ull << 30, 3), out);
    CHECK(r.stop == scan_stop::rows && r.rows == 3 && r.packets == 2);

    // Stopped stream: checked before every batch and every write
    out = {};
    int calls = 0;
    r = run(db, {100, 105, false}, alert_filter::devices, macs_ab(), big, out, [&calls] { return ++calls <= 2; });
    CHECK(r.stop == scan_stop::cancelled && r.packets == 1 && out.packets.size() == 1);
    out = {};
    calls = 0;
    r = run(db, {100, 105, false}, alert_filter::devices, macs_ab(), with_batch(big, {1, batch_max_bytes}), out,
            [&calls] { return ++calls <= 2; });
    CHECK(r.stop == scan_stop::cancelled && r.rows == 1 && r.packets == 1);
    out = {};
    r = run(db, {100, 105, false}, alert_filter::devices, macs_ab(), big, out, [] { return false; });
    CHECK(r.stop == scan_stop::cancelled && r.rows == 0 && r.batches == 0);

    // Every write comes with no statement of the connection open
    bool closed = true;
    int sunk = 0;
    r = scan_window(db, {100, 105, false}, alert_filter::all, macs_ab(), with_batch(big, {2, batch_max_bytes}),
            [] { return true; }, [&](const packet_row&) { closed = closed && no_open_statement(db); sunk++; return 1; });
    CHECK(r.stop == scan_stop::done && sunk == 7 && closed);

    // A sink refusing the write (a cancelled pcapng returns 0) stops the scan
    int writes = 0;
    r = scan_window(db, {100, 105, false}, alert_filter::devices, macs_ab(), big, [] { return true; },
            [&writes](const packet_row&) { return ++writes < 2 ? 1 : 0; });
    CHECK(r.stop == scan_stop::cancelled && r.packets == 1 && writes == 2);

    // No addresses match nothing; the endpoint refuses that request before scanning
    out = {};
    r = run(db, {0, 1000, false}, alert_filter::devices, alert_macs{}, big, out);
    CHECK(r.stop == scan_stop::done && r.packets == 0 && r.rows == 11);

    // A matched row deleted before its batch is read (packet timeout) is skipped
    out = {};
    r = scan_window(db, {100, 105, false}, alert_filter::devices, macs_ab(), with_batch(big, {1, batch_max_bytes}),
            [] { return true; },
            [&out, db](const packet_row& p) {
                out.packets.emplace_back(p.packet);
                if (out.packets.size() == 1)
                    sqlite3_exec(db, "DELETE FROM packets WHERE packet = CAST('trans-only' AS BLOB)",
                            nullptr, nullptr, nullptr);
                return 1;
            });
    CHECK(r.stop == scan_stop::done);
    CHECK((out.packets == std::vector<std::string>{"edge-start-src", "dst", "edge-end"}));

    CHECK(oldest_packet(db) == 99);
    sqlite3_exec(db, "DELETE FROM packets", nullptr, nullptr, nullptr);
    CHECK(!oldest_packet(db));

    // A broken connection reports the step's error, not a crash
    sqlite3_close(db);
}

static void test_scan_error() {
    sqlite3 *db = nullptr;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    collected out;
    auto r = run(db, {0, 10, false}, alert_filter::devices, macs_ab(), big, out);
    CHECK(r.stop == scan_stop::error && !r.error.empty());
    r = run(db, {0, 10, false}, alert_filter::all, macs_ab(), big, out);
    CHECK(r.stop == scan_stop::error);
    CHECK(!oldest_packet(db));
    sqlite3_close(db);
}

// Audit r3 L1: a window the file can't be read for (a prepare or step error) mustn't look like
// a window with no packets, which the endpoint answers 410 "rotated or expired"
static void test_has_packets_error() {
    const time_window w{0, 10, false};

    auto empty = open_db();
    const auto none = window_has_packets(empty, w);
    CHECK(none == false);
    insert(empty, {{5, 0, A, B, B, "p"}});
    CHECK(window_has_packets(empty, w) == true);

    // Prepare error: no packets table
    sqlite3 *bare = nullptr;
    CHECK(sqlite3_open(":memory:", &bare) == SQLITE_OK);
    CHECK(!(window_has_packets(bare, w) == none));
    sqlite3_close(bare);

    // Step error: the statement is interrupted (SQLITE_INTERRUPT), as an I/O error would end it
    sqlite3_progress_handler(empty, 1, [](void *) { return 1; }, nullptr);
    CHECK(!(window_has_packets(empty, w) == none));
    // The endpoint answers 503, not 410, for a window before coverage it can't check
    CHECK(!endpoint_coverage(empty, {20, 30, false}, 100, true, 0));
    // A window it doesn't need to check is still answered
    CHECK(endpoint_coverage(empty, {100, 130, false}, 100, true, 0) == window_coverage::full);
    sqlite3_progress_handler(empty, 0, nullptr, nullptr);
    CHECK(window_has_packets(empty, w) == true);
    CHECK(endpoint_coverage(empty, {20, 30, false}, 100, true, 0) == window_coverage::gone);
    sqlite3_close(empty);
}

// Code review 1: one old row (a replayed packet, a ts_sec of 0) in a rotated or expired file
// mustn't make a window from before the cutoff look covered, while a replay's own window
// still downloads
static void test_coverage_db() {
    const int64_t opened = 1764800000;
    const int64_t replay = 1600000000;

    auto live = [&](int64_t from, int64_t to) {
        std::vector<test_row> rows;
        for (int64_t t = from; t <= to; t++)
            rows.push_back({t, 0, A, B, B, "live"});
        return rows;
    };

    // Rotated at opened; the file has live packets since then plus a replayed packet from 2020
    auto db = open_db();
    insert(db, live(opened, opened + 100));
    insert(db, {{replay, 0, A, B, B, "replayed"}, {0, 0, A, B, B, "zero-time"}});
    CHECK(coverage_start(oldest_packet(db), opened, true, 0) == opened);
    // An alert from before the rotation: its packets are in the old file
    CHECK(endpoint_coverage(db, {opened - 40, opened - 20, false}, opened, true, 0) == window_coverage::gone);
    CHECK(endpoint_coverage(db, {opened - 40, opened + 10, false}, opened, true, 0) == window_coverage::partial);
    CHECK(endpoint_coverage(db, {opened + 10, opened + 30, false}, opened, true, 0) == window_coverage::full);
    // The replayed packet's own window: served, flagged partial
    CHECK(endpoint_coverage(db, {replay - 10, replay + 10, false}, opened, true, 0) == window_coverage::partial);
    // What the old rule answered: coverage from the 0 row, a full window with no packets
    CHECK(window_covered({opened - 40, opened - 20, false}, *oldest_packet(db), false) == window_coverage::full);
    sqlite3_close(db);

    // Not rotated, expired at cutoff; a replayed packet logged after the expiry ran
    const int64_t cutoff = opened + 50;
    db = open_db();
    insert(db, live(cutoff, opened + 100));
    insert(db, {{replay, 0, A, B, B, "replayed"}});
    CHECK(coverage_start(oldest_packet(db), opened, false, cutoff) == cutoff);
    CHECK(endpoint_coverage(db, {cutoff - 40, cutoff - 20, false}, opened, false, cutoff) == window_coverage::gone);
    CHECK(endpoint_coverage(db, {cutoff - 10, cutoff + 10, false}, opened, false, cutoff) == window_coverage::partial);
    CHECK(endpoint_coverage(db, {replay - 10, replay + 10, false}, opened, false, cutoff) == window_coverage::partial);
    sqlite3_close(db);

    // First file, no expiry (audit M3): a replay's window is fully covered
    db = open_db();
    insert(db, {{replay, 0, A, B, B, "replayed"}, {replay + 30, 0, A, B, B, "replayed"}});
    insert(db, live(opened, opened + 10));
    CHECK(endpoint_coverage(db, {replay, replay + 20, false}, opened, false, 0) == window_coverage::full);
    CHECK(endpoint_coverage(db, {replay - 10, replay + 10, false}, opened, false, 0) == window_coverage::partial);
    CHECK(endpoint_coverage(db, {replay - 30, replay - 20, false}, opened, false, 0) == window_coverage::gone);
    sqlite3_close(db);
}

// Code review 3: a client that stops reading mustn't hold a read on the logging connection.
// The logging connection keeps a transaction open and, every 10 s, commits, checkpoints and
// begins the next one; the checkpoint can only empty the WAL when no statement of that
// connection is open.  The sink does that cycle while the download is "stalled" in it.
static void test_wal_while_stalled() {
    char dir_tmpl[] = "/tmp/alert_pcap_wal_XXXXXX";
    const char *dir = mkdtemp(dir_tmpl);
    CHECK(dir != nullptr);
    if (dir == nullptr)
        return;

    const std::string path = std::string(dir) + "/log.kismet";

    sqlite3 *db = nullptr;
    sqlite3 *ckpt = nullptr;
    CHECK(sqlite3_open_v2(path.c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
                nullptr) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "PRAGMA journal_mode=WAL", nullptr, nullptr, nullptr) == SQLITE_OK);
    CHECK(sqlite3_exec(db, packets_table_sql, nullptr, nullptr, nullptr) == SQLITE_OK);
    CHECK(sqlite3_exec(db, packets_ts_index_sql, nullptr, nullptr, nullptr) == SQLITE_OK);

    std::vector<test_row> rows;
    for (int i = 0; i < 3000; i++)
        rows.push_back({1000 + i / 100, i % 100, A, B, C, std::string(100, 'w')});
    insert(db, rows);

    CHECK(sqlite3_open_v2(path.c_str(), &ckpt, SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nullptr) == SQLITE_OK);
    // A connection only sees the WAL once it has read the database
    CHECK(sqlite3_exec(ckpt, "SELECT COUNT(*) FROM sqlite_master", nullptr, nullptr, nullptr) == SQLITE_OK);

    // The writer's open transaction, with something in it
    CHECK(sqlite3_exec(db, "BEGIN", nullptr, nullptr, nullptr) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "INSERT INTO packets (ts_sec, ts_usec) VALUES (5000, 0)", nullptr, nullptr, nullptr) == SQLITE_OK);

    int cycles = 0, emptied = 0, sunk = 0;
    auto cycle = [&]() {
        cycles++;
        CHECK(sqlite3_exec(db, "COMMIT", nullptr, nullptr, nullptr) == SQLITE_OK);
        int log = -1, done = -1;
        const int rc = sqlite3_wal_checkpoint_v2(ckpt, nullptr, SQLITE_CHECKPOINT_TRUNCATE, &log, &done);
        if (rc == SQLITE_OK && log == 0)
            emptied++;
        else
            fprintf(stderr, "checkpoint while stalled: rc %d (%s), log %d, checkpointed %d\n", rc,
                    sqlite3_errstr(rc), log, done);
        CHECK(sqlite3_exec(db, "BEGIN", nullptr, nullptr, nullptr) == SQLITE_OK);
        CHECK(sqlite3_exec(db, "INSERT INTO packets (ts_sec, ts_usec) VALUES (5001, 0)", nullptr, nullptr, nullptr) == SQLITE_OK);
    };

    auto r = scan_window(db, {1000, 1029, false}, alert_filter::devices, macs_ab(), big, [] { return true; },
            [&](const packet_row&) {
                // Stalled once early, once well into the window
                if (sunk == 0 || sunk == 1777)
                    cycle();
                sunk++;
                return 1;
            });
    CHECK(r.stop == scan_stop::done && r.packets == 3000);
    CHECK(cycles == 2 && emptied == 2);
    printf("stalled download: %d of %d checkpoints emptied the WAL, %llu batches, longest batch %.3f ms\n",
            emptied, cycles, static_cast<unsigned long long>(r.batches),
            std::chrono::duration<double, std::milli>(r.longest_batch).count());

    sqlite3_exec(db, "COMMIT", nullptr, nullptr, nullptr);
    sqlite3_close(ckpt);
    sqlite3_close(db);

    for (auto sfx : {"", "-wal", "-shm"})
        unlink((path + sfx).c_str());
    rmdir(dir);
}

// Audit M1: a rare address in a busy window.  With the address in SQL one step walked the
// whole window holding the connection; with the range only, every step returns a row.
static void test_busy_window() {
    constexpr int64_t rows = 600000;
    constexpr int64_t pps = 1000;
    constexpr int64_t t0 = 1764800000;
    const std::string rare = "02:00:00:FF:FF:01";
    const std::string blob(200, 'x');

    auto db = open_db();

    sqlite3_stmt *s = nullptr;
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO packets (ts_sec, ts_usec, sourcemac, destmac, transmac, "
                "devkey, datasource, dlt, packet) VALUES (?, ?, ?, ?, ?, '0', "
                "'5fe308bd-0000-0000-0000-000000000001', 127, ?)", -1, &s, nullptr) == SQLITE_OK);
    sqlite3_exec(db, "BEGIN", nullptr, nullptr, nullptr);
    char m1[32], m2[32];
    for (int64_t i = 0; i < rows; i++) {
        snprintf(m1, sizeof(m1), "02:00:00:%02X:%02X:%02X", int((i >> 16) & 0x7f), int((i >> 8) & 0xff), int(i & 0xff));
        snprintf(m2, sizeof(m2), "02:00:01:%02X:%02X:%02X", int((i >> 16) & 0x7f), int((i >> 8) & 0xff), int(i & 0xff));
        sqlite3_reset(s);
        sqlite3_bind_int64(s, 1, t0 + i / pps);
        sqlite3_bind_int64(s, 2, i % pps);
        sqlite3_bind_text(s, 3, m1, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(s, 4, m2, -1, SQLITE_TRANSIENT);
        // The rare address only in the very last row
        sqlite3_bind_text(s, 5, i == rows - 1 ? rare.c_str() : m1, -1, SQLITE_TRANSIENT);
        sqlite3_bind_blob(s, 6, blob.data(), static_cast<int>(blob.size()), SQLITE_STATIC);
        sqlite3_step(s);
    }
    sqlite3_exec(db, "COMMIT", nullptr, nullptr, nullptr);
    sqlite3_finalize(s);

    const time_window w{t0, t0 + rows / pps, false};
    const auto m = alert_match_macs({mac_addr(rare), mac_addr(0), mac_addr(0), mac_addr(0)});

    collected out;
    const auto start = std::chrono::steady_clock::now();
    auto r = run(db, w, alert_filter::devices, m, big, out);
    const auto total = std::chrono::steady_clock::now() - start;

    CHECK(r.stop == scan_stop::done);
    CHECK(r.rows == static_cast<uint64_t>(rows));
    CHECK(r.packets == 1);

    // The old shape for comparison: the address in SQL, one step for the whole window
    sqlite3_stmt *old = nullptr;
    CHECK(sqlite3_prepare_v2(db, "SELECT packet FROM packets WHERE ts_sec >= ?1 AND ts_sec <= ?2 AND "
                "(sourcemac IN (?3) OR destmac IN (?3) OR transmac IN (?3)) ORDER BY ts_sec", -1, &old, nullptr) == SQLITE_OK);
    sqlite3_bind_int64(old, 1, w.start);
    sqlite3_bind_int64(old, 2, w.end);
    sqlite3_bind_text(old, 3, rare.c_str(), -1, SQLITE_STATIC);
    const auto o0 = std::chrono::steady_clock::now();
    CHECK(sqlite3_step(old) == SQLITE_ROW);
    const auto old_step = std::chrono::steady_clock::now() - o0;
    sqlite3_finalize(old);

    const double longest_ms = std::chrono::duration<double, std::milli>(r.longest_step).count();
    const double batch_ms = std::chrono::duration<double, std::milli>(r.longest_batch).count();
    printf("busy window: %lld rows, longest single step %.3f ms (old SQL filter: one step %.1f ms), "
            "%llu batches, longest batch %.3f ms, scan %.0f ms\n", static_cast<long long>(rows), longest_ms,
            std::chrono::duration<double, std::milli>(old_step).count(),
            static_cast<unsigned long long>(r.batches), batch_ms,
            std::chrono::duration<double, std::milli>(total).count());

    // Every row a packet: the most a batch copies
    uint64_t sunk_bytes = 0;
    auto ra = scan_window(db, w, alert_filter::all, m, big, [] { return true; },
            [&sunk_bytes](const packet_row& p) { sunk_bytes += p.packet.size(); return 1; });
    CHECK(ra.stop == scan_stop::done && ra.packets == static_cast<uint64_t>(rows));
    CHECK(sunk_bytes == static_cast<uint64_t>(rows) * blob.size());
    const double all_step_ms = std::chrono::duration<double, std::milli>(ra.longest_step).count();
    const double all_batch_ms = std::chrono::duration<double, std::milli>(ra.longest_batch).count();
    printf("busy window, filter=all: %llu packets, longest single step %.3f ms, %llu batches, longest batch %.3f ms\n",
            static_cast<unsigned long long>(ra.packets), all_step_ms,
            static_cast<unsigned long long>(ra.batches), all_batch_ms);

    // One index step each, one batch of steps per statement; generous for a loaded build host.
    // Sanitized builds only report.
#ifndef KIS_TEST_SANITIZED
    CHECK(longest_ms < 20.0);
    CHECK(all_step_ms < 20.0);
    CHECK(batch_ms < 50.0);
    CHECK(all_batch_ms < 50.0);
#endif

    sqlite3_close(db);
}

int main() {
    test_parse();
    test_window();
    test_coverage();
    test_reasons();
    test_deadline();
    test_macs();
    test_plans();
    test_scan();
    test_scan_batches();
    test_scan_dense_second();
    test_scan_error();
    test_has_packets_error();
    test_coverage_db();
    test_wal_while_stalled();
    test_busy_window();

    if (failures != 0) {
        fprintf(stderr, "alert_pcap_test: %d failures\n", failures);
        return 1;
    }

    printf("alert_pcap_test: all passed\n");
    return 0;
}
