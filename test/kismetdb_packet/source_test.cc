/* make test/kismetdb_packet/source_test && test/kismetdb_packet/source_test
 * Compare the download query against the original LIKE scan, including the
 * first rows returned by LIMIT when packets arrived out of timestamp order.
 */

#include "config.h"

#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <vector>

#include "kismetdb_packet_query.h"
#include "sqlite3_cpp11.h"

using namespace kismetdb_packet_query;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        std::exit(1); \
    } \
} while (0)

static void exec(sqlite3 *db, const char *sql) {
    CHECK(sqlite3_exec(db, sql, nullptr, nullptr, nullptr) == SQLITE_OK);
}

static std::vector<int> download(sqlite3 *db, const std::string& source, bool indexed,
        bool time_order, int limit = -1, bool check_seek = false) {
    using namespace kissqlite3;

    auto q = _SELECT(db, "packets", {"rowid", "packet"});
    if (time_order)
        q.append_where(AND, _WHERE("ts_sec", GE, 10));
    if (indexed)
        append_source_filter(q, source, !time_order);
    else
        q.append_where(AND, _WHERE("sourcemac", LIKE, source));
    q.append_where(AND, _WHERE("dlt", EQ, 1));
    if (limit >= 0)
        q.append_clause(LIMIT, limit);

    std::vector<int> rows;
    for (auto stmt : q)
        rows.push_back(sqlite3_column_int(stmt.get(), 0));
    CHECK(sqlite3_errcode(db) == SQLITE_DONE);
    if (check_seek) {
        CHECK(sqlite3_stmt_status(q.stmt.get(), SQLITE_STMTSTATUS_FULLSCAN_STEP, 0) == 0);
        CHECK(sqlite3_stmt_status(q.stmt.get(), SQLITE_STMTSTATUS_SORT, 0) == 0);
    }
    return rows;
}

int main() {
    sqlite3 *handle = nullptr;
    CHECK(sqlite3_open(":memory:", &handle) == SQLITE_OK);
    std::unique_ptr<sqlite3, decltype(&sqlite3_close)> db(handle, sqlite3_close);
    exec(handle, packets_table_sql);
    exec(handle, packets_ts_index_sql);
    exec(handle, "INSERT INTO packets (ts_sec, sourcemac, dlt) VALUES "
            "(15, '02:00:00:00:AB:CD', 1), (11, '02:00:00:00:AB:CE', 1), "
            "(10, '02:00:00:00:ab:cd', 1), (12, '02:00:00:00:AB:CD', 105), "
            "(10, '02:00:00:00:AB:CD', 1), (9, '02:00:00:00:AB:CD', 1), "
            "(15, '02:00:00:00:AB:CD:00:01', 1), (15, NULL, 1)");

    const std::string mac = "02:00:00:00:aB:cD";
    const auto scan = download(handle, mac, false, false);
    const auto timed = download(handle, mac, false, true, 2);
    CHECK(scan == std::vector<int>({1, 3, 5, 6}));
    CHECK(timed == std::vector<int>({3, 5}));

    exec(handle, packets_source_index_sql);
    CHECK(download(handle, mac, true, false, -1, true) == scan);
    CHECK(download(handle, mac, true, false, 2, true) == std::vector<int>({1, 3}));
    CHECK(download(handle, mac, true, true, 2) == timed);
    CHECK(download(handle, "02:00:00:00:AB:CF", true, false, -1, true).empty());
    CHECK(download(handle, "02:00:00:00:ab:cd:00:01", true, false, -1, true) == std::vector<int>({7}));

    for (const auto& pattern : std::vector<std::string>{"%", "02:00:00:00:ab:c_", "%:CD",
            "", "02:00", mac + '\0' + "%", "02:00:00:00:AB:CD "}) {
        CHECK(download(handle, pattern, true, false) == download(handle, pattern, false, false));
    }

    puts("packet source filters passed");
}
