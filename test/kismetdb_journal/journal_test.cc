/* Tests for kismetdb_journal (kis_database_journal.h): the kismetdb log's commit cycle while
 * another program reads the log, in persist and WAL mode; WAL checkpoints and restarts;
 * falling back to persist where sqlite can't use a WAL; finishing a log as one file; making a
 * new log and the side files it refuses; a running log moved from its path; and the busy wait
 * and report helpers.
 *
 * --legacy runs the same reader checks through the statements the log used before (unchecked
 * END/BEGIN, no busy handling), which lose the data.
 *
 *   make test/kismetdb_journal/journal_test && test/kismetdb_journal/journal_test [--legacy]
 *
 * Its files go in a new directory under $TMPDIR, removed at exit unless KISMETDB_JOURNAL_KEEP
 * is set.
 */

#include "config.h"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>
#include <thread>

#include <dirent.h>
#include <fcntl.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "kis_database_journal.h"

using namespace kismetdb_journal;
using std::chrono::milliseconds;
using std::chrono::seconds;
using std::chrono::steady_clock;

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

static std::string dir;
static bool legacy = false;

static bool exists(const std::string& p) {
    struct stat st;
    return stat(p.c_str(), &st) == 0;
}

static off_t file_size(const std::string& p) {
    struct stat st;
    return stat(p.c_str(), &st) == 0 ? st.st_size : -1;
}

static std::string fresh(const char *name) {
    auto p = dir + "/" + name;
    for (auto s : {"", "-journal", "-wal", "-shm"})
        unlink((p + s).c_str());
    return p;
}

static sqlite3 *open_rw(const std::string& p) {
    sqlite3 *h = nullptr;
    if (sqlite3_open_v2(p.c_str(), &h, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE |
                SQLITE_OPEN_FULLMUTEX, nullptr) != SQLITE_OK) {
        fprintf(stderr, "can't open %s\n", p.c_str());
        exit(1);
    }
    return h;
}

static void exec_ok(sqlite3 *h, const char *sql) {
    char *e = nullptr;
    if (sqlite3_exec(h, sql, nullptr, nullptr, &e) != SQLITE_OK) {
        fprintf(stderr, "%s: %s\n", sql, e ? e : "?");
        exit(1);
    }
}

// A pragma's first result
static std::string pragma(sqlite3 *h, const char *sql) {
    sqlite3_stmt *s = nullptr;
    std::string v = "(failed)";
    if (sqlite3_prepare_v2(h, sql, -1, &s, nullptr) == SQLITE_OK && sqlite3_step(s) == SQLITE_ROW) {
        auto t = sqlite3_column_text(s, 0);
        v = t != nullptr ? reinterpret_cast<const char *>(t) : "";
    }
    sqlite3_finalize(s);
    return v;
}

// A log like kismetdb's: the table, the journal, and an open transaction
static sqlite3 *make_log(const std::string& p, journal_mode m, journal_mode *active = nullptr) {
    auto h = open_rw(p);
    exec_ok(h, "CREATE TABLE packets (n INT, packet BLOB)");

    if (legacy) {
        sqlite3_exec(h, "PRAGMA journal_mode=PERSIST", nullptr, nullptr, nullptr);
        sqlite3_exec(h, "BEGIN TRANSACTION", nullptr, nullptr, nullptr);
        return h;
    }

    std::string err;
    auto a = apply_mode(h, m, log_file::created, err).mode;
    CHECK(err.empty());
    CHECK(a == m);
    if (active != nullptr)
        *active = a;
    CHECK(begin(h, err) == SQLITE_OK);
    return h;
}

static int inserted = 0;

static void insert(sqlite3 *h, int n) {
    sqlite3_stmt *s = nullptr;
    CHECK(sqlite3_prepare_v2(h, "INSERT INTO packets VALUES (?, ?)", -1, &s, nullptr) == SQLITE_OK);
    std::string blob(300, 'x');
    for (int i = 0; i < n; i++) {
        sqlite3_bind_int(s, 1, inserted++);
        sqlite3_bind_blob(s, 2, blob.data(), blob.size(), SQLITE_STATIC);
        CHECK(sqlite3_step(s) == SQLITE_DONE);
        sqlite3_reset(s);
    }
    sqlite3_finalize(s);
}

// Rows another program sees in the log
static int count_rows(const std::string& p) {
    sqlite3 *h = nullptr;
    int n = -1;
    if (sqlite3_open_v2(p.c_str(), &h, SQLITE_OPEN_READONLY, nullptr) == SQLITE_OK) {
        sqlite3_stmt *s = nullptr;
        if (sqlite3_prepare_v2(h, "SELECT count(*) FROM packets", -1, &s, nullptr) == SQLITE_OK &&
                sqlite3_step(s) == SQLITE_ROW)
            n = sqlite3_column_int(s, 0);
        sqlite3_finalize(s);
    }
    sqlite3_close_v2(h);
    return n;
}

// Another program part way through reading the log, like kismetdb_to_pcap
struct reader {
    sqlite3 *h = nullptr;
    sqlite3_stmt *s = nullptr;

    explicit reader(const std::string& p) {
        CHECK(sqlite3_open_v2(p.c_str(), &h, SQLITE_OPEN_READONLY, nullptr) == SQLITE_OK);
        CHECK(sqlite3_prepare_v2(h, "SELECT packet FROM packets", -1, &s, nullptr) == SQLITE_OK);
        CHECK(sqlite3_step(s) == SQLITE_ROW);
    }

    void done() {
        sqlite3_finalize(s);
        s = nullptr;
        sqlite3_close_v2(h);
        h = nullptr;
    }

    ~reader() { done(); }
};

// One commit timer tick, as the log does it
static commit_result tick(sqlite3 *h, sqlite3 *ckpt = nullptr, checkpoint_result *cr = nullptr,
        checkpoint_result *bulk = nullptr) {
    if (legacy) {
        sqlite3_exec(h, "END TRANSACTION", nullptr, nullptr, nullptr);
        sqlite3_exec(h, "BEGIN TRANSACTION", nullptr, nullptr, nullptr);
        return commit_result{};
    }

    std::string err;
    commit_result r;
    checkpoint_result c;
    const bool wal = ckpt != nullptr || cr != nullptr;

    {
        connection_lock lk(h);
        r = commit(h, milliseconds(50));
        if (wal && ckpt == nullptr && r.state != commit_state::held)
            c = checkpoint(h, SQLITE_CHECKPOINT_PASSIVE, milliseconds(0));
        CHECK(begin(h, err) == SQLITE_OK);
    }

    if (ckpt != nullptr && r.state != commit_state::held) {
        auto b = checkpoint(ckpt, SQLITE_CHECKPOINT_PASSIVE, milliseconds(0));
        if (bulk != nullptr)
            *bulk = b;

        connection_lock lk(h);
        auto r2 = commit(h, milliseconds(50));
        CHECK(r2.state == commit_state::committed);
        c = checkpoint(h, SQLITE_CHECKPOINT_PASSIVE, milliseconds(0));
        CHECK(begin(h, err) == SQLITE_OK);
    }

    if (cr != nullptr)
        *cr = c;
    return r;
}

// Closing the log, as the log does it; true when everything committed
static bool close_log(sqlite3 *h, finish_result *fin = nullptr) {
    if (legacy) {
        sqlite3_exec(h, "END TRANSACTION", nullptr, nullptr, nullptr);
        sqlite3_exec(h, "PRAGMA journal_mode=DELETE", nullptr, nullptr, nullptr);
        sqlite3_exec(h, "BEGIN_EXCLUSIVE", nullptr, nullptr, nullptr);
        sqlite3_exec(h, "COMMIT", nullptr, nullptr, nullptr);
        sqlite3_close_v2(h);
        return true;
    }

    auto r = commit(h, milliseconds(100));
    auto f = finish(h, milliseconds(100), log_path::at_path);
    if (fin != nullptr)
        *fin = f;
    sqlite3_close_v2(h);
    return r.state == commit_state::committed;
}

// Another program reads the log from before the first tick until after Kismet exits, like a
// long kismetdb_to_pcap.  Everything logged meanwhile should be in the file.  The legacy
// statements lose all of it; WAL keeps all of it; persist can't save it either, but every
// tick and the close say so.
static void test_reader_until_exit(journal_mode m) {
    auto p = fresh(m == journal_mode::wal ? "exit-wal.kismet" : "exit-persist.kismet");
    inserted = 0;
    auto h = make_log(p, m);
    insert(h, 100);
    tick(h);

    std::string e;
    auto c = !legacy && m == journal_mode::wal ? open_checkpointer(p, e) : nullptr;
    checkpoint_result cr;
    bool saved;

    {
        reader rd(p);

        for (int t = 0; t < 3; t++) {
            insert(h, 500);
            auto r = tick(h, c, c != nullptr ? &cr : nullptr);
            if (!legacy && m == journal_mode::persist) {
                CHECK(r.state == commit_state::held);
                CHECK(r.rc == SQLITE_BUSY);
                CHECK(!r.err.empty());
                // Still the one transaction, no nested BEGIN
                CHECK(sqlite3_get_autocommit(h) == 0);
            } else if (!legacy) {
                CHECK(r.state == commit_state::committed);
            }
        }

        insert(h, 50);
        sqlite3_close_v2(c);
        saved = close_log(h);
    }

    if (!legacy && m == journal_mode::persist) {
        CHECK(!saved);
        const auto n = count_rows(p);
        CHECK(n == 100);
        if (n != 100)
            fprintf(stderr, "  %d rows in the log, then %d, -journal %lld bytes\n", n,
                    count_rows(p), (long long) file_size(p + "-journal"));
        return;
    }

    if (!legacy)
        CHECK(saved);
    CHECK(count_rows(p) == inserted);
    if (count_rows(p) != inserted)
        fprintf(stderr, "  %d of %d rows in the log\n", count_rows(p), inserted);
}

// Persist: the data stays in the open transaction while a reader blocks the commit, and the
// first tick after the reader finishes saves it all; the log ends as one file
static void test_persist_retry() {
    if (legacy)
        return;

    auto p = fresh("persist.kismet");
    inserted = 0;
    auto h = make_log(p, journal_mode::persist);
    insert(h, 100);
    tick(h);

    {
        reader rd(p);
        for (int t = 0; t < 3; t++) {
            insert(h, 500);
            CHECK(tick(h).state == commit_state::held);
        }

        // The waiting commit keeps sqlite's pending lock, so no new reader can start until
        // this one is done
        CHECK(count_rows(p) == -1);
    }

    insert(h, 100);
    CHECK(tick(h).state == commit_state::committed);
    CHECK(count_rows(p) == 1700);

    insert(h, 10);
    finish_result f;
    CHECK(close_log(h, &f));
    CHECK(count_rows(p) == 1710);
    CHECK(f.single_file && !f.wal_left);
    CHECK(!exists(p + "-journal"));
}

// WAL: commits succeed while a reader holds the log; the checkpoint can't finish, the WAL grows
// and the watch warns; it clears once the reader is done
static void test_wal_reader() {
    if (legacy)
        return;

    auto p = fresh("wal.kismet");
    inserted = 0;
    auto h = make_log(p, journal_mode::wal);
    auto ck = std::string{};
    auto c = open_checkpointer(p, ck);
    CHECK(c != nullptr);

    wal_watch watch(256 * 1024);
    const auto t0 = steady_clock::now();
    checkpoint_result cr;

    insert(h, 100);
    tick(h, c, &cr);
    CHECK(cr.complete());
    CHECK(watch.update(cr, 4096, t0) == wal_watch::verdict::quiet);

    {
        reader rd(p);
        int warns = 0;

        for (int t = 0; t < 4; t++) {
            insert(h, 500);
            auto r = tick(h, c, &cr);
            CHECK(r.state == commit_state::committed);
            CHECK(!cr.complete());
            if (watch.update(cr, 4096, t0 + seconds(t)) == wal_watch::verdict::warn)
                warns++;
            // Another program sees each tick's data right away
            CHECK(count_rows(p) == inserted);
        }

        // Warned once the WAL passed the limit, not again within the minute
        CHECK(warns == 1);
        CHECK(watch.bytes() >= 256 * 1024);
    }

    insert(h, 10);
    tick(h, c, &cr);
    CHECK(cr.complete());
    CHECK(watch.update(cr, 4096, t0 + seconds(10)) == wal_watch::verdict::cleared);
    CHECK(watch.update(cr, 4096, t0 + seconds(20)) == wal_watch::verdict::quiet);

    sqlite3_close_v2(c);
    finish_result f;
    CHECK(close_log(h, &f));
    CHECK(f.single_file && !f.wal_left && f.err.empty());
    CHECK(!exists(p + "-wal") && !exists(p + "-shm") && !exists(p + "-journal"));
    CHECK(count_rows(p) == inserted);
}

// A pcapng download reads on the writer's own connection.  It holds the WAL back like another
// program's read, but the writer's catch-up checkpoint then fails with SQLITE_LOCKED and no
// frame counts, so the watch has to go by the second connection's checkpoint.
static void test_wal_download() {
    if (legacy)
        return;

    auto p = fresh("download.kismet");
    inserted = 0;
    auto h = make_log(p, journal_mode::wal);
    std::string e;
    auto c = open_checkpointer(p, e);
    CHECK(c != nullptr);

    checkpoint_result cr, bulk;
    insert(h, 100);
    tick(h, c, &cr, &bulk);
    CHECK(cr.complete());

    sqlite3_stmt *dl = nullptr;
    CHECK(sqlite3_prepare_v2(h, "SELECT packet FROM packets", -1, &dl, nullptr) == SQLITE_OK);
    CHECK(sqlite3_step(dl) == SQLITE_ROW);

    wal_watch watch(256 * 1024);
    const auto t0 = steady_clock::now();
    int warns = 0;

    for (int t = 0; t < 4; t++) {
        insert(h, 500);
        CHECK(tick(h, c, &cr, &bulk).state == commit_state::committed);
        CHECK(cr.rc == SQLITE_LOCKED);
        CHECK(bulk.rc == SQLITE_OK && bulk.log_frames > 0);

        auto s = wal_state(cr, bulk);
        CHECK(!s.complete());
        if (watch.update(s, pragma_int(h, "PRAGMA page_size"), t0 + seconds(t)) == wal_watch::verdict::warn)
            warns++;
        CHECK(sqlite3_step(dl) == SQLITE_ROW);
    }

    CHECK(warns == 1);
    CHECK(watch.bytes() >= 256 * 1024);

    sqlite3_finalize(dl);
    insert(h, 10);
    tick(h, c, &cr, &bulk);
    CHECK(cr.complete());
    CHECK(watch.update(wal_state(cr, bulk), pragma_int(h, "PRAGMA page_size"), t0 + seconds(10)) ==
            wal_watch::verdict::cleared);

    sqlite3_close_v2(c);
    CHECK(close_log(h));
    CHECK(count_rows(p) == inserted);
}

// Setting up WAL opens the writer's WAL and its index at once, while the log is still the
// writer's alone.  Left to the first insert, it raced the second connection (or another
// program) opening the new file, which then held the log locked while it built the index,
// and the insert failed.
static void test_wal_opened() {
    if (legacy)
        return;

    auto p = fresh("opened.kismet");
    auto h = open_rw(p);
    exec_ok(h, "CREATE TABLE packets (n INT, packet BLOB)");
    std::string err;
    auto r = apply_mode(h, journal_mode::wal, log_file::created, err);
    CHECK(r.mode == journal_mode::wal && r.wal_unavailable.empty() && r.wal_rc == SQLITE_OK);
    CHECK(err.empty());
    CHECK(exists(p + "-wal") && exists(p + "-shm"));
    CHECK(pragma(h, "PRAGMA synchronous") == "1");
    CHECK(close_log(h));
}

// A writer off the commit tick (a snapshot, an alert) waits a moment for another connection's
// brief lock, within its budget only; with none it's busy at once
static void test_step_retry() {
    if (legacy)
        return;

    auto p = fresh("retry.kismet");
    inserted = 0;
    auto h = make_log(p, journal_mode::wal);
    auto o = open_rw(p);
    exec_ok(o, "BEGIN IMMEDIATE");

    sqlite3_stmt *s = nullptr;
    CHECK(sqlite3_prepare_v2(h, "INSERT INTO packets VALUES (1, x'00')", -1, &s, nullptr) == SQLITE_OK);

    std::string step_err;
    auto t0 = steady_clock::now();
    CHECK(step(s, milliseconds(0), step_err) == SQLITE_BUSY);
    CHECK(steady_clock::now() - t0 < milliseconds(100));
    CHECK(step_err == "database is locked");
    sqlite3_reset(s);

    // Released part way through the budget
    std::thread th([o]() {
        std::this_thread::sleep_for(milliseconds(20));
        exec_ok(o, "COMMIT");
    });
    CHECK(step(s, milliseconds(1000), step_err) == SQLITE_DONE);
    CHECK(step_err.empty());
    th.join();
    sqlite3_reset(s);

    {
        std::string err;
        connection_lock lk(h);
        CHECK(commit(h, milliseconds(0)).state == commit_state::committed);
        CHECK(begin(h, err) == SQLITE_OK);
    }

    // Held past the budget: busy, after about the budget
    exec_ok(o, "BEGIN IMMEDIATE");
    t0 = steady_clock::now();
    CHECK(step(s, milliseconds(50), step_err) == SQLITE_BUSY);
    auto waited = steady_clock::now() - t0;
    CHECK(waited >= milliseconds(45) && waited < milliseconds(1000));
    CHECK(step_err == "database is locked");
    sqlite3_reset(s);
    exec_ok(o, "COMMIT");

    CHECK(step(s, milliseconds(0), step_err) == SQLITE_DONE);
    sqlite3_finalize(s);
    sqlite3_close_v2(o);
    CHECK(close_log(h));
    CHECK(count_rows(p) == 2);
}

// The same with a read open on the writer's connection (a pcapng download): sqlite skips the
// busy handler then, so step() has to wait itself.  A snapshot another writer moved past
// can't be written from at all, and isn't waited on.
static void test_step_retry_reading() {
    if (legacy)
        return;

    auto p = fresh("retryread.kismet");
    inserted = 0;
    auto h = make_log(p, journal_mode::wal);
    insert(h, 10);
    {
        std::string err;
        connection_lock lk(h);
        CHECK(commit(h, milliseconds(0)).state == commit_state::committed);
        CHECK(begin(h, err) == SQLITE_OK);
    }

    sqlite3_stmt *dl = nullptr;
    CHECK(sqlite3_prepare_v2(h, "SELECT packet FROM packets", -1, &dl, nullptr) == SQLITE_OK);
    CHECK(sqlite3_step(dl) == SQLITE_ROW);

    auto o = open_rw(p);
    exec_ok(o, "BEGIN IMMEDIATE");

    sqlite3_stmt *s = nullptr;
    CHECK(sqlite3_prepare_v2(h, "INSERT INTO packets VALUES (1, x'00')", -1, &s, nullptr) == SQLITE_OK);

    std::thread th([o]() {
        std::this_thread::sleep_for(milliseconds(30));
        exec_ok(o, "ROLLBACK");
    });
    std::string step_err;
    auto t0 = steady_clock::now();
    const auto rc = step(s, milliseconds(1000), step_err);
    const auto waited = steady_clock::now() - t0;
    th.join();
    CHECK(rc == SQLITE_DONE);
    CHECK(waited >= milliseconds(20) && waited < milliseconds(1000));
    if (rc != SQLITE_DONE)
        fprintf(stderr, "  step with a read open: rc %d after %lld ms\n", rc,
                static_cast<long long>(std::chrono::duration_cast<milliseconds>(waited).count()));
    sqlite3_reset(s);

    {
        std::string err;
        connection_lock lk(h);
        CHECK(commit(h, milliseconds(0)).state == commit_state::committed);
        CHECK(begin(h, err) == SQLITE_OK);
    }

    // The download's snapshot is older than another program's write
    CHECK(sqlite3_step(dl) == SQLITE_ROW);
    exec_ok(o, "INSERT INTO packets VALUES (2, x'00')");
    t0 = steady_clock::now();
    CHECK(step(s, milliseconds(1000), step_err) == SQLITE_BUSY);
    CHECK(steady_clock::now() - t0 < milliseconds(500));
    CHECK(!step_err.empty());
    sqlite3_reset(s);

    // The old snapshot is the transaction's until the next commit
    sqlite3_finalize(dl);
    {
        std::string err;
        connection_lock lk(h);
        CHECK(commit(h, milliseconds(0)).state == commit_state::committed);
        CHECK(begin(h, err) == SQLITE_OK);
    }
    CHECK(step(s, milliseconds(0), step_err) == SQLITE_DONE);
    sqlite3_finalize(s);
    sqlite3_close_v2(o);
    CHECK(close_log(h));
    CHECK(count_rows(p) == 13);
}

// A failed step's message is the one from that step, copied before another thread's statement
// on the connection (a pcapng download) can replace it
static void test_step_error() {
    auto p = fresh("steperr.kismet");
    auto h = open_rw(p);
    exec_ok(h, "CREATE TABLE u (n INT UNIQUE)");

    sqlite3_stmt *s = nullptr;
    CHECK(sqlite3_prepare_v2(h, "INSERT INTO u VALUES (1)", -1, &s, nullptr) == SQLITE_OK);

    std::string err = "stale";
    CHECK(step(s, milliseconds(0), err) == SQLITE_DONE);
    CHECK(err.empty());
    sqlite3_reset(s);

    CHECK((step(s, milliseconds(0), err) & 0xff) == SQLITE_CONSTRAINT);
    CHECK(err.find("UNIQUE constraint failed") != std::string::npos);
    sqlite3_reset(s);

    // Another statement on the same handle sets its own message
    CHECK(sqlite3_exec(h, "SELECT * FROM no_such_table", nullptr, nullptr, nullptr) == SQLITE_ERROR);
    CHECK(std::string{sqlite3_errmsg(h)}.find("no_such_table") != std::string::npos);
    CHECK(err.find("UNIQUE constraint failed") != std::string::npos);

    sqlite3_finalize(s);
    sqlite3_close_v2(h);
}

// A commit held by a persist reader keeps growing the page cache past its size; the hold is
// bounded by time and by that memory, and rolling it back frees the memory and the log
static void test_hold_budget() {
    if (legacy)
        return;

    CHECK(!hold_exhausted(seconds(0), 0));
    CHECK(!hold_exhausted(max_hold - seconds(1), max_hold_bytes - 1));
    CHECK(hold_exhausted(max_hold, 0));
    CHECK(hold_exhausted(seconds(0), max_hold_bytes));
    CHECK(!hold_exhausted(seconds(-5), 0));

    auto p = fresh("hold.kismet");
    inserted = 0;
    auto h = make_log(p, journal_mode::persist);
    insert(h, 100);
    CHECK(tick(h).state == commit_state::committed);
    const auto idle = cache_bytes(h);

    {
        reader rd(p);

        // 12 MB, against the default 2 MB cache
        insert(h, 40000);
        CHECK(tick(h).state == commit_state::held);
        const auto held = cache_bytes(h);
        CHECK(held > 8 * 1024 * 1024);
        if (held <= 8 * 1024 * 1024)
            fprintf(stderr, "  held cache %lld bytes, idle %lld\n", static_cast<long long>(held),
                    static_cast<long long>(idle));

        std::string err;
        CHECK(rollback(h, err) == SQLITE_OK);
        CHECK(cache_bytes(h) < held / 2);
        CHECK(begin(h, err) == SQLITE_OK);

        // A new reader can start again: the rollback gave up the pending lock
        CHECK(count_rows(p) == 100);
    }

    insert(h, 10);
    CHECK(tick(h).state == commit_state::committed);
    CHECK(close_log(h));
    CHECK(count_rows(p) == 110);
}

// The log tools' vacuum takes the write lock for as long as it runs; it's refused on a log
// Kismet may still be writing (WAL, or a persist log with its -journal), not on a finished one
static void test_vacuum_hazard() {
    if (legacy)
        return;

    auto open_tool = [](const std::string& p) {
        sqlite3 *t = nullptr;
        CHECK(sqlite3_open(p.c_str(), &t) == SQLITE_OK);
        return t;
    };

    for (auto m : {journal_mode::wal, journal_mode::persist}) {
        auto p = fresh(m == journal_mode::wal ? "vac-wal.kismet" : "vac-persist.kismet");
        inserted = 0;
        auto h = make_log(p, m);
        insert(h, 10);
        CHECK(tick(h).state == commit_state::committed);
        insert(h, 10);

        auto t = open_tool(p);
        const auto why = vacuum_hazard(t);
        CHECK(!why.empty());
        if (why.empty())
            fprintf(stderr, "  no vacuum hazard on a running %s log\n", mode_name(m));
        sqlite3_close_v2(t);

        CHECK(close_log(h));

        t = open_tool(p);
        CHECK(vacuum_hazard(t).empty());
        sqlite3_close_v2(t);
        CHECK(count_rows(p) == 20);
    }
}

// The tools' clean, between two of the log's ticks: skipped on a running log, which then
// keeps logging, and run on a finished one
static void test_vacuum_if_finished() {
    if (legacy)
        return;

    for (auto m : {journal_mode::wal, journal_mode::persist}) {
        auto p = fresh(m == journal_mode::wal ? "vacrun-wal.kismet" : "vacrun-persist.kismet");
        inserted = 0;
        auto h = make_log(p, m);
        insert(h, 10);
        CHECK(tick(h).state == commit_state::committed);

        // Right after a tick, the log's transaction has no write lock yet
        sqlite3 *t = nullptr;
        CHECK(sqlite3_open(p.c_str(), &t) == SQLITE_OK);
        std::string skipped, err;
        CHECK(vacuum_if_finished(t, skipped, err) == SQLITE_OK);
        CHECK(!skipped.empty() && err.empty());
        sqlite3_close_v2(t);

        insert(h, 10);
        CHECK(tick(h).state == commit_state::committed);
        CHECK(close_log(h));
        CHECK(count_rows(p) == 20);

        t = nullptr;
        CHECK(sqlite3_open(p.c_str(), &t) == SQLITE_OK);
        skipped.clear();
        CHECK(vacuum_if_finished(t, skipped, err) == SQLITE_OK);
        CHECK(skipped.empty() && err.empty());
        sqlite3_close_v2(t);
        CHECK(count_rows(p) == 20);
    }

    // A vacuum that fails says why
    auto p = fresh("vacrun-ro.kismet");
    auto h = make_log(p, journal_mode::persist);
    CHECK(close_log(h));
    sqlite3 *t = nullptr;
    CHECK(sqlite3_open_v2(p.c_str(), &t, SQLITE_OPEN_READONLY, nullptr) == SQLITE_OK);
    std::string skipped, err;
    CHECK(vacuum_if_finished(t, skipped, err) != SQLITE_OK);
    CHECK(skipped.empty() && !err.empty());
    sqlite3_close_v2(t);
}

// Once a tick has dropped a hold, the rotation counts from when its file was due
static void test_rotation_hold() {
    CHECK(rotation_hold(seconds(30), seconds(200), false) == seconds(30));
    CHECK(rotation_hold(seconds(30), seconds(200), true) == seconds(200));
    CHECK(rotation_hold(seconds(130), seconds(20), true) == seconds(130));
    CHECK(rotation_hold(seconds(0), seconds(0), true) == seconds(0));
    CHECK(!hold_exhausted(rotation_hold(seconds(10), max_hold + seconds(60), false), 0));
    CHECK(hold_exhausted(rotation_hold(seconds(10), max_hold, true), 0));
}

// A page size that couldn't be read when the file opened is read again
static void test_known_page_size() {
    auto p = fresh("pagesize.kismet");
    auto h = make_log(p, journal_mode::persist);
    const auto real = pragma_int(h, "PRAGMA page_size");
    CHECK(real > 0);
    CHECK(known_page_size(h, 0) == real);
    CHECK(known_page_size(h, -1) == real);
    CHECK(known_page_size(h, real * 2) == real * 2);
    CHECK(close_log(h));
}

// A -wal left from before the log was created is removed by sqlite at the first read of the
// empty file, before anything can switch the log to WAL; nothing in it is replayed
static void test_leftover_wal() {
    if (legacy)
        return;

    auto f = fresh("foreign.kismet");
    auto fh = open_rw(f);
    exec_ok(fh, "CREATE TABLE packets (n INT, packet BLOB)");
    exec_ok(fh, "PRAGMA journal_mode=WAL");
    exec_ok(fh, "PRAGMA wal_autocheckpoint=0");
    exec_ok(fh, "CREATE TABLE foreign_table (x)");

    auto p = fresh("leftover.kismet");
    {
        auto in = fopen(wal_path(f).c_str(), "rb");
        auto out = fopen(wal_path(p).c_str(), "wb");
        CHECK(in != nullptr && out != nullptr);
        char buf[4096];
        size_t n;
        while (in != nullptr && out != nullptr && (n = fread(buf, 1, sizeof(buf), in)) > 0)
            fwrite(buf, 1, n, out);
        if (in != nullptr)
            fclose(in);
        if (out != nullptr)
            fclose(out);
    }
    CHECK(file_size(p + "-wal") > 0);

    // database_open()'s first query, then the schema, then the journal
    auto h = open_rw(p);
    CHECK(pragma(h, "SELECT count(*) FROM sqlite_master") == "0");
    CHECK(!exists(p + "-wal"));
    exec_ok(h, "CREATE TABLE packets (n INT, packet BLOB)");
    std::string err;
    CHECK(apply_mode(h, journal_mode::wal, log_file::created, err).mode == journal_mode::wal);
    CHECK(pragma(h, "SELECT count(*) FROM sqlite_master WHERE name = 'foreign_table'") == "0");
    CHECK(close_log(h));
    sqlite3_close_v2(fh);
}

// The tick's two step checkpoint lets the WAL start over every tick, so it stays about one
// tick's data; so does the writer-only fallback.  A checkpoint during the transaction alone
// never lets it start over.
static void test_wal_restart() {
    if (legacy)
        return;

    for (int variant = 0; variant < 2; variant++) {
        auto p = fresh(variant == 0 ? "restart.kismet" : "restart1.kismet");
        inserted = 0;
        auto h = make_log(p, journal_mode::wal);
        std::string e;
        auto c = variant == 0 ? open_checkpointer(p, e) : nullptr;
        checkpoint_result cr;

        insert(h, 2000);
        tick(h, c, &cr);
        const auto one = file_size(p + "-wal");

        for (int t = 0; t < 10; t++) {
            insert(h, 2000);
            tick(h, c, &cr);
            CHECK(cr.complete());
        }

        // Started over each tick: one tick's data plus the catch-up
        CHECK(file_size(p + "-wal") < one * 2);

        sqlite3_close_v2(c);
        CHECK(close_log(h));
        CHECK(count_rows(p) == inserted);
        CHECK(!exists(p + "-wal"));
    }

    auto p = fresh("restart2.kismet");
    inserted = 0;
    auto h = make_log(p, journal_mode::wal);
    std::string e;
    auto c = open_checkpointer(p, e);
    off_t one = 0;
    for (int t = 0; t < 6; t++) {
        insert(h, 2000);
        checkpoint(c, SQLITE_CHECKPOINT_PASSIVE, milliseconds(0));
        insert(h, 2000);
        connection_lock lk(h);
        commit(h, milliseconds(0));
        begin(h, e);
        if (t == 0)
            one = file_size(p + "-wal");
    }
    CHECK(file_size(p + "-wal") > one * 4);
    sqlite3_close_v2(c);
    CHECK(close_log(h));
}

// Another program holding the log open keeps it from leaving WAL mode.  Idle, it lets the
// final checkpoint empty the -wal, which then holds nothing; part way through a read, the
// -wal keeps frames, is reported, and still holds the data.
static void test_finish_held() {
    if (legacy)
        return;

    for (const bool reading : {false, true}) {
        auto p = fresh(reading ? "held-read.kismet" : "held.kismet");
        inserted = 0;
        auto h = make_log(p, journal_mode::wal);
        insert(h, 200);

        sqlite3 *other = nullptr;
        CHECK(sqlite3_open_v2(p.c_str(), &other, SQLITE_OPEN_READONLY, nullptr) == SQLITE_OK);
        sqlite3_stmt *s = nullptr;
        CHECK(sqlite3_prepare_v2(other, "SELECT count(*) FROM packets", -1, &s, nullptr) == SQLITE_OK);
        CHECK(sqlite3_step(s) == SQLITE_ROW);
        if (!reading) {
            sqlite3_finalize(s);
            s = nullptr;
        }

        finish_result f;
        CHECK(close_log(h, &f));
        CHECK(!f.single_file && !f.err.empty());
        CHECK(f.wal_left == reading);
        CHECK(exists(p + "-wal"));
        CHECK((file_size(p + "-wal") > 0) == reading);
        if (f.wal_left != reading)
            fprintf(stderr, "  %s: wal_left %d, -wal %lld bytes\n", reading ? "reading" : "idle",
                    f.wal_left, static_cast<long long>(file_size(p + "-wal")));
        sqlite3_finalize(s);
        sqlite3_close_v2(other);
        CHECK(count_rows(p) == 200);
    }
}

// Another program that lets go of the log part way through the budget: the checkpoint has
// nothing to wait for, but leaving WAL mode does, and it waits within the same budget
static void test_finish_retry() {
    if (legacy)
        return;

    auto p = fresh("finretry.kismet");
    inserted = 0;
    auto h = make_log(p, journal_mode::wal);
    insert(h, 200);
    CHECK(tick(h, nullptr, nullptr).state == commit_state::committed);
    {
        connection_lock lk(h);
        CHECK(commit(h, milliseconds(0)).state == commit_state::committed);
    }

    sqlite3 *idle = nullptr;
    CHECK(sqlite3_open_v2(p.c_str(), &idle, SQLITE_OPEN_READONLY, nullptr) == SQLITE_OK);
    CHECK(count_rows(p) == 200);
    sqlite3_stmt *s = nullptr;
    CHECK(sqlite3_prepare_v2(idle, "SELECT count(*) FROM packets", -1, &s, nullptr) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_ROW);
    sqlite3_finalize(s);

    std::thread th([idle]() {
        std::this_thread::sleep_for(milliseconds(150));
        sqlite3_close_v2(idle);
    });

    const auto t0 = steady_clock::now();
    auto f = finish(h, milliseconds(2000), log_path::at_path);
    const auto waited = steady_clock::now() - t0;
    th.join();

    CHECK(f.single_file && !f.wal_left);
    if (!f.single_file)
        fprintf(stderr, "  finish: %s\n", f.err.c_str());
    CHECK(waited < milliseconds(2000));
    CHECK(!exists(p + "-wal"));
    sqlite3_close_v2(h);
    CHECK(count_rows(p) == 200);
}

// Apple's sqlite keeps the -shm when the log leaves WAL; a persistent WAL keeps it here too,
// with an empty -wal.  Neither is used once the log is in DELETE mode.
static void test_finish_left_files() {
    if (legacy)
        return;

    auto p = fresh("persistwal.kismet");
    inserted = 0;
    auto h = make_log(p, journal_mode::wal);
    int on = 1;
    CHECK(sqlite3_file_control(h, "main", SQLITE_FCNTL_PERSIST_WAL, &on) == SQLITE_OK);
    insert(h, 50);
    CHECK(tick(h).state == commit_state::committed);
    insert(h, 50);

    finish_result f;
    CHECK(close_log(h, &f));
    CHECK(f.single_file && !f.wal_left && f.err.empty());
    CHECK(!exists(p + "-wal") && !exists(p + "-shm") && !exists(p + "-journal"));
    CHECK(count_rows(p) == 100);
    if (exists(p + "-wal") || exists(p + "-shm"))
        fprintf(stderr, "  persistent WAL: -wal %lld bytes, -shm %lld bytes, err '%s'\n",
                static_cast<long long>(file_size(p + "-wal")),
                static_cast<long long>(file_size(p + "-shm")), f.err.c_str());
}

static void touch(const std::string& p) {
    auto fd = fopen(p.c_str(), "w");
    CHECK(fd != nullptr);
    if (fd != nullptr)
        fclose(fd);
}

// A -shm next to a finished log: removed only with the log to itself and out of WAL, never
// through a link or as a directory
static void test_remove_unused_wal_files() {
    if (legacy)
        return;

    auto p = fresh("leftshm.kismet");
    const auto shm = p + "-shm";
    inserted = 0;
    auto h = make_log(p, journal_mode::wal);
    insert(h, 20);
    {
        connection_lock lk(h);
        CHECK(commit(h, milliseconds(0)).state == commit_state::committed);
    }

    // Still in WAL: its -wal and -shm are in use
    CHECK(exists(p + "-wal") && exists(shm));
    auto left = remove_unused_wal_files(h, milliseconds(50));
    CHECK(left.find("journal mode wal") != std::string::npos);
    CHECK(exists(p + "-wal") && exists(shm));

    auto f = finish(h, milliseconds(100), log_path::at_path);
    CHECK(f.single_file && f.err.empty());
    CHECK(!exists(p + "-wal") && !exists(shm));

    // Nothing to remove
    CHECK(remove_unused_wal_files(h, milliseconds(50)).empty());

    // Another program reading the log keeps the lock from being taken
    touch(shm);
    {
        reader rd(p);
        const auto t0 = steady_clock::now();
        left = remove_unused_wal_files(h, milliseconds(50));
        CHECK(steady_clock::now() - t0 < seconds(2));
        CHECK(left.find("couldn't lock the log") != std::string::npos);
        CHECK(exists(shm));
    }
    CHECK(remove_unused_wal_files(h, milliseconds(50)).empty());
    CHECK(!exists(shm));
    CHECK(pragma(h, "PRAGMA journal_mode") == "delete");

    // An empty -wal goes too, one with anything in it doesn't
    touch(p + "-wal");
    CHECK(remove_unused_wal_files(h, milliseconds(50)).empty());
    CHECK(!exists(p + "-wal"));

    {
        auto fd = fopen((p + "-wal").c_str(), "w");
        CHECK(fd != nullptr);
        if (fd != nullptr) {
            fputs("not a wal", fd);
            fclose(fd);
        }
    }
    touch(shm);

    // sqlite opens a -wal with anything in it, and the log is in WAL again
    left = remove_unused_wal_files(h, milliseconds(50));
    CHECK(left.find("journal mode wal") != std::string::npos);
    CHECK(file_size(p + "-wal") == 9 && exists(shm));
    f = finish(h, milliseconds(100), log_path::at_path);
    CHECK(f.single_file && f.err.empty());
    CHECK(!exists(p + "-wal") && !exists(shm));

    // Not a regular file: left, and the link's target untouched
    const auto target = dir + "/leftshm-target";
    touch(target);
    CHECK(symlink(target.c_str(), shm.c_str()) == 0);
    CHECK(remove_unused_wal_files(h, milliseconds(50)).empty());
    struct stat st;
    CHECK(lstat(shm.c_str(), &st) == 0 && S_ISLNK(st.st_mode));
    CHECK(exists(target));
    unlink(shm.c_str());
    unlink(target.c_str());

    CHECK(mkdir(shm.c_str(), 0755) == 0);
    CHECK(remove_unused_wal_files(h, milliseconds(50)).empty());
    CHECK(exists(shm));
    rmdir(shm.c_str());

    // One that can't be removed says so
    touch(shm);
    CHECK(chmod(dir.c_str(), 0500) == 0);
    if (access(dir.c_str(), W_OK) == 0) {
        printf("  skipping the unremovable -shm case: this user can write a 0500 directory\n");
    } else {
        left = remove_unused_wal_files(h, milliseconds(50));
        CHECK(left.find("couldn't remove '" + shm + "'") != std::string::npos);
        CHECK(exists(shm));
    }
    CHECK(chmod(dir.c_str(), 0700) == 0);

    // The tools still take a log with a -shm left next to it as finished
    {
        sqlite3 *t = nullptr;
        CHECK(sqlite3_open(p.c_str(), &t) == SQLITE_OK);
        std::string skipped, err;
        CHECK(vacuum_if_finished(t, skipped, err) == SQLITE_OK);
        CHECK(skipped.empty() && err.empty());
        sqlite3_close_v2(t);
    }

    CHECK(remove_unused_wal_files(h, milliseconds(50)).empty());
    CHECK(!exists(shm));

    // Holds no lock afterwards
    {
        auto o = open_rw(p);
        CHECK(sqlite3_exec(o, "BEGIN IMMEDIATE; COMMIT", nullptr, nullptr, nullptr) == SQLITE_OK);
        sqlite3_close_v2(o);
    }

    sqlite3_close_v2(h);
    CHECK(count_rows(p) == 20);
}

// The journal mode can't be read or changed: a -wal next to the log still counts as part of it
static int deny_journal_pragma(void *, int action, const char *a1, const char *, const char *,
        const char *) {
    return action == SQLITE_PRAGMA && a1 != nullptr && strcmp(a1, "journal_mode") == 0 ?
        SQLITE_DENY : SQLITE_OK;
}

static void test_finish_unreadable() {
    if (legacy)
        return;

    auto p = fresh("unreadable.kismet");
    inserted = 0;
    auto h = make_log(p, journal_mode::wal);
    insert(h, 50);
    {
        connection_lock lk(h);
        CHECK(commit(h, milliseconds(0)).state == commit_state::committed);
    }

    // With the mode unknown nothing is checkpointed: the -wal keeps its frames
    const auto wal_before = file_size(p + "-wal");
    CHECK(wal_before > 0);

    sqlite3_set_authorizer(h, deny_journal_pragma, nullptr);
    auto f = finish(h, milliseconds(100), log_path::at_path);
    CHECK(!f.single_file && f.wal_left && !f.err.empty());
    CHECK(exists(p + "-wal"));
    CHECK(file_size(p + "-wal") == wal_before);
    sqlite3_set_authorizer(h, nullptr, nullptr);
    sqlite3_close_v2(h);
    CHECK(count_rows(p) == 50);
}

// A filesystem sqlite's WAL can't use, as a VFS over the default one.  The log's xShmMap
// fails with shm_rc (a share that can't create or map the index); or its -wal can't be
// opened; or it has no shared memory methods, so sqlite never switches to WAL.  Everything
// else goes straight to the default VFS.
enum class wal_fault : uint8_t { shm_map, wal_open, no_shm };

static constexpr const char *fault_vfs_name = "kismet-test-walfault";
static sqlite3_vfs *base_vfs = nullptr;
static sqlite3_vfs fault_vfs;
static sqlite3_io_methods fault_methods;
static wal_fault fault = wal_fault::shm_map;
static int shm_rc = SQLITE_IOERR_SHMMAP;
static int shm_maps = 0;

static int fault_shm_map(sqlite3_file *, int, int, int, void volatile **pp) {
    shm_maps++;
    *pp = nullptr;
    return shm_rc;
}

static int fault_open(sqlite3_vfs *, const char *name, sqlite3_file *f, int flags, int *out) {
    if (fault == wal_fault::wal_open && (flags & SQLITE_OPEN_WAL) != 0) {
        f->pMethods = nullptr;
        return SQLITE_CANTOPEN;
    }

    auto rc = base_vfs->xOpen(base_vfs, name, f, flags, out);
    if (rc != SQLITE_OK || f->pMethods == nullptr || (flags & SQLITE_OPEN_MAIN_DB) == 0)
        return rc;

    fault_methods = *f->pMethods;
    if (fault == wal_fault::shm_map) {
        fault_methods.xShmMap = fault_shm_map;
    } else if (fault == wal_fault::no_shm) {
        fault_methods.iVersion = 1;
        fault_methods.xShmMap = nullptr;
        fault_methods.xShmLock = nullptr;
        fault_methods.xShmBarrier = nullptr;
        fault_methods.xShmUnmap = nullptr;
        fault_methods.xFetch = nullptr;
        fault_methods.xUnfetch = nullptr;
    }
    f->pMethods = &fault_methods;
    return rc;
}

static void register_fault_vfs() {
    if (base_vfs != nullptr)
        return;

    base_vfs = sqlite3_vfs_find(nullptr);
    fault_vfs = *base_vfs;
    fault_vfs.zName = fault_vfs_name;
    fault_vfs.xOpen = fault_open;
    CHECK(sqlite3_vfs_register(&fault_vfs, 0) == SQLITE_OK);
}

// Rows a program on the same filesystem sees; it can't use a WAL either
static int count_rows_fault(const std::string& p) {
    sqlite3 *h = nullptr;
    int n = -1;
    if (sqlite3_open_v2(p.c_str(), &h, SQLITE_OPEN_READONLY, fault_vfs_name) == SQLITE_OK) {
        sqlite3_stmt *s = nullptr;
        if (sqlite3_prepare_v2(h, "SELECT count(*) FROM packets", -1, &s, nullptr) == SQLITE_OK &&
                sqlite3_step(s) == SQLITE_ROW)
            n = sqlite3_column_int(s, 0);
        sqlite3_finalize(s);
    }
    sqlite3_close_v2(h);
    return n;
}

// A WAL sqlite can't use falls back to persist: the log takes and saves data, leaves no
// -wal or -shm behind, keeps the default sync, and holds no lock between transactions
static void fallback_case(const char *name, wal_fault f, int rc, int want_rc, bool stray_shm = false) {
    const auto failed_before = failures;
    fault = f;
    shm_rc = rc;
    shm_maps = 0;

    auto p = fresh(name);
    if (stray_shm) {
        auto fd = fopen((p + "-shm").c_str(), "w");
        CHECK(fd != nullptr);
        if (fd != nullptr)
            fclose(fd);
    }

    sqlite3 *h = nullptr;
    CHECK(sqlite3_open_v2(p.c_str(), &h, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE |
                SQLITE_OPEN_FULLMUTEX, fault_vfs_name) == SQLITE_OK);
    exec_ok(h, "CREATE TABLE packets (n INT, packet BLOB)");

    // A stray -shm next to a log that was already there; one next to a new log isn't tried
    std::string err;
    auto r = apply_mode(h, journal_mode::wal, stray_shm ? log_file::existing : log_file::created, err);
    CHECK(r.mode == journal_mode::persist);
    CHECK(err.empty());
    CHECK(!r.wal_unavailable.empty());
    CHECK(r.wal_rc == want_rc);
    if (f == wal_fault::shm_map)
        CHECK(shm_maps > 0);
    if (f == wal_fault::no_shm)
        CHECK(r.wal_unavailable == "sqlite kept the delete journal");
    else
        CHECK(r.wal_unavailable.find("sqlite code " + std::to_string(want_rc)) != std::string::npos);

    CHECK(pragma(h, "PRAGMA journal_mode") == "persist");
    // Without a schema the query answers the connection's default, not the log's mode
    CHECK(pragma(h, "PRAGMA main.locking_mode") == "normal");
    CHECK(pragma(h, "PRAGMA synchronous") == "2");
    CHECK(!exists(p + "-wal"));
    CHECK(exists(p + "-shm") == stray_shm);

    // Another program can take the write lock: the fallback left none held
    {
        auto o = open_rw(p);
        CHECK(sqlite3_exec(o, "BEGIN IMMEDIATE; COMMIT", nullptr, nullptr, nullptr) == SQLITE_OK);
        sqlite3_close_v2(o);
    }

    inserted = 0;
    CHECK(begin(h, err) == SQLITE_OK);
    insert(h, 20);
    CHECK(tick(h).state == commit_state::committed);
    CHECK(count_rows_fault(p) == 20);
    insert(h, 20);

    finish_result fin;
    CHECK(close_log(h, &fin));
    CHECK(fin.single_file && !fin.wal_left);
    CHECK(count_rows_fault(p) == 40);
    CHECK(count_rows(p) == 40);
    CHECK(!exists(p + "-wal") && !exists(p + "-journal"));

    if (failures != failed_before)
        fprintf(stderr, "  in the %s fallback\n", name);
}

static void test_wal_fallback() {
    register_fault_vfs();

    fallback_case("fb_shmmap.kismet", wal_fault::shm_map, SQLITE_IOERR_SHMMAP, SQLITE_IOERR_SHMMAP);
    fallback_case("fb_shmopen.kismet", wal_fault::shm_map, SQLITE_IOERR_SHMOPEN, SQLITE_IOERR_SHMOPEN);
    fallback_case("fb_shmsize.kismet", wal_fault::shm_map, SQLITE_IOERR_SHMSIZE, SQLITE_IOERR_SHMSIZE);
    fallback_case("fb_ioerr.kismet", wal_fault::shm_map, SQLITE_IOERR, SQLITE_IOERR);
    fallback_case("fb_stray.kismet", wal_fault::shm_map, SQLITE_IOERR_SHMMAP, SQLITE_IOERR_SHMMAP, true);
    fallback_case("fb_cantopen.kismet", wal_fault::shm_map, SQLITE_CANTOPEN, SQLITE_CANTOPEN);
    fallback_case("fb_noshm.kismet", wal_fault::no_shm, SQLITE_OK, SQLITE_OK);

    // persist is never tried as WAL
    fault = wal_fault::shm_map;
    shm_maps = 0;
    auto p = fresh("fb_persist.kismet");
    sqlite3 *h = nullptr;
    CHECK(sqlite3_open_v2(p.c_str(), &h, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE |
                SQLITE_OPEN_FULLMUTEX, fault_vfs_name) == SQLITE_OK);
    exec_ok(h, "CREATE TABLE packets (n INT, packet BLOB)");
    std::string err;
    auto r = apply_mode(h, journal_mode::persist, log_file::created, err);
    CHECK(r.mode == journal_mode::persist && r.wal_unavailable.empty() && err.empty());
    CHECK(shm_maps == 0);
    CHECK(close_log(h));

    // A -wal that can't be created at all leaves the file marked WAL, which sqlite can't
    // undo without opening it; that's an error, not a quiet fallback
    fault = wal_fault::wal_open;
    p = fresh("fb_walopen.kismet");
    CHECK(sqlite3_open_v2(p.c_str(), &h, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE |
                SQLITE_OPEN_FULLMUTEX, fault_vfs_name) == SQLITE_OK);
    exec_ok(h, "CREATE TABLE packets (n INT, packet BLOB)");
    err.clear();
    r = apply_mode(h, journal_mode::wal, log_file::created, err);
    CHECK(r.mode == journal_mode::persist);
    CHECK((r.wal_rc & 0xff) == SQLITE_CANTOPEN);
    CHECK(!r.wal_unavailable.empty());
    CHECK(err.find("can't be used after leaving WAL") != std::string::npos);
    sqlite3_close_v2(h);
}

// A -shm left where the new log goes that sqlite can open only read-only: another user's
// (mode 0444 here), or a directory.  Reads work in WAL and every write fails, so the log
// falls back to persist and takes data.
enum class shm_block : uint8_t { read_only, directory };

static void shm_blocked_case(const char *name, shm_block kind) {
    const auto failed_before = failures;
    auto p = fresh(name);
    const auto shm = p + "-shm";

    if (kind == shm_block::directory) {
        rmdir(shm.c_str());
        CHECK(mkdir(shm.c_str(), 0755) == 0);
    } else {
        auto fd = fopen(shm.c_str(), "w");
        CHECK(fd != nullptr);
        if (fd != nullptr)
            fclose(fd);
        CHECK(chmod(shm.c_str(), 0444) == 0);

        // Root writes it anyway
        if (access(shm.c_str(), W_OK) == 0) {
            printf("  skipping the read-only -shm case: this user can write a 0444 file\n");
            unlink(shm.c_str());
            return;
        }
    }

    auto h = open_rw(p);
    exec_ok(h, "CREATE TABLE packets (n INT, packet BLOB)");

    // Another user's -shm next to a log that was already there
    std::string err;
    auto r = apply_mode(h, journal_mode::wal, log_file::existing, err);
    CHECK(r.mode == journal_mode::persist);
    CHECK(err.empty());
    CHECK((r.wal_rc & 0xff) == SQLITE_READONLY);
    CHECK(r.wal_unavailable.find("sqlite code " + std::to_string(r.wal_rc)) != std::string::npos);
    CHECK(std::string{fallback_cause(r.wal_rc)} == "its -shm file can't be written");
    CHECK(pragma(h, "PRAGMA journal_mode") == "persist");
    CHECK(pragma(h, "PRAGMA main.locking_mode") == "normal");
    CHECK(!exists(p + "-wal"));
    CHECK(exists(shm));
    if (!err.empty())
        fprintf(stderr, "  apply_mode: %s\n", err.c_str());

    inserted = 0;
    CHECK(begin(h, err) == SQLITE_OK);
    insert(h, 20);
    CHECK(tick(h).state == commit_state::committed);
    CHECK(count_rows(p) == 20);

    // Another program can still write: no lock is held between transactions
    {
        auto o = open_rw(p);
        CHECK(sqlite3_exec(o, "BEGIN IMMEDIATE; COMMIT", nullptr, nullptr, nullptr) == SQLITE_OK);
        sqlite3_close_v2(o);
    }

    insert(h, 20);
    finish_result fin;
    CHECK(close_log(h, &fin));
    CHECK(fin.single_file && !fin.wal_left);
    CHECK(count_rows(p) == 40);
    CHECK(!exists(p + "-wal") && !exists(p + "-journal"));

    // Not this log's to remove
    CHECK(exists(shm));
    if (kind == shm_block::directory)
        rmdir(shm.c_str());
    else
        unlink(shm.c_str());

    if (failures != failed_before)
        fprintf(stderr, "  in the %s blocked -shm case\n", name);
}

static void test_shm_blocked() {
    shm_blocked_case("shm_ro.kismet", shm_block::read_only);
    shm_blocked_case("shm_dir.kismet", shm_block::directory);
}

// The first journal_mode pragma is refused, so set_persist takes its exclusive locking path
static int deny_first_journal_pragma(void *aux, int action, const char *a1, const char *,
        const char *, const char *) {
    auto n = static_cast<int *>(aux);
    if (action != SQLITE_PRAGMA || a1 == nullptr || strcmp(a1, "journal_mode") != 0)
        return SQLITE_OK;
    return (*n)++ == 0 ? SQLITE_DENY : SQLITE_OK;
}

// sqlite keeps exclusive locking on a temporary database, as it does while it has a WAL index
// in heap memory; the fallback has to say the log stays locked
static void test_persist_stays_locked() {
    sqlite3 *h = nullptr;
    CHECK(sqlite3_open_v2("", &h, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) == SQLITE_OK);
    exec_ok(h, "CREATE TABLE packets (n INT, packet BLOB)");

    int pragmas = 0;
    sqlite3_set_authorizer(h, deny_first_journal_pragma, &pragmas);
    std::string err;
    auto r = apply_mode(h, journal_mode::persist, log_file::created, err);
    sqlite3_set_authorizer(h, nullptr, nullptr);

    CHECK(pragmas >= 2);
    CHECK(r.mode == journal_mode::persist);
    CHECK(pragma(h, "PRAGMA main.locking_mode") == "exclusive");
    CHECK(err.find("stays locked to other programs") != std::string::npos);
    CHECK(err.find("locking mode exclusive") != std::string::npos);
    if (err.find("stays locked") == std::string::npos)
        fprintf(stderr, "  apply_mode on a database left exclusive: '%s'\n", err.c_str());
    sqlite3_close_v2(h);
}

// set_persist leaves exclusive locking (the answer is "normal") but the read that gives the
// lock back is refused; that's unconfirmed, not "stays locked"
static int deny_persist_unlock(void *aux, int action, const char *a1, const char *,
        const char *, const char *) {
    auto n = static_cast<int *>(aux);
    if (action != SQLITE_PRAGMA || a1 == nullptr)
        return SQLITE_OK;
    if (strcmp(a1, "schema_version") == 0)
        return SQLITE_DENY;
    if (strcmp(a1, "journal_mode") == 0)
        return (*n)++ == 0 ? SQLITE_DENY : SQLITE_OK;
    return SQLITE_OK;
}

static void test_persist_unlock_unconfirmed() {
    auto p = fresh("unlock.kismet");
    auto h = open_rw(p);
    exec_ok(h, "CREATE TABLE packets (n INT, packet BLOB)");

    int pragmas = 0;
    sqlite3_set_authorizer(h, deny_persist_unlock, &pragmas);
    std::string err;
    auto r = apply_mode(h, journal_mode::persist, log_file::created, err);
    sqlite3_set_authorizer(h, nullptr, nullptr);

    CHECK(pragmas >= 2);
    CHECK(r.mode == journal_mode::persist);
    CHECK(pragma(h, "PRAGMA main.locking_mode") == "normal");
    CHECK(err.find("stays locked") == std::string::npos);
    CHECK(err.find("couldn't confirm it gave up its exclusive lock") != std::string::npos);
    if (err.find("couldn't confirm") == std::string::npos)
        fprintf(stderr, "  apply_mode with the unlock read refused: '%s'\n", err.c_str());
    CHECK(close_log(h));
}

// Another program uses the new log while apply_mode sets it up: its SQL runs on a second
// connection from the authorizer, when apply_mode prepares the trigger statement, or before
// apply_mode starts.  hold > 0 lets go that long after, from a thread; 0 holds until done().
struct interloper {
    std::string path;
    const char *trigger = nullptr;  // "BEGIN" (the write probe), a pragma name, or nullptr: at once
    const char *sql = nullptr;
    milliseconds hold{0};
    sqlite3 *h = nullptr;
    bool fired = false;
    std::thread release;

    void take() {
        fired = true;
        h = open_rw(path);
        CHECK(sqlite3_exec(h, sql, nullptr, nullptr, nullptr) == SQLITE_OK);

        if (hold > milliseconds(0))
            release = std::thread([this]() {
                std::this_thread::sleep_for(hold);
                let_go();
            });
    }

    void let_go() {
        sqlite3_exec(h, "ROLLBACK", nullptr, nullptr, nullptr);
        sqlite3_close_v2(h);
        h = nullptr;
    }

    void done() {
        if (release.joinable())
            release.join();
        else if (h != nullptr)
            let_go();
    }

    static int authorize(void *aux, int action, const char *a1, const char *, const char *,
            const char *) {
        auto self = static_cast<interloper *>(aux);
        if (self->fired || a1 == nullptr)
            return SQLITE_OK;

        const bool hit = strcmp(self->trigger, "BEGIN") == 0 ?
            action == SQLITE_TRANSACTION && strcmp(a1, "BEGIN") == 0 :
            action == SQLITE_PRAGMA && strcmp(a1, self->trigger) == 0;

        if (hit)
            self->take();
        return SQLITE_OK;
    }
};

// The mode apply_mode reports is the log's, and the log takes data once the other program
// lets go.  blocks: the other program's lock makes apply_mode wait.
static void interloper_case(const char *name, const char *trigger, const char *sql,
        milliseconds hold, bool blocks, journal_mode expect) {
    const auto failed_before = failures;
    auto p = fresh(name);
    auto h = open_rw(p);
    exec_ok(h, "CREATE TABLE packets (n INT, packet BLOB)");

    interloper o;
    o.path = p;
    o.trigger = trigger;
    o.sql = sql;
    o.hold = hold;

    if (trigger == nullptr)
        o.take();
    else
        sqlite3_set_authorizer(h, interloper::authorize, &o);

    std::string err;
    const auto t0 = steady_clock::now();
    auto r = apply_mode(h, journal_mode::wal, log_file::created, err);
    const auto waited = steady_clock::now() - t0;
    sqlite3_set_authorizer(h, nullptr, nullptr);

    const auto log_mode = pragma(h, "PRAGMA journal_mode");
    CHECK(o.fired);
    CHECK(r.mode == expect);
    CHECK(log_mode == mode_name(r.mode));
    CHECK(waited < mode_busy_budget * 4);

    if (r.mode == journal_mode::wal)
        CHECK(r.wal_unavailable.empty() && r.wal_rc == SQLITE_OK);
    else
        CHECK(std::string{fallback_cause(r.wal_rc)} == "another program had the new log open");

    // Let go within the wait, or never in the way: nothing to say.  Held past it: the whole
    // wait, and a WAL says it was locked.
    if (!blocks || hold > milliseconds(0)) {
        CHECK(err.empty());
        if (!blocks)
            CHECK(waited < mode_busy_budget);
    } else {
        CHECK(waited >= mode_busy_budget - milliseconds(10));
        if (r.mode == journal_mode::wal)
            CHECK(err.find("had the new log locked") != std::string::npos);
    }

    o.done();

    inserted = 0;
    CHECK(begin(h, err) == SQLITE_OK);
    insert(h, 20);
    CHECK(tick(h).state == commit_state::committed);
    insert(h, 20);
    finish_result fin;
    CHECK(close_log(h, &fin));
    CHECK(fin.single_file && !fin.wal_left);
    CHECK(count_rows(p) == 40);
    CHECK(!exists(p + "-wal") && !exists(p + "-shm") && !exists(p + "-journal"));

    if (failures != failed_before)
        fprintf(stderr, "  in the %s case: mode %s, log %s, waited %lld ms, err '%s', unavailable '%s'\n",
                name, mode_name(r.mode), log_mode.c_str(),
                static_cast<long long>(std::chrono::duration_cast<milliseconds>(waited).count()),
                err.c_str(), r.wal_unavailable.c_str());
}

static void test_interlopers() {
    constexpr auto brief = milliseconds(30);
    constexpr auto held = milliseconds(0);
    const auto writer = "BEGIN IMMEDIATE";
    const auto reader = "BEGIN; SELECT count(*) FROM packets";
    const auto exclusive = "PRAGMA locking_mode=EXCLUSIVE; BEGIN; SELECT count(*) FROM packets";

    // The WAL write lock taken between the switch and the write probe
    interloper_case("il_writer.kismet", "BEGIN", writer, brief, true, journal_mode::wal);
    interloper_case("il_writer_held.kismet", "BEGIN", writer, held, true, journal_mode::wal);

    // An exclusive lock taken at the read that opens the WAL
    interloper_case("il_excl.kismet", "schema_version", exclusive, brief, true, journal_mode::wal);
    interloper_case("il_excl_held.kismet", "schema_version", exclusive, held, true, journal_mode::wal);

    // A reader in WAL is no obstacle
    interloper_case("il_wal_reader.kismet", "schema_version", reader, held, false, journal_mode::wal);

    // A reader already in the file blocks the switch to WAL; held past the wait, the log
    // stays out of WAL and uses persist
    interloper_case("il_reader.kismet", nullptr, reader, brief, true, journal_mode::wal);
    interloper_case("il_reader_held.kismet", nullptr, reader, held, true, journal_mode::persist);
}

// Another process holds the log until let_go(); posix locks are per process, so a second
// connection in this one can't take some of them.  sql runs on its own connection; nullptr
// takes a read lock on the -shm's WAL write lock byte instead, as a program recovering the
// WAL index holds it.
struct other_process {
    pid_t pid = -1;
    int release = -1;

    static constexpr off_t wal_write_lock_offset = 120;

    bool take(const std::string& p, const char *sql) {
        int ready[2], rel[2];
        if (pipe(ready) != 0)
            return false;
        if (pipe(rel) != 0) {
            close(ready[0]);
            close(ready[1]);
            return false;
        }

        pid = fork();
        if (pid == 0) {
            close(ready[0]);
            close(rel[1]);
            bool ok;
            sqlite3 *h = nullptr;
            int fd = -1;

            if (sql != nullptr) {
                ok = sqlite3_open_v2(p.c_str(), &h, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK &&
                    sqlite3_exec(h, sql, nullptr, nullptr, nullptr) == SQLITE_OK;
            } else {
                fd = open((p + "-shm").c_str(), O_RDWR | O_CREAT, 0644);
                struct flock fl{};
                fl.l_type = F_RDLCK;
                fl.l_whence = SEEK_SET;
                fl.l_start = wal_write_lock_offset;
                fl.l_len = 1;
                ok = fd >= 0 && fcntl(fd, F_SETLK, &fl) == 0;
            }

            const char c = ok ? 'y' : 'n';
            char r;
            if (write(ready[1], &c, 1) != 1 || read(rel[0], &r, 1) < 0)
                _exit(2);
            if (h != nullptr) {
                sqlite3_exec(h, "ROLLBACK", nullptr, nullptr, nullptr);
                sqlite3_close_v2(h);
            }
            if (fd >= 0)
                close(fd);
            _exit(0);
        }

        close(ready[1]);
        close(rel[0]);
        release = rel[1];

        char c = 'n';
        const bool ok = pid > 0 && read(ready[0], &c, 1) == 1 && c == 'y';
        close(ready[0]);
        return ok;
    }

    // Returns once the other process is gone, and its locks with it
    void let_go() {
        if (release >= 0)
            close(release);
        release = -1;
        if (pid > 0) {
            int st = 0;
            CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
        }
        pid = -1;
    }
};

// A new log with a -shm another program holds: sqlite's index recovery waited seconds on it,
// outside any busy wait, then failed.  The log isn't tried as WAL, and leaves the -shm.
static void test_other_process_shm() {
    const auto failed_before = failures;
    auto p = fresh("xp_shm.kismet");
    const auto shm = p + "-shm";
    {
        auto h0 = open_rw(p);
        exec_ok(h0, "CREATE TABLE packets (n INT, packet BLOB)");
        sqlite3_close_v2(h0);
    }

    other_process o;
    CHECK(o.take(p, nullptr));

    auto h = open_rw(p);
    std::string err;
    const auto t0 = steady_clock::now();
    auto r = apply_mode(h, journal_mode::wal, log_file::created, err);
    const auto waited = steady_clock::now() - t0;

    CHECK(r.mode == journal_mode::persist);
    CHECK(pragma(h, "PRAGMA journal_mode") == "persist");
    CHECK(waited < mode_busy_budget);
    CHECK(err.empty());
    CHECK(r.wal_rc == SQLITE_PROTOCOL);
    CHECK(std::string{fallback_cause(r.wal_rc)} == "a -shm file from another program is next to it");
    CHECK(r.wal_unavailable.find(shm) != std::string::npos);

    // Logs while the other program still holds its -shm
    inserted = 0;
    CHECK(begin(h, err) == SQLITE_OK);
    insert(h, 20);
    CHECK(tick(h).state == commit_state::committed);
    CHECK(count_rows(p) == 20);

    o.let_go();

    insert(h, 20);
    finish_result fin;
    CHECK(close_log(h, &fin));
    CHECK(fin.single_file && !fin.wal_left);
    CHECK(count_rows(p) == 40);
    CHECK(!exists(p + "-wal") && !exists(p + "-journal"));
    CHECK(exists(shm));
    unlink(shm.c_str());

    if (failures != failed_before)
        fprintf(stderr, "  in the other process -shm case: mode %s, waited %lld ms, rc %d, err '%s', unavailable '%s'\n",
                mode_name(r.mode),
                static_cast<long long>(std::chrono::duration_cast<milliseconds>(waited).count()),
                r.wal_rc, err.c_str(), r.wal_unavailable.c_str());
}

// A log in WAL that another process holds in exclusive locking mode: the WAL switch, the
// persist switch and reading the mode back are all busy.  It has a -wal, so it's WAL.
static void test_other_process_exclusive() {
    const auto failed_before = failures;
    auto p = fresh("xp_excl.kismet");
    {
        auto h0 = open_rw(p);
        exec_ok(h0, "CREATE TABLE packets (n INT, packet BLOB)");
        exec_ok(h0, "PRAGMA journal_mode=WAL");
        sqlite3_close_v2(h0);
    }

    other_process o;
    CHECK(o.take(p, "PRAGMA locking_mode=EXCLUSIVE; BEGIN; SELECT count(*) FROM packets"));
    CHECK(exists(p + "-wal"));

    auto h = open_rw(p);
    std::string err;
    const auto t0 = steady_clock::now();
    auto r = apply_mode(h, journal_mode::wal, log_file::existing, err);
    const auto waited = steady_clock::now() - t0;

    o.let_go();

    CHECK(r.mode == journal_mode::wal);
    CHECK(pragma(h, "PRAGMA journal_mode") == "wal");
    CHECK(waited < mode_busy_budget * 4);
    CHECK(r.wal_unavailable.empty() && r.wal_rc == SQLITE_OK);
    CHECK(err.find("couldn't set the persist journal") != std::string::npos);
    CHECK(err.find("taken as WAL") != std::string::npos);

    inserted = 0;
    CHECK(begin(h, err) == SQLITE_OK);
    insert(h, 20);
    CHECK(tick(h).state == commit_state::committed);
    insert(h, 20);
    finish_result fin;
    CHECK(close_log(h, &fin));
    CHECK(fin.single_file && !fin.wal_left);
    CHECK(count_rows(p) == 40);
    CHECK(!exists(p + "-wal") && !exists(p + "-shm") && !exists(p + "-journal"));

    if (failures != failed_before)
        fprintf(stderr, "  in the other process exclusive case: mode %s, waited %lld ms, err '%s', unavailable '%s'\n",
                mode_name(r.mode),
                static_cast<long long>(std::chrono::duration_cast<milliseconds>(waited).count()),
                err.c_str(), r.wal_unavailable.c_str());
}

// The write probe fails on a read-only -shm and the persist switch is refused: the log is
// still WAL, and says so
static int deny_persist_pragma(void *, int action, const char *a1, const char *a2,
        const char *, const char *) {
    if (action == SQLITE_PRAGMA && a1 != nullptr && strcmp(a1, "journal_mode") == 0 &&
            a2 != nullptr && strcasecmp(a2, "persist") == 0)
        return SQLITE_DENY;
    return SQLITE_OK;
}

static void test_persist_refused_reports_wal() {
    auto p = fresh("refused.kismet");
    const auto shm = p + "-shm";
    auto fd = fopen(shm.c_str(), "w");
    CHECK(fd != nullptr);
    if (fd != nullptr)
        fclose(fd);
    CHECK(chmod(shm.c_str(), 0444) == 0);

    if (access(shm.c_str(), W_OK) == 0) {
        printf("  skipping the refused persist case: this user can write a 0444 file\n");
        unlink(shm.c_str());
        return;
    }

    auto h = open_rw(p);
    exec_ok(h, "CREATE TABLE packets (n INT, packet BLOB)");

    // A -shm next to a log that was already there, so WAL is tried
    sqlite3_set_authorizer(h, deny_persist_pragma, nullptr);
    std::string err;
    auto r = apply_mode(h, journal_mode::wal, log_file::existing, err);
    sqlite3_set_authorizer(h, nullptr, nullptr);

    CHECK(pragma(h, "PRAGMA journal_mode") == "wal");
    CHECK(r.mode == journal_mode::wal);
    CHECK(r.wal_unavailable.empty() && r.wal_rc == SQLITE_OK);
    CHECK(err.find("couldn't set the persist journal") != std::string::npos);
    CHECK(err.find("stays in WAL mode, which failed") != std::string::npos);
    if (r.mode != journal_mode::wal)
        fprintf(stderr, "  refused persist: mode %s, err '%s'\n", mode_name(r.mode), err.c_str());

    sqlite3_close_v2(h);
    unlink(shm.c_str());
}

// The -wal file and its size, which the watch falls back on when no checkpoint counted the
// frames; and rolling back a commit that couldn't be saved
static void test_wal_file() {
    auto p = fresh("walfile.kismet");
    CHECK(wal_path(p) == p + "-wal");
    CHECK(!wal_file_size(p).has_value());
    CHECK(!wal_file_size("").has_value());

    inserted = 0;
    auto h = make_log(p, journal_mode::wal);
    insert(h, 500);
    {
        connection_lock lk(h);
        CHECK(commit(h, milliseconds(0)).state == commit_state::committed);
    }
    auto sz = wal_file_size(p);
    CHECK(sz.has_value() && *sz == static_cast<uint64_t>(file_size(p + "-wal")) && *sz > 0);

    // A link in place of the -wal isn't one, as everywhere else the journal looks
    auto q = fresh("walfile-link.kismet");
    CHECK(symlink(wal_path(p).c_str(), wal_path(q).c_str()) == 0);
    CHECK(!wal_file_size(q).has_value());
    unlink(wal_path(q).c_str());

    CHECK(pragma_int(h, "PRAGMA page_size") == std::stoll(pragma(h, "PRAGMA page_size")));
    CHECK(pragma_int(h, "PRAGMA page_size") > 0);
    CHECK(pragma_int(h, "PRAGMA no_such_pragma") == 0);
    CHECK(pragma_int(h, "PRAGMA journal_mode") == 0);

    wal_watch w(256 * 1024);
    const auto t0 = steady_clock::now();
    CHECK(w.held_back(256 * 1024, t0) == wal_watch::verdict::quiet);
    CHECK(w.held_back(256 * 1024 + 1, t0) == wal_watch::verdict::warn);
    CHECK(w.bytes() == 256 * 1024 + 1);
    CHECK(w.held_back(1024 * 1024, t0 + seconds(30)) == wal_watch::verdict::quiet);
    CHECK(w.held_back(1024 * 1024, t0 + seconds(61)) == wal_watch::verdict::warn);
    checkpoint_result ok;
    ok.log_frames = 2;
    ok.checkpointed_frames = 2;
    CHECK(w.update(ok, 4096, t0 + seconds(70)) == wal_watch::verdict::cleared);

    std::string err;
    CHECK(rollback(h, err) == SQLITE_OK && err.empty());
    CHECK(begin(h, err) == SQLITE_OK);
    insert(h, 10);
    CHECK(rollback(h, err) == SQLITE_OK && err.empty());
    CHECK(sqlite3_get_autocommit(h) != 0);
    sqlite3_close_v2(h);
    CHECK(count_rows(p) == 500);
}

// Only the thread inside a busy_wait waits; another thread on the same connection (the
// packet writer) gets busy at once
static void test_busy_scope() {
    if (legacy)
        return;

    auto p = fresh("busy.kismet");
    inserted = 0;
    auto h = make_log(p, journal_mode::persist);
    insert(h, 10);
    CHECK(tick(h).state == commit_state::committed);
    insert(h, 10);
    reader rd(p);

    auto t0 = steady_clock::now();
    auto r = commit(h, milliseconds(200));
    auto waited = steady_clock::now() - t0;
    CHECK(r.state == commit_state::held);
    CHECK(waited >= milliseconds(190) && waited < milliseconds(1500));

    t0 = steady_clock::now();
    r = commit(h, milliseconds(0));
    CHECK(r.state == commit_state::held);
    CHECK(steady_clock::now() - t0 < milliseconds(100));

    steady_clock::duration other{};
    {
        busy_wait outer(milliseconds(1000));
        std::thread th([&]() {
            auto t1 = steady_clock::now();
            char *e = nullptr;
            sqlite3_exec(h, "COMMIT", nullptr, nullptr, &e);
            sqlite3_free(e);
            other = steady_clock::now() - t1;
        });
        th.join();
    }
    CHECK(other < milliseconds(100));

    rd.done();
    CHECK(commit(h, milliseconds(0)).state == commit_state::committed);
    sqlite3_close_v2(h);
}

// WAL checkpoints come every checkpoint_every_commits commits: every commit at the default and
// longer intervals, and at shorter ones the fewest commits that make at least 10 s
static void test_checkpoint_every_commits() {
    CHECK(checkpoint_every_commits(commit_interval_default_s) == 1);
    CHECK(checkpoint_every_commits(0) == 1);
    CHECK(checkpoint_every_commits(1) == 10);
    CHECK(checkpoint_every_commits(2) == 5);
    CHECK(checkpoint_every_commits(3) == 4);
    CHECK(checkpoint_every_commits(4) == 3);
    CHECK(checkpoint_every_commits(9) == 2);
    CHECK(checkpoint_every_commits(10) == 1);
    CHECK(checkpoint_every_commits(60) == 1);
    CHECK(checkpoint_every_commits(0xFFFFFFFF) == 1);

    for (unsigned int s = commit_interval_min_s; s <= commit_interval_max_s; s++) {
        const auto n = checkpoint_every_commits(s);
        CHECK(n >= 1);
        // At most every checkpoint_interval_s, and no later than one commit past it
        CHECK(n == 1 || n * s >= checkpoint_interval_s);
        CHECK((n - 1) * s < checkpoint_interval_s);
    }
}

static void test_helpers() {
    CHECK(parse_mode("wal") == journal_mode::wal);
    CHECK(parse_mode("WAL") == journal_mode::wal);
    CHECK(parse_mode("Persist") == journal_mode::persist);
    CHECK(!parse_mode(""));
    CHECK(!parse_mode("delete"));
    CHECK(!parse_mode("wal "));
    CHECK(!parse_mode(std::string_view("wal\0x", 5)));
    CHECK(std::string{mode_name(journal_mode::wal)} == "wal");
    CHECK(std::string{mode_name(journal_mode::persist)} == "persist");

    const std::string busy_cause = "another program had the new log open";
    const std::string fs_cause = "WAL isn't available on this filesystem";
    CHECK(fallback_cause(SQLITE_BUSY) == busy_cause);
    CHECK(fallback_cause(SQLITE_BUSY_SNAPSHOT) == busy_cause);
    CHECK(fallback_cause(SQLITE_LOCKED) == busy_cause);
    CHECK(fallback_cause(SQLITE_LOCKED_SHAREDCACHE) == busy_cause);
    CHECK(std::string{fallback_cause(SQLITE_READONLY)} == "its -shm file can't be written");
    CHECK(fallback_cause(SQLITE_IOERR_SHMMAP) == fs_cause);
    CHECK(fallback_cause(SQLITE_CANTOPEN) == fs_cause);
    CHECK(fallback_cause(SQLITE_OK) == fs_cause);

    CHECK(classify_commit(SQLITE_OK, false) == commit_state::committed);
    CHECK(classify_commit(SQLITE_BUSY, true) == commit_state::held);
    CHECK(classify_commit(SQLITE_IOERR, false) == commit_state::lost);
    CHECK(classify_commit(SQLITE_FULL, true) == commit_state::held);

    CHECK(wal_bytes(0, 4096) == 0);
    CHECK(wal_bytes(-1, 4096) == 0);
    CHECK(wal_bytes(1, 0) == 0);
    CHECK(wal_bytes(1, 4096) == 32 + 4120);
    CHECK(wal_bytes(1000000, 65536) == 32 + 1000000ULL * 65560);

    repeat_report rr(seconds(60));
    const auto t0 = steady_clock::now();
    CHECK(rr.failed(t0) == 1);
    CHECK(rr.since() == t0);
    CHECK(rr.failed(t0 + seconds(10)) == 0);
    CHECK(rr.failed(t0 + seconds(30)) == 0);
    CHECK(rr.failed(t0 + seconds(61)) == 3);
    CHECK(rr.since() == t0);
    CHECK(rr.succeeded() == 4);
    CHECK(rr.succeeded() == 0);
    CHECK(rr.failed(t0 + seconds(62)) == 1);
    CHECK(rr.since() == t0 + seconds(62));

    // Held failures are saved by the next commit that goes through; a lost one isn't, and the
    // save after it doesn't say so, but the run's messages stay throttled across it
    commit_failures cf(seconds(60));
    CHECK(cf.held(t0) == 1);
    auto sv = cf.saved();
    CHECK(sv.failures == 1 && !sv.lost);
    CHECK(cf.lost(t0) == 1);
    CHECK(cf.held(t0 + seconds(10)) == 0);
    CHECK(cf.lost(t0 + seconds(20)) == 0);
    sv = cf.saved();
    CHECK(sv.failures == 3 && sv.lost);
    sv = cf.saved();
    CHECK(sv.failures == 0 && !sv.lost);
    CHECK(cf.held(t0 + seconds(30)) == 1);
    CHECK(cf.lost(t0 + seconds(40)) == 0);
    cf.reset();
    sv = cf.saved();
    CHECK(sv.failures == 0 && !sv.lost);

    // Not WAL, or a failed checkpoint, says nothing
    wal_watch w(1);
    CHECK(w.update(checkpoint_result{}, 4096, t0) == wal_watch::verdict::quiet);
    checkpoint_result busy;
    busy.rc = SQLITE_BUSY;
    busy.log_frames = 100;
    busy.checkpointed_frames = 0;
    CHECK(w.update(busy, 4096, t0) == wal_watch::verdict::quiet);

    // The catch-up is used when it ran; when a read on the writer's connection locked it,
    // the bulk checkpoint's frame counts, still incomplete
    checkpoint_result ok;
    ok.rc = SQLITE_OK;
    ok.log_frames = 10;
    ok.checkpointed_frames = 10;
    checkpoint_result locked;
    locked.rc = SQLITE_LOCKED;
    CHECK(wal_state(ok, std::nullopt).complete());
    CHECK(wal_state(ok, busy).log_frames == 10);
    auto ws = wal_state(locked, ok);
    CHECK(ws.rc == SQLITE_LOCKED && ws.log_frames == 10 && ws.checkpointed_frames == 10);
    CHECK(!ws.complete());
    CHECK(wal_state(locked, std::nullopt).log_frames == -1);
    CHECK(wal_state(locked, busy).log_frames == -1);
    CHECK(w.update(ws, 4096, t0) == wal_watch::verdict::warn);
    CHECK(w.update(wal_state(locked, std::nullopt), 4096, t0) == wal_watch::verdict::quiet);
    CHECK(w.update(ok, 4096, t0) == wal_watch::verdict::cleared);

    // No WAL on a database sqlite can't give one
    sqlite3 *m = nullptr;
    CHECK(sqlite3_open(":memory:", &m) == SQLITE_OK);
    std::string err;
    auto mr = apply_mode(m, journal_mode::wal, log_file::created, err);
    CHECK(mr.mode == journal_mode::persist);
    CHECK(mr.wal_unavailable == "sqlite kept the memory journal");
    CHECK(!err.empty());
    sqlite3_close(m);

    // A checkpointer is only for an existing WAL log
    err.clear();
    CHECK(open_checkpointer(dir + "/missing.kismet", err) == nullptr && !err.empty());
    auto p = fresh("notwal.kismet");
    auto h = make_log(p, journal_mode::persist);
    err.clear();
    CHECK(open_checkpointer(p, err) == nullptr && !err.empty());
    CHECK(close_log(h));
    CHECK(!exists(p + "-journal"));
}

// A new log is made exclusively; whatever is at its name already, a dangling link included,
// is reported and left alone
static void test_create_log_file() {
    auto p = fresh("create.kismet");
    std::string err;
    file_id made;

    CHECK(create_log_file(p, made, err) == create_result::created);
    CHECK(file_size(p) == 0);
    struct stat st;
    CHECK(lstat(p.c_str(), &st) == 0 && st.st_ino == made.ino && st.st_dev == made.dev);
    CHECK(made_file_state(p, made) == made_file::unwritten);

    const auto first = made;
    CHECK(create_log_file(p, made, err) == create_result::exists);
    CHECK(!err.empty());
    CHECK(made.ino == first.ino && made.dev == first.dev);

    // A link to a file that isn't there yet; the target isn't made
    auto l = fresh("create_link.kismet");
    auto target = fresh("create_target.kismet");
    CHECK(symlink(target.c_str(), l.c_str()) == 0);
    err.clear();
    CHECK(create_log_file(l, made, err) == create_result::exists);
    CHECK(!exists(target));
    unlink(l.c_str());

    err.clear();
    CHECK(create_log_file(dir + "/no_such_dir/create.kismet", made, err) == create_result::failed);
    CHECK(!err.empty());
}

static void write_file(const std::string& p, const std::string& content) {
    auto f = fopen(p.c_str(), "w");
    CHECK(f != nullptr);
    if (f == nullptr)
        return;
    if (!content.empty())
        CHECK(fwrite(content.data(), 1, content.size(), f) == content.size());
    fclose(f);
}

// Side files next to a new log: none may be there before its journal is set up; after,
// only sqlite's own, with an empty -wal
static void test_foreign_side_files() {
    auto p = fresh("side.kismet");
    CHECK(foreign_side_files(p, side_files::none).empty());
    CHECK(foreign_side_files(p, side_files::own).empty());

    // With no log file, nothing next to it is sqlite's own
    write_file(p + "-shm", "");
    CHECK(foreign_side_files(p, side_files::own) == "'" + p + "-shm'");
    unlink((p + "-shm").c_str());

    std::string err;
    file_id made;
    CHECK(create_log_file(p, made, err) == create_result::created);

    for (auto suffix : {"-journal", "-wal", "-shm"}) {
        const auto s = p + suffix;

        write_file(s, "");
        CHECK(foreign_side_files(p, side_files::none) == "'" + s + "'");
        CHECK(foreign_side_files(p, side_files::own).empty());
        unlink(s.c_str());

        // A link, even one to nothing, is never sqlite's own
        CHECK(symlink((dir + "/side_nowhere").c_str(), s.c_str()) == 0);
        CHECK(foreign_side_files(p, side_files::none) == "'" + s + "'");
        CHECK(foreign_side_files(p, side_files::own) == "'" + s + "'");
        unlink(s.c_str());
    }

    // A -wal with anything in it, before Kismet has written to the log
    write_file(p + "-wal", "x");
    write_file(p + "-shm", "");
    CHECK(foreign_side_files(p, side_files::own) == "'" + p + "-wal'");
    CHECK(foreign_side_files(p, side_files::none) == "'" + p + "-wal', '" + p + "-shm'");
    unlink((p + "-wal").c_str());
    unlink((p + "-shm").c_str());
    CHECK(foreign_side_files(p, side_files::none).empty());
}

// Ownership is the log file's, not this process's: root logging to a vfat mount or over NFS
// with root_squash gets side files owned by another user, as its log is
static void test_own_side_file() {
    struct stat log{}, side{};
    log.st_mode = S_IFREG | 0644;
    log.st_uid = 1000;
    side.st_mode = S_IFREG | 0644;
    side.st_uid = 1000;
    side.st_size = 0;

    CHECK(own_side_file(side, log, false));
    CHECK(own_side_file(side, log, true));

    side.st_size = 32;
    CHECK(own_side_file(side, log, false));
    CHECK(!own_side_file(side, log, true));
    side.st_size = 0;

    side.st_uid = 1001;
    CHECK(!own_side_file(side, log, false));
    log.st_uid = 1001;
    CHECK(own_side_file(side, log, false));

    side.st_mode = S_IFLNK | 0777;
    CHECK(!own_side_file(side, log, false));
    side.st_mode = S_IFDIR | 0755;
    CHECK(!own_side_file(side, log, false));
    side.st_mode = S_IFREG | 0644;

    log.st_mode = S_IFLNK | 0777;
    CHECK(!own_side_file(side, log, false));
}

// A group this process is in that isn't its own, or -1
static gid_t other_group() {
    gid_t groups[256];
    const auto n = getgroups(256, groups);
    for (int i = 0; i < n; i++)
        if (groups[i] != getegid())
            return groups[i];
    return static_cast<gid_t>(-1);
}

static void test_dir_exposure() {
    const auto d = dir + "/exposure";
    CHECK(mkdir(d.c_str(), 0700) == 0);
    const auto p = d + "/x.kismet";

    auto none = [&p]() {
        const auto e = dir_exposure(p);
        return e.risk == dir_risk::none && e.why.empty();
    };

    CHECK(chmod(d.c_str(), 0700) == 0);
    CHECK(none());

    CHECK(chmod(d.c_str(), 0755) == 0);
    CHECK(none());

    CHECK(chmod(d.c_str(), 0702) == 0);
    auto e = dir_exposure(p);
    CHECK(e.risk == dir_risk::writable);
    CHECK(e.why == "'" + d + "' can be written by every user");

    CHECK(chmod(d.c_str(), 01777) == 0);
    e = dir_exposure(p);
    CHECK(e.risk == dir_risk::writable);
    CHECK(e.why.find("every user") != std::string::npos);

    // Group-writable by this user's own group (user private groups)
    CHECK(chmod(d.c_str(), 0770) == 0);
    CHECK(none());

    const auto g = other_group();
    if (g != static_cast<gid_t>(-1) && chown(d.c_str(), static_cast<uid_t>(-1), g) == 0) {
        e = dir_exposure(p);
        CHECK(e.risk == dir_risk::writable);
        CHECK(e.why == "'" + d + "' can be written by group id " + std::to_string(g));
        CHECK(chmod(d.c_str(), 0750) == 0);
        CHECK(none());
    } else {
        printf("  skipping the other group case: this user is in no other group\n");
    }

    // A directory that isn't there is the open's to report; no directory is the current one
    e = dir_exposure(d + "/missing/x.kismet");
    CHECK(e.risk == dir_risk::none && e.why.empty());
    (void) dir_exposure("x.kismet");

    CHECK(chmod(d.c_str(), 0700) == 0);
    rmdir(d.c_str());
}

// Only other users who can write to the directory are an error; a directory owned by another
// user, as with sudo from a home directory, is only noted
static void test_classify_log_dir() {
    constexpr uid_t user = 1000, other_user = 1001;
    constexpr gid_t user_group = 1000;

    auto dir_st = [](uid_t uid, gid_t gid, mode_t mode) {
        struct stat st{};
        st.st_mode = S_IFDIR | mode;
        st.st_uid = uid;
        st.st_gid = gid;
        return st;
    };

    CHECK(classify_log_dir(dir_st(user, user_group, 0755), 0, 0) == dir_risk::other_owner);
    CHECK(classify_log_dir(dir_st(user, user_group, 0700), 0, 0) == dir_risk::other_owner);
    CHECK(classify_log_dir(dir_st(other_user, user_group, 0775), user, user_group) == dir_risk::other_owner);

    CHECK(classify_log_dir(dir_st(user, user_group, 0755), user, user_group) == dir_risk::none);
    CHECK(classify_log_dir(dir_st(user, user_group, 0775), user, user_group) == dir_risk::none);
    CHECK(classify_log_dir(dir_st(0, 0, 0755), user, user_group) == dir_risk::none);
    CHECK(classify_log_dir(dir_st(0, 0, 0755), 0, 0) == dir_risk::none);

    // Writable by others wins over the owner
    CHECK(classify_log_dir(dir_st(user, user_group, 0777), 0, 0) == dir_risk::writable);
    CHECK(classify_log_dir(dir_st(user, user_group, 01777), user, user_group) == dir_risk::writable);
    CHECK(classify_log_dir(dir_st(user, user_group, 0775), 0, 0) == dir_risk::writable);
    CHECK(classify_log_dir(dir_st(0, 0, 0757), user, user_group) == dir_risk::writable);
}

// A new log's path swapped for another file, after its setup or for a moment as sqlite opened
// it: the side file checks pass either way, and the file Kismet made doesn't
static void test_swapped_log() {
    std::string err;
    file_id made;

    auto p = fresh("swap_own.kismet");
    CHECK(create_log_file(p, made, err) == create_result::created);
    auto h = open_rw(p);
    exec_ok(h, "CREATE TABLE KISMET (db_version INT)");
    CHECK(made_file_state(p, made) == made_file::written);
    CHECK(apply_mode(h, journal_mode::wal, log_file::created, err).mode == journal_mode::wal);
    CHECK(made_file_state(p, made) == made_file::written);
    sqlite3_close_v2(h);

    // Replaced after its tables were made
    p = fresh("swap_after.kismet");
    const auto moved = fresh("swap_after_moved.kismet");
    CHECK(create_log_file(p, made, err) == create_result::created);
    h = open_rw(p);
    exec_ok(h, "CREATE TABLE KISMET (db_version INT)");
    CHECK(rename(p.c_str(), moved.c_str()) == 0);
    auto other = open_rw(p);
    exec_ok(other, "CREATE TABLE planted (x TEXT)");
    sqlite3_close_v2(other);
    CHECK(foreign_side_files(p, side_files::none).empty());
    CHECK(foreign_side_files(p, side_files::own).empty());
    CHECK(made_file_state(p, made) == made_file::replaced);
    sqlite3_close_v2(h);

    // Swapped before sqlite opened the path, and left there: sqlite's own check for a moved
    // database file has nothing to see, as the file it has open is the one at the path
    p = fresh("swap_before.kismet");
    const auto made_moved = fresh("swap_before_moved.kismet");
    CHECK(create_log_file(p, made, err) == create_result::created);
    CHECK(rename(p.c_str(), made_moved.c_str()) == 0);
    write_file(p, "");
    h = open_rw(p);
    exec_ok(h, "CREATE TABLE KISMET (db_version INT)");
    exec_ok(h, "INSERT INTO KISMET VALUES (1)");
    CHECK(foreign_side_files(p, side_files::none).empty());
    CHECK(foreign_side_files(p, side_files::own).empty());
    CHECK(made_file_state(p, made) == made_file::replaced);
    sqlite3_close_v2(h);

    // Swapped as sqlite opened the path, and put back: sqlite writes to the other file
    p = fresh("swap_open.kismet");
    const auto mine = fresh("swap_open_mine.kismet");
    const auto theirs = fresh("swap_open_theirs.kismet");
    CHECK(create_log_file(p, made, err) == create_result::created);
    CHECK(rename(p.c_str(), mine.c_str()) == 0);
    write_file(p, "");
    h = open_rw(p);
    CHECK(rename(p.c_str(), theirs.c_str()) == 0);
    CHECK(rename(mine.c_str(), p.c_str()) == 0);
    exec_ok(h, "CREATE TABLE KISMET (db_version INT)");
    CHECK(file_size(theirs) > 0);
    CHECK(foreign_side_files(p, side_files::none).empty());
    CHECK(foreign_side_files(p, side_files::own).empty());
    CHECK(made_file_state(p, made) == made_file::unwritten);
    sqlite3_close_v2(h);

    // A link to the file Kismet made, and nothing at all
    const auto l = fresh("swap_link.kismet");
    CHECK(symlink(p.c_str(), l.c_str()) == 0);
    CHECK(made_file_state(l, made) == made_file::replaced);
    unlink(l.c_str());
    unlink(p.c_str());
    CHECK(made_file_state(p, made) == made_file::replaced);

    struct stat st{};
    st.st_mode = S_IFREG | 0644;
    st.st_dev = made.dev;
    st.st_ino = made.ino;
    st.st_size = 4096;
    CHECK(made_file_state(st, made) == made_file::written);
    st.st_dev = made.dev + 1;
    CHECK(made_file_state(st, made) == made_file::replaced);
    st.st_dev = made.dev;
    st.st_mode = S_IFDIR | 0755;
    CHECK(made_file_state(st, made) == made_file::replaced);
}

static std::string read_file(const std::string& p) {
    std::string bytes;
    if (auto f = fopen(p.c_str(), "rb"); f != nullptr) {
        char buf[4096];
        size_t n;
        while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
            bytes.append(buf, n);
        fclose(f);
    }
    return bytes;
}

// Rename the log and put another database, with a table of its own, at its path.  It's made
// elsewhere and renamed in: sqlite opening an empty database deletes the -wal next to it.
static void plant_over(const std::string& p, const std::string& moved) {
    const auto made = p + ".theirs";
    unlink(made.c_str());
    auto other = open_rw(made);
    exec_ok(other, "CREATE TABLE planted (x TEXT)");
    exec_ok(other, "INSERT INTO planted VALUES ('planted')");
    sqlite3_close_v2(other);

    CHECK(rename(p.c_str(), moved.c_str()) == 0);
    CHECK(rename(made.c_str(), p.c_str()) == 0);
}

static std::string integrity(const std::string& p) {
    sqlite3 *h = nullptr;
    std::string r = "(can't open)";
    if (sqlite3_open_v2(p.c_str(), &h, SQLITE_OPEN_READONLY, nullptr) == SQLITE_OK)
        r = pragma(h, "PRAGMA integrity_check");
    sqlite3_close_v2(h);
    return r;
}

// A running log's path checked again: a log moved and another file put at its path, a link
// or nothing there is moved for good; a finished or ephemeral log is never checked
static void test_log_file_watch() {
    std::string err;
    file_id made;

    auto p = fresh("watch.kismet");
    CHECK(create_log_file(p, made, err) == create_result::created);
    auto h = open_rw(p);
    exec_ok(h, "CREATE TABLE KISMET (db_version INT)");
    CHECK(apply_mode(h, journal_mode::wal, log_file::created, err).mode == journal_mode::wal);

    log_file_watch w{p, made, true};
    CHECK(!w.check(false) && !w.check(true) && !w.moved());
    CHECK(w.moved_since() == 0);
    CHECK(log_path_state(p, made) == path_state::ours);

    const auto moved = fresh("watch_moved.kismet");
    plant_over(p, moved);
    CHECK(log_path_state(p, made) == path_state::moved);
    const auto before = static_cast<uint64_t>(time(nullptr));
    CHECK(w.check(false) && w.moved());
    const auto since = w.moved_since();
    CHECK(since >= before && since <= static_cast<uint64_t>(time(nullptr)));
    CHECK(w.claim_report());
    CHECK(!w.claim_report());

    // Put back: still moved, as it could be swapped again at any time, and since the first time
    CHECK(rename(moved.c_str(), p.c_str()) == 0);
    CHECK(log_path_state(p, made) == path_state::ours);
    std::this_thread::sleep_for(milliseconds(1100));
    CHECK(w.check(false) && w.moved());
    CHECK(w.moved_since() == since);

    log_file_watch gone{dir + "/watch_none.kismet", made, true};
    CHECK(gone.check(false));
    CHECK(gone.moved_since() != 0);

    const auto l = fresh("watch_link.kismet");
    CHECK(symlink(p.c_str(), l.c_str()) == 0);
    log_file_watch linked{l, made, true};
    CHECK(linked.check(false));
    unlink(l.c_str());

    // Unlinked on purpose
    log_file_watch ephemeral{dir + "/watch_none.kismet", made, false};
    CHECK(!ephemeral.check(true) && !ephemeral.moved());
    CHECK(ephemeral.moved_since() == 0);

    // An archiver moving a finished log hasn't moved a running one
    log_file_watch fin{p, made, true};
    CHECK(!fin.check(false));
    fin.finished();
    CHECK(rename(p.c_str(), moved.c_str()) == 0);
    CHECK(!fin.check(true) && !fin.moved());
    CHECK(fin.moved_since() == 0);
    CHECK(rename(moved.c_str(), p.c_str()) == 0);
    sqlite3_close_v2(h);

    struct stat st{};
    st.st_mode = S_IFREG | 0644;
    st.st_dev = made.dev;
    st.st_ino = made.ino;
    st.st_size = 4096;
    CHECK(log_path_state(0, st, made) == path_state::ours);
    CHECK(log_path_state(ENOENT, st, made) == path_state::moved);
    CHECK(log_path_state(ENOTDIR, st, made) == path_state::moved);
    CHECK(log_path_state(EACCES, st, made) == path_state::unknown);
    CHECK(log_path_state(EIO, st, made) == path_state::unknown);
    st.st_ino = made.ino + 1;
    CHECK(log_path_state(0, st, made) == path_state::moved);

    // A path that can't be checked counts as moved only when asked (root can always look)
    if (geteuid() == 0)
        return;

    const auto sub = dir + "/watch_closed";
    CHECK(mkdir(sub.c_str(), 0700) == 0);
    const auto inner = sub + "/inner.kismet";
    file_id inner_made;
    CHECK(create_log_file(inner, inner_made, err) == create_result::created);
    CHECK(chmod(sub.c_str(), 0600) == 0);
    CHECK(log_path_state(inner, inner_made) == path_state::unknown);
    log_file_watch closed{inner, inner_made, true};
    CHECK(!closed.check(false) && !closed.moved());
    CHECK(closed.moved_since() == 0);
    CHECK(closed.check(true) && closed.moved());
    CHECK(closed.moved_since() != 0);
    CHECK(chmod(sub.c_str(), 0700) == 0);
    unlink(inner.c_str());
    rmdir(sub.c_str());
}

// Finishing a log that was moved while in WAL: its frames still go into Kismet's file through
// sqlite's open files, nothing at the path is looked at, and the file at the path is untouched
static void test_finish_moved() {
    if (legacy)
        return;

    for (const bool deny_mode : {false, true}) {
        auto p = fresh(deny_mode ? "fmoved_deny.kismet" : "fmoved.kismet");
        const auto moved = fresh(deny_mode ? "fmoved_deny_moved.kismet" : "fmoved_moved.kismet");
        inserted = 0;
        auto h = make_log(p, journal_mode::wal);
        insert(h, 50);
        {
            connection_lock lk(h);
            CHECK(commit(h, milliseconds(0)).state == commit_state::committed);
        }
        CHECK(file_size(p + "-wal") > 0);

        plant_over(p, moved);
        const auto planted = read_file(p);

        // With the mode unknown, a -wal at the path would count as part of the log
        if (deny_mode)
            sqlite3_set_authorizer(h, deny_journal_pragma, nullptr);

        auto f = finish(h, milliseconds(100), log_path::moved);
        CHECK(!f.wal_left);

        sqlite3_set_authorizer(h, nullptr, nullptr);
        sqlite3_close_v2(h);

        CHECK(read_file(p) == planted);
        CHECK(!exists(moved + "-wal"));

        if (!deny_mode) {
            CHECK(f.err.empty());
            // Kismet's own -wal, left at the path, is emptied through sqlite's open file
            // and not removed
            CHECK(exists(p + "-wal") && file_size(p + "-wal") == 0);
            CHECK(count_rows(moved) == 50);
            CHECK(integrity(moved) == "ok");
            continue;
        }

        // Nothing was checkpointed, and the frames stay in the -wal at the path: the error
        // says so, as Kismet can't tell what that file is now
        CHECK(!f.err.empty());
        CHECK(file_size(p + "-wal") > 0);
    }

    // The whole set moved, and another program's live WAL database at the path: its -wal and
    // -shm aren't removed or changed by the finish or the close
    auto p = fresh("fmoved_set.kismet");
    const auto moved = fresh("fmoved_set_moved.kismet");
    inserted = 0;
    auto h = make_log(p, journal_mode::wal);
    insert(h, 50);
    {
        connection_lock lk(h);
        CHECK(commit(h, milliseconds(0)).state == commit_state::committed);
    }
    for (auto s : {"", "-wal", "-shm"})
        CHECK(rename((p + s).c_str(), (moved + s).c_str()) == 0);

    auto other = open_rw(p);
    exec_ok(other, "PRAGMA journal_mode=WAL");
    exec_ok(other, "PRAGMA wal_autocheckpoint=0");
    exec_ok(other, "CREATE TABLE theirs (x INT)");
    exec_ok(other, "INSERT INTO theirs VALUES (1), (2), (3)");
    const auto their_wal = read_file(p + "-wal");
    const auto their_shm = read_file(p + "-shm");
    CHECK(!their_wal.empty() && !their_shm.empty());

    auto f = finish(h, milliseconds(100), log_path::moved);
    CHECK(f.err.empty() && !f.wal_left);
    CHECK(read_file(p + "-wal") == their_wal && read_file(p + "-shm") == their_shm);

    sqlite3_close_v2(h);
    CHECK(read_file(p + "-wal") == their_wal && read_file(p + "-shm") == their_shm);
    CHECK(pragma(other, "SELECT count(*) FROM theirs") == "3");
    sqlite3_close_v2(other);

    CHECK(count_rows(moved) == 50);
    CHECK(integrity(moved) == "ok");
}

// The second connection of a new log, made before its journal: Kismet's own file passes,
// and checkpoints the log once it's in WAL; another file put at the path as it opened is
// caught; and closing one that has another file, after it read the log's WAL, copies nothing
static void test_second_connection() {
    if (legacy)
        return;

    std::string err;
    file_id made;

    auto p = fresh("second.kismet");
    CHECK(create_log_file(p, made, err) == create_result::created);
    auto h = open_rw(p);
    exec_ok(h, "CREATE TABLE packets (n INT, packet BLOB)");
    auto s = open_second(p, err);
    CHECK(s != nullptr);
    CHECK(same_file(h, s.get(), milliseconds(100), err) == same_file_result::same);
    CHECK(sqlite3_get_autocommit(h) && sqlite3_get_autocommit(s.get()));
    CHECK(apply_mode(h, journal_mode::wal, log_file::created, err).mode == journal_mode::wal);
    CHECK(second_sees_wal(s.get(), err));
    inserted = 0;
    CHECK(begin(h, err) == SQLITE_OK);
    insert(h, 20);
    {
        connection_lock lk(h);
        CHECK(commit(h, milliseconds(0)).state == commit_state::committed);
    }
    CHECK(checkpoint(s.get(), SQLITE_CHECKPOINT_PASSIVE, milliseconds(0)).complete());
    s.reset();
    CHECK(close_log(h));
    CHECK(count_rows(p) == 20);

    // Swapped as the second connection opened, and put back
    p = fresh("second_swap.kismet");
    const auto mine = fresh("second_swap_mine.kismet");
    const auto theirs = fresh("second_swap_theirs.kismet");
    CHECK(create_log_file(p, made, err) == create_result::created);
    h = open_rw(p);
    exec_ok(h, "CREATE TABLE KISMET (db_version INT)");
    plant_over(p, mine);
    s = open_second(p, err);
    CHECK(s != nullptr);
    CHECK(rename(p.c_str(), theirs.c_str()) == 0);
    CHECK(rename(mine.c_str(), p.c_str()) == 0);
    CHECK(log_path_state(p, made) == path_state::ours);
    err.clear();
    CHECK(same_file(h, s.get(), milliseconds(100), err) == same_file_result::other && !err.empty());
    CHECK(sqlite3_get_autocommit(h) && sqlite3_get_autocommit(s.get()));
    s.reset();
    sqlite3_close_v2(h);

    // Not a database at all: not proven the same, so not used
    p = fresh("second_junk.kismet");
    CHECK(create_log_file(p, made, err) == create_result::created);
    h = open_rw(p);
    exec_ok(h, "CREATE TABLE KISMET (db_version INT)");
    const auto junk_mine = fresh("second_junk_mine.kismet");
    CHECK(rename(p.c_str(), junk_mine.c_str()) == 0);
    write_file(p, std::string(4096, 'j'));
    s = open_second(p, err);
    err.clear();
    CHECK(s == nullptr ||
            (same_file(h, s.get(), milliseconds(100), err) == same_file_result::unchecked && !err.empty()));
    CHECK(sqlite3_get_autocommit(h));
    s.reset();
    sqlite3_close_v2(h);

    // The log locked by another program past the budget: unchecked
    p = fresh("second_locked.kismet");
    CHECK(create_log_file(p, made, err) == create_result::created);
    h = open_rw(p);
    exec_ok(h, "CREATE TABLE KISMET (db_version INT)");
    s = open_second(p, err);
    CHECK(s != nullptr);
    {
        sqlite3 *locker = nullptr;
        CHECK(sqlite3_open_v2(p.c_str(), &locker, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK);
        exec_ok(locker, "BEGIN IMMEDIATE");
        err.clear();
        CHECK(same_file(h, s.get(), milliseconds(20), err) == same_file_result::unchecked && !err.empty());
        CHECK(sqlite3_get_autocommit(h) && sqlite3_get_autocommit(s.get()));
        exec_ok(locker, "ROLLBACK");
        sqlite3_close_v2(locker);
    }
    s.reset();
    sqlite3_close_v2(h);

    // A WAL log with frames not yet in its file, moved, with another database at its path:
    // a second connection there reads the log's -wal, and closing it mustn't copy the frames
    // into that database
    p = fresh("second_late.kismet");
    const auto late_moved = fresh("second_late_moved.kismet");
    inserted = 0;
    h = make_log(p, journal_mode::wal);
    insert(h, 40);
    {
        connection_lock lk(h);
        CHECK(commit(h, milliseconds(0)).state == commit_state::committed);
    }
    const auto wal_before = file_size(p + "-wal");
    CHECK(wal_before > 0);
    plant_over(p, late_moved);
    const auto planted = read_file(p);

    s = open_second(p, err);
    CHECK(s != nullptr);
    if (s != nullptr) {
        std::string m;
        second_sees_wal(s.get(), m);
    }
    s.reset();
    CHECK(read_file(p) == planted);
    CHECK(file_size(p + "-wal") == wal_before);

    auto f = finish(h, milliseconds(100), log_path::moved);
    CHECK(f.err.empty());
    sqlite3_close_v2(h);
    CHECK(count_rows(late_moved) == 40);
    CHECK(read_file(p) == planted);
}

// The -wal of another database with a committed table in it, as a planted file would be
static std::string donor_wal() {
    auto d = fresh("donor.kismet");
    auto h = open_rw(d);
    exec_ok(h, "PRAGMA journal_mode=WAL");
    exec_ok(h, "PRAGMA wal_autocheckpoint=0");
    exec_ok(h, "CREATE TABLE planted (x TEXT)");
    exec_ok(h, "INSERT INTO planted VALUES ('planted')");

    std::string bytes;
    if (auto f = fopen((d + "-wal").c_str(), "rb"); f != nullptr) {
        char buf[4096];
        size_t n;
        while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
            bytes.append(buf, n);
        fclose(f);
    }

    sqlite3_close_v2(h);
    return bytes;
}

static bool has_table(sqlite3 *h, const char *name) {
    sqlite3_stmt *s = nullptr;
    bool found = false;
    if (sqlite3_prepare_v2(h, "SELECT 1 FROM sqlite_master WHERE name = ?", -1, &s, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(s, 1, name, -1, SQLITE_STATIC);
        found = sqlite3_step(s) == SQLITE_ROW;
    }
    sqlite3_finalize(s);
    return found;
}

// A -wal planted next to a new log once its tables are made is replayed into it when its
// journal is set up; the checks before and after that setup see it, and pass Kismet's own
static void test_planted_wal() {
    const auto wal = donor_wal();
    CHECK(wal.size() > 32);

    auto p = fresh("planted.kismet");
    std::string err;
    file_id made;
    CHECK(create_log_file(p, made, err) == create_result::created);
    auto h = open_rw(p);
    exec_ok(h, "CREATE TABLE KISMET (db_version INT)");
    CHECK(foreign_side_files(p, side_files::none).empty());

    write_file(p + "-wal", wal);
    CHECK(foreign_side_files(p, side_files::none) == "'" + p + "-wal'");

    // The log becomes the other database
    apply_mode(h, journal_mode::wal, log_file::created, err);
    CHECK(has_table(h, "planted"));
    CHECK(foreign_side_files(p, side_files::own).find(p + "-wal") != std::string::npos);
    sqlite3_close_v2(h);

    p = fresh("own_wal.kismet");
    CHECK(create_log_file(p, made, err) == create_result::created);
    h = open_rw(p);
    exec_ok(h, "CREATE TABLE KISMET (db_version INT)");
    CHECK(foreign_side_files(p, side_files::none).empty());
    err.clear();
    CHECK(apply_mode(h, journal_mode::wal, log_file::created, err).mode == journal_mode::wal);
    CHECK(file_size(p + "-wal") == 0);
    CHECK(foreign_side_files(p, side_files::own).empty());
    CHECK(begin(h, err) == SQLITE_OK);
    CHECK(foreign_side_files(p, side_files::own).empty());
    sqlite3_close_v2(h);

    p = fresh("own_persist.kismet");
    CHECK(create_log_file(p, made, err) == create_result::created);
    h = open_rw(p);
    exec_ok(h, "CREATE TABLE KISMET (db_version INT)");
    CHECK(apply_mode(h, journal_mode::persist, log_file::created, err).mode == journal_mode::persist);
    CHECK(foreign_side_files(p, side_files::own).empty());
    sqlite3_close_v2(h);
}

// A new log with another program's -shm, where that program has put the log in WAL and holds
// it exclusively: the persist switch and reading the mode back are busy, and the -wal is that
// program's, so the log isn't taken as WAL
static void test_other_process_wal_foreign_shm() {
    const auto failed_before = failures;
    auto p = fresh("xp_foreign.kismet");
    {
        auto h0 = open_rw(p);
        exec_ok(h0, "CREATE TABLE packets (n INT, packet BLOB)");
        exec_ok(h0, "PRAGMA journal_mode=WAL");
        sqlite3_close_v2(h0);
    }
    write_file(p + "-shm", "");

    other_process o;
    CHECK(o.take(p, "PRAGMA locking_mode=EXCLUSIVE; BEGIN; SELECT count(*) FROM packets"));
    CHECK(exists(p + "-wal"));

    auto h = open_rw(p);
    std::string err;
    auto r = apply_mode(h, journal_mode::wal, log_file::created, err);

    o.let_go();

    CHECK(r.mode == journal_mode::persist);
    CHECK(r.wal_rc == SQLITE_PROTOCOL);
    CHECK(err.find("couldn't set the persist journal") != std::string::npos);
    CHECK(err.find("taken as WAL") == std::string::npos);

    sqlite3_close_v2(h);
    unlink((p + "-shm").c_str());

    if (failures != failed_before)
        fprintf(stderr, "  in the other process WAL with a foreign -shm case: mode %s, err '%s'\n",
                mode_name(r.mode), err.c_str());
}

static bool keep_files = false;

// The test's files are flat in dir; a -shm a test made a directory is empty
static void remove_dir() {
    if (keep_files || dir.empty())
        return;

    if (auto d = opendir(dir.c_str()); d != nullptr) {
        while (auto e = readdir(d)) {
            if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
                continue;
            if (unlinkat(dirfd(d), e->d_name, 0) != 0)
                unlinkat(dirfd(d), e->d_name, AT_REMOVEDIR);
        }
        closedir(d);
    }

    rmdir(dir.c_str());
}

int main(int argc, char **argv) {
    legacy = argc > 1 && strcmp(argv[1], "--legacy") == 0;
    keep_files = getenv("KISMETDB_JOURNAL_KEEP") != nullptr;

    const char *tmp = getenv("TMPDIR");
    std::string tmpl = std::string{tmp != nullptr && tmp[0] != '\0' ? tmp : "/tmp"} + "/kismetdb_journal.XXXXXX";
    if (mkdtemp(tmpl.data()) == nullptr) {
        perror("mkdtemp");
        return 1;
    }

    // sqlite names the log by its real path; macOS TMPDIR is under the /var link
    auto real = realpath(tmpl.c_str(), nullptr);
    if (real == nullptr) {
        perror("realpath");
        rmdir(tmpl.c_str());
        return 1;
    }
    dir = real;
    free(real);

    // Forked test processes leave with _exit, so only this one removes the files
    atexit(remove_dir);

    if (!legacy) {
        test_checkpoint_every_commits();
        test_helpers();
        test_wal_fallback();
        test_shm_blocked();
        test_persist_stays_locked();
        test_persist_unlock_unconfirmed();
        test_interlopers();
        test_other_process_shm();
        test_other_process_exclusive();
        test_other_process_wal_foreign_shm();
        test_create_log_file();
        test_foreign_side_files();
        test_own_side_file();
        test_dir_exposure();
        test_classify_log_dir();
        test_swapped_log();
        test_log_file_watch();
        test_finish_moved();
        test_second_connection();
        test_planted_wal();
        test_persist_refused_reports_wal();
        test_wal_file();
        test_busy_scope();
        test_wal_reader();
        test_wal_download();
        test_wal_opened();
        test_step_retry();
        test_step_retry_reading();
        test_step_error();
        test_hold_budget();
        test_vacuum_hazard();
        test_vacuum_if_finished();
        test_rotation_hold();
        test_known_page_size();
        test_leftover_wal();
        test_wal_restart();
        test_finish_held();
        test_finish_retry();
        test_finish_unreadable();
        test_finish_left_files();
        test_remove_unused_wal_files();
        test_persist_retry();
        test_reader_until_exit(journal_mode::persist);
    }
    test_reader_until_exit(journal_mode::wal);

    if (failures != 0) {
        fprintf(stderr, "%d check(s) failed%s, sqlite %s; %s%s\n", failures,
                legacy ? " (legacy statements)" : "", sqlite3_libversion(),
                keep_files ? "files in " : "KISMETDB_JOURNAL_KEEP=1 keeps the files",
                keep_files ? dir.c_str() : "");
        return 1;
    }

    printf("kismetdb journal: all checks passed%s, sqlite %s\n", legacy ? " (legacy statements)" : "",
            sqlite3_libversion());
    return 0;
}
