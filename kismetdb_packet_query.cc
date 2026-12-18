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
#include <cmath>
#include <limits>
#include <utility>
#include <vector>

#include "kismetdb_packet_query.h"
#include "sqlite3_cpp11.h"

namespace kismetdb_packet_query {

namespace {
    constexpr size_t alert_id_max_digits = 10;
    constexpr size_t half_window_max_digits = 10;
    constexpr int64_t max_usec = 999999;

    struct stmt_ref {
        sqlite3_stmt *s = nullptr;

        stmt_ref() = default;
        stmt_ref(const stmt_ref&) = delete;
        stmt_ref& operator=(const stmt_ref&) = delete;

        ~stmt_ref() {
            sqlite3_finalize(s);
        }
    };

    // sqlite3_column_bytes after the pointer, as sqlite requires
    std::string_view column_text(sqlite3_stmt *s, int col) {
        auto p = reinterpret_cast<const char *>(sqlite3_column_text(s, col));
        if (p == nullptr)
            return {};
        return {p, static_cast<size_t>(sqlite3_column_bytes(s, col))};
    }

    std::string_view column_blob(sqlite3_stmt *s, int col) {
        auto p = reinterpret_cast<const char *>(sqlite3_column_blob(s, col));
        if (p == nullptr)
            return {};
        return {p, static_cast<size_t>(sqlite3_column_bytes(s, col))};
    }

    // Columns of window_same_second_sql and window_later_sql
    constexpr int col_ts_sec = 0;
    constexpr int col_ts_usec = 1;
    constexpr int col_datasource = 2;
    constexpr int col_dlt = 3;
    constexpr int col_packet = 4;
    constexpr int col_rowid = 5;
    constexpr int col_sourcemac = 6;
    constexpr int col_destmac = 7;
    constexpr int col_transmac = 8;

    // Batches in a row that a rollback on the connection cut short before they read anything
    constexpr unsigned int max_aborted_batches = 3;

    // The packet columns into row; false for values no packet could have
    bool read_packet(sqlite3_stmt *s, packet_row& row) {
        const auto ts_sec = sqlite3_column_int64(s, col_ts_sec);
        const auto ts_usec = sqlite3_column_int64(s, col_ts_usec);
        const auto dlt = sqlite3_column_int64(s, col_dlt);

        if (ts_sec < 0 || ts_usec < 0 || ts_usec > max_usec || dlt < 0 ||
                dlt > std::numeric_limits<unsigned int>::max())
            return false;

        row.ts_sec = static_cast<uint64_t>(ts_sec);
        row.ts_usec = static_cast<uint64_t>(ts_usec);
        row.datasource = column_text(s, col_datasource);
        row.dlt = static_cast<unsigned int>(dlt);
        row.packet = column_blob(s, col_packet);

        return true;
    }

    // One step, keeping the longest
    int timed_step(sqlite3_stmt *s, scan_result& r) {
        const auto t0 = std::chrono::steady_clock::now();
        const int rc = sqlite3_step(s);
        const auto dt = std::chrono::steady_clock::now() - t0;

        r.longest_step = std::max(r.longest_step,
                std::chrono::duration_cast<std::chrono::nanoseconds>(dt));

        return rc;
    }

    // The last row read, in index order.  ts_sec is kept as sqlite stored it: a REAL time (no
    // Kismet writer stores one) truncated to an integer would be read again or skipped.  Only
    // INTEGER and REAL values fall in a numeric range.
    struct keyset_cursor {
        bool ts_is_real = false;
        int64_t ts_int = 0;
        double ts_real = 0;
        int64_t rowid = std::numeric_limits<int64_t>::max();

        void set(sqlite3_stmt *s) {
            ts_is_real = sqlite3_column_type(s, col_ts_sec) == SQLITE_FLOAT;
            if (ts_is_real)
                ts_real = sqlite3_column_double(s, col_ts_sec);
            else
                ts_int = sqlite3_column_int64(s, col_ts_sec);
            rowid = sqlite3_column_int64(s, col_rowid);
        }

        void bind_ts(sqlite3_stmt *s, int idx) const {
            if (ts_is_real)
                sqlite3_bind_double(s, idx, ts_real);
            else
                sqlite3_bind_int64(s, idx, ts_int);
        }
    };

    struct batch_state {
        uint64_t max_rows = 0;
        uint64_t max_packets = 0;
        uint64_t max_bytes = 0;

        uint64_t rows = 0;
        uint64_t bytes = 0;
        std::vector<packet_row> packets;

        // Checked before each row, so a batch holds at least one packet over max_bytes
        bool full() const {
            return rows >= max_rows || packets.size() >= max_packets || bytes >= max_bytes;
        }
    };

    // Resets the statement however the batch ends, which ends its read
    struct reset_at_exit {
        sqlite3_stmt *s;

        ~reset_at_exit() {
            sqlite3_reset(s);
        }
    };

    // One statement's rows into the batch, the cursor following each row; SQLITE_DONE when it
    // has none left, SQLITE_ROW when the batch is full, else the step's error
    int read_rows(sqlite3_stmt *s, bool all, const alert_macs& macs, batch_state& b,
            keyset_cursor& cur, scan_result& r) {
        while (!b.full()) {
            const int rc = timed_step(s, r);
            if (rc != SQLITE_ROW)
                return rc;

            b.rows++;
            cur.set(s);

            if (!all && !row_matches(macs, column_text(s, col_sourcemac),
                        column_text(s, col_destmac), column_text(s, col_transmac)))
                continue;

            packet_row row;
            if (!read_packet(s, row))
                continue;

            b.bytes += row.packet.size();
            b.packets.push_back(std::move(row));
        }

        return SQLITE_ROW;
    }

    // One batch after the cursor, both statements reset before it returns; SQLITE_DONE when the
    // window has no rows left, SQLITE_ROW when the batch filled, else the step's error
    int read_batch(sqlite3_stmt *same_second, sqlite3_stmt *later, bool all,
            const alert_macs& macs, batch_state& b, keyset_cursor& cur, scan_result& r) {
        const auto t0 = std::chrono::steady_clock::now();
        int rc;

        {
            const reset_at_exit reset_same{same_second};
            const reset_at_exit reset_later{later};

            cur.bind_ts(same_second, 1);
            sqlite3_bind_int64(same_second, 2, cur.rowid);

            rc = read_rows(same_second, all, macs, b, cur, r);

            if (rc == SQLITE_DONE) {
                cur.bind_ts(later, 1);
                rc = read_rows(later, all, macs, b, cur, r);
            }
        }

        const auto dt = std::chrono::steady_clock::now() - t0;
        r.longest_batch = std::max(r.longest_batch,
                std::chrono::duration_cast<std::chrono::nanoseconds>(dt));
        r.batches++;

        return rc;
    }
}

void append_source_filter(kissqlite3::query& query, const std::string& source, bool use_source_index) {
    using namespace kissqlite3;

    // sqlite3_prepare can't plan a seek for a bound LIKE pattern. For literal
    // addresses add an indexable comparison and keep LIKE as the final check.
    if (use_source_index && source.size() <= mac_addr::str_max_len &&
            source.find_first_not_of("0123456789abcdefABCDEF:") == std::string::npos)
        query.append_where(AND, _WHERE("sourcemac COLLATE NOCASE", EQ, source));

    query.append_where(AND, _WHERE("sourcemac", LIKE, source));
}

std::optional<uint64_t> parse_decimal(std::string_view in, size_t max_digits, uint64_t max) {
    // 19 digits always fit in uint64_t
    if (in.empty() || in.size() > max_digits || in.size() > 19)
        return std::nullopt;

    uint64_t v = 0;

    for (auto c : in) {
        if (c < '0' || c > '9')
            return std::nullopt;
        v = v * 10 + static_cast<uint64_t>(c - '0');
    }

    if (v > max)
        return std::nullopt;

    return v;
}

std::optional<uint32_t> parse_alert_id(std::string_view in) {
    auto v = parse_decimal(in, alert_id_max_digits, std::numeric_limits<uint32_t>::max());
    if (!v)
        return std::nullopt;
    return static_cast<uint32_t>(*v);
}

std::optional<source_reason> source_unavailable(bool kismetdb, bool packets, bool time_index) {
    if (!kismetdb)
        return source_reason{"kismetdb_off", "kismetdb log not enabled"};

    if (!packets)
        return source_reason{"packets_off", "kismetdb packet logging is disabled (logging.kismetdb.packets=false)"};

    if (!time_index)
        return source_reason{"index_off",
            "kismetdb packet time index is disabled (logging.kismetdb.packet_time_index=false)"};

    return std::nullopt;
}

std::optional<uint32_t> parse_half_window(std::string_view in, uint32_t max) {
    auto v = parse_decimal(in, half_window_max_digits, max);
    if (!v || *v == 0)
        return std::nullopt;
    return static_cast<uint32_t>(*v);
}

std::optional<alert_filter> parse_alert_filter(std::string_view in) {
    if (in == "devices")
        return alert_filter::devices;
    if (in == "all")
        return alert_filter::all;
    return std::nullopt;
}

double alert_centre(double packet_ts, double alert_ts) {
    if (std::isfinite(packet_ts) && packet_ts > 0)
        return packet_ts;
    return alert_ts;
}

std::optional<time_window> alert_window(double centre, uint32_t half_s, int64_t now) {
    if (!std::isfinite(centre) || centre <= 0 || centre >= max_centre_ts)
        return std::nullopt;

    // Both terms are far inside int64_t: centre < 1e11, half_s < 2^32
    const auto t = static_cast<int64_t>(std::floor(centre));
    const auto half = static_cast<int64_t>(half_s);

    time_window w;
    w.start = std::max<int64_t>(0, t - half);
    w.end = t + half;

    const auto latest = std::max(now, t);
    if (w.end > latest) {
        w.end = latest;
        w.clamped = true;
    }

    return w;
}

int64_t coverage_start(std::optional<int64_t> oldest, int64_t opened, bool rotated,
        int64_t expired_before) {
    return std::max(oldest.value_or(opened), gone_before(opened, rotated, expired_before));
}

bool alert_macs::matches(std::string_view in) const {
    for (size_t i = 0; i < count; i++)
        if (mac[i] == in)
            return true;
    return false;
}

alert_macs alert_match_macs(const std::array<mac_addr, alert_mac_count>& in) {
    alert_macs r;

    for (const auto& m : in) {
        if (m.state.error || m.get_as_long() == 0 || m.is_broadcast())
            continue;

        auto s = m.mac_to_string();
        if (r.matches(s))
            continue;

        r.mac[r.count++] = std::move(s);
    }

    return r;
}

bool row_matches(const alert_macs& macs, std::string_view src, std::string_view dst,
        std::string_view trans) {
    return macs.matches(src) || macs.matches(dst) || macs.matches(trans);
}

std::optional<int64_t> oldest_packet(sqlite3 *db) {
    stmt_ref q;

    if (sqlite3_prepare_v2(db, oldest_packet_sql, -1, &q.s, nullptr) != SQLITE_OK)
        return std::nullopt;

    if (sqlite3_step(q.s) != SQLITE_ROW || sqlite3_column_type(q.s, 0) == SQLITE_NULL)
        return std::nullopt;

    return sqlite3_column_int64(q.s, 0);
}

std::optional<bool> window_has_packets(sqlite3 *db, const time_window& window) {
    stmt_ref q;

    if (sqlite3_prepare_v2(db, window_has_packets_sql, -1, &q.s, nullptr) != SQLITE_OK)
        return std::nullopt;

    if (sqlite3_bind_int64(q.s, 1, window.start) != SQLITE_OK ||
            sqlite3_bind_int64(q.s, 2, window.end) != SQLITE_OK)
        return std::nullopt;

    switch (sqlite3_step(q.s)) {
        case SQLITE_ROW:
            return true;
        case SQLITE_DONE:
            return false;
        default:
            return std::nullopt;
    }
}

scan_result scan_window(sqlite3 *db, const time_window& window, alert_filter filter,
        const alert_macs& macs, const scan_limits& limits, const running_check& running,
        const packet_sink& sink) {
    scan_result r;
    stmt_ref same_second, later;
    const bool all = filter == alert_filter::all;

    // sqlite3_errmsg() is the connection's last error, which another thread logging on the
    // same connection may have replaced; the step's own code is reported instead
    auto fail = [&r](const char *what, int rc) {
        r.stop = scan_stop::error;
        r.error = std::string(what) + ": " + sqlite3_errstr(rc);
        return r;
    };

    int rc = sqlite3_prepare_v2(db, window_same_second_sql, -1, &same_second.s, nullptr);
    if (rc == SQLITE_OK)
        rc = sqlite3_prepare_v2(db, window_later_sql, -1, &later.s, nullptr);
    if (rc != SQLITE_OK)
        return fail("preparing the packet query", rc);

    // No packet has a negative time
    const int64_t start = std::max<int64_t>(window.start, 0);
    sqlite3_bind_int64(later.s, 2, start);
    sqlite3_bind_int64(later.s, 3, window.end);

    // Just before the window, so the first batch's same-second read finds nothing
    keyset_cursor cur;
    cur.ts_int = start - 1;

    // A limit of 0 would never read a row
    const uint64_t batch_rows = std::max<uint64_t>(limits.batch.rows, 1);
    const uint64_t batch_bytes = std::max<uint64_t>(limits.batch.bytes, 1);

    batch_state b;
    b.packets.reserve(static_cast<size_t>(std::min(batch_rows, batch_max_rows)));

    bool window_done = false;
    unsigned int aborted = 0;

    while (true) {
        if (!running()) {
            r.stop = scan_stop::cancelled;
            return r;
        }

        if (r.packets >= limits.max_packets) {
            r.stop = scan_stop::packets;
            return r;
        }

        if (window_done)
            return r;

        if (r.rows >= limits.max_rows) {
            r.stop = scan_stop::rows;
            return r;
        }

        b.packets.clear();
        b.rows = 0;
        b.bytes = 0;
        b.max_rows = std::min(batch_rows, limits.max_rows - r.rows);
        b.max_packets = limits.max_packets - r.packets;
        b.max_bytes = batch_bytes;

        rc = read_batch(same_second.s, later.s, all, macs, b, cur, r);
        r.rows += b.rows;

        if (rc == SQLITE_DONE) {
            window_done = true;
        } else if ((rc & 0xff) == SQLITE_ABORT) {
            // A rollback on the logging connection (a commit held past its limits) aborts open
            // statements; what the batch read is kept and the next one goes on from the cursor
            if (b.rows > 0)
                aborted = 0;
            else if (++aborted >= max_aborted_batches)
                return fail("reading packets", rc);
        } else if (rc == SQLITE_ROW) {
            aborted = 0;
        } else {
            return fail("reading packets", rc);
        }

        // Written with no statement open: a slow client holds no read on the connection
        for (const auto& p : b.packets) {
            if (!running()) {
                r.stop = scan_stop::cancelled;
                return r;
            }

            if (!byte_cap_allows(r.bytes, p.packet.size(), limits.max_bytes)) {
                r.stop = scan_stop::bytes;
                return r;
            }

            if (sink(p) <= 0) {
                r.stop = scan_stop::cancelled;
                return r;
            }

            r.packets++;
            r.bytes += p.packet.size();
        }
    }
}

}
