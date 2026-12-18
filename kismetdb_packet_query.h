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

#ifndef __KISMETDB_PACKET_QUERY_H__
#define __KISMETDB_PACKET_QUERY_H__

#include "config.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

#include <sqlite3.h>

#include "macaddr.h"

namespace kissqlite3 {
    class query;
}

// The kismetdb packets table, its indexes and the packet and alert downloads.

namespace kismetdb_packet_query {
    constexpr const char *packets_table_sql =
        "CREATE TABLE packets ("

        "ts_sec INT, " // Timestamps
        "ts_usec INT, "

        "phyname TEXT, " // Packet phy

        "sourcemac TEXT, " // Source, dest, and network addresses
        "destmac TEXT, "
        "transmac TEXT, "

        "frequency REAL, " // Freq in khz

        "devkey TEXT, " // Device key

        "lat REAL, " // location of kismet when the packet was seen
        "lon REAL, "
        "alt REAL, "
        "speed REAL, "
        "heading REAL, "

        "reported_lat REAL, " // location the device reported in the packet, 0 if none
        "reported_lon REAL, "
        "reported_alt REAL, "
        "reported_speed REAL, "
        "reported_heading REAL, "

        "packet_len INT, " // Packet length

        "signal INT, " // Signal level

        "datasource TEXT, " // UUID of data source

        "dlt INT, " // pcap data - datalinktype and packet bin
        "packet BLOB, "

        "error INT, " // Packet was flagged as invalid

        "tags TEXT, "  // Arbitrary packet tags

        "datarate REAL, " // datarate, if known

        "hash INT, " // crc32 hash
        "packetid INT, " // packet id (shared with duplicate packets)

        "packet_full_len INT" // original full length
        ")";

    // Packet time ranges (alert downloads, timestamp filters, logging.kismetdb.packet_timeout deletes)
    // read the index instead of scanning the table
    constexpr const char *packets_ts_index_sql = "CREATE INDEX packets_ts ON packets (ts_sec)";

    // Within one source, the index returns rows in insertion order (rowid).
    constexpr const char *packets_source_index_sql =
        "CREATE INDEX packets_source ON packets (sourcemac COLLATE NOCASE)";

    void append_source_filter(kissqlite3::query& query, const std::string& source, bool use_source_index);

    // A window is read in batches from a (ts_sec, rowid) cursor, in index order (packets_ts
    // carries the rowid), so every step returns the next row of the window and every batch
    // starts with an index seek.  Only the time range is in SQL; addresses are compared per
    // row.  Two statements, as a single "after the cursor" condition would re-read the
    // cursor's whole second each batch: the rest of the cursor's second, then later seconds.
    // Rows in the same second come in insert order, not capture order, for replays and
    // interleaved sources.  Both select ts_sec, ts_usec, datasource, dlt, packet, rowid,
    // sourcemac, destmac, transmac.
    constexpr const char *window_same_second_sql =
        "SELECT ts_sec, ts_usec, datasource, dlt, packet, rowid, sourcemac, destmac, transmac "
        "FROM packets WHERE ts_sec = ?1 AND rowid > ?2 ORDER BY rowid";
    constexpr const char *window_later_sql =
        "SELECT ts_sec, ts_usec, datasource, dlt, packet, rowid, sourcemac, destmac, transmac "
        "FROM packets WHERE ts_sec > ?1 AND ts_sec >= ?2 AND ts_sec <= ?3 ORDER BY ts_sec, rowid";
    constexpr const char *window_has_packets_sql =
        "SELECT 1 FROM packets WHERE ts_sec >= ?1 AND ts_sec <= ?2 LIMIT 1";
    constexpr const char *oldest_packet_sql = "SELECT MIN(ts_sec) FROM packets";

    // Decimal digits only (no sign, space or prefix), 1 to max_digits of them, at most max
    std::optional<uint64_t> parse_decimal(std::string_view in, size_t max_digits, uint64_t max);

    // kismet.alert.hash, as the by-id endpoints take it
    std::optional<uint32_t> parse_alert_id(std::string_view in);

    // Why alert downloads can't read the current log: status.json's reason ("" when they can)
    // and reason_text, which a download answers with in a 503
    struct source_reason {
        std::string_view reason;
        std::string_view text;
    };

    // nullopt when downloads can read the log.  Without the time index a window or MIN(ts_sec)
    // scans the whole table while holding the logging connection, so they're refused instead.
    std::optional<source_reason> source_unavailable(bool kismetdb, bool packets, bool time_index);

    // A half window of 1 to max seconds
    std::optional<uint32_t> parse_half_window(std::string_view in, uint32_t max);

    enum class alert_filter : uint8_t {
        devices, all
    };

    std::optional<alert_filter> parse_alert_filter(std::string_view in);

    // Latest centre accepted, well past any real clock (year 5138)
    constexpr double max_centre_ts = 1e11;

    // The time a window is centred on: the triggering packet's capture time when the alert has
    // one (packets.ts_sec is that clock, which a replay sets), otherwise when it was raised
    double alert_centre(double packet_ts, double alert_ts);

    struct time_window {
        int64_t start = 0;
        int64_t end = 0;
        // The end was cut back to now; later packets of the window aren't logged yet
        bool clamped = false;
    };

    // [floor(centre) - half, floor(centre) + half] in whole seconds, the start no earlier than
    // 0 and the end no later than max(now, floor(centre)); nullopt unless the centre is a finite
    // time in (0, max_centre_ts)
    std::optional<time_window> alert_window(double centre, uint32_t half_s, int64_t now);

    // Packet times the current file is known not to hold, whatever its oldest row says: those
    // logged before a rotation went to the old file, and the packet timeout deleted those
    // before expired_before
    constexpr int64_t gone_before(int64_t opened, bool rotated, int64_t expired_before) {
        return std::max<int64_t>(rotated ? opened : 0, expired_before);
    }

    // The earliest packet time the current file answers for: its oldest packet (or the time it
    // was opened, when it has none), never before gone_before().  A first file covers back to
    // its oldest packet, so a replay's capture times count; a single old row in a rotated or
    // expired file (a replay, a ts_sec of 0) doesn't pull coverage back past the cutoff.
    int64_t coverage_start(std::optional<int64_t> oldest, int64_t opened, bool rotated,
            int64_t expired_before);

    enum class window_coverage : uint8_t {
        full, partial, gone
    };

    // A window ending before covered_since is gone (410) unless the file has packets in it
    // anyway (a replay's, or a rotated file's from the old file's queue), which it serves as
    // partial; one starting before covered_since is partial
    constexpr window_coverage window_covered(const time_window& w, int64_t covered_since,
            bool has_packets) {
        if (w.end < covered_since)
            return has_packets ? window_coverage::partial : window_coverage::gone;
        return w.start < covered_since ? window_coverage::partial : window_coverage::full;
    }

    constexpr size_t alert_mac_count = 4;

    // An alert's addresses as the packets table stores them (mac_addr::mac_to_string), without
    // duplicates, all-zero or broadcast addresses
    struct alert_macs {
        std::array<std::string, alert_mac_count> mac;
        size_t count = 0;

        bool matches(std::string_view in) const;
    };

    alert_macs alert_match_macs(const std::array<mac_addr, alert_mac_count>& in);

    // The row's source, destination or transmitter is one of the alert's addresses
    bool row_matches(const alert_macs& macs, std::string_view src, std::string_view dst,
            std::string_view trans);

    // total + next stays within max, without overflowing
    constexpr bool byte_cap_allows(uint64_t total, uint64_t next, uint64_t max) {
        return total <= max && next <= max - total;
    }

    // MIN(ts_sec), nullopt when the table is empty or can't be read
    std::optional<int64_t> oldest_packet(sqlite3 *db);

    // Any row in the window; nullopt when it can't be read (a prepare or step error), so a
    // database error isn't taken for a window with no packets
    std::optional<bool> window_has_packets(sqlite3 *db, const time_window& window);

    // How much one batch reads before its statements are reset and its packets written: a
    // statement is open only while a batch is read, a few milliseconds, so a client that stops
    // reading holds no read snapshot (the WAL can be checkpointed and start over) and nothing
    // on the logging connection.  The first packet of a batch is always taken.
    constexpr uint64_t batch_max_rows = 512;
    constexpr uint64_t batch_max_bytes = 4 * 1024 * 1024;

    struct batch_limits {
        // Rows examined, matching or not
        uint64_t rows = batch_max_rows;
        uint64_t bytes = batch_max_bytes;
    };

    struct scan_limits {
        uint64_t max_packets = 0;
        // Packet payload; pcapng framing (about 36 bytes a packet) isn't counted
        uint64_t max_bytes = 0;
        uint64_t max_rows = 0;
        batch_limits batch;
    };

    enum class scan_stop : uint8_t {
        done, packets, bytes, rows, cancelled, error
    };

    struct scan_result {
        scan_stop stop = scan_stop::done;
        uint64_t rows = 0;
        uint64_t packets = 0;
        uint64_t bytes = 0;
        uint64_t batches = 0;
        // Longest single sqlite3_step, which holds the connection for its whole length
        std::chrono::nanoseconds longest_step{0};
        // Longest a statement stayed open: reading one batch, from its first step to its reset
        std::chrono::nanoseconds longest_batch{0};
        std::string error;
    };

    // The deadline stopped the download, not a limit or the end of the window; its timer can
    // fire after the scan has already finished
    constexpr bool stopped_by_deadline(scan_stop stop, bool deadline_hit) {
        return stop == scan_stop::cancelled && deadline_hit;
    }

    // A row's packet, read into its batch
    struct packet_row {
        uint64_t ts_sec = 0;
        uint64_t ts_usec = 0;
        std::string datasource;
        unsigned int dlt = 0;
        std::string packet;
    };

    // Writes one packet; 0 or less stops the scan
    using packet_sink = std::function<int (const packet_row&)>;
    // False once the client has gone away or the download was stopped
    using running_check = std::function<bool ()>;

    // Streams the window's packets, in second order (insert order within a second), to sink
    // until a limit is reached.  sink and running are called only between batches, with none
    // of the scan's statements open.  A row deleted before its batch is read isn't sent.
    scan_result scan_window(sqlite3 *db, const time_window& window, alert_filter filter,
            const alert_macs& macs, const scan_limits& limits, const running_check& running,
            const packet_sink& sink);
}

#endif
