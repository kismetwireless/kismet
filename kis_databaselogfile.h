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

/* The new grand, unified Kismet logging system.
 *
 * The new logfile system combines all the previous Kismet logs into a single entity
 * which can later be extrapolated into the original data types (or all new data types).
 *
 * The new log is based on sqlite3 and is, itself, a database.  It borrows from the nosql
 * methodology by, in general, defining the minimum number of normalized fields and
 * storing data in traditional JSON format whenever possible.
 *
 * The new log format synergizes with the REST UI to provide dynamic access to
 * historical data.
 *
 * Docs in docs/dev/log_kismet.md
 *
 */

#ifndef __KISLOGFILE_H__
#define __KISLOGFILE_H__

#include "config.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "globalregistry.h"
#include "kis_mutex.h"
#include "kis_database.h"
#include "kis_database_journal.h"
#include "devicetracker.h"
#include "alertracker.h"
#include "concurrency_limit.h"
#include "kismetdb_packet_query.h"
#include "logtracker.h"
#include "packetchain.h"
#include "pcapng_stream_futurebuf.h"
#include "sqlite3_cpp11.h"
#include "class_filter.h"
#include "packet_filter.h"
#include "messagebus.h"

// Kismetdb version; 12 adds the per-file KISMET.db_uuid

#define KISMETDB_LOG_VERSION            12

class pcapng_stream_database;

// This is a bit of a unique case - because so many things plug into this, it has
// to exist as a global record; we build it like we do any other global record;
// then the builder hooks it, sets the internal builder record, and passed it to
// the logtracker
class kis_database_logfile : public kis_logfile, public kis_database, public lifetime_global, public deferred_startup {
public:
    static std::string global_name() { return "DATABASELOG"; }

    static std::shared_ptr<kis_database_logfile>
        create_kisdatabaselog() {
            std::shared_ptr<kis_database_logfile> mon(new kis_database_logfile());
            Globalreg::globalreg->register_deferred_global(mon);
            Globalreg::globalreg->register_lifetime_global(mon);
            Globalreg::globalreg->insert_global(global_name(), mon);
            return mon;
    }

    kis_database_logfile();
    virtual ~kis_database_logfile();

    virtual void trigger_deferred_startup() override;
    virtual void trigger_deferred_shutdown() override;

    void set_database_builder(shared_log_builder in_builder) {
        builder = in_builder;

        if (builder != nullptr)
            insert(builder);
    }

    virtual bool open_log(const std::string& in_template, const std::string& in_path) override;
    virtual void close_log() override;
    virtual bool request_rotate(std::string& err) override;

    virtual int database_upgrade_db() override;

    bool is_enabled() {
        return db_enabled;
    }

    // Log a vector of multiple devices, replacing any old device records
    virtual int log_device(const std::shared_ptr<kis_tracked_device_base>& in_device);

    // Device logs are non-streaming; we need to know the last time we generated
    // device logs so that we can update just the logs we need.
    virtual time_t get_last_device_log_ts() { return last_device_log; }

    // Log a packet
    virtual int log_packet(const std::shared_ptr<kis_packet>& in_packet);

    // Log data that isn't a packet; this is a slightly more clunky API because we
    // can't derive the data from the simple packet interface.  GPS may be null,
    // and other attributes may be empty, if that data is not available.  gps is
    // where kismet was; reported_gps, if any, is where the device said it was.
    virtual int log_data(const kis_gps_packinfo *gps,
            const kis_layer1_packinfo *l1info,
            const struct timeval& tv,
            const std::string& phystring, const mac_addr& devmac, const uuid& datasource_uuid,
            const std::string& type, const std::string& json,
            const kis_gps_packinfo *reported_gps = nullptr);

    // Log datasources
    virtual int log_datasources(const shared_tracker_element& in_datasource_vec);
    // Log a single datasource
    virtual int log_datasource(const shared_tracker_element& in_datasource);

    // Log an alert; takes a standard tracked_alert element
    virtual int log_alert(const std::shared_ptr<tracked_alert>& in_alert);

    // Log snapshotted data; Slightly clunkier API since it has to allow for
    // entirely generic data
    virtual int log_snapshot(const std::shared_ptr<kis_gps_packinfo>& gps, struct timeval tv,
            const std::string& snaptype, const std::string& json);

    static void usage(const char *argv0);

    // Direct access to the filters for setting programmatically
    std::shared_ptr<packet_filter_mac_addr> get_packet_filter() {
        return packet_mac_filter;
    }

    std::shared_ptr<class_filter_mac_addr> get_device_filter() {
        return device_mac_filter;
    }

    // Published when a kismetdb log is opened, and again when logging.kismetdb.max_seconds or
    // logging.kismetdb.max_mb starts a new file; listeners write their current state into it
    static std::string event_log_open() {
        return "KISMETDB_LOG_OPEN";
    }

protected:
    // Is the database even enabled?
    std::atomic<bool> db_enabled{false};

    // Held shared by everything that uses db while it uses it; close_log() takes it
    // exclusively to wait for those still in flight before closing the database.  Writers
    // still run in parallel with each other.
    std::shared_mutex db_lifetime_mutex;

    // close_log() called from inside a writer (an error path) can't wait for itself; the
    // writer's guard finishes the close once it has released the lock
    std::atomic<bool> close_pending{false};

    // The log whose lifetime lock this thread holds, if any
    static thread_local kis_database_logfile *current_writer;

    // A rotation holds the packet writer thread here while it tries for db_lifetime_mutex,
    // so the busiest writer can't keep it from ever getting the lock.  Only the packet
    // writer waits: other writers may hold other locks (gps, system monitor) and must never
    // block on a rotation.
    std::atomic<bool> rotate_gate{false};
    std::mutex rotate_gate_mutex;
    std::condition_variable rotate_gate_cv;

    // pcapng downloads use a handle without holding db_lifetime_mutex; a handle a rotation
    // or close replaces while downloads still read it is closed by the last of them
    std::mutex stream_handle_mutex;
    std::map<sqlite3 *, unsigned int> stream_handle_users;
    // A finished file a download still reads: announced as finished when it closes.  At
    // close_log() any still read that have a -wal are reported, as Kismet may exit first.
    struct retired_handle {
        std::string path;
        uuid log_uuid;
        std::string reason;
        std::shared_ptr<kismetdb_journal::log_file_watch> watch;
    };
    std::map<sqlite3 *, retired_handle> retired_handles;

    // The caller holds a writer guard, so db can't change underneath it
    sqlite3 *acquire_stream_handle();
    void release_stream_handle(sqlite3 *h);

    // A download's reference to the file it started on, released when it goes out of scope
    class stream_handle_ref {
    public:
        stream_handle_ref() = default;

        stream_handle_ref(kis_database_logfile *in_log, sqlite3 *in_h) :
            log{in_log},
            h{in_h} { }

        stream_handle_ref(stream_handle_ref&& o) noexcept :
            log{std::exchange(o.log, nullptr)},
            h{std::exchange(o.h, nullptr)} { }

        stream_handle_ref& operator=(stream_handle_ref&& o) noexcept {
            if (this != &o) {
                reset();
                log = std::exchange(o.log, nullptr);
                h = std::exchange(o.h, nullptr);
            }
            return *this;
        }

        stream_handle_ref(const stream_handle_ref&) = delete;
        stream_handle_ref& operator=(const stream_handle_ref&) = delete;

        ~stream_handle_ref() {
            reset();
        }

        sqlite3 *get() const {
            return h;
        }

    private:
        void reset() {
            if (log != nullptr && h != nullptr)
                log->release_stream_handle(h);
            log = nullptr;
            h = nullptr;
        }

        kis_database_logfile *log = nullptr;
        sqlite3 *h = nullptr;
    };
    // A handle a rotation or close replaces: true when no download reads it, and the caller
    // closes it with close_finished(); otherwise the last download using it does
    bool retire_handle(sqlite3 *h, const std::string& path, const uuid& log_uuid,
            const std::string& reason, const std::shared_ptr<kismetdb_journal::log_file_watch>& watch);

    // A finished file ends as a single .kismet, then closes; nothing else may use the handle.
    // A file moved from its path is finished only through sqlite's open files.  It doesn't
    // log, so callers report it with report_finished() once they hold no locks.
    struct finished_file {
        bool closed = false;
        bool moved = false;
        kismetdb_journal::finish_result finish;
    };
    finished_file close_finished(sqlite3 *h, const std::shared_ptr<kismetdb_journal::log_file_watch>& watch);
    // A moved file is reported as moved instead, and isn't announced as finished: what's at
    // its path isn't Kismet's
    void report_finished(const std::string& path, const uuid& in_log_uuid, const std::string& reason,
            const finished_file& f, const std::shared_ptr<kismetdb_journal::log_file_watch>& watch);

    // The current file's path against the file Kismet made, made with the file; set with db
    // to itself and under file_watch_mutex, read with a writer guard or file_watch_mutex.
    // Each user keeps the one of the file it has.
    std::shared_ptr<kismetdb_journal::log_file_watch> file_watch;
    // A leaf lock, so serializing the log record doesn't wait on the writers or a rotation
    mutable std::mutex file_watch_mutex;
    void set_file_watch(std::shared_ptr<kismetdb_journal::log_file_watch> w);
    virtual uint64_t path_moved_since() const override;
    // logging.kismetdb.ephemeral_dangerous: each file is unlinked as it opens
    bool log_ephemeral = false;
    // The one report of a file moved from its path, if it was; no locks held
    static void report_moved(kismetdb_journal::log_file_watch& watch);

    class db_writer_guard {
    public:
        db_writer_guard(kis_database_logfile *in_log) :
            log{in_log},
            lk{in_log->db_lifetime_mutex, std::defer_lock},
            prev_writer{current_writer} {

            if (packet_writer_log == log && current_writer != log && log->rotate_gate) {
                std::unique_lock<std::mutex> gate_lk(log->rotate_gate_mutex);
                log->rotate_gate_cv.wait(gate_lk, [this]() { return !log->rotate_gate; });
            }

            lk.lock();
            current_writer = log;
        }

        ~db_writer_guard() {
            current_writer = prev_writer;
            lk.unlock();

            if (current_writer != log && log->close_pending.exchange(false))
                log->close_log();
        }

    private:
        kis_database_logfile *log;
        std::shared_lock<std::shared_mutex> lk;
        kis_database_logfile *prev_writer;
    };

    std::shared_ptr<device_tracker> devicetracker;
    std::shared_ptr<gps_tracker> gpstracker;

    int pack_comp_linkframe, pack_comp_device, pack_comp_datasource,
        pack_comp_metablob, pack_comp_json;

    std::atomic<time_t> last_device_log{0};

    std::atomic<bool> in_transaction_sync{false};

    // Nasty define hack for checking if we're blocked on a really slow
    // device by comparing the transaction sync
#define db_lock_with_sync_check(locker, errcode) \
    try { \
        locker.lock(); \
    } catch (const std::runtime_error& e) { \
        if (in_transaction_sync) { \
            fmt::print(stderr, "FATAL: kismetdb log couldn't finish a database transaction within the " \
                    "timeout window for threads ({} seconds).  Usually this happens when " \
                    "the disk you are logging to can not perform adequately, such as a " \
                    "micro SD.  Try moving logging to a USB device.", KIS_THREAD_TIMEOUT); \
            Globalreg::globalreg->fatal_condition = 1; \
            throw; \
        } else { \
            throw; \
        } \
    }

    int packet_handler_id;

    // Position for a row, zeros when there's no usable fix
    struct db_gps {
        bool ok;
        double lat, lon, alt, speed, heading;

        db_gps(const kis_gps_packinfo *gps = nullptr);
    };

    // A data table row; type and json are views into storage the caller keeps alive
    struct db_data_row {
        struct timeval ts;
        std::string phystring;
        std::string macstring;
        std::string uuidstring;
        db_gps gps, reported_gps;
        std::string_view type;
        std::string_view json;
        int signal;
    };

    // A packet waiting for the writer thread.  Everything is formatted by the packet thread;
    // the frame and any data blob are referenced, not copied, so the row holds the packet.
    struct db_packet_row {
        std::shared_ptr<kis_packet> packet;
        std::shared_ptr<kis_datachunk> chunk;
        std::shared_ptr<packet_component> data_comp;

        struct timeval ts;
        std::string phystring, macstring, deststring, transstring;
        std::string uuidstring, tagstr;
        double frequency;
        db_gps gps, reported_gps;
        uint64_t original_len;
        int signal;
        int error;
        double datarate;
        uint32_t hash;
        uint64_t packet_no;

        bool has_data;
        db_data_row data;
    };

    // Packet threads queue rows and one writer thread inserts them; contending for the single
    // connection per packet costs more than the insert itself.  A full queue blocks the
    // packet threads instead of dropping packets.
    static constexpr size_t packet_queue_max = 4096;
    std::mutex packet_queue_mutex;
    std::condition_variable packet_queue_cv;
    std::condition_variable packet_space_cv;
    std::vector<db_packet_row> packet_queue;
    bool packet_writer_stop;
    // The log whose writer thread this is, if any
    static thread_local kis_database_logfile *packet_writer_log;
    // Serializes starting and joining the writer
    std::mutex packet_writer_mutex;
    std::thread packet_writer;

    void packet_writer_run();
    void stop_packet_writer();

    // Inserts reuse prepared statements.  packet_stmt is only used by the writer thread;
    // data_stmt is shared with log_data, so it's held from bind through reset.  Both need a
    // writer guard, and close_log() finalizes them.
    sqlite3_stmt *packet_stmt;
    kis_mutex data_stmt_mutex;
    sqlite3_stmt *data_stmt;

    sqlite3_stmt *prepare_cached(sqlite3_stmt *& stmt, const char *sql, std::string& err);
    void finalize_cached();

    // Insert rows; the caller holds a writer guard.  Returns 1 on success, 0 when the row
    // was skipped, and -1 after a failure that closes the log.
    int insert_packet(const db_packet_row& row);
    int insert_data(const db_data_row& row);

    // Keep track of our commit cycles; to avoid thrashing the filesystem with
    // commit state we commit on a timer, every logging.kismetdb.commit_interval seconds (10
    // by default).  A WAL checkpoint, the costly part, runs every checkpoint_commits commits,
    // at most every 10 s.  The counts are only used by the commit timer.
    kis_mutex transaction_mutex;
    int transaction_timer;
    unsigned int commit_interval_s;
    unsigned int checkpoint_commits;
    unsigned int commits_since_checkpoint;

    // logging.kismetdb.journal_mode, and the mode the current file got; WAL falls back to persist
    // when sqlite can't use it
    kismetdb_journal::journal_mode journal_cfg;
    std::atomic<kismetdb_journal::journal_mode> journal_active{kismetdb_journal::journal_mode::wal};

    // How long a commit may wait for another program's read; short, as every writer waits on
    // the connection meanwhile.  Closing and finishing a file can wait longer.
    static constexpr std::chrono::milliseconds commit_busy_budget{100};
    static constexpr std::chrono::milliseconds close_busy_budget{2000};
    // How long an insert retries while another connection has the log locked; the packet
    // writer holds the connection while it waits
    static constexpr std::chrono::milliseconds write_busy_budget{25};

    // logging.kismetdb.journal_mode
    kismetdb_journal::journal_mode journal_opt();
    // Start logging to a new file whose journal is set up as mode: its state, and its first
    // transaction.  The caller has db to itself.  Returns what went wrong.
    std::string start_journal(const kismetdb_journal::mode_result& mode);
    // Make a new file at path and set it up as db: its tables and journal, waiting up to
    // busy_budget for another program that has it open as it's made, then start_journal().
    // Refuses a path that exists, has side files Kismet didn't make, or stops being the file
    // Kismet made there before the journal is set up.  journal_err says what
    // went wrong with the journal, and mode whether and why a WAL fell back to persist.  On a
    // failure db is closed, the file Kismet made is removed, the current file's state is left
    // alone, and err says why; closing can checkpoint and delete a planted -wal sqlite had
    // already opened.  Nothing is reported, for callers holding locks.  A WAL log also gets
    // its second connection, made before the WAL and checked to be on the same file, for the
    // caller to install; second_err says why it has none.  On success file_watch is the new
    // file's, and an ephemeral file is unlinked.
    bool open_new_file(const std::string& path, std::chrono::milliseconds busy_budget,
            kismetdb_journal::mode_result& mode, std::string& journal_err, std::string& err,
            kismetdb_journal::connection_ptr& second, std::string& second_err);
    // Warns once per directory when other users could put files in the log's directory, and
    // notes one that belongs to another user
    void check_log_dir(const std::string& path);
    std::string checked_log_dir;
    static void report_wal_unavailable(const std::string& path,
            const kismetdb_journal::mode_result& mode);

    // The page size of the current file, read when its journal is set up
    std::atomic<int64_t> journal_page_size{0};
    // That page size, read again if it couldn't be then; the caller holds a writer guard
    int64_t page_size();

    // When the open transaction's commit was first held, zero when it isn't
    std::atomic<std::chrono::steady_clock::time_point> commit_held_since{std::chrono::steady_clock::time_point{}};
    // The held time so far, starting it at now when it wasn't held
    std::chrono::steady_clock::duration note_held(std::chrono::steady_clock::time_point now);
    // A tick dropped a held commit, and the reader holding it may still be there
    std::atomic<bool> hold_dropped{false};
    // A commit went through, or a new file started: no hold
    void hold_ended();
    // A rotation lost or dropped what the old file couldn't save; the tick's failure count
    // isn't for the file it saves next
    std::atomic<bool> commit_report_reset{false};
    // A tick dropped devices logged in the held transaction; they're logged again once a
    // commit goes through, not into a transaction that's still held
    std::atomic<bool> devices_dropped{false};

    // WAL only: a second connection copying the bulk of each tick's WAL into the file.  The
    // tick holds checkpoint_mutex through that checkpoint, which can take seconds, so it's
    // never waited on with db_lifetime_mutex, the log tracker's mutex or the rotate gate held.
    std::mutex checkpoint_mutex;
    sqlite3 *checkpoint_db;
    // A rotation or close has taken it; the tick then skips its catch-up checkpoint
    bool checkpoint_taken;
    // The current file's, from open_new_file(), or none; never opened by path later, as
    // another file may be at the path by then
    void install_checkpointer(kismetdb_journal::connection_ptr h);
    // Takes it from the commit tick, for the caller to close or give back
    sqlite3 *take_checkpointer();
    void restore_checkpointer(sqlite3 *h);

    // Commits every logging.kismetdb.commit_interval seconds; this state is only used by the
    // commit timer
    void transaction_tick();
    kismetdb_journal::commit_failures commit_report{std::chrono::seconds(60)};
    std::string commit_fail_path;
    kismetdb_journal::repeat_report begin_report{std::chrono::seconds(60)};
    kismetdb_journal::wal_watch wal_growth;
    std::string wal_growth_path;

    // The packet timeout also expires records from the data table.
    unsigned int packet_timeout;
    int packet_timeout_timer;
    bool data_time_index = false;

    // Device time limit
    unsigned int device_timeout;
    int device_timeout_timer;

    // Snapshot time limit
    unsigned int snapshot_timeout;
    int snapshot_timeout_timer;

    // Message time limit
    unsigned int message_timeout;
    int message_timeout_timer;

    // Alert time limit
    unsigned int alert_timeout;
    int alert_timeout_timer;

    // Start a new file after this long (logging.kismetdb.max_seconds) or this size (logging.kismetdb.max_mb),
    // 0 for no limit; checked once a second
    std::chrono::seconds max_duration;
    uint64_t max_size;
    std::atomic<std::chrono::steady_clock::time_point> file_opened;
    // After a failed rotation (such as a full disk), when to try again
    std::atomic<std::chrono::steady_clock::time_point> rotate_retry{std::chrono::steady_clock::time_point{}};
    int rotate_timer;
    // A rotate request over the API, taken up by the next rotation timer run
    std::atomic<bool> rotate_requested{false};
    // Why file_due() started the next file; rotation timer only
    std::string rotate_reason;
    // The template can't make another file name; rotation stops, logging continues
    std::atomic<bool> rotate_disabled{false};
    // Size of a new file once its devices and datasources are written; a size rotation
    // needs max_size / 4 of new data on top, so a device table over the limit can't loop
    std::atomic<uint64_t> fresh_size{0};
    bool fresh_size_warned;

    // What a rotation is doing, or what held up the last attempt, for the overdue warning
    enum class rotate_hold : uint8_t {
        none, old_devices, log_tracker, writers, finishing_old, opening, open_failed
    };
    static const char *rotate_hold_text(rotate_hold h);

    // A due file that isn't started yet.  The rotation timer sets these; a separate watch
    // timer warns from them, since one attempt can take minutes and the rotation timer
    // doesn't run again until it returns.
    std::chrono::steady_clock::time_point rotate_due, rotate_last_tick;
    std::atomic<rotate_hold> rotate_stage{rotate_hold::none}, rotate_held{rotate_hold::none};
    std::atomic<unsigned int> rotate_attempts{0};
    std::atomic<int64_t> rotate_timer_late_s{0};
    int rotate_watch_timer;
    time_t rotate_warned;

    // Runs once a second: rotates a due file, and reports how late it was
    void rotate_tick();
    void rotate_overdue_clear();
    // Runs once a second: warns while a due file stays overdue
    void rotate_watch();

    bool file_due();
    uint64_t current_size();

    // Switch to the next file in place: devices are brought up to date in the old file,
    // the database handle is swapped while no writer uses it, and the new file gets the
    // devices, datasources and other state written again.  Alerts and messages stay in
    // the file they were logged to.
    void rotate_log();

    // Packet clearing API
    void packet_drop_endpoint_handler(std::shared_ptr<kis_net_beast_httpd_connection> con);

    // POI API
    void make_poi_endp_handler(std::shared_ptr<kis_net_beast_httpd_connection> con);
    std::shared_ptr<tracker_element> list_poi_endp_handler(std::shared_ptr<kis_net_beast_httpd_connection> con);
    int poi_entry_id, poi_ts_sec_id, poi_ts_usec_id, poi_lat_id, poi_lon_id, poi_note_id;

    // Tagged data API: arbitrary JSON stored as an API:<tag> snapshot
    void tagged_data_endp_handler(std::shared_ptr<kis_net_beast_httpd_connection> con);
    void tagged_data_tags_endp_handler(std::shared_ptr<kis_net_beast_httpd_connection> con);
    void tagged_data_records_endp_handler(std::shared_ptr<kis_net_beast_httpd_connection> con);
    void tagged_data_delete_endp_handler(std::shared_ptr<kis_net_beast_httpd_connection> con);

    // Pcap streaming api
    void pcapng_endp_handler(std::shared_ptr<kis_net_beast_httpd_connection> con);

    // A pcapng download of a kismetdb file: the file's datasources as interfaces, registered
    // with the stream tracker while it runs, and stopped when the client goes away.  The
    // caller sets every header first, and keeps h until the stream is done.
    struct db_pcapng_stream {
        std::shared_ptr<pcapng_stream_database> pcapng;
        std::unique_ptr<scoped_streamer> reg;
    };
    db_pcapng_stream start_db_pcapng(std::shared_ptr<kis_net_beast_httpd_connection> con, sqlite3 *h,
            const std::string& filename, const std::string& stream_name,
            const std::string& description);

    // Alert pcap downloads (/alerts/by-id/:alertid/pcap.pcapng) and their limits, read once
    struct alert_pcap_config {
        uint32_t window_s;
        uint32_t max_window_s;
        uint64_t max_packets;
        uint64_t max_bytes;
    };
    static alert_pcap_config read_alert_pcap_config();
    const alert_pcap_config alert_pcap_cfg;
    concurrency_limit alert_pcap_streams;
    // The same packet indexes are created on every log, including after rotation.
    const bool packet_time_index;
    const bool packet_source_index;

    // The packet times the current file holds: when it was opened (wall clock), whether a
    // rotation started it, and the last cutoff that deleted older packets
    std::atomic<int64_t> file_opened_wall{0};
    std::atomic<bool> file_rotated{false};
    std::atomic<int64_t> packets_expired_before{0};
    // logging.kismetdb.packets for the open log
    std::atomic<bool> packets_logged{false};

    // A reference to the current file for an alert download, or why there's none.  With wait
    // false, nullopt when a rotation or close holds the log instead of waiting for it.
    struct alert_pcap_source {
        std::string reason;
        std::string reason_text;
        stream_handle_ref h;
        int64_t covered_since = 0;
    };
    std::optional<alert_pcap_source> open_alert_pcap_source(bool wait);

    // status.json's view of the log.  A poll during a rotation or close gets the last answer
    // instead of tying up an httpd thread until it's done.  alert_pcap_status_mutex is only
    // ever taken alone.
    struct alert_pcap_status {
        bool available = false;
        std::string reason;
        std::string reason_text;
        int64_t covered_since = 0;
    };
    alert_pcap_status alert_pcap_status_now();
    std::mutex alert_pcap_status_mutex;
    std::optional<alert_pcap_status> alert_pcap_status_last;

    void alert_pcap_endp_handler(std::shared_ptr<kis_net_beast_httpd_connection> con);
    void alert_pcap_status_endp_handler(std::shared_ptr<kis_net_beast_httpd_connection> con);

    // Device log filter
    std::shared_ptr<class_filter_mac_addr> device_mac_filter;

    // Packet log filter
    std::shared_ptr<packet_filter_mac_addr> packet_mac_filter;

    // Eventbus listeners
    std::shared_ptr<event_bus> eventbus;
    void handle_message(std::shared_ptr<tracked_message> msg);
    unsigned long message_evt_id;

    void handle_alert(std::shared_ptr<tracked_alert> msg);
    unsigned long alert_evt_id;

    bool log_duplicate_packets;
    bool log_data_packets;
};

class kis_database_logfile_builder : public kis_logfile_builder {
public:
    kis_database_logfile_builder() :
        kis_logfile_builder() {
        register_fields();
        reserve_fields(NULL);
        initialize();
    }

    kis_database_logfile_builder(int in_id) :
        kis_logfile_builder(in_id) {

        register_fields();
        reserve_fields(NULL);
        initialize();
    }

    kis_database_logfile_builder(int in_id, std::shared_ptr<tracker_element_map> e) :
        kis_logfile_builder(in_id, e) {

        register_fields();
        reserve_fields(e);
        initialize();
    }

    virtual ~kis_database_logfile_builder() { }

    // Custom builder that fetches the global copy and shoves it back down to the
    // logfile system instead
    virtual shared_logfile build_logfile(shared_log_builder builder) {
        std::shared_ptr<kis_database_logfile> logfile =
            Globalreg::fetch_mandatory_global_as<kis_database_logfile>("DATABASELOG");
        logfile->set_database_builder(builder);
        return std::static_pointer_cast<kis_logfile>(logfile);
    }

    virtual void initialize() {
        set_log_class("kismet");
        set_log_name("Kismet Unified Log");
        set_stream(true);
        set_singleton(true);
        set_log_description("Unified Kismet log containing device, data source, packet, "
                "alert, and other runtime data");
    }
};

class pcapng_stream_database : public pcapng_stream_futurebuf<pcapng_stream_accept_ftor, pcapng_stream_select_ftor> {
public:
    pcapng_stream_database(future_chainbuf* buffer);

    virtual ~pcapng_stream_database();

    virtual void start_stream() override;
    virtual void stop_stream(std::string in_reason) override;

    // Write packet using database metadata, doing a lookup on the interface UUID.  This is more expensive
    // than the numerical lookup but we need to search by UUID regardless and for many single-source feeds
    // the lookup will be a single compare
    virtual int pcapng_write_database_packet(uint64_t time_s, uint64_t time_us,
            const std::string& interface_uuid, unsigned int dlt, const std::string& data);

    // Populate the interface list with all the interfaces from the database, we'll
    // assign pcapng IDs to them as they get used so only included interfaces will show up
    // in the pcapng idb list
    virtual void add_database_interface(const std::string& in_uuid, const std::string& in_interface,
            const std::string& in_namet);

    // False once the client went away or the stream was stopped
    bool stream_running() const {
        return chainbuf->running();
    }

protected:
    // Record of all interfaces from the database, assign them pcapng idb indexes and DLT types from the
    // first packet we see from them.
    struct db_interface {
    public:
        db_interface(const std::string& uuid, const std::string& interface, const std::string& name) :
            uuid {uuid},
            interface {interface},
            name {name},
            dlt {0},
            pcapnum {-1} { }

        std::string uuid;
        std::string interface;
        std::string name;
        unsigned int dlt;
        int pcapnum;
    };

    std::map<std::string, std::shared_ptr<db_interface>> db_uuid_intf_map;
    int next_pcap_intf_id;
};


#endif

