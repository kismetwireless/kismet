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
#include <cstring>
#include <optional>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "datasourcetracker.h"
#include "globalregistry.h"
#include "json_adapter.h"
#include "kis_databaselogfile.h"
#include "kis_datasource.h"
#include "messagebus.h"
#include "packetchain.h"
#include "sqlite3_cpp11.h"

namespace {

// Tagged data is stored as snapshots of this type prefix and the tag, so it can't
// collide with Kismet's own GPS, POI, and SYSTEM snapshots
constexpr const char *tagged_data_prefix = "API:";
constexpr size_t tagged_data_max_tag = 64;
constexpr const char *tagged_data_role = "datalog";

// Longest logging.kismetdb.max_seconds (a year) and largest logging.kismetdb.max_mb (1 TB)
constexpr uint64_t max_log_seconds = 366ULL * 86400;
constexpr uint64_t max_log_mb = 1024ULL * 1024;

// A file limit from the config as plain digits, since an unsigned read turns -1 into a
// huge number; 0 or unset is no limit
uint64_t log_limit_opt(const std::string& name, uint64_t max) {
    auto v = Globalreg::globalreg->kismet_config->fetch_opt(name);

    if (v.empty())
        return 0;

    if (v.size() > 12 || v.find_first_not_of("0123456789") != std::string::npos ||
            std::stoull(v) > max) {
        _MSG_ERROR("Ignoring {}={}; expected a number from 0 (no limit) to {}", name, v, max);
        return 0;
    }

    return std::stoull(v);
}

// logging.kismetdb.commit_interval, clamped to 1-60 s; a value that isn't a number is reported
// by the config and the default used
unsigned int commit_interval_opt() {
    using namespace kismetdb_journal;

    const auto v = Globalreg::globalreg->kismet_config->fetch_opt_uint("logging.kismetdb.commit_interval",
            commit_interval_default_s);
    const auto c = std::clamp(v, commit_interval_min_s, commit_interval_max_s);

    if (c != v)
        _MSG_ERROR("logging.kismetdb.commit_interval={} is outside {} to {} seconds; using {}", v,
                commit_interval_min_s, commit_interval_max_s, c);

    return c;
}

// Logs close at shutdown after the console has stopped printing messages, so errors that say
// data was lost, or that a -wal file is left with the log, go to stderr then as well
void close_error(const std::string& msg) {
    _MSG_ERROR("{}", msg);

    if (Globalreg::globalreg->spindown)
        fmt::print(stderr, "ERROR: {}\n", msg);
}

constexpr size_t tagged_data_default_size = 8 * 1024 * 1024;
constexpr size_t tagged_data_min_size = 100000;
constexpr size_t tagged_data_max_size = 64 * 1024 * 1024;

constexpr bool tagged_data_tag_char(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
        c == '.' || c == '_' || c == '-';
}

bool tagged_data_valid_tag(const std::string& tag) {
    return !tag.empty() && tag.size() <= tagged_data_max_tag &&
        std::all_of(tag.begin(), tag.end(), tagged_data_tag_char);
}

// Every API:<tag> snaptype sorts strictly between these
constexpr const char *tagged_data_range_lo = "API:";
constexpr const char *tagged_data_range_hi = "API;";

constexpr int64_t tagged_data_default_limit = 100;
constexpr int64_t tagged_data_max_limit = 1000;
// A read stops adding records once they hold this much data; one record is always
// returned, so a single large record can still be read
constexpr size_t tagged_data_read_budget = 32 * 1024 * 1024;

// Read options come from a JSON command, or from URI variables, where numbers are strings
std::optional<double> tagged_data_num_opt(std::shared_ptr<kis_net_beast_httpd_connection> con,
        const std::string& key, bool& bad) {
    const auto& j = con->json();
    if (j.is_object()) {
        auto k = j.find(key);
        if (k != j.end()) {
            if (k->is_number() && std::isfinite(k->get<double>()))
                return k->get<double>();
            bad = true;
            return std::nullopt;
        }
    }

    auto v = con->http_variables().find(key);
    if (v == con->http_variables().end())
        return std::nullopt;

    const auto& str = v->second;
    char *end = nullptr;
    errno = 0;
    double d = str.empty() ? 0 : std::strtod(str.c_str(), &end);
    if (str.empty() || errno != 0 || end != str.c_str() + str.size() || !std::isfinite(d)) {
        bad = true;
        return std::nullopt;
    }
    return d;
}

// Alert pcap downloads at once, and how long one may take.  Downloads read in batches with no
// statement open between them, so a slow client holds neither the logging connection nor the
// WAL; the deadline only bounds the httpd thread and the download slot it ties up.
constexpr unsigned int alert_pcap_max_streams = 4;
#ifdef ALERT_PCAP_TEST_DEADLINE_S
constexpr unsigned int alert_pcap_deadline_s = ALERT_PCAP_TEST_DEADLINE_S;
#else
constexpr unsigned int alert_pcap_deadline_s = 600;
#endif
// Rows a download reads in its window, matching or not; a few seconds of steps
constexpr uint64_t alert_pcap_max_rows = 5000000;

// kis_log_alert_pcap_* defaults and ceilings
constexpr uint64_t alert_pcap_window_dfl = 10;
constexpr uint64_t alert_pcap_max_window_dfl = 300;
constexpr uint64_t alert_pcap_max_window_ceiling = 3600;
constexpr uint64_t alert_pcap_max_packets_dfl = 50000;
constexpr uint64_t alert_pcap_max_packets_ceiling = 1000000;
constexpr uint64_t alert_pcap_max_mb_dfl = 64;
constexpr uint64_t alert_pcap_max_mb_ceiling = 1024;
constexpr size_t alert_pcap_opt_max_digits = 12;

// A limit from the config, 1 to max; 0 is not "no limit" here
uint64_t alert_pcap_opt(const std::string& name, uint64_t dfl, uint64_t max) {
    auto v = Globalreg::globalreg->kismet_config->fetch_opt(name);

    if (v.empty())
        return dfl;

    auto n = kismetdb_packet_query::parse_decimal(v, alert_pcap_opt_max_digits, max);
    if (!n || *n == 0) {
        _MSG_ERROR("Ignoring {}={}; expected a number from 1 to {}, using {}", name, v, max, dfl);
        return dfl;
    }

    return *n;
}

// An expiry cutoff only moves forward, whichever deletes come in which order
void raise_cutoff(std::atomic<int64_t>& cutoff, int64_t v) {
    auto cur = cutoff.load();
    while (cur < v && !cutoff.compare_exchange_weak(cur, v))
        ;
}

std::optional<std::string> tagged_data_str_opt(std::shared_ptr<kis_net_beast_httpd_connection> con,
        const std::string& key, bool& bad) {
    const auto& j = con->json();
    if (j.is_object()) {
        auto k = j.find(key);
        if (k != j.end()) {
            if (k->is_string())
                return k->get<std::string>();
            if (k->is_boolean())
                return std::string{k->get<bool>() ? "true" : "false"};
            bad = true;
            return std::nullopt;
        }
    }

    auto v = con->http_variables().find(key);
    if (v == con->http_variables().end())
        return std::nullopt;
    return v->second;
}

}

kis_database_logfile::kis_database_logfile():
    kis_logfile(shared_log_builder(NULL)),
    kis_database("kismetlog"),
    lifetime_global(),
    alert_pcap_cfg{read_alert_pcap_config()},
    alert_pcap_streams{alert_pcap_max_streams},
    packet_time_index{Globalreg::globalreg->kismet_config->fetch_opt_bool("logging.kismetdb.packet_time_index", true) != 0},
    packet_source_index{Globalreg::globalreg->kismet_config->fetch_opt_bool("logging.kismetdb.packet_source_index", false) != 0} {

    eventbus = Globalreg::fetch_mandatory_global_as<event_bus>();

    transaction_mutex.set_name("kis_database_logfile_transaction");
    data_stmt_mutex.set_name("kis_database_logfile_data_stmt");

    packet_stmt = nullptr;
    data_stmt = nullptr;
    packet_writer_stop = false;

    std::shared_ptr<packet_chain> packetchain =
        Globalreg::fetch_mandatory_global_as<packet_chain>("PACKETCHAIN");

    pack_comp_device = packetchain->register_packet_component("DEVICE");
    pack_comp_linkframe = packetchain->register_packet_component("LINKFRAME");
    pack_comp_datasource = packetchain->register_packet_component("KISDATASRC");
    pack_comp_metablob = packetchain->register_packet_component("METABLOB");
    pack_comp_json = packetchain->register_packet_component("JSON");

    last_device_log = 0;

    devicetracker =
        Globalreg::fetch_mandatory_global_as<device_tracker>();

    db_enabled = false;
    close_pending = false;
    rotate_gate = false;

    max_duration = std::chrono::seconds(0);
    max_size = 0;
    file_opened = std::chrono::steady_clock::now();
    rotate_retry = std::chrono::steady_clock::time_point{};
    rotate_timer = -1;
    rotate_disabled = false;
    rotate_requested = false;
    fresh_size = 0;
    fresh_size_warned = false;
    rotate_stage = rotate_hold::none;
    rotate_held = rotate_hold::none;
    rotate_attempts = 0;
    rotate_timer_late_s = 0;
    rotate_watch_timer = -1;
    rotate_warned = 0;
    transaction_timer = -1;
    commit_interval_s = kismetdb_journal::commit_interval_default_s;
    checkpoint_commits = 1;
    commits_since_checkpoint = 0;
    in_transaction_sync = false;

    journal_cfg = kismetdb_journal::journal_mode::wal;
    journal_active = kismetdb_journal::journal_mode::wal;
    journal_page_size = 0;
    commit_held_since = std::chrono::steady_clock::time_point{};
    hold_dropped = false;
    commit_report_reset = false;
    devices_dropped = false;
    checkpoint_db = nullptr;
    checkpoint_taken = false;

    message_evt_id = 0;
    alert_evt_id = 0;

    // Here instead of open_log(), so they answer while kismetdb logging is off too
    auto httpd = Globalreg::fetch_mandatory_global_as<kis_net_beast_httpd>();

    httpd->register_route("/alerts/by-id/:alertid/pcap", {"GET", "POST"}, httpd->RO_ROLE, {"pcapng"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    return alert_pcap_endp_handler(con);
                }));

    httpd->register_route("/alerts/pcap/status", {"GET", "POST"}, httpd->RO_ROLE, {"json"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    return alert_pcap_status_endp_handler(con);
                }));
}

kis_database_logfile::alert_pcap_config kis_database_logfile::read_alert_pcap_config() {
    alert_pcap_config c;

    c.max_window_s = static_cast<uint32_t>(alert_pcap_opt("logging.kismetdb.alert_pcap.max_seconds",
                alert_pcap_max_window_dfl, alert_pcap_max_window_ceiling));
    c.window_s = static_cast<uint32_t>(alert_pcap_opt("logging.kismetdb.alert_pcap.seconds",
                alert_pcap_window_dfl, alert_pcap_max_window_ceiling));

    if (c.window_s > c.max_window_s) {
        _MSG_ERROR("logging.kismetdb.alert_pcap.seconds={} is over logging.kismetdb.alert_pcap.max_seconds; using {}",
                c.window_s, c.max_window_s);
        c.window_s = c.max_window_s;
    }

    c.max_packets = alert_pcap_opt("logging.kismetdb.alert_pcap.max_packets", alert_pcap_max_packets_dfl,
            alert_pcap_max_packets_ceiling);
    c.max_bytes = alert_pcap_opt("logging.kismetdb.alert_pcap.max_mb", alert_pcap_max_mb_dfl,
            alert_pcap_max_mb_ceiling) * 1024 * 1024;

    return c;
}

thread_local kis_database_logfile *kis_database_logfile::current_writer = nullptr;
thread_local kis_database_logfile *kis_database_logfile::packet_writer_log = nullptr;

kis_database_logfile::~kis_database_logfile() {
    eventbus->remove_listener(message_evt_id);
    eventbus->remove_listener(alert_evt_id);

    close_log();
}

void kis_database_logfile::trigger_deferred_startup() {
    gpstracker = Globalreg::fetch_mandatory_global_as<gps_tracker>();
}

void kis_database_logfile::trigger_deferred_shutdown() {

}

bool kis_database_logfile::open_log(const std::string& in_template, const std::string& in_path) {
    // kis_unique_lock<kis_mutex> lk(ds_mutex, "open_log");

    auto timetracker =
        Globalreg::fetch_mandatory_global_as<time_tracker>("TIMETRACKER");

    check_log_dir(in_path);

    // Go into transactional mode where we only commit every logging.kismetdb.commit_interval
    // seconds.  Each file, rotated ones too, tries WAL when it's configured, and falls back to
    // persist on its own.
    journal_cfg = journal_opt();
    log_ephemeral =
        Globalreg::globalreg->kismet_config->fetch_opt_bool("logging.kismetdb.ephemeral_dangerous", false);

    // Read the retention setting before creating the first file, as it also
    // determines whether to index data records by default.
    packet_timeout =
        Globalreg::globalreg->kismet_config->fetch_opt_uint("logging.kismetdb.packet_timeout", 0);
    data_time_index =
        Globalreg::globalreg->kismet_config->fetch_opt_bool("logging.kismetdb.data_time_index", packet_timeout != 0);

    kismetdb_journal::mode_result first_journal;
    std::string journal_err, open_err, second_err;
    kismetdb_journal::connection_ptr second;

    if (!open_new_file(in_path, kismetdb_journal::open_busy_budget, first_journal, journal_err,
                open_err, second, second_err)) {
        _MSG_FATAL("Unable to open KismetDB log at '{}': {}", in_path, open_err);
        Globalreg::globalreg->fatal_condition = true;
        return false;
    }

    // The log record carries the same uuid as the file, so the logging
    // endpoints identify the kismetdb on disk
    auto dbuuid = database_get_db_uuid();
    if (!dbuuid.error)
        set_int_log_uuid(dbuuid);

    report_wal_unavailable(in_path, first_journal);
    if (!journal_err.empty())
        _MSG_ERROR("kismetdb log '{}': {}", in_path, journal_err);

    install_checkpointer(std::move(second));
    if (!second_err.empty())
        _MSG_ERROR("kismetdb log '{}' couldn't open a second connection for its WAL "
                "checkpoints ({}); they'll run on the logging connection instead", in_path,
                second_err);

    wal_growth = kismetdb_journal::wal_watch{};
    wal_growth_path = in_path;
    commit_report.reset();
    begin_report.succeeded();

    // Whatever was logged since the last commit is lost if the server is killed, so a
    // shorter interval loses less; in WAL mode a commit is cheap, the checkpoint isn't, and
    // checkpoints stay on their own interval
    commit_interval_s = commit_interval_opt();
    checkpoint_commits = kismetdb_journal::checkpoint_every_commits(commit_interval_s);
    // The first commit checkpoints, as it always has
    commits_since_checkpoint = checkpoint_commits;

    transaction_timer =
        timetracker->register_timer(static_cast<int>(SERVER_TIMESLICES_SEC * commit_interval_s), nullptr, 1,
            [this](int) -> int {
            transaction_tick();
            return 1;
        });


    set_int_log_path(in_path);
    set_int_log_template(in_template);

	_MSG("Opened kismetdb log file '" + in_path + "'", MSGFLAG_INFO);

    file_opened = std::chrono::steady_clock::now();
    max_duration = std::chrono::seconds(log_limit_opt("logging.kismetdb.max_seconds", max_log_seconds));
    max_size = log_limit_opt("logging.kismetdb.max_mb", max_log_mb) * 1024 * 1024;

    // Each file needs a new name, and only a numbered template has one
    if ((max_duration.count() != 0 || max_size != 0) && !template_numbers_files(in_template)) {
        _MSG_ERROR("logging.kismetdb.max_seconds and logging.kismetdb.max_mb need a logging.template with %i to "
                "number the files; '{}' has none, so the kismetdb log will not rotate",
                in_template);
        max_duration = std::chrono::seconds(0);
        max_size = 0;
    }

    // Also runs for rotate requests, which only need a numbered template
    if (max_duration.count() != 0 || max_size != 0 || template_numbers_files(in_template)) {
        rotate_overdue_clear();
        rotate_last_tick = std::chrono::steady_clock::time_point{};

        rotate_timer =
            timetracker->register_timer(std::chrono::seconds(1), 1,
                    [this](int) -> int {
                        rotate_tick();
                        return 1;
                    });

        rotate_watch_timer =
            timetracker->register_timer(std::chrono::seconds(1), 1,
                    [this](int) -> int {
                        rotate_watch();
                        return 1;
                    });
    } else {
        rotate_timer = -1;
        rotate_watch_timer = -1;
    }

    // open_new_file() has unlinked it
    if (log_ephemeral)
        _MSG_INFO("KISMETDB LOG IS IN EPHEMERAL MODE.  LOG WILL *** NOT *** BE PRESERVED WHEN "
                "KISMET EXITS.");

    if (packet_timeout != 0) {
        packet_timeout_timer =
            timetracker->register_timer(SERVER_TIMESLICES_SEC * 15, NULL, 1,
                    [this](int) -> int {

                    db_writer_guard writer_lk(this);
                    if (!db_enabled)
                        return 1;

                    const int64_t cutoff = time(0) - static_cast<int64_t>(packet_timeout);

                    auto pkt_delete =
                        fmt::format("DELETE FROM packets WHERE ts_sec < {}", cutoff);
                    auto data_delete =
                        fmt::format("DELETE FROM data WHERE ts_sec < {}", cutoff);

                    // Alert downloads don't promise packets from before it
                    if (sqlite3_exec(db, pkt_delete.c_str(), NULL, NULL, NULL) == SQLITE_OK)
                        raise_cutoff(packets_expired_before, cutoff);
                    sqlite3_exec(db, data_delete.c_str(), NULL, NULL, NULL);

                    return 1;
                    });
    } else {
        packet_timeout_timer = -1;
    }

    device_timeout =
        Globalreg::globalreg->kismet_config->fetch_opt_uint("logging.kismetdb.device_timeout", 0);

    if (device_timeout != 0) {
        device_timeout_timer =
            timetracker->register_timer(SERVER_TIMESLICES_SEC * 60, NULL, 1,
                    [this](int) -> int {

                    db_writer_guard writer_lk(this);
                    if (!db_enabled)
                        return 1;

                    auto pkt_delete =
                        fmt::format("DELETE FROM devices WHERE last_time < {}",
                                time(0) - device_timeout);

                    sqlite3_exec(db, pkt_delete.c_str(), NULL, NULL, NULL);

                    return 1;
                    });
    } else {
        device_timeout_timer = -1;
    }

    message_timeout =
        Globalreg::globalreg->kismet_config->fetch_opt_uint("logging.kismetdb.message_timeout", 0);

    if (message_timeout != 0) {
        message_timeout_timer =
            timetracker->register_timer(SERVER_TIMESLICES_SEC * 60, NULL, 1,
                    [this](int) -> int {

                    db_writer_guard writer_lk(this);
                    if (!db_enabled)
                        return 1;

                    auto pkt_delete =
                        fmt::format("DELETE FROM messages WHERE ts_sec < {}",
                                time(0) - message_timeout);

                    sqlite3_exec(db, pkt_delete.c_str(), NULL, NULL, NULL);

                    return 1;
                    });
    } else {
        message_timeout_timer = -1;
    }

    alert_timeout =
        Globalreg::globalreg->kismet_config->fetch_opt_uint("logging.kismetdb.alert_timeout", 0);

    if (alert_timeout != 0) {
        alert_timeout_timer =
            timetracker->register_timer(SERVER_TIMESLICES_SEC * 60, NULL, 1,
                    [this](int) -> int {

                    db_writer_guard writer_lk(this);
                    if (!db_enabled)
                        return 1;

                    auto pkt_delete =
                        fmt::format("DELETE FROM alerts WHERE ts_sec < {}",
                                time(0) - alert_timeout);

                    sqlite3_exec(db, pkt_delete.c_str(), NULL, NULL, NULL);

                    return 1;
                    });
    } else {
        alert_timeout_timer = -1;
    }

    snapshot_timeout =
        Globalreg::globalreg->kismet_config->fetch_opt_uint("logging.kismetdb.snapshot_timeout", 0);

    if (snapshot_timeout != 0) {
        snapshot_timeout_timer =
            timetracker->register_timer(SERVER_TIMESLICES_SEC * 60, NULL, 1,
                    [this](int) -> int {

                    db_writer_guard writer_lk(this);
                    if (!db_enabled)
                        return 1;

                    auto pkt_delete =
                        fmt::format("DELETE FROM snapshots WHERE ts_sec < {}",
                                time(0) - snapshot_timeout);

                    sqlite3_exec(db, pkt_delete.c_str(), NULL, NULL, NULL);

                    return 1;
                    });
    } else {
        snapshot_timeout_timer = -1;
    }

    log_duplicate_packets =
        Globalreg::globalreg->kismet_config->fetch_opt_bool("logging.kismetdb.duplicate_packets", true);

    log_data_packets =
        Globalreg::globalreg->kismet_config->fetch_opt_bool("logging.kismetdb.data_packets", true);

    auto httpd = Globalreg::fetch_mandatory_global_as<kis_net_beast_httpd>();

    httpd->register_route("/logging/kismetdb/pcap/drop", {"POST"}, httpd->LOGON_ROLE, {"cmd"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    return packet_drop_endpoint_handler(con);
                }));

    httpd->register_route("/poi/create_poi", {"POST"}, httpd->LOGON_ROLE, {"cmd"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    return make_poi_endp_handler(con);
                }));

    poi_entry_id =
        Globalreg::globalreg->entrytracker->register_field("kismet.poi",
                tracker_element_factory<tracker_element_map>(),
                "point of interest");
    poi_ts_sec_id =
        Globalreg::globalreg->entrytracker->register_field("kismet.poi.ts_sec",
                tracker_element_factory<tracker_element_uint64>(),
                "point of interest timestamp, seconds");
    poi_ts_usec_id =
        Globalreg::globalreg->entrytracker->register_field("kismet.poi.ts_usec",
                tracker_element_factory<tracker_element_uint64>(),
                "point of interest timestamp, microseconds");
    poi_lat_id =
        Globalreg::globalreg->entrytracker->register_field("kismet.poi.lat",
                tracker_element_factory<tracker_element_double>(),
                "point of interest latitude (0 without a GPS fix)");
    poi_lon_id =
        Globalreg::globalreg->entrytracker->register_field("kismet.poi.lon",
                tracker_element_factory<tracker_element_double>(),
                "point of interest longitude (0 without a GPS fix)");
    poi_note_id =
        Globalreg::globalreg->entrytracker->register_field("kismet.poi.note",
                tracker_element_factory<tracker_element_string>(),
                "point of interest note");

    auto tagged_data_endp =
        std::make_shared<kis_net_web_function_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    return tagged_data_endp_handler(con);
                });
    httpd->register_route("/logging/kismetdb/data/push", {"POST"},
            std::list<std::string>{tagged_data_role}, {"cmd"}, tagged_data_endp);

    auto tagged_data_size =
        Globalreg::globalreg->kismet_config->fetch_opt_uint("logging.kismetdb.tagged_data_max_size",
                tagged_data_default_size);
    tagged_data_size = std::clamp<size_t>(tagged_data_size, tagged_data_min_size, tagged_data_max_size);
    httpd->set_route_body_limit(tagged_data_endp, tagged_data_size);

    httpd->register_route("/logging/kismetdb/data/tags", {"GET", "POST"}, httpd->RO_ROLE, {"json"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    return tagged_data_tags_endp_handler(con);
                }));

    httpd->register_route("/logging/kismetdb/data/records", {"GET", "POST"}, httpd->RO_ROLE, {"json"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    return tagged_data_records_endp_handler(con);
                }));

    httpd->register_route("/logging/kismetdb/data/delete", {"POST"}, httpd->LOGON_ROLE, {"cmd"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    return tagged_data_delete_endp_handler(con);
                }));

    httpd->register_route("/poi/list_poi", {"GET", "POST"}, httpd->RO_ROLE, {},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    return list_poi_endp_handler(con);
                }));

    httpd->register_route("/logging/kismetdb/pcap/:title", {"GET", "POST"}, httpd->RO_ROLE, {"pcapng"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    return pcapng_endp_handler(con);
                }));

    device_mac_filter =
        std::make_shared<class_filter_mac_addr>("kismetdb_devices",
                "Kismetdb device MAC filtering");
    packet_mac_filter =
        std::make_shared<packet_filter_mac_addr>("kismetdb_packets",
                "Kismetdb packet MAC filtering");

    auto device_filter_dfl =
        Globalreg::globalreg->kismet_config->fetch_opt_dfl("logging.kismetdb.device_filter_default", "pass");

    if (device_filter_dfl == "pass" || device_filter_dfl == "false") {
        device_mac_filter->set_filter_default(false);
    } else if (device_filter_dfl == "block" || device_filter_dfl == "true") {
        device_mac_filter->set_filter_default(true);
    } else {
        _MSG_ERROR("Couldn't parse 'logging.kismetdb.device_filter_default', expected 'pass' or 'block', filter "
                "defaulting to 'pass'.");
    }

    auto device_filter_vec =
        Globalreg::globalreg->kismet_config->fetch_opt_vec("logging.kismetdb.device_filter");
    for (auto dfi : device_filter_vec) {
        // phy,mac,value
        auto filter_toks = str_tokenize(dfi, ",");

        if (filter_toks.size() != 3) {
            _MSG_ERROR("Skipping invalid logging.kismetdb.device_filter option '{}', expected phyname,mac,filtertype.", dfi);
            continue;
        }

        // A lone '*' is every MAC of the phy
        const auto m = mac_filter_config_mac(filter_toks[1]);
        if (m.state.error) {
            _MSG_ERROR("Skipping invalid logging.kismetdb.device_filter option '{}', expected phyname,mac,filtertype "
                    "but got error parsing '{}' as a MAC address.", dfi, filter_toks[1]);
            continue;
        }

        bool filter_opt = false;
        if (filter_toks[2] == "pass" || filter_toks[2] == "false") {
            filter_opt = false;
        } else if (filter_toks[2] == "block" || filter_toks[2] == "true") {
            filter_opt = true;
        } else {
            _MSG_ERROR("Skipping invalid logging.kismetdb.device_filter option '{}', expected phyname,mac,filtertype "
                    "but got an error parsing '{}' as a filter block or pass.", dfi, filter_toks[2]);
            continue;
        }

        device_mac_filter->set_filter(m, filter_toks[0], filter_opt);
    }

    auto packet_filter_dfl =
        Globalreg::globalreg->kismet_config->fetch_opt_dfl("logging.kismetdb.packet_filter_default", "pass");

    if (packet_filter_dfl == "pass" || packet_filter_dfl == "false") {
        packet_mac_filter->set_filter_default(false);
    } else if (packet_filter_dfl == "block" || packet_filter_dfl == "true") {
        packet_mac_filter->set_filter_default(true);
    } else {
        _MSG_ERROR("Couldn't parse 'logging.kismetdb.packet_filter_default', expected 'pass' or 'block', filter "
                "defaulting to 'pass'.");
    }

    auto packet_filter_vec =
        Globalreg::globalreg->kismet_config->fetch_opt_vec("logging.kismetdb.packet_filter");
    for (auto dfi : packet_filter_vec) {
        // phy,block,mac,value
        auto filter_toks = str_tokenize(dfi, ",");

        if (filter_toks.size() != 4) {
            _MSG_ERROR("Skipping invalid logging.kismetdb.packet_filter option '{}', expected phyname,filterblock,mac,filtertype.",
                    dfi);
            continue;
        }

        const auto m = mac_filter_config_mac(filter_toks[2]);
        if (m.state.error) {
            _MSG_ERROR("Skipping invalid logging.kismetdb.packet_filter option '{}', expected phyname,filterblock,mac,filtertype "
                    "but got error parsing '{}' as a MAC address.", dfi, filter_toks[2]);
            continue;
        }

        bool filter_opt = false;
        if (filter_toks[3] == "pass" || filter_toks[3] == "false") {
            filter_opt = false;
        } else if (filter_toks[3] == "block" || filter_toks[3] == "true") {
            filter_opt = true;
        } else {
            _MSG_ERROR("Skipping invalid logging.kismetdb.packet_filter option '{}', expected phyname,filterblock,mac,filtertype "
                    "but got an error parsing '{}' as a filter block or pass.", dfi, filter_toks[3]);
            continue;
        }

        try {
            packet_mac_filter->set_filter(m, filter_toks[0], filter_toks[1], filter_opt);
        } catch (const std::exception& e) {
            _MSG_ERROR("Skipping invalid logging.kismetdb.packet_filter option '{}': {}", dfi, e.what());
        }
    }

    if (Globalreg::globalreg->kismet_config->fetch_opt_bool("logging.kismetdb.messages", true)) {
        message_evt_id =
            eventbus->register_listener(message_bus::event_message(),
                    [this](std::shared_ptr<eventbus_event> evt) {

                    auto msg_k = evt->get_event_content()->find(message_bus::event_message());
                    if (msg_k == evt->get_event_content()->end())
                        return;

                    auto msg = std::static_pointer_cast<tracked_message>(msg_k->second);

                    handle_message(msg);
                    });
    }

    if (Globalreg::globalreg->kismet_config->fetch_opt_bool("logging.kismetdb.alerts", true)) {
        alert_evt_id =
            eventbus->register_listener(alert_tracker::alert_event(),
                    [this](std::shared_ptr<eventbus_event> evt) {

                    auto msg_k = evt->get_event_content()->find(alert_tracker::alert_event());
                    if (msg_k == evt->get_event_content()->end())
                        return;

                    auto al = std::static_pointer_cast<tracked_alert>(msg_k->second);

                    handle_alert(al);
                    });
    }

    file_opened_wall = time(nullptr);
    file_rotated = false;
    packets_expired_before = 0;
    packets_logged = Globalreg::globalreg->kismet_config->fetch_opt_bool("logging.kismetdb.packets", true);

    set_int_log_open(true);
    db_enabled = true;

    // Post that we've got the logfile ready; after db_enabled, or the listeners' writes
    // are dropped
    auto evt = eventbus->get_eventbus_event(event_log_open());
    eventbus->publish(evt);

    // lk.unlock();

    // Register the log after we have all the filters set and the mutex unlocked
    if (packets_logged) {
        _MSG("Saving packets to the Kismet database log.", MSGFLAG_INFO);

        {
            std::lock_guard<std::mutex> wlk(packet_writer_mutex);

            if (packet_writer.joinable() && packet_writer_log != this)
                packet_writer.join();

            {
                std::lock_guard<std::mutex> qlk(packet_queue_mutex);
                packet_writer_stop = false;
                packet_queue.reserve(packet_queue_max);
            }

            packet_writer = std::thread([this]() {
                packet_writer_log = this;
                thread_set_process_name("kismetdb writer");
                packet_writer_run();
            });
        }

        std::shared_ptr<packet_chain> packetchain =
            Globalreg::fetch_mandatory_global_as<packet_chain>("PACKETCHAIN");

        // auto this_ref = shared_from_this();
        packet_handler_id =
            packetchain->register_handler([](void *auxdata, const std::shared_ptr<kis_packet>& packet) -> int {
					auto dbl = reinterpret_cast<kis_database_logfile *>(auxdata);
                    return dbl->log_packet(packet);
                }, this, CHAINPOS_LOGGING, -100);
    } else {
        packet_handler_id = -1;
        _MSG_INFO("Packets will not be saved to the Kismet database log.");
    }

    return true;
}

void kis_database_logfile::close_log() {
    // Stop new writers first, so a busy packet stream can't starve the close below
    db_enabled = false;

    // Called from a writer (an error path) holding the lifetime lock; waiting for the
    // writers in flight would wait on ourselves, the writer's guard finishes the close
    if (current_writer == this) {
        close_pending = true;
        return;
    }

    // Kill the timers
    auto timetracker =
        Globalreg::fetch_global_as<time_tracker>();

    if (timetracker != NULL) {
        // Waits for a rotation in progress, which gives up once it sees db_enabled is false
        timetracker->remove_timer(rotate_timer);
        timetracker->remove_timer(rotate_watch_timer);
        timetracker->remove_timer(transaction_timer);
        timetracker->remove_timer(packet_timeout_timer);
        timetracker->remove_timer(alert_timeout_timer);
        timetracker->remove_timer(device_timeout_timer);
        timetracker->remove_timer(message_timeout_timer);
        timetracker->remove_timer(snapshot_timeout_timer);
    }

    // Kill the eventbus subs
    eventbus->remove_listener(message_evt_id);
    eventbus->remove_listener(alert_evt_id);

    // Kill the hooks
    auto packetchain =
        Globalreg::fetch_global_as<packet_chain>();

    if (packetchain != NULL && packet_handler_id >= 0)
        packetchain->remove_handler(packet_handler_id, CHAINPOS_LOGGING);

    // Write what's already queued
    stop_packet_writer();

    // Before the lifetime lock, as a commit tick may hold it in its bulk checkpoint
    auto ckpt = take_checkpointer();

    // Wait for anything still using the database, then close it
    std::unique_lock<std::shared_mutex> lifetime_lk(db_lifetime_mutex);

    set_int_log_open(false);

    finalize_cached();

    // Already closed
    if (db == nullptr) {
        sqlite3_close_v2(ckpt);
        return;
    }

    // The second connection has to be gone before the file can leave WAL mode
    sqlite3_close_v2(ckpt);

    // Save the last transaction; one that can't be saved is rolled back, so the file can
    // still be finished
    kismetdb_journal::commit_result final_commit;
    {
        kismetdb_journal::connection_lock clk(db);
        final_commit = kismetdb_journal::commit(db, close_busy_budget);

        std::string rollback_err;
        if (final_commit.state == kismetdb_journal::commit_state::held &&
                kismetdb_journal::rollback(db, rollback_err) != SQLITE_OK)
            final_commit.err += "; and couldn't roll it back, so the log can't be made a "
                "single file: " + rollback_err;
    }

    // A download still reading it closes it when it ends
    std::string path;
    const auto log_uuid = get_log_uuid();
    const auto journal = journal_active.load();
    const auto watch = file_watch;
    set_file_watch(nullptr);
    bool close_now;
    sqlite3 *h;

    {
        kis_lock_guard<kis_mutex> dlk(ds_mutex, "kismetdb close_log");
        h = db;
        db = nullptr;
        path = ds_dbfile;
        close_now = retire_handle(h, path, log_uuid, "close", watch);
    }

    finished_file finished;
    if (close_now)
        finished = close_finished(h, watch);

    lifetime_lk.unlock();

    if (final_commit.state != kismetdb_journal::commit_state::committed)
        close_error(fmt::format("The kismetdb log '{}' couldn't save what was logged since it "
                    "was last saved, and lost it: {}{}", path, final_commit.err,
                    journal == kismetdb_journal::journal_mode::persist &&
                    final_commit.rc == SQLITE_BUSY ? " (another program was reading the log)" : ""));

    if (close_now)
        report_finished(path, log_uuid, "close", finished, watch);

    // Files pcapng downloads still read (this one, or one a rotation finished) are made a
    // single file when the last download ends; Kismet exiting first leaves the -wal
    std::vector<retired_handle> still_read;
    {
        std::lock_guard<std::mutex> lk(stream_handle_mutex);
        for (const auto& r : retired_handles)
            still_read.push_back(r.second);
    }

    for (const auto& r : still_read) {
        const auto& p = r.path;

        // A -wal at the path of a moved file isn't known to be this log's
        if (r.watch != nullptr && r.watch->check(true)) {
            report_moved(*r.watch);
            continue;
        }

        if (!kismetdb_journal::wal_file_size(p).has_value())
            continue;

        close_error(fmt::format("The kismetdb log '{}' is still being read by a pcapng download, "
                    "and is made a single file when that ends.  If Kismet exits first, keep "
                    "'{}' with it: that file holds part of the log.", p,
                    kismetdb_journal::wal_path(p)));
    }
}

kismetdb_journal::journal_mode kis_database_logfile::journal_opt() {
    using namespace kismetdb_journal;

    // An ephemeral log is unlinked as it opens; a WAL would leave its -wal and -shm behind
    if (Globalreg::globalreg->kismet_config->fetch_opt_bool("logging.kismetdb.ephemeral_dangerous", false))
        return journal_mode::persist;

    const auto v = Globalreg::globalreg->kismet_config->fetch_opt("logging.kismetdb.journal_mode");
    if (v.empty())
        return journal_mode::wal;

    const auto configured = parse_mode(v);
    if (!configured.has_value()) {
        _MSG_ERROR("Ignoring logging.kismetdb.journal_mode={}; expected wal or persist", v);
        return journal_mode::wal;
    }

    return *configured;
}

void kis_database_logfile::report_wal_unavailable(const std::string& path,
        const kismetdb_journal::mode_result& mode) {
    if (mode.wal_unavailable.empty())
        return;

    _MSG_INFO("The kismetdb log '{}': {} ({}); using the persist journal", path,
            kismetdb_journal::fallback_cause(mode.wal_rc), mode.wal_unavailable);
}

std::string kis_database_logfile::start_journal(const kismetdb_journal::mode_result& mode) {
    journal_active = mode.mode;
    journal_page_size = kismetdb_journal::pragma_int(db, "PRAGMA page_size");
    hold_ended();
    // A new file gets every device written to it
    devices_dropped = false;

    std::string begin_err;
    if (kismetdb_journal::begin(db, begin_err) != SQLITE_OK)
        return "couldn't start a transaction: " + begin_err;

    return "";
}

bool kis_database_logfile::open_new_file(const std::string& path,
        std::chrono::milliseconds busy_budget, kismetdb_journal::mode_result& mode,
        std::string& journal_err, std::string& err, kismetdb_journal::connection_ptr& second,
        std::string& second_err) {
    using kismetdb_journal::side_files;

    second.reset();
    second_err.clear();

    auto foreign = kismetdb_journal::foreign_side_files(path, side_files::none);
    if (!foreign.empty()) {
        err = "Kismet didn't make " + foreign + ", which sqlite would take into the new log; "
            "move them out of the way";
        return false;
    }

    std::string create_err;
    kismetdb_journal::file_id made_id;
    switch (kismetdb_journal::create_log_file(path, made_id, create_err)) {
        case kismetdb_journal::create_result::created:
            break;
        case kismetdb_journal::create_result::exists:
            err = "something is already at that path, and Kismet won't log into it";
            return false;
        case kismetdb_journal::create_result::failed:
            err = "couldn't make the file (" + create_err + "); check that the directory "
                "exists and that Kismet can write to it";
            return false;
    }

    // Closing the last connection to a WAL checkpoints it and deletes the -wal, a planted one
    // too, into the file that's then removed; other side files Kismet didn't make stay, as
    // does a file swapped in for Kismet's.  The second connection goes first, so db is the last.
    auto abandon = [this, &path, &err, &made_id, &second](const std::string& why) {
        second.reset();
        if (db != nullptr)
            sqlite3_close_v2(db);
        db = nullptr;
        if (kismetdb_journal::made_file_state(path, made_id) != kismetdb_journal::made_file::replaced)
            unlink(path.c_str());
        err = why;
        return false;
    };

    constexpr auto replaced_why = "the file Kismet made was moved or replaced as the new log was "
        "set up; something else is writing to the log directory";

    {
        // Another program that opens the file as it's made only holds it for a moment
        kismetdb_journal::busy_wait w(busy_budget);
        if (!database_open(path, SQLITE_OPEN_FULLMUTEX) || database_upgrade_db() <= 0)
            return abandon("couldn't make its tables");

        // Let the caller report failures after releasing the rotation locks.
        if (packet_source_index && sqlite3_exec(db, kismetdb_packet_query::packets_source_index_sql,
                    nullptr, nullptr, nullptr) != SQLITE_OK)
            return abandon(fmt::format("couldn't create the packet source index ({})", sqlite3_errmsg(db)));

        // Expiry uses the seconds prefix. Replay reads both columns in order.
        if (data_time_index && sqlite3_exec(db, "CREATE INDEX data_ts ON data (ts_sec, ts_usec)",
                    nullptr, nullptr, nullptr) != SQLITE_OK)
            return abandon(fmt::format("couldn't create the data time index ({})", sqlite3_errmsg(db)));
    }

    if (kismetdb_journal::made_file_state(path, made_id) != kismetdb_journal::made_file::written)
        return abandon(replaced_why);

    // In the default journal mode sqlite has removed its -journal by now, and made no -wal
    foreign = kismetdb_journal::foreign_side_files(path, side_files::none);
    if (!foreign.empty())
        return abandon("Kismet didn't make " + foreign + ", which appeared as the new log was "
                "made; something else is writing to the log directory");

    // The WAL's second connection opens the path now, while no -wal holds anything of the
    // log's, and is used only once its write lock is shown to be the log's own
    if (journal_cfg == kismetdb_journal::journal_mode::wal) {
        second = kismetdb_journal::open_second(path, second_err);

        if (second != nullptr) {
            switch (kismetdb_journal::same_file(db, second.get(), busy_budget, second_err)) {
                case kismetdb_journal::same_file_result::same:
                    break;
                case kismetdb_journal::same_file_result::other:
                    return abandon(replaced_why);
                case kismetdb_journal::same_file_result::unchecked:
                    second.reset();
                    break;
            }
        }
    }

    journal_err.clear();
    mode = kismetdb_journal::apply_mode(db, journal_cfg, kismetdb_journal::log_file::created,
            journal_err);

    // A log that fell back to persist has no use for one
    if (mode.mode != kismetdb_journal::journal_mode::wal) {
        second.reset();
        second_err.clear();
    } else if (second != nullptr && !kismetdb_journal::second_sees_wal(second.get(), second_err)) {
        second.reset();
    }

    // A WAL that holds anything before the first insert came from somewhere else
    foreign = kismetdb_journal::foreign_side_files(path, side_files::own);
    if (!foreign.empty())
        return abandon("Kismet didn't make " + foreign + ", which appeared as the new log was "
                "made; something else is writing to the log directory");

    // Last, so the side files were checked against the log's own owner
    if (kismetdb_journal::made_file_state(path, made_id) != kismetdb_journal::made_file::written)
        return abandon(replaced_why);

    // Right after that check, so another file put there since isn't removed
    if (log_ephemeral)
        unlink(path.c_str());

    const auto begin_err = start_journal(mode);
    if (!begin_err.empty())
        journal_err += (journal_err.empty() ? "" : "; ") + begin_err;

    // An ephemeral log has no path to check from now on
    set_file_watch(std::make_shared<kismetdb_journal::log_file_watch>(path, made_id, !log_ephemeral));

    return true;
}

void kis_database_logfile::set_file_watch(std::shared_ptr<kismetdb_journal::log_file_watch> w) {
    std::lock_guard<std::mutex> lk(file_watch_mutex);
    file_watch = std::move(w);
}

uint64_t kis_database_logfile::path_moved_since() const {
    std::shared_ptr<kismetdb_journal::log_file_watch> w;
    {
        std::lock_guard<std::mutex> lk(file_watch_mutex);
        w = file_watch;
    }

    return w != nullptr ? w->moved_since() : 0;
}

void kis_database_logfile::check_log_dir(const std::string& path) {
    const auto slash = path.find_last_of('/');
    const auto dir = slash == std::string::npos ? std::string{"."} : path.substr(0, slash + 1);

    if (dir == checked_log_dir)
        return;
    checked_log_dir = dir;

    const auto exposure = kismetdb_journal::dir_exposure(path);

    // Such as sudo from a home directory: only its owner could move the logs
    if (exposure.risk == kismetdb_journal::dir_risk::other_owner)
        _MSG_INFO("The kismetdb log directory {}, who can move or replace the logs in it.",
                exposure.why);
    else if (exposure.risk == kismetdb_journal::dir_risk::writable)
        _MSG_ERROR("The kismetdb log directory {}.  Other users could change the log, or "
                "plant files that sqlite takes into it; keep log directories writable only "
                "by the user running Kismet.", exposure.why);
}

void kis_database_logfile::install_checkpointer(kismetdb_journal::connection_ptr h) {
    sqlite3 *old;
    {
        std::lock_guard<std::mutex> lk(checkpoint_mutex);
        old = checkpoint_db;
        checkpoint_db = h.release();
        checkpoint_taken = false;
    }

    // Swapped under the mutex, so the commit timer no longer has it
    sqlite3_close_v2(old);
}

sqlite3 *kis_database_logfile::take_checkpointer() {
    std::lock_guard<std::mutex> lk(checkpoint_mutex);
    auto h = checkpoint_db;
    checkpoint_db = nullptr;
    checkpoint_taken = h != nullptr;
    return h;
}

void kis_database_logfile::restore_checkpointer(sqlite3 *h) {
    if (h == nullptr)
        return;

    {
        std::lock_guard<std::mutex> lk(checkpoint_mutex);
        if (checkpoint_db == nullptr) {
            checkpoint_db = h;
            checkpoint_taken = false;
            return;
        }
    }

    // Only rotate_log() and close_log() take it, one at a time; nothing replaced it
    sqlite3_close_v2(h);
}

std::chrono::steady_clock::duration kis_database_logfile::note_held(
        std::chrono::steady_clock::time_point now) {
    const auto since = commit_held_since.load();

    if (since == std::chrono::steady_clock::time_point{}) {
        commit_held_since = now;
        return std::chrono::steady_clock::duration::zero();
    }

    return now - since;
}

void kis_database_logfile::hold_ended() {
    commit_held_since = std::chrono::steady_clock::time_point{};
    hold_dropped = false;
}

int64_t kis_database_logfile::page_size() {
    const auto p = kismetdb_journal::known_page_size(db, journal_page_size.load());

    if (p > 0)
        journal_page_size = p;

    return p;
}

// Every logging.kismetdb.commit_interval seconds: commit and begin the next transaction.  In
// WAL mode, every checkpoint_commits commits, the second connection copies the bulk of the WAL
// while writers carry on, then the writer copies the rest between two transactions, the only
// point the WAL can start over.
void kis_database_logfile::transaction_tick() {
    using namespace kismetdb_journal;

    struct cycle_result {
        commit_result commit;
        // How long the commit has been held, and whether that went past the limits and the
        // transaction was rolled back
        std::chrono::steady_clock::duration held{};
        int64_t held_bytes = 0;
        bool dropped = false;
        int begin_rc = SQLITE_OK;
        std::string begin_err;
        std::optional<checkpoint_result> ckpt;
        int64_t page_size = 0;
    };

    // COMMIT, a checkpoint if asked, and the next BEGIN, with no other writer's statement
    // between them; the caller holds a writer guard
    auto cycle = [this](bool with_checkpoint) {
        cycle_result r;
        connection_lock clk(db);

        in_transaction_sync = true;
        // Qualified, or the class's own begin() (a tracked map's) would be found first
        r.commit = kismetdb_journal::commit(db, commit_busy_budget);

        if (r.commit.state == commit_state::held) {
            r.held = note_held(std::chrono::steady_clock::now());
            r.held_bytes = cache_bytes(db);

            std::string rollback_err;
            if (hold_exhausted(r.held, r.held_bytes)) {
                if (kismetdb_journal::rollback(db, rollback_err) == SQLITE_OK) {
                    r.dropped = true;
                    commit_held_since = std::chrono::steady_clock::time_point{};
                    hold_dropped = true;
                } else {
                    r.commit.err += "; couldn't roll it back past the hold limits: " + rollback_err;
                }
            }
        } else {
            hold_ended();
        }

        if (with_checkpoint && r.commit.state != commit_state::held) {
            r.ckpt = kismetdb_journal::checkpoint(db, SQLITE_CHECKPOINT_PASSIVE,
                    std::chrono::milliseconds(0));
            r.page_size = page_size();
        }
        r.begin_rc = kismetdb_journal::begin(db, r.begin_err);
        in_transaction_sync = false;

        return r;
    };

    std::string path;
    journal_mode journal = journal_mode::wal;
    cycle_result first;
    std::optional<cycle_result> second;
    std::optional<checkpoint_result> bulk;
    std::shared_ptr<log_file_watch> watch;

    {
        db_writer_guard writer_lk(this);
        if (!db_enabled || db == nullptr)
            return;

        path = ds_dbfile;
        journal = journal_active;
        watch = file_watch;
        first = cycle(false);
    }

    // One lstat a tick: in WAL mode sqlite doesn't notice its file being moved
    if (watch != nullptr && watch->check(false))
        report_moved(*watch);

    // Held commits count too, so once one is due the next commit that goes through checkpoints
    if (commits_since_checkpoint < checkpoint_commits)
        commits_since_checkpoint++;

    if (journal == journal_mode::wal && first.commit.state != commit_state::held &&
            commits_since_checkpoint >= checkpoint_commits) {
        commits_since_checkpoint = 0;
        bool taken;
        {
            std::lock_guard<std::mutex> lk(checkpoint_mutex);
            if (checkpoint_db != nullptr)
                bulk = kismetdb_journal::checkpoint(checkpoint_db, SQLITE_CHECKPOINT_PASSIVE,
                        std::chrono::milliseconds(0));
            taken = checkpoint_taken;
        }

        // While a rotation has the second connection, the catch-up would copy the whole WAL
        // on the writer's; a rotation in between has its own file and checkpoints
        if (!taken) {
            db_writer_guard writer_lk(this);

            if (db_enabled && db != nullptr && ds_dbfile == path)
                second = cycle(true);
        }
    }

    const auto now = std::chrono::steady_clock::now();

    if (commit_report_reset.exchange(false))
        commit_report.reset();

    auto report = [&](const cycle_result& r) {
        switch (r.commit.state) {
            case commit_state::committed: {
                // The failures were on this file, or on the one before it, which a rotation
                // saved before starting this one
                const auto s = commit_report.saved();
                const auto n = s.failures;
                if (n > 0 && s.lost)
                    _MSG_INFO("The kismetdb log '{}' is saving again, after {} failed "
                            "attempt{}; the data those attempts lost isn't in it",
                            commit_fail_path, n, n == 1 ? "" : "s");
                else if (n > 0)
                    _MSG_INFO("Saved the kismetdb log '{}' again, after {} failed attempt{}",
                            commit_fail_path, n, n == 1 ? "" : "s");
                break;
            }
            case commit_state::held: {
                commit_fail_path = path;
                auto n = commit_report.held(now);
                const auto unsaved = std::chrono::duration_cast<std::chrono::seconds>(r.held).count() + commit_interval_s;

                if (r.dropped) {
                    _MSG_ERROR("The kismetdb log '{}' couldn't be saved for {} seconds ({}), and "
                            "Kismet dropped what was logged in that time ({} MB held in memory) "
                            "rather than keep it any longer; it keeps logging.  Data held for "
                            "over {} seconds or {} MB is dropped.", path, unsaved, r.commit.err,
                            r.held_bytes / (1024 * 1024), max_hold.count(),
                            max_hold_bytes / (1024 * 1024));
                    // What these failures held is gone, not saved later
                    commit_report.reset();
                    break;
                }

                if (n == 0)
                    break;

                _MSG_ERROR("Couldn't save the last {} seconds of the kismetdb log '{}' ({} "
                        "failed attempt{} since the last message): {}.  {}", unsaved, path, n,
                        n == 1 ? "" : "s", r.commit.err,
                        journal == journal_mode::persist && r.commit.rc == SQLITE_BUSY ?
                        "Another program is reading the log (such as a kismetdb tool), which "
                        "stops saving in persist mode; Kismet keeps the data in memory until "
                        "that program finishes, for up to " + std::to_string(max_hold.count()) +
                        " seconds." :
                        fmt::format("Kismet keeps the data and tries again every {} "
                            "seconds.", commit_interval_s));
                break;
            }
            case commit_state::lost: {
                commit_fail_path = path;
                auto n = commit_report.lost(now);
                if (n > 0)
                    _MSG_ERROR("The kismetdb log '{}' couldn't save, and lost, what was logged "
                            "in the last {} seconds ({} time{} since the last message): {}", path,
                            commit_interval_s, n, n == 1 ? "" : "s", r.commit.err);
                break;
            }
        }

        if (r.begin_rc == SQLITE_OK) {
            begin_report.succeeded();
        } else {
            auto n = begin_report.failed(now);
            if (n > 0)
                _MSG_ERROR("The kismetdb log '{}' couldn't start a transaction ({} time{} since "
                        "the last message): {}; until it can, everything is saved as it's "
                        "logged, which is slower", path, n, n == 1 ? "" : "s", r.begin_err);
        }
    };

    report(first);
    if (second.has_value())
        report(*second);

    // Devices logged only in a dropped transaction would be missing from the file until they
    // change again.  They're written once saving works again: into a transaction that's still
    // held they'd only fill the cache to the limit and be dropped again.  The datasources
    // follow on their own timer.
    if (first.dropped || (second.has_value() && second->dropped))
        devices_dropped = true;

    const bool saved = first.commit.state == commit_state::committed &&
        (!second.has_value() || second->commit.state == commit_state::committed);

    if (saved && devices_dropped.exchange(false))
        devicetracker->databaselog_write_all_devices();

    if (!second.has_value() || !second->ckpt.has_value())
        return;

    if (wal_growth_path != path) {
        wal_growth = wal_watch{};
        wal_growth_path = path;
    }

    // A pcapng download holding the WAL back with no second connection to count its frames:
    // go by the size of the -wal
    const auto state = wal_state(*second->ckpt, bulk);
    auto growth = wal_watch::verdict::quiet;

    if (state.rc == SQLITE_LOCKED && state.log_frames < 0) {
        // The -wal at a moved log's path isn't known to be its own
        if (watch != nullptr && watch->moved())
            return;

        const auto sz = wal_file_size(path);
        if (sz.has_value())
            growth = wal_growth.held_back(*sz, now);
    } else {
        growth = wal_growth.update(state, second->page_size, now);
    }

    switch (growth) {
        case wal_watch::verdict::warn:
            _MSG_ERROR("The kismetdb log's '{}-wal' file holds {} MB that can't be copied into "
                    "'{}' while something is still reading the log: another program, or a "
                    "pcapng download from the log.  It keeps growing until that reader is "
                    "done.", path, wal_growth.bytes() / (1024 * 1024), path);
            break;
        case wal_watch::verdict::cleared:
            _MSG_INFO("The kismetdb log's '{}-wal' file is being copied into the log again",
                    path);
            break;
        default:
            break;
    }
}

bool kis_database_logfile::request_rotate(std::string& err) {
    // Without a numbered template there's no timer to take the request
    if (!db_enabled || rotate_timer < 0) {
        err = db_enabled ? "the logging.template has no %i to number another kismetdb file" :
            "the kismetdb log is not open";
        return false;
    }

    if (rotate_disabled) {
        err = "the logging.template can't make another kismetdb file name";
        return false;
    }

    rotate_requested = true;
    return true;
}

sqlite3 *kis_database_logfile::acquire_stream_handle() {
    std::lock_guard<std::mutex> lk(stream_handle_mutex);

    if (db == nullptr)
        return nullptr;

    stream_handle_users[db]++;
    return db;
}

void kis_database_logfile::release_stream_handle(sqlite3 *h) {
    if (h == nullptr)
        return;

    retired_handle retired;

    {
        std::lock_guard<std::mutex> lk(stream_handle_mutex);

        auto u = stream_handle_users.find(h);
        if (u == stream_handle_users.end() || --u->second > 0)
            return;

        stream_handle_users.erase(u);

        auto r = retired_handles.find(h);
        if (r == retired_handles.end())
            return;

        retired = r->second;
        retired_handles.erase(r);
    }

    // The last download of a finished file; nothing else has the handle now
    report_finished(retired.path, retired.log_uuid, retired.reason,
            close_finished(h, retired.watch), retired.watch);
}

kis_database_logfile::finished_file kis_database_logfile::close_finished(sqlite3 *h,
        const std::shared_ptr<kismetdb_journal::log_file_watch>& watch) {
    finished_file f;

    // A path that can't be checked now is taken as moved: there's no later look
    f.moved = watch != nullptr && watch->check(true);
    f.finish = kismetdb_journal::finish(h, close_busy_budget,
            f.moved ? kismetdb_journal::log_path::moved : kismetdb_journal::log_path::at_path);

    if (watch != nullptr)
        watch->finished();

    f.closed = sqlite3_close_v2(h) == SQLITE_OK;

    return f;
}

void kis_database_logfile::report_moved(kismetdb_journal::log_file_watch& watch) {
    if (!watch.moved() || !watch.claim_report())
        return;

    close_error(fmt::format("The kismetdb log '{}' was moved or replaced while Kismet was "
                "writing it; something else is changing files in the log directory.  What "
                "Kismet logged is in its own file, under whatever name that has now; Kismet "
                "won't finish, announce or remove anything at '{}', which isn't its log.",
                watch.path(), watch.path()));
}

void kis_database_logfile::report_finished(const std::string& path, const uuid& in_log_uuid,
        const std::string& reason, const finished_file& f,
        const std::shared_ptr<kismetdb_journal::log_file_watch>& watch) {
    if (f.moved && watch != nullptr) {
        report_moved(*watch);

        if (!f.finish.err.empty())
            close_error(fmt::format("The kismetdb log moved from '{}' couldn't be finished ({}).  "
                        "Part of what it logged may be left in its -wal file, which Kismet "
                        "doesn't remove: the one moved with it, or '{}-wal' if only the log was "
                        "moved, where it now goes with whatever is at that path.",
                        path, f.finish.err, path));

        if (!f.closed)
            _MSG_ERROR("Failed to close the kismetdb log moved from '{}'", path);

        return;
    }

    if (f.finish.wal_left)
        close_error(fmt::format("The kismetdb log '{}' is still open in another program, so it "
                    "couldn't be made a single file ({}).  Keep '{}-wal' with it: that file "
                    "holds part of the log.", path, f.finish.err, path));
    else if (!f.finish.single_file)
        _MSG_ERROR("Couldn't remove the journal of kismetdb log '{}': {}", path, f.finish.err);

    if (!f.closed) {
        _MSG_ERROR("Failed to close kismetdb log '{}'", path);
        return;
    }

    if (f.finish.wal_left)
        _MSG_INFO("Finished kismetdb log '{}', with its '{}'", path, kismetdb_journal::wal_path(path));
    else
        _MSG_INFO("Finished kismetdb log '{}'", path);

    // Whatever moves or archives finished files needs the -wal too
    publish_log_finished(in_log_uuid, path, reason, f.finish.wal_left);
}

bool kis_database_logfile::retire_handle(sqlite3 *h, const std::string& path,
        const uuid& log_uuid, const std::string& reason,
        const std::shared_ptr<kismetdb_journal::log_file_watch>& watch) {
    if (h == nullptr)
        return false;

    std::lock_guard<std::mutex> lk(stream_handle_mutex);

    if (stream_handle_users.find(h) != stream_handle_users.end()) {
        retired_handles[h] = retired_handle{path, log_uuid, reason, watch};
        return false;
    }

    return true;
}

// Packets nearly always come from the same few sources, so keep the last formatted uuid
static std::string cached_uuid_string(const uuid& u) {
    static thread_local uuid last_uuid;
    static thread_local std::string last_str;

    if (last_str.empty() || !(last_uuid == u)) {
        last_uuid = u;
        last_str = u.uuid_to_string();
    }

    return last_str;
}

// Prepare a cached insert on first use; the caller holds the statement's mutex and a
// writer guard, so the database can't close underneath it.  On failure the error is
// returned for the caller to report once it has released the mutex.
sqlite3_stmt *kis_database_logfile::prepare_cached(sqlite3_stmt *& stmt, const char *sql,
        std::string& err) {
    if (stmt != nullptr)
        return stmt;

    if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        err = sqlite3_errmsg(db);
        sqlite3_finalize(stmt);
        stmt = nullptr;
    }

    return stmt;
}

// Called with the lifetime lock held exclusively, so no writer is using the statements
void kis_database_logfile::finalize_cached() {
    kis_lock_guard<kis_mutex> dlk(data_stmt_mutex, "kismetdb finalize data");

    sqlite3_finalize(packet_stmt);
    packet_stmt = nullptr;
    sqlite3_finalize(data_stmt);
    data_stmt = nullptr;
}

// Bind text or a blob with its full length; sqlite rejects anything over its length limit
// (SQLITE_TOOBIG) instead of the length being truncated to an int
static bool bind_text_checked(sqlite3_stmt *stmt, int pos, std::string_view s,
        sqlite3_destructor_type d) {
    return sqlite3_bind_text64(stmt, pos, s.data(), s.size(), d, SQLITE_UTF8) == SQLITE_OK;
}

static bool bind_blob_checked(sqlite3_stmt *stmt, int pos, std::string_view s,
        sqlite3_destructor_type d) {
    return sqlite3_bind_blob64(stmt, pos, s.data(), s.size(), d) == SQLITE_OK;
}

const char *kis_database_logfile::rotate_hold_text(rotate_hold h) {
    switch (h) {
        case rotate_hold::old_devices:
            return "writing the devices to the old file (waits for a device log pass already running)";
        case rotate_hold::log_tracker:
            return "the log tracker was busy";
        case rotate_hold::writers:
            return "other kismetdb writers kept the log busy";
        case rotate_hold::finishing_old:
            return "committing the old file's last transaction";
        case rotate_hold::opening:
            return "opening the new file";
        case rotate_hold::open_failed:
            return "the new file couldn't be opened";
        default:
            return "the rotation timer is running late";
    }
}

void kis_database_logfile::rotate_overdue_clear() {
    rotate_due = std::chrono::steady_clock::time_point{};
    rotate_held = rotate_hold::none;
    rotate_attempts = 0;
    rotate_timer_late_s = 0;
    rotate_overdue_since = 0;
}

void kis_database_logfile::rotate_tick() {
    // How late this run is, from when the last one returned, so a long rotation doesn't
    // count as the timer running late
    const auto now = std::chrono::steady_clock::now();
    const auto late = rotate_last_tick == std::chrono::steady_clock::time_point{} ?
        std::chrono::steady_clock::duration::zero() :
        now - rotate_last_tick - std::chrono::seconds(1);

    struct tick_end {
        std::chrono::steady_clock::time_point& t;
        ~tick_end() { t = std::chrono::steady_clock::now(); }
    } end_mark{rotate_last_tick};

    if (!db_enabled)
        return;

    // file_due() is false while a failed open waits to retry, and the file is still late
    const bool due = file_due();
    const bool pending = rotate_due != std::chrono::steady_clock::time_point{};

    if (!due && !pending)
        return;

    if (!pending) {
        rotate_due = now;
        rotate_overdue_since = static_cast<uint64_t>(time(0));
    } else {
        const auto late_s = std::chrono::duration_cast<std::chrono::seconds>(late).count();
        if (late_s > rotate_timer_late_s)
            rotate_timer_late_s = late_s;
    }

    if (!due)
        return;

    const auto opened = file_opened.load();

    rotate_attempts++;
    rotate_log();
    rotate_stage = rotate_hold::none;

    if (file_opened.load() != opened) {
        // Up to the new file opening, not the device dump into it that follows
        const auto waited = std::chrono::duration_cast<std::chrono::seconds>(
                file_opened.load() - rotate_due).count();
        if (waited >= 10)
            _MSG_INFO("Started the new kismetdb log {} seconds after it was due, after {} "
                    "attempt{}", waited, rotate_attempts.load(), rotate_attempts > 1 ? "s" : "");
        rotate_overdue_clear();
        return;
    }

    // The template ran out of names; rotate_log() said so, and nothing is due any more
    if (rotate_disabled) {
        rotate_overdue_clear();
        return;
    }

    // A rotate request that didn't get its new file (the locks were busy, or opening it
    // failed) stays pending
    if (rotate_reason == "api" && db_enabled)
        rotate_requested = true;
}

void kis_database_logfile::rotate_watch() {
    // Warn once a due file is this late, and again this often while it stays late
    constexpr time_t overdue_warn = 10;
    constexpr time_t overdue_rewarn = 30;

    const auto since = static_cast<time_t>(rotate_overdue_since.load());

    if (since == 0 || !db_enabled) {
        rotate_warned = 0;
        return;
    }

    const auto now = time(0);

    if (now - since < overdue_warn || (rotate_warned != 0 && now - rotate_warned < overdue_rewarn))
        return;

    rotate_warned = now;

    // What a running attempt is doing, else what held up the last one
    const auto stage = rotate_stage.load();
    const auto attempts = rotate_attempts.load();
    const auto late_s = rotate_timer_late_s.load();

    _MSG_ERROR("Starting the next kismetdb log is {} seconds overdue: {} ({} attempt{}{}); still "
            "logging to '{}'", now - since,
            rotate_hold_text(stage != rotate_hold::none ? stage : rotate_held.load()),
            attempts, attempts == 1 ? "" : "s",
            late_s >= 2 ? fmt::format(", the rotation timer ran up to {} seconds late", late_s) : "",
            get_log_path());
}

bool kis_database_logfile::file_due() {
    if (rotate_disabled || std::chrono::steady_clock::now() < rotate_retry.load())
        return false;

    if (rotate_requested.exchange(false)) {
        rotate_reason = "api";
        return true;
    }

    if (max_duration.count() != 0 &&
            std::chrono::steady_clock::now() - file_opened.load() >= max_duration) {
        rotate_reason = "duration";
        return true;
    }

    if (max_size != 0) {
        // The size of the database as this connection sees it, so the open transaction
        // counts too; the .kismet itself only grows when a transaction ends, or in WAL mode
        // when the WAL is copied into it
        db_writer_guard writer_lk(this);

        if (!db_enabled || db == nullptr)
            return false;

        const auto size = current_size();

        // A new file starts with every device in it; it has to gain some data of its own
        // before the size can start another one
        if (size >= max_size && size >= fresh_size + max_size / 4) {
            rotate_reason = "size";
            return true;
        }
    }

    return false;
}

// Size of the current file as this connection sees it; the caller holds a writer guard
uint64_t kis_database_logfile::current_size() {
    if (db == nullptr)
        return 0;

    const auto pages = kismetdb_journal::pragma_int(db, "PRAGMA page_count");
    const auto page = page_size();

    if (pages <= 0 || page <= 0)
        return 0;

    return static_cast<uint64_t>(pages) * static_cast<uint64_t>(page);
}

void kis_database_logfile::rotate_log() {
    // Runs on the rotation timer.  close_log() clears db_enabled, then removes this timer
    // and waits for it to return, so every wait below gives up once db_enabled is false.

    auto logtracker = Globalreg::fetch_global_as<log_tracker>();
    if (logtracker == nullptr || builder == nullptr)
        return;

    const auto old_path = get_log_path();
    const auto new_path = logtracker->expand_template(get_log_template(), builder->get_log_class());

    // Out of numbered names, or the name is taken; the template won't make another later
    if (new_path.empty() || new_path == old_path) {
        rotate_disabled = true;
        _MSG_ERROR("The logging.template can't make another kismetdb file name; continuing to "
                "log to '{}' without starting new files", old_path);
        return;
    }

    // Bring the devices up to date in the file we're about to close; this waits for a
    // device log pass already running
    rotate_stage = rotate_hold::old_devices;
    devicetracker->databaselog_write_devices();
    rotate_stage = rotate_hold::log_tracker;

    // Taken before the locks below, as a tick holds it through its bulk checkpoint; given
    // back if the rotation doesn't go ahead
    struct checkpointer_hold {
        kis_database_logfile *log;
        sqlite3 *h;

        ~checkpointer_hold() { log->restore_checkpointer(h); }

        void close() {
            sqlite3_close_v2(h);
            h = nullptr;
        }
    } old_ckpt{this, take_checkpointer()};

    auto give_up = [this](std::chrono::steady_clock::time_point deadline) {
        return !db_enabled || std::chrono::steady_clock::now() > deadline;
    };

    // The log record's path and uuid follow the file, and /logging/active reads them under
    // the log tracker's mutex.  log_tracker::close_log() holds that mutex while it waits
    // for this timer, so only try for it.
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    std::unique_lock<kis_mutex> tracker_lk(logtracker->get_tracker_mutex(), std::defer_lock);
    while (!tracker_lk.try_lock()) {
        if (give_up(deadline)) {
            rotate_held = rotate_hold::log_tracker;
            return;
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }

    rotate_stage = rotate_hold::writers;

    {
        std::lock_guard<std::mutex> gate_lk(rotate_gate_mutex);
        rotate_gate = true;
    }

    auto open_gate = [this]() {
        {
            std::lock_guard<std::mutex> gate_lk(rotate_gate_mutex);
            rotate_gate = false;
        }
        rotate_gate_cv.notify_all();
    };

    // The packet writer waits at the gate; anything else only holds the lock for a moment.
    // try_lock never queues, so no writer ever waits on a rotation while it holds some
    // other lock, and a busy moment only delays the file by a second.
    std::unique_lock<std::shared_mutex> lifetime_lk(db_lifetime_mutex, std::defer_lock);
    deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (!lifetime_lk.try_lock()) {
        if (give_up(deadline)) {
            rotate_held = rotate_hold::writers;
            open_gate();
            return;
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }

    rotate_stage = rotate_hold::finishing_old;

    bool rotated = false;

    if (!db_enabled || db == nullptr) {
        lifetime_lk.unlock();
        tracker_lk.unlock();
        open_gate();
        return;
    }

    auto old_db = db;
    const auto old_uuid = database_get_db_uuid();
    const auto old_log_uuid = get_log_uuid();
    const auto old_watch = file_watch;

    kismetdb_journal::commit_result old_commit;
    std::chrono::steady_clock::duration old_held{};
    int64_t old_held_bytes = 0;
    bool old_exhausted = false;
    {
        kismetdb_journal::connection_lock clk(old_db);
        old_commit = kismetdb_journal::commit(old_db, commit_busy_budget);

        if (old_commit.state == kismetdb_journal::commit_state::held) {
            const auto now = std::chrono::steady_clock::now();
            const auto due_for = rotate_due != std::chrono::steady_clock::time_point{} ?
                now - rotate_due : std::chrono::steady_clock::duration::zero();
            old_held = kismetdb_journal::rotation_hold(note_held(now), due_for, hold_dropped);
            old_held_bytes = kismetdb_journal::cache_bytes(old_db);
            old_exhausted = kismetdb_journal::hold_exhausted(old_held, old_held_bytes);
        } else {
            hold_ended();
        }
    }

    // Another program reading the old file (persist mode) keeps its last data from being
    // saved; keep logging to it and try again, within the hold limits.  Past them, the held
    // data is dropped once the new file is open.
    if (old_commit.state == kismetdb_journal::commit_state::held && !old_exhausted) {
        lifetime_lk.unlock();
        tracker_lk.unlock();
        open_gate();

        rotate_retry = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        rotate_held = rotate_hold::finishing_old;
        return;
    }

    // The cached inserts belong to the old handle, and it can't close while they're open;
    // they're prepared again on whichever handle is kept
    finalize_cached();

    std::string journal_err;
    kismetdb_journal::mode_result new_journal;
    bool old_close_now = false;
    bool old_dropped = false;
    std::string old_rollback_err;
    std::string open_err, new_second_err;
    kismetdb_journal::connection_ptr new_second;

    // open_new_file() works on db
    db = nullptr;
    rotate_stage = rotate_hold::opening;

    if (open_new_file(new_path, kismetdb_journal::rotate_open_busy_budget, new_journal,
                journal_err, open_err, new_second, new_second_err)) {
        // The old file's second connection has to be gone before it can leave WAL mode, and
        // before it's retired; when no new file starts, the same one is given back, as the
        // old path may not hold the old file any more
        old_ckpt.close();

        // Before the old handle is retired: once it is, a download ending closes it
        if (old_exhausted) {
            kismetdb_journal::connection_lock clk(old_db);
            old_dropped = kismetdb_journal::rollback(old_db, old_rollback_err) == SQLITE_OK;
        }

        // A download still reading the old file finishes and closes it when it ends;
        // otherwise that's done below, once the writers are running again
        old_close_now = retire_handle(old_db, old_path, old_log_uuid, rotate_reason, old_watch);

        set_int_log_path(new_path);

        // With the handle, so an alert download reads these for the file it gets
        file_opened_wall = time(nullptr);
        file_rotated = true;
        packets_expired_before = 0;

        // Like the first file, the log record carries the current file's uuid
        auto dbuuid = database_get_db_uuid();
        if (!dbuuid.error)
            set_int_log_uuid(dbuuid);

        rotated = true;
    } else {
        {
            kis_lock_guard<kis_mutex> dlk(ds_mutex, "kismetdb rotate restore");
            db = old_db;
            ds_dbfile = old_path;
            ds_db_uuid = old_uuid;
        }

        // What went wrong with a new file that was abandoned is in open_err
        journal_err.clear();
        std::string begin_err;
        if (kismetdb_journal::begin(db, begin_err) != SQLITE_OK)
            journal_err = "couldn't start a transaction: " + begin_err;
    }

    lifetime_lk.unlock();
    tracker_lk.unlock();

    // The file being logged to, new or kept
    if (rotated)
        install_checkpointer(std::move(new_second));
    else
        restore_checkpointer(std::exchange(old_ckpt.h, nullptr));

    const auto old_held_s = std::chrono::duration_cast<std::chrono::seconds>(old_held).count();

    if (old_commit.state == kismetdb_journal::commit_state::lost)
        _MSG_ERROR("The kismetdb log '{}' couldn't save, and lost, what was logged since it was "
                "last saved: {}", old_path, old_commit.err);
    else if (old_dropped)
        _MSG_ERROR("The kismetdb log '{}' couldn't be saved for {} seconds ({}); Kismet dropped "
                "what was logged since it was last saved ({} MB held in memory) so the next "
                "file can start", old_path, old_held_s, old_commit.err,
                old_held_bytes / (1024 * 1024));
    else if (rotated && old_exhausted)
        _MSG_ERROR("The kismetdb log '{}' couldn't be saved for {} seconds ({}), and couldn't "
                "drop what was logged since it was last saved either ({}); the next file has "
                "started, and that data is lost as the old file closes", old_path, old_held_s,
                old_commit.err, old_rollback_err);

    // The tick's run of failures was on the old file, whose unsaved data is now gone
    if (rotated && old_commit.state != kismetdb_journal::commit_state::committed)
        commit_report_reset = true;

    if (rotated)
        report_wal_unavailable(new_path, new_journal);

    if (!journal_err.empty())
        _MSG_ERROR("kismetdb log '{}': {}", rotated ? new_path : old_path, journal_err);

    if (rotated && !new_second_err.empty())
        _MSG_ERROR("kismetdb log '{}' couldn't open a second connection for its WAL "
                "checkpoints ({}); they'll run on the logging connection instead",
                new_path, new_second_err);

    if (!rotated) {
        open_gate();

        // Such as a full disk; don't try, and complain, every second
        rotate_retry = std::chrono::steady_clock::now() + std::chrono::seconds(60);
        rotate_held = rotate_hold::open_failed;
        _MSG_ERROR("Failed to open new kismetdb log '{}' ({}); continuing to log to '{}', and "
                "trying again in 60 seconds", new_path, open_err, old_path);
        return;
    }

    file_opened = std::chrono::steady_clock::now();
    fresh_size = 0;

    // No longer overdue, though the devices still go into the new file below
    rotate_overdue_since = 0;
    rotate_stage = rotate_hold::none;

    _MSG_INFO("Rotating to new kismetdb log '{}'", new_path);
    check_log_dir(new_path);

    // The datasources go in before the packet writer resumes, so no packet in the new file
    // names a source it doesn't have
    auto datasourcetracker = Globalreg::fetch_global_as<datasource_tracker>();
    if (datasourcetracker != nullptr)
        datasourcetracker->databaselog_write_datasources();

    open_gate();

    // GPS and the system state are written by their owners on this event
    auto evt = eventbus->get_eventbus_event(event_log_open());
    eventbus->publish(evt);

    // Every device, not only those that changed since the last device log
    devicetracker->databaselog_write_all_devices();

    // The old file's final checkpoint can wait up to close_busy_budget for its readers, so
    // it's finished once the new file is set up; nothing else uses its handle
    if (old_close_now)
        report_finished(old_path, old_log_uuid, rotate_reason, close_finished(old_db, old_watch),
                old_watch);

    if (max_size == 0)
        return;

    {
        db_writer_guard writer_lk(this);
        if (!db_enabled)
            return;
        fresh_size = current_size();
    }

    if (fresh_size >= max_size / 2 && !fresh_size_warned) {
        fresh_size_warned = true;
        _MSG_ERROR("logging.kismetdb.max_mb is too small for the devices Kismet is tracking: a new "
                "kismetdb log already takes {} KB.  Each file will hold at least {} KB of "
                "new data before the next one starts.", fresh_size / 1024, max_size / 4 / 1024);
    }
}

// Bind a gps record's position, or zeros if there's no usable one
kis_database_logfile::db_gps::db_gps(const kis_gps_packinfo *gps) :
    ok{gps != nullptr && gps->gps_info_ok},
    lat{ok ? gps->lat : 0},
    lon{ok ? gps->lon : 0},
    alt{ok ? gps->alt : 0},
    speed{ok ? gps->speed : 0},
    heading{ok ? gps->heading : 0} { }

// A template so it can take the protected db_gps
template <typename G>
static void bind_gps(sqlite3_stmt *stmt, int& pos, const G& gps) {
    sqlite3_bind_double(stmt, pos++, gps.lat);
    sqlite3_bind_double(stmt, pos++, gps.lon);
    sqlite3_bind_double(stmt, pos++, gps.alt);
    sqlite3_bind_double(stmt, pos++, gps.speed);
    sqlite3_bind_double(stmt, pos++, gps.heading);
}

// Returns -1 on a failure and leaves the database open; open_log closes the log, a
// rotation keeps logging to the old file
int kis_database_logfile::database_upgrade_db() {
    // kis_lock_guard<kis_mutex> lk(ds_mutex, "kismetdb upgrade_db");

    std::string sql;
    int r;
    char *sErrMsg = NULL;

    if (db == NULL)
        return 0;

    sql =
        "CREATE TABLE devices ("

        "first_time INT, " // Time seen
        "last_time INT, "

        "devkey TEXT, " // Device key

        "phyname TEXT, " // Phy records
        "devmac TEXT, "

        "strongest_signal INT, " // Strongest signal

        "min_lat REAL, " // locational bounding rectangle
        "min_lon REAL, "
        "max_lat REAL, "
        "max_lon REAL, "

        "avg_lat REAL, " // Average location
        "avg_lon REAL, "

        "reported_min_lat REAL, " // Bounds and average of the location the device reports
        "reported_min_lon REAL, " // for itself (adsb, ais, remote id...), 0 if it doesn't
        "reported_max_lat REAL, "
        "reported_max_lon REAL, "
        "reported_avg_lat REAL, "
        "reported_avg_lon REAL, "

        "bytes_data INT, " // Amount of data seen on device

        "type TEXT, " // PHY specific type

        "device BLOB, " // Actual device

        "UNIQUE(phyname, devmac) ON CONFLICT REPLACE)";

    r = sqlite3_exec(db, sql.c_str(),
            [] (void *, int, char **, char **) -> int { return 0; }, NULL, &sErrMsg);

    if (r != SQLITE_OK) {
        _MSG("Kismet log was unable to create devices table in " + ds_dbfile + ": " +
                std::string(sErrMsg), MSGFLAG_ERROR);
        return -1;
    }

    // Shared with the unit tests, so their schema can't drift from the log's
    r = sqlite3_exec(db, kismetdb_packet_query::packets_table_sql,
            [] (void *, int, char **, char **) -> int { return 0; }, NULL, &sErrMsg);

    if (r != SQLITE_OK) {
        _MSG("Kismet log was unable to create packet table in " + ds_dbfile + ": " +
                std::string(sErrMsg), MSGFLAG_ERROR);
        return -1;
    }

    // Every file is created here, so with the option on every log Kismet writes has it
    if (packet_time_index) {
        r = sqlite3_exec(db, kismetdb_packet_query::packets_ts_index_sql, nullptr, nullptr, &sErrMsg);

        if (r != SQLITE_OK) {
            _MSG_ERROR("Kismet log was unable to create the packet time index in {}: {}", ds_dbfile,
                    sErrMsg != nullptr ? sErrMsg : sqlite3_errstr(r));
            sqlite3_free(sErrMsg);
            return -1;
        }
    }

    sql =
        "CREATE TABLE data ("

        "ts_sec INT, " // Timestamps
        "ts_usec INT, "

        "phyname TEXT, " // Packet name and phy
        "devmac TEXT, "

        "lat REAL, " // Location of kismet
        "lon REAL, "
        "alt REAL, "
        "speed REAL, "
        "heading REAL, "

        "reported_lat REAL, " // Location the device reported, 0 if none
        "reported_lon REAL, "
        "reported_alt REAL, "
        "reported_speed REAL, "
        "reported_heading REAL, "

        "datasource TEXT, " // UUID of data source

        "type TEXT, " // Type of arbitrary record

        "json BLOB, " // Arbitrary JSON record

        "signal INT " // signal
        ")";

    r = sqlite3_exec(db, sql.c_str(),
            [] (void *, int, char **, char **) -> int { return 0; }, NULL, &sErrMsg);

    if (r != SQLITE_OK) {
        _MSG("Kismet log was unable to create data table in " + ds_dbfile + ": " +
                std::string(sErrMsg), MSGFLAG_ERROR);
        return -1;
    }

    sql =
        "CREATE TABLE datasources ("

        "uuid TEXT, " // Unique ID

        "typestring TEXT, " // Normalized records
        "definition TEXT, "
        "name TEXT, "
        "interface TEXT, "

        "json BLOB, " // Full device dump

        "UNIQUE(uuid) ON CONFLICT REPLACE)";

    r = sqlite3_exec(db, sql.c_str(),
            [] (void *, int, char **, char **) -> int { return 0; }, NULL, &sErrMsg);

    if (r != SQLITE_OK) {
        _MSG("Kismet log was unable to create datasource table in " + ds_dbfile + ": " +
                std::string(sErrMsg), MSGFLAG_ERROR);
        return -1;
    }

    sql =
        "CREATE TABLE alerts ("

        "ts_sec INT, " // Timestamps
        "ts_usec INT, "

        "phyname TEXT, " // Alert phy
        "devmac TEXT, " // Primary device associated with alert

        "lat REAL, " // Location
        "lon REAL, "

        "header TEXT, " // Alert header/type

        "json BLOB " // Alert JSON record
        ")";

    r = sqlite3_exec(db, sql.c_str(),
            [] (void *, int, char **, char **) -> int { return 0; }, NULL, &sErrMsg);

    if (r != SQLITE_OK) {
        _MSG("Kismet log was unable to create alerts table in " + ds_dbfile + ": " +
                std::string(sErrMsg), MSGFLAG_ERROR);
        return -1;
    }

    sql =
        "CREATE TABLE messages ("

        "ts_sec INT, " // Timestamps

        "lat REAL, " // Location
        "lon REAL, "

        "msgtype TEXT, " // Message type

        "message TEXT " // message

        ")";

    r = sqlite3_exec(db, sql.c_str(),
            [] (void *, int, char **, char **) -> int { return 0; }, NULL, &sErrMsg);

    if (r != SQLITE_OK) {
        _MSG("Kismet log was unable to create messages table in " + ds_dbfile + ": " +
                std::string(sErrMsg), MSGFLAG_ERROR);
        return -1;
    }

    sql =
        "CREATE TABLE snapshots ("

        "ts_sec INT, " // Timestamps
        "ts_usec INT, "

        "lat REAL, " // Location
        "lon REAL, "

        "snaptype TEXT, " // Type of snapshot record

        "json BLOB " // Arbitrary record

        ")";

    r = sqlite3_exec(db, sql.c_str(),
            [] (void *, int, char **, char **) -> int { return 0; }, NULL, &sErrMsg);

    if (r != SQLITE_OK) {
        _MSG("Kismet log was unable to create messages table in " + ds_dbfile + ": " +
                std::string(sErrMsg), MSGFLAG_ERROR);
        return -1;
    }

    database_set_db_version(KISMETDB_LOG_VERSION);

    return 1;
}

void kis_database_logfile::handle_alert(std::shared_ptr<tracked_alert> alert) {
    log_alert(alert);
}

void kis_database_logfile::handle_message(std::shared_ptr<tracked_message> msg) {
    if (!db_enabled)
        return;

    // The location first: gps_tracker logs snapshots holding its own lock, so taking it
    // inside the writer guard is the opposite order
    std::shared_ptr<kis_gps_packinfo> loc;

    if (gpstracker != nullptr)
        loc = gpstracker->get_best_location();

    db_writer_guard writer_lk(this);
    if (!db_enabled)
        return;

    int r;
    std::string sql;
    sqlite3_stmt *msg_stmt;
    const char *msg_pz;

    sql =
        "INSERT INTO messages "
        "(ts_sec, "
        "lat, lon, "
        "msgtype, message) "
        "VALUES (?, ?, ?, ?, ?)";

    r = sqlite3_prepare(db, sql.c_str(), sql.length(), &msg_stmt, &msg_pz);

    if (r != SQLITE_OK) {
        _MSG("kis_database_logfile unable to prepare database insert for messages in " +
                ds_dbfile + ":" + std::string(sqlite3_errmsg(db)), MSGFLAG_ERROR);
        close_log();
        return;
    }

    unsigned int spos = 1;

    sqlite3_bind_int64(msg_stmt, spos++, time(0));

    if (loc != nullptr && loc->fix >= 2) {
        sqlite3_bind_double(msg_stmt, spos++, loc->lat);
        sqlite3_bind_double(msg_stmt, spos++, loc->lon);
    } else {
        sqlite3_bind_double(msg_stmt, spos++, 0);
        sqlite3_bind_double(msg_stmt, spos++, 0);
    }

    std::string msgtype;

    if (msg->get_flags() & MSGFLAG_INFO)
        msgtype = "INFO";
    else if (msg->get_flags() & MSGFLAG_ERROR)
        msgtype = "ERROR";
    else if (msg->get_flags() & MSGFLAG_DEBUG)
        msgtype = "DEBUG";
    else if (msg->get_flags() & MSGFLAG_FATAL)
        msgtype = "FATAL";

    sqlite3_bind_text(msg_stmt, spos++, msgtype.c_str(), msgtype.length(), SQLITE_TRANSIENT);

    // Reporting an oversized message would come straight back here, so it's dropped
    if (!bind_text_checked(msg_stmt, spos++, msg->get_message(), SQLITE_TRANSIENT)) {
        sqlite3_finalize(msg_stmt);
        return;
    }

#if 0
    kis_unique_lock<kis_mutex> dblock(ds_mutex, std::defer_lock, "kismetdb handle_message");
    db_lock_with_sync_check(dblock, return);
#endif

    std::string step_err;
    r = kismetdb_journal::step(msg_stmt, write_busy_budget, step_err);

    // An oversized message is dropped, as above
    if (r != SQLITE_DONE && r != SQLITE_TOOBIG) {
        close_log();
        _MSG_ERROR("Unable to insert message into {}: {}", ds_dbfile, step_err);
    }

    sqlite3_finalize(msg_stmt);
}

int kis_database_logfile::log_device(const std::shared_ptr<kis_tracked_device_base>& d) {
    if (!db_enabled)
        return 0;

    db_writer_guard writer_lk(this);
    if (!db_enabled)
        return 0;

    std::string sql;

    std::string phystring;
    std::string macstring;
    std::string typestring;
    std::string keystring;

    if (d == nullptr)
        return 0;

    if (device_mac_filter->filter(d->get_macaddr(), d->get_phyid()))
        return 0;

    phystring = d->get_phyname();
    macstring = d->get_macaddr().mac_to_string();
    typestring = d->get_type_string();
    keystring = d->get_key().as_string();

    int spos = 1;

    std::stringstream sstr;

    // We don't have to lock because we're called by a device worker, which locks

#if 0
    {
        kis_lock_guard<kis_mutex> lg_dl(devicetracker->get_devicelist_mutex(), "database_logfile::log_device");
        int r = Globalreg::globalreg->entrytracker->serialize("json", sstr, d, nullptr);

        if (r < 0) {
            _MSG_ERROR("Failure serializing device key {} to the kisdatabaselog", d->get_key());
            return 0;
        }
    }
#endif

    int r = Globalreg::globalreg->entrytracker->serialize("json", sstr, d, nullptr);

    if (r < 0) {
        _MSG_ERROR("Failure serializing device key {} to the kisdatabaselog", d->get_key());
        return 0;
    }

    std::string streamstring = sstr.str();

    sqlite3_stmt *device_stmt;
    const char *device_pz;

    sql =
        "INSERT INTO devices "
        "(first_time, last_time, devkey, phyname, devmac, strongest_signal, "
        "min_lat, min_lon, max_lat, max_lon, "
        "avg_lat, avg_lon, "
        "reported_min_lat, reported_min_lon, reported_max_lat, reported_max_lon, "
        "reported_avg_lat, reported_avg_lon, "
        "bytes_data, type, device) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";

    r = sqlite3_prepare(db, sql.c_str(), sql.length(), &device_stmt, &device_pz);

    if (r != SQLITE_OK) {
        _MSG("kis_database_logfile unable to prepare database insert for devices in " +
                ds_dbfile + ":" + std::string(sqlite3_errmsg(db)), MSGFLAG_ERROR);
        close_log();
        return -1;
    }

    sqlite3_bind_int64(device_stmt, spos++, d->get_first_time());
    sqlite3_bind_int64(device_stmt, spos++, d->get_last_time());
    sqlite3_bind_text(device_stmt, spos++, keystring.c_str(),
            keystring.length(), SQLITE_TRANSIENT);
    sqlite3_bind_text(device_stmt, spos++, phystring.c_str(),
            phystring.length(), SQLITE_TRANSIENT);
    sqlite3_bind_text(device_stmt, spos++, macstring.c_str(),
            macstring.length(), SQLITE_TRANSIENT);
    sqlite3_bind_int(device_stmt, spos++, d->get_signal_data()->get_max_signal());

    // Bounds and average of a location set, or zeros if there isn't one
    auto bind_location = [&device_stmt, &spos](const std::shared_ptr<kis_tracked_location>& loc) {
        if (loc != nullptr && loc->has_min_loc() && loc->has_max_loc() && loc->has_avg_loc()) {
            sqlite3_bind_double(device_stmt, spos++, loc->get_min_loc()->get_lat());
            sqlite3_bind_double(device_stmt, spos++, loc->get_min_loc()->get_lon());
            sqlite3_bind_double(device_stmt, spos++, loc->get_max_loc()->get_lat());
            sqlite3_bind_double(device_stmt, spos++, loc->get_max_loc()->get_lon());
            sqlite3_bind_double(device_stmt, spos++, loc->get_avg_loc()->get_lat());
            sqlite3_bind_double(device_stmt, spos++, loc->get_avg_loc()->get_lon());
        } else {
            for (int i = 0; i < 6; i++)
                sqlite3_bind_double(device_stmt, spos++, 0);
        }
    };

    // Where kismet heard the device, then where the device says it is
    bind_location(d->has_location() ? d->get_location() : nullptr);
    bind_location(d->has_reported_location() ? d->get_reported_location() : nullptr);

    sqlite3_bind_int64(device_stmt, spos++, d->get_datasize());
    sqlite3_bind_text(device_stmt, spos++, typestring.c_str(),
            typestring.length(), SQLITE_TRANSIENT);

    if (!bind_blob_checked(device_stmt, spos++, streamstring, SQLITE_TRANSIENT)) {
        sqlite3_finalize(device_stmt);
        _MSG_ERROR("kis_database_logfile skipping device {}, its {} byte record is too large "
                "for the database", d->get_macaddr(), streamstring.length());
        return 0;
    }

#if 0
    kis_unique_lock<kis_mutex> dblock(ds_mutex, std::defer_lock, "kismetdb log_device");
    db_lock_with_sync_check(dblock, return);
#endif

    std::string step_err;
    auto step_r = kismetdb_journal::step(device_stmt, write_busy_budget, step_err);

    if (step_r == SQLITE_TOOBIG) {
        sqlite3_finalize(device_stmt);
        _MSG_ERROR("kis_database_logfile skipping device {}, its {} byte record is too large for the database", d->get_macaddr(), streamstring.length());
        return 0;
    }

    if (step_r != SQLITE_DONE) {
        _MSG("kis_database_logfile unable to insert device in " +
                ds_dbfile + ":" + step_err, MSGFLAG_ERROR);
        // An unfinalized statement keeps the database from closing
        sqlite3_finalize(device_stmt);
        close_log();
        return -1;
    }

    sqlite3_finalize(device_stmt);

    return 1;
}

int kis_database_logfile::log_packet(const std::shared_ptr<kis_packet>& in_pack) {
    if (!db_enabled) {
        return 0;
    }

    if (in_pack->duplicate && !log_duplicate_packets)
        return 0;

    if (in_pack->filtered)
        return 0;

    if (packet_mac_filter->filter_packet(in_pack.get())) {
        return 0;
    }

    auto chunk = in_pack->fetch<kis_datachunk>(pack_comp_linkframe);
    auto datasrc = in_pack->fetch<packetchain_comp_datasource>(pack_comp_datasource);
    auto metablob = in_pack->fetch<packet_metablob>(pack_comp_metablob);
    auto jsonblob = in_pack->fetch<kis_json_packinfo>(pack_comp_json);

    if (chunk == nullptr && metablob == nullptr && jsonblob == nullptr)
        return 0;

    if (in_pack->common_info.common_info_ok &&
            in_pack->common_info.type == packet_basic_data && !log_data_packets)
        return 0;

    db_packet_row row;

    kis_phy_handler *phyh = NULL;

    if (in_pack->common_info.common_info_ok) {
        phyh = devicetracker->fetch_phy_handler(in_pack->common_info.phyid);
        row.macstring = in_pack->common_info.source.mac_to_string();
        row.deststring = in_pack->common_info.dest.mac_to_string();
        row.transstring = in_pack->common_info.transmitter.mac_to_string();
        row.frequency = freq_bounds::khz_valid(in_pack->common_info.freq_khz) ?
            in_pack->common_info.freq_khz : 0;
    } else {
        row.macstring = "00:00:00:00:00:00";
        row.deststring = "00:00:00:00:00:00";
        row.transstring = "00:00:00:00:00:00";
        row.frequency = 0;
    }

    if (phyh == NULL)
        row.phystring = "Unknown";
    else
        row.phystring = phyh->fetch_phy_name();

    if (datasrc != NULL) {
        row.uuidstring = cached_uuid_string(datasrc->ref_source->get_source_uuid());
    } else {
        row.uuidstring = "00000000-0000-0000-0000-000000000000";
    }

    row.packet = in_pack;
    row.ts = in_pack->ts;

    // Log into the PACKET table if we're a loggable packet (ie, have a link frame)
    if (chunk != nullptr) {
        row.chunk = chunk;

        for (const auto& tag : in_pack->tag_map) {
            if (!row.tagstr.empty())
                row.tagstr += ' ';
            row.tagstr += tag.first;
        }

        row.gps = db_gps(&in_pack->gps_info);
        row.reported_gps = db_gps(&in_pack->reported_gps);
        row.original_len = in_pack->original_len;
        row.signal = in_pack->signal_info.data_ok ? in_pack->signal_info.signal_dbm : 0;
        row.error = in_pack->error;
        row.datarate = in_pack->signal_info.data_ok ? in_pack->signal_info.datarate / 10 : 0;
        row.hash = in_pack->hash;
        row.packet_no = in_pack->packet_no;
    }

    // If the packet has a metablob record, log that; if the packet ONLY has meta data we should only get a 'data'
    // record; if the packet has both, we'll get both a 'packet' and a 'data' record.
    row.has_data = metablob != nullptr || jsonblob != nullptr;

    if (row.has_data) {
        auto& d = row.data;

        d.ts = in_pack->ts;
        d.phystring = row.phystring;

        if (in_pack->common_info.common_info_ok)
            d.macstring = in_pack->common_info.source.mac_to_string();
        else
            d.macstring = "00:00:00:00:00:00";

        if (datasrc != nullptr)
            d.uuidstring = row.uuidstring;
        else
            d.uuidstring = cached_uuid_string(uuid());

        d.gps = db_gps(&in_pack->gps_info);
        d.reported_gps = db_gps(&in_pack->reported_gps);
        d.signal = in_pack->signal_info.data_ok ? in_pack->signal_info.signal_dbm : 0;

        if (metablob != nullptr) {
            d.type = metablob->meta_type;
            d.json = metablob->meta_data;
            row.data_comp = metablob;
        } else {
            d.type = jsonblob->type;
            d.json = jsonblob->json_string;
            row.data_comp = jsonblob;
        }
    }

    bool was_empty;

    {
        std::unique_lock<std::mutex> lk(packet_queue_mutex);

        packet_space_cv.wait(lk, [this] {
            return packet_queue.size() < packet_queue_max || packet_writer_stop;
        });

        if (packet_writer_stop)
            return 0;

        was_empty = packet_queue.empty();
        packet_queue.push_back(std::move(row));
    }

    // The writer only sleeps on an empty queue
    if (was_empty)
        packet_queue_cv.notify_one();

    return 1;
}

void kis_database_logfile::packet_writer_run() {
    std::vector<db_packet_row> batch;
    batch.reserve(packet_queue_max);

    // After a failure closes the log, queued rows are dropped
    bool failed = false;

    while (true) {
        {
            std::unique_lock<std::mutex> lk(packet_queue_mutex);

            packet_queue_cv.wait(lk, [this] {
                return !packet_queue.empty() || packet_writer_stop;
            });

            // Stopped, and everything queued has been written
            if (packet_queue.empty())
                return;

            batch.swap(packet_queue);
        }

        packet_space_cv.notify_all();

        if (!failed) {
            db_writer_guard writer_lk(this);

            if (db == nullptr)
                failed = true;

            for (const auto& row : batch) {
                if (failed)
                    break;

                if (insert_packet(row) < 0)
                    failed = true;
                else if (row.has_data && insert_data(row.data) < 0)
                    failed = true;
            }
        }

        // Releases the packets
        batch.clear();
    }
}

// Lets the writer finish what's queued and waits for it, unless called from the writer itself
// (closing the log after a failed insert); the next close joins it then.
void kis_database_logfile::stop_packet_writer() {
    auto signal_stop = [this]() {
        {
            std::lock_guard<std::mutex> lk(packet_queue_mutex);
            packet_writer_stop = true;
        }

        packet_queue_cv.notify_all();
        packet_space_cv.notify_all();
    };

    // Another close may hold the writer mutex while it joins us
    if (packet_writer_log == this) {
        signal_stop();
        return;
    }

    std::lock_guard<std::mutex> wlk(packet_writer_mutex);

    signal_stop();

    if (packet_writer.joinable())
        packet_writer.join();
}

int kis_database_logfile::insert_packet(const db_packet_row& row) {
    if (row.chunk == nullptr)
        return 1;

    std::string err;

    auto stmt = prepare_cached(packet_stmt,
        "INSERT INTO packets "
        "(ts_sec, ts_usec, phyname, "
        "sourcemac, destmac, transmac, devkey, frequency, "
        "lat, lon, alt, speed, heading, "
        "reported_lat, reported_lon, reported_alt, reported_speed, reported_heading, "
        "packet_len, packet_full_len, signal, "
        "datasource, "
        "dlt, packet, "
        "error, tags, datarate, hash, packetid) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        err);

    if (stmt == nullptr) {
        _MSG_ERROR("kis_database_logfile unable to prepare database insert for packets "
                "in {}: {}", ds_dbfile, err);
        close_log();
        return -1;
    }

    // Packets are no longer a 1:1 with a device
    static constexpr std::string_view keystring{"0"};

    // Every parameter is bound on every insert, and the bound buffers outlive the
    // step, so they don't need to be copied
    int sql_pos = 1;

    sqlite3_bind_int64(stmt, sql_pos++, row.ts.tv_sec);
    sqlite3_bind_int64(stmt, sql_pos++, row.ts.tv_usec);

    sqlite3_bind_text(stmt, sql_pos++, row.phystring.c_str(), row.phystring.length(), SQLITE_STATIC);
    sqlite3_bind_text(stmt, sql_pos++, row.macstring.c_str(), row.macstring.length(), SQLITE_STATIC);
    sqlite3_bind_text(stmt, sql_pos++, row.deststring.c_str(), row.deststring.length(), SQLITE_STATIC);
    sqlite3_bind_text(stmt, sql_pos++, row.transstring.c_str(), row.transstring.length(), SQLITE_STATIC);
    sqlite3_bind_text(stmt, sql_pos++, keystring.data(), keystring.length(), SQLITE_STATIC);
    sqlite3_bind_double(stmt, sql_pos++, row.frequency);

    // Where kismet was, then where the device said it was
    bind_gps(stmt, sql_pos, row.gps);
    bind_gps(stmt, sql_pos, row.reported_gps);

    sqlite3_bind_int64(stmt, sql_pos++, row.chunk->length());
    sqlite3_bind_int64(stmt, sql_pos++, row.original_len);

    sqlite3_bind_int(stmt, sql_pos++, row.signal);

    sqlite3_bind_text(stmt, sql_pos++, row.uuidstring.c_str(), row.uuidstring.length(), SQLITE_STATIC);

    sqlite3_bind_int(stmt, sql_pos++, row.chunk->dlt);
    if (!bind_blob_checked(stmt, sql_pos++, *row.chunk, SQLITE_STATIC)) {
        sqlite3_reset(stmt);
        sqlite3_clear_bindings(stmt);
        _MSG_ERROR("kis_database_logfile skipping a {} byte packet, too large for the "
                "database", row.chunk->length());
        return 0;
    }

    sqlite3_bind_int(stmt, sql_pos++, row.error);

    sqlite3_bind_text(stmt, sql_pos++, row.tagstr.c_str(), row.tagstr.length(), SQLITE_STATIC);

    sqlite3_bind_double(stmt, sql_pos++, row.datarate);

    sqlite3_bind_int(stmt, sql_pos++, row.hash);
    sqlite3_bind_int64(stmt, sql_pos++, row.packet_no);

    auto r = kismetdb_journal::step(stmt, write_busy_budget, err);

    // Drop the references to our buffers before they go away
    sqlite3_reset(stmt);
    sqlite3_clear_bindings(stmt);

    if (r == SQLITE_TOOBIG) {
        _MSG_ERROR("kis_database_logfile skipping a {} byte packet, too large for the "
                "database", row.chunk->length());
        return 0;
    } else if (r != SQLITE_DONE) {
        _MSG_ERROR("kis_database_logfile unable to insert packet in {}: {}",
                ds_dbfile, err);
        close_log();
        return -1;
    }

    return 1;
}

int kis_database_logfile::log_data(const kis_gps_packinfo* gps,
        const kis_layer1_packinfo *l1info,
        const struct timeval& tv, const std::string& phystring, const mac_addr& devmac,
        const uuid& datasource_uuid, const std::string& type, const std::string& json,
        const kis_gps_packinfo *reported_gps) {

    if (!db_enabled)
        return 0;

    db_data_row row;

    row.ts = tv;
    row.phystring = phystring;
    row.macstring = devmac.mac_to_string();
    row.uuidstring = cached_uuid_string(datasource_uuid);
    row.gps = db_gps(gps);
    row.reported_gps = db_gps(reported_gps);
    row.type = type;
    row.json = json;
    row.signal = (l1info != nullptr && l1info->data_ok) ? l1info->signal_dbm : 0;

    db_writer_guard writer_lk(this);

    if (!db_enabled)
        return 0;

    return insert_data(row);
}

int kis_database_logfile::insert_data(const db_data_row& row) {
    if (db == nullptr)
        return 0;

    std::string err;
    kis_unique_lock<kis_mutex> stmt_lk(data_stmt_mutex, "kismetdb insert_data");

    auto stmt = prepare_cached(data_stmt,
        "INSERT INTO data "
        "(ts_sec, ts_usec, "
        "phyname, devmac, "
        "lat, lon, alt, speed, heading, "
        "reported_lat, reported_lon, reported_alt, reported_speed, reported_heading, "
        "datasource, "
        "type, json, signal) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        err);

    if (stmt == nullptr) {
        stmt_lk.unlock();
        _MSG_ERROR("kis_database_logfile unable to prepare database insert for data "
                "in {}: {}", ds_dbfile, err);
        close_log();
        return -1;
    }

    int sql_pos = 1;

    sqlite3_bind_int64(stmt, sql_pos++, row.ts.tv_sec);
    sqlite3_bind_int64(stmt, sql_pos++, row.ts.tv_usec);

    sqlite3_bind_text(stmt, sql_pos++, row.phystring.c_str(), row.phystring.length(), SQLITE_STATIC);
    sqlite3_bind_text(stmt, sql_pos++, row.macstring.c_str(), row.macstring.length(), SQLITE_STATIC);

    bind_gps(stmt, sql_pos, row.gps);
    bind_gps(stmt, sql_pos, row.reported_gps);

    sqlite3_bind_text(stmt, sql_pos++, row.uuidstring.c_str(), row.uuidstring.length(), SQLITE_STATIC);

    if (!bind_text_checked(stmt, sql_pos++, row.type, SQLITE_STATIC) ||
            !bind_text_checked(stmt, sql_pos++, row.json, SQLITE_STATIC)) {
        sqlite3_reset(stmt);
        sqlite3_clear_bindings(stmt);
        stmt_lk.unlock();
        _MSG_ERROR("kis_database_logfile skipping a {} byte data record, too large for the "
                "database", row.type.length() + row.json.length());
        return 0;
    }

    sqlite3_bind_int(stmt, sql_pos++, row.signal);

    auto r = kismetdb_journal::step(stmt, write_busy_budget, err);

    sqlite3_reset(stmt);
    sqlite3_clear_bindings(stmt);

    stmt_lk.unlock();

    if (r == SQLITE_TOOBIG) {
        _MSG_ERROR("kis_database_logfile skipping a {} byte data record, too large for the "
                "database", row.type.length() + row.json.length());
        return 0;
    } else if (r != SQLITE_DONE) {
        _MSG_ERROR("kis_database_logfile unable to insert data in {}: {}", ds_dbfile, err);
        close_log();
        return -1;
    }

    return 1;
}

int kis_database_logfile::log_datasources(const shared_tracker_element& in_datasource_vec) {
    int r;

    if (!db_enabled)
        return 0;

    for (const auto& ds : *(std::static_pointer_cast<tracker_element_vector>(in_datasource_vec))) {
        r = log_datasource(ds);

        if (r < 0)
            return r;
    }

    return 1;
}

int kis_database_logfile::log_datasource(const shared_tracker_element& in_datasource) {
    if (!db_enabled)
        return 0;

    db_writer_guard writer_lk(this);
    if (!db_enabled)
        return 0;

    std::shared_ptr<kis_datasource> ds =
        std::static_pointer_cast<kis_datasource>(in_datasource);

    std::string uuidstring = ds->get_source_uuid().uuid_to_string();
    std::string typestring = ds->get_source_builder()->get_source_type();
    std::string defstring = ds->get_source_definition_redacted();
    std::string namestring = ds->get_source_name();
    std::string intfstring = ds->get_source_interface();

    std::stringstream ss;
    std::string jsonstring;

    json_adapter::pack(ss, in_datasource, NULL);
    jsonstring = ss.str();

    int r;
    std::string sql;
    sqlite3_stmt *datasource_stmt;
    const char *datasource_pz;

    sql =
        "INSERT INTO datasources "
        "(uuid, "
        "typestring, definition, "
        "name, interface, "
        "json) "
        "VALUES (?, ?, ?, ?, ?, ?)";

    r = sqlite3_prepare(db, sql.c_str(), sql.length(), &datasource_stmt, &datasource_pz);

    if (r != SQLITE_OK) {
        _MSG("kis_database_logfile unable to prepare database insert for datasources in " +
                ds_dbfile + ":" + std::string(sqlite3_errmsg(db)), MSGFLAG_ERROR);
        close_log();
        return -1;
    }

    sqlite3_bind_text(datasource_stmt, 1, uuidstring.data(), uuidstring.length(), SQLITE_TRANSIENT);
    sqlite3_bind_text(datasource_stmt, 2, typestring.data(), typestring.length(), SQLITE_TRANSIENT);
    sqlite3_bind_text(datasource_stmt, 3, defstring.data(), defstring.length(), SQLITE_TRANSIENT);
    sqlite3_bind_text(datasource_stmt, 4, namestring.data(), namestring.length(), SQLITE_TRANSIENT);
    sqlite3_bind_text(datasource_stmt, 5, intfstring.data(), intfstring.length(), SQLITE_TRANSIENT);

    if (!bind_blob_checked(datasource_stmt, 6, jsonstring, SQLITE_TRANSIENT)) {
        sqlite3_finalize(datasource_stmt);
        _MSG_ERROR("kis_database_logfile skipping datasource {}, its {} byte record is too "
                "large for the database", uuidstring, jsonstring.length());
        return 0;
    }

#if 0
    kis_unique_lock<kis_mutex> dblock(ds_mutex, std::defer_lock, "kismetdb log_datasource");
    db_lock_with_sync_check(dblock, return -1);
#endif

    std::string step_err;
    auto step_r = kismetdb_journal::step(datasource_stmt, write_busy_budget, step_err);

    if (step_r == SQLITE_TOOBIG) {
        sqlite3_finalize(datasource_stmt);
        _MSG_ERROR("kis_database_logfile skipping datasource {}, its {} byte record is too large for the database", uuidstring, jsonstring.length());
        return 0;
    }

    if (step_r != SQLITE_DONE) {
        _MSG("kis_database_logfile unable to insert datasource in " +
                ds_dbfile + ":" + step_err, MSGFLAG_ERROR);
        // An unfinalized statement keeps the database from closing
        sqlite3_finalize(datasource_stmt);
        close_log();
        return -1;
    }

    sqlite3_finalize(datasource_stmt);

    return 1;
}

int kis_database_logfile::log_alert(const std::shared_ptr<tracked_alert>& in_alert) {
    if (!db_enabled)
        return 0;

    db_writer_guard writer_lk(this);
    if (!db_enabled)
        return 0;

    std::string macstring = in_alert->get_transmitter_mac().mac_to_string();
    std::string phystring = devicetracker->fetch_phy_name(in_alert->get_phy());
    std::string headerstring = in_alert->get_header();

    std::stringstream ss;
    std::string jsonstring;

    json_adapter::pack(ss, in_alert, NULL);
    jsonstring = ss.str();

    // Break the double timestamp into two integers
    double intpart, fractpart;
    fractpart = modf(in_alert->get_timestamp(), &intpart);

    int r;
    std::string sql;
    sqlite3_stmt *alert_stmt;
    const char *alert_pz;

    sql =
        "INSERT INTO alerts "
        "(ts_sec, ts_usec, phyname, devmac, "
        "lat, lon, "
        "header, "
        "json) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)";

    r = sqlite3_prepare(db, sql.c_str(), sql.length(), &alert_stmt, &alert_pz);

    if (r != SQLITE_OK) {
        _MSG("kis_database_logfile unable to prepare database insert for alerts in " +
                ds_dbfile + ":" + std::string(sqlite3_errmsg(db)), MSGFLAG_ERROR);
        close_log();
        return -1;
    }

    sqlite3_bind_int64(alert_stmt, 1, intpart);
    sqlite3_bind_int64(alert_stmt, 2, fractpart * 1000000);

    sqlite3_bind_text(alert_stmt, 3, phystring.c_str(), phystring.length(), SQLITE_TRANSIENT);
    sqlite3_bind_text(alert_stmt, 4, macstring.c_str(), macstring.length(), SQLITE_TRANSIENT);

    if (in_alert->get_location()->get_valid()) {
        sqlite3_bind_double(alert_stmt, 5, in_alert->get_location()->get_lat());
        sqlite3_bind_double(alert_stmt, 6, in_alert->get_location()->get_lon());
    } else {
        sqlite3_bind_int(alert_stmt, 5, 0);
        sqlite3_bind_int(alert_stmt, 6, 0);
    }

    if (!bind_text_checked(alert_stmt, 7, headerstring, SQLITE_TRANSIENT) ||
            !bind_blob_checked(alert_stmt, 8, jsonstring, SQLITE_TRANSIENT)) {
        sqlite3_finalize(alert_stmt);
        _MSG_ERROR("kis_database_logfile skipping a {} byte alert, too large for the database",
                jsonstring.length());
        return 0;
    }

#if 0
    kis_unique_lock<kis_mutex> dblock(ds_mutex, std::defer_lock, "kismetdb log_alert");
    db_lock_with_sync_check(dblock, return -1);
#endif

    std::string step_err;
    auto step_r = kismetdb_journal::step(alert_stmt, write_busy_budget, step_err);

    if (step_r == SQLITE_TOOBIG) {
        sqlite3_finalize(alert_stmt);
        _MSG_ERROR("kis_database_logfile skipping a {} byte alert, too large for the database", jsonstring.length());
        return 0;
    }

    if (step_r != SQLITE_DONE) {
        _MSG("kis_database_logfile unable to insert alert in " +
                ds_dbfile + ":" + step_err, MSGFLAG_ERROR);
        // An unfinalized statement keeps the database from closing
        sqlite3_finalize(alert_stmt);
        close_log();
        return -1;
    }

    sqlite3_finalize(alert_stmt);

    return 1;
}

int kis_database_logfile::log_snapshot(const std::shared_ptr<kis_gps_packinfo>& gps, struct timeval tv,
        const std::string& snaptype, const std::string& json) {

    if (!db_enabled)
        return 0;

    // The location before the writer guard, as in handle_message
    std::shared_ptr<kis_gps_packinfo> loc;

    if (gps == nullptr && gpstracker != nullptr)
        loc = gpstracker->get_best_location();

    db_writer_guard writer_lk(this);
    if (!db_enabled)
        return 0;

    int r;
    std::string sql;
    sqlite3_stmt *snapshot_stmt;
    const char *snapshot_pz;

    sql =
        "INSERT INTO snapshots "
        "(ts_sec, ts_usec, "
        "lat, lon, "
        "snaptype, json) "
        "VALUES (?, ?, ?, ?, ?, ?)";

    r = sqlite3_prepare(db, sql.c_str(), sql.length(), &snapshot_stmt, &snapshot_pz);

    if (r != SQLITE_OK) {
        _MSG("kis_database_logfile unable to prepare database insert for snapshots in " +
                ds_dbfile + ":" + std::string(sqlite3_errmsg(db)), MSGFLAG_ERROR);
        close_log();
        return -1;
    }

    sqlite3_bind_int64(snapshot_stmt, 1, tv.tv_sec);
    sqlite3_bind_int64(snapshot_stmt, 2, tv.tv_usec);

    if (gps != NULL) {
        sqlite3_bind_double(snapshot_stmt, 3, gps->lat);
        sqlite3_bind_double(snapshot_stmt, 4, gps->lon);
    } else {
        if (loc != nullptr && loc->fix >= 2) {
            sqlite3_bind_double(snapshot_stmt, 3, loc->lat);
            sqlite3_bind_double(snapshot_stmt, 4, loc->lon);
        } else {
            sqlite3_bind_int(snapshot_stmt, 3, 0);
            sqlite3_bind_int(snapshot_stmt, 4, 0);
        }
    }

    if (!bind_text_checked(snapshot_stmt, 5, snaptype, SQLITE_TRANSIENT) ||
            !bind_text_checked(snapshot_stmt, 6, json, SQLITE_TRANSIENT)) {
        sqlite3_finalize(snapshot_stmt);
        _MSG_ERROR("kis_database_logfile skipping a {} byte snapshot, too large for the "
                "database", snaptype.length() + json.length());
        return 0;
    }

#if 0
    kis_unique_lock<kis_mutex> dblock(ds_mutex, std::defer_lock, "kismetdb log_snapshot");
    db_lock_with_sync_check(dblock, return -1);
#endif

    std::string step_err;
    auto step_r = kismetdb_journal::step(snapshot_stmt, write_busy_budget, step_err);

    if (step_r == SQLITE_TOOBIG) {
        sqlite3_finalize(snapshot_stmt);
        _MSG_ERROR("kis_database_logfile skipping a {} byte snapshot, too large for the database", snaptype.length() + json.length());
        return 0;
    }

    if (step_r != SQLITE_DONE) {
        _MSG("kis_database_logfile unable to insert snapshot in " +
                ds_dbfile + ":" + step_err, MSGFLAG_ERROR);
        // An unfinalized statement keeps the database from closing
        sqlite3_finalize(snapshot_stmt);
        close_log();
        return -1;
    }

    sqlite3_finalize(snapshot_stmt);

    return 1;
}


void kis_database_logfile::usage(const char *argv0) {

}


void kis_database_logfile::pcapng_endp_handler(std::shared_ptr<kis_net_beast_httpd_connection> con) {
	using namespace kissqlite3;

	// The download keeps its own reference to the file it started on instead of holding the
	// database; a rotation or close goes ahead, and the last download of a finished file
	// closes it.  Declared first, so it's released after the queries below are finalized.
	stream_handle_ref sh;

	{
		db_writer_guard writer_lk(this);
		if (db_enabled)
			sh = stream_handle_ref(this, acquire_stream_handle());
	}

	if (sh.get() == nullptr) {
		std::ostream ostream(&con->response_stream());
		con->set_status(400);
		ostream << "Illegal request: kismetdb log not enabled\n";
		return;
	}

	auto sdb = sh.get();

	auto query = _SELECT(sdb, "packets", {"ts_sec", "ts_usec", "datasource", "dlt", "packet"});

	auto ts_start_k = con->http_variables().find("timestamp_start");
	if (ts_start_k != con->http_variables().end())
		query.append_where(AND, _WHERE("ts_sec", GE, string_to_n<uint64_t>(ts_start_k->second)));

	auto ts_end_k = con->http_variables().find("timestamp_end");
	if (ts_end_k != con->http_variables().end())
		query.append_where(AND, _WHERE("ts_sec", LE, string_to_n<uint64_t>(ts_end_k->second)));

	auto datasource_k = con->http_variables().find("datasource");
	if (datasource_k != con->http_variables().end())
		query.append_where(AND, _WHERE("datasource", LIKE, datasource_k->second));

	auto deviceid_k = con->http_variables().find("device_id");
	if (deviceid_k != con->http_variables().end())
		query.append_where(AND, _WHERE("devkey", LIKE, deviceid_k->second));

	auto dlt_k = con->http_variables().find("dlt");
	if (dlt_k != con->http_variables().end())
		query.append_where(AND, _WHERE("dlt", EQ, string_to_n<unsigned int>(dlt_k->second)));

	auto frequency_k = con->http_variables().find("frequency");
	if (frequency_k != con->http_variables().end())
		query.append_where(AND, _WHERE("frequency", EQ, string_to_n<unsigned int>(frequency_k->second)));

	auto frequency_min_k = con->http_variables().find("frequency_min");
	if (frequency_min_k != con->http_variables().end())
		query.append_where(AND, _WHERE("frequency", GE, string_to_n<unsigned int>(frequency_min_k->second)));

	auto frequency_max_k = con->http_variables().find("frequency_max");
	if (frequency_max_k != con->http_variables().end())
		query.append_where(AND, _WHERE("frequency", LE, string_to_n<unsigned int>(frequency_max_k->second)));

	auto signal_min_k = con->http_variables().find("signal_min");
	if (signal_min_k != con->http_variables().end())
		query.append_where(AND, _WHERE("signal", GE, string_to_n<int>(signal_min_k->second)));

	auto signal_max_k = con->http_variables().find("signal_max");
	if (signal_max_k != con->http_variables().end())
		query.append_where(AND, _WHERE("signal", LE, string_to_n<int>(signal_max_k->second)));

	auto address_source_k = con->http_variables().find("address_source");
	if (address_source_k != con->http_variables().end()) {
		// A time range on packets_ts returns timestamp order. Switching it to
		// source order could change which packets make it through LIMIT.
		const bool time_order = packet_time_index && (ts_start_k != con->http_variables().end() ||
				ts_end_k != con->http_variables().end());
		kismetdb_packet_query::append_source_filter(query, address_source_k->second, packet_source_index && !time_order);
	}

	auto address_dest_k = con->http_variables().find("address_dest");
	if (address_dest_k != con->http_variables().end())
		query.append_where(AND, _WHERE("destmac", LIKE, address_dest_k->second));

	auto address_trans_k = con->http_variables().find("address_trans");
	if (address_trans_k != con->http_variables().end())
		query.append_where(AND, _WHERE("transmac", LIKE, address_trans_k->second));

	auto location_lat_min_k = con->http_variables().find("location_lat_min");
	if (location_lat_min_k != con->http_variables().end())
		query.append_where(AND, _WHERE("lat", GE, string_to_n<double>(location_lat_min_k->second)));

	auto location_lat_max_k = con->http_variables().find("location_lat_max");
	if (location_lat_max_k != con->http_variables().end())
		query.append_where(AND, _WHERE("lat", LE, string_to_n<double>(location_lat_max_k->second)));

	auto location_lon_min_k = con->http_variables().find("location_lon_min");
	if (location_lon_min_k != con->http_variables().end())
		query.append_where(AND, _WHERE("lon", GE, string_to_n<double>(location_lon_min_k->second)));

	auto location_lon_max_k = con->http_variables().find("location_lon_max");
	if (location_lon_max_k != con->http_variables().end())
		query.append_where(AND, _WHERE("lon", LE, string_to_n<double>(location_lon_max_k->second)));

	auto size_min_k = con->http_variables().find("size_min");
	if (size_min_k != con->http_variables().end())
		query.append_where(AND, _WHERE("packet_len", GE, string_to_n<unsigned long int>(size_min_k->second)));

	auto size_max_k = con->http_variables().find("size_max");
	if (size_max_k != con->http_variables().end())
		query.append_where(AND, _WHERE("packet_len", LE, string_to_n<unsigned long int>(size_max_k->second)));

	auto tag_k = con->http_variables().find("tag");
	if (tag_k != con->http_variables().end())
		query.append_where(AND, _WHERE("tags", LIKE, tag_k->second));

	auto limit_k = con->http_variables().find("limit");
	if (limit_k != con->http_variables().end())
		query.append_clause(LIMIT, string_to_n<unsigned long>(limit_k->second));

	con->clear_timeout();

	auto stream = start_db_pcapng(con, sdb, fmt::format("{}.pcapng", con->uri_params()[":title"]),
			"kismet-dblog.pcapng", "pcapng of from dblog");
	auto pcapng = stream.pcapng;

	// Database handler registers itself as timing out so this should be OK to just blitz through
	// now, we'll block as necessary.  0 is a write the stream dropped, as it does once the
	// client has gone away.
	for (auto p : query) {
		if (pcapng->pcapng_write_database_packet(
					sqlite3_column_as<std::uint64_t>(p, 0),
					sqlite3_column_as<std::uint64_t>(p, 1),
					sqlite3_column_as<std::string>(p, 2),
					sqlite3_column_as<unsigned int>(p, 3),
					sqlite3_column_as<std::string>(p, 4)) <= 0) {
			return;
		}
	}

}

kis_database_logfile::db_pcapng_stream kis_database_logfile::start_db_pcapng(
		std::shared_ptr<kis_net_beast_httpd_connection> con, sqlite3 *h, const std::string& filename,
		const std::string& stream_name, const std::string& description) {
	using namespace kissqlite3;

	db_pcapng_stream s;
	s.pcapng = std::make_shared<pcapng_stream_database>(&con->response_stream());

	auto pcapng = s.pcapng;

	con->set_target_file(filename);
	con->set_closure_cb([pcapng]() { pcapng->stop_stream("http connection lost"); });

	auto streamtracker = Globalreg::fetch_mandatory_global_as<stream_tracker>();
	s.reg = std::make_unique<scoped_streamer>(streamtracker, pcapng, stream_name, "pcapng", "httpd",
			description);

	pcapng->start_stream();

	// Get the list of all the interfaces we know about in the database and push them into the
	// pcapng handler
	auto datasource_query = _SELECT(h, "datasources", {"uuid", "name", "interface"});

	for (auto ds : datasource_query)  {
		pcapng->add_database_interface(sqlite3_column_as<std::string>(ds, 0),
				sqlite3_column_as<std::string>(ds, 1),
				sqlite3_column_as<std::string>(ds, 2));
	}

	return s;
}

std::optional<kis_database_logfile::alert_pcap_source> kis_database_logfile::open_alert_pcap_source(bool wait) {
	std::optional<alert_pcap_source> out{std::in_place};
	auto& s = *out;
	bool refused = false;
	bool rotated = false;
	int64_t opened = 0;
	int64_t expired_before = 0;

	// Under the lifetime lock: a rotation sets the file's times with the handle while it holds
	// the lock exclusively
	auto take = [&]() {
		// Refused before any query: unindexed, even MIN(ts_sec) scans the table
		auto why = kismetdb_packet_query::source_unavailable(db_enabled, packets_logged,
				packet_time_index);
		if (why) {
			s.reason = why->reason;
			s.reason_text = why->text;
			refused = true;
			return;
		}

		s.h = stream_handle_ref(this, acquire_stream_handle());
		opened = file_opened_wall;
		rotated = file_rotated;
		expired_before = packets_expired_before;
	};

	if (wait) {
		db_writer_guard writer_lk(this);
		take();
	} else {
		// Taken only if it's free now; this thread never closes the log, so the writer guard's
		// close handling isn't needed
		std::shared_lock<std::shared_mutex> lk(db_lifetime_mutex, std::try_to_lock);
		if (!lk.owns_lock())
			return std::nullopt;
		take();
	}

	if (refused)
		return out;

	if (s.h.get() == nullptr) {
		const auto why = kismetdb_packet_query::source_unavailable(false, false, false);
		s.reason = why->reason;
		s.reason_text = why->text;
		return out;
	}

	// An index read; the expiry cutoff may move on meanwhile, which only means a few more seconds
	// claimed than remain.  Nothing logged before a rotation or an expiry cutoff is counted,
	// whatever MIN(ts_sec) says.
	s.covered_since = kismetdb_packet_query::coverage_start(
			kismetdb_packet_query::oldest_packet(s.h.get()), opened, rotated, expired_before);

	return out;
}

kis_database_logfile::alert_pcap_status kis_database_logfile::alert_pcap_status_now() {
	auto status_of = [](const alert_pcap_source& src) {
		alert_pcap_status st;
		st.available = src.h.get() != nullptr;
		st.reason = src.reason;
		st.reason_text = src.reason_text;
		st.covered_since = st.available ? src.covered_since : 0;
		return st;
	};

	// The source, and its handle, are released before the status lock is taken
	std::optional<alert_pcap_status> st;
	if (auto src = open_alert_pcap_source(false))
		st = status_of(*src);

	if (st.has_value()) {
		std::lock_guard<std::mutex> lk(alert_pcap_status_mutex);
		alert_pcap_status_last = *st;
		return *st;
	}

	// A rotation or close has the log: its last answer, or wait for the first one
	{
		std::lock_guard<std::mutex> lk(alert_pcap_status_mutex);
		if (alert_pcap_status_last.has_value())
			return *alert_pcap_status_last;
	}

	return status_of(*open_alert_pcap_source(true));
}

void kis_database_logfile::alert_pcap_endp_handler(std::shared_ptr<kis_net_beast_httpd_connection> con) {
	using namespace kismetdb_packet_query;

	std::ostream os(&con->response_stream());

	// Errors are one line of text, written before any pcapng
	auto fail = [&](unsigned int status, const std::string& msg) {
		con->set_status(status);
		con->set_mime_type("text/plain");
		os << msg << "\n";
	};

	std::optional<uint32_t> alert_id;
	auto id_k = con->uri_params().find(":alertid");
	if (id_k != con->uri_params().end())
		alert_id = parse_alert_id(id_k->second);
	if (!alert_id)
		return fail(400, "the alert id is the decimal kismet.alert.hash");

	auto half = alert_pcap_cfg.window_s;
	auto window_k = con->http_variables().find("window");
	if (window_k != con->http_variables().end()) {
		auto w = parse_half_window(window_k->second, alert_pcap_cfg.max_window_s);
		if (!w)
			return fail(400, fmt::format("window is a number of seconds from 1 to {}",
						alert_pcap_cfg.max_window_s));
		half = *w;
	}

	auto filter = alert_filter::devices;
	auto filter_k = con->http_variables().find("filter");
	if (filter_k != con->http_variables().end()) {
		auto f = parse_alert_filter(filter_k->second);
		if (!f)
			return fail(400, "filter is devices or all");
		filter = *f;
	}

	// Copied out under the alert lock, which is released before any kismetdb lock is taken
	auto alertracker = Globalreg::fetch_global_as<alert_tracker>();
	if (alertracker == nullptr)
		return fail(503, "alerts are not available");

	const auto alert = alertracker->find_alert_packet_ref(*alert_id);
	if (!alert)
		return fail(404, "alert not in the alert backlog");

	const auto macs = alert_match_macs(alert->macs);
	if (filter == alert_filter::devices && macs.count == 0)
		return fail(400, "alert has no addresses; use filter=all");

	auto slot = alert_pcap_streams.try_acquire();
	if (!slot.held()) {
		con->append_header("Retry-After", "10");
		return fail(429, "too many alert pcap downloads running");
	}

	auto src_opt = open_alert_pcap_source(true);
	auto& src = *src_opt;
	if (src.h.get() == nullptr)
		return fail(503, src.reason_text);

	const auto window = alert_window(alert_centre(alert->packet_timestamp, alert->timestamp), half,
			static_cast<int64_t>(time(nullptr)));
	if (!window)
		return fail(500, "the alert has no usable timestamp");

	// One index seek, only for a window before the file's coverage; a read error isn't "gone"
	std::optional<bool> has_packets = false;
	if (window->end < src.covered_since)
		has_packets = window_has_packets(src.h.get(), *window);
	if (!has_packets) {
		con->append_header("Retry-After", "10");
		return fail(503, "the kismetdb log couldn't be read for this alert's time; try again");
	}

	const auto coverage = window_covered(*window, src.covered_since, *has_packets);

	if (coverage == window_coverage::gone)
		return fail(410, "the current kismetdb log has no packets from this alert's time "
				"(rotated or expired)");

	con->append_header("X-Kismet-Alert-Pcap-Window", fmt::format("{}-{}", window->start, window->end));
	con->append_header("X-Kismet-Alert-Pcap-Window-Clamped", window->clamped ? "1" : "0");
	con->append_header("X-Kismet-Alert-Pcap-Partial", coverage == window_coverage::partial ? "1" : "0");

	// No clear_timeout(): a client that stops reading for the write timeout is dropped, which
	// stops the stream long before the deadline
	auto stream = start_db_pcapng(con, src.h.get(), fmt::format("kismet-alert-{}.pcapng", *alert_id),
			"kismet-alert.pcapng", fmt::format("pcapng of alert {} from the kismetdb log", *alert_id));
	auto pcapng = stream.pcapng;

	// Declared after the stream: removed, waiting out a callback in progress, before it goes
	struct deadline_timer {
		std::shared_ptr<time_tracker> tt;
		int id = -1;

		~deadline_timer() {
			if (tt != nullptr && id >= 0)
				tt->remove_timer(id);
		}
	} deadline;

	auto deadline_hit = std::make_shared<std::atomic<bool>>(false);
	std::weak_ptr<pcapng_stream_database> weak_pcapng = pcapng;

	deadline.tt = Globalreg::fetch_global_as<time_tracker>();
	if (deadline.tt != nullptr)
		deadline.id = deadline.tt->register_timer(std::chrono::seconds(alert_pcap_deadline_s), 0,
				[weak_pcapng, deadline_hit](int) -> int {
					auto p = weak_pcapng.lock();
					if (p != nullptr) {
						*deadline_hit = true;
						p->stop_stream("alert pcap deadline");
					}
					return 0;
				});

	const scan_limits limits{alert_pcap_cfg.max_packets, alert_pcap_cfg.max_bytes, alert_pcap_max_rows,
		batch_limits{}};

	const auto r = scan_window(src.h.get(), *window, filter, macs, limits,
			[&pcapng]() { return pcapng->stream_running(); },
			[&pcapng](const packet_row& p) {
				return pcapng->pcapng_write_database_packet(p.ts_sec, p.ts_usec, p.datasource,
						p.dlt, p.packet);
			});

	// Nothing locked here
	if (r.stop == scan_stop::error)
		_MSG_ERROR("kismetdb pcap of alert {} stopped after {} packets: {}", *alert_id, r.packets,
				r.error);
	else if (stopped_by_deadline(r.stop, *deadline_hit))
		_MSG_INFO("kismetdb pcap of alert {} stopped at the {} second limit after {} packets",
				*alert_id, alert_pcap_deadline_s, r.packets);
	else if (r.stop == scan_stop::rows)
		_MSG_INFO("kismetdb pcap of alert {} stopped after reading {} packets in its window; use a "
				"smaller window", *alert_id, r.rows);
}

void kis_database_logfile::alert_pcap_status_endp_handler(std::shared_ptr<kis_net_beast_httpd_connection> con) {
	std::ostream os(&con->response_stream());
	con->set_mime_type("application/json");

	const auto st = alert_pcap_status_now();

	os << nlohmann::json{
		{"available", st.available},
		{"reason", st.reason},
		{"reason_text", st.reason_text},
		{"window_s", alert_pcap_cfg.window_s},
		{"max_window_s", alert_pcap_cfg.max_window_s},
		{"max_packets", alert_pcap_cfg.max_packets},
		{"max_bytes", alert_pcap_cfg.max_bytes},
		{"max_streams", alert_pcap_max_streams},
		{"running", alert_pcap_streams.active()},
		{"deadline_s", alert_pcap_deadline_s},
		{"covered_since", st.covered_since},
	}.dump();
}

void kis_database_logfile::packet_drop_endpoint_handler(std::shared_ptr<kis_net_beast_httpd_connection> con) {
    std::ostream ostream(&con->response_stream());

    using namespace kissqlite3;

    if (!db_enabled) {
        con->set_status(400);
        ostream << "Illegal request: kismetdb log not enabled\n";
        return;
    }

    db_writer_guard writer_lk(this);
    if (!db_enabled) {
        con->set_status(400);
        ostream << "Illegal request: kismetdb log not enabled\n";
        return;
    }

        // Never runs: a kissqlite3 query is only stepped by begin().  A fix must also
        // raise_cutoff(packets_expired_before, drop_before + 1) once the delete succeeds.
        auto drop_query =
            _DELETE(db, "packets", _WHERE("ts_sec", LE, con->json()["drop_before"].get<uint64_t>()));

    ostream << "Packets removed\n";
}

void kis_database_logfile::make_poi_endp_handler(std::shared_ptr<kis_net_beast_httpd_connection> con) {
    std::ostream ostream(&con->response_stream());

    if (!db_enabled)
        throw std::runtime_error("kismetdb log not enabled\n");

    struct timeval tv;
    gettimeofday(&tv, nullptr);
    std::string poi_data;

    std::shared_ptr<kis_gps_packinfo> loc;
    if (gpstracker != nullptr)
        loc = gpstracker->get_best_location();

    if (!con->json()["note"].is_null()) {
        poi_data = "{\"note\": \"" +
            json_adapter::sanitize_string(con->json()["note"]) +
            "\"}";
    }

    log_snapshot(loc, tv, "POI", poi_data);

    ostream << "POI created\n";
}

void kis_database_logfile::tagged_data_endp_handler(std::shared_ptr<kis_net_beast_httpd_connection> con) {
    std::ostream ostream(&con->response_stream());
    con->set_mime_type("application/json");

    auto fail = [&](int status, const std::string& err) {
        con->set_status(status);
        ostream << nlohmann::json{{"ok", false}, {"error", err}}.dump();
    };

    const auto& j = con->json();
    if (!j.is_object())
        return fail(400, "expected a JSON object with tag and data");

    auto tag_k = j.find("tag");
    if (tag_k == j.end() || !tag_k->is_string())
        return fail(400, "tag has to be a string");

    const auto& tag = tag_k->get_ref<const std::string&>();
    if (!tagged_data_valid_tag(tag))
        return fail(400, fmt::format("tag has to be 1 to {} letters, digits, '.', '_', or '-'",
                    tagged_data_max_tag));

    auto data_k = j.find("data");
    if (data_k == j.end())
        return fail(400, "data is missing");

    if (!db_enabled)
        return fail(400, "kismetdb log not enabled");

    struct timeval tv;
    gettimeofday(&tv, nullptr);

    // The best GPS location, when it has a fix
    if (log_snapshot(nullptr, tv, tagged_data_prefix + tag,
                data_k->dump(-1, ' ', false, nlohmann::json::error_handler_t::replace)) <= 0)
        return fail(500, "the record couldn't be saved to the kismetdb log");

    ostream << nlohmann::json{{"ok", true}, {"tag", tag}, {"ts_sec", tv.tv_sec},
        {"ts_usec", tv.tv_usec}}.dump();
}

void kis_database_logfile::tagged_data_tags_endp_handler(std::shared_ptr<kis_net_beast_httpd_connection> con) {
    std::ostream ostream(&con->response_stream());
    con->set_mime_type("application/json");

    auto fail = [&](int status, const std::string& err) {
        con->set_status(status);
        ostream << nlohmann::json{{"ok", false}, {"error", err}}.dump();
    };

    auto ret = nlohmann::json::array();

    {
        db_writer_guard writer_lk(this);

        if (!db_enabled)
            return fail(400, "kismetdb log not enabled");

        const std::string sql =
            "SELECT snaptype, count(*), min(ts_sec), max(ts_sec) FROM snapshots "
            "WHERE snaptype > ?1 AND snaptype < ?2 GROUP BY snaptype ORDER BY snaptype";

        sqlite3_stmt *stmt = nullptr;
        if (sqlite3_prepare_v2(db, sql.c_str(), sql.length(), &stmt, nullptr) != SQLITE_OK) {
            _MSG_ERROR("kis_database_logfile unable to query tagged data in {}: {}", ds_dbfile, sqlite3_errmsg(db));
            sqlite3_finalize(stmt);
            return fail(500, "the kismetdb log couldn't be read");
        }

        sqlite3_bind_text(stmt, 1, tagged_data_range_lo, -1, SQLITE_STATIC);
        sqlite3_bind_text(stmt, 2, tagged_data_range_hi, -1, SQLITE_STATIC);

        const auto prefix_len = strlen(tagged_data_prefix);

        while (sqlite3_step(stmt) == SQLITE_ROW) {
            auto type = reinterpret_cast<const char *>(sqlite3_column_text(stmt, 0));
            if (type == nullptr || strlen(type) <= prefix_len)
                continue;

            ret.push_back({{"tag", type + prefix_len},
                    {"count", sqlite3_column_int64(stmt, 1)},
                    {"first_ts_sec", sqlite3_column_int64(stmt, 2)},
                    {"last_ts_sec", sqlite3_column_int64(stmt, 3)}});
        }

        sqlite3_finalize(stmt);
    }

    ostream << ret.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
}

void kis_database_logfile::tagged_data_records_endp_handler(std::shared_ptr<kis_net_beast_httpd_connection> con) {
    std::ostream ostream(&con->response_stream());
    con->set_mime_type("application/json");

    auto fail = [&](int status, const std::string& err) {
        con->set_status(status);
        ostream << nlohmann::json{{"ok", false}, {"error", err}}.dump();
    };

    bool bad = false;

    auto tag = tagged_data_str_opt(con, "tag", bad);
    if (bad || (tag.has_value() && !tagged_data_valid_tag(*tag)))
        return fail(400, fmt::format("tag has to be 1 to {} letters, digits, '.', '_', or '-'",
                    tagged_data_max_tag));

    auto after = tagged_data_num_opt(con, "after", bad);
    if (bad || (after.has_value() && (*after < 0 || *after > 9e15 || *after != std::floor(*after))))
        return fail(400, "after has to be a record id");

    auto limit = tagged_data_num_opt(con, "limit", bad);
    if (bad || (limit.has_value() && (*limit < 1 || *limit > tagged_data_max_limit ||
                    *limit != std::floor(*limit))))
        return fail(400, fmt::format("limit has to be a whole number from 1 to {}", tagged_data_max_limit));

    auto ts_start = tagged_data_num_opt(con, "ts_start", bad);
    auto ts_end = tagged_data_num_opt(con, "ts_end", bad);
    if (bad)
        return fail(400, "ts_start and ts_end have to be times in seconds");

    bool with_data = true;
    auto data_opt = tagged_data_str_opt(con, "data", bad);
    if (data_opt.has_value()) {
        if (*data_opt == "true" || *data_opt == "1")
            with_data = true;
        else if (*data_opt == "false" || *data_opt == "0")
            with_data = false;
        else
            bad = true;
    }
    if (bad)
        return fail(400, "data has to be true or false");

    const int64_t max_rows = limit.has_value() ? static_cast<int64_t>(*limit) : tagged_data_default_limit;

    struct record {
        int64_t id, ts_sec, ts_usec, size;
        double lat, lon;
        std::string tag, json;
    };

    std::vector<record> records;
    bool more = false;

    // Rows are copied out under the log lock and written after it's released, so a slow
    // client never holds up logging
    {
        db_writer_guard writer_lk(this);

        if (!db_enabled)
            return fail(400, "kismetdb log not enabled");

        const std::string sql = fmt::format(
            "SELECT rowid, snaptype, ts_sec, ts_usec, lat, lon, {} FROM snapshots "
            "WHERE rowid > ?1 AND {} "
            "AND ts_sec + ts_usec / 1000000.0 >= ?4 AND ts_sec + ts_usec / 1000000.0 <= ?5 "
            "ORDER BY rowid LIMIT ?6",
            with_data ? "json" : "length(CAST(json AS BLOB))",
            tag.has_value() ? "snaptype = ?2" : "snaptype > ?2 AND snaptype < ?3");

        sqlite3_stmt *stmt = nullptr;
        if (sqlite3_prepare_v2(db, sql.c_str(), sql.length(), &stmt, nullptr) != SQLITE_OK) {
            _MSG_ERROR("kis_database_logfile unable to query tagged data in {}: {}", ds_dbfile, sqlite3_errmsg(db));
            sqlite3_finalize(stmt);
            return fail(500, "the kismetdb log couldn't be read");
        }

        const std::string snaptype = tag.has_value() ? tagged_data_prefix + *tag : "";

        sqlite3_bind_int64(stmt, 1, after.has_value() ? static_cast<int64_t>(*after) : 0);
        if (tag.has_value()) {
            sqlite3_bind_text(stmt, 2, snaptype.c_str(), snaptype.length(), SQLITE_STATIC);
        } else {
            sqlite3_bind_text(stmt, 2, tagged_data_range_lo, -1, SQLITE_STATIC);
            sqlite3_bind_text(stmt, 3, tagged_data_range_hi, -1, SQLITE_STATIC);
        }
        sqlite3_bind_double(stmt, 4, ts_start.has_value() ? *ts_start : -1e18);
        sqlite3_bind_double(stmt, 5, ts_end.has_value() ? *ts_end : 1e18);
        // One more than asked for, to know whether there are more
        sqlite3_bind_int64(stmt, 6, max_rows + 1);

        const auto prefix_len = strlen(tagged_data_prefix);
        size_t total = 0;

        while (sqlite3_step(stmt) == SQLITE_ROW) {
            if (static_cast<int64_t>(records.size()) >= max_rows ||
                    (!records.empty() && total >= tagged_data_read_budget)) {
                more = true;
                break;
            }

            record r;
            r.id = sqlite3_column_int64(stmt, 0);
            auto type = reinterpret_cast<const char *>(sqlite3_column_text(stmt, 1));
            if (type != nullptr && strlen(type) > prefix_len)
                r.tag = type + prefix_len;
            r.ts_sec = sqlite3_column_int64(stmt, 2);
            r.ts_usec = sqlite3_column_int64(stmt, 3);
            r.lat = sqlite3_column_double(stmt, 4);
            r.lon = sqlite3_column_double(stmt, 5);

            if (with_data) {
                auto txt = reinterpret_cast<const char *>(sqlite3_column_text(stmt, 6));
                auto len = sqlite3_column_bytes(stmt, 6);
                if (txt != nullptr && len > 0)
                    r.json.assign(txt, len);
                r.size = len;
            } else {
                r.size = sqlite3_column_int64(stmt, 6);
            }

            total += r.json.size();
            records.push_back(std::move(r));
        }

        sqlite3_finalize(stmt);
    }

    ostream << "{\"ok\":true,\"records\":[";

    bool first = true;
    for (const auto& r : records) {
        auto head = nlohmann::json{{"id", r.id}, {"tag", r.tag}, {"ts_sec", r.ts_sec},
            {"ts_usec", r.ts_usec}, {"lat", r.lat}, {"lon", r.lon}, {"size", r.size}}.dump(-1, ' ', false,
                    nlohmann::json::error_handler_t::replace);

        ostream << (first ? "" : ",");
        first = false;

        if (!with_data) {
            ostream << head;
            continue;
        }

        // The push API stores compact JSON; it's checked without building the document,
        // then copied as-is
        head.pop_back();
        ostream << head << ",\"data\":";
        if (!r.json.empty() && nlohmann::json::accept(r.json))
            ostream << r.json;
        else
            ostream << "null";
        ostream << "}";
    }

    ostream << "],\"more\":" << (more ? "true" : "false");
    if (!records.empty())
        ostream << ",\"next\":" << records.back().id;
    ostream << "}";
}

void kis_database_logfile::tagged_data_delete_endp_handler(std::shared_ptr<kis_net_beast_httpd_connection> con) {
    std::ostream ostream(&con->response_stream());
    con->set_mime_type("application/json");

    auto fail = [&](int status, const std::string& err) {
        con->set_status(status);
        ostream << nlohmann::json{{"ok", false}, {"error", err}}.dump();
    };

    bool bad = false;

    auto tag = tagged_data_str_opt(con, "tag", bad);
    if (bad || (tag.has_value() && !tagged_data_valid_tag(*tag)))
        return fail(400, fmt::format("tag has to be 1 to {} letters, digits, '.', '_', or '-'",
                    tagged_data_max_tag));

    auto ts_start = tagged_data_num_opt(con, "ts_start", bad);
    auto ts_end = tagged_data_num_opt(con, "ts_end", bad);
    if (bad)
        return fail(400, "ts_start and ts_end have to be times in seconds");

    bool all = false;
    auto all_opt = tagged_data_str_opt(con, "all", bad);
    if (all_opt.has_value()) {
        if (*all_opt == "true" || *all_opt == "1")
            all = true;
        else if (*all_opt != "false" && *all_opt != "0")
            bad = true;
    }
    if (bad)
        return fail(400, "all has to be true or false");

    const auto ids_err = fmt::format("ids has to be a list of 1 to {} record ids", tagged_data_max_limit);
    std::vector<int64_t> ids;
    bool have_ids = false;

    const auto& j = con->json();
    auto ids_k = j.is_object() ? j.find("ids") : j.end();
    if (j.is_object() && ids_k != j.end()) {
        if (!ids_k->is_array() || ids_k->empty() || ids_k->size() > tagged_data_max_limit)
            return fail(400, ids_err);
        for (const auto& i : *ids_k) {
            if (!i.is_number_integer() || (i.is_number_unsigned() && i.get<uint64_t>() > INT64_MAX) ||
                    i.get<int64_t>() < 1)
                return fail(400, ids_err);
            ids.push_back(i.get<int64_t>());
        }
        have_ids = true;
    } else if (con->http_variables().find("ids") != con->http_variables().end()) {
        return fail(400, ids_err);
    }

    // An empty request never deletes everything by accident
    if (!tag.has_value() && !have_ids && !ts_start.has_value() && !ts_end.has_value() && !all)
        return fail(400, "give a tag, ids, ts_start, or ts_end, or all to delete every tagged record");

    db_writer_guard writer_lk(this);

    if (!db_enabled)
        return fail(400, "kismetdb log not enabled");

    // Only API:<tag> records, whatever else matches
    std::string sql = "DELETE FROM snapshots WHERE snaptype > ? AND snaptype < ?";
    if (tag.has_value())
        sql += " AND snaptype = ?";
    if (ts_start.has_value())
        sql += " AND ts_sec + ts_usec / 1000000.0 >= ?";
    if (ts_end.has_value())
        sql += " AND ts_sec + ts_usec / 1000000.0 <= ?";
    if (have_ids) {
        sql += " AND rowid IN (?";
        for (size_t i = 1; i < ids.size(); i++)
            sql += ",?";
        sql += ")";
    }

    sqlite3_stmt *stmt = nullptr;
    if (sqlite3_prepare_v2(db, sql.c_str(), sql.length(), &stmt, nullptr) != SQLITE_OK) {
        _MSG_ERROR("kis_database_logfile unable to delete tagged data in {}: {}", ds_dbfile, sqlite3_errmsg(db));
        sqlite3_finalize(stmt);
        return fail(500, "the kismetdb log couldn't be changed");
    }

    const std::string snaptype = tag.has_value() ? tagged_data_prefix + *tag : "";

    int b = 1;
    sqlite3_bind_text(stmt, b++, tagged_data_range_lo, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, b++, tagged_data_range_hi, -1, SQLITE_STATIC);
    if (tag.has_value())
        sqlite3_bind_text(stmt, b++, snaptype.c_str(), snaptype.length(), SQLITE_STATIC);
    if (ts_start.has_value())
        sqlite3_bind_double(stmt, b++, *ts_start);
    if (ts_end.has_value())
        sqlite3_bind_double(stmt, b++, *ts_end);
    for (auto i : ids)
        sqlite3_bind_int64(stmt, b++, i);

    // Other threads log on the same connection; hold it so the count is this delete's
    auto conn_mutex = sqlite3_db_mutex(db);
    sqlite3_mutex_enter(conn_mutex);
    auto r = sqlite3_step(stmt);
    auto deleted = sqlite3_changes(db);
    sqlite3_mutex_leave(conn_mutex);

    sqlite3_finalize(stmt);

    if (r != SQLITE_DONE) {
        _MSG_ERROR("kis_database_logfile unable to delete tagged data in {}: {}", ds_dbfile, sqlite3_errmsg(db));
        return fail(500, "the kismetdb log couldn't be changed");
    }

    ostream << nlohmann::json{{"ok", true}, {"deleted", deleted}}.dump();
}

std::shared_ptr<tracker_element>
kis_database_logfile::list_poi_endp_handler(std::shared_ptr<kis_net_beast_httpd_connection> con) {
    auto ret = std::make_shared<tracker_element_vector>();

    if (!db_enabled)
        return ret;

    db_writer_guard writer_lk(this);
    if (!db_enabled)
        return ret;

    // POIs are stored as snapshots by make_poi_endp_handler(); same connection as the writers,
    // so this also sees POIs in the open transaction
    const std::string sql =
        "SELECT ts_sec, ts_usec, lat, lon, json FROM snapshots "
        "WHERE snaptype = 'POI' ORDER BY ts_sec, ts_usec";

    sqlite3_stmt *poi_stmt;
    const char *poi_pz;

    if (sqlite3_prepare(db, sql.c_str(), sql.length(), &poi_stmt, &poi_pz) != SQLITE_OK) {
        _MSG_ERROR("kis_database_logfile unable to query POIs in {}: {}", ds_dbfile, sqlite3_errmsg(db));
        return ret;
    }

    while (sqlite3_step(poi_stmt) == SQLITE_ROW) {
        auto poi = std::make_shared<tracker_element_map>(poi_entry_id);

        poi->insert(std::make_shared<tracker_element_uint64>(poi_ts_sec_id,
                    sqlite3_column_int64(poi_stmt, 0)));
        poi->insert(std::make_shared<tracker_element_uint64>(poi_ts_usec_id,
                    sqlite3_column_int64(poi_stmt, 1)));
        poi->insert(std::make_shared<tracker_element_double>(poi_lat_id,
                    sqlite3_column_double(poi_stmt, 2)));
        poi->insert(std::make_shared<tracker_element_double>(poi_lon_id,
                    sqlite3_column_double(poi_stmt, 3)));

        // The record is {"note": "..."}, or empty when the POI was created without a note
        std::string note;
        auto json_txt = reinterpret_cast<const char *>(sqlite3_column_text(poi_stmt, 4));
        if (json_txt != nullptr) {
            auto j = nlohmann::json::parse(json_txt, nullptr, false);
            if (j.is_object() && j["note"].is_string())
                note = j["note"].get<std::string>();
        }
        poi->insert(std::make_shared<tracker_element_string>(poi_note_id, note));

        ret->push_back(poi);
    }

    sqlite3_finalize(poi_stmt);

    return ret;
}

pcapng_stream_database::pcapng_stream_database(future_chainbuf* buffer) :
    pcapng_stream_futurebuf(buffer,
			pcapng_stream_accept_ftor(),
			pcapng_stream_select_ftor(),
            1024*512,
            true),
    next_pcap_intf_id{0} {

}

pcapng_stream_database::~pcapng_stream_database() {
    chainbuf->cancel();
}

void pcapng_stream_database::start_stream() {
    pcapng_stream_futurebuf::start_stream();

    // Populate a junk interface
    add_database_interface("0", "lo", "Placeholder for missing interface");
}

void pcapng_stream_database::stop_stream(std::string in_reason) {
    pcapng_stream_futurebuf::stop_stream(in_reason);
}

void pcapng_stream_database::add_database_interface(const std::string& in_uuid, const std::string& in_interface,
        const std::string& in_name) {

    if (db_uuid_intf_map.find(in_uuid) != db_uuid_intf_map.end())
        return;

    auto intf = std::make_shared<db_interface>(in_uuid, in_interface, in_name);
    intf->pcapnum = next_pcap_intf_id;
    next_pcap_intf_id++;

    db_uuid_intf_map[in_uuid] = intf;
}

int pcapng_stream_database::pcapng_write_database_packet(uint64_t time_s, uint64_t time_us,
        const std::string& interface_uuid, unsigned int dlt, const std::string& data) {

    // A cancelled stream drops writes, and pcapng_write_packet only says 0; the downloads
    // stop on this instead of reading the rest of their query
    if (!chainbuf->running())
        return -1;

    auto pcap_intf_i = db_uuid_intf_map.find(interface_uuid);

    // Shim the junk interface if we can't find it
    if (pcap_intf_i == db_uuid_intf_map.end())
        pcap_intf_i = db_uuid_intf_map.find("0");

    auto pcap_intf = pcap_intf_i->second;
    int ng_interface_id;

    if (pcap_intf->dlt != dlt)
        pcap_intf->dlt = dlt;

    // Same key the interface block was stored under; the bare interface number never
    // matched it, so every packet wrote a new interface block
    auto ds_id_rec =
        datasource_id_map.find(idb_key{pcap_intf->pcapnum, static_cast<int>(pcap_intf->dlt)});

    if (ds_id_rec == datasource_id_map.end()) {
        ng_interface_id = pcapng_make_idb(pcap_intf->pcapnum, pcap_intf->interface,
                fmt::format("kismetdb stored interface {} {}", pcap_intf->interface,
                    pcap_intf->uuid), pcap_intf->dlt);

        if (ng_interface_id < 0)
            return -1;

    } else {
        ng_interface_id = ds_id_rec->second;
    }

    struct timeval ts;
    ts.tv_sec = time_s;
    ts.tv_usec = time_us;

    return pcapng_write_packet(ng_interface_id, ts, data, data.length());
}

