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
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <limits>

#include <errno.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <time.h>

#include "alertracker.h"
#include "configfile.h"
#include "fmt.h"
#include "log_disk_monitor.h"
#include "messagebus.h"
#include "timetracker.h"
#include "util.h"

void log_disk_fs_record::register_fields() {
    tracker_component::register_fields();

    register_field("kismet.logtracker.disk.fs.dirs", "log directories on this filesystem", &dirs);
    register_field("kismet.logtracker.disk.fs.total_bytes", "size of the filesystem (bytes)",
            &total_bytes);
    register_field("kismet.logtracker.disk.fs.avail_bytes", "free space available to Kismet (bytes)",
            &avail_bytes);
    register_field("kismet.logtracker.disk.fs.avail_percent",
            "free space available to Kismet (percent of the filesystem)", &avail_percent);
    register_field("kismet.logtracker.disk.fs.low", "free space is below the minimum", &low);
    register_field("kismet.logtracker.disk.fs.log_rate_bytes_s",
            "how fast Kismet's logs on this filesystem grow over the rate window (bytes/s), "
            "-1 while unknown", &log_rate);
    register_field("kismet.logtracker.disk.fs.fs_fill_rate_bytes_s",
            "how fast free space falls over the rate window (bytes/s, negative when it grows), "
            "0 while unknown", &fs_fill_rate);
    register_field("kismet.logtracker.disk.fs.seconds_until_full",
            "estimated seconds until the filesystem is full, -1 when unknown or not filling",
            &seconds_until_full);
    register_field("kismet.logtracker.disk.fs.last_check", "last check (unix time)", &last_check);
}

void log_disk_fs_record::set_dirs(const std::vector<std::string>& in_dirs) {
    dirs->clear();

    for (const auto& d : in_dirs)
        dirs->push_back(std::make_shared<tracker_element_string>(d));
}

log_disk_monitor::log_disk_monitor() :
    tracker_component() {
    register_fields();
    reserve_fields(nullptr);
}

void log_disk_monitor::register_fields() {
    tracker_component::register_fields();

    set_id(Globalreg::globalreg->entrytracker->register_field("kismet.logtracker.disk",
                tracker_element_factory<tracker_element_map>(), "log disk space monitor"));

    register_field("kismet.logtracker.disk.enabled", "free space is being checked", &enabled);
    register_field("kismet.logtracker.disk.min_free_mb", "logging.disk_alert.min_free_mb",
            &min_free_mb);
    register_field("kismet.logtracker.disk.min_free_percent", "logging.disk_alert.min_free_percent",
            &min_free_percent);
    register_field("kismet.logtracker.disk.interval", "seconds between checks", &interval);
    register_field("kismet.logtracker.disk.rate_window", "seconds the growth rates cover",
            &rate_window);
    register_field("kismet.logtracker.disk.repeat",
            "seconds between repeats of the alert while space stays low, 0 for once", &repeat);
    register_field("kismet.logtracker.disk.filesystems", "filesystems holding active logs",
            &filesystems);

    fs_entry_id =
        Globalreg::globalreg->entrytracker->register_field("kismet.logtracker.disk.fs",
                tracker_element_factory<log_disk_fs_record>(), "filesystem holding logs");
}

void log_disk_monitor::start(targets_func_t in_targets) {
    auto cfg = Globalreg::globalreg->kismet_config;

    disk_alert_raw_config raw;
    raw.min_free_mb = cfg->fetch_opt_as<uint64_t>("logging.disk_alert.min_free_mb", 0);
    raw.min_free_percent = cfg->fetch_opt_as<double>("logging.disk_alert.min_free_percent", 0);
    raw.interval_s = cfg->fetch_opt_as<uint64_t>("logging.disk_alert.interval", raw.interval_s);
    if (cfg->fetch_opt("logging.disk_alert.rate_window").length())
        raw.rate_window_s = cfg->fetch_opt_as<uint64_t>("logging.disk_alert.rate_window", 900);
    raw.repeat_s = cfg->fetch_opt_as<uint64_t>("logging.disk_alert.repeat", raw.repeat_s);

    std::vector<std::string> problems;
    const auto c = validate_disk_alert_config(raw, problems);

    for (const auto& p : problems)
        _MSG_ERROR("{}", p);

    if (!c.enabled())
        return;

    auto alertracker = Globalreg::fetch_mandatory_global_as<alert_tracker>();
    const auto ref = alertracker->activate_configured_alert("LOWDISKSPACE", "SYSTEM",
            kis_alert_severity::high,
            "Free space on a filesystem holding Kismet's logs is below logging.disk_alert.min_free_mb "
            "or logging.disk_alert.min_free_percent.  The alert says how fast the logs are growing "
            "and about how long until the filesystem is full; it repeats every "
            "logging.disk_alert.repeat seconds while space stays low.");

    {
        kis_lock_guard<kis_mutex> lk(disk_mutex, "log_disk_monitor start");

        conf = c;
        targets = std::move(in_targets);
        alert_ref = ref;

        enabled->set(1);
        min_free_mb->set(c.min_free_bytes / (1024 * 1024));
        min_free_percent->set(c.min_free_percent);
        interval->set(c.interval_s);
        rate_window->set(c.rate_window_s);
        repeat->set(c.repeat_s);
    }

    std::weak_ptr<log_disk_monitor> weak = shared_from_this();

    timer_id = Globalreg::globalreg->timetracker->register_timer(std::chrono::seconds(c.interval_s), 1,
            [weak](int) -> int {
                auto self = weak.lock();
                if (self == nullptr)
                    return 0;

                try {
                    self->sample();
                } catch (const std::exception& e) {
                    _MSG_ERROR("Checking the free space for logs failed: {}", e.what());
                }

                return 1;
            });

    _MSG_INFO("Checking the free space on filesystems holding logs every {} seconds", c.interval_s);
}

void log_disk_monitor::stop() {
    const auto id = timer_id.exchange(-1);

    if (id >= 0 && Globalreg::globalreg->timetracker != nullptr)
        Globalreg::globalreg->timetracker->remove_timer(id);
}

std::optional<double> log_disk_monitor::until_full(uint64_t avail, std::optional<double> log_rate,
        std::optional<double> fs_rate) {
    const auto lr = log_rate.value_or(0);

    if (fs_rate && *fs_rate > 0 && *fs_rate > std::max(lr, 0.0) * log_disk_other_writer_factor)
        return log_disk_seconds_until_full(avail, fs_rate);

    return log_disk_seconds_until_full(avail, log_rate);
}

std::string log_disk_monitor::alert_dirs(const std::vector<std::string>& dirs) {
    std::string r;

    for (const auto& d : dirs) {
        if (!r.empty())
            r += ", ";

        if (d.length() > max_alert_dir_len) {
            // Don't split a UTF-8 sequence
            auto n = max_alert_dir_len;
            while (n > 0 && (static_cast<unsigned char>(d[n]) & 0xC0) == 0x80)
                n--;
            r += d.substr(0, n) + "...";
        } else {
            r += d;
        }
    }

    return r;
}

void log_disk_monitor::sample() {
    targets_func_t tf;

    {
        kis_lock_guard<kis_mutex> lk(disk_mutex, "log_disk_monitor targets");
        tf = targets;
    }

    if (!tf)
        return;

    const auto fp = tf();

    // stat and statvfs with no lock held: a hung mount stalls only this timer
    std::vector<log_file_obs> files;
    std::set<std::string> seen_paths;

    for (const auto& p : fp.growth_paths) {
        if (seen_paths.size() >= log_file_growth::max_files)
            break;

        if (p.empty() || p.length() > PATH_MAX || !seen_paths.insert(p).second)
            continue;

        struct stat st;
        if (stat(p.c_str(), &st) != 0 || !S_ISREG(st.st_mode))
            continue;

        files.push_back({static_cast<uint64_t>(st.st_dev), static_cast<uint64_t>(st.st_ino),
                st.st_size > 0 ? static_cast<uint64_t>(st.st_size) : 0});
    }

    struct dir_obs {
        uint64_t dev;
        std::string path;
        uint64_t total;
        uint64_t avail;
    };

    std::vector<dir_obs> dirs;
    std::set<std::string> seen_dirs;
    std::vector<std::string> statvfs_failed;

    for (const auto& d : fp.dirs) {
        if (seen_dirs.size() >= max_dirs)
            break;

        if (d.empty() || d.length() > PATH_MAX || !seen_dirs.insert(d).second)
            continue;

        // A directory that isn't there (yet) has no logs to fill it
        struct stat st;
        if (stat(d.c_str(), &st) != 0 || !S_ISDIR(st.st_mode))
            continue;

        struct statvfs vfs;
        if (statvfs(d.c_str(), &vfs) != 0) {
            statvfs_failed.push_back(fmt::format("{} - {}", munge_to_printable(d),
                        kis_strerror_r(errno)));
            continue;
        }

        std::string shown = d;
        std::unique_ptr<char, decltype(&free)> real{realpath(d.c_str(), nullptr), &free};
        if (real != nullptr)
            shown = real.get();

        const uint64_t unit = vfs.f_frsize != 0 ? vfs.f_frsize : vfs.f_bsize;

        dirs.push_back({static_cast<uint64_t>(st.st_dev), munge_to_printable(shown),
                log_disk_fs_bytes(vfs.f_blocks, unit), log_disk_fs_bytes(vfs.f_bavail, unit)});
    }

    const auto now_s =
        std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count();
    const auto now_unix = static_cast<uint64_t>(time(nullptr));

    std::vector<std::string> alerts;
    std::vector<std::string> infos;
    std::vector<std::string> errors;
    int aref;

    {
        kis_lock_guard<kis_mutex> lk(disk_mutex, "log_disk_monitor sample");

        aref = alert_ref;

        for (const auto& f : statvfs_failed) {
            if (warned_dirs.size() < max_warned_dirs && warned_dirs.insert(f).second)
                errors.push_back(fmt::format("Can't check the free space for logs in {}", f));
        }

        const auto grown = growth.update(files);
        std::set<uint64_t> seen_devs;

        for (const auto& d : dirs) {
            auto fi = fs_map.find(d.dev);

            if (fi == fs_map.end()) {
                if (fs_map.size() >= max_filesystems) {
                    if (!fs_cap_warned) {
                        fs_cap_warned = true;
                        errors.push_back(fmt::format("Logs are on more than {} filesystems; "
                                    "free space is checked on the first {} only",
                                    max_filesystems, max_filesystems));
                    }
                    continue;
                }

                fi = fs_map.emplace(d.dev, fs_state{conf.interval_s, conf.rate_window_s}).first;
                fi->second.record = std::make_shared<log_disk_fs_record>(fs_entry_id);
            }

            auto& fs = fi->second;

            if (seen_devs.insert(d.dev).second) {
                fs.dirs.clear();
                fs.total = d.total;
                fs.avail = d.avail;
            }

            if (fs.dirs.size() < max_dirs_per_fs &&
                    std::find(fs.dirs.begin(), fs.dirs.end(), d.path) == fs.dirs.end())
                fs.dirs.push_back(d.path);
        }

        for (const auto dev : seen_devs) {
            auto& fs = fs_map.at(dev);

            const auto gi = grown.find(dev);
            if (gi != grown.end())
                fs.cumulative_log_bytes =
                    fs.cumulative_log_bytes > std::numeric_limits<uint64_t>::max() - gi->second ?
                    std::numeric_limits<uint64_t>::max() : fs.cumulative_log_bytes + gi->second;

            fs.window.add(now_s, fs.cumulative_log_bytes, fs.avail);
            fs.last_seen_s = now_s;

            const auto pct = log_disk_avail_percent(fs.avail, fs.total);
            const auto event = fs.state.update(conf, fs.avail, pct, now_s);
            const auto lr = fs.window.log_rate();
            const auto fr = fs.window.fs_fill_rate();
            const auto full = until_full(fs.avail, lr, fr);

            auto& rec = fs.record;
            rec->set_dirs(fs.dirs);
            rec->set_total_bytes(fs.total);
            rec->set_avail_bytes(fs.avail);
            rec->set_avail_percent(pct.value_or(0));
            rec->set_low(fs.state.is_low());
            rec->set_log_rate(lr.value_or(-1));
            rec->set_fs_fill_rate(fr.value_or(0));
            rec->set_seconds_until_full(full && *full < static_cast<double>(std::numeric_limits<int64_t>::max()) ?
                    static_cast<int64_t>(*full) : -1);
            rec->set_last_check(now_unix);

            if (event == low_space_event::raise || event == low_space_event::repeat) {
                low_space_report rep;
                rep.dirs = alert_dirs(fs.dirs);
                rep.avail = fs.avail;
                rep.avail_percent = pct;
                rep.log_rate = lr;
                rep.fs_fill_rate = fr;
                rep.repeat = event == low_space_event::repeat;
                alerts.push_back(log_disk_low_text(conf, rep));
            } else if (event == low_space_event::recovered) {
                infos.push_back(log_disk_recovered_text(alert_dirs(fs.dirs), fs.avail, pct));
            }
        }

        const auto stale_s = static_cast<double>(stale_intervals) * conf.interval_s;
        std::erase_if(fs_map, [&](const auto& kv) {
                return now_s - kv.second.last_seen_s > stale_s;
            });

        filesystems->clear();
        for (const auto& kv : fs_map)
            filesystems->push_back(kv.second.record);
    }

    for (const auto& e : errors)
        _MSG_ERROR("{}", e);

    for (const auto& i : infos)
        _MSG_INFO("{}", i);

    if (alerts.empty())
        return;

    auto alertracker = Globalreg::fetch_global_as<alert_tracker>();
    if (alertracker == nullptr)
        return;

    for (const auto& a : alerts)
        alertracker->raise_alert(aref, nullptr, mac_addr{}, mac_addr{}, mac_addr{}, mac_addr{}, "", a);
}
