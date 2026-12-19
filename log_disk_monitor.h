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

#ifndef __LOG_DISK_MONITOR_H__
#define __LOG_DISK_MONITOR_H__

#include "config.h"

#include <atomic>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include "kis_mutex.h"
#include "log_disk_util.h"
#include "trackedcomponent.h"

// One filesystem holding active logs, as /logging/disk reports it
class log_disk_fs_record : public tracker_component {
public:
    log_disk_fs_record() :
        tracker_component() {
        register_fields();
        reserve_fields(nullptr);
    }

    log_disk_fs_record(int in_id) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(nullptr);
    }

    log_disk_fs_record(int in_id, std::shared_ptr<tracker_element_map> e) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(e);
    }

    virtual uint32_t get_signature() const override {
        return adler32_checksum("log_disk_fs_record");
    }

    virtual std::shared_ptr<tracker_element> clone_type() noexcept override {
        using this_t = typename std::remove_pointer<decltype(this)>::type;
        auto r = std::make_shared<this_t>();
        r->set_id(this->get_id());
        return r;
    }

    __Proxy(total_bytes, uint64_t, uint64_t, uint64_t, total_bytes);
    __Proxy(avail_bytes, uint64_t, uint64_t, uint64_t, avail_bytes);
    __Proxy(avail_percent, double, double, double, avail_percent);
    __Proxy(low, uint8_t, bool, bool, low);
    __Proxy(log_rate, double, double, double, log_rate);
    __Proxy(fs_fill_rate, double, double, double, fs_fill_rate);
    __Proxy(seconds_until_full, int64_t, int64_t, int64_t, seconds_until_full);
    __Proxy(last_check, uint64_t, uint64_t, uint64_t, last_check);

    void set_dirs(const std::vector<std::string>& in_dirs);

protected:
    virtual void register_fields() override;

    std::shared_ptr<tracker_element_vector> dirs;
    std::shared_ptr<tracker_element_uint64> total_bytes;
    std::shared_ptr<tracker_element_uint64> avail_bytes;
    std::shared_ptr<tracker_element_double> avail_percent;
    std::shared_ptr<tracker_element_uint8> low;
    std::shared_ptr<tracker_element_double> log_rate;
    std::shared_ptr<tracker_element_double> fs_fill_rate;
    std::shared_ptr<tracker_element_int64> seconds_until_full;
    std::shared_ptr<tracker_element_uint64> last_check;
};

// Checks the free space on every filesystem holding an active log every
// logging.disk_alert.interval seconds, and raises LOWDISKSPACE when it falls below
// logging.disk_alert.min_free_mb or min_free_percent, with how fast the logs are growing.
//
// Sampling runs on a timetracker worker.  stat/statvfs/realpath run with no lock held (a hung
// network mount blocks that one worker); disk_mutex guards the state and the tracked fields,
// is taken alone, and also serializes /logging/disk.  Alerts and messages go out after it's
// released.
class log_disk_monitor : public tracker_component,
    public std::enable_shared_from_this<log_disk_monitor> {
public:
    // The files and directories of the logs to watch; called from the timer with no lock held
    using targets_func_t = std::function<log_disk_footprint ()>;

    static constexpr size_t max_filesystems = 16;
    static constexpr size_t max_dirs_per_fs = 8;
    static constexpr size_t max_dirs = max_filesystems * max_dirs_per_fs;
    // A filesystem not seen for this many intervals is dropped
    static constexpr unsigned int stale_intervals = 10;
    // Directory names in the alert text
    static constexpr size_t max_alert_dir_len = 256;
    static constexpr size_t max_warned_dirs = 16;

    log_disk_monitor();
    // A timer left running (stop() not called) finds the monitor gone and removes itself
    virtual ~log_disk_monitor() = default;

    virtual uint32_t get_signature() const override {
        return adler32_checksum("log_disk_monitor");
    }

    virtual std::shared_ptr<tracker_element> clone_type() noexcept override {
        return std::make_shared<log_disk_monitor>();
    }

    // Read logging.disk_alert.*; when it is enabled, define LOWDISKSPACE and start sampling
    void start(targets_func_t in_targets);

    // Stop sampling and wait for a running sample to finish; the caller holds no lock
    void stop();

    kis_mutex& get_mutex() { return disk_mutex; }

protected:
    virtual void register_fields() override;

    struct fs_state {
        fs_state(unsigned int interval_s, unsigned int window_s) :
            window{interval_s, window_s} { }

        std::vector<std::string> dirs;
        uint64_t total = 0;
        uint64_t avail = 0;
        uint64_t cumulative_log_bytes = 0;
        double last_seen_s = 0;
        disk_rate_window window;
        low_space_state state;
        std::shared_ptr<log_disk_fs_record> record;
    };

    void sample();

    // The soonest estimate the alert text gives: the log rate, or the filesystem's when it
    // is log_disk_other_writer_factor faster
    static std::optional<double> until_full(uint64_t avail, std::optional<double> log_rate,
            std::optional<double> fs_rate);

    static std::string alert_dirs(const std::vector<std::string>& dirs);

    kis_mutex disk_mutex{"log_disk_monitor"};

    disk_alert_config conf;
    targets_func_t targets;
    std::atomic<int> timer_id{-1};
    int alert_ref = -1;

    std::map<uint64_t, fs_state> fs_map;
    log_file_growth growth;
    bool fs_cap_warned = false;
    std::set<std::string> warned_dirs;

    int fs_entry_id = -1;

    std::shared_ptr<tracker_element_uint8> enabled;
    std::shared_ptr<tracker_element_uint64> min_free_mb;
    std::shared_ptr<tracker_element_double> min_free_percent;
    std::shared_ptr<tracker_element_uint64> interval;
    std::shared_ptr<tracker_element_uint64> rate_window;
    std::shared_ptr<tracker_element_uint64> repeat;
    std::shared_ptr<tracker_element_vector> filesystems;
};

#endif
