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

#ifndef __LOG_DISK_UTIL_H__
#define __LOG_DISK_UTIL_H__

// The decisions behind the log disk space alert (logging.disk_alert.*): growth rates, the
// low-space state and the alert text.  No globals and no I/O, so they're tested out of body
// (test/log_disk).

#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

// Files a log writes (growth_paths) and the directories whose filesystems hold them (dirs)
struct log_disk_footprint {
    std::vector<std::string> growth_paths;
    std::vector<std::string> dirs;
};

// The directory part of a path: "." for a bare name, "/" for a file in the root
std::string log_disk_dir_of(const std::string& path);

// A log file at path, with the -wal and -journal files sqlite may keep beside it
log_disk_footprint log_disk_default_footprint(const std::string& path);

// logging.disk_alert.* as read from the config, before range checks
struct disk_alert_raw_config {
    uint64_t min_free_mb = 0;
    double min_free_percent = 0;
    uint64_t interval_s = 60;
    // Unset: 900 s, or two intervals when that is longer
    std::optional<uint64_t> rate_window_s;
    uint64_t repeat_s = 3600;
};

struct disk_alert_config {
    static constexpr uint64_t max_min_free_mb = uint64_t{1} << 40;
    static constexpr unsigned int min_interval_s = 5;
    static constexpr unsigned int max_interval_s = 3600;
    static constexpr unsigned int max_rate_window_s = 86400;
    static constexpr size_t max_samples = 1440;

    uint64_t min_free_bytes = 0;
    double min_free_percent = 0;
    unsigned int interval_s = 60;
    unsigned int rate_window_s = 900;
    uint64_t repeat_s = 3600;

    bool enabled() const {
        return min_free_bytes > 0 || min_free_percent > 0;
    }
};

// Range-checked config; each value out of range is replaced (clamped, or the default for a
// percent outside 0-100) and named in problems
disk_alert_config validate_disk_alert_config(const disk_alert_raw_config& raw,
        std::vector<std::string>& problems);

// count * unit_size, saturating instead of wrapping (statvfs block counts)
uint64_t log_disk_fs_bytes(uint64_t count, uint64_t unit_size);

// Free space as a percent of the filesystem, nullopt when its size is 0 (pseudo filesystems)
std::optional<double> log_disk_avail_percent(uint64_t avail, uint64_t total);

// Samples of a filesystem's cumulative log growth and free space, over a window of time
class disk_rate_window {
public:
    disk_rate_window(unsigned int in_interval_s, unsigned int in_window_s);

    // t_s on a monotonic clock, in seconds
    void add(double t_s, uint64_t cumulative_log_bytes, uint64_t avail_bytes);

    // Bytes per second over the window; nullopt until two samples are at least half an
    // interval apart
    std::optional<double> log_rate() const;

    // How fast free space falls, in bytes per second (negative when it grows)
    std::optional<double> fs_fill_rate() const;

    size_t size() const { return samples.size(); }
    size_t capacity() const { return cap; }

protected:
    struct sample {
        double t_s;
        uint64_t log_bytes;
        uint64_t avail;
    };

    std::optional<double> span_s() const;

    std::deque<sample> samples;
    size_t cap;
    double window_s;
    double min_span_s;
};

// Bytes written to each log file since the last sample, by filesystem
struct log_file_obs {
    uint64_t dev;
    uint64_t ino;
    uint64_t size;
};

class log_file_growth {
public:
    static constexpr size_t max_files = 256;

    // Bytes grown per filesystem (st_dev) since the previous call: a file's growth is how
    // much larger it is now; a file first seen after the first call (a new file after a
    // rotation) counts from 0; files already there at the first call only set the baseline;
    // a file that shrank counts 0; files no longer seen are dropped.  What a file wrote
    // between the last sample and its rotation is missed, so the rate is a slight
    // underestimate.
    std::map<uint64_t, uint64_t> update(const std::vector<log_file_obs>& observed);

    size_t size() const { return last_size.size(); }

protected:
    std::map<std::pair<uint64_t, uint64_t>, uint64_t> last_size;
    bool primed = false;
};

enum class low_space_event : uint8_t {
    none,
    raise,
    repeat,
    recovered,
};

// Below threshold, with hysteresis: low when free space drops below min_free_bytes or below
// min_free_percent (each only when above 0); clear again only once it is back above the
// threshold by max(1/20, 16 MB) and by 1 percent point
class low_space_state {
public:
    static constexpr uint64_t min_rearm_margin_bytes = 16ULL * 1024 * 1024;
    static constexpr double rearm_margin_percent = 1.0;

    low_space_event update(const disk_alert_config& conf, uint64_t avail,
            std::optional<double> avail_percent, double now_s);

    bool is_low() const { return low; }

    static bool below(const disk_alert_config& conf, uint64_t avail,
            std::optional<double> avail_percent);
    static bool rearmed(const disk_alert_config& conf, uint64_t avail,
            std::optional<double> avail_percent);

protected:
    bool low = false;
    double last_alert_s = 0;
};

// avail / rate, nullopt when the rate isn't positive
std::optional<double> log_disk_seconds_until_full(uint64_t avail, std::optional<double> rate);

// "812 MB", "1.9 GB", "512 bytes"
std::string log_disk_format_bytes(uint64_t bytes);

// "96 MB/h"
std::string log_disk_format_rate(double bytes_per_s);

// "3 h 12 min", "under a minute", "over 1 year"
std::string log_disk_format_duration(double seconds);

struct low_space_report {
    // Printable, length-capped list of the watched directories
    std::string dirs;
    uint64_t avail = 0;
    std::optional<double> avail_percent;
    std::optional<double> log_rate;
    std::optional<double> fs_fill_rate;
    bool repeat = false;
};

// The free space on the filesystem falls this much faster than the logs grow before the alert
// says so
inline constexpr double log_disk_other_writer_factor = 1.5;

std::string log_disk_low_text(const disk_alert_config& conf, const low_space_report& rep);
std::string log_disk_recovered_text(const std::string& dirs, uint64_t avail,
        std::optional<double> avail_percent);

#endif
