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
#include <array>
#include <cmath>
#include <limits>

#include "fmt.h"
#include "log_disk_util.h"

std::string log_disk_dir_of(const std::string& path) {
    const auto slash = path.find_last_of('/');

    if (slash == std::string::npos)
        return ".";

    if (slash == 0)
        return "/";

    return path.substr(0, slash);
}

log_disk_footprint log_disk_default_footprint(const std::string& path) {
    log_disk_footprint fp;

    if (path.empty())
        return fp;

    fp.growth_paths = {path, path + "-wal", path + "-journal"};
    fp.dirs = {log_disk_dir_of(path)};

    return fp;
}

disk_alert_config validate_disk_alert_config(const disk_alert_raw_config& raw,
        std::vector<std::string>& problems) {
    disk_alert_config conf;

    auto min_free_mb = raw.min_free_mb;
    if (min_free_mb > disk_alert_config::max_min_free_mb) {
        problems.push_back(fmt::format("logging.disk_alert.min_free_mb is more than {}, using {}",
                    disk_alert_config::max_min_free_mb, disk_alert_config::max_min_free_mb));
        min_free_mb = disk_alert_config::max_min_free_mb;
    }
    conf.min_free_bytes = min_free_mb * 1024 * 1024;

    if (!std::isfinite(raw.min_free_percent) || raw.min_free_percent < 0 ||
            raw.min_free_percent > 100) {
        problems.push_back("logging.disk_alert.min_free_percent must be from 0 to 100, ignoring it");
        conf.min_free_percent = 0;
    } else {
        conf.min_free_percent = raw.min_free_percent;
    }

    const auto interval = std::clamp<uint64_t>(raw.interval_s, disk_alert_config::min_interval_s,
            disk_alert_config::max_interval_s);
    if (interval != raw.interval_s)
        problems.push_back(fmt::format("logging.disk_alert.interval must be from {} to {} seconds, "
                    "using {}", disk_alert_config::min_interval_s, disk_alert_config::max_interval_s,
                    interval));
    conf.interval_s = static_cast<unsigned int>(interval);

    // At least two samples, and no more than max_samples to span it
    const uint64_t min_window = 2 * interval;
    const uint64_t max_window = std::min<uint64_t>(disk_alert_config::max_rate_window_s,
            (disk_alert_config::max_samples - 1) * interval);

    if (raw.rate_window_s) {
        const auto window = std::clamp<uint64_t>(*raw.rate_window_s, min_window, max_window);
        if (window != *raw.rate_window_s)
            problems.push_back(fmt::format("logging.disk_alert.rate_window must be from {} to {} "
                        "seconds with an interval of {}, using {}", min_window, max_window,
                        interval, window));
        conf.rate_window_s = static_cast<unsigned int>(window);
    } else {
        conf.rate_window_s = static_cast<unsigned int>(std::clamp<uint64_t>(900, min_window,
                    max_window));
    }

    conf.repeat_s = raw.repeat_s;

    return conf;
}

uint64_t log_disk_fs_bytes(uint64_t count, uint64_t unit_size) {
    uint64_t r;

    if (__builtin_mul_overflow(count, unit_size, &r))
        return std::numeric_limits<uint64_t>::max();

    return r;
}

std::optional<double> log_disk_avail_percent(uint64_t avail, uint64_t total) {
    if (total == 0)
        return std::nullopt;

    return std::min(100.0, static_cast<double>(avail) * 100.0 / static_cast<double>(total));
}

disk_rate_window::disk_rate_window(unsigned int in_interval_s, unsigned int in_window_s) :
    cap{std::clamp<size_t>(static_cast<size_t>(in_window_s / std::max(in_interval_s, 1U)) + 1, 2,
            disk_alert_config::max_samples)},
    window_s{static_cast<double>(in_window_s)},
    min_span_s{static_cast<double>(in_interval_s) / 2} { }

void disk_rate_window::add(double t_s, uint64_t cumulative_log_bytes, uint64_t avail_bytes) {
    if (!std::isfinite(t_s))
        return;

    // A monotonic clock doesn't go back; if it somehow does, start over rather than divide by
    // a negative span
    if (!samples.empty() && t_s < samples.back().t_s)
        samples.clear();

    samples.push_back({t_s, cumulative_log_bytes, avail_bytes});

    while (samples.size() > cap)
        samples.pop_front();

    // Keep the newest sample at least a window old as the base of the rates
    while (samples.size() > 2 && samples.back().t_s - samples[1].t_s >= window_s)
        samples.pop_front();
}

std::optional<double> disk_rate_window::span_s() const {
    if (samples.size() < 2)
        return std::nullopt;

    const auto dt = samples.back().t_s - samples.front().t_s;

    if (!(dt >= min_span_s) || dt <= 0)
        return std::nullopt;

    return dt;
}

std::optional<double> disk_rate_window::log_rate() const {
    const auto dt = span_s();

    if (!dt)
        return std::nullopt;

    const auto& first = samples.front();
    const auto& last = samples.back();

    if (last.log_bytes <= first.log_bytes)
        return 0.0;

    return static_cast<double>(last.log_bytes - first.log_bytes) / *dt;
}

std::optional<double> disk_rate_window::fs_fill_rate() const {
    const auto dt = span_s();

    if (!dt)
        return std::nullopt;

    const auto& first = samples.front();
    const auto& last = samples.back();

    if (first.avail >= last.avail)
        return static_cast<double>(first.avail - last.avail) / *dt;

    return -static_cast<double>(last.avail - first.avail) / *dt;
}

std::map<uint64_t, uint64_t> log_file_growth::update(const std::vector<log_file_obs>& observed) {
    std::map<uint64_t, uint64_t> grown;
    std::map<std::pair<uint64_t, uint64_t>, uint64_t> next;

    for (const auto& o : observed) {
        const auto key = std::make_pair(o.dev, o.ino);

        // The same file through two paths counts once
        if (next.contains(key))
            continue;

        if (next.size() >= max_files)
            break;

        next.emplace(key, o.size);

        uint64_t delta = 0;
        const auto prev = last_size.find(key);

        if (prev != last_size.end()) {
            if (o.size > prev->second)
                delta = o.size - prev->second;
        } else if (primed) {
            delta = o.size;
        }

        auto& g = grown[o.dev];
        g = (g > std::numeric_limits<uint64_t>::max() - delta) ?
            std::numeric_limits<uint64_t>::max() : g + delta;
    }

    last_size = std::move(next);
    primed = true;

    return grown;
}

bool low_space_state::below(const disk_alert_config& conf, uint64_t avail,
        std::optional<double> avail_percent) {
    if (conf.min_free_bytes > 0 && avail < conf.min_free_bytes)
        return true;

    if (conf.min_free_percent > 0 && avail_percent && *avail_percent < conf.min_free_percent)
        return true;

    return false;
}

bool low_space_state::rearmed(const disk_alert_config& conf, uint64_t avail,
        std::optional<double> avail_percent) {
    if (conf.min_free_bytes > 0) {
        const auto margin = std::max(conf.min_free_bytes / 20, min_rearm_margin_bytes);
        const auto limit = conf.min_free_bytes > std::numeric_limits<uint64_t>::max() - margin ?
            std::numeric_limits<uint64_t>::max() : conf.min_free_bytes + margin;

        if (avail < limit)
            return false;
    }

    if (conf.min_free_percent > 0 && avail_percent &&
            *avail_percent < conf.min_free_percent + rearm_margin_percent)
        return false;

    return true;
}

low_space_event low_space_state::update(const disk_alert_config& conf, uint64_t avail,
        std::optional<double> avail_percent, double now_s) {
    if (!low) {
        if (!below(conf, avail, avail_percent))
            return low_space_event::none;

        low = true;
        last_alert_s = now_s;
        return low_space_event::raise;
    }

    if (rearmed(conf, avail, avail_percent)) {
        low = false;
        return low_space_event::recovered;
    }

    if (conf.repeat_s > 0 && now_s - last_alert_s >= static_cast<double>(conf.repeat_s)) {
        last_alert_s = now_s;
        return low_space_event::repeat;
    }

    return low_space_event::none;
}

std::optional<double> log_disk_seconds_until_full(uint64_t avail, std::optional<double> rate) {
    if (!rate || !std::isfinite(*rate) || *rate <= 0)
        return std::nullopt;

    return static_cast<double>(avail) / *rate;
}

std::string log_disk_format_bytes(uint64_t bytes) {
    static constexpr std::array<const char *, 6> units{"KB", "MB", "GB", "TB", "PB", "EB"};

    if (bytes < 1024)
        return fmt::format("{} bytes", bytes);

    double v = static_cast<double>(bytes) / 1024;
    size_t u = 0;

    while (v >= 1024 && u + 1 < units.size()) {
        v /= 1024;
        u++;
    }

    if (v < 10)
        return fmt::format("{:.1f} {}", v, units[u]);

    return fmt::format("{:.0f} {}", v, units[u]);
}

std::string log_disk_format_rate(double bytes_per_s) {
    if (!std::isfinite(bytes_per_s) || bytes_per_s < 0)
        return "an unknown rate";

    const auto per_h = bytes_per_s * 3600;

    // 2^64 as a double; anything at or above it saturates
    constexpr double max_u64 = 18446744073709551616.0;
    const auto b = per_h >= max_u64 ? std::numeric_limits<uint64_t>::max() :
        static_cast<uint64_t>(per_h);

    return log_disk_format_bytes(b) + "/h";
}

std::string log_disk_format_duration(double seconds) {
    constexpr double minute = 60, hour = 3600, day = 86400, year = 365 * day;

    if (!std::isfinite(seconds) || seconds < 0)
        return "an unknown time";

    if (seconds >= year)
        return "over 1 year";

    if (seconds < minute)
        return "under a minute";

    const auto total_min = static_cast<uint64_t>(seconds / minute);

    if (seconds < hour)
        return fmt::format("{} min", total_min);

    if (seconds < day)
        return fmt::format("{} h {} min", total_min / 60, total_min % 60);

    const auto total_h = static_cast<uint64_t>(seconds / hour);

    return fmt::format("{} d {} h", total_h / 24, total_h % 24);
}

static std::string full_in_text(double seconds) {
    if (seconds < 60)
        return "it is full in under a minute";

    if (seconds >= 365.0 * 86400)
        return "it won't be full for over a year";

    return "it is full in about " + log_disk_format_duration(seconds);
}

static std::string percent_text(std::optional<double> avail_percent) {
    if (!avail_percent)
        return "";

    return fmt::format(" ({:.1f}%)", *avail_percent);
}

std::string log_disk_low_text(const disk_alert_config& conf, const low_space_report& rep) {
    const bool bytes_low = conf.min_free_bytes > 0 && rep.avail < conf.min_free_bytes;
    const bool pct_low = !bytes_low && low_space_state::below(conf, rep.avail, rep.avail_percent);

    std::string threshold;
    if (bytes_low || (!pct_low && conf.min_free_bytes > 0))
        threshold = fmt::format("the {} minimum (logging.disk_alert.min_free_mb)",
                log_disk_format_bytes(conf.min_free_bytes));
    else
        threshold = fmt::format("the {:.1f}% minimum (logging.disk_alert.min_free_percent)",
                conf.min_free_percent);

    auto text = fmt::format("{} space on the filesystem holding {} is {}{}, {} {}.",
            rep.repeat ? "Still low: free" : "Free", rep.dirs, log_disk_format_bytes(rep.avail),
            percent_text(rep.avail_percent), (bytes_low || pct_low) ? "below" : "just above",
            threshold);

    double log_rate = 0;

    if (!rep.log_rate) {
        text += "  How fast Kismet's logs are growing isn't known yet.";
    } else if (*rep.log_rate <= 0) {
        text += "  Kismet's logs aren't growing.";
    } else {
        log_rate = *rep.log_rate;
        text += fmt::format("  Kismet's logs are growing about {}", log_disk_format_rate(log_rate));

        const auto until_full = log_disk_seconds_until_full(rep.avail, log_rate);
        if (until_full)
            text += "; at that rate " + full_in_text(*until_full);

        text += ".";
    }

    if (rep.fs_fill_rate && *rep.fs_fill_rate > 0 &&
            *rep.fs_fill_rate > log_rate * log_disk_other_writer_factor) {
        text += fmt::format("  Free space is falling faster, about {}, so other files on it are "
                "growing too", log_disk_format_rate(*rep.fs_fill_rate));

        const auto until_full = log_disk_seconds_until_full(rep.avail, rep.fs_fill_rate);
        if (until_full)
            text += "; at that rate " + full_in_text(*until_full);

        text += ".";
    }

    return text;
}

std::string log_disk_recovered_text(const std::string& dirs, uint64_t avail,
        std::optional<double> avail_percent) {
    return fmt::format("Free space on the filesystem holding {} is back up to {}{}.", dirs,
            log_disk_format_bytes(avail), percent_text(avail_percent));
}
