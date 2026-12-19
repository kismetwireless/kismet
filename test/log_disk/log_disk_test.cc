/* The log disk space alert's decisions (log_disk_util): the growth rate window, per-file growth
 * across rotations, the low-space hysteresis and repeats, the config range checks and the alert
 * text, with known values.
 *
 *   tools/unit.sh <tree> test/log_disk/log_disk_test.cc log_disk_util.cc
 *   make test/log_disk/log_disk_test && test/log_disk/log_disk_test
 */

#include "config.h"

#include <cmath>
#include <cstdio>
#include <limits>
#include <string>
#include <vector>

#include "log_disk_util.h"

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

#define CHECK_STR(a, b) do { \
    const std::string a_ = (a); \
    const std::string b_ = (b); \
    if (a_ != b_) { \
        fprintf(stderr, "%s:%d: '%s' != '%s'\n", __FILE__, __LINE__, a_.c_str(), b_.c_str()); \
        failures++; \
    } \
} while (0)

static bool contains(const std::string& s, const std::string& what) {
    return s.find(what) != std::string::npos;
}

static bool near(std::optional<double> v, double expect) {
    return v && std::fabs(*v - expect) <= std::fabs(expect) * 1e-9 + 1e-9;
}

constexpr uint64_t mb = 1024 * 1024;
constexpr uint64_t u64_max = std::numeric_limits<uint64_t>::max();

static void test_paths() {
    CHECK_STR(log_disk_dir_of("/var/log/kismet/a.kismet"), "/var/log/kismet");
    CHECK_STR(log_disk_dir_of("/a.kismet"), "/");
    CHECK_STR(log_disk_dir_of("a.kismet"), ".");
    CHECK_STR(log_disk_dir_of("./a.kismet"), ".");
    CHECK_STR(log_disk_dir_of(""), ".");

    auto fp = log_disk_default_footprint("/l/k.kismet");
    CHECK(fp.growth_paths.size() == 3);
    CHECK(fp.growth_paths == (std::vector<std::string>{"/l/k.kismet", "/l/k.kismet-wal",
                "/l/k.kismet-journal"}));
    CHECK(fp.dirs == std::vector<std::string>{"/l"});

    fp = log_disk_default_footprint("");
    CHECK(fp.growth_paths.empty() && fp.dirs.empty());
}

static void test_config() {
    std::vector<std::string> problems;

    disk_alert_raw_config raw;
    auto c = validate_disk_alert_config(raw, problems);
    CHECK(problems.empty());
    CHECK(!c.enabled());
    CHECK(c.interval_s == 60 && c.rate_window_s == 900 && c.repeat_s == 3600);

    raw.min_free_mb = 1024;
    c = validate_disk_alert_config(raw, problems);
    CHECK(problems.empty() && c.enabled() && c.min_free_bytes == 1024 * mb);

    raw = {};
    raw.min_free_percent = 5;
    c = validate_disk_alert_config(raw, problems);
    CHECK(problems.empty() && c.enabled() && c.min_free_percent == 5);

    // Out of range percent: ignored with a message
    for (double bad : {-1.0, 100.5, 200.0, std::nan(""), std::numeric_limits<double>::infinity()}) {
        problems.clear();
        raw = {};
        raw.min_free_percent = bad;
        c = validate_disk_alert_config(raw, problems);
        CHECK(problems.size() == 1 && c.min_free_percent == 0 && !c.enabled());
    }

    // Huge mb capped so the byte count can't wrap
    problems.clear();
    raw = {};
    raw.min_free_mb = u64_max;
    c = validate_disk_alert_config(raw, problems);
    CHECK(problems.size() == 1);
    CHECK(c.min_free_bytes == disk_alert_config::max_min_free_mb * mb);
    CHECK(c.min_free_bytes / mb == disk_alert_config::max_min_free_mb);

    // Interval clamps
    problems.clear();
    raw = {};
    raw.interval_s = 0;
    c = validate_disk_alert_config(raw, problems);
    CHECK(problems.size() == 1 && c.interval_s == 5);

    problems.clear();
    raw.interval_s = u64_max;
    c = validate_disk_alert_config(raw, problems);
    CHECK(problems.size() == 1 && c.interval_s == 3600);
    // The default window grows to two intervals without a message
    CHECK(c.rate_window_s == 7200);

    // Window clamps: at least 2 intervals, at most a day and 1439 intervals
    problems.clear();
    raw = {};
    raw.rate_window_s = 10;
    c = validate_disk_alert_config(raw, problems);
    CHECK(problems.size() == 1 && c.rate_window_s == 120);

    problems.clear();
    raw.rate_window_s = 1000000;
    c = validate_disk_alert_config(raw, problems);
    CHECK(problems.size() == 1 && c.rate_window_s == 1439 * 60);

    problems.clear();
    raw.interval_s = 120;
    c = validate_disk_alert_config(raw, problems);
    CHECK(problems.size() == 1 && c.rate_window_s == 86400);

    problems.clear();
    raw.interval_s = 5;
    raw.rate_window_s = 86400;
    c = validate_disk_alert_config(raw, problems);
    CHECK(problems.size() == 1 && c.rate_window_s == 1439 * 5);

    problems.clear();
    raw = {};
    raw.repeat_s = 0;
    c = validate_disk_alert_config(raw, problems);
    CHECK(problems.empty() && c.repeat_s == 0);
}

static void test_fs_math() {
    CHECK(log_disk_fs_bytes(0, 4096) == 0);
    CHECK(log_disk_fs_bytes(1000, 4096) == 4096000);
    CHECK(log_disk_fs_bytes(u64_max / 2, 4) == u64_max);
    CHECK(log_disk_fs_bytes(u64_max, u64_max) == u64_max);

    CHECK(!log_disk_avail_percent(0, 0));
    CHECK(!log_disk_avail_percent(100, 0));
    CHECK(near(log_disk_avail_percent(50, 200), 25.0));
    CHECK(near(log_disk_avail_percent(0, 200), 0.0));
    CHECK(near(log_disk_avail_percent(u64_max, u64_max), 100.0));
    // Never above 100, even if avail is reported larger than total
    CHECK(near(log_disk_avail_percent(300, 200), 100.0));
}

static void test_rate_window() {
    disk_rate_window w(60, 900);
    CHECK(w.capacity() == 16);
    CHECK(!w.log_rate() && !w.fs_fill_rate());

    w.add(1000, 0, 10000000);
    CHECK(!w.log_rate() && !w.fs_fill_rate());

    // Same clock: no rate
    w.add(1000, 500, 10000000);
    CHECK(!w.log_rate());

    // Less than half an interval: still no rate
    disk_rate_window w2(60, 900);
    w2.add(0, 0, 0);
    w2.add(29, 100, 0);
    CHECK(!w2.log_rate());
    w2.add(30, 120, 0);
    CHECK(near(w2.log_rate(), 4.0));

    // Steady growth: 6000 bytes a minute, free space falling 12000 bytes a minute
    disk_rate_window s(60, 900);
    for (int i = 0; i <= 30; i++)
        s.add(i * 60.0, static_cast<uint64_t>(i) * 6000, 100000000 - static_cast<uint64_t>(i) * 12000);
    CHECK(near(s.log_rate(), 100.0));
    CHECK(near(s.fs_fill_rate(), 200.0));
    // Rolled off to cover the window, no more
    CHECK(s.size() == 16);

    // Free space growing: a negative fill rate
    disk_rate_window g(60, 900);
    g.add(0, 0, 1000);
    g.add(60, 0, 7000);
    CHECK(near(g.fs_fill_rate(), -100.0));
    CHECK(near(g.log_rate(), 0.0));

    // A burst ages out of the window
    disk_rate_window b(60, 300);
    b.add(0, 0, 0);
    b.add(60, 600000, 0);
    for (int i = 2; i <= 20; i++)
        b.add(i * 60.0, 600000, 0);
    CHECK(near(b.log_rate(), 0.0));

    // A long gap keeps the older sample as the base instead of losing the rate
    disk_rate_window gap(60, 300);
    gap.add(0, 0, 0);
    gap.add(60, 600, 0);
    gap.add(3660, 36600, 0);
    CHECK(near(gap.log_rate(), 10.0));

    // Clock going back starts over
    disk_rate_window back(60, 900);
    back.add(100, 0, 0);
    back.add(200, 100, 0);
    back.add(50, 100, 0);
    CHECK(back.size() == 1 && !back.log_rate());

    back.add(std::nan(""), 0, 0);
    CHECK(back.size() == 1);

    // Capacity clamp
    CHECK(disk_rate_window(60, 0).capacity() == 2);
    CHECK(disk_rate_window(5, 86400).capacity() == disk_alert_config::max_samples);
    CHECK(disk_rate_window(0, 10).capacity() == 11);

    // Huge totals don't overflow
    disk_rate_window h(60, 900);
    h.add(0, 0, u64_max);
    h.add(60, u64_max, 0);
    CHECK(near(h.log_rate(), static_cast<double>(u64_max) / 60));
    CHECK(near(h.fs_fill_rate(), static_cast<double>(u64_max) / 60));
}

static void test_file_growth() {
    log_file_growth fg;

    // Baseline: files present at the first sample count 0
    auto r = fg.update({{1, 10, 5000}, {1, 11, 100}});
    CHECK(r.size() == 1 && r[1] == 0);
    CHECK(fg.size() == 2);

    // Growth, and a file on another filesystem
    r = fg.update({{1, 10, 6000}, {1, 11, 150}, {2, 20, 0}});
    CHECK(r[1] == 1050);
    CHECK(r[2] == 0);

    // Rotation: the old file is gone, the new one counts from 0
    r = fg.update({{1, 12, 300}, {1, 11, 150}, {2, 20, 10}});
    CHECK(r[1] == 300);
    CHECK(r[2] == 10);
    CHECK(fg.size() == 3);

    // Truncation (a WAL reset) counts 0, then growth from there
    r = fg.update({{1, 12, 300}, {1, 11, 0}});
    CHECK(r[1] == 0);
    r = fg.update({{1, 12, 300}, {1, 11, 40}});
    CHECK(r[1] == 40);

    // The same file twice counts once
    r = fg.update({{1, 12, 400}, {1, 12, 400}, {1, 11, 40}});
    CHECK(r[1] == 100);

    // Vanished files drop out
    r = fg.update({});
    CHECK(r.empty() && fg.size() == 0);

    // Cap
    log_file_growth cap;
    std::vector<log_file_obs> many;
    for (uint64_t i = 0; i < log_file_growth::max_files + 50; i++)
        many.push_back({1, i, i});
    cap.update(many);
    CHECK(cap.size() == log_file_growth::max_files);

    // Saturating sum
    log_file_growth sat;
    sat.update({});
    r = sat.update({{1, 1, u64_max}, {1, 2, u64_max}});
    CHECK(r[1] == u64_max);
}

static disk_alert_config conf_of(uint64_t min_mb, double min_pct, uint64_t repeat_s) {
    std::vector<std::string> problems;
    disk_alert_raw_config raw;
    raw.min_free_mb = min_mb;
    raw.min_free_percent = min_pct;
    raw.repeat_s = repeat_s;
    return validate_disk_alert_config(raw, problems);
}

static void test_hysteresis() {
    // Bytes only: 1024 MB, re-arm at +51.2 MB
    auto c = conf_of(1024, 0, 600);
    low_space_state s;

    CHECK(s.update(c, 2000 * mb, 50.0, 0) == low_space_event::none);
    CHECK(s.update(c, 1024 * mb, 50.0, 60) == low_space_event::none);
    CHECK(s.update(c, 1024 * mb - 1, 50.0, 120) == low_space_event::raise);
    CHECK(s.is_low());
    CHECK(s.update(c, 1000 * mb, 50.0, 180) == low_space_event::none);
    // Flapping just above the threshold doesn't recover or raise again
    CHECK(s.update(c, 1030 * mb, 50.0, 240) == low_space_event::none);
    CHECK(s.update(c, 1020 * mb, 50.0, 300) == low_space_event::none);
    // Repeat after 600 s while still low
    CHECK(s.update(c, 1000 * mb, 50.0, 719) == low_space_event::none);
    CHECK(s.update(c, 1000 * mb, 50.0, 720) == low_space_event::repeat);
    CHECK(s.update(c, 1000 * mb, 50.0, 1300) == low_space_event::none);
    CHECK(s.update(c, 1000 * mb, 50.0, 1320) == low_space_event::repeat);
    // Recover past the margin: 1024 + 51.2 MB
    const uint64_t rearm = 1024 * mb + (1024 * mb) / 20;
    CHECK(s.update(c, rearm - 1, 50.0, 1380) == low_space_event::none);
    CHECK(s.update(c, rearm, 50.0, 1440) == low_space_event::recovered);
    CHECK(!s.is_low());
    CHECK(s.update(c, rearm, 50.0, 1500) == low_space_event::none);
    CHECK(s.update(c, 10 * mb, 50.0, 1560) == low_space_event::raise);

    // A small threshold re-arms 16 MB above it
    auto small = conf_of(100, 0, 0);
    low_space_state ss;
    CHECK(ss.update(small, 99 * mb, std::nullopt, 0) == low_space_event::raise);
    // repeat 0: never again
    CHECK(ss.update(small, 99 * mb, std::nullopt, 1e9) == low_space_event::none);
    CHECK(ss.update(small, 115 * mb, std::nullopt, 1e9) == low_space_event::none);
    CHECK(ss.update(small, 116 * mb, std::nullopt, 1e9) == low_space_event::recovered);

    // Percent only
    auto pct = conf_of(0, 5, 0);
    low_space_state ps;
    CHECK(ps.update(pct, 10 * mb, 5.0, 0) == low_space_event::none);
    CHECK(ps.update(pct, 10 * mb, 4.99, 0) == low_space_event::raise);
    CHECK(ps.update(pct, 10 * mb, 5.5, 0) == low_space_event::none);
    CHECK(ps.update(pct, 10 * mb, 6.0, 0) == low_space_event::recovered);
    // A filesystem with no size: percent can't be judged
    low_space_state pn;
    CHECK(pn.update(pct, 0, std::nullopt, 0) == low_space_event::none);

    // Both: either one trips it, both must clear
    auto both = conf_of(1024, 5, 0);
    low_space_state bs;
    CHECK(bs.update(both, 2000 * mb, 4.0, 0) == low_space_event::raise);
    CHECK(bs.update(both, 2000 * mb, 7.0, 0) == low_space_event::recovered);
    CHECK(bs.update(both, 1000 * mb, 50.0, 0) == low_space_event::raise);
    CHECK(bs.update(both, 2000 * mb, 5.5, 0) == low_space_event::none);
    CHECK(bs.update(both, 2000 * mb, 6.0, 0) == low_space_event::recovered);

    // Huge threshold: the margin doesn't wrap
    auto huge = conf_of(disk_alert_config::max_min_free_mb, 0, 0);
    low_space_state hs;
    CHECK(hs.update(huge, u64_max - 1, std::nullopt, 0) == low_space_event::none);
    CHECK(hs.update(huge, 0, std::nullopt, 0) == low_space_event::raise);
    CHECK(hs.update(huge, u64_max, std::nullopt, 0) == low_space_event::recovered);

    // Disabled: never low
    auto off = conf_of(0, 0, 0);
    low_space_state os;
    CHECK(os.update(off, 0, 0.0, 0) == low_space_event::none);
}

static void test_format() {
    CHECK_STR(log_disk_format_bytes(0), "0 bytes");
    CHECK_STR(log_disk_format_bytes(1023), "1023 bytes");
    CHECK_STR(log_disk_format_bytes(1024), "1.0 KB");
    CHECK_STR(log_disk_format_bytes(812 * mb), "812 MB");
    CHECK_STR(log_disk_format_bytes(1024 * mb), "1.0 GB");
    CHECK_STR(log_disk_format_bytes(1946 * mb), "1.9 GB");
    CHECK_STR(log_disk_format_bytes(u64_max), "16 EB");

    CHECK_STR(log_disk_format_rate(0), "0 bytes/h");
    CHECK_STR(log_disk_format_rate(96.0 * mb / 3600), "96 MB/h");
    CHECK_STR(log_disk_format_rate(1e300), "16 EB/h");
    CHECK_STR(log_disk_format_rate(-1), "an unknown rate");
    CHECK_STR(log_disk_format_rate(std::nan("")), "an unknown rate");

    CHECK_STR(log_disk_format_duration(0), "under a minute");
    CHECK_STR(log_disk_format_duration(59.9), "under a minute");
    CHECK_STR(log_disk_format_duration(60), "1 min");
    CHECK_STR(log_disk_format_duration(3599), "59 min");
    CHECK_STR(log_disk_format_duration(3600), "1 h 0 min");
    CHECK_STR(log_disk_format_duration(8 * 3600 + 27 * 60 + 5), "8 h 27 min");
    CHECK_STR(log_disk_format_duration(86400 * 3 + 3600 * 5), "3 d 5 h");
    CHECK_STR(log_disk_format_duration(86400.0 * 365), "over 1 year");
    CHECK_STR(log_disk_format_duration(1e300), "over 1 year");
    CHECK_STR(log_disk_format_duration(std::numeric_limits<double>::infinity()), "an unknown time");
    CHECK_STR(log_disk_format_duration(-1), "an unknown time");

    CHECK(!log_disk_seconds_until_full(1000, std::nullopt));
    CHECK(!log_disk_seconds_until_full(1000, 0.0));
    CHECK(!log_disk_seconds_until_full(1000, -5.0));
    CHECK(!log_disk_seconds_until_full(1000, std::nan("")));
    CHECK(near(log_disk_seconds_until_full(1000, 10.0), 100.0));
    CHECK(near(log_disk_seconds_until_full(0, 10.0), 0.0));
}

static void test_text() {
    auto c = conf_of(1024, 0, 3600);

    low_space_report r;
    r.dirs = "/var/log/kismet";
    r.avail = 812 * mb;
    r.avail_percent = 1.94;
    r.log_rate = 96.0 * mb / 3600;
    r.fs_fill_rate = 96.0 * mb / 3600;

    auto t = log_disk_low_text(c, r);
    CHECK_STR(t, "Free space on the filesystem holding /var/log/kismet is 812 MB (1.9%), below the "
            "1.0 GB minimum (logging.disk_alert.min_free_mb).  Kismet's logs are growing about "
            "96 MB/h; at that rate it is full in about 8 h 27 min.");

    // Another writer: the faster fill rate and its time too
    r.fs_fill_rate = 2 * 96.0 * mb / 3600;
    t = log_disk_low_text(c, r);
    CHECK(contains(t, "growing about 96 MB/h; at that rate it is full in about 8 h 27 min."));
    CHECK(contains(t, "Free space is falling faster, about 192 MB/h, so other files on it are "
                "growing too; at that rate it is full in about 4 h 13 min."));

    // Very fast and very slow growth read as whole sentences
    r.fs_fill_rate = std::nullopt;
    r.log_rate = 100.0 * mb;
    CHECK(contains(log_disk_low_text(c, r), "at that rate it is full in under a minute."));
    r.log_rate = 1.0;
    CHECK(contains(log_disk_low_text(c, r), "at that rate it won't be full for over a year."));
    CHECK(!contains(log_disk_low_text(c, r), "about over"));
    r.log_rate = 96.0 * mb / 3600;

    // Exactly 1.5x isn't enough
    r.fs_fill_rate = 1.5 * 96.0 * mb / 3600;
    CHECK(!contains(log_disk_low_text(c, r), "falling faster"));

    // Unknown rate
    r.log_rate = std::nullopt;
    r.fs_fill_rate = std::nullopt;
    t = log_disk_low_text(c, r);
    CHECK(contains(t, "How fast Kismet's logs are growing isn't known yet."));
    CHECK(!contains(t, "full in"));

    // Not growing, but something else is filling it
    r.log_rate = 0.0;
    r.fs_fill_rate = 1.0 * mb / 3600;
    t = log_disk_low_text(c, r);
    CHECK(contains(t, "Kismet's logs aren't growing."));
    CHECK(contains(t, "Free space is falling faster, about 1.0 MB/h"));

    // Free space growing: nothing said about it
    r.fs_fill_rate = -100.0;
    CHECK(!contains(log_disk_low_text(c, r), "falling"));

    // Repeat, percent threshold, unknown percent
    auto p = conf_of(0, 5, 3600);
    r.repeat = true;
    r.avail_percent = 4.0;
    t = log_disk_low_text(p, r);
    CHECK(t.starts_with("Still low: free space"));
    CHECK(contains(t, "(4.0%), below the 5.0% minimum (logging.disk_alert.min_free_percent)."));

    // Still low in the hysteresis band
    r.avail_percent = 5.5;
    CHECK(contains(log_disk_low_text(p, r), "just above the 5.0% minimum"));

    r.avail_percent = std::nullopt;
    t = log_disk_low_text(c, r);
    CHECK(contains(t, "is 812 MB, below"));

    CHECK_STR(log_disk_recovered_text("/a, /b", 2048 * mb, 10.24),
            "Free space on the filesystem holding /a, /b is back up to 2.0 GB (10.2%).");
    CHECK_STR(log_disk_recovered_text("/a", 2048 * mb, std::nullopt),
            "Free space on the filesystem holding /a is back up to 2.0 GB.");
}

int main() {
    test_paths();
    test_config();
    test_fs_math();
    test_rate_window();
    test_file_growth();
    test_hysteresis();
    test_format();
    test_text();

    if (failures) {
        fprintf(stderr, "FAIL: %d checks failed\n", failures);
        return 1;
    }

    printf("PASS\n");
    return 0;
}
