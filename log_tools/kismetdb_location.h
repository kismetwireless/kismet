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

#ifndef KISMETDB_LOCATION_H
#define KISMETDB_LOCATION_H

#include <cmath>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

#include <sqlite3.h>

namespace kismetdb_location {

using zones = std::vector<std::tuple<double, double, double>>;

inline double distance_meters(double lat0, double lon0, double lat1, double lon1) {
    lat0 = (M_PI / 180) * lat0;
    lon0 = (M_PI / 180) * lon0;
    lat1 = (M_PI / 180) * lat1;
    lon1 = (M_PI / 180) * lon1;

    const double diff_lon = lon1 - lon0;
    const double diff_lat = lat1 - lat0;

    return (2 * asin(sqrt(pow(sin(diff_lat / 2), 2) +
                   cos(lat0) * cos(lat1) * pow(sin(diff_lon / 2), 2)))) * 6371000.0;
}

inline bool excluded(const zones& areas, double lat, double lon) {
    for (const auto& [x, y, radius] : areas) {
        if (distance_meters(lat, lon, x, y) <= radius)
            return true;
    }
    return false;
}

struct point {
    double lat = 0, lon = 0, alt = 0;
};

template<typename F>
void scan(sqlite3 *db, const char *sql, F visit) {
    sqlite3_stmt *raw = nullptr;
    if (sqlite3_prepare_v2(db, sql, -1, &raw, nullptr) != SQLITE_OK)
        throw std::runtime_error(sqlite3_errmsg(db));
    std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)> stmt(raw, sqlite3_finalize);
    int rc;
    while ((rc = sqlite3_step(stmt.get())) == SQLITE_ROW)
        visit(stmt.get());
    if (rc != SQLITE_DONE)
        throw std::runtime_error(sqlite3_errmsg(db));
}

struct log_info {
    int64_t devices = 0, located_devices = 0, packets = 0, located_packets = 0;
    bool usable = false;
};

inline std::string observation_query(bool packets, bool legacy, bool use_reported) {
    std::string sql = packets ? "SELECT phyname, sourcemac" : "SELECT phyname, devmac";
    sql += ", lat, lon";
    if (!legacy)
        sql += ", alt";
    if (use_reported)
        sql += ", reported_lat, reported_lon, reported_alt";
    sql += packets ? " FROM packets" : " FROM data";
    sql += " WHERE (lat != 0 AND lon != 0)";
    if (use_reported)
        sql += " OR (reported_lat != 0 AND reported_lon != 0)";
    return sql + " ORDER BY rowid";
}

// Full counts are only printed in verbose mode. Otherwise stop at the
// first usable device or observation, before creating the output file.
inline log_info inspect(sqlite3 *db, int version, bool heard_at, bool basic, bool verbose) {
    log_info info;
    // A packet match can short-circuit the data check. Resolve all required
    // columns before a forced export can truncate an existing file.
    auto validate = [db](const std::string& sql) {
        scan(db, (sql + " LIMIT 0").c_str(), [](sqlite3_stmt *) {});
    };
    if (basic) {
        std::string sql = "SELECT min_lat, min_lon, max_lat, max_lon, avg_lat, avg_lon, device";
        if (version >= 11)
            sql += ", reported_avg_lat, reported_avg_lon";
        validate(sql + " FROM devices");
    } else {
        validate("SELECT phyname, devmac, device, avg_lat, avg_lon FROM devices");
        for (bool packets : {true, false})
            validate(observation_query(packets, version < 5, version >= 11 && !heard_at));
    }

    if (verbose) {
        scan(db, "SELECT count(*), sum(avg_lat != 0 AND avg_lon != 0) FROM devices",
                [&](sqlite3_stmt *row) {
                    info.devices = sqlite3_column_int64(row, 0);
                    info.located_devices = sqlite3_column_int64(row, 1);
                });
        scan(db, "SELECT count(*), sum(sourcemac != '00:00:00:00:00:00' AND lat != 0 AND lon != 0) FROM packets",
                [&](sqlite3_stmt *row) {
                    info.packets = sqlite3_column_int64(row, 0);
                    info.located_packets = sqlite3_column_int64(row, 1);
                });
        info.usable = basic ? info.located_devices != 0 : info.located_packets != 0;
    }

    auto found = [&](sqlite3_stmt *) { info.usable = true; };
    if (basic) {
        if (!verbose)
            scan(db, "SELECT 1 FROM devices WHERE avg_lat != 0 AND avg_lon != 0 LIMIT 1", found);
    } else {
        if (!verbose)
            scan(db, "SELECT 1 FROM packets WHERE sourcemac != '00:00:00:00:00:00' AND lat != 0 AND lon != 0 LIMIT 1", found);
        if (!info.usable)
            scan(db, "SELECT 1 FROM data WHERE lat != 0 AND lon != 0 LIMIT 1", found);
    }
    return info;
}

// Keep both positions until the exporter parses the device JSON. This avoids
// retaining the JSON or parsing it twice, and preserves device and warning order.
class device_locations {
    struct totals {
        double lat = 0, lon = 0, alt = 0;
        uint64_t samples = 0, heights = 0;

        void add(double x, double y, double z) {
            lat += x;
            lon += y;
            ++samples;
            if (z != 0) {
                alt += z;
                ++heights;
            }
        }
    };

    struct positions {
        totals heard, reported;
    };

    // Only keys present in devices get storage. Lookups from packet and data
    // rows use views into the current SQLite row, without allocating strings.
    using addresses = std::map<std::string, positions, std::less<>>;
    std::map<std::string, addresses, std::less<>> devices;
    const bool legacy, use_reported;
    const zones areas;

    positions *lookup(std::string_view phy, std::string_view mac) {
        auto p = devices.find(phy);
        if (p == devices.end())
            return nullptr;
        auto m = p->second.find(mac);
        return m == p->second.end() ? nullptr : &m->second;
    }

    static std::string_view text(sqlite3_stmt *row, int col) {
        auto s = reinterpret_cast<const char *>(sqlite3_column_text(row, col));
        if (s == nullptr)
            return {};
        return {s, static_cast<size_t>(sqlite3_column_bytes(row, col))};
    }

    double coordinate(sqlite3_stmt *row, int col) const {
        const auto value = sqlite3_column_double(row, col);
        return legacy ? value / 100000 : value;
    }

    void add(totals& sum, sqlite3_stmt *row, int col) const {
        const double lat = coordinate(row, col);
        const double lon = coordinate(row, col + 1);
        if (lat == 0 || lon == 0 || excluded(areas, lat, lon))
            return;
        sum.add(lat, lon, legacy ? 0 : sqlite3_column_double(row, col + 2));
    }

    void observations(sqlite3 *db, bool packets) {
        const auto sql = observation_query(packets, legacy, use_reported);

        scan(db, sql.c_str(), [this](sqlite3_stmt *row) {
            // The old predicates compared both columns with bound text.
            if (sqlite3_column_type(row, 0) != SQLITE_TEXT || sqlite3_column_type(row, 1) != SQLITE_TEXT)
                return;
            auto pos = lookup(text(row, 0), text(row, 1));
            if (pos == nullptr)
                return;
            add(pos->heard, row, 2);
            if (use_reported)
                add(pos->reported, row, 5);
        });
    }

public:
    device_locations(sqlite3 *db, int version, bool heard_at, const zones& exclusions) :
        legacy(version < 5), use_reported(version >= 11 && !heard_at), areas(exclusions) {
        scan(db, "SELECT phyname, devmac FROM devices", [this](sqlite3_stmt *row) {
            const auto phy = text(row, 0);
            if (phy != "IEEE802.3")
                devices[std::string(phy)].try_emplace(std::string(text(row, 1)));
        });

        // Preserve the order of floating point additions, even on indexed logs.
        if (!devices.empty()) {
            observations(db, true);
            observations(db, false);
        }
    }

    // Device columns: phyname, devmac, device, avg_lat, avg_lon.
    std::optional<point> average(sqlite3_stmt *device, bool reports_position) {
        const auto phy = text(device, 0);
        const auto pos = lookup(phy, text(device, 1));
        if (pos != nullptr) {
            const auto& sum = use_reported && reports_position ? pos->reported : pos->heard;
            if (sum.samples != 0)
                return point{sum.lat / sum.samples, sum.lon / sum.samples,
                        sum.heights ? sum.alt / sum.heights : 0};
        }

        // A cell's observations are usually recorded under the modem's MAC.
        if (phy == "Cellular") {
            const double lat = coordinate(device, 3);
            const double lon = coordinate(device, 4);
            if (lat != 0 && lon != 0 && !excluded(areas, lat, lon))
                return point{lat, lon, 0};
        }
        return std::nullopt;
    }
};

}

#endif
