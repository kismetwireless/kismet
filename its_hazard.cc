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
#include <numbers>

#include "its_hazard.h"

namespace its_hazard {

timing denm_timing(uint64_t detection_ms, uint64_t reference_ms, uint32_t validity_s, uint64_t pkt_usec) {
    timing t;

    if (detection_ms > timestamp_its_max || reference_ms > timestamp_its_max || validity_s > validity_max_s ||
            pkt_usec > std::numeric_limits<uint64_t>::max() - 2 * skew_usec) {
        t.f = freshness::future;
        return t;
    }

    const uint64_t det_usec = its_to_unix_usec(detection_ms);
    const uint64_t ref_usec = its_to_unix_usec(reference_ms);

    if (det_usec > pkt_usec + skew_usec || ref_usec > pkt_usec + skew_usec) {
        t.f = freshness::future;
        return t;
    }

    const uint64_t validity_ms = static_cast<uint64_t>(validity_s) * 1000;
    const uint64_t abs_end_usec = det_usec + validity_ms * usec_per_ms;

    if (abs_end_usec + skew_usec < pkt_usec) {
        t.f = freshness::stale;
        return t;
    }

    // On the sender's clock
    const uint64_t det_end_ms = detection_ms + validity_ms;
    if (det_end_ms <= reference_ms) {
        t.f = freshness::stale;
        return t;
    }

    // Never past the absolute end (plus the skew): an old repetition heard late, whose
    // reference time is far behind its packet time, still ends on time
    const uint64_t remaining_ms = std::min(det_end_ms - reference_ms, validity_ms);
    t.end_usec = std::min(pkt_usec + remaining_ms * usec_per_ms, abs_end_usec + skew_usec);
    t.f = freshness::ok;
    return t;
}

double distance_m(int32_t lat1, int32_t lon1, int32_t lat2, int32_t lon2) {
    constexpr double earth_radius_m = 6371008.8;
    constexpr double raw_to_rad = 1e-7 * std::numbers::pi / 180.0;
    constexpr int64_t raw_half_turn = 1800000000;

    // The shorter way round in longitude
    int64_t dlon = static_cast<int64_t>(lon2) - lon1;
    if (dlon > raw_half_turn)
        dlon -= 2 * raw_half_turn;
    else if (dlon < -raw_half_turn)
        dlon += 2 * raw_half_turn;

    const double mean_lat = (static_cast<double>(lat1) + lat2) / 2 * raw_to_rad;
    const double x = dlon * raw_to_rad * std::cos(mean_lat);
    const double y = (static_cast<double>(lat2) - lat1) * raw_to_rad;

    return earth_radius_m * std::sqrt(x * x + y * y);
}

}
