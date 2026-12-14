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
#include <cctype>
#include <cerrno>
#include <cmath>
#include <cstdlib>
#include <set>

#include "datasource_rtl433_options.h"

namespace {
    constexpr bool is_blank(char c) {
        return c == ' ' || c == '\t';
    }

    std::string lower(std::string in) {
        std::transform(in.begin(), in.end(), in.begin(),
                [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return in;
    }
}

double rtl433_options::channel_khz(const std::string& in_channel) {
    return channel_hz(in_channel) / 1000;
}

double rtl433_options::channel_hz(const std::string& in_channel) {
    size_t b = 0, e = in_channel.size();

    while (b < e && is_blank(in_channel[b]))
        b++;
    while (e > b && is_blank(in_channel[e - 1]))
        e--;

    std::string num = in_channel.substr(b, e - b);
    size_t p = 0;

    if (p < num.size() && num[p] == '+')
        p++;

    // Plain decimal, as the capture tool takes it: no sign, hex, inf or nan, which strtod
    // also takes
    const auto digit = [&num](size_t i) {
        return i < num.size() && std::isdigit(static_cast<unsigned char>(num[i]));
    };

    if (!(digit(p) || (p < num.size() && num[p] == '.' && digit(p + 1))) ||
            (num.size() > p + 1 && num[p] == '0' && (num[p + 1] == 'x' || num[p + 1] == 'X')))
        return 0;

    const char *start = num.c_str() + p;
    char *end = nullptr;

    errno = 0;
    double v = strtod(start, &end);

    if (end == start || errno != 0 || !std::isfinite(v) || v <= 0)
        return 0;

    while (is_blank(*end))
        end++;

    const std::string unit = lower(end);

    // Scaled once, as the capture tool does, so both round to the same whole Hz
    if (unit.empty() || unit == "hz")
        return v;
    if (unit == "khz")
        return v * 1e3;
    if (unit == "mhz")
        return v * 1e6;
    if (unit == "ghz")
        return v * 1e9;

    return 0;
}

std::string rtl433_options::frequency_key(const std::string& in_channel) {
    // Whole Hz, as the capture tool tunes them; below 1e15 so llround can't overflow
    const double f = channel_hz(in_channel);

    if (f > 0 && f < 1e15)
        return "hz:" + std::to_string(std::llround(f));

    return "text:" + lower(in_channel);
}

bool rtl433_options::same_frequency(const std::string& a, const std::string& b) {
    return frequency_key(a) == frequency_key(b);
}

size_t rtl433_options::distinct_frequencies(const std::vector<std::string>& in_channels) {
    std::set<std::string> keys;

    for (const auto& c : in_channels)
        keys.insert(frequency_key(c));

    return keys.size();
}
