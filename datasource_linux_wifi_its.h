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

#ifndef __DATASOURCE_LINUX_WIFI_ITS_H__
#define __DATASOURCE_LINUX_WIFI_ITS_H__

#include "config.h"

#include <charconv>
#include <string>
#include <string_view>

#include "datasource_channels.h"
#include "util.h"

// The channels of a Linux Wi-Fi source's its= region, which its definition can name by number
// or frequency.  The capture tool's copy is capture_linux_wifi/linux_its.c; its_test compares
// the two.
namespace linux_wifi_its {
    struct region {
        const char *name;
        // First and last channel in MHz, 10 apart
        unsigned int first_freq;
        unsigned int last_freq;
    };

    inline constexpr region regions[] = {
        { "eu", 5860, 5920 },
    };

    // Frequency of a region's channel by number (180) or frequency (5900), 0 if it isn't one
    constexpr unsigned int channel_freq(const region& in_region, unsigned int in_chan) noexcept {
        for (auto f = in_region.first_freq; f <= in_region.last_freq; f += 10)
            if (f == in_chan || (f - 5000) / 5 == in_chan)
                return f;

        return 0;
    }

    // What a channel is compared by with this its= value: a region channel by the name the
    // capture tool reports (5900W10), however it is written; anything else by its text
    inline std::string channel_key(const std::string& in_region, const std::string& in_channel) {
        unsigned int chan = 0;
        const auto end = in_channel.data() + in_channel.size();
        const auto num = std::from_chars(in_channel.data(), end, chan);

        if (num.ec == std::errc{} && (num.ptr == end || iequals(std::string(num.ptr, end), "w10"))) {
            for (const auto& r : regions) {
                if (!iequals(in_region, r.name))
                    continue;

                if (const auto f = channel_freq(r, chan); f != 0)
                    return std::to_string(f) + "w10";
            }
        }

        return datasource_channels::channel_text_key(in_channel);
    }
}

#endif
