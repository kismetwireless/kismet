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

#ifndef __DATASOURCE_RTL433_OPTIONS_H__
#define __DATASOURCE_RTL433_OPTIONS_H__

#include "config.h"

#include <cstddef>
#include <string>
#include <vector>

// rtl433 sources on the server side: the hop defaults and channel frequencies as the capture
// tool reads them.  No Kismet state, so the unit tests build it alone.
namespace rtl433_options {
    // A retune stops the radio for up to about a second, so a dwell is at least 10 s
    constexpr double max_hop_rate = 1.0 / 10;

    // Hopping is opt-in: without channel_hop=, a source hops at least this many frequencies
    constexpr size_t min_hop_frequencies = 2;

    // The hop rate when the definition sets no channel_hoprate=, parsed as one
    constexpr const char *default_hop_rate = "60/dwell";

    // A channel's frequency in kHz as the capture tool reads channel=: blanks around it, an
    // optional '+', a plain decimal number and an optional Hz, kHz, MHz or GHz in any case, a
    // bare number being Hz.  0 if it isn't one.
    double channel_khz(const std::string& in_channel);

    // The same in Hz, scaled once as the capture tool scales it
    double channel_hz(const std::string& in_channel);

    // What a channel is compared by: its whole Hz when it is a frequency, as the capture tool
    // tunes it, else its text in any case.  The two kinds never compare equal.
    std::string frequency_key(const std::string& in_channel);

    // Whether two channels name the same frequency (or, not being frequencies, the same text)
    bool same_frequency(const std::string& a, const std::string& b);

    // How many different frequencies a channel list names: each frequency once however it is
    // written, anything that isn't one by its text in any case
    size_t distinct_frequencies(const std::vector<std::string>& in_channels);
}

#endif
