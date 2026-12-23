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

#ifndef __PHY_80211_CHANNEL_H__
#define __PHY_80211_CHANNEL_H__

#include "config.h"

#include <cstdint>

#include "freq_bounds.h"

// Which channel a Wi-Fi device shows for a frame.  An element (DS Parameter Set, S1G operation)
// or the capture source's channel string names the channel; otherwise it comes from the
// frequency, and follows the device when the common update moves its frequency.  A frame leaking
// onto a neighbouring channel moves the device frequency too, so a named channel is only replaced
// by the frequency of a frame in another band.
namespace dot11_channel {

enum class source : uint8_t { none, element, capture, freq };

enum class band : uint8_t { none, s1g, b2g4, b5g, b6g, b60g, other };

// 5 GHz runs from the 4.9 GHz public safety channels through the 5.9 GHz ITS channels; 6 GHz
// starts at 5925 MHz (channel 2 is 5935)
constexpr band band_of(double khz) {
    if (!freq_bounds::khz_valid(khz))
        return band::none;
    if (khz < 1000000)
        return band::s1g;
    if (khz >= 2400000 && khz <= 2500000)
        return band::b2g4;
    if (khz >= 4900000 && khz < 5925000)
        return band::b5g;
    if (khz >= 5925000 && khz <= 7125000)
        return band::b6g;
    if (khz >= 57000000 && khz <= 71000000)
        return band::b60g;
    return band::other;
}

// Where the device's channel came from, and the band of the frame that gave it; none when the
// frame had no frequency
struct memo {
    source src = source::none;
    band bnd = band::none;
};

enum class action : uint8_t { keep, element, capture, freq };

struct frame {
    bool element = false;       // the frame names the channel in an element
    bool capture = false;       // the common update set the source's channel string on the device
    double khz = 0;             // the frame frequency, any value
    bool freq_changed = false;  // the common update moved the device frequency to it
    bool has_channel = false;   // the device has a channel
};

struct decision {
    action act;
    memo next;
};

constexpr bool named(source s) {
    return s == source::element || s == source::capture;
}

constexpr decision decide(const memo& m, const frame& f) {
    const auto b = band_of(f.khz);

    if (f.element)
        return {action::element, {source::element, b}};
    if (f.capture)
        return {action::capture, {source::capture, b}};
    if (b == band::none)
        return {action::keep, m};
    if (!f.has_channel)
        return {action::freq, {source::freq, b}};
    if (!f.freq_changed)
        return {action::keep, m};

    // A named channel from a frame without a frequency takes the band of the first one with it
    if (named(m.src) && m.bnd == band::none)
        return {action::keep, {m.src, b}};
    if (named(m.src) && m.bnd == b && b != band::other)
        return {action::keep, m};

    return {action::freq, {source::freq, b}};
}

}

#endif
