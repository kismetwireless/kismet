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

#ifndef __LINUX_ITS_H__
#define __LINUX_ITS_H__

#include <stddef.h>

#include "linux_chanlist.h"

/* The 5.9GHz 10MHz vehicle channels (ITS-G5, 802.11p) of the its= source
 * option, without any netlink code, so it can be tested with synthetic phys.
 *
 * Channels are named by frequency, as 5900W10: the numbers 182 to 196 are
 * 4.9GHz channels everywhere else in Kismet. */

struct linux_its_region {
    /* Value of its= */
    const char *name;

    /* Channel frequencies in MHz, in order */
    const unsigned int *freqs;
    size_t nfreqs;

    /* Where a source stays unless it's told otherwise */
    unsigned int default_freq;

    /* The whole band, for messages */
    const char *band;
};

/* More than any region has */
#define LINUX_ITS_MAX_CHANNELS          16

/* Find the region of an its= value of len bytes (not NUL terminated), in any
 * case.  Returns NULL and fills errstr, which holds errstr_sz bytes, with the
 * regions available when there is no such region. */
const struct linux_its_region *linux_its_find_region(const char *value, size_t len,
        char *errstr, size_t errstr_sz);

/* The frequency of a region's channel given by its number (180) or frequency
 * (5900); 0 when it isn't one of the region's */
unsigned int linux_its_channel_freq(const struct linux_its_region *region, unsigned int chan);

/* Read a channel string: a region channel, with or without W10, sets freq and
 * returns 1; a channel outside the region, or no channel at all, returns 0; a
 * region channel with anything else after it returns -1 and fills errstr. */
int linux_its_parse_channel(const struct linux_its_region *region, const char *chanstr,
        unsigned int *freq, char *errstr, size_t errstr_sz);

/* Pick the region's channels a phy can use, from the frequencies it reports,
 * disabled ones included, and whether its driver supports 10MHz channels.
 * need_freq is a frequency the source can't do without, or 0.
 *
 * Returns the number of channels, in usable (LINUX_ITS_MAX_CHANNELS long), or
 * -1 with what is missing in errstr when none, or not need_freq, can be used. */
int linux_its_usable(const struct linux_its_region *region, int driver_10mhz,
        const struct mac80211_freq_info *freqs, size_t nfreqs, unsigned int need_freq,
        unsigned int *usable, char *errstr, size_t errstr_sz);

#endif
