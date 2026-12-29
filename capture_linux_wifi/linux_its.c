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

#include <stdio.h>
#include <string.h>
#include <strings.h>

#include "linux_its.h"

#define NUM_OF(a)   (sizeof(a) / sizeof((a)[0]))

/* EN 302 663 / EN 302 571: channels 172 to 184, control channel 180 */
static const unsigned int its_eu_freqs[] = {
    5860, 5870, 5880, 5890, 5900, 5910, 5920
};

static const struct linux_its_region its_regions[] = {
    { "eu", its_eu_freqs, NUM_OF(its_eu_freqs), 5900, "5850-5925 MHz" },
};

const struct linux_its_region *linux_its_find_region(const char *value, size_t len,
        char *errstr, size_t errstr_sz) {
    char names[64] = "";
    size_t i, pos = 0;

    for (i = 0; i < NUM_OF(its_regions); i++) {
        if (strlen(its_regions[i].name) == len &&
                strncasecmp(its_regions[i].name, value, len) == 0)
            return &its_regions[i];

        if (pos < sizeof(names))
            pos += snprintf(names + pos, sizeof(names) - pos, "%sits=%s",
                    i > 0 ? ", " : "", its_regions[i].name);
    }

    snprintf(errstr, errstr_sz, "its= needs a region; available: %s", names);
    return NULL;
}

unsigned int linux_its_channel_freq(const struct linux_its_region *region, unsigned int chan) {
    size_t i;

    for (i = 0; i < region->nfreqs; i++) {
        if (region->freqs[i] == chan || (region->freqs[i] - 5000) / 5 == chan)
            return region->freqs[i];
    }

    return 0;
}

int linux_its_parse_channel(const struct linux_its_region *region, const char *chanstr,
        unsigned int *freq, char *errstr, size_t errstr_sz) {
    unsigned int chan;
    int used = 0;

    if (sscanf(chanstr, "%u%n", &chan, &used) != 1 ||
            (*freq = linux_its_channel_freq(region, chan)) == 0)
        return 0;

    if (chanstr[used] == 0 || strcasecmp(chanstr + used, "W10") == 0)
        return 1;

    snprintf(errstr, errstr_sz, "can not use channel '%.32s': the channels of its=%s are always "
            "10 MHz wide, given as %u or %uW10", chanstr, region->name, chan, chan);
    return -1;
}

int linux_its_usable(const struct linux_its_region *region, int driver_10mhz,
        const struct mac80211_freq_info *freqs, size_t nfreqs, unsigned int need_freq,
        unsigned int *usable, char *errstr, size_t errstr_sz) {
    size_t i, f;
    int num = 0, have_need = 0, blocked = 0;

    if (!driver_10mhz) {
        snprintf(errstr, errstr_sz, "its=%s needs 10 MHz channels, which the interface's "
                "driver does not support", region->name);
        return -1;
    }

    for (i = 0; i < region->nfreqs && i < LINUX_ITS_MAX_CHANNELS; i++) {
        const unsigned int freq = region->freqs[i];

        for (f = 0; f < nfreqs; f++) {
            if (freqs[f].freq == freq)
                break;
        }

        /* The driver doesn't have the channel at all */
        if (f == nfreqs)
            continue;

        if (freqs[f].flags & (MAC80211_FREQ_DISABLED | MAC80211_FREQ_NO_10MHZ)) {
            /* Report the channel the source needs, not its neighbors */
            if (need_freq == 0 || freq == need_freq)
                blocked = 1;
            continue;
        }

        if (freq == need_freq)
            have_need = 1;

        usable[num++] = freq;
    }

    if (num > 0 && (need_freq == 0 || have_need))
        return num;

    if (blocked)
        snprintf(errstr, errstr_sz, "its=%s needs %s, which the regulatory domain does not "
                "allow for 10 MHz channels%s", region->name, region->band,
                num > 0 ? " on the channel to capture" : "");
    else
        snprintf(errstr, errstr_sz, "its=%s needs %s, which the interface's driver does not "
                "offer%s", region->name, region->band,
                num > 0 ? " on the channel to capture" : "");

    return -1;
}
