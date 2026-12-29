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

#include "../config.h"

#ifndef __LINUX_NETLINK_CONFIG__
#define __LINUX_NETLINK_CONFIG__

/* Use local copy of nl80211.h */
#include "nl80211.h"

#include <stddef.h>
#include <stdint.h>

#include "linux_chanlist.h"

/* Create a monitor vif using nl80211, based on existing interface *interface
 * and named *newinterface.
 *
 * Flags must be from nl80211_mntr_flags from nl80211.h
 *
 * errstr must be allocated by the caller and be able to hold STATUS_MAX
 * characters.
 *
 * Returns:
 * -1   Error
 *  0   Success
 */
int mac80211_create_monitor_vif(const char *interface, const char *newinterface, 
        unsigned int *flags, unsigned int flags_sz, char *errstr);

/* Set monitor mode using nl80211, changing the mode of an existing interface.
 * Usually not the right way to do things, but specific broken drivers require it.
 *
 * Flags must be from nl80211_mntr_flags from nl80211.h
 *
 * errstr must be allocated by the caller an dbe able to hold STATUS_MAX
 * characters.
 *
 * Returns:
 * -1   Error
 *  0   Success
 */
int mac80211_set_monitor_interface(const char *interface, unsigned int *flags,
        unsigned int flags_sz, char *errstr);

/* Connect to nl80211 and resolve the genl and nl80211 ids; this generates the
 * cache state needed for channel control.
 *
 * **nl_sock is allocated by the function, and must be freed with mac80211_nl_disconnect
 * *nl80211_id is populated by the function
 *
 * Returns:
 * -1   Error
 *  0   Success
 */
int mac80211_connect(void **nl_sock, int *nl80211_id, char *errstr);

/* Disconnect from nl80211; frees resources used */
void mac80211_disconnect(void *nl_sock);

int mac80211_set_channel_cache(int ifindex, void *nl_sock, int nl80211_id,
        int channel, unsigned int chmode, char *errstr);

int mac80211_set_frequency_cache(int ifidx, void *nl_sock, int nl80211_id, 
        unsigned int control_freq, unsigned int chan_width, unsigned int center_freq1, 
        unsigned int center_freq2, char *errstr);

/* Get frequency info about the interface, if we can.
 * All values from control_freq to errstr are filled in by this call.
 *
 * Returns: 
 * -1   Error
 *  0   Success
 *
 */
int mac80211_get_frequency_cache(int ifidx, void *nl_sock, int nl80211_id,
        unsigned int *control_freq, unsigned int *chan_type, 
        unsigned int *chan_width, unsigned int *center_freq1,
        unsigned int *center_freq2, char *errstr);

/* Get the mode of an interface
 * Fills *iftype with a NL80211_IFTYPE
 *
 * Returns:
 * -1   Error
 *  0   Success
 */
int mac80211_get_iftype_cache(int ifidx, void *nl_sock, int nl80211_id, uint32_t *iftype, char *errstr);

/* Get the parent phy of an interface.
 *
 * Returns:
 * NULL Error
 * ptr  Pointer to dynamically allocated string containing the parent; the caller
 *      is responsible for freeing this string.
 */
char *mac80211_find_parent(const char *interface);

#define MAC80211_CHANLIST_NO_INTERFACE		-2
#define MAC80211_CHANLIST_NOT_MAC80211		-3
#define MAC80211_CHANLIST_GENERIC			-4

#define MAC80211_GET_HT                     (1 << 0) 
#define MAC80211_GET_VHT                    (1 << 1)

/* Get a complete channel list supported by an interface.
 *
 * This extracts any information about HT40, 80, and 160 from the device specs,
 * and combines it with the pre-defined knowledge about 802.11 channel allocation
 * to compute every channel permutation the interface should support.
 *
 * Channels are returned as Kismet channel definitions, as wifi channel strings; for
 * example:
 * Base channel:    6
 * HT20 channel:    6HT20
 * HT40+ channel:   6HT40+
 * HT40- channel:   6HT40-
 * HT80 channel:    36HT80 (which automatically derives 80mhz control channel)
 * HT160 channel:   36HT160 (which automatically derives 160mhz control channel)
 *
 * Returns channel list array in *ret_chanlist and length in *ret_chanlist_len.
 *
 * Caller is responsible for freeing returned chanlist with mac80211_free_chanlist(..)
 *
 * If default_ht20 is true, then for any interface capable of ht20, all
 * 20mhz channels will be returned as ht20 channels.  expand_ht20 will be
 * ignored.
 *
 * If expand_ht20 is true (and default_ht20 is false), then for any interface
 * capable of ht20, all 20mhz channels will be reported as both non-ht and ht20
 * in the returned list.
 *
 * Returns:
 * -1   Error
 *  0   Success
 *
 */
int mac80211_get_chanlist(const char *interface, unsigned int extended_flags, char *errstr,
        unsigned int default_ht20, unsigned int expand_ht20,
        char ***ret_chanlist, size_t *ret_chanlist_len);

/* Get every frequency the interface's phy reports that has a channel number,
 * including those the regulatory domain disables (MAC80211_FREQ_DISABLED), and
 * whether its driver supports 10MHz channels.
 *
 * Returns:
 * negative Error, with errstr filled
 *  0       Success, with a malloc'd array in *ret_freqs (NULL when there are none)
 */
int mac80211_get_freqs(const char *interface, struct mac80211_freq_info **ret_freqs,
        size_t *ret_nfreqs, int *ret_driver_10mhz, char *errstr);

/* The channel number of a frequency in MHz, or 0 when it has none we can tune,
 * such as in the S1G band */
unsigned int mac80211_freq_to_chan(unsigned int in_freq);


#endif


