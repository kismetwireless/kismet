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

#ifndef __MODESWITCH_SELECT_H__
#define __MODESWITCH_SELECT_H__

/* Which install CDs kismet_cap_usbwifi_modeswitch acts on, from its --device argument:
 *   1-2.3       a USB path, bus then ports, as the tool and kismet_cap_usbwifi print it
 *   0bda:1a2b   a vendor and product id, in hex */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* A USB path holds a bus and at most 7 ports, each 1-255 */
#define MS_PATH_MAX_PORTS 7
#define MS_PATH_LEN 32

/* Longest argument considered; anything longer is refused before parsing */
#define MS_SELECTOR_MAX_LEN 64

enum ms_selector_kind {
    MS_SELECT_ALL = 0,
    MS_SELECT_PATH,
    MS_SELECT_ID,
};

struct ms_selector {
    enum ms_selector_kind kind;
    /* MS_SELECT_PATH: canonical form, without leading zeros, as libusb paths are printed */
    char path[MS_PATH_LEN];
    /* MS_SELECT_ID */
    uint16_t vid;
    uint16_t pid;
};

/* Parses a --device argument; 0, or -EINVAL with sel set to MS_SELECT_ALL */
int ms_parse_selector(const char *arg, struct ms_selector *sel);

/* A device with this id at this USB path is selected */
bool ms_selector_match(const struct ms_selector *sel, uint16_t vid, uint16_t pid, const char *path);

#endif
