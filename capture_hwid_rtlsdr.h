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

#ifndef __CAPTURE_HWID_RTLSDR_H__
#define __CAPTURE_HWID_RTLSDR_H__

#include "capture_framework.h"
#include "capture_hwid.h"

/* Hardware ids of the librtlsdr device indices 0..n-1, for the rtl-sdr capture tools (which
 * link librtlsdr and libusb).  Every rtl tool maps indices the same way, so one dongle gets
 * one id across them.  ids[i] is empty when index i has no unambiguous id; on macOS and the
 * BSDs every id is empty (no sysfs strings without opening the device). */
void cf_hwid_rtlsdr_ids(char (*ids)[CF_HWID_BUFSZ], unsigned int n);

/* strdup of index's id, or NULL */
char *cf_hwid_rtlsdr_dup(unsigned int index);

/* A list callback's answer: one "<prefix>-<index>" interface per librtlsdr device, hardware
 * "rtlsdr", with its id.  Only allocated entries are returned, never a NULL one; the count. */
int cf_hwid_rtlsdr_list(const char *prefix, cf_params_list_interface_t ***interfaces);

/* Tests only: read USB strings from a fixture tree instead of /sys (NULL restores /sys) */
void cf_hwid_rtlsdr_set_sysfs_root(const char *sysfs_root);

#endif
