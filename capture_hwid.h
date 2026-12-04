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

#ifndef __CAPTURE_HWID_H__
#define __CAPTURE_HWID_H__

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Hardware ids: where a radio is attached right now, so the server can tell that interfaces
 * listed by different capture tools are one device.  Ids are built only from numbers and
 * kernel device names checked against the grammar the server enforces; device-supplied
 * strings never enter them.  Every function returns 0 with the id in out, or -1 and an
 * empty out when there is no unambiguous id; no id is never an error. */

/* CF_HWID_MAX_LEN + 1 */
#define CF_HWID_BUFSZ 65

/* usb:<bus>-<port>[.<port>]..., bus and ports 1..255, 1..7 ports; libusb's bus number and
 * port chain, which on Linux is also the sysfs device name */
int cf_hwid_usb(char *out, size_t sz, unsigned int bus, const uint8_t *ports, int nports);

/* The same id from a USB device name such as "1-2.3" (sysfs, or a libusb path string);
 * parsed into numbers first, so both routes produce byte-equal ids */
int cf_hwid_usb_name(char *out, size_t sz, const char *name);

/* pci:<dddd>:<bb>:<dd>.<f> from a sysfs PCI device name; lowercase hex, 4-8 digit domain */
int cf_hwid_pci_name(char *out, size_t sz, const char *name);

/* sys:<16 hex>, FNV-1a 64 of a canonical device path starting "/devices/" */
int cf_hwid_sys(char *out, size_t sz, const char *devpath);

/* The id of the device a netdev's "device" link resolves to: its name, subsystem and
 * canonical path (from "/devices/"), and its parent's name and subsystem.  USB interfaces
 * give their USB device's id, PCI functions and USB devices their own, anything else with a
 * subsystem a sys: hash; virtual devices, root hubs and anything unexpected give none. */
int cf_hwid_classify(const char *name, const char *subsystem, const char *parent_name,
        const char *parent_subsystem, const char *devpath, char *out, size_t sz);

/* Linux: the id of the network interface ifname, from sysfs at sysfs_root ("/sys", or a
 * fixture tree in tests).  None when the device holds more than one wiphy, since one bus
 * device can carry independent radios.  Elsewhere always none. */
int cf_hwid_netdev(const char *sysfs_root, const char *ifname, char *out, size_t sz);

/* A USB device's descriptor strings, as librtlsdr reports them (256-byte buffers, empty when
 * absent); valid is false when they couldn't be read */
typedef struct {
    int valid;
    char manuf[256];
    char product[256];
    char serial[256];
} cf_hwid_usb_strings_t;

/* librtlsdr names devices by index only.  Index idx maps to the k-th USB device (in list
 * order) whose strings equal its own, k being how many earlier indices have the same strings.
 * Strings are only compared, never copied into an id.  -1 when idx's strings weren't read or
 * the number of USB devices with those strings differs from the number of indices with them
 * (a device plugged in between the two lists, or strings librtlsdr altered); otherwise the
 * USB device's position in usb. */
int cf_hwid_match_ordinal(const cf_hwid_usb_strings_t *rtl, size_t n_rtl,
        const cf_hwid_usb_strings_t *usb, size_t n_usb, size_t idx);

/* Linux: reads the manufacturer, product and serial of USB device usb_name ("1-2.3") from
 * sysfs at sysfs_root, without opening the device; a missing attribute reads as empty.
 * 0, or -1 when the name isn't a USB device name or an attribute can't be read. */
int cf_hwid_usb_sysfs_strings(const char *sysfs_root, const char *usb_name,
        cf_hwid_usb_strings_t *out);

#ifdef __cplusplus
}
#endif

#endif
