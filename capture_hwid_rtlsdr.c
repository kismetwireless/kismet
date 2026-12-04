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

#include <stdlib.h>
#include <string.h>

#include <libusb.h>
#include <rtl-sdr.h>

#include "capture_hwid_rtlsdr.h"

/* No librtlsdr device has more than this; refuse anything larger */
#define CF_HWID_RTLSDR_MAX 64

static const char *cf_hwid_rtlsdr_sysfs = "/sys";

void cf_hwid_rtlsdr_set_sysfs_root(const char *sysfs_root) {
    cf_hwid_rtlsdr_sysfs = sysfs_root != NULL ? sysfs_root : "/sys";
}

#ifdef __linux__

void cf_hwid_rtlsdr_ids(char (*ids)[CF_HWID_BUFSZ], unsigned int n) {
    cf_hwid_usb_strings_t *rtl = NULL, *usb = NULL;
    char (*usb_ids)[CF_HWID_BUFSZ] = NULL;
    libusb_context *ctx = NULL;
    libusb_device **devs = NULL;
    ssize_t n_devs = 0;
    size_t n_usb = 0;

    if (ids == NULL)
        return;

    for (unsigned int i = 0; i < n; i++)
        ids[i][0] = 0;

    if (n == 0 || n > CF_HWID_RTLSDR_MAX)
        return;

    if ((rtl = calloc(n, sizeof(*rtl))) == NULL)
        return;

    /* librtlsdr's own strings for each index; it opens the device to read them */
    for (unsigned int i = 0; i < n; i++)
        rtl[i].valid = rtlsdr_get_device_usb_strings(i, rtl[i].manuf, rtl[i].product,
                rtl[i].serial) == 0;

    if (libusb_init(&ctx) != 0) {
        ctx = NULL;
        goto done;
    }

    if ((n_devs = libusb_get_device_list(ctx, &devs)) <= 0)
        goto done;

    if ((usb = calloc((size_t) n_devs, sizeof(*usb))) == NULL ||
            (usb_ids = calloc((size_t) n_devs, sizeof(*usb_ids))) == NULL)
        goto done;

    /* Every non-hub device in libusb's order, as librtlsdr walks it, with its sysfs strings;
     * one that can't be read stays in the list as unmatched so nothing shifts */
    for (ssize_t d = 0; d < n_devs; d++) {
        struct libusb_device_descriptor desc;
        uint8_t ports[7];
        int np;

        if (libusb_get_device_descriptor(devs[d], &desc) != 0 ||
                desc.bDeviceClass == LIBUSB_CLASS_HUB)
            continue;

        np = libusb_get_port_numbers(devs[d], ports, sizeof(ports));

        if (np > 0 && cf_hwid_usb(usb_ids[n_usb], sizeof(usb_ids[n_usb]),
                    libusb_get_bus_number(devs[d]), ports, np) == 0)
            cf_hwid_usb_sysfs_strings(cf_hwid_rtlsdr_sysfs, usb_ids[n_usb] + 4, &usb[n_usb]);

        n_usb++;
    }

    for (unsigned int i = 0; i < n; i++) {
        int u = cf_hwid_match_ordinal(rtl, n, usb, n_usb, i);

        if (u >= 0 && usb_ids[u][0] != 0)
            memcpy(ids[i], usb_ids[u], sizeof(ids[i]));
    }

done:
    if (devs != NULL)
        libusb_free_device_list(devs, 1);
    if (ctx != NULL)
        libusb_exit(ctx);
    free(usb_ids);
    free(usb);
    free(rtl);
}

#else

void cf_hwid_rtlsdr_ids(char (*ids)[CF_HWID_BUFSZ], unsigned int n) {
    if (ids == NULL)
        return;

    for (unsigned int i = 0; i < n; i++)
        ids[i][0] = 0;
}

#endif

char *cf_hwid_rtlsdr_dup(unsigned int index) {
    char (*ids)[CF_HWID_BUFSZ];
    unsigned int n = rtlsdr_get_device_count();
    char *r = NULL;

    if (index >= n || n > CF_HWID_RTLSDR_MAX)
        return NULL;

    if ((ids = calloc(n, sizeof(*ids))) == NULL)
        return NULL;

    cf_hwid_rtlsdr_ids(ids, n);

    if (ids[index][0] != 0)
        r = strdup(ids[index]);

    free(ids);
    return r;
}

int cf_hwid_rtlsdr_list(const char *prefix, cf_params_list_interface_t ***interfaces) {
    unsigned int n = rtlsdr_get_device_count();
    char (*ids)[CF_HWID_BUFSZ] = NULL;
    unsigned int built = 0;
    char buf[256];

    *interfaces = NULL;

    if (n == 0)
        return 0;

    *interfaces = (cf_params_list_interface_t **) calloc(n, sizeof(cf_params_list_interface_t *));
    if (*interfaces == NULL)
        return 0;

    /* Without ids the interfaces are still listed */
    if ((ids = calloc(n, sizeof(*ids))) != NULL)
        cf_hwid_rtlsdr_ids(ids, n);

    for (unsigned int i = 0; i < n; i++) {
        cf_params_list_interface_t *li =
            (cf_params_list_interface_t *) calloc(1, sizeof(cf_params_list_interface_t));

        if (li == NULL)
            continue;

        snprintf(buf, sizeof(buf), "%s-%u", prefix, i);
        li->interface = strdup(buf);
        li->hardware = strdup("rtlsdr");

        if (li->interface == NULL) {
            cf_params_list_interface_free(li);
            continue;
        }

        if (ids != NULL && ids[i][0] != 0)
            li->hw_id = strdup(ids[i]);

        (*interfaces)[built++] = li;
    }

    free(ids);

    if (built == 0) {
        free(*interfaces);
        *interfaces = NULL;
    }

    return (int) built;
}
