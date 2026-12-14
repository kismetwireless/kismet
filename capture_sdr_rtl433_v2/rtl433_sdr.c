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

/* rtl_433's sdr.c, unmodified, with accessors for its private struct sdr_dev: the
 * USB strings of the device actually opened, so the helper can check it is the one it
 * resolved, the tuner type, and a cancel for other threads.  Built with the vendored
 * flags, as rtl433_core.c is. */

#include "rtl_433/src/sdr.c"

int kis_rtl433_sdr_usb_strings(sdr_dev_t *dev, char *manuf, char *product, char *serial);
int kis_rtl433_sdr_cancel(sdr_dev_t *dev);
int kis_rtl433_sdr_tuner(sdr_dev_t *dev);
int kis_rtl433_sdr_has_device(sdr_dev_t *dev);

/* sdr_open_rtl hands back a struct without a librtlsdr device when rtlsdr_open returned 0
 * without one (a failed kernel driver detach) */
int kis_rtl433_sdr_has_device(sdr_dev_t *dev) {
    return dev != NULL && dev->rtlsdr_dev != NULL;
}

/* librtlsdr's enum rtlsdr_tuner, RTLSDR_TUNER_UNKNOWN (0) without a device */
int kis_rtl433_sdr_tuner(sdr_dev_t *dev) {
    if (dev == NULL || dev->rtlsdr_dev == NULL)
        return 0;

    return (int) rtlsdr_get_tuner_type(dev->rtlsdr_dev);
}

/* sdr_stop_sync without its write to dev->running, which the read thread also
 * writes; rtlsdr_cancel_async is librtlsdr's cross-thread stop */
int kis_rtl433_sdr_cancel(sdr_dev_t *dev) {
    if (dev == NULL || dev->rtlsdr_dev == NULL)
        return -1;

    return rtlsdr_cancel_async(dev->rtlsdr_dev);
}

int kis_rtl433_sdr_usb_strings(sdr_dev_t *dev, char *manuf, char *product, char *serial) {
    if (dev == NULL || dev->rtlsdr_dev == NULL)
        return -1;

    return rtlsdr_get_usb_strings(dev->rtlsdr_dev, manuf, product, serial);
}
