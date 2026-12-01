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

/* kismet_cap_usbwifi_modeswitch: switches USB Wi-Fi adapters that first show up as a
 * Windows driver install CD to their Wi-Fi interface, as 'uwifi eject' does, so
 * kismet_cap_usbwifi can use them.  It isn't a capture source and doesn't talk to Kismet.
 *
 * Only devices in userspace-wifi's install CD table are listed or ejected; other storage
 * devices are never touched.  Installed setuid root like kismet_cap_usbwifi, it keeps root
 * only for the eject, and lists without it. */

#define _GNU_SOURCE     /* setresuid, setresgid */

#include <errno.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "common/uwifi.h"
#include "modeswitch_select.h"

#define MS_NAME "kismet_cap_usbwifi_modeswitch"

/* Kernel log levels for driver messages */
#define MS_LOG_ERR 3
#define MS_LOG_DEBUG 7

/* Ejected CDs leave the bus within a second or two and return as the Wi-Fi interface */
#define MS_SWITCH_WAIT_MS 10000
#define MS_SWITCH_POLL_MS 100

static void ms_usage(FILE *f) {
    fprintf(f,
            "Usage: " MS_NAME " [options]\n"
            "\n"
            "Some USB Wi-Fi adapters, such as Realtek's RTL8811CU, RTL8812BU and RTL8912AU, first\n"
            "show up as a Windows driver install CD.  This ejects the CD, as usb_modeswitch does,\n"
            "so the adapter switches to its Wi-Fi interface and kismet_cap_usbwifi can use it.  It\n"
            "stays switched until it loses power.  With no options every install CD found is\n"
            "ejected.\n"
            "\n"
            "  -l, --list          list install CDs without ejecting them\n"
            "  -d, --device SEL    only the install CD at USB path SEL (such as 1-2.3) or with\n"
            "                      vendor:product id SEL (such as 0bda:1a2b)\n"
            "  -v, --verbose       show USB driver messages\n"
            "  -h, --help          show this help\n"
            "\n"
            "This is not a Kismet data source.  Ejecting needs root, or the setuid install\n"
            "(group kismet) that kismet_cap_usbwifi also uses.\n");
}

static bool ms_running_setuid(void) {
    return getuid() != geteuid() || getgid() != getegid();
}

/* Back to the invoking user for good, saved ids included */
static int ms_drop_privileges(void) {
    uid_t uid = getuid(), euid = geteuid();
    gid_t gid = getgid(), egid = getegid();

    if (!ms_running_setuid())
        return 0;

#if defined(__linux__) || defined(__FreeBSD__) || defined(__OpenBSD__)
    if (setresgid(gid, gid, gid) < 0 || setresuid(uid, uid, uid) < 0)
        return -errno;
#else
    if (setgid(gid) < 0 || setuid(uid) < 0)
        return -errno;
#endif

    if (geteuid() != uid || getegid() != gid)
        return -EPERM;

    /* Must not be able to get back */
    if ((uid != euid && seteuid(euid) == 0) || (gid != egid && setegid(egid) == 0))
        return -EPERM;

    return 0;
}

static bool ms_same_device(const struct uwifi_dev_info *a, const struct uwifi_dev_info *b) {
    return a->bus == b->bus && a->address == b->address;
}

static void ms_sleep_ms(long ms) {
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };

    while (nanosleep(&ts, &ts) < 0 && errno == EINTR)
        ;
}

/* Waits for ejected CDs to leave the bus; gone[i] marks the ones that did */
static void ms_wait_switched(const struct uwifi_dev_info *cds, const bool *ejected, bool *gone, size_t n) {
    for (long waited = 0; waited < MS_SWITCH_WAIT_MS; waited += MS_SWITCH_POLL_MS) {
        struct uwifi_dev_info *now;
        size_t n_now, remaining = 0;

        ms_sleep_ms(MS_SWITCH_POLL_MS);

        if (uwifi_list_installers(&now, &n_now) < 0)
            continue;

        for (size_t i = 0; i < n; i++) {
            bool present = false;

            if (!ejected[i] || gone[i])
                continue;

            for (size_t j = 0; j < n_now && !present; j++)
                present = ms_same_device(&cds[i], &now[j]);

            gone[i] = !present;
            if (present)
                remaining++;
        }

        free(now);

        if (remaining == 0)
            return;
    }
}

static void ms_eject_error(const struct uwifi_dev_info *cd, int r) {
    if (r == -EACCES || r == -EPERM)
        fprintf(stderr, MS_NAME ": could not eject the %s install CD at USB %s: permission denied; run "
                "as root, or install " MS_NAME " setuid as kismet_cap_usbwifi is\n", cd->driver, cd->path);
    else if (r == -EBUSY)
        fprintf(stderr, MS_NAME ": could not eject the %s install CD at USB %s: the host's storage "
                "driver holds it; unmount it, or run as root\n", cd->driver, cd->path);
    else
        fprintf(stderr, MS_NAME ": could not eject the %s install CD at USB %s: %s\n", cd->driver, cd->path,
                strerror(-r));
}

/* Ejects every selected CD, stopping at the first failure as 'uwifi eject' does; then drops
 * root and waits for them to switch.  0 when every selected CD switched. */
static int ms_eject(struct uwifi_dev_info *cds, const bool *selected, size_t n) {
    bool *ejected, *gone;
    size_t n_selected = 0, n_switched = 0;
    int r = 0;

    ejected = calloc(n, sizeof(*ejected));
    gone = calloc(n, sizeof(*gone));
    if (ejected == NULL || gone == NULL) {
        free(ejected);
        free(gone);
        fprintf(stderr, MS_NAME ": out of memory\n");
        return 1;
    }

    for (size_t i = 0; i < n; i++) {
        if (!selected[i])
            continue;

        n_selected++;

        if ((r = uwifi_eject_installer(&cds[i])) < 0) {
            ms_eject_error(&cds[i], r);
            break;
        }

        ejected[i] = true;
        printf("Ejected the %s install CD %04x:%04x at USB %s\n", cds[i].driver, cds[i].vid, cds[i].pid,
                cds[i].path);
    }

    if ((r = ms_drop_privileges()) < 0) {
        fprintf(stderr, MS_NAME ": could not drop root: %s\n", strerror(-r));
        free(ejected);
        free(gone);
        return 1;
    }

    ms_wait_switched(cds, ejected, gone, n);

    for (size_t i = 0; i < n; i++) {
        if (!ejected[i])
            continue;

        if (gone[i]) {
            printf("The adapter at USB %s switched to Wi-Fi; kismet_cap_usbwifi --list shows it once it "
                    "has started\n", cds[i].path);
            n_switched++;
        } else {
            fprintf(stderr, MS_NAME ": the install CD at USB %s is still there; unplug the adapter, plug it "
                    "in again and run " MS_NAME " again\n", cds[i].path);
        }
    }

    free(ejected);
    free(gone);
    return n_switched == n_selected ? 0 : 1;
}

int main(int argc, char *argv[]) {
    static const struct option longopts[] = {
        { "list", no_argument, NULL, 'l' },
        { "device", required_argument, NULL, 'd' },
        { "verbose", no_argument, NULL, 'v' },
        { "help", no_argument, NULL, 'h' },
        { NULL, 0, NULL, 0 },
    };
    struct ms_selector sel = { .kind = MS_SELECT_ALL };
    struct uwifi_dev_info *cds = NULL;
    bool list_only = false, have_sel = false, verbose = false, *selected = NULL;
    size_t n = 0, n_selected = 0;
    int opt, r, rc = 1;

    while ((opt = getopt_long(argc, argv, "ld:vh", longopts, NULL)) != -1) {
        switch (opt) {
            case 'l':
                list_only = true;
                break;
            case 'd':
                if (have_sel) {
                    fprintf(stderr, MS_NAME ": only one --device can be given\n");
                    return 2;
                }
                if (ms_parse_selector(optarg, &sel) < 0) {
                    fprintf(stderr, MS_NAME ": --device takes a USB path such as 1-2.3 or a vendor:product "
                            "id such as 0bda:1a2b\n");
                    return 2;
                }
                have_sel = true;
                break;
            case 'v':
                verbose = true;
                break;
            case 'h':
                ms_usage(stdout);
                return 0;
            default:
                ms_usage(stderr);
                return 2;
        }
    }

    if (optind < argc) {
        fprintf(stderr, MS_NAME ": unexpected argument\n");
        ms_usage(stderr);
        return 2;
    }

    /* Listing needs no privilege; libusb takes its debug level from the environment */
    if (ms_running_setuid()) {
        unsetenv("LIBUSB_DEBUG");
        if (list_only && (r = ms_drop_privileges()) < 0) {
            fprintf(stderr, MS_NAME ": could not drop root: %s\n", strerror(-r));
            return 1;
        }
    }

    /* Every path but the eject only reports and exits */
    if ((r = uwifi_init(NULL, 0, verbose ? MS_LOG_DEBUG : MS_LOG_ERR)) < 0) {
        fprintf(stderr, MS_NAME ": could not start USB access: %s\n", strerror(-r));
        return 1;
    }

    if ((r = uwifi_list_installers(&cds, &n)) < 0) {
        fprintf(stderr, MS_NAME ": could not list USB devices: %s\n", strerror(-r));
        goto done;
    }

    if (n > 0 && (selected = calloc(n, sizeof(*selected))) == NULL) {
        fprintf(stderr, MS_NAME ": out of memory\n");
        goto done;
    }

    for (size_t i = 0; i < n; i++) {
        selected[i] = ms_selector_match(&sel, cds[i].vid, cds[i].pid, cds[i].path);
        if (selected[i])
            n_selected++;
    }

    if (n_selected == 0) {
        if (have_sel) {
            fprintf(stderr, MS_NAME ": no adapter install CD matches --device\n");
        } else {
            printf("No adapter install CDs found\n");
            rc = 0;
        }
        goto done;
    }

    if (list_only) {
        for (size_t i = 0; i < n; i++)
            if (selected[i])
                printf("%s install CD %04x:%04x at USB %s (%s)\n", cds[i].driver, cds[i].vid, cds[i].pid,
                        cds[i].path, cds[i].speed);
        rc = 0;
        goto done;
    }

    rc = ms_eject(cds, selected, n);

done:
    free(selected);
    free(cds);
    uwifi_exit();
    return rc;
}
