/* cell_qmi_probe.c - check a modem's QMI interface over libusb.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * A hardware check for the "qmi" ports of cell_usbport.h, for a modem with no
 * host driver (on macOS, say).  It opens the QMI interface the way a capture
 * helper would, sends a CTL GET_VERSION_INFO and waits for the reply that
 * carries its transaction id, passing over any frame it didn't ask for (a CTL
 * sync on first contact, for one).  It prints frame headers and the count of
 * services the modem reports, nothing that identifies the modem.
 *
 *   cell_qmi_probe                    list the QMI interfaces, probe the first
 *   cell_qmi_probe usb:BUS-ADDR:IF    probe that one
 *     -n N    round trips per open (default 1)
 *     -r N    opens, each closing and reclaiming the interface (default 1)
 *     -t S    seconds to wait for each reply (default 5)
 *     -f      usb=force: take the interface from a host driver
 *
 * Exits 0 when every round trip got its reply, 1 when one didn't, 2 on a usage
 * or open error.  Built by `make probe`; not installed.
 */
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "cell_usbport.h"
#include "../usbserial/usbserial_qmi.h"

#define CTL_GET_VERSION_INFO 0x0021
#define CTL_FLAG_RESPONSE    0x01

static uint64_t mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static int write_all(int fd, const uint8_t *buf, size_t len) {
    while (len > 0) {
        ssize_t w = write(fd, buf, len);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            return -1;
        buf += w;
        len -= (size_t)w;
    }
    return 0;
}

/* The number of services in a GET_VERSION_INFO reply's TLV 0x01, or -1 */
static int version_services(const uint8_t *f, size_t len) {
    size_t off = 12, tlvs;

    if (len < 12)
        return -1;
    tlvs = (size_t)f[10] | ((size_t)f[11] << 8);
    if (12 + tlvs > len)
        return -1;
    while (off + 3 <= 12 + tlvs) {
        uint8_t type = f[off];
        size_t vlen = (size_t)f[off + 1] | ((size_t)f[off + 2] << 8);
        if (off + 3 + vlen > 12 + tlvs)
            return -1;
        if (type == 0x01 && vlen >= 1)
            return f[off + 3];
        off += 3 + vlen;
    }
    return -1;
}

/* Send GET_VERSION_INFO with transaction tid and wait for its reply; 0 when
 * it came */
static int round_trip(int fd, uint8_t tid, int timeout_s) {
    uint8_t req[12] = { 0x01, 0x0b, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x21, 0x00, 0x00, 0x00 };
    uint8_t buf[65536 + 16];
    size_t have = 0;
    uint64_t t0 = mono_ms(), deadline = t0 + (uint64_t)timeout_s * 1000;

    req[7] = tid;
    if (write_all(fd, req, sizeof(req)) != 0) {
        fprintf(stderr, "  write failed: %s\n", strerror(errno));
        return -1;
    }

    while (1) {
        uint64_t now = mono_ms();
        struct pollfd pfd = { fd, POLLIN, 0 };
        ssize_t r;
        long flen;

        /* Frames already read come first */
        while ((flen = usbserial_qmux_frame_len(buf, have)) > 0) {
            const uint8_t *f = buf;
            int svc = f[4], cid = f[5];

            if (svc == 0 && flen >= 12) {
                int ctlflags = f[6], ftid = f[7];
                int msg = f[8] | (f[9] << 8);

                printf("  frame len %ld svc 0x%02x cid %d ctl flags 0x%02x tid %d "
                       "msg 0x%04x\n", flen, svc, cid, ctlflags, ftid, msg);
                if (msg == CTL_GET_VERSION_INFO && ftid == tid &&
                    (ctlflags & CTL_FLAG_RESPONSE)) {
                    printf("  reply in %llu ms, %d services\n",
                           (unsigned long long)(mono_ms() - t0),
                           version_services(f, (size_t)flen));
                    return 0;
                }
            } else {
                printf("  frame len %ld svc 0x%02x cid %d (not ours)\n", flen, svc, cid);
            }

            memmove(buf, buf + flen, have - (size_t)flen);
            have -= (size_t)flen;
        }
        if (flen < 0) {
            fprintf(stderr, "  stream is not split on frames: byte 0x%02x\n", buf[0]);
            return -1;
        }

        if (now >= deadline) {
            fprintf(stderr, "  no reply to transaction %u in %d s\n", tid, timeout_s);
            return -1;
        }

        if (poll(&pfd, 1, (int)(deadline - now)) < 0 && errno != EINTR)
            return -1;
        if (!(pfd.revents & (POLLIN | POLLHUP | POLLERR)))
            continue;

        r = read(fd, buf + have, sizeof(buf) - have);
        if (r == 0) {
            fprintf(stderr, "  the modem went away\n");
            return -1;
        }
        if (r < 0) {
            if (errno == EINTR || errno == EAGAIN)
                continue;
            fprintf(stderr, "  read failed: %s\n", strerror(errno));
            return -1;
        }
        have += (size_t)r;
    }
}

int main(int argc, char **argv) {
    const char *spec = NULL;
    int count = 1, opens = 1, timeout_s = 5, failed = 0, o;
    cell_usbport_info_t ports[CELL_USBPORT_MAX];
    char found[CELL_USBPORT_SPEC_MAX] = "";
    uint8_t tid = 0;

    while ((o = getopt(argc, argv, "n:r:t:fh")) != -1) {
        switch (o) {
            case 'n': count = atoi(optarg); break;
            case 'r': opens = atoi(optarg); break;
            case 't': timeout_s = atoi(optarg); break;
            case 'f': cell_usbport_set_mode(CELL_USB_FORCE); break;
            default:
                fprintf(stderr, "usage: %s [-n count] [-r opens] [-t seconds] [-f] "
                        "[usb:BUS-ADDR:IF]\n", argv[0]);
                return 2;
        }
    }
    if (optind < argc)
        spec = argv[optind];
    if (count < 1 || opens < 1 || timeout_s < 1) {
        fprintf(stderr, "counts and the timeout must be at least 1\n");
        return 2;
    }

    int n = cell_usbport_scan(ports, CELL_USBPORT_MAX, NULL);
    for (int i = 0; i < n; i++) {
        if (strcmp(ports[i].role, "qmi") != 0)
            continue;
        printf("%s  %s  interface %d %02x/%02x/%02x\n", ports[i].spec, ports[i].model,
               ports[i].ifnum, ports[i].cls, ports[i].sub, ports[i].prot);
        if (found[0] == '\0')
            snprintf(found, sizeof(found), "%s", ports[i].spec);
    }
    if (spec == NULL) {
        if (found[0] == '\0') {
            fprintf(stderr, "no QMI interface on a known modem without a host driver\n");
            return 2;
        }
        spec = found;
    }

    for (int r = 0; r < opens; r++) {
        int fd = cell_usbport_open(spec, CELL_USBPORT_ANY);

        if (fd < 0) {
            fprintf(stderr, "open %s: %s\n", spec, strerror(errno));
            return 2;
        }
        printf("open %d of %d: %s\n", r + 1, opens, spec);

        for (int i = 0; i < count; i++) {
            /* A fresh transaction id each time, so a late reply to an earlier
             * request can't pass for this one */
            tid = (uint8_t)(tid % 255 + 1);
            if (round_trip(fd, tid, timeout_s) != 0)
                failed++;
        }

        close(fd);
    }

    printf("%d of %d round trips answered\n", count * opens - failed, count * opens);
    return failed == 0 ? 0 : 1;
}
