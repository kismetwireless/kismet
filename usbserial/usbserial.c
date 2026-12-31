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

#include <errno.h>
#ifdef __linux__
#include <fcntl.h>
#endif
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "usbserial.h"
#include "usbserial_qmi.h"

/* Quectel's usual layout for its Qualcomm modules.  Interface 4 is QMI / RmNet
 * and isn't a serial port; it is found from its descriptors, as on every model. */
static const usbserial_role_t quectel_roles[] = {
    { 0, "diag" },
    { 1, "nmea" },
    { 2, "at" },
    { 3, "modem" },
    { 0, NULL },
};

/* Telit LM960A18 (1bc7:1040): if00 is DIAG (ff/ff/ff) and if03 streams NMEA
 * with GNSS on, the measured layout behind diag_portadmit.c's table. if04 and
 * if05 answer AT through this engine. On a USB 2.0 link with hardware LPM
 * enabled this modem can drop, or hold for seconds, a write that follows an
 * idle gap; the kernel tty driver sees the same loss, so it is the link and not
 * this engine. A caller should ask again rather than read one silent reply as a
 * dead port. */
static const usbserial_role_t telit_lm960_roles[] = {
    { 0, "diag" },
    { 3, "nmea" },
    { 4, "at" },
    { 5, "modem" },
    { 0, NULL },
};

/* Fibocom FM350-GL (0e8d:7127, MediaTek T700): every serial interface is
 * ff/00/00, so only a measured map will do. if06 is the AT port. if02 is the
 * module's log agent and if04 its META factory port; neither is ever claimed.
 * if03 also answers AT, but only on LF-terminated lines, beside the GNSS daemon,
 * so it is left to the host driver. There is no DIAG on this chipset. */
static const usbserial_role_t fibocom_fm350_roles[] = {
    { 6, "at" },
    { 0, NULL },
};

/* Orbic RC400L hotspot (05c6:f622, MDM9207) in its rndis,diag,serial,adb,rmnet
 * composition: if00 and if01 are RNDIS, if02 is DIAG (ff/ff/ff), if03 to if05
 * answer AT (ff/00/00), if06 is ADB and if07 is QMI / RmNet (ff/ff/ff again; only
 * its interrupt endpoint tells it from DIAG). Only the first AT port is claimed.
 * DIAG is silent while a program on the hotspot itself holds the diag channel. */
static const usbserial_role_t orbic_rc400l_roles[] = {
    { 2, "diag" },
    { 3, "at" },
    { 0, NULL },
};

/* BandLuxe C505 (1a8d:100d, MDM9200) in its AT,diag,AT,ECM,storage composition:
 * if00, if01 and if02 are all ff/ff/ff, so the descriptors can't tell them apart.
 * if00 and if02 answer AT and only if01 answers DIAG. */
static const usbserial_role_t bandluxe_c505_roles[] = {
    { 0, "at" },
    { 1, "diag" },
    { 2, "modem" },
    { 0, NULL },
};

/* Qualcomm's 05c6:90f0 composition, measured on a Wistron 81UMV91M21 (MDM9150): if00
 * and if01 are RNDIS, if02 is QMI / RmNet, and if03 is the IPC router, which has the
 * class DIAG has on other modems (ff/ff/30) and never answers DIAG. if04 is DIAG
 * (ff/ff/ff), if05 answers AT, if06 is a second serial port, left alone, and if07 is
 * ADB. Other makers' firmware with this composition has its functions in the same
 * order. */
static const usbserial_role_t qc_90f0_roles[] = {
    { 4, "diag" },
    { 5, "at" },
    { 0, NULL },
};

static const usbserial_model_t models[] = {
    { 0x1bc7, 0x1040, "Telit LM960A18", telit_lm960_roles },
    { 0x05c6, 0xf622, "Orbic RC400L", orbic_rc400l_roles },
    { 0x05c6, 0x90f0, "Qualcomm modem (90f0)", qc_90f0_roles },
    { 0x0e8d, 0x7127, "Fibocom FM350-GL", fibocom_fm350_roles },
    { 0x1a8d, 0x100d, "BandLuxe C505", bandluxe_c505_roles },
    { 0x2c7c, 0x0121, "Quectel EC21", quectel_roles },
    { 0x2c7c, 0x0125, "Quectel EC25 / EG25-G", quectel_roles },
    { 0x2c7c, 0x0191, "Quectel EG91", quectel_roles },
    { 0x2c7c, 0x0195, "Quectel EG95", quectel_roles },
    { 0x2c7c, 0x0296, "Quectel BG96", quectel_roles },
    { 0x2c7c, 0x0306, "Quectel EP06 / EG06 / EM06", quectel_roles },
    { 0x2c7c, 0x0512, "Quectel EG12 / EM12 / EG18", quectel_roles },
    { 0x2c7c, 0x0800, "Quectel RM500Q / RM502Q", quectel_roles },
    { 0x2c7c, 0x0801, "Quectel RM520N", quectel_roles },
};

#define CDC_SET_CONTROL_LINE_STATE  0x22

/* QMI: the largest frame one request carries, and the largest reply fetched */
#define USBSERIAL_QMI_TX_MAX        USBSERIAL_TX_XFER_SIZE
#define USBSERIAL_QMI_RX_MAX        4096
#define USBSERIAL_QMI_TIMEOUT_MS    5000

struct usbserial_port {
    usbserial_dev_t *dev;

    uint8_t ifnum;
    const char *role;

    uint8_t ep_in;
    uint8_t ep_out;
    uint8_t ep_intr;
    uint16_t out_maxpkt;
    uint16_t intr_maxpkt;

    /* CDC style port which takes the line state request */
    int acm;
    int claimed;
    /* Qualcomm DIAG: one HDLC frame per transfer; the modem drops the rest of a
     * transfer after its first frame */
    int one_frame;
    /* QMI control channel: requests and replies are control transfers, one
     * QMUX frame each, and the bulk pipes aren't used */
    int qmi;

    struct libusb_transfer *rx[USBSERIAL_RX_XFERS];
    struct libusb_transfer *intr;
    struct libusb_transfer *tx;

    /* QMI: GET_ENCAPSULATED_RESPONSE, and whether it's in flight */
    struct libusb_transfer *fetch;
    usbserial_qmi_fetch_t fetch_state;
    int fetch_busy;

    /* Send queue; a ring, protected by the device lock */
    uint8_t *txq;
    size_t txq_head;
    size_t txq_len;

    int tx_busy;
    /* The transfer in flight is a zero length packet ending the last one */
    int tx_zlp;
};

struct usbserial_dev {
    libusb_context *ctx;
    libusb_device_handle *handle;
    const usbserial_model_t *model;

    usbserial_port_t ports[USBSERIAL_MAX_PORTS];
    size_t num_ports;

    pthread_mutex_t lock;
    pthread_t event_thread;
    int thread_running;

    /* Transfers submitted and not yet completed */
    int inflight;
    int stopping;
    int failed;
    int cancelled;

    /* Why it failed; a generic transfer error is checked against the device being
     * unplugged before it's reported, since macOS reports an unplug that way */
    char fail_reason[128];
    int fail_unknown;

    usbserial_rx_cb_t rx_cb;
    usbserial_err_cb_t err_cb;
    void *aux;
};

/* Modem vendors whose models the table above doesn't list.  Such a model is served
 * with roles read from its interface descriptors, or found by a probe where those say
 * nothing.  The table is always consulted first, so a measured map (the FM350-GL's
 * META port) is never second-guessed, and a listed model is never probed.
 * Dell and Foxconn also make things that aren't modems; see probe_allowed().
 * MediaTek (0e8d) is deliberately absent: its serial functions are all ff/00/00. */
static const usbserial_model_t vendors[] = {
    { 0x2c7c, 0, "Quectel modem", NULL },
    { 0x05c6, 0, "Qualcomm modem", NULL },
    { 0x1410, 0, "Novatel / Inseego modem", NULL },
    { 0x2cb7, 0, "Fibocom modem", NULL },
    { 0x1199, 0, "Sierra Wireless modem", NULL },
    { 0x1bc7, 0, "Telit modem", NULL },
    { 0x1e0e, 0, "SIMCom modem", NULL },
    { 0x413c, 0, "Dell modem", NULL },
    { 0x0489, 0, "Foxconn modem", NULL },
};

/* Interface class/subclass/protocol triples with one meaning across the modems
 * measured so far.  ff/ff/ff (DIAG, QMI / RmNet or AT, by modem) and ff/00/00 (AT,
 * a PPP modem port, or a vendor tool port) say nothing, so they get no role here;
 * such an interface is served from a measured map, or once a probe settles it. */
static const struct {
    uint8_t cls, sub, prot;
    const char *role;
} descriptor_roles[] = {
    { 0xff, 0xff, 0x30, "diag" },   /* Quectel RM520N if0, Inseego FX3100 if3 */
    { 0xff, 0xff, 0x40, "at" },     /* Inseego FX3100 (SDX62) if2 */
    { 0xff, 0x00, 0x40, "nmea" },   /* Quectel RM520N if1 */
};

const usbserial_model_t *usbserial_find_model(uint16_t vid, uint16_t pid) {
    size_t i;

    for (i = 0; i < sizeof(models) / sizeof(models[0]); i++) {
        if (models[i].vid == vid && models[i].pid == pid)
            return &models[i];
    }

    for (i = 0; i < sizeof(vendors) / sizeof(vendors[0]); i++) {
        if (vendors[i].vid == vid)
            return &vendors[i];
    }

    return NULL;
}

const char *usbserial_iface_role(const usbserial_model_t *model, uint8_t ifnum,
        uint8_t cls, uint8_t sub, uint8_t prot) {
    const usbserial_role_t *r;
    size_t i;

    if (model == NULL)
        return NULL;

    if (model->roles != NULL) {
        for (r = model->roles; r->role != NULL; r++) {
            if (r->ifnum == ifnum)
                return r->role;
        }
        return NULL;
    }

    for (i = 0; i < sizeof(descriptor_roles) / sizeof(descriptor_roles[0]); i++) {
        if (descriptor_roles[i].cls == cls && descriptor_roles[i].sub == sub &&
                descriptor_roles[i].prot == prot)
            return descriptor_roles[i].role;
    }

    return NULL;
}

static const char *model_role(const usbserial_model_t *model,
        const struct libusb_interface_descriptor *id) {
    return usbserial_iface_role(model, id->bInterfaceNumber, id->bInterfaceClass,
            id->bInterfaceSubClass, id->bInterfaceProtocol);
}

/* The QMI interface's number in the active configuration, or -1 */
static int qmi_ifnum(const usbserial_model_t *model,
        const struct libusb_config_descriptor *cd) {
    usbserial_qmi_iface_t ifs[32];
    size_t n = 0;
    int f, e;

    for (f = 0; f < cd->bNumInterfaces && n < sizeof(ifs) / sizeof(ifs[0]); f++) {
        const struct libusb_interface_descriptor *id;
        usbserial_qmi_iface_t *q;

        if (cd->interface[f].num_altsetting < 1)
            continue;

        id = &cd->interface[f].altsetting[0];
        q = &ifs[n++];
        memset(q, 0, sizeof(*q));
        q->ifnum = id->bInterfaceNumber;
        q->cls = id->bInterfaceClass;
        q->sub = id->bInterfaceSubClass;
        q->prot = id->bInterfaceProtocol;
        /* ff/00/00 is AT, PPP or a tool port, never QMI (see descriptor_roles) */
        q->serial = model_role(model, id) != NULL ||
            (id->bInterfaceSubClass == 0x00 && id->bInterfaceProtocol == 0x00);

        for (e = 0; e < id->bNumEndpoints; e++) {
            const struct libusb_endpoint_descriptor *ed = &id->endpoint[e];
            int type = ed->bmAttributes & LIBUSB_TRANSFER_TYPE_MASK;
            int in = (ed->bEndpointAddress & LIBUSB_ENDPOINT_DIR_MASK) == LIBUSB_ENDPOINT_IN;

            if (type == LIBUSB_TRANSFER_TYPE_INTERRUPT && in && q->intr_mps == 0)
                q->intr_mps = ed->wMaxPacketSize & 0x7ff;
            else if (type == LIBUSB_TRANSFER_TYPE_BULK && in)
                q->bulk_in = 1;
            else if (type == LIBUSB_TRANSFER_TYPE_BULK && !in)
                q->bulk_out = 1;
        }
    }

    return usbserial_qmi_pick(ifs, n);
}

/* A serial port's role from the model, "qmi" for the QMI interface, or NULL */
static const char *port_role(const usbserial_model_t *model,
        const struct libusb_interface_descriptor *id, int qmi_if) {
    const char *role = model_role(model, id);

    if (role == NULL && qmi_if >= 0 && id->bInterfaceNumber == qmi_if)
        role = "qmi";

    return role;
}

/* What to ask an interface that has no role from the table or its class.
 *
 * On the modems measured, a DIAG interface has no interrupt endpoint, QMI / RmNet has
 * an 8 byte one, and AT and NMEA ports have one of 10 bytes, or of 64 on an older LTE
 * modem; one modem has an AT port with none. */
enum { PROBE_NONE = 0, PROBE_AT, PROBE_DIAG_AT };

#define QMI_INTR_MAXPKT 8

static int port_endpoints(usbserial_port_t *port,
        const struct libusb_interface_descriptor *id);
static int set_line_state(libusb_device_handle *h, uint8_t ifnum, unsigned int ms);

/* Whether an unlisted model may be probed at all */
static int probe_allowed(const struct libusb_config_descriptor *cd,
        const usbserial_model_t *model) {
    int f, modem = model->vid != 0x413c && model->vid != 0x0489;

    /* A modem in its boot loader has one interface (05c6:9008 is ff/ff/ff too), and a
     * stray write there can spoil a firmware recovery */
    if (cd->bNumInterfaces < 2)
        return 0;

    /* Bluetooth adapters can have an ff/ff/ff interface like a DIAG port's.  The Dell and
     * Foxconn ids are on those and on other devices, so with them something must also say
     * it's a modem. */
    for (f = 0; f < cd->bNumInterfaces; f++) {
        const struct libusb_interface_descriptor *id;
        usbserial_port_t port;

        if (cd->interface[f].num_altsetting < 1)
            continue;

        id = &cd->interface[f].altsetting[0];

        if (id->bInterfaceClass == 0xe0 && id->bInterfaceSubClass == 0x01 &&
                id->bInterfaceProtocol == 0x01)
            return 0;

        /* A role from its class, or a CDC function, MBIM among them */
        if (model_role(model, id) != NULL || id->bInterfaceClass == 0x02)
            modem = 1;

        /* QMI, or a serial port with CDC descriptors */
        memset(&port, 0, sizeof(port));
        if (id->bInterfaceClass == 0xff && port_endpoints(&port, id) == 0 &&
                (port.acm || (id->bInterfaceSubClass == 0xff &&
                              id->bInterfaceProtocol == 0xff &&
                              port.intr_maxpkt == QMI_INTR_MAXPKT)))
            modem = 1;
    }

    return modem;
}

static int probe_kind(const struct libusb_config_descriptor *cd,
        const usbserial_model_t *model, const struct libusb_interface_descriptor *id) {
    usbserial_port_t port;

    /* A measured map says all there is to say, and its other interfaces may be ones
     * that must not be written */
    if (model == NULL || model->roles != NULL || model_role(model, id) != NULL)
        return PROBE_NONE;

    /* The QMI control channel has a role, and its bulk pipes carry network data */
    if (qmi_ifnum(model, cd) == id->bInterfaceNumber)
        return PROBE_NONE;

    if (!probe_allowed(cd, model))
        return PROBE_NONE;

    memset(&port, 0, sizeof(port));

    if (id->bInterfaceClass != 0xff || port_endpoints(&port, id) < 0)
        return PROBE_NONE;

    if (id->bInterfaceSubClass == 0x00 && id->bInterfaceProtocol == 0x00)
        return PROBE_AT;

    if (id->bInterfaceSubClass != 0xff || id->bInterfaceProtocol != 0xff)
        return PROBE_NONE;

    if (port.ep_intr == 0)
        return PROBE_DIAG_AT;

    return port.intr_maxpkt == QMI_INTR_MAXPKT ? PROBE_NONE : PROBE_AT;
}

/* Whether len bytes, without the closing flag, are a DIAG frame other than an echo of
 * the probe's request, whose payload is one byte; no DIAG reply is that short */
static int diag_frame_ok(const uint8_t *p, size_t len) {
    uint16_t crc = 0xffff;
    size_t i, n = 0;
    int b;

    for (i = 0; i < len; i++, n++) {
        uint8_t c = p[i];

        if (c == 0x7d) {
            if (++i == len)
                return 0;
            c = p[i] ^ 0x20;
        }

        crc ^= c;
        for (b = 0; b < 8; b++)
            crc = (crc & 1) ? (uint16_t) ((crc >> 1) ^ 0x8408) : (uint16_t) (crc >> 1);
    }

    /* Run over a frame and its own CRC, the CRC-16/X-25 register ends at 0xf0b8 */
    return n >= 4 && crc == 0xf0b8;
}

/* Whether a DIAG frame has arrived; the modem may still be streaming what an earlier
 * client asked for, which tells as much as a reply */
static int reply_is_diag(const uint8_t *p, size_t len) {
    size_t i, start = 0;

    for (i = 0; i < len; i++) {
        if (p[i] != 0x7e)
            continue;
        if (diag_frame_ok(p + start, i - start))
            return 1;
        start = i + 1;
    }

    return 0;
}

/* Whether an AT command's final result has arrived: OK or ERROR alone on a line, with
 * the line's start and end both seen */
static int reply_is_at(const uint8_t *p, size_t len) {
    size_t i, start = 0;
    int begun = 0;

    for (i = 0; i < len; i++) {
        if (p[i] != '\r' && p[i] != '\n')
            continue;
        if (begun && ((i - start == 2 && memcmp(p + start, "OK", 2) == 0) ||
                    (i - start == 5 && memcmp(p + start, "ERROR", 5) == 0)))
            return 1;
        begun = 1;
        start = i + 1;
    }

    return 0;
}

static uint64_t mono_ms(void) {
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t) ts.tv_sec * 1000 + (uint64_t) ts.tv_nsec / 1000000;
}

static int ms_left(uint64_t until) {
    uint64_t now = mono_ms();

    return until > now ? (int) (until - now) : 0;
}

/* How the probe reaches an interface: the bytes moved, or one of these */
#define PROBE_IO_QUIET  -1      /* nothing in the time given */
#define PROBE_IO_FAILED -2      /* the transfer failed, as when the device goes away */

typedef struct {
    int (*send)(void *aux, const uint8_t *data, int len, int ms);
    int (*recv)(void *aux, uint8_t *data, int size, int ms);
    void *aux;
} probe_io_t;

/* Ask an interface what it is.  Returns its role, or NULL when it answered nothing
 * that counts; *failed is set when it couldn't be asked. */
static const char *probe_dialog(const probe_io_t *io, int kind, int *failed) {
    /* DIAG_VERNO_F: command 0, its CRC, and the closing flag */
    static const uint8_t verno[] = { 0x00, 0x78, 0xf0, 0x7e };
    static const uint8_t flag[] = { 0x7e };
    static const uint8_t at[] = { 'A', 'T', '\r' };
    enum { VERNO, FLAG_VERNO, AT_FIRST, AT_AGAIN, STEPS };
    uint8_t rx[2 * 4096];
    const int half = (int) sizeof(rx) / 2;
    int have = 0, step, left, r;

    *failed = 0;

    /* The second DIAG request follows a flag, for a modem whose decoder has part of an
     * old frame; see diag_xfer_len() for why the flag goes alone.  AT is asked twice
     * since a USB 2.0 link with LPM can drop the first write. */
    for (step = kind == PROBE_DIAG_AT ? VERNO : AT_FIRST; step < STEPS; step++) {
        uint64_t until = mono_ms() + (step < AT_FIRST ? USBSERIAL_PROBE_DIAG_MS :
                USBSERIAL_PROBE_AT_MS);

        r = 0;
        if (step == FLAG_VERNO && (left = ms_left(until)) > 0)
            r = io->send(io->aux, flag, sizeof(flag), left);
        if (r != PROBE_IO_FAILED && (left = ms_left(until)) > 0)
            r = step < AT_FIRST ? io->send(io->aux, verno, sizeof(verno), left) :
                io->send(io->aux, at, sizeof(at), left);

        while (r != PROBE_IO_FAILED && (left = ms_left(until)) > 0) {
            /* A port that never stops talking: keep the newest half */
            if (have > half) {
                memmove(rx, rx + have - half, (size_t) half);
                have = half;
            }

            if ((r = io->recv(io->aux, rx + have, half, left)) < 0)
                break;

            have += r;

            /* A late DIAG reply still counts while AT is being asked */
            if (kind == PROBE_DIAG_AT && reply_is_diag(rx, (size_t) have))
                return "diag";
            if (step >= AT_FIRST && reply_is_at(rx, (size_t) have))
                return "at";
        }

        if (r == PROBE_IO_FAILED) {
            *failed = 1;
            return NULL;
        }
    }

    return NULL;
}

/* The longest probe_dialog, and the line state request before it, can take */
static int probe_worst_ms(const struct libusb_interface_descriptor *id, int kind) {
    usbserial_port_t port;

    memset(&port, 0, sizeof(port));
    port_endpoints(&port, id);

    return (kind == PROBE_DIAG_AT ? 2 * USBSERIAL_PROBE_DIAG_MS : 0) +
        2 * USBSERIAL_PROBE_AT_MS + (port.acm ? USBSERIAL_PROBE_LINE_MS : 0);
}

/* One attached device; its address changes when it enumerates again */
typedef struct {
    uint8_t bus;
    uint8_t addr;
    uint16_t vid;
    uint16_t pid;
} probe_key_t;

static probe_key_t device_key(libusb_device *d, const struct libusb_device_descriptor *dd) {
    probe_key_t k = { libusb_get_bus_number(d), libusb_get_device_address(d),
        dd->idVendor, dd->idProduct };

    return k;
}

/* What the probes in this process have found, a silent interface with a NULL role;
 * the oldest entry makes room when it's full */
static struct {
    probe_key_t key;
    uint8_t ifnum;
    const char *role;
} probed[128];
static size_t probed_n;
static pthread_mutex_t probed_lock = PTHREAD_MUTEX_INITIALIZER;

#define PROBED_MAX  (sizeof(probed) / sizeof(probed[0]))

static int probed_get(const probe_key_t *k, uint8_t ifnum, const char **role) {
    size_t i;
    int found = 0;

    pthread_mutex_lock(&probed_lock);
    for (i = 0; i < probed_n && i < PROBED_MAX && !found; i++) {
        if (probed[i].key.bus == k->bus && probed[i].key.addr == k->addr &&
                probed[i].key.vid == k->vid && probed[i].key.pid == k->pid &&
                probed[i].ifnum == ifnum) {
            *role = probed[i].role;
            found = 1;
        }
    }
    pthread_mutex_unlock(&probed_lock);

    return found;
}

static void probed_put(const probe_key_t *k, uint8_t ifnum, const char *role) {
    size_t i;

    pthread_mutex_lock(&probed_lock);
    i = probed_n++ % PROBED_MAX;
    probed[i].key = *k;
    probed[i].ifnum = ifnum;
    probed[i].role = role;
    pthread_mutex_unlock(&probed_lock);
}

typedef enum {
    SETTLE_NONE = 0,    /* the table or the descriptors settle it, role or not */
    SETTLE_DONE,        /* probed, now or earlier; a NULL role is a silent one */
    SETTLE_OPEN,        /* not to be asked, or the transfers failed */
    SETTLE_LATE,        /* to be asked, but there was no time left for it */
    SETTLE_BUSY,        /* another program has it */
    SETTLE_DRIVER,      /* a host driver has it */
} settle_t;

typedef struct {
    const char *role;
    settle_t state;
    int kind;           /* what a probe asks, PROBE_NONE for no probe */
} settled_t;

/* libusb's own limit on a configuration */
#define USBSERIAL_MAX_IFACES 32

/* Probe one interface; any settle_t but SETTLE_NONE, with *role set for SETTLE_DONE */
typedef settle_t (*probe_try_t)(void *aux, const struct libusb_interface_descriptor *id,
        int kind, const char **role);

/* A device whose interfaces are to be settled */
typedef struct {
    probe_key_t key;
    struct libusb_config_descriptor *cd;
    const usbserial_model_t *model;
    uint32_t ifmask;    /* only these interfaces, when it isn't 0 */
    probe_try_t ask;    /* NULL to write nothing, and add only what is known */
    void *aux;
    int used_ms;        /* what its probes have taken so far */
    int drivers_known;  /* driver[] is filled in, and the device wasn't opened */
    int driver[USBSERIAL_MAX_IFACES];   /* as iface_driver */
    settled_t st[USBSERIAL_MAX_IFACES];
} settle_dev_t;

/* Go over a device's interfaces once, the busy ones alone on a retry.  Returns how
 * many it found busy. */
static int settle_pass(settle_dev_t *d, uint64_t until, int retry) {
    int f, worst, busy = 0;
    int qmi_if = qmi_ifnum(d->model, d->cd);

    for (f = 0; f < d->cd->bNumInterfaces && f < USBSERIAL_MAX_IFACES; f++) {
        const struct libusb_interface_descriptor *id;
        settled_t *st = &d->st[f];
        uint64_t t0;

        if (d->cd->interface[f].num_altsetting < 1)
            continue;

        id = &d->cd->interface[f].altsetting[0];

        if (!retry) {
            if (d->ifmask != 0 && (id->bInterfaceNumber >= 32 ||
                        !(d->ifmask & (1u << id->bInterfaceNumber))))
                continue;

            st->role = port_role(d->model, id, qmi_if);
            st->kind = probe_kind(d->cd, d->model, id);
            if (st->kind != PROBE_NONE)
                st->state = SETTLE_OPEN;
        } else if (st->state != SETTLE_BUSY) {
            continue;
        }

        if (st->kind == PROBE_NONE)
            continue;

        if (probed_get(&d->key, id->bInterfaceNumber, &st->role)) {
            st->state = SETTLE_DONE;
            continue;
        }

        if (d->ask == NULL)
            continue;

        worst = probe_worst_ms(id, st->kind);
        if (ms_left(until) < worst || USBSERIAL_PROBE_DEV_MS - d->used_ms < worst) {
            if (!retry)
                st->state = SETTLE_LATE;
            continue;
        }

        t0 = mono_ms();
        st->state = d->ask(d->aux, id, st->kind, &st->role);
        d->used_ms += (int) (mono_ms() - t0);

        if (st->state == SETTLE_DONE)
            probed_put(&d->key, id->bInterfaceNumber, st->role);
        else if (st->state == SETTLE_BUSY)
            busy++;
    }

    return busy;
}

/* Fill in the role of each of the devices' interfaces, probing where the table and the
 * descriptors say nothing.  All of it is over by until.
 *
 * Another capture helper may be probing the same modem, so the busy interfaces are tried
 * again for wait_ms in all, once every device has been asked: a program that keeps a
 * port must not use up the time of the devices after it.  A busy interface isn't
 * remembered as having no role: it may be the DIAG port the next enumeration is for. */
static void settle_roles(settle_dev_t *devs, size_t n, uint64_t until, int wait_ms) {
    uint64_t wait_until;
    size_t i;
    int busy = 0;

    for (i = 0; i < n; i++)
        busy += settle_pass(&devs[i], until, 0);

    /* One with no time left for another try isn't counted as busy, so until ends it too */
    wait_until = mono_ms() + (uint64_t) wait_ms;
    while (busy > 0 && ms_left(wait_until) > 0) {
        usleep(50 * 1000);
        for (busy = 0, i = 0; i < n; i++)
            busy += settle_pass(&devs[i], until, 1);
    }
}

/* Settle the one device that is being opened.  Its silent interfaces can use up its
 * time before the last ones are asked, and the open has no next enumeration to leave
 * those for.  Silence is kept, so another round gets to them; it ends when a round
 * leaves as many as the one before. */
static void settle_open(settle_dev_t *d, int wait_ms) {
    int f, late = USBSERIAL_MAX_IFACES + 1, before;

    do {
        before = late;
        d->used_ms = 0;
        settle_roles(d, 1, mono_ms() + USBSERIAL_PROBE_DEV_MS, wait_ms);
        for (late = 0, f = 0; f < USBSERIAL_MAX_IFACES; f++)
            late += d->st[f].state == SETTLE_LATE;
    } while (late > 0 && late < before);
}

/* How many of a device's interfaces have a role, counted with the same rule the
 * scan and the open use (port_role), so a QMI control channel counts. A
 * vendor entry's device with none (a Dell keyboard, a Qualcomm part in a mode with
 * no serial or control function) isn't a modem this can serve, so it isn't listed */
static int config_roles(const struct libusb_config_descriptor *cd,
        const usbserial_model_t *model) {
    int f, n = 0;
    int qmi_if = qmi_ifnum(model, cd);

    for (f = 0; f < cd->bNumInterfaces; f++) {
        if (cd->interface[f].num_altsetting >= 1 &&
                port_role(model, &cd->interface[f].altsetting[0], qmi_if) != NULL)
            n++;
    }

    return n;
}

/* How many of a device's interfaces only a probe can tell */
static int config_probes(const struct libusb_config_descriptor *cd,
        const usbserial_model_t *model) {
    int f, n = 0;

    for (f = 0; f < cd->bNumInterfaces; f++) {
        if (cd->interface[f].num_altsetting >= 1 &&
                probe_kind(cd, model, &cd->interface[f].altsetting[0]) != PROBE_NONE)
            n++;
    }

    return n;
}

/* As config_roles; *probes is config_probes */
static int device_roles(libusb_device *d, const usbserial_model_t *model, int *probes) {
    struct libusb_config_descriptor *cd = NULL;
    int n;

    *probes = 0;

    if (model->roles != NULL)
        return 1;

    if (libusb_get_active_config_descriptor(d, &cd) != 0)
        return 0;

    n = config_roles(cd, model);
    *probes = config_probes(cd, model);
    libusb_free_config_descriptor(cd);
    return n;
}

int usbserial_list(FILE *out) {
    libusb_context *ctx = NULL;
    libusb_device **list = NULL;
    ssize_t n, i;
    int found = 0;

    if (libusb_init(&ctx) != 0)
        return -1;

    n = libusb_get_device_list(ctx, &list);

    for (i = 0; i < n; i++) {
        struct libusb_device_descriptor dd;
        const usbserial_model_t *model;
        int roles, probes;

        if (libusb_get_device_descriptor(list[i], &dd) != 0)
            continue;

        if ((model = usbserial_find_model(dd.idVendor, dd.idProduct)) == NULL)
            continue;

        if ((roles = device_roles(list[i], model, &probes)) == 0 && probes == 0)
            continue;

        fprintf(out, "%04x:%04x bus %u addr %u  %s%s\n", dd.idVendor, dd.idProduct,
                libusb_get_bus_number(list[i]), libusb_get_device_address(list[i]),
                model->name, roles == 0 ? " (ports not known until probed)" : "");
        found++;
    }

    if (n >= 0)
        libusb_free_device_list(list, 1);
    libusb_exit(ctx);

    return found;
}

/* Whether a host driver has an interface; macOS can't say, and there a claim
 * simply fails when one does */
static int iface_driver(libusb_device_handle *h, uint8_t ifnum) {
    int r;

    if (h == NULL)
        return -1;

    r = libusb_kernel_driver_active(h, ifnum);

#ifdef __APPLE__
    /* macOS also reports an interface another program has claimed as driver
     * active, and these interfaces have no host driver there; the claim tells */
    if (r == 1 || r == LIBUSB_ERROR_NOT_SUPPORTED)
        return 0;
#endif
    if (r == 0 || r == 1)
        return r;
    return -1;
}

#ifdef __linux__
/* iface_driver for each interface of the device `name` under `sysfs`, without opening it:
 * opening wakes a suspended device.  As when it can't be opened, -1 for an interface with
 * no driver when `node` isn't ours to open.  0 when sysfs doesn't have an interface, and
 * nothing is known. */
static int sysfs_drivers(const char *sysfs, const char *name, const char *node,
        const struct libusb_config_descriptor *cd, int *driver) {
    int f, usable = faccessat(AT_FDCWD, node, R_OK | W_OK, AT_EACCESS) == 0;

    for (f = 0; f < cd->bNumInterfaces && f < USBSERIAL_MAX_IFACES; f++) {
        char path[256], link[256];
        const char *drv;
        ssize_t n;
        int len;

        if (cd->interface[f].num_altsetting < 1)
            continue;

        len = snprintf(path, sizeof(path), "%s/%s:%u.%u", sysfs, name,
                cd->bConfigurationValue, cd->interface[f].altsetting[0].bInterfaceNumber);
        if (len < 0 || (size_t) len >= sizeof(path) - sizeof("/driver") ||
                access(path, F_OK) != 0)
            return 0;

        strcpy(path + len, "/driver");
        if ((n = readlink(path, link, sizeof(link) - 1)) < 0) {
            if (errno != ENOENT)
                return 0;
            driver[f] = usable ? 0 : -1;
            continue;
        }

        /* usbfs is a program that has claimed it, not a driver */
        link[n] = '\0';
        drv = strrchr(link, '/');
        driver[f] = strcmp(drv != NULL ? drv + 1 : link, "usbfs") != 0 ? 1 : usable ? 0 : -1;
    }

    return 1;
}

/* A device's name in sysfs: its bus and the ports it is behind */
static int sysfs_name(uint8_t bus, const uint8_t *ports, int n, char *name, size_t size) {
    size_t len;
    int i;

    if (n < 1)
        return 0;

    len = (size_t) snprintf(name, size, "%u", bus);
    for (i = 0; i < n && len < size; i++)
        len += (size_t) snprintf(name + len, size - len, "%c%u", i == 0 ? '-' : '.', ports[i]);

    return len < size;
}
#endif

/* Whether the drivers of a device's interfaces were found without opening it */
static int find_drivers(settle_dev_t *d, libusb_device *dev) {
#ifdef __linux__
    uint8_t ports[8];
    char name[64], node[64];

    if (!sysfs_name(d->key.bus, ports, libusb_get_port_numbers(dev, ports, sizeof(ports)),
                name, sizeof(name)))
        return 0;

    snprintf(node, sizeof(node), "/dev/bus/usb/%03u/%03u", d->key.bus, d->key.addr);
    return sysfs_drivers("/sys/bus/usb/devices", name, node, d->cd, d->driver);
#else
    (void) d;
    (void) dev;
    return 0;
#endif
}

/* The modem at the other end of a probe */
typedef struct {
    libusb_device_handle *h;
    uint8_t ep_in;
    uint8_t ep_out;
} probe_usb_t;

static int probe_usb_xfer(libusb_device_handle *h, uint8_t ep, uint8_t *data, int len,
        int ms) {
    int done = 0;
    int r = libusb_bulk_transfer(h, ep, data, len, &done, (unsigned int) ms);

    if (r == 0 || (r == LIBUSB_ERROR_TIMEOUT && done > 0))
        return done;

    /* Leave a stalled endpoint usable */
    if (r == LIBUSB_ERROR_PIPE)
        libusb_clear_halt(h, ep);

    if (r == LIBUSB_ERROR_TIMEOUT || r == LIBUSB_ERROR_PIPE)
        return PROBE_IO_QUIET;

    return PROBE_IO_FAILED;
}

static int probe_usb_send(void *aux, const uint8_t *data, int len, int ms) {
    probe_usb_t *u = (probe_usb_t *) aux;
    uint8_t buf[8];

    memcpy(buf, data, (size_t) len);
    return probe_usb_xfer(u->h, u->ep_out, buf, len, ms);
}

static int probe_usb_recv(void *aux, uint8_t *data, int size, int ms) {
    probe_usb_t *u = (probe_usb_t *) aux;

    return probe_usb_xfer(u->h, u->ep_in, data, size, ms);
}

/* settle_roles' probe of a real interface: claim it alone, ask, and let it go.
 * aux is the open device, NULL when it couldn't be opened. */
static settle_t probe_usb_iface(void *aux, const struct libusb_interface_descriptor *id,
        int kind, const char **role) {
    libusb_device_handle *h = (libusb_device_handle *) aux;
    usbserial_port_t port;
    probe_usb_t u;
    probe_io_t io = { probe_usb_send, probe_usb_recv, &u };
    int r, failed;

    memset(&port, 0, sizeof(port));

    if (h == NULL || port_endpoints(&port, id) < 0)
        return SETTLE_OPEN;

    if (iface_driver(h, id->bInterfaceNumber) == 1)
        return SETTLE_DRIVER;

    if ((r = libusb_claim_interface(h, id->bInterfaceNumber)) != 0) {
        if (r == LIBUSB_ERROR_BUSY)
            return SETTLE_BUSY;
#ifdef __APPLE__
        /* As in usbserial_open_ports */
        if (r == LIBUSB_ERROR_ACCESS)
            return SETTLE_BUSY;
#endif
        return SETTLE_OPEN;
    }

    if (port.acm)
        set_line_state(h, id->bInterfaceNumber, USBSERIAL_PROBE_LINE_MS);

    u.h = h;
    u.ep_in = port.ep_in;
    u.ep_out = port.ep_out;
    *role = probe_dialog(&io, kind, &failed);

    libusb_release_interface(h, id->bInterfaceNumber);

    return failed ? SETTLE_OPEN : SETTLE_DONE;
}

/* Pass a settled device's interfaces to an enumeration's callback; returns how many */
static int enum_device(const settle_dev_t *d, usbserial_enum_cb_t cb, void *aux) {
    int f, found = 0;

    for (f = 0; f < d->cd->bNumInterfaces && f < USBSERIAL_MAX_IFACES; f++) {
        const settled_t *st = &d->st[f];
        const struct libusb_interface_descriptor *id;
        usbserial_portinfo_t info;

        if (st->role == NULL && (st->state == SETTLE_NONE || st->state == SETTLE_DONE))
            continue;

        id = &d->cd->interface[f].altsetting[0];

        memset(&info, 0, sizeof(info));
        info.vid = d->key.vid;
        info.pid = d->key.pid;
        info.bus = d->key.bus;
        info.addr = d->key.addr;
        info.model = d->model->name;
        info.ifnum = id->bInterfaceNumber;
        info.role = st->role;
        info.cls = id->bInterfaceClass;
        info.sub = id->bInterfaceSubClass;
        info.prot = id->bInterfaceProtocol;
        info.driver = d->drivers_known ? d->driver[f] :
            iface_driver((libusb_device_handle *) d->aux, id->bInterfaceNumber);
        info.busy = st->state == SETTLE_BUSY;
        /* A host driver's interface won't be probed next time either */
        info.late = st->state == SETTLE_LATE && info.driver != 1;
        info.maybe_diag = st->role == NULL && st->kind == PROBE_DIAG_AT;

        if (cb != NULL)
            cb(&info, aux);
        found++;
    }

    return found;
}

int usbserial_enum(usbserial_probe_cb_t probe, usbserial_enum_cb_t cb, void *aux) {
    libusb_context *ctx = NULL;
    libusb_device **list = NULL;
    settle_dev_t *devs = NULL;
    size_t ndevs = 0, k;
    ssize_t n, i;
    int found = 0;
    uint64_t until = mono_ms() + USBSERIAL_PROBE_ENUM_MS;

    if (libusb_init(&ctx) != 0)
        return -1;

    if ((n = libusb_get_device_list(ctx, &list)) < 0) {
        libusb_exit(ctx);
        return -1;
    }

    if ((devs = (settle_dev_t *) calloc((size_t) n + 1, sizeof(*devs))) == NULL) {
        libusb_free_device_list(list, 1);
        libusb_exit(ctx);
        return -1;
    }

    for (i = 0; i < n; i++) {
        struct libusb_device_descriptor dd;
        settle_dev_t *d = &devs[ndevs];
        libusb_device_handle *h = NULL;

        if (libusb_get_device_descriptor(list[i], &dd) != 0)
            continue;

        if ((d->model = usbserial_find_model(dd.idVendor, dd.idProduct)) == NULL)
            continue;

        if (libusb_get_active_config_descriptor(list[i], &d->cd) != 0)
            continue;

        d->key = device_key(list[i], &dd);
        d->ask = probe != NULL && probe(d->key.bus, d->key.addr, aux) ?
            probe_usb_iface : NULL;

        /* Opened to probe it, or when only that tells which interfaces have a host
         * driver; the other modems are left alone */
        d->drivers_known = d->ask == NULL && find_drivers(d, list[i]);
        if (!d->drivers_known && libusb_open(list[i], &h) != 0)
            h = NULL;
        d->aux = h;
        ndevs++;
    }

    settle_roles(devs, ndevs, until, USBSERIAL_PROBE_BUSY_MS);

    for (k = 0; k < ndevs; k++) {
        found += enum_device(&devs[k], cb, aux);

        if (devs[k].aux != NULL)
            libusb_close((libusb_device_handle *) devs[k].aux);
        libusb_free_config_descriptor(devs[k].cd);
    }

    free(devs);
    libusb_free_device_list(list, 1);
    libusb_exit(ctx);

    return found;
}

/* Find the bulk pair, and the interrupt endpoint if there is one */
static int port_endpoints(usbserial_port_t *port,
        const struct libusb_interface_descriptor *id) {
    int e;

    for (e = 0; e < id->bNumEndpoints; e++) {
        const struct libusb_endpoint_descriptor *ed = &id->endpoint[e];
        int type = ed->bmAttributes & LIBUSB_TRANSFER_TYPE_MASK;
        int in = (ed->bEndpointAddress & LIBUSB_ENDPOINT_DIR_MASK) == LIBUSB_ENDPOINT_IN;

        if (type == LIBUSB_TRANSFER_TYPE_BULK && in && port->ep_in == 0) {
            port->ep_in = ed->bEndpointAddress;
        } else if (type == LIBUSB_TRANSFER_TYPE_BULK && !in && port->ep_out == 0) {
            port->ep_out = ed->bEndpointAddress;
            port->out_maxpkt = ed->wMaxPacketSize & 0x7ff;
        } else if (type == LIBUSB_TRANSFER_TYPE_INTERRUPT && in && port->ep_intr == 0) {
            port->ep_intr = ed->bEndpointAddress;
            port->intr_maxpkt = ed->wMaxPacketSize & 0x7ff;
        }
    }

    if (port->ep_in == 0 || port->ep_out == 0 || port->out_maxpkt == 0)
        return -1;

    /* CDC class-specific descriptors (type 0x24) mark a port that understands the
     * line state request */
    {
        const unsigned char *x = id->extra;
        int left = id->extra_length;

        while (left >= 2 && x[0] >= 2 && x[0] <= left) {
            if (x[1] == 0x24)
                port->acm = 1;
            left -= x[0];
            x += x[0];
        }
    }

    return 0;
}

/* Raise DTR / RTS as a host serial driver does on open; some firmware won't answer
 * on the AT ports until it sees DTR */
static int set_line_state(libusb_device_handle *h, uint8_t ifnum, unsigned int ms) {
    return libusb_control_transfer(h,
            LIBUSB_REQUEST_TYPE_CLASS | LIBUSB_RECIPIENT_INTERFACE | LIBUSB_ENDPOINT_OUT,
            CDC_SET_CONTROL_LINE_STATE, usbserial_open_line_state(0), ifnum, NULL, 0, ms);
}

static int errno_of(int r) {
    switch (r) {
        case LIBUSB_ERROR_ACCESS:
            return EACCES;
        case LIBUSB_ERROR_NO_DEVICE:
        case LIBUSB_ERROR_NOT_FOUND:
            return ENODEV;
        case LIBUSB_ERROR_BUSY:
            return EBUSY;
        case LIBUSB_ERROR_NO_MEM:
            return ENOMEM;
        default:
            return EIO;
    }
}

static void free_dev(usbserial_dev_t *dev) {
    size_t i;
    int x;

    for (i = 0; i < dev->num_ports; i++) {
        usbserial_port_t *port = &dev->ports[i];

        for (x = 0; x < USBSERIAL_RX_XFERS; x++) {
            if (port->rx[x] != NULL) {
                free(port->rx[x]->buffer);
                libusb_free_transfer(port->rx[x]);
            }
        }

        if (port->intr != NULL) {
            free(port->intr->buffer);
            libusb_free_transfer(port->intr);
        }

        if (port->tx != NULL) {
            free(port->tx->buffer);
            libusb_free_transfer(port->tx);
        }

        if (port->fetch != NULL) {
            free(port->fetch->buffer);
            libusb_free_transfer(port->fetch);
        }

        free(port->txq);

        if (port->claimed)
            libusb_release_interface(dev->handle, port->ifnum);
    }

    if (dev->handle != NULL)
        libusb_close(dev->handle);
    if (dev->ctx != NULL)
        libusb_exit(dev->ctx);

    pthread_mutex_destroy(&dev->lock);
    free(dev);
}

static struct libusb_transfer *alloc_transfer(size_t len) {
    struct libusb_transfer *t = libusb_alloc_transfer(0);

    if (t == NULL)
        return NULL;

    if ((t->buffer = (unsigned char *) malloc(len)) == NULL) {
        libusb_free_transfer(t);
        return NULL;
    }

    t->length = (int) len;
    return t;
}

usbserial_dev_t *usbserial_open(uint16_t vid, uint16_t pid, int bus, int addr,
        char *err, size_t errlen) {
    return usbserial_open_ports(vid, pid, bus, addr, 0, USBSERIAL_DETACH, err, errlen);
}

usbserial_dev_t *usbserial_open_ports(uint16_t vid, uint16_t pid, int bus, int addr,
        uint32_t ifmask, int flags, char *err, size_t errlen) {
    usbserial_dev_t *dev;
    libusb_device **list = NULL;
    libusb_device *match = NULL;
    struct libusb_config_descriptor *cd = NULL;
    settle_dev_t sd;
    ssize_t n, i;
    int r, f, x, busy = 0, driver = 0;

    if ((dev = (usbserial_dev_t *) calloc(1, sizeof(*dev))) == NULL) {
        snprintf(err, errlen, "out of memory");
        errno = ENOMEM;
        return NULL;
    }

    pthread_mutex_init(&dev->lock, NULL);
    memset(&sd, 0, sizeof(sd));

    if ((r = libusb_init(&dev->ctx)) != 0) {
        snprintf(err, errlen, "libusb init failed: %s", libusb_strerror(r));
        dev->ctx = NULL;
        free_dev(dev);
        errno = EIO;
        return NULL;
    }

    if ((n = libusb_get_device_list(dev->ctx, &list)) < 0) {
        snprintf(err, errlen, "could not list USB devices: %s", libusb_strerror((int) n));
        free_dev(dev);
        errno = EIO;
        return NULL;
    }

    /* Twice over the list: a device with a port already known is taken ahead of one
     * that would have to be probed to tell */
    for (i = 0; i < 2 * n && match == NULL; i++) {
        libusb_device *d = list[i % n];
        struct libusb_device_descriptor dd;
        const usbserial_model_t *model;
        int probes;

        if (libusb_get_device_descriptor(d, &dd) != 0)
            continue;

        if (vid != 0 && (dd.idVendor != vid || dd.idProduct != pid))
            continue;

        if (bus >= 0 && libusb_get_bus_number(d) != bus)
            continue;

        if (addr >= 0 && libusb_get_device_address(d) != addr)
            continue;

        if ((model = usbserial_find_model(dd.idVendor, dd.idProduct)) == NULL)
            continue;

        if (device_roles(d, model, &probes) == 0 && (i < n || probes == 0))
            continue;

        dev->model = model;
        match = d;
        sd.key = device_key(match, &dd);
    }

    if (match == NULL) {
        snprintf(err, errlen, "no supported USB serial device found");
        libusb_free_device_list(list, 1);
        free_dev(dev);
        errno = ENODEV;
        return NULL;
    }

    r = libusb_open(match, &dev->handle);

    if (r == 0)
        r = libusb_get_active_config_descriptor(match, &cd);

    libusb_free_device_list(list, 1);

    if (r != 0) {
        snprintf(err, errlen, "could not open %s: %s", dev->model->name, libusb_strerror(r));
        free_dev(dev);
        errno = errno_of(r);
        return NULL;
    }

    /* Before the drivers are set to detach, since an interface with one isn't probed.
     * A caller naming its interfaces has its own retry for a busy one. */
    sd.cd = cd;
    sd.model = dev->model;
    sd.ifmask = ifmask;
    sd.ask = probe_usb_iface;
    sd.aux = dev->handle;
    settle_open(&sd, ifmask != 0 ? 0 : USBSERIAL_PROBE_BUSY_MS);

    /* On Linux the option driver owns these interfaces; take them back from it while
     * we hold them */
    if (flags & USBSERIAL_DETACH)
        libusb_set_auto_detach_kernel_driver(dev->handle, 1);

    for (f = 0; f < cd->bNumInterfaces && f < USBSERIAL_MAX_IFACES &&
            dev->num_ports < USBSERIAL_MAX_PORTS; f++) {
        const struct libusb_interface_descriptor *id;
        usbserial_port_t *port;

        if (sd.st[f].state == SETTLE_BUSY)
            busy = 1;
        if (sd.st[f].state == SETTLE_DRIVER)
            driver = 1;

        if (sd.st[f].role == NULL)
            continue;

        id = &cd->interface[f].altsetting[0];

        /* The QMI interface only when asked for by number: opening every port
         * means every serial port */
        if (ifmask == 0 && strcmp(sd.st[f].role, "qmi") == 0)
            continue;

        port = &dev->ports[dev->num_ports];
        memset(port, 0, sizeof(*port));
        port->dev = dev;
        port->ifnum = id->bInterfaceNumber;
        port->role = sd.st[f].role;
        port->one_frame = strcmp(port->role, "diag") == 0;
        port->qmi = strcmp(port->role, "qmi") == 0;

        if (port_endpoints(port, id) < 0)
            continue;

        /* Replies are announced on the interrupt endpoint */
        if (port->qmi && (port->ep_intr == 0 || port->intr_maxpkt == 0))
            continue;

        dev->num_ports++;
    }

    libusb_free_config_descriptor(cd);

    if (dev->num_ports == 0) {
        snprintf(err, errlen, busy ? "%s has serial interfaces in use by another program" :
                driver ? "%s has serial interfaces with a host driver, which only a "
                "probe without it can tell apart" :
                "%s has none of its expected serial interfaces", dev->model->name);
        free_dev(dev);
        errno = busy ? EAGAIN : driver ? ENOTSUP : ENODEV;
        return NULL;
    }

    for (i = 0; i < (ssize_t) dev->num_ports; i++) {
        usbserial_port_t *port = &dev->ports[i];

        if (!(flags & USBSERIAL_DETACH) && iface_driver(dev->handle, port->ifnum) == 1) {
            snprintf(err, errlen, "interface %u (%s) of %s has a host driver",
                    port->ifnum, port->role, dev->model->name);
            free_dev(dev);
            errno = EBUSY;
            return NULL;
        }

        if ((r = libusb_claim_interface(dev->handle, port->ifnum)) != 0) {
            snprintf(err, errlen, "could not claim interface %u (%s) of %s: %s%s",
                    port->ifnum, port->role, dev->model->name, libusb_strerror(r),
                    r == LIBUSB_ERROR_ACCESS || r == LIBUSB_ERROR_BUSY ?
                    "; is another program using the device?" : "");
            free_dev(dev);
            errno = r == LIBUSB_ERROR_BUSY ? EAGAIN : errno_of(r);
#ifdef __APPLE__
            /* macOS refuses an interface another program holds as ACCESS */
            if (r == LIBUSB_ERROR_ACCESS)
                errno = EAGAIN;
#endif
            return NULL;
        }

        port->claimed = 1;

        if (port->qmi) {
            /* Control transfers, each with its setup packet ahead of the data */
            x = USBSERIAL_RX_XFERS;
            port->tx = alloc_transfer(LIBUSB_CONTROL_SETUP_SIZE + USBSERIAL_QMI_TX_MAX);
            port->fetch = alloc_transfer(LIBUSB_CONTROL_SETUP_SIZE + USBSERIAL_QMI_RX_MAX);
        } else {
            for (x = 0; x < USBSERIAL_RX_XFERS; x++) {
                if ((port->rx[x] = alloc_transfer(USBSERIAL_RX_XFER_SIZE)) == NULL)
                    break;
            }

            port->tx = alloc_transfer(USBSERIAL_TX_XFER_SIZE);
        }

        port->txq = (uint8_t *) malloc(USBSERIAL_TXQ_SIZE);

        if (port->ep_intr != 0 && port->intr_maxpkt != 0)
            port->intr = alloc_transfer(port->intr_maxpkt);

        if (x < USBSERIAL_RX_XFERS || port->tx == NULL || port->txq == NULL ||
                (port->qmi && port->fetch == NULL) ||
                (port->ep_intr != 0 && port->intr_maxpkt != 0 && port->intr == NULL)) {
            snprintf(err, errlen, "out of memory");
            free_dev(dev);
            errno = ENOMEM;
            return NULL;
        }
    }

    return dev;
}

/* Lock held; the event thread reports it once the transfers are back */
static void fail_locked(usbserial_dev_t *dev, const char *reason, int unknown) {
    if (dev->failed)
        return;

    dev->failed = 1;
    dev->fail_unknown = unknown;
    snprintf(dev->fail_reason, sizeof(dev->fail_reason), "%s", reason);
}

/* Lock held */
static int submit_locked(usbserial_dev_t *dev, struct libusb_transfer *t) {
    int r;

    if (dev->stopping || dev->failed)
        return -1;

    if ((r = libusb_submit_transfer(t)) != 0) {
        if (r == LIBUSB_ERROR_NO_DEVICE)
            fail_locked(dev, "device was removed", 0);
        else
            fail_locked(dev, libusb_strerror(r), 1);
        return -1;
    }

    dev->inflight++;
    return 0;
}

/* How many of the len queued bytes starting at head (in a ring of qsize) the next
 * DIAG transfer carries: up to and including the first frame's closing flag.
 *
 * A leading flag goes out alone.  It is the resync a DIAG client writes on open,
 * and the frame queued behind it must not ride in the same transfer: SDX6x
 * userspace diag-router firmware stops decoding a write at an empty frame, so
 * one that begins with a lone 0x7e loses the frame after it.  The host tty
 * drivers already send the flag in its own write.  A modem that wants the flush
 * still gets it, one transfer earlier.  A modem that drops it loses an empty frame. */
static size_t diag_xfer_len(const uint8_t *q, size_t qsize, size_t head, size_t len) {
    size_t i;

    if (len == 0 || q[head] == 0x7e)
        return len == 0 ? 0 : 1;

    for (i = 1; i < len; i++) {
        if (q[(head + i) % qsize] == 0x7e)
            return i + 1;
    }

    return len;
}

/* Lock held; drop n bytes from the front of the send queue */
static void txq_consume_locked(usbserial_port_t *port, size_t n) {
    if (n > port->txq_len)
        n = port->txq_len;

    port->txq_head = (port->txq_head + n) % USBSERIAL_TXQ_SIZE;
    port->txq_len -= n;
}

/* Lock held; QMI sends the next whole frame at the front of the queue as one
 * SEND_ENCAPSULATED_COMMAND.  Bytes that aren't a frame are dropped, and a
 * partial frame waits for the rest. */
static void qmi_tx_next_locked(usbserial_port_t *port) {
    uint8_t *data = port->tx->buffer + LIBUSB_CONTROL_SETUP_SIZE;

    while (!port->tx_busy && port->txq_len > 0) {
        size_t len = port->txq_len, first, n = 0;

        if (len > USBSERIAL_QMI_TX_MAX)
            len = USBSERIAL_QMI_TX_MAX;

        first = USBSERIAL_TXQ_SIZE - port->txq_head;
        if (first > len)
            first = len;

        memcpy(data, port->txq + port->txq_head, first);
        memcpy(data + first, port->txq, len - first);

        switch (usbserial_qmux_tx_next(data, len, USBSERIAL_QMI_TX_MAX, &n)) {
            case USBSERIAL_QMUX_WAIT:
                return;
            case USBSERIAL_QMUX_DROP:
                txq_consume_locked(port, n);
                continue;
            case USBSERIAL_QMUX_SEND:
                libusb_fill_control_setup(port->tx->buffer,
                        LIBUSB_REQUEST_TYPE_CLASS | LIBUSB_RECIPIENT_INTERFACE |
                        LIBUSB_ENDPOINT_OUT,
                        USBSERIAL_CDC_SEND_ENCAPSULATED, 0, port->ifnum, (uint16_t) n);
                port->tx->length = (int) (LIBUSB_CONTROL_SETUP_SIZE + n);
                port->tx_zlp = 0;

                if (submit_locked(port->dev, port->tx) == 0)
                    port->tx_busy = 1;
                return;
        }
    }
}

/* Lock held; start the next send if there's queued data and nothing in flight */
static void tx_next_locked(usbserial_port_t *port) {
    size_t len, first;

    if (port->qmi) {
        qmi_tx_next_locked(port);
        return;
    }

    if (port->tx_busy || port->txq_len == 0)
        return;

    len = port->txq_len;
    if (len > USBSERIAL_TX_XFER_SIZE)
        len = USBSERIAL_TX_XFER_SIZE;

    /* One DIAG frame per transfer, and a leading flag on its own */
    if (port->one_frame)
        len = diag_xfer_len(port->txq, USBSERIAL_TXQ_SIZE, port->txq_head, len);

    first = USBSERIAL_TXQ_SIZE - port->txq_head;
    if (first > len)
        first = len;

    memcpy(port->tx->buffer, port->txq + port->txq_head, first);
    memcpy(port->tx->buffer + first, port->txq, len - first);

    port->tx->length = (int) len;
    port->tx_zlp = 0;

    if (submit_locked(port->dev, port->tx) == 0)
        port->tx_busy = 1;
}

static int transfer_status_ok(usbserial_dev_t *dev, struct libusb_transfer *t) {
    switch (t->status) {
        case LIBUSB_TRANSFER_COMPLETED:
        case LIBUSB_TRANSFER_TIMED_OUT:
            return 1;
        case LIBUSB_TRANSFER_CANCELLED:
            return 0;
        case LIBUSB_TRANSFER_NO_DEVICE:
            fail_locked(dev, "device was removed", 0);
            return 0;
        case LIBUSB_TRANSFER_STALL:
            fail_locked(dev, "endpoint stalled", 1);
            return 0;
        default:
            fail_locked(dev, "transfer failed", 1);
            return 0;
    }
}

static void LIBUSB_CALL rx_complete(struct libusb_transfer *t) {
    usbserial_port_t *port = (usbserial_port_t *) t->user_data;
    usbserial_dev_t *dev = port->dev;
    int ok;

    pthread_mutex_lock(&dev->lock);
    dev->inflight--;
    ok = transfer_status_ok(dev, t) && !dev->stopping;
    pthread_mutex_unlock(&dev->lock);

    if (!ok)
        return;

    /* Deliver without the lock, so the callback can queue writes */
    if (t->actual_length > 0 && dev->rx_cb != NULL)
        dev->rx_cb(port, t->buffer, (size_t) t->actual_length, dev->aux);

    pthread_mutex_lock(&dev->lock);
    submit_locked(dev, t);
    pthread_mutex_unlock(&dev->lock);
}

static void LIBUSB_CALL qmi_fetch_complete(struct libusb_transfer *t);

/* Lock held; ask the modem for its next waiting QMI reply */
static void qmi_fetch_locked(usbserial_port_t *port) {
    libusb_fill_control_setup(port->fetch->buffer,
            LIBUSB_REQUEST_TYPE_CLASS | LIBUSB_RECIPIENT_INTERFACE | LIBUSB_ENDPOINT_IN,
            USBSERIAL_CDC_GET_ENCAPSULATED, 0, port->ifnum, USBSERIAL_QMI_RX_MAX);
    libusb_fill_control_transfer(port->fetch, port->dev->handle, port->fetch->buffer,
            qmi_fetch_complete, port, usbserial_qmi_fetch_timeout_ms(&port->fetch_state));

    if (submit_locked(port->dev, port->fetch) == 0)
        port->fetch_busy = 1;
}

/* A QMI reply, or the modem saying it has none left */
static void LIBUSB_CALL qmi_fetch_complete(struct libusb_transfer *t) {
    usbserial_port_t *port = (usbserial_port_t *) t->user_data;
    usbserial_dev_t *dev = port->dev;
    int got = 0, ok;

    pthread_mutex_lock(&dev->lock);
    dev->inflight--;
    port->fetch_busy = 0;

    /* Nothing pending is a stall of the request, not an error; the default
     * pipe takes the next request as usual.  A fetch that times out is taken
     * the same way rather than leaving the drain stuck. */
    if (t->status == LIBUSB_TRANSFER_STALL || t->status == LIBUSB_TRANSFER_TIMED_OUT) {
        ok = !dev->stopping && !dev->failed;
    } else {
        ok = transfer_status_ok(dev, t) && !dev->stopping;
        got = ok && t->actual_length > 0;
    }
    pthread_mutex_unlock(&dev->lock);

    if (!ok)
        return;

    /* Deliver without the lock, so the callback can queue writes; the buffer
     * isn't reused until the next fetch is submitted below */
    if (got && dev->rx_cb != NULL)
        dev->rx_cb(port, libusb_control_transfer_get_data(t), (size_t) t->actual_length,
                dev->aux);

    pthread_mutex_lock(&dev->lock);
    if (usbserial_qmi_fetch_done(&port->fetch_state, got))
        qmi_fetch_locked(port);
    pthread_mutex_unlock(&dev->lock);
}

/* CDC notifications.  On a serial port nothing here needs them, but the endpoint
 * is kept drained like a host driver would; on the QMI interface a
 * RESPONSE_AVAILABLE starts fetching replies. */
static void LIBUSB_CALL intr_complete(struct libusb_transfer *t) {
    usbserial_port_t *port = (usbserial_port_t *) t->user_data;
    usbserial_dev_t *dev = port->dev;

    pthread_mutex_lock(&dev->lock);
    dev->inflight--;
    if (transfer_status_ok(dev, t)) {
        if (port->qmi && t->status == LIBUSB_TRANSFER_COMPLETED &&
                usbserial_qmi_notify_kind(t->buffer, (size_t) t->actual_length,
                    port->ifnum) == USBSERIAL_QMI_NOTIFY_RESPONSE &&
                usbserial_qmi_fetch_notify(&port->fetch_state))
            qmi_fetch_locked(port);

        submit_locked(dev, t);
    }
    pthread_mutex_unlock(&dev->lock);
}

static void LIBUSB_CALL tx_complete(struct libusb_transfer *t) {
    usbserial_port_t *port = (usbserial_port_t *) t->user_data;
    usbserial_dev_t *dev = port->dev;
    size_t sent;

    pthread_mutex_lock(&dev->lock);
    dev->inflight--;
    port->tx_busy = 0;

    if (!transfer_status_ok(dev, t)) {
        pthread_mutex_unlock(&dev->lock);
        return;
    }

    /* The frame went as one request; a timed out one is given up on, as a
     * modem that lost it would never answer anyway */
    if (port->qmi) {
        txq_consume_locked(port, (size_t) t->length - LIBUSB_CONTROL_SETUP_SIZE);
        tx_next_locked(port);
        pthread_mutex_unlock(&dev->lock);
        return;
    }

    if (port->tx_zlp) {
        port->tx_zlp = 0;
        tx_next_locked(port);
        pthread_mutex_unlock(&dev->lock);
        return;
    }

    sent = t->actual_length > 0 ? (size_t) t->actual_length : 0;
    if (sent > port->txq_len)
        sent = port->txq_len;

    port->txq_head = (port->txq_head + sent) % USBSERIAL_TXQ_SIZE;
    port->txq_len -= sent;

    /* A send that fills its last packet exactly needs a zero length packet to end it */
    if (sent > 0 && sent == (size_t) t->length && sent % port->out_maxpkt == 0) {
        t->length = 0;
        port->tx_zlp = 1;
        if (submit_locked(dev, t) == 0)
            port->tx_busy = 1;
        pthread_mutex_unlock(&dev->lock);
        return;
    }

    tx_next_locked(port);
    pthread_mutex_unlock(&dev->lock);
}

/* Lock held; cancelling a transfer that isn't in flight is harmless */
static void cancel_all_locked(usbserial_dev_t *dev) {
    size_t i;
    int x;

    if (dev->cancelled)
        return;

    dev->cancelled = 1;

    for (i = 0; i < dev->num_ports; i++) {
        usbserial_port_t *port = &dev->ports[i];

        for (x = 0; x < USBSERIAL_RX_XFERS; x++) {
            if (port->rx[x] != NULL)
                libusb_cancel_transfer(port->rx[x]);
        }
        if (port->intr != NULL)
            libusb_cancel_transfer(port->intr);
        if (port->tx_busy)
            libusb_cancel_transfer(port->tx);
        if (port->fetch_busy)
            libusb_cancel_transfer(port->fetch);
    }
}

/* Whether the device has been unplugged; only from the event thread with no
 * transfers in flight, since it makes a synchronous request */
static int device_gone(usbserial_dev_t *dev) {
    libusb_device *self = libusb_get_device(dev->handle);
    libusb_device **list = NULL;
    unsigned char status[2];
    ssize_t n, i;
    int r, found = 0;

    r = libusb_control_transfer(dev->handle,
            LIBUSB_ENDPOINT_IN | LIBUSB_REQUEST_TYPE_STANDARD | LIBUSB_RECIPIENT_DEVICE,
            LIBUSB_REQUEST_GET_STATUS, 0, 0, status, sizeof(status), 500);

    if (r == LIBUSB_ERROR_NO_DEVICE)
        return 1;
    if (r >= 0)
        return 0;

    /* Some backends fail the request without saying why; fall back to whether the
     * device is still on the bus */
    if ((n = libusb_get_device_list(dev->ctx, &list)) < 0)
        return 0;

    for (i = 0; i < n; i++) {
        if (list[i] == self) {
            found = 1;
            break;
        }
    }

    libusb_free_device_list(list, 1);

    return !found;
}

static void *event_thread(void *arg) {
    usbserial_dev_t *dev = (usbserial_dev_t *) arg;
    int report = 0;

    while (1) {
        struct timeval tv = { 0, 100000 };
        int done;

        pthread_mutex_lock(&dev->lock);

        /* One failed transfer stops the device; bring the rest back */
        if (dev->failed)
            cancel_all_locked(dev);

        done = (dev->stopping || dev->failed) && dev->inflight == 0;
        report = dev->failed && !dev->stopping;

        pthread_mutex_unlock(&dev->lock);

        if (done)
            break;

        libusb_handle_events_timeout_completed(dev->ctx, &tv, NULL);
    }

    if (report && dev->err_cb != NULL) {
        if (dev->fail_unknown && device_gone(dev))
            snprintf(dev->fail_reason, sizeof(dev->fail_reason), "device was removed");

        dev->err_cb(dev, dev->fail_reason, dev->aux);
    }

    return NULL;
}

int usbserial_start(usbserial_dev_t *dev, usbserial_rx_cb_t rx_cb,
        usbserial_err_cb_t err_cb, void *aux, char *err, size_t errlen) {
    size_t i;
    int x, r;

    dev->rx_cb = rx_cb;
    dev->err_cb = err_cb;
    dev->aux = aux;

    for (i = 0; i < dev->num_ports; i++) {
        usbserial_port_t *port = &dev->ports[i];

        /* DTR alone (see usbserial_open_line_state).  Some modems refuse the
         * request, which doesn't stop the port */
        if (port->qmi) {
            libusb_control_transfer(dev->handle,
                    LIBUSB_REQUEST_TYPE_CLASS | LIBUSB_RECIPIENT_INTERFACE | LIBUSB_ENDPOINT_OUT,
                    CDC_SET_CONTROL_LINE_STATE, usbserial_open_line_state(1), port->ifnum,
                    NULL, 0, 1000);
            continue;
        }

        if (!port->acm)
            continue;

        r = set_line_state(dev->handle, port->ifnum, 1000);

        if (r < 0 && r != LIBUSB_ERROR_PIPE) {
            snprintf(err, errlen, "could not set the line state on interface %u: %s",
                    port->ifnum, libusb_strerror(r));
            return -1;
        }
    }

    pthread_mutex_lock(&dev->lock);

    for (i = 0; i < dev->num_ports; i++) {
        usbserial_port_t *port = &dev->ports[i];

        if (port->qmi) {
            /* Requests are control transfers; the setup is filled per frame */
            memset(port->tx->buffer, 0, LIBUSB_CONTROL_SETUP_SIZE);
            libusb_fill_control_transfer(port->tx, dev->handle, port->tx->buffer,
                    tx_complete, port, USBSERIAL_QMI_TIMEOUT_MS);
        } else {
            for (x = 0; x < USBSERIAL_RX_XFERS; x++) {
                libusb_fill_bulk_transfer(port->rx[x], dev->handle, port->ep_in,
                        port->rx[x]->buffer, USBSERIAL_RX_XFER_SIZE, rx_complete, port, 0);
                submit_locked(dev, port->rx[x]);
            }

            libusb_fill_bulk_transfer(port->tx, dev->handle, port->ep_out, port->tx->buffer,
                    0, tx_complete, port, 5000);
        }

        if (port->intr != NULL) {
            libusb_fill_interrupt_transfer(port->intr, dev->handle, port->ep_intr,
                    port->intr->buffer, port->intr_maxpkt, intr_complete, port, 0);
            submit_locked(dev, port->intr);
        }
    }

    if (dev->failed) {
        pthread_mutex_unlock(&dev->lock);
        snprintf(err, errlen, "could not start reading from the device");
        return -1;
    }

    pthread_mutex_unlock(&dev->lock);

    if (pthread_create(&dev->event_thread, NULL, event_thread, dev) != 0) {
        snprintf(err, errlen, "could not start the USB event thread: %s", strerror(errno));
        return -1;
    }

    dev->thread_running = 1;
    return 0;
}

void usbserial_close(usbserial_dev_t *dev) {
    if (dev == NULL)
        return;

    pthread_mutex_lock(&dev->lock);
    dev->stopping = 1;
    cancel_all_locked(dev);
    pthread_mutex_unlock(&dev->lock);

    /* The event thread runs until every cancelled transfer has come back */
    if (dev->thread_running) {
        pthread_join(dev->event_thread, NULL);
    } else {
        while (1) {
            struct timeval tv = { 0, 100000 };
            int left;

            pthread_mutex_lock(&dev->lock);
            left = dev->inflight;
            pthread_mutex_unlock(&dev->lock);

            if (left == 0)
                break;

            libusb_handle_events_timeout_completed(dev->ctx, &tv, NULL);
        }
    }

    free_dev(dev);
}

size_t usbserial_num_ports(usbserial_dev_t *dev) {
    return dev->num_ports;
}

usbserial_port_t *usbserial_get_port(usbserial_dev_t *dev, size_t n) {
    if (n >= dev->num_ports)
        return NULL;
    return &dev->ports[n];
}

const char *usbserial_model_name(usbserial_dev_t *dev) {
    return dev->model->name;
}

const char *usbserial_port_role(usbserial_port_t *port) {
    return port->role;
}

uint8_t usbserial_port_ifnum(usbserial_port_t *port) {
    return port->ifnum;
}

ssize_t usbserial_write(usbserial_port_t *port, const uint8_t *data, size_t len) {
    usbserial_dev_t *dev = port->dev;
    size_t space, tail, first;

    pthread_mutex_lock(&dev->lock);

    if (dev->failed || dev->stopping) {
        pthread_mutex_unlock(&dev->lock);
        return -1;
    }

    space = USBSERIAL_TXQ_SIZE - port->txq_len;
    if (len > space)
        len = space;

    tail = (port->txq_head + port->txq_len) % USBSERIAL_TXQ_SIZE;
    first = USBSERIAL_TXQ_SIZE - tail;
    if (first > len)
        first = len;

    memcpy(port->txq + tail, data, first);
    memcpy(port->txq, data + first, len - first);
    port->txq_len += len;

    tx_next_locked(port);

    pthread_mutex_unlock(&dev->lock);

    return (ssize_t) len;
}

size_t usbserial_tx_space(usbserial_port_t *port) {
    size_t space;

    pthread_mutex_lock(&port->dev->lock);
    space = USBSERIAL_TXQ_SIZE - port->txq_len;
    pthread_mutex_unlock(&port->dev->lock);

    return space;
}

#if defined(CELL_SELFTEST) && defined(USBSERIAL_SELFTEST)
#include <sys/stat.h>

static int fail;

/* Split a queue (a ring of qsize, len bytes from head) into the transfers
 * tx_next_locked() would send, and compare their lengths with want[] */
static void check_split(const char *what, const uint8_t *q, size_t qsize, size_t head,
        size_t len, const size_t *want, size_t nwant) {
    size_t got[16], n = 0, k;

    while (len > 0 && n < 16) {
        size_t x = diag_xfer_len(q, qsize, head, len);
        if (x == 0 || x > len)
            break;
        got[n++] = x;
        head = (head + x) % qsize;
        len -= x;
    }

    if (len != 0 || n != nwant) {
        fprintf(stderr, "FAIL: %s: %zu transfer(s), %zu byte(s) left; want %zu\n",
                what, n, len, nwant);
        fail = 1;
        return;
    }

    for (k = 0; k < n; k++) {
        if (got[k] != want[k]) {
            fprintf(stderr, "FAIL: %s: transfer %zu is %zu byte(s), want %zu\n",
                    what, k, got[k], want[k]);
            fail = 1;
            return;
        }
    }

    printf("ok: %s\n", what);
}

static void check_role(const char *what, uint16_t vid, uint16_t pid, uint8_t ifnum,
        uint8_t cls, uint8_t sub, uint8_t prot, const char *want) {
    const char *got = usbserial_iface_role(usbserial_find_model(vid, pid), ifnum, cls,
            sub, prot);

    if ((got == NULL) != (want == NULL) || (got != NULL && strcmp(got, want) != 0)) {
        fprintf(stderr, "FAIL: %s: role %s, want %s\n", what, got ? got : "(none)",
                want ? want : "(none)");
        fail = 1;
        return;
    }

    printf("ok: %s\n", what);
}

static void check_roles(void) {
    static const char *const old_quectel[] = { "diag", "nmea", "at", "modem" };
    size_t i;
    uint8_t f;

    /* Every listed Quectel model keeps the fixed map, whatever its descriptors say */
    for (i = 0; i < sizeof(models) / sizeof(models[0]); i++) {
        const usbserial_model_t *m = usbserial_find_model(models[i].vid, models[i].pid);
        if (m != &models[i]) {
            fprintf(stderr, "FAIL: %s is not found by its own vid:pid\n", models[i].name);
            fail = 1;
        }
        if (models[i].vid != 0x2c7c)
            continue;
        for (f = 0; f < 4; f++) {
            const char *r = usbserial_iface_role(m, f, 0xff, 0xff, 0xff);
            if (r == NULL || strcmp(r, old_quectel[f]) != 0) {
                fprintf(stderr, "FAIL: %s if%02u: %s, want %s\n", models[i].name, f,
                        r ? r : "(none)", old_quectel[f]);
                fail = 1;
            }
        }
        if (usbserial_iface_role(m, 4, 0xff, 0xff, 0x30) != NULL) {
            fprintf(stderr, "FAIL: %s if04 got a role from its descriptor\n",
                    models[i].name);
            fail = 1;
        }
    }
    printf("ok: the listed models keep their maps\n");

    /* A measured map wins over the descriptors */
    check_role("FM350-GL if04 (META) has no role, even as ff/ff/30", 0x0e8d, 0x7127, 4,
            0xff, 0xff, 0x30, NULL);
    check_role("FM350-GL if06 is at", 0x0e8d, 0x7127, 6, 0xff, 0x00, 0x00, "at");
    check_role("LM960A18 if00 is diag from its map", 0x1bc7, 0x1040, 0, 0xff, 0xff, 0xff,
            "diag");
    check_role("RC400L if02 is diag from its map", 0x05c6, 0xf622, 2, 0xff, 0xff, 0xff,
            "diag");
    check_role("RC400L if03 is at from its map", 0x05c6, 0xf622, 3, 0xff, 0x00, 0x00,
            "at");
    check_role("RC400L if07 (QMI) has no role, though ff/ff/ff like its DIAG", 0x05c6,
            0xf622, 7, 0xff, 0xff, 0xff, NULL);
    check_role("C505 if00 is at, though ff/ff/ff and the lowest interface", 0x1a8d, 0x100d,
            0, 0xff, 0xff, 0xff, "at");
    check_role("C505 if01 is diag from its map", 0x1a8d, 0x100d, 1, 0xff, 0xff, 0xff,
            "diag");
    check_role("C505 if02 is its second AT port", 0x1a8d, 0x100d, 2, 0xff, 0xff, 0xff,
            "modem");
    check_role("C505 if03 (ECM) has no role", 0x1a8d, 0x100d, 3, 0x02, 0x06, 0x00, NULL);
    check_role("another 05c6 product still gets no role from ff/ff/ff alone", 0x05c6, 0x9999, 2,
            0xff, 0xff, 0xff, NULL);

    /* An unlisted model of an admitted vendor: roles from the descriptor triple */
    check_role("unlisted Quectel ff/ff/30 is diag", 0x2c7c, 0x0122, 0, 0xff, 0xff, 0x30,
            "diag");
    check_role("unlisted Quectel ff/00/40 is nmea", 0x2c7c, 0x0122, 1, 0xff, 0x00, 0x40,
            "nmea");
    check_role("FX3100 if02 ff/ff/40 is at", 0x1410, 0xb023, 2, 0xff, 0xff, 0x40, "at");
    check_role("FX3100 if03 ff/ff/30 is diag", 0x1410, 0xb023, 3, 0xff, 0xff, 0x30, "diag");

    /* Ambiguous triples are never guessed; that takes a probe */
    check_role("unlisted Telit ff/ff/ff gets no role", 0x1bc7, 0x9999, 0, 0xff, 0xff, 0xff,
            NULL);
    check_role("unlisted Quectel ff/00/00 gets no role", 0x2c7c, 0x0122, 2, 0xff, 0x00,
            0x00, NULL);
    check_role("an admitted vendor's HID interface gets no role", 0x413c, 0x2113, 0, 0x03,
            0x01, 0x01, NULL);

    /* A vendor entry's device is served only when some interface has a role */
    {
        static const uint8_t trip[][3] = {
            { 0xff, 0xff, 0x30 }, { 0xff, 0x00, 0x40 }, { 0xff, 0x00, 0x00 },
            { 0xff, 0x00, 0x00 }, { 0xff, 0xff, 0xff }, { 0x03, 0x01, 0x01 },
        };
        struct libusb_interface_descriptor alt[6];
        struct libusb_interface ifs[6];
        struct libusb_config_descriptor cd;
        int k;

        memset(alt, 0, sizeof(alt));
        memset(ifs, 0, sizeof(ifs));
        memset(&cd, 0, sizeof(cd));
        for (k = 0; k < 6; k++) {
            alt[k].bInterfaceNumber = (uint8_t) k;
            alt[k].bInterfaceClass = trip[k][0];
            alt[k].bInterfaceSubClass = trip[k][1];
            alt[k].bInterfaceProtocol = trip[k][2];
            ifs[k].altsetting = &alt[k];
            ifs[k].num_altsetting = 1;
        }
        cd.interface = ifs;

        cd.bNumInterfaces = 5;     /* an unlisted Quectel: diag, nmea, 2 x ff/00/00, ff/ff/ff */
        k = config_roles(&cd, usbserial_find_model(0x2c7c, 0x0122));
        if (k != 2) {
            fprintf(stderr, "FAIL: an unlisted Quectel has %d served interfaces, want 2\n", k);
            fail = 1;
        } else {
            printf("ok: an unlisted Quectel serves its diag and nmea interfaces\n");
        }

        cd.interface = &ifs[5];    /* a Dell keyboard: one HID interface */
        cd.bNumInterfaces = 1;
        k = config_roles(&cd, usbserial_find_model(0x413c, 0x2113));
        if (k != 0) {
            fprintf(stderr, "FAIL: a Dell keyboard has %d served interfaces, want 0\n", k);
            fail = 1;
        } else {
            printf("ok: a Dell keyboard is not served\n");
        }

        ifs[5].num_altsetting = 0; /* an interface with no altsetting is skipped */
        cd.interface = ifs;
        cd.bNumInterfaces = 1;
        ifs[0].num_altsetting = 0;
        k = config_roles(&cd, usbserial_find_model(0x2c7c, 0x0122));
        if (k != 0) {
            fprintf(stderr, "FAIL: an interface with no altsetting was served\n");
            fail = 1;
        } else {
            printf("ok: an interface with no altsetting is skipped\n");
        }
    }

    /* A vendor entry's device with only a control channel is served: the count
     * uses the same rule as the scan, which offers its qmi port */
    {
        struct libusb_endpoint_descriptor intr8, bin, bout;
        struct libusb_endpoint_descriptor qmi_eps[3], edl_eps[2];
        struct libusb_interface_descriptor alt[2];
        struct libusb_interface ifs[2];
        struct libusb_config_descriptor cd;
        int k;

        memset(&intr8, 0, sizeof(intr8));
        intr8.bEndpointAddress = 0x81;
        intr8.bmAttributes = LIBUSB_TRANSFER_TYPE_INTERRUPT;
        intr8.wMaxPacketSize = 8;
        memset(&bin, 0, sizeof(bin));
        bin.bEndpointAddress = 0x82;
        bin.bmAttributes = LIBUSB_TRANSFER_TYPE_BULK;
        bin.wMaxPacketSize = 512;
        bout = bin;
        bout.bEndpointAddress = 0x02;
        qmi_eps[0] = intr8;
        qmi_eps[1] = bin;
        qmi_eps[2] = bout;
        edl_eps[0] = bin;
        edl_eps[1] = bout;

        memset(alt, 0, sizeof(alt));
        memset(ifs, 0, sizeof(ifs));
        memset(&cd, 0, sizeof(cd));
        for (k = 0; k < 2; k++) {
            alt[k].bInterfaceNumber = (uint8_t) k;
            ifs[k].altsetting = &alt[k];
            ifs[k].num_altsetting = 1;
        }
        cd.interface = ifs;

        /* An unlisted Telit with only a QMI interface: ff/ff/ff, 8-byte
         * interrupt-IN and a bulk pair, found by the fallback rule */
        memset(alt, 0, sizeof(alt));
        alt[0].bInterfaceClass = 0xff;
        alt[0].bInterfaceSubClass = 0xff;
        alt[0].bInterfaceProtocol = 0xff;
        alt[0].bNumEndpoints = 3;
        alt[0].endpoint = qmi_eps;
        cd.bNumInterfaces = 1;
        k = config_roles(&cd, usbserial_find_model(0x1bc7, 0x9999));
        if (k != 1) {
            fprintf(stderr, "FAIL: an unlisted QMI-only Telit has %d served interfaces, "
                    "want 1\n", k);
            fail = 1;
        } else {
            printf("ok: an unlisted QMI-only device is served, as the scan offers it\n");
        }

        /* The same triple with only a bulk pair (a Qualcomm part in its download
         * mode) is still not a modem */
        alt[0].bNumEndpoints = 2;
        alt[0].endpoint = edl_eps;
        k = config_roles(&cd, usbserial_find_model(0x05c6, 0x9008));
        if (k != 0) {
            fprintf(stderr, "FAIL: a bulk-only ff/ff/ff part has %d served interfaces, "
                    "want 0\n", k);
            fail = 1;
        } else {
            printf("ok: a bulk-only ff/ff/ff part is not served\n");
        }
    }

    /* A vendor that isn't admitted stays unsupported */
    if (usbserial_find_model(0x0e8d, 0x1234) != NULL) {
        fprintf(stderr, "FAIL: an unlisted MediaTek model was admitted\n");
        fail = 1;
    } else {
        printf("ok: an unlisted MediaTek model is not admitted\n");
    }
    if (usbserial_find_model(0x1a86, 0x7523) != NULL) {
        fprintf(stderr, "FAIL: a USB-UART bridge was admitted\n");
        fail = 1;
    } else {
        printf("ok: a USB-UART bridge is not admitted\n");
    }
}

static void check(int cond, const char *what) {
    if (cond) {
        printf("ok: %s\n", what);
    } else {
        fprintf(stderr, "FAIL: %s\n", what);
        fail = 1;
    }
}

/* One interface of a fixture: its class, whether it has a bulk pair, the size of its
 * interrupt endpoint (0 for none), and whether it has CDC descriptors */
typedef struct {
    uint8_t cls, sub, prot;
    int bulk;
    int intr;
    int acm;
    int want;
} fake_if_t;

#define FAKE_IFS 10

typedef struct {
    struct libusb_config_descriptor cd;
    struct libusb_interface ifs[FAKE_IFS];
    struct libusb_interface_descriptor alt[FAKE_IFS];
    struct libusb_endpoint_descriptor ep[FAKE_IFS][3];
} fake_cfg_t;

static void fake_cfg(fake_cfg_t *c, const fake_if_t *f, int n) {
    static const unsigned char cdc[] = { 0x05, 0x24, 0x00, 0x10, 0x01 };
    int k;

    memset(c, 0, sizeof(*c));
    c->cd.bNumInterfaces = (uint8_t) n;
    c->cd.interface = c->ifs;

    for (k = 0; k < n; k++) {
        struct libusb_interface_descriptor *id = &c->alt[k];
        int e = 0;

        id->bInterfaceNumber = (uint8_t) k;
        id->bInterfaceClass = f[k].cls;
        id->bInterfaceSubClass = f[k].sub;
        id->bInterfaceProtocol = f[k].prot;

        if (f[k].intr) {
            c->ep[k][e].bEndpointAddress = (uint8_t) (0x81 + e);
            c->ep[k][e].bmAttributes = LIBUSB_TRANSFER_TYPE_INTERRUPT;
            c->ep[k][e++].wMaxPacketSize = (uint16_t) f[k].intr;
        }
        if (f[k].bulk) {
            c->ep[k][e].bEndpointAddress = (uint8_t) (0x81 + e);
            c->ep[k][e].bmAttributes = LIBUSB_TRANSFER_TYPE_BULK;
            c->ep[k][e++].wMaxPacketSize = 512;
            c->ep[k][e].bEndpointAddress = 0x01;
            c->ep[k][e].bmAttributes = LIBUSB_TRANSFER_TYPE_BULK;
            c->ep[k][e++].wMaxPacketSize = 512;
        }
        id->endpoint = c->ep[k];
        id->bNumEndpoints = (uint8_t) e;

        if (f[k].acm) {
            id->extra = cdc;
            id->extra_length = sizeof(cdc);
        }

        c->ifs[k].altsetting = id;
        c->ifs[k].num_altsetting = 1;
    }
}

/* Orbic RC400L: RNDIS, DIAG, three AT, ADB, QMI */
static const fake_if_t rc400l_ifs[] = {
    { 0xe0, 0x01, 0x03, 0, 8, 0, PROBE_NONE },
    { 0x0a, 0x00, 0x00, 1, 0, 0, PROBE_NONE },
    { 0xff, 0xff, 0xff, 1, 0, 0, PROBE_DIAG_AT },
    { 0xff, 0x00, 0x00, 1, 10, 1, PROBE_AT },
    { 0xff, 0x00, 0x00, 1, 10, 1, PROBE_AT },
    { 0xff, 0x00, 0x00, 1, 10, 1, PROBE_AT },
    { 0xff, 0x42, 0x01, 1, 0, 0, PROBE_NONE },
    { 0xff, 0xff, 0xff, 1, 8, 0, PROBE_NONE },
};

/* BandLuxe C505: AT with a 64 byte interrupt endpoint, DIAG, and AT with none */
static const fake_if_t c505_ifs[] = {
    { 0xff, 0xff, 0xff, 1, 64, 0, PROBE_AT },
    { 0xff, 0xff, 0xff, 1, 0, 0, PROBE_DIAG_AT },
    { 0xff, 0xff, 0xff, 1, 0, 0, PROBE_DIAG_AT },
};

/* Qualcomm's 90f0: RNDIS, RmNet, the IPC router with the class DIAG has elsewhere, DIAG,
 * two serial ports and ADB */
static const fake_if_t qc_90f0_ifs[] = {
    { 0x02, 0x02, 0xff, 0, 8, 0, PROBE_NONE },
    { 0x0a, 0x00, 0x00, 1, 0, 0, PROBE_NONE },
    { 0xff, 0xff, 0xff, 1, 8, 0, PROBE_NONE },
    { 0xff, 0xff, 0x30, 1, 0, 0, PROBE_NONE },
    { 0xff, 0xff, 0xff, 1, 0, 0, PROBE_NONE },
    { 0xff, 0x00, 0x00, 1, 10, 0, PROBE_NONE },
    { 0xff, 0x00, 0x00, 1, 10, 0, PROBE_NONE },
    { 0xff, 0x42, 0x01, 1, 0, 0, PROBE_NONE },
};

/* What the rules leave alone, and one they don't */
static const fake_if_t odd_ifs[] = {
    { 0xff, 0xff, 0x30, 1, 0, 0, PROBE_NONE },      /* diag from its class */
    { 0xff, 0x00, 0x40, 1, 10, 0, PROBE_NONE },     /* nmea from its class */
    { 0xff, 0xff, 0xff, 0, 0, 0, PROBE_NONE },      /* no bulk pair */
    { 0x03, 0x01, 0x01, 1, 0, 0, PROBE_NONE },      /* not a vendor class */
    { 0xff, 0xff, 0x50, 1, 0, 0, PROBE_NONE },      /* a protocol never measured */
    { 0xff, 0x00, 0x00, 1, 8, 0, PROBE_AT },        /* the 8 byte rule is ff/ff/ff's */
    { 0x02, 0xff, 0xff, 1, 0, 0, PROBE_NONE },
};

/* A Bluetooth adapter: HCI, its isochronous half, a vendor interface shaped like a DIAG
 * port, and firmware upgrade */
static const fake_if_t bluetooth_ifs[] = {
    { 0xe0, 0x01, 0x01, 1, 16, 0, PROBE_NONE },
    { 0xe0, 0x01, 0x01, 0, 0, 0, PROBE_NONE },
    { 0xff, 0xff, 0xff, 1, 0, 0, PROBE_NONE },
    { 0xfe, 0x01, 0x01, 0, 0, 0, PROBE_NONE },
};

/* One whose HCI interfaces have a vendor's class */
static const fake_if_t vendor_bluetooth_ifs[] = {
    { 0xff, 0x01, 0x01, 1, 16, 0, PROBE_NONE },
    { 0xff, 0x01, 0x01, 0, 0, 0, PROBE_NONE },
    { 0xff, 0xff, 0xff, 1, 0, 0, PROBE_NONE },
};

/* A Bluetooth adapter with everything that says modem as well */
static const fake_if_t odd_bluetooth_ifs[] = {
    { 0xff, 0xff, 0x30, 1, 0, 0, PROBE_NONE },
    { 0x02, 0x0e, 0x00, 0, 64, 0, PROBE_NONE },
    { 0xff, 0x00, 0x00, 1, 10, 1, PROBE_NONE },
    { 0xe0, 0x01, 0x01, 1, 16, 0, PROBE_NONE },
};

/* What says a Dell or Foxconn device is a modem, each on its own */
static const fake_if_t role_ifs[] = {
    { 0xff, 0xff, 0x30, 1, 0, 0, PROBE_NONE },
    { 0xff, 0x00, 0x00, 1, 10, 0, PROBE_AT },
};
static const fake_if_t mbim_ifs[] = {
    { 0x02, 0x0e, 0x00, 0, 64, 0, PROBE_NONE },
    { 0x0a, 0x00, 0x02, 1, 0, 0, PROBE_NONE },
    { 0xff, 0xff, 0xff, 1, 0, 0, PROBE_DIAG_AT },
};
static const fake_if_t qmi_ifs[] = {
    { 0xff, 0xff, 0xff, 1, 0, 0, PROBE_DIAG_AT },
    { 0xff, 0xff, 0xff, 1, 8, 0, PROBE_NONE },
};
static const fake_if_t cdc_port_ifs[] = {
    { 0xff, 0xff, 0xff, 1, 0, 0, PROBE_DIAG_AT },
    { 0xff, 0x00, 0x00, 1, 10, 1, PROBE_AT },
};

/* And what doesn't: a 64 byte interrupt endpoint, an 8 byte one on some other vendor
 * interface, CDC descriptors on one that is no serial port */
static const fake_if_t no_modem_ifs[] = {
    { 0xff, 0xff, 0xff, 1, 0, 0, PROBE_NONE },
    { 0xff, 0x00, 0x00, 1, 8, 0, PROBE_NONE },
    { 0xff, 0xff, 0x10, 1, 8, 0, PROBE_NONE },
    { 0xff, 0x42, 0xff, 1, 8, 0, PROBE_NONE },
    { 0xff, 0xff, 0xff, 1, 64, 0, PROBE_NONE },
    { 0xff, 0x00, 0x00, 0, 10, 1, PROBE_NONE },
    { 0x03, 0x01, 0x01, 1, 8, 1, PROBE_NONE },
};

#define NIFS(x) ((int) (sizeof(x) / sizeof((x)[0])))

static void check_kinds(const char *what, const usbserial_model_t *model,
        const fake_if_t *f, int n, int none) {
    fake_cfg_t c;
    int k, bad = 0;

    fake_cfg(&c, f, n);

    for (k = 0; k < n; k++) {
        int want = none ? PROBE_NONE : f[k].want;
        int got = probe_kind(&c.cd, model, &c.alt[k]);

        if (got != want) {
            fprintf(stderr, "FAIL: %s: if%02d probe %d, want %d\n", what, k, got, want);
            fail = bad = 1;
        }
    }

    if (!bad)
        printf("ok: %s\n", what);
}

/* A DIAG frame around a payload: escaped, with its CRC and closing flag */
static size_t diag_frame(uint8_t *out, const char *payload, size_t len) {
    uint8_t raw[64];
    uint16_t crc = 0xffff;
    size_t i, n = 0;
    int b;

    memcpy(raw, payload, len);
    for (i = 0; i < len; i++) {
        for (b = 0; b < 8; b++) {
            int bit = (crc ^ (raw[i] >> b)) & 1;
            crc = (uint16_t) ((crc >> 1) ^ (bit ? 0x8408 : 0));
        }
    }
    raw[len] = (uint8_t) (~crc & 0xff);
    raw[len + 1] = (uint8_t) ((~crc >> 8) & 0xff);

    for (i = 0; i < len + 2; i++) {
        if (raw[i] == 0x7e || raw[i] == 0x7d) {
            out[n++] = 0x7d;
            out[n++] = raw[i] ^ 0x20;
        } else {
            out[n++] = raw[i];
        }
    }
    out[n++] = 0x7e;

    return n;
}

#define IS_DIAG(s)  reply_is_diag((const uint8_t *) (s), sizeof(s) - 1)
#define IS_AT(s)    reply_is_at((const uint8_t *) (s), sizeof(s) - 1)

static void check_replies(void) {
    uint8_t buf[256];
    size_t n;

    /* CRC-16/X-25 of "123456789" is 0x906e */
    check(IS_DIAG("123456789\x6e\x90\x7e"), "a frame with a good CRC is diag");
    check(!IS_DIAG("123456789\x6e\x91\x7e"), "a frame with a bad CRC isn't");
    check(!IS_DIAG("123456789\x6e\x90"), "a frame with no closing flag isn't");
    check(!IS_DIAG("123456789\x6e\x7e"), "a frame cut short isn't");
    check(IS_DIAG("\x7e" "123456789\x6e\x90\x7e"), "a leading flag doesn't hide a frame");
    check(IS_DIAG("tail of another\x7e" "123456789\x6e\x90\x7e"),
            "nor does the tail of an older frame");
    check(!IS_DIAG("\x00\x78\xf0\x7e"), "an echo of the request isn't diag");
    check(!IS_DIAG("\x00\x78\xf0\x7e\x7e\x00\x78\xf0\x7e"), "nor is one of both requests");
    check(!IS_DIAG("\x00\x00\x7e"), "nor is a frame with nothing in it");
    check(!IS_DIAG("\x7e\x7e\x7e\x7e"), "nor are flags alone");
    check(!IS_DIAG("$GPGGA,,,,,,0,,,,,,,,*66\r\n~$GPRMC,,V,,,,,,,,,,N*53\r\n~"),
            "nor is NMEA text");
    check(!IS_DIAG("AT\r\r\nOK\r\n"), "nor is an AT reply");
    n = diag_frame(buf, "\x13\x00", 2);
    check(reply_is_diag(buf, n), "a refusal of the request (0x13) is diag");
    n = diag_frame(buf, "\x00}~build", 8);
    check(n == 14 && reply_is_diag(buf, n), "a frame with escapes, one in its CRC, is read");
    /* The flag, unescaped, would complete the CRC (0x5eda) */
    check(!IS_DIAG("\x00\x63\xda\x7d\x7e"), "a frame ending inside an escape isn't diag");

    check(IS_AT("\r\nOK\r\n"), "OK on a line is at");
    check(IS_AT("AT\r\r\nOK\r\n"), "and after the echo of the command");
    check(IS_AT("AT\rOK\r"), "and with bare CRs");
    check(IS_AT("\r\nERROR\r\n"), "ERROR on a line is at");
    check(IS_AT("$GPRMC,,V,,,,,,,,,,N*53\r\nOK\r\n"), "OK after other text is at");
    check(!IS_AT("AT\r"), "an echo of the command isn't at");
    check(!IS_AT("\r\nOK"), "nor is OK before its line has ended");
    check(!IS_AT("\r\nO"), "nor is half of it");
    check(!IS_AT("OK\r\n"), "nor is OK whose line's start wasn't seen");
    check(!IS_AT("\r\nBROKEN\r\nOKAY\r\nNOT OK\r\nOK.\r\n"), "nor is OK inside a word or line");
    check(!IS_AT("\r\nERRORS\r\n+CME ERROR: 3\r\n"), "nor is ERROR inside a line");
    check(!IS_AT("$GPTXT,01,01,02,ANTSTATUS=OK*3B\r\n$GPGGA,,,,,,0,,,,,,,,*66\r\n"),
            "nor is NMEA text with an OK in it");
    check(!IS_AT("\r\n\r\n\r\n"), "nor are empty lines");
    check(!reply_is_at(NULL, 0) && !reply_is_diag(NULL, 0), "nothing is neither");
}

/* A modem for probe_dialog: what it does with each write, and a log of them, a '|'
 * after each transfer */
typedef struct {
    enum { F_SILENT, F_DIAG, F_DIAG_FLAG, F_DIAG_LATE, F_AT, F_AT_ERROR, F_AT_SECOND,
        F_AT_SPLIT, F_OK_EARLY, F_ECHO, F_NMEA, F_BAD_CRC, F_FLOOD, F_STALLED, F_GONE,
        F_GONE_LATER } is;
    char log[256];
    size_t log_n;
    int sends;
    int recvs;
    int flagged;
    long given;         /* time offered to all the reads */
    int max_send;
    uint8_t out[64];
    size_t out_n;
} fake_modem_t;

static void fake_reply(fake_modem_t *m, const void *data, size_t len) {
    memcpy(m->out + m->out_n, data, len);
    m->out_n += len;
}

static int fake_send(void *aux, const uint8_t *data, int len, int ms) {
    fake_modem_t *m = (fake_modem_t *) aux;
    int is_at = len == 3 && memcmp(data, "AT\r", 3) == 0;
    int is_verno = len == 4 && memcmp(data, "\x00\x78\xf0\x7e", 4) == 0;
    int k;

    if (ms <= 0 || m->log_n + (size_t) len * 2 + 2 > sizeof(m->log) ||
            m->out_n + 32 > sizeof(m->out)) {
        fprintf(stderr, "FAIL: a write with no time limit, or too many of them\n");
        fail = 1;
        return PROBE_IO_FAILED;
    }

    m->sends++;
    if (ms > m->max_send)
        m->max_send = ms;
    for (k = 0; k < len; k++)
        m->log_n += (size_t) snprintf(m->log + m->log_n, 3, "%02x", data[k]);
    m->log[m->log_n++] = '|';
    m->log[m->log_n] = 0;

    if (len == 1 && data[0] == 0x7e)
        m->flagged = 1;

    switch (m->is) {
        case F_DIAG:
        case F_DIAG_FLAG:
            if (is_verno && (m->is == F_DIAG || m->flagged))
                m->out_n += diag_frame(m->out + m->out_n, "\x00Jan 01 2000", 12);
            break;
        case F_DIAG_LATE:
            /* The reply to the second request, only once AT has been asked */
            if (is_at && m->sends == 4)
                m->out_n += diag_frame(m->out + m->out_n, "\x00Jan 01 2000", 12);
            break;
        case F_BAD_CRC:
            if (is_verno) {
                m->out_n += diag_frame(m->out + m->out_n, "\x00Jan 01 2000", 12);
                m->out[m->out_n - 2] ^= 0x01;
            }
            break;
        case F_AT:
            if (is_at)
                fake_reply(m, "AT\r\r\nOK\r\n", 9);
            break;
        case F_AT_ERROR:
            if (is_at)
                fake_reply(m, "\r\nERROR\r\n", 9);
            break;
        case F_AT_SECOND:
            if (is_at && strstr(m->log, "41540d|41540d|") != NULL)
                fake_reply(m, "\r\nOK\r\n", 6);
            break;
        case F_AT_SPLIT:
            /* half of the answer to each request */
            if (is_at)
                fake_reply(m, strstr(m->log, "41540d|41540d|") ? "K\r\n" : "\r\nO", 3);
            break;
        case F_OK_EARLY:
            if (is_verno)
                fake_reply(m, "\r\nOK\r\n", 6);
            break;
        case F_ECHO:
            fake_reply(m, data, (size_t) len);
            break;
        case F_STALLED:
            return PROBE_IO_QUIET;
        case F_GONE:
            return PROBE_IO_FAILED;
        default:
            break;
    }

    return len;
}

static int fake_recv(void *aux, uint8_t *data, int size, int ms) {
    fake_modem_t *m = (fake_modem_t *) aux;
    static const char nmea[] = "$GPTXT,01,01,02,ANTSTATUS=OK*3B\r\n";
    int n;

    if (ms <= 0 || size < 4096) {
        fprintf(stderr, "FAIL: a read with no time limit, or a short buffer\n");
        fail = 1;
        return PROBE_IO_FAILED;
    }

    m->recvs++;

    if (m->is == F_GONE_LATER)
        return PROBE_IO_FAILED;

    if (m->is == F_NMEA) {
        usleep(1000);
        memcpy(data, nmea, sizeof(nmea) - 1);
        return (int) sizeof(nmea) - 1;
    }

    /* Old log data ahead of the reply, more than the buffer holds */
    if (m->is == F_FLOOD && m->recvs <= 6) {
        memset(data, 0x55, (size_t) size);
        return size;
    }
    if (m->is == F_FLOOD && m->recvs == 7) {
        m->out[0] = 0x7e;
        m->out_n = 1 + diag_frame(m->out + 1, "\x00Jan 01 2000", 12);
        /* in two reads */
        memcpy(data, m->out, 6);
        m->out_n -= 6;
        memmove(m->out, m->out + 6, m->out_n);
        return 6;
    }

    if (m->out_n == 0) {
        m->given += ms;
        return PROBE_IO_QUIET;
    }

    n = (int) m->out_n;
    memcpy(data, m->out, m->out_n);
    m->out_n = 0;
    return n;
}

#define SENT_VERNO  "0078f07e|"
#define SENT_FLAG   "7e|"
#define SENT_AT     "41540d|"

/* log is every transfer the probe may write */
static void check_dialog(const char *what, int is, int kind, const char *want,
        int want_failed, const char *log) {
    fake_modem_t m;
    probe_io_t io = { fake_send, fake_recv, &m };
    const char *got;
    int failed = -1;

    memset(&m, 0, sizeof(m));
    m.is = is;
    got = probe_dialog(&io, kind, &failed);

    if ((got == NULL) != (want == NULL) || (got != NULL && strcmp(got, want) != 0) ||
            failed != want_failed || strcmp(m.log, log) != 0) {
        fprintf(stderr, "FAIL: %s: role %s (want %s), failed %d (want %d), wrote %s "
                "(want %s)\n", what, got ? got : "(none)", want ? want : "(none)", failed,
                want_failed, m.log, log);
        fail = 1;
        return;
    }

    printf("ok: %s\n", what);
}

static void check_dialogs(void) {
    fake_modem_t m;
    probe_io_t io = { fake_send, fake_recv, &m };
    fake_cfg_t c;
    int failed;

    check_dialog("a DIAG port answers the first request", F_DIAG, PROBE_DIAG_AT, "diag", 0,
            SENT_VERNO);
    check_dialog("a DIAG port that needs a resync gets the flag in its own transfer",
            F_DIAG_FLAG, PROBE_DIAG_AT, "diag", 0, SENT_VERNO SENT_FLAG SENT_VERNO);
    check_dialog("a DIAG reply that comes while AT is asked still counts", F_DIAG_LATE,
            PROBE_DIAG_AT, "diag", 0, SENT_VERNO SENT_FLAG SENT_VERNO SENT_AT);
    check_dialog("a DIAG reply behind a flood of old data is found", F_FLOOD, PROBE_DIAG_AT,
            "diag", 0, SENT_VERNO);
    check_dialog("an AT port with no interrupt endpoint is found after DIAG is asked", F_AT,
            PROBE_DIAG_AT, "at", 0, SENT_VERNO SENT_FLAG SENT_VERNO SENT_AT);
    check_dialog("an AT port is asked for AT alone", F_AT, PROBE_AT, "at", 0, SENT_AT);
    check_dialog("an AT port may answer ERROR", F_AT_ERROR, PROBE_AT, "at", 0, SENT_AT);
    check_dialog("an AT port that lost the first write answers the second", F_AT_SECOND,
            PROBE_AT, "at", 0, SENT_AT SENT_AT);
    check_dialog("an answer split over two reads is put together", F_AT_SPLIT, PROBE_AT,
            "at", 0, SENT_AT SENT_AT);
    check_dialog("an OK that came before AT was asked doesn't count", F_OK_EARLY,
            PROBE_DIAG_AT, NULL, 0, SENT_VERNO SENT_FLAG SENT_VERNO SENT_AT SENT_AT);
    check_dialog("a silent port has no role", F_SILENT, PROBE_DIAG_AT, NULL, 0,
            SENT_VERNO SENT_FLAG SENT_VERNO SENT_AT SENT_AT);
    check_dialog("a port that takes no writes has no role", F_STALLED, PROBE_DIAG_AT, NULL,
            0, SENT_VERNO SENT_FLAG SENT_VERNO SENT_AT SENT_AT);
    check_dialog("a port that echoes has no role", F_ECHO, PROBE_DIAG_AT, NULL, 0,
            SENT_VERNO SENT_FLAG SENT_VERNO SENT_AT SENT_AT);
    check_dialog("a port that answers with bad CRCs has no role", F_BAD_CRC, PROBE_DIAG_AT,
            NULL, 0, SENT_VERNO SENT_FLAG SENT_VERNO SENT_AT SENT_AT);
    check_dialog("a port that never stops sending NMEA has no role", F_NMEA, PROBE_AT, NULL,
            0, SENT_AT SENT_AT);
    check_dialog("a modem that goes away on a write isn't silent", F_GONE, PROBE_DIAG_AT,
            NULL, 1, SENT_VERNO);
    check_dialog("a modem that goes away on a read isn't silent", F_GONE_LATER, PROBE_AT,
            NULL, 1, SENT_AT);

    /* The time a silent interface can take */
    fake_cfg(&c, rc400l_ifs, NIFS(rc400l_ifs));
    check(probe_worst_ms(&c.alt[2], PROBE_DIAG_AT) == 1000 &&
            probe_worst_ms(&c.alt[3], PROBE_AT) == 800, "the worst case is 1 s for DIAG and "
            "AT, and 0.8 s for AT with a line state request");
    memset(&m, 0, sizeof(m));
    probe_dialog(&io, PROBE_DIAG_AT, &failed);
    check(m.given > 0 && m.given <= 1000 && m.max_send <= USBSERIAL_PROBE_AT_MS,
            "a silent port is waited on no longer than that");
}

/* A device for settle_roles: what each interface is, and how often it was asked */
typedef struct {
    settle_t state[FAKE_IFS];
    const char *role[FAKE_IFS];
    int busy_for[FAKE_IFS];     /* this many tries find it busy */
    int asked[FAKE_IFS];
    int total;
    int slow_ms;                /* what a probe takes */
} fake_dev_t;

static settle_t fake_ask(void *aux, const struct libusb_interface_descriptor *id, int kind,
        const char **role) {
    fake_dev_t *d = (fake_dev_t *) aux;
    int n = id->bInterfaceNumber;

    (void) kind;
    d->asked[n]++;
    d->total++;
    if (d->slow_ms)
        usleep((useconds_t) d->slow_ms * 1000);

    if (d->busy_for[n] > 0) {
        d->busy_for[n]--;
        return SETTLE_BUSY;
    }

    if (d->state[n] == SETTLE_DONE)
        *role = d->role[n];
    return d->state[n];
}

static int role_is(const settled_t *st, const char *want) {
    return want == NULL ? st->role == NULL : st->role != NULL && strcmp(st->role, want) == 0;
}

static void settle_one(const probe_key_t *key, fake_cfg_t *c, const usbserial_model_t *model,
        uint32_t ifmask, int ms, int wait_ms, probe_try_t ask, fake_dev_t *d, settled_t *st) {
    settle_dev_t sd;

    memset(&sd, 0, sizeof(sd));
    sd.key = *key;
    sd.cd = &c->cd;
    sd.model = model;
    sd.ifmask = ifmask;
    sd.ask = ask;
    sd.aux = d;
    settle_roles(&sd, 1, mono_ms() + (uint64_t) ms, wait_ms);
    memcpy(st, sd.st, sizeof(sd.st));
}

static void check_settle(void) {
    const usbserial_model_t *qc = usbserial_find_model(0x05c6, 0x9999);
    probe_key_t key = { 1, 10, 0x05c6, 0x9999 };
    settled_t st[USBSERIAL_MAX_IFACES];
    fake_cfg_t c;
    fake_dev_t d;
    int k;

#define SETTLE(mask, ms, wait, ask) \
    settle_one(&key, &c, qc, mask, ms, wait, ask, &d, st)

    fake_cfg(&c, rc400l_ifs, NIFS(rc400l_ifs));
    memset(&d, 0, sizeof(d));
    for (k = 2; k < 6; k++)
        d.state[k] = SETTLE_DONE;
    d.role[2] = "diag";
    d.role[3] = d.role[4] = "at";       /* if05 is silent */

    SETTLE(0, 5000, 0, NULL);
    check(d.total == 0 && st[2].role == NULL && st[2].state == SETTLE_OPEN,
            "without probing nothing is asked, and the interface is still open");

    SETTLE(1u << 3, 5000, 0, fake_ask);
    check(d.total == 1 && d.asked[3] == 1 && role_is(&st[3], "at") &&
            st[2].state == SETTLE_NONE, "opening a named interface asks that one only");

    SETTLE(0, 5000, 0, fake_ask);
    check(role_is(&st[2], "diag") && role_is(&st[3], "at") && role_is(&st[4], "at") &&
            role_is(&st[5], NULL) && st[5].state == SETTLE_DONE,
            "an unlisted modem in the RC400L's layout has diag, at, at and a silent port");
    check(role_is(&st[7], "qmi") && st[7].state == SETTLE_NONE && d.asked[7] == 0 &&
            d.asked[6] == 0 && d.asked[1] == 0 && d.asked[0] == 0,
            "its QMI, ADB and RNDIS interfaces are never asked");
    check(d.asked[3] == 1, "the named interface isn't asked again");

    d.total = 0;
    SETTLE(0, 5000, 0, fake_ask);
    check(d.total == 0 && role_is(&st[2], "diag") && st[5].state == SETTLE_DONE,
            "a second enumeration asks nothing, not even the silent port");
    SETTLE(0, 5000, 0, NULL);
    check(role_is(&st[2], "diag") && role_is(&st[4], "at"),
            "listing without probing has what an earlier probe found");

    key.addr = 11;
    SETTLE(1u << 2, 5000, 0, fake_ask);
    check(d.total == 1, "the same model at another address is asked for itself");
    key.addr = 10;
    key.bus = 2;
    SETTLE(1u << 2, 5000, 0, fake_ask);
    check(d.total == 2, "and on another bus");
    key.bus = 1;
    key.pid = 0x9998;
    SETTLE(1u << 2, 5000, 0, fake_ask);
    check(d.total == 3, "and as another product");
    key.vid = 0x2c7c;
    SETTLE(1u << 2, 5000, 0, fake_ask);
    check(d.total == 4, "or another vendor");
    key.vid = 0x05c6;

    /* A listed model, whatever its descriptors say */
    for (k = 0; k < (int) (sizeof(models) / sizeof(models[0])); k++) {
        probe_key_t mk = { 1, 20, models[k].vid, models[k].pid };
        d.total = 0;
        settle_one(&mk, &c, &models[k], 0, 5000, 0, fake_ask, &d, st);
        if (d.total != 0) {
            fprintf(stderr, "FAIL: %s was probed\n", models[k].name);
            fail = 1;
        }
    }
    printf("ok: no listed model is probed\n");

    /* Two helpers at once: the other one is asking the DIAG interface */
    key.addr = 30;
    memset(d.asked, 0, sizeof(d.asked));
    d.busy_for[2] = 1000;
    SETTLE(0, 5000, 0, fake_ask);
    check(st[2].state == SETTLE_BUSY && st[2].role == NULL && d.asked[2] == 1 &&
            role_is(&st[3], "at"), "a busy interface is left open, and the rest are asked");
    d.busy_for[2] = 2;
    SETTLE(0, 5000, 2000, fake_ask);
    check(role_is(&st[2], "diag") && d.asked[2] == 4 && d.asked[3] == 1,
            "it is tried again until the other program lets go");

    key.addr = 31;
    d.busy_for[2] = 1000;
    {
        uint64_t t0 = mono_ms();
        SETTLE(0, 5000, 200, fake_ask);
        check(st[2].state == SETTLE_BUSY && mono_ms() - t0 >= 150 &&
                mono_ms() - t0 < 2000 && d.busy_for[2] < 999,
                "a program that keeps it is waited for only so long");
    }
    d.busy_for[2] = 0;
    SETTLE(0, 5000, 0, fake_ask);
    check(role_is(&st[2], "diag"), "and the next enumeration settles it");

    key.addr = 32;
    d.state[2] = SETTLE_OPEN;
    d.state[3] = SETTLE_DRIVER;
    memset(d.asked, 0, sizeof(d.asked));
    d.busy_for[4] = 2;
    SETTLE(0, 5000, 1000, fake_ask);
    check(st[2].state == SETTLE_OPEN && d.asked[2] == 1 && st[3].state == SETTLE_DRIVER &&
            d.asked[3] == 1, "one that failed, or has a host driver, is asked once");
    d.state[2] = d.state[3] = SETTLE_DONE;
    SETTLE(0, 5000, 0, fake_ask);
    check(role_is(&st[2], "diag") && role_is(&st[3], "at"),
            "and neither is remembered as silent");

    /* Interfaces: 1000, 800, 800 and 800 ms at worst */
    key.addr = 33;
    memset(d.asked, 0, sizeof(d.asked));
    SETTLE(0, 900, 0, fake_ask);
    check(d.asked[2] == 0 && st[2].state == SETTLE_LATE && d.asked[3] == 1,
            "an interface whose worst case doesn't fit in the time left waits its turn");
    SETTLE(0, 0, 0, fake_ask);
    check(d.asked[2] == 0 && st[2].state == SETTLE_LATE && role_is(&st[3], "at"),
            "with no time left nothing is asked");
    SETTLE(0, 0, 0, NULL);
    check(st[2].state == SETTLE_OPEN, "which isn't what an interface nobody wants looks like");
    d.busy_for[2] = 1000;
    d.slow_ms = 600;
    SETTLE(1u << 2, 1500, 1500, fake_ask);
    check(d.asked[2] == 1 && st[2].state == SETTLE_BUSY,
            "a busy one with no time for another try is still busy");
    d.busy_for[2] = d.slow_ms = 0;

    /* Three silent interfaces take 2550 of the device's 3000 ms, and the AT port behind
     * them may need 800 */
    {
        settle_dev_t sd;
        memset(&sd, 0, sizeof(sd));
        key.addr = 35;
        sd.key = key;
        sd.cd = &c.cd;
        sd.model = qc;
        sd.ask = fake_ask;
        sd.aux = &d;
        d.role[2] = d.role[3] = d.role[4] = NULL;
        d.role[5] = "at";
        d.slow_ms = 850;
        settle_open(&sd, 0);
        check(role_is(&sd.st[5], "at"),
                "opening a device gets to the port behind its silent ones");

        /* Nothing is learned from a busy one, so asking again gets no further */
        key.addr = 36;
        sd.key = key;
        for (k = 2; k < 5; k++)
            d.busy_for[k] = 1000;
        d.total = 0;
        settle_open(&sd, 0);
        check(d.total == 6 && sd.st[5].state == SETTLE_LATE,
                "and gives up after a round that got no further");
        memset(d.busy_for, 0, sizeof(d.busy_for));
        d.slow_ms = 0;
    }

    /* 90f0 from its map: nothing for the IPC router, and QMI from its endpoints */
    {
        const usbserial_model_t *m = usbserial_find_model(0x05c6, 0x90f0);
        static const char *const want[] = { NULL, NULL, "qmi", NULL, "diag", "at", NULL, NULL };
        int qmi_if, ok = 1;

        fake_cfg(&c, qc_90f0_ifs, NIFS(qc_90f0_ifs));
        qmi_if = qmi_ifnum(m, &c.cd);
        for (k = 0; k < NIFS(qc_90f0_ifs); k++) {
            const char *r = port_role(m, &c.alt[k], qmi_if);
            ok = ok && (want[k] == NULL ? r == NULL : r != NULL && strcmp(r, want[k]) == 0);
        }
        check(ok, "a 90f0 modem's DIAG is if04, not the IPC router on if03");
    }

    /* C505, in a vendor's unlisted model since its own vendor isn't admitted */
    key.addr = 34;
    fake_cfg(&c, c505_ifs, NIFS(c505_ifs));
    memset(&d, 0, sizeof(d));
    d.state[0] = d.state[1] = d.state[2] = SETTLE_DONE;
    d.role[0] = d.role[2] = "at";
    d.role[1] = "diag";
    SETTLE(0, 5000, 0, fake_ask);
    check(role_is(&st[0], "at") && role_is(&st[1], "diag") && role_is(&st[2], "at"),
            "the C505's layout is at, diag, at");
    check(config_roles(&c.cd, qc) == 0 && config_probes(&c.cd, qc) == 3,
            "a device with no role known yet still counts as one that can be served");

    /* The oldest results make room */
    for (k = 0; k < (int) PROBED_MAX; k++) {
        probe_key_t mk = { 3, (uint8_t) k, 0x05c6, 0x9999 };
        probed_put(&mk, 0, "at");
    }
    {
        probe_key_t mk = { 3, 0, 0x05c6, 0x9999 };
        const char *r = NULL;
        check(probed_get(&mk, 0, &r) && r != NULL && !probed_get(&key, 0, &r),
                "a full table of results drops the oldest");
    }
#undef SETTLE
}

#ifdef __linux__
/* sysfs in a folder: an interface with a driver, one with none, one a program has */
static void check_sysfs_drivers(void) {
    static const fake_if_t ifs[] = {
        { 0xff, 0xff, 0xff, 1, 0, 0, PROBE_DIAG_AT },
        { 0xff, 0x00, 0x00, 1, 10, 0, PROBE_AT },
        { 0xff, 0x00, 0x00, 1, 10, 0, PROBE_AT },
    };
    static const char *const links[] = { "../../bus/usb/drivers/option", NULL,
        "../../bus/usb/drivers/usbfs" };
    static const uint8_t ports[] = { 7, 2, 12 };
    char root[] = "/tmp/usbserial-test-XXXXXX";
    char path[320], name[64], node[320];
    int driver[USBSERIAL_MAX_IFACES] = { 7, 7, 7 };
    fake_cfg_t c;
    int i, ok;

    check(sysfs_name(3, ports, 3, name, sizeof(name)) && strcmp(name, "3-7.2.12") == 0,
            "a device behind hubs has each port in its sysfs name");
    check(!sysfs_name(3, ports, 0, name, sizeof(name)) &&
            !sysfs_name(3, ports, LIBUSB_ERROR_OVERFLOW, name, sizeof(name)) &&
            !sysfs_name(3, ports, 3, name, 8), "a root hub has none, nor one that doesn't fit");

    fake_cfg(&c, ifs, 3);
    c.cd.bConfigurationValue = 2;
    if (mkdtemp(root) == NULL) {
        check(0, "a folder for sysfs");
        return;
    }
    snprintf(node, sizeof(node), "%s/node", root);
    for (i = 0; i < 3; i++) {
        snprintf(path, sizeof(path), "%s/3-7:2.%d", root, i);
        ok = mkdir(path, 0700) == 0;
        strcat(path, "/driver");
        if (links[i] != NULL)
            ok = ok && symlink(links[i], path) == 0;
        if (!ok)
            check(0, "an interface in it");
    }

    check(sysfs_drivers(root, "3-7", node, &c.cd, driver) && driver[0] == 1 &&
            driver[1] == -1 && driver[2] == -1,
            "a device that can't be opened has only its host drivers known");
    if ((i = open(node, O_CREAT | O_WRONLY, 0600)) >= 0)
        close(i);
    check(sysfs_drivers(root, "3-7", node, &c.cd, driver) && driver[0] == 1 &&
            driver[1] == 0 && driver[2] == 0,
            "a host driver counts, and a program that has the interface doesn't");
    check(!sysfs_drivers(root, "3-8", node, &c.cd, driver),
            "a device sysfs doesn't have is opened to tell");
    c.cd.bConfigurationValue = 1;
    check(!sysfs_drivers(root, "3-7", node, &c.cd, driver),
            "and so is one in another configuration");

    unlink(node);
    for (i = 0; i < 3; i++) {
        snprintf(path, sizeof(path), "%s/3-7:2.%d/driver", root, i);
        unlink(path);
        *strrchr(path, '/') = '\0';
        rmdir(path);
    }
    rmdir(root);
}
#endif

#define NDEVS 5

static void fake_enum_cb(const usbserial_portinfo_t *info, void *aux) {
    ((usbserial_portinfo_t *) aux)[info->ifnum] = *info;
}

/* Several modems in one enumeration, each with a DIAG and an AT port */
static void check_settle_many(void) {
    static const fake_if_t ifs[] = {
        { 0xff, 0xff, 0xff, 1, 0, 0, PROBE_DIAG_AT },
        { 0xff, 0x00, 0x00, 1, 10, 0, PROBE_AT },
    };
    settle_dev_t sd[NDEVS];
    fake_dev_t d[NDEVS];
    usbserial_portinfo_t info[2];
    fake_cfg_t c;
    uint64_t t0;
    int k, bad = 0;

    fake_cfg(&c, ifs, 2);
    memset(sd, 0, sizeof(sd));
    memset(d, 0, sizeof(d));
    for (k = 0; k < NDEVS; k++) {
        probe_key_t key = { 4, (uint8_t) (10 + k), 0x05c6, 0x9999 };
        sd[k].key = key;
        sd[k].cd = &c.cd;
        sd[k].model = usbserial_find_model(0x05c6, 0x9999);
        sd[k].ask = fake_ask;
        sd[k].aux = &d[k];
        d[k].state[0] = d[k].state[1] = SETTLE_DONE;
        d[k].role[0] = "diag";
        d[k].role[1] = "at";
        d[k].busy_for[1] = k < NDEVS - 1 ? 100000 : 0;
    }

    /* All but the last have an AT port that another program keeps */
    t0 = mono_ms();
    settle_roles(sd, NDEVS, t0 + USBSERIAL_PROBE_ENUM_MS, USBSERIAL_PROBE_BUSY_MS);
    t0 = mono_ms() - t0;
    for (k = 0; k < NDEVS; k++) {
        if (!role_is(&sd[k].st[0], "diag") || (k < NDEVS - 1 ?
                    sd[k].st[1].state != SETTLE_BUSY || d[k].asked[1] < 3 :
                    !role_is(&sd[k].st[1], "at")))
            bad = 1;
    }
    check(!bad, "ports kept by other programs don't keep the modems after them from being asked");
    check(t0 < 2 * USBSERIAL_PROBE_BUSY_MS, "and are waited for together, not one after another");

    /* One that is let go is settled by the same enumeration */
    d[0].busy_for[1] = 2;
    settle_roles(sd, NDEVS, mono_ms() + USBSERIAL_PROBE_ENUM_MS, 500);
    check(role_is(&sd[0].st[1], "at") && sd[1].st[1].state == SETTLE_BUSY,
            "one that's let go is settled, whichever modem it's on");

    /* Slow modems first: each has had 2.5 s of its 3 */
    for (k = 0; k < NDEVS; k++) {
        sd[k].key.addr = (uint8_t) (20 + k);
        sd[k].used_ms = k < NDEVS - 1 ? USBSERIAL_PROBE_DEV_MS - 500 : 0;
        d[k].total = d[k].busy_for[1] = 0;
        d[k].slow_ms = 20;
    }
    settle_roles(sd, NDEVS, mono_ms() + USBSERIAL_PROBE_ENUM_MS, 0);
    check(d[0].total == 0 && sd[0].st[0].state == SETTLE_LATE && d[NDEVS - 1].total == 2,
            "a modem that has used its time up leaves the others theirs");
    check(sd[NDEVS - 1].used_ms >= 40, "the time a modem's probes take is counted");

    /* What the callers are told of each; sd's aux isn't a USB handle */
    sd[0].aux = sd[1].aux = NULL;
    memset(info, 0, sizeof(info));
    check(enum_device(&sd[0], fake_enum_cb, info) == 2 && info[0].role == NULL &&
            info[0].late && !info[0].busy && info[0].maybe_diag && info[1].late &&
            !info[1].maybe_diag, "an interface not reached is passed as late, and only one "
            "with no interrupt endpoint as maybe DIAG");
    sd[1].st[0].state = SETTLE_BUSY;
    sd[1].st[1].state = SETTLE_OPEN;
    enum_device(&sd[1], fake_enum_cb, info);
    check(info[0].busy && !info[0].late && info[0].maybe_diag && !info[1].late &&
            !info[1].busy, "a busy one as busy, and one not to be asked as neither");
    sd[1].st[0].state = SETTLE_DONE;
    sd[1].st[0].role = "at";
    sd[1].st[1].state = SETTLE_DONE;
    sd[1].st[1].role = NULL;
    memset(info, 0, sizeof(info));
    check(enum_device(&sd[1], fake_enum_cb, info) == 1 && !info[0].maybe_diag,
            "one that answered is not maybe DIAG, and a silent one isn't passed");
    sd[1].st[1].role = "at";
    sd[1].drivers_known = 1;
    sd[1].driver[0] = 1;
    sd[1].driver[1] = 0;
    memset(info, 0, sizeof(info));
    check(enum_device(&sd[1], fake_enum_cb, info) == 2 && info[0].driver == 1 &&
            info[1].driver == 0, "drivers found without opening the modem are passed on");
}

/* Vendor ids that are on more than modems */
static void check_mixed_vendors(void) {
    static const uint16_t vids[] = { 0x413c, 0x0489 };
    fake_cfg_t c;
    size_t i;

    for (i = 0; i < 2; i++) {
        const usbserial_model_t *m = usbserial_find_model(vids[i], 0x9999);
        char what[128];

#define KINDS(text, f) \
        snprintf(what, sizeof(what), "%s: %s", m->name, text); \
        check_kinds(what, m, f, NIFS(f), 0)

        KINDS("a Bluetooth adapter is never probed", bluetooth_ifs);
        KINDS("nor is one with a vendor's class", vendor_bluetooth_ifs);
        KINDS("nor is one with a modem's interfaces too", odd_bluetooth_ifs);
        KINDS("nor is a device with nothing of a modem", no_modem_ifs);
        KINDS("a port beside one with a role from its class is", role_ifs);
        KINDS("a port beside MBIM is", mbim_ifs);
        KINDS("a port beside QMI is", qmi_ifs);
        KINDS("ports are where one has CDC descriptors", cdc_port_ifs);
#undef KINDS

        fake_cfg(&c, bluetooth_ifs, NIFS(bluetooth_ifs));
        check(config_roles(&c.cd, m) == 0 && config_probes(&c.cd, m) == 0,
                "and a Bluetooth adapter isn't listed as a modem");
    }

    check_kinds("no vendor's Bluetooth adapter is probed", usbserial_find_model(0x05c6, 0x9999),
            odd_bluetooth_ifs, NIFS(odd_bluetooth_ifs), 0);
}

static void check_probe(void) {
    const usbserial_model_t *qc = usbserial_find_model(0x05c6, 0x9999);
    size_t i;

    check_kinds("the RC400L's layout on an unlisted model", qc, rc400l_ifs,
            NIFS(rc400l_ifs), 0);
    check_kinds("the C505's layout", qc, c505_ifs, NIFS(c505_ifs), 0);
    check_kinds("interfaces with a role, no bulk pair or another class", qc, odd_ifs,
            NIFS(odd_ifs), 0);
    check_kinds("a vendor that isn't admitted is never probed",
            usbserial_find_model(0x1a8d, 0x100d), c505_ifs, NIFS(c505_ifs), 1);
    check_kinds("a 90f0 modem is never probed", usbserial_find_model(0x05c6, 0x90f0),
            qc_90f0_ifs, NIFS(qc_90f0_ifs), 1);
    check_kinds("a single interface (a boot loader) is never probed", qc, &c505_ifs[1], 1, 1);
    for (i = 0; i < sizeof(models) / sizeof(models[0]); i++) {
        char what[128];
        snprintf(what, sizeof(what), "the %s is never probed", models[i].name);
        check_kinds(what, &models[i], rc400l_ifs, NIFS(rc400l_ifs), 1);
        check_kinds(what, &models[i], c505_ifs, NIFS(c505_ifs), 1);
    }

    check_replies();
    check_dialogs();
    check_settle();
#ifdef __linux__
    check_sysfs_drivers();
#endif
    check_settle_many();
    check_mixed_vendors();
}

int main(void) {
    /* VERNO: cmd 0x00, CRC 0xf078 little-endian, closing flag */
    static const uint8_t resync_verno[] = { 0x7e, 0x00, 0x78, 0xf0, 0x7e };
    static const uint8_t verno[] = { 0x00, 0x78, 0xf0, 0x7e };
    static const uint8_t two[] = { 0x00, 0x78, 0xf0, 0x7e, 0x7c, 0x93, 0x49, 0x7e };
    static const uint8_t flags_frame[] = { 0x7e, 0x7e, 0x00, 0x78, 0xf0, 0x7e };
    static const uint8_t partial[] = { 0x4b, 0x12, 0x00 };
    /* resync + VERNO wrapping the ring's end, then a second frame:
     * [8] flag, [9] [0] [1] [2] VERNO, [3] .. [6] the next frame */
    static const uint8_t ring[] = { 0x78, 0xf0, 0x7e, 0x00, 0x78, 0xf0, 0x7e, 0xaa, 0x7e, 0x00 };

    /* The open-time case: resync and first command queued together */
    static const size_t w1[] = { 1, 4 };
    check_split("a resync flag queued with a frame goes out alone, then the frame",
            resync_verno, sizeof(resync_verno), 0, sizeof(resync_verno), w1, 2);

    static const size_t w2[] = { 4 };
    check_split("a frame alone is one transfer", verno, sizeof(verno), 0, sizeof(verno),
            w2, 1);

    static const size_t w3[] = { 4, 4 };
    check_split("two queued frames are two transfers", two, sizeof(two), 0, sizeof(two),
            w3, 2);

    static const size_t w4[] = { 1, 1, 4 };
    check_split("each leading flag goes out alone", flags_frame, sizeof(flags_frame), 0,
            sizeof(flags_frame), w4, 3);

    static const size_t w5[] = { 3 };
    check_split("a frame with no closing flag yet goes out as queued", partial,
            sizeof(partial), 0, sizeof(partial), w5, 1);

    static const size_t w6[] = { 1, 4, 4 };
    check_split("the split holds across the ring's wrap", ring, sizeof(ring), 8, 9, w6, 3);

    check_roles();
    check_probe();

    if (diag_xfer_len(verno, sizeof(verno), 0, 0) != 0) {
        fprintf(stderr, "FAIL: an empty queue sends nothing\n");
        fail = 1;
    } else {
        printf("ok: an empty queue sends nothing\n");
    }

    return fail;
}
#endif
