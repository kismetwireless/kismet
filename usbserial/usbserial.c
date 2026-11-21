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
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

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
 * answer AT (ff/00/00), if06 is ADB and if07 is QMI / RmNet (ff/ff/ff again, so
 * the descriptors can't tell it from DIAG). Only the first AT port is claimed.
 * DIAG is silent while a program on the hotspot itself holds the diag channel. */
static const usbserial_role_t orbic_rc400l_roles[] = {
    { 2, "diag" },
    { 3, "at" },
    { 0, NULL },
};

/* Models known here only for their QMI interface */
static const usbserial_role_t qmi_only_roles[] = {
    { 0, NULL },
};

static const usbserial_model_t models[] = {
    { 0x1bc7, 0x1040, "Telit LM960A18", telit_lm960_roles },
    { 0x05c6, 0xf622, "Orbic RC400L", orbic_rc400l_roles },
    { 0x0e8d, 0x7127, "Fibocom FM350-GL", fibocom_fm350_roles },
    { 0x2c7c, 0x0121, "Quectel EC21", quectel_roles },
    { 0x2c7c, 0x0125, "Quectel EC25 / EG25-G", quectel_roles },
    { 0x2c7c, 0x0191, "Quectel EG91", quectel_roles },
    { 0x2c7c, 0x0195, "Quectel EG95", quectel_roles },
    { 0x2c7c, 0x0296, "Quectel BG96", quectel_roles },
    { 0x2c7c, 0x0306, "Quectel EP06 / EG06 / EM06", quectel_roles },
    { 0x2c7c, 0x0512, "Quectel EG12 / EM12 / EG18", quectel_roles },
    { 0x2c7c, 0x0800, "Quectel RM500Q / RM502Q", quectel_roles },
    { 0x2c7c, 0x0801, "Quectel RM520N", quectel_roles },
    { 0x1e0e, 0x9001, "SIMCom SIM8200 / SIM8202", qmi_only_roles },
    { 0x2cb7, 0x0104, "Fibocom FM101-GL", qmi_only_roles },
    { 0x1199, 0x9091, "Sierra Wireless EM7511", qmi_only_roles },
};

#define CDC_SET_CONTROL_LINE_STATE  0x22
#define CDC_LINE_DTR                0x01
#define CDC_LINE_RTS                0x02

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
 * with roles read from its interface descriptors.  The table is always consulted
 * first, so a measured map (the FM350-GL's META port) is never second-guessed.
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
 * such an interface is only served from a measured map. */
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
        q->serial = model_role(model, id) != NULL;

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

static int device_roles(libusb_device *d, const usbserial_model_t *model) {
    struct libusb_config_descriptor *cd = NULL;
    int n;

    if (model->roles != NULL)
        return 1;

    if (libusb_get_active_config_descriptor(d, &cd) != 0)
        return 0;

    n = config_roles(cd, model);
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

        if (libusb_get_device_descriptor(list[i], &dd) != 0)
            continue;

        if ((model = usbserial_find_model(dd.idVendor, dd.idProduct)) == NULL ||
                device_roles(list[i], model) == 0)
            continue;

        fprintf(out, "%04x:%04x bus %u addr %u  %s\n", dd.idVendor, dd.idProduct,
                libusb_get_bus_number(list[i]), libusb_get_device_address(list[i]),
                model->name);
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

int usbserial_enum(usbserial_enum_cb_t cb, void *aux) {
    libusb_context *ctx = NULL;
    libusb_device **list = NULL;
    ssize_t n, i;
    int found = 0;

    if (libusb_init(&ctx) != 0)
        return -1;

    if ((n = libusb_get_device_list(ctx, &list)) < 0) {
        libusb_exit(ctx);
        return -1;
    }

    for (i = 0; i < n; i++) {
        struct libusb_device_descriptor dd;
        struct libusb_config_descriptor *cd = NULL;
        libusb_device_handle *h = NULL;
        const usbserial_model_t *model;
        int f, qmi_if;

        if (libusb_get_device_descriptor(list[i], &dd) != 0)
            continue;

        if ((model = usbserial_find_model(dd.idVendor, dd.idProduct)) == NULL)
            continue;

        if (libusb_get_active_config_descriptor(list[i], &cd) != 0)
            continue;

        qmi_if = qmi_ifnum(model, cd);

        /* Only to ask about host drivers; opening doesn't disturb them */
        if (libusb_open(list[i], &h) != 0)
            h = NULL;

        for (f = 0; f < cd->bNumInterfaces; f++) {
            const struct libusb_interface_descriptor *id;
            usbserial_portinfo_t info;
            const char *role;

            if (cd->interface[f].num_altsetting < 1)
                continue;

            id = &cd->interface[f].altsetting[0];

            if ((role = port_role(model, id, qmi_if)) == NULL)
                continue;

            memset(&info, 0, sizeof(info));
            info.vid = dd.idVendor;
            info.pid = dd.idProduct;
            info.bus = libusb_get_bus_number(list[i]);
            info.addr = libusb_get_device_address(list[i]);
            info.model = model->name;
            info.ifnum = id->bInterfaceNumber;
            info.role = role;
            info.cls = id->bInterfaceClass;
            info.sub = id->bInterfaceSubClass;
            info.prot = id->bInterfaceProtocol;
            info.driver = iface_driver(h, id->bInterfaceNumber);

            if (cb != NULL)
                cb(&info, aux);
            found++;
        }

        if (h != NULL)
            libusb_close(h);
        libusb_free_config_descriptor(cd);
    }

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
    ssize_t n, i;
    int r, f, x, qmi_if;

    if ((dev = (usbserial_dev_t *) calloc(1, sizeof(*dev))) == NULL) {
        snprintf(err, errlen, "out of memory");
        errno = ENOMEM;
        return NULL;
    }

    pthread_mutex_init(&dev->lock, NULL);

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

    for (i = 0; i < n && match == NULL; i++) {
        struct libusb_device_descriptor dd;
        const usbserial_model_t *model;

        if (libusb_get_device_descriptor(list[i], &dd) != 0)
            continue;

        if (vid != 0 && (dd.idVendor != vid || dd.idProduct != pid))
            continue;

        if (bus >= 0 && libusb_get_bus_number(list[i]) != bus)
            continue;

        if (addr >= 0 && libusb_get_device_address(list[i]) != addr)
            continue;

        if ((model = usbserial_find_model(dd.idVendor, dd.idProduct)) == NULL ||
                device_roles(list[i], model) == 0)
            continue;

        dev->model = model;
        match = list[i];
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

    /* On Linux the option driver owns these interfaces; take them back from it while
     * we hold them */
    if (flags & USBSERIAL_DETACH)
        libusb_set_auto_detach_kernel_driver(dev->handle, 1);

    qmi_if = qmi_ifnum(dev->model, cd);

    for (f = 0; f < cd->bNumInterfaces && dev->num_ports < USBSERIAL_MAX_PORTS; f++) {
        const struct libusb_interface_descriptor *id;
        usbserial_port_t *port;
        const char *role;
        int named;

        if (cd->interface[f].num_altsetting < 1)
            continue;

        id = &cd->interface[f].altsetting[0];

        if ((role = port_role(dev->model, id, qmi_if)) == NULL)
            continue;

        named = ifmask != 0 && id->bInterfaceNumber < 32 &&
            (ifmask & (1u << id->bInterfaceNumber));

        if (ifmask != 0 && !named)
            continue;

        /* The QMI interface only when asked for by number: opening every port
         * means every serial port */
        if (strcmp(role, "qmi") == 0 && !named)
            continue;

        port = &dev->ports[dev->num_ports];
        memset(port, 0, sizeof(*port));
        port->dev = dev;
        port->ifnum = id->bInterfaceNumber;
        port->role = role;
        port->one_frame = strcmp(role, "diag") == 0;
        port->qmi = strcmp(role, "qmi") == 0;

        if (port_endpoints(port, id) < 0)
            continue;

        /* Replies are announced on the interrupt endpoint */
        if (port->qmi && (port->ep_intr == 0 || port->intr_maxpkt == 0))
            continue;

        dev->num_ports++;
    }

    libusb_free_config_descriptor(cd);

    if (dev->num_ports == 0) {
        snprintf(err, errlen, "%s has none of its expected serial interfaces",
                dev->model->name);
        free_dev(dev);
        errno = ENODEV;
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

        /* Some modems drop QMI requests until DTR is up, and others refuse the
         * request; neither stops the port */
        if (port->qmi) {
            libusb_control_transfer(dev->handle,
                    LIBUSB_REQUEST_TYPE_CLASS | LIBUSB_RECIPIENT_INTERFACE | LIBUSB_ENDPOINT_OUT,
                    CDC_SET_CONTROL_LINE_STATE, CDC_LINE_DTR | CDC_LINE_RTS, port->ifnum,
                    NULL, 0, 1000);
            continue;
        }

        if (!port->acm)
            continue;

        /* Raise DTR / RTS as a host serial driver does on open; some firmware won't
         * answer on the AT ports until it sees DTR */
        r = libusb_control_transfer(dev->handle,
                LIBUSB_REQUEST_TYPE_CLASS | LIBUSB_RECIPIENT_INTERFACE | LIBUSB_ENDPOINT_OUT,
                CDC_SET_CONTROL_LINE_STATE, CDC_LINE_DTR | CDC_LINE_RTS, port->ifnum,
                NULL, 0, 1000);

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
#include <stdio.h>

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
    check_role("another 05c6 product still gets no role for ff/ff/ff", 0x05c6, 0x9999, 2,
            0xff, 0xff, 0xff, NULL);

    /* An unlisted model of an admitted vendor: roles from the descriptor triple */
    check_role("unlisted Quectel ff/ff/30 is diag", 0x2c7c, 0x0122, 0, 0xff, 0xff, 0x30,
            "diag");
    check_role("unlisted Quectel ff/00/40 is nmea", 0x2c7c, 0x0122, 1, 0xff, 0x00, 0x40,
            "nmea");
    check_role("FX3100 if02 ff/ff/40 is at", 0x1410, 0xb023, 2, 0xff, 0xff, 0x40, "at");
    check_role("FX3100 if03 ff/ff/30 is diag", 0x1410, 0xb023, 3, 0xff, 0xff, 0x30, "diag");

    /* Ambiguous triples are never guessed */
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

    if (diag_xfer_len(verno, sizeof(verno), 0, 0) != 0) {
        fprintf(stderr, "FAIL: an empty queue sends nothing\n");
        fail = 1;
    } else {
        printf("ok: an empty queue sends nothing\n");
    }

    return fail;
}
#endif
