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

/* Userspace USB serial ports over libusb, for devices whose serial interfaces
 * have no driver on the host, such as Quectel modems on macOS.  Each port is a
 * pair of bulk pipes; there is no baud rate or line discipline to emulate.
 *
 * A modem's QMI control channel is a port too, with the role "qmi", found
 * from the interface descriptors (see usbserial_qmi.h).  It is opened only
 * when named in an interface mask.  It doesn't use the bulk pipes: each frame
 * written goes as one control request, and each reply arrives as one rx
 * callback holding one whole QMUX frame. */

#ifndef __USBSERIAL_H__
#define __USBSERIAL_H__

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/types.h>

#include <libusb.h>

#define USBSERIAL_MAX_PORTS     8
#define USBSERIAL_RX_XFERS      4
#define USBSERIAL_RX_XFER_SIZE  16384
#define USBSERIAL_TX_XFER_SIZE  16384
#define USBSERIAL_TXQ_SIZE      (256 * 1024)

/* The probe that settles an interface whose descriptors name no role
 * (usbserial_probe_cb_t).  Each question's time covers its write and its reply;
 * DIAG and AT are each asked twice, so a silent interface costs at most 1 s, or
 * 0.6 s when only AT is asked, and 0.2 s more when it takes the line state
 * request.  An interface is only started when that still fits in its device's
 * time, and in the enumeration's; one that doesn't is passed as late.  An open gives
 * its device that time again for as long as each round settles more interfaces. */
#define USBSERIAL_PROBE_DIAG_MS 200
#define USBSERIAL_PROBE_AT_MS   300
#define USBSERIAL_PROBE_LINE_MS 200
#define USBSERIAL_PROBE_DEV_MS  3000
#define USBSERIAL_PROBE_ENUM_MS 5000
/* How long an enumeration, once it has asked every device, may go on trying the
 * interfaces another program has: longer than another helper's probe of one takes */
#define USBSERIAL_PROBE_BUSY_MS 1500

/* usbserial_open_ports flags: take interfaces from the host driver that owns
 * them, and give them back on close */
#define USBSERIAL_DETACH        0x01

typedef struct {
    uint8_t ifnum;
    const char *role;
} usbserial_role_t;

typedef struct {
    uint16_t vid;
    uint16_t pid;
    const char *name;
    /* Terminated by a NULL role.  NULL for a vendor's unlisted model: its roles come
     * from the interface descriptors (usbserial_iface_role), or from a probe */
    const usbserial_role_t *roles;
} usbserial_model_t;

/* One serial interface of an attached device, from usbserial_enum */
typedef struct {
    uint16_t vid;
    uint16_t pid;
    uint8_t bus;
    uint8_t addr;
    const char *model;
    uint8_t ifnum;
    /* NULL when only a probe can tell, and none has yet */
    const char *role;
    int cls;
    int sub;
    int prot;
    /* 1 when a host driver has the interface, 0 when none does, -1 when it
     * can't be told */
    int driver;
    /* 1 when another program had the interface, so it couldn't be probed */
    int busy;
    /* 1 when there was no time left to probe it; opening it does, and so does the
     * next enumeration.  Neither is set when the device wasn't to be probed. */
    int late;
    /* 1 when role is NULL and the interface may be DIAG; 0 when it's AT if anything */
    int maybe_diag;
} usbserial_portinfo_t;

typedef void (*usbserial_enum_cb_t)(const usbserial_portinfo_t *info, void *aux);

/* Whether usbserial_enum may write to a device to settle its interfaces' roles */
typedef int (*usbserial_probe_cb_t)(uint8_t bus, uint8_t addr, void *aux);

typedef struct usbserial_dev usbserial_dev_t;
typedef struct usbserial_port usbserial_port_t;

/* Data from the device; called on the event thread */
typedef void (*usbserial_rx_cb_t)(usbserial_port_t *port, const uint8_t *data,
        size_t len, void *aux);

/* The device stopped (unplugged, or a transfer failed); called once, on the
 * event thread */
typedef void (*usbserial_err_cb_t)(usbserial_dev_t *dev, const char *reason, void *aux);

/* The measured model, else the vendor's descriptor-roles entry when vid is a modem
 * vendor (pid 0, roles NULL), else NULL */
const usbserial_model_t *usbserial_find_model(uint16_t vid, uint16_t pid);

/* The role of one interface of a model, from its measured map, or for a vendor
 * entry from the interface class/subclass/protocol; NULL when it has none */
const char *usbserial_iface_role(const usbserial_model_t *model, uint8_t ifnum,
        uint8_t cls, uint8_t sub, uint8_t prot);

/* Print the known devices that are attached, one per line.  Never probes: a device
 * whose serial interfaces only a probe can tell apart is listed as such. */
int usbserial_list(FILE *out);

/* Call cb for each serial interface of each known device attached; returns the
 * number of interfaces, or -1 when USB can't be read.
 *
 * On an unlisted model, an interface with a bulk pair whose descriptors name no role
 * is asked for DIAG and AT when probe (NULL: for no device) returns nonzero for the
 * device.  Never probed: a listed model, an interface with a host driver or in use by
 * another program, a QMI interface, a device with a single interface, which is a modem
 * in its boot loader, one with a Bluetooth interface, and a Dell or Foxconn device that
 * nothing else says is a modem.  The answer, silence included, is kept for the life of the
 * process; a silent interface is left out.  One that is still to be settled is passed
 * with a NULL role, and the next enumeration tries it again. */
int usbserial_enum(usbserial_probe_cb_t probe, usbserial_enum_cb_t cb, void *aux);

/* Open a device and claim its serial interfaces.  vid/pid 0 picks the first known
 * model attached; a bus or addr of -1 matches any.  Returns NULL with err filled in. */
usbserial_dev_t *usbserial_open(uint16_t vid, uint16_t pid, int bus, int addr,
        char *err, size_t errlen);

/* As usbserial_open, claiming only the interfaces set in ifmask (bit n for
 * interface n; 0 for all of them).  Of those, an unlisted model's interfaces with no
 * known role are probed first, as in usbserial_enum, and left out when that finds none.
 * Without USBSERIAL_DETACH an interface a host driver owns isn't taken; with it, one
 * that would need a probe still isn't.  On failure errno is ENODEV when there's no such
 * device, EBUSY when a host driver has an interface that USBSERIAL_DETACH would take,
 * ENOTSUP when one has an interface that needs a probe, EAGAIN when another program has
 * claimed one, and EACCES without permission. */
usbserial_dev_t *usbserial_open_ports(uint16_t vid, uint16_t pid, int bus, int addr,
        uint32_t ifmask, int flags, char *err, size_t errlen);

/* Start transfers and the event thread */
int usbserial_start(usbserial_dev_t *dev, usbserial_rx_cb_t rx_cb,
        usbserial_err_cb_t err_cb, void *aux, char *err, size_t errlen);

/* Stop transfers, release the interfaces and free everything */
void usbserial_close(usbserial_dev_t *dev);

size_t usbserial_num_ports(usbserial_dev_t *dev);
usbserial_port_t *usbserial_get_port(usbserial_dev_t *dev, size_t n);
const char *usbserial_model_name(usbserial_dev_t *dev);

const char *usbserial_port_role(usbserial_port_t *port);
uint8_t usbserial_port_ifnum(usbserial_port_t *port);

/* Queue data for the device; returns the number of bytes queued, which is less
 * than len when the queue is full, or -1 once the device has stopped.  On a
 * "qmi" port the queue is split on the QMUX length, so it takes whole frames in
 * any number of writes; bytes that aren't part of a frame are dropped. */
ssize_t usbserial_write(usbserial_port_t *port, const uint8_t *data, size_t len);

/* Free space in a port's send queue */
size_t usbserial_tx_space(usbserial_port_t *port);

#endif
