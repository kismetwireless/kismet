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

/* A modem's QMI control channel over libusb: the parts that need no device.
 *
 * QMI doesn't use the interface's bulk pipes, which carry network data.  Each
 * request is one USB CDC SEND_ENCAPSULATED_COMMAND control transfer holding
 * one whole QMUX frame.  The modem announces each waiting reply with a
 * RESPONSE_AVAILABLE notification on the interface's interrupt endpoint, and
 * GET_ENCAPSULATED_RESPONSE fetches it, one frame per transfer.  One
 * notification can stand for several queued frames, so fetching repeats until
 * the modem has none left.  Most modems report that by stalling the request,
 * some return an empty reply, and some don't answer it at all until a reply is
 * queued.  Requests and fetches share the default control pipe, so a fetch
 * that only asks whether more is queued gives up quickly: left waiting on a
 * modem that doesn't answer, it would hold back every request behind it.
 *
 * A QMUX frame is 0x01, a little-endian u16 length counting every byte after
 * the 0x01, control flags, service and client id, then the service's message.
 *
 * Header only, so the selftest needs neither libusb nor a device. */

#ifndef __USBSERIAL_QMI_H__
#define __USBSERIAL_QMI_H__

#include <stddef.h>
#include <stdint.h>

#define USBSERIAL_QMUX_MARKER       0x01
/* The length field covers flags, service and client id at least */
#define USBSERIAL_QMUX_MIN_LEN      5

/* CDC class requests and notifications */
#define USBSERIAL_CDC_SEND_ENCAPSULATED     0x00
#define USBSERIAL_CDC_GET_ENCAPSULATED      0x01
#define USBSERIAL_CDC_NOTIFY_TYPE           0xa1
#define USBSERIAL_CDC_RESPONSE_AVAILABLE    0x01
#define USBSERIAL_CDC_NOTIFY_LEN            8

/* SET_CONTROL_LINE_STATE bits */
#define USBSERIAL_CDC_LINE_DTR              0x01
#define USBSERIAL_CDC_LINE_RTS              0x02

/* The line state a port is opened with.  A serial port gets DTR and RTS, as a
 * host serial driver sets them.  A QMI interface gets DTR alone: some modems
 * drop QMI requests until DTR is up, and some (the Orbic RC400L and Franklin T9
 * hotspots) never bring their QMI channel up after a cold boot when RTS is
 * raised with it. */
static inline uint16_t usbserial_open_line_state(int qmi) {
    if (qmi)
        return USBSERIAL_CDC_LINE_DTR;
    return USBSERIAL_CDC_LINE_DTR | USBSERIAL_CDC_LINE_RTS;
}

/* The whole frame's length when buf starts with one and holds all of it; 0
 * when it starts with one that isn't all there yet; -1 when it doesn't start
 * with a frame */
static inline long usbserial_qmux_frame_len(const uint8_t *buf, size_t len) {
    size_t flen;

    if (len < 1)
        return 0;
    if (buf[0] != USBSERIAL_QMUX_MARKER)
        return -1;
    if (len < 3)
        return 0;

    flen = (size_t) buf[1] | ((size_t) buf[2] << 8);
    if (flen < USBSERIAL_QMUX_MIN_LEN)
        return -1;

    if (len < flen + 1)
        return 0;

    return (long) (flen + 1);
}

typedef enum {
    USBSERIAL_QMUX_WAIT = 0,    /* nothing whole to send yet */
    USBSERIAL_QMUX_SEND = 1,    /* send the first *n bytes as one frame */
    USBSERIAL_QMUX_DROP = 2,    /* discard the first *n bytes, which aren't a frame */
} usbserial_qmux_tx_t;

/* What to do with the start of a send queue holding len bytes, when one
 * transfer carries at most max.  A client writes whole frames, so anything
 * else is dropped up to the next marker byte, and a marker whose length is
 * impossible or too big to send is dropped alone, to look for the next. */
static inline usbserial_qmux_tx_t usbserial_qmux_tx_next(const uint8_t *buf,
        size_t len, size_t max, size_t *n) {
    long flen;
    size_t skip;

    if (len == 0)
        return USBSERIAL_QMUX_WAIT;

    if (buf[0] != USBSERIAL_QMUX_MARKER) {
        for (skip = 1; skip < len && buf[skip] != USBSERIAL_QMUX_MARKER; skip++)
            ;
        *n = skip;
        return USBSERIAL_QMUX_DROP;
    }

    if (len >= 3) {
        size_t want = ((size_t) buf[1] | ((size_t) buf[2] << 8)) + 1;

        if (want - 1 < USBSERIAL_QMUX_MIN_LEN || want > max) {
            *n = 1;
            return USBSERIAL_QMUX_DROP;
        }
    }

    flen = usbserial_qmux_frame_len(buf, len);
    if (flen <= 0)
        return USBSERIAL_QMUX_WAIT;

    *n = (size_t) flen;
    return USBSERIAL_QMUX_SEND;
}

typedef enum {
    USBSERIAL_QMI_NOTIFY_OTHER = 0,
    USBSERIAL_QMI_NOTIFY_RESPONSE = 1,
} usbserial_qmi_notify_t;

/* Classify a notification read from interface ifnum's interrupt endpoint.
 * Only a RESPONSE_AVAILABLE for this interface means a reply is waiting;
 * anything else (NETWORK_CONNECTION, say) is ignored. */
static inline usbserial_qmi_notify_t usbserial_qmi_notify_kind(const uint8_t *buf,
        size_t len, unsigned int ifnum) {
    unsigned int windex;

    if (len < USBSERIAL_CDC_NOTIFY_LEN)
        return USBSERIAL_QMI_NOTIFY_OTHER;
    if (buf[0] != USBSERIAL_CDC_NOTIFY_TYPE || buf[1] != USBSERIAL_CDC_RESPONSE_AVAILABLE)
        return USBSERIAL_QMI_NOTIFY_OTHER;

    windex = (unsigned int) buf[4] | ((unsigned int) buf[5] << 8);
    if (windex != ifnum)
        return USBSERIAL_QMI_NOTIFY_OTHER;

    return USBSERIAL_QMI_NOTIFY_RESPONSE;
}

/* Fetching replies: at most one GET_ENCAPSULATED_RESPONSE in flight, drained
 * until the modem has nothing left.  A notification that comes while a fetch
 * is in flight is remembered, and costs one more fetch once the drain ends,
 * in case its frame was queued after the empty reply was decided.
 *
 * A fetch started by a notification is announced, and waits as long as a reply
 * may take.  The fetch after a frame only asks whether more is queued, and
 * gives up after the drain timeout.  So does the one for a remembered
 * notification: the drain has often taken its frame already, and a modem that
 * doesn't answer an empty fetch would hold the default pipe, with the next
 * request and its reply behind it, for the full time. */
#define USBSERIAL_QMI_FETCH_TIMEOUT_MS  5000
#define USBSERIAL_QMI_DRAIN_TIMEOUT_MS  100

typedef struct {
    int busy;
    int again;
    int announced;
} usbserial_qmi_fetch_t;

/* A RESPONSE_AVAILABLE came in; 1 to start a fetch now */
static inline int usbserial_qmi_fetch_notify(usbserial_qmi_fetch_t *f) {
    if (f->busy) {
        f->again = 1;
        return 0;
    }

    f->busy = 1;
    f->announced = 1;
    return 1;
}

/* A fetch finished, with a frame or with nothing pending; 1 to fetch again */
static inline int usbserial_qmi_fetch_done(usbserial_qmi_fetch_t *f, int got_frame) {
    if (got_frame) {
        f->announced = 0;
        return 1;
    }

    if (f->again) {
        f->again = 0;
        f->announced = 0;
        return 1;
    }

    f->busy = 0;
    return 0;
}

/* How long the next fetch may wait for the modem */
static inline unsigned int usbserial_qmi_fetch_timeout_ms(const usbserial_qmi_fetch_t *f) {
    return f->announced ? USBSERIAL_QMI_FETCH_TIMEOUT_MS : USBSERIAL_QMI_DRAIN_TIMEOUT_MS;
}

/* What picking the QMI interface needs to know about each interface */
typedef struct {
    int ifnum;
    int cls;
    int sub;
    int prot;
    /* wMaxPacketSize of the interrupt-IN endpoint; 0 when there is none */
    int intr_mps;
    int bulk_in;
    int bulk_out;
    /* The model lists it as a serial port */
    int serial;
} usbserial_qmi_iface_t;

/* The QMI interface's number, or -1.  A vendor-class interface with protocol
 * 0x50 and an interrupt-IN endpoint is QMI.  Some modems mark theirs 0xff
 * instead; there, and only when no 0x50 interface exists, the one vendor-class
 * interface that isn't a serial port and has an 8-byte interrupt-IN and a
 * bulk pair is taken.  Two such interfaces are ambiguous, and give none. */
static inline int usbserial_qmi_pick(const usbserial_qmi_iface_t *ifs, size_t n) {
    size_t i;
    int fallback = -1;
    int candidates = 0;

    for (i = 0; i < n; i++) {
        if (ifs[i].cls == 0xff && ifs[i].prot == 0x50 && ifs[i].intr_mps > 0)
            return ifs[i].ifnum;
    }

    for (i = 0; i < n; i++) {
        if (ifs[i].cls != 0xff || ifs[i].serial)
            continue;
        if (ifs[i].intr_mps != 8 || !ifs[i].bulk_in || !ifs[i].bulk_out)
            continue;

        fallback = ifs[i].ifnum;
        candidates++;
    }

    return candidates == 1 ? fallback : -1;
}

#endif
