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

/* Selftest for usbserial_qmi.h: QMUX framing, CDC notifications, the
 * response-fetch state machine and picking the QMI interface.  Every frame
 * here is synthetic; none comes from a modem.  Exits non-zero on a failure. */

#include <stdio.h>
#include <string.h>

#include "usbserial_qmi.h"

static int g_fails;
static int g_checks;

#define CHECK(cond, what) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "  FAIL %s (line %d)\n", what, __LINE__); \
        g_fails++; \
    } \
} while (0)

/* CTL GET_VERSION_INFO request, transaction 1, no TLVs */
static const uint8_t ctl_version_req[] = {
    0x01, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x21, 0x00, 0x00, 0x00,
};

/* CTL sync indication from the modem: flags 0x02, message 0x0027 */
static const uint8_t ctl_sync_ind[] = {
    0x01, 0x0b, 0x00, 0x80, 0x00, 0x00, 0x02, 0x00, 0x27, 0x00, 0x00, 0x00,
};

static void test_frame_len(void) {
    uint8_t big[16];

    printf("qmux frame length\n");

    CHECK(usbserial_qmux_frame_len(ctl_version_req, sizeof(ctl_version_req)) == 12,
            "whole request is 12 bytes");
    CHECK(usbserial_qmux_frame_len(ctl_sync_ind, sizeof(ctl_sync_ind)) == 12,
            "whole indication is 12 bytes");

    /* Fewer bytes than the header, or than the length says: not yet whole */
    CHECK(usbserial_qmux_frame_len(ctl_version_req, 0) == 0, "empty needs more");
    CHECK(usbserial_qmux_frame_len(ctl_version_req, 1) == 0, "marker only needs more");
    CHECK(usbserial_qmux_frame_len(ctl_version_req, 2) == 0, "half a length needs more");
    CHECK(usbserial_qmux_frame_len(ctl_version_req, 11) == 0, "one short needs more");

    /* More bytes than the frame: the length is still the first frame's */
    {
        uint8_t two[24];
        memcpy(two, ctl_version_req, 12);
        memcpy(two + 12, ctl_sync_ind, 12);
        CHECK(usbserial_qmux_frame_len(two, sizeof(two)) == 12,
                "coalesced frames give the first one's length");
    }

    /* Not a QMUX frame */
    memcpy(big, ctl_version_req, 12);
    big[0] = 0x7e;
    CHECK(usbserial_qmux_frame_len(big, 12) < 0, "wrong marker is invalid");

    /* A length that can't hold the QMUX header (flags, service, client) */
    memcpy(big, ctl_version_req, 12);
    big[1] = 0x04;
    big[2] = 0x00;
    CHECK(usbserial_qmux_frame_len(big, 12) < 0, "length 4 is too short");
    big[1] = 0x05;
    CHECK(usbserial_qmux_frame_len(big, 12) == 6, "length 5 is the smallest frame");

    /* The length is little endian */
    memcpy(big, ctl_version_req, 12);
    big[1] = 0x00;
    big[2] = 0x01;
    CHECK(usbserial_qmux_frame_len(big, 12) == 0, "0x0100 waits for 257 bytes");
}

static void test_tx_next(void) {
    uint8_t buf[64];
    size_t n = 0;

    printf("qmux send queue framing\n");

    CHECK(usbserial_qmux_tx_next(ctl_version_req, 12, 4096, &n) == USBSERIAL_QMUX_SEND &&
            n == 12, "a whole frame is sent whole");

    CHECK(usbserial_qmux_tx_next(ctl_version_req, 7, 4096, &n) == USBSERIAL_QMUX_WAIT,
            "a partial frame waits");

    CHECK(usbserial_qmux_tx_next(ctl_version_req, 0, 4096, &n) == USBSERIAL_QMUX_WAIT,
            "an empty queue waits");

    /* Two frames in one write: only the first goes in this transfer */
    memcpy(buf, ctl_version_req, 12);
    memcpy(buf + 12, ctl_version_req, 12);
    CHECK(usbserial_qmux_tx_next(buf, 24, 4096, &n) == USBSERIAL_QMUX_SEND && n == 12,
            "coalesced frames are sent one at a time");

    /* Garbage before a frame is dropped up to the next marker */
    buf[0] = 0xaa;
    buf[1] = 0xbb;
    buf[2] = 0xcc;
    memcpy(buf + 3, ctl_version_req, 12);
    CHECK(usbserial_qmux_tx_next(buf, 15, 4096, &n) == USBSERIAL_QMUX_DROP && n == 3,
            "garbage prefix is dropped up to the marker");
    CHECK(usbserial_qmux_tx_next(buf + n, 15 - n, 4096, &n) == USBSERIAL_QMUX_SEND &&
            n == 12, "and the frame after it is then sent");

    /* All garbage: dropped entirely */
    memset(buf, 0x55, 10);
    CHECK(usbserial_qmux_tx_next(buf, 10, 4096, &n) == USBSERIAL_QMUX_DROP && n == 10,
            "all-garbage queue is dropped");

    /* A marker whose length can't be a frame: drop the marker and resync */
    memcpy(buf, ctl_version_req, 12);
    buf[1] = 0x02;
    buf[2] = 0x00;
    CHECK(usbserial_qmux_tx_next(buf, 12, 4096, &n) == USBSERIAL_QMUX_DROP && n == 1,
            "a too-short length drops the marker byte");

    /* A frame bigger than one transfer can carry: drop its marker, resync */
    memcpy(buf, ctl_version_req, 12);
    buf[1] = 0xff;
    buf[2] = 0x10;
    CHECK(usbserial_qmux_tx_next(buf, 12, 4096, &n) == USBSERIAL_QMUX_DROP && n == 1,
            "an oversize length drops the marker byte");
    CHECK(usbserial_qmux_tx_next(ctl_version_req, 12, 12, &n) == USBSERIAL_QMUX_SEND &&
            n == 12, "a frame exactly the transfer size is sent");
    CHECK(usbserial_qmux_tx_next(ctl_version_req, 12, 11, &n) == USBSERIAL_QMUX_DROP &&
            n == 1, "a frame one over the transfer size is not");
}

static void test_notify(void) {
    static const uint8_t resp_avail[8] = { 0xa1, 0x01, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00 };
    static const uint8_t net_conn[8] = { 0xa1, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00 };
    static const uint8_t other_if[8] = { 0xa1, 0x01, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00 };
    static const uint8_t bad_type[8] = { 0x21, 0x01, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00 };

    printf("cdc notifications\n");

    CHECK(usbserial_qmi_notify_kind(resp_avail, 8, 5) == USBSERIAL_QMI_NOTIFY_RESPONSE,
            "RESPONSE_AVAILABLE on our interface");
    CHECK(usbserial_qmi_notify_kind(net_conn, 8, 5) == USBSERIAL_QMI_NOTIFY_OTHER,
            "NETWORK_CONNECTION is not a response");
    CHECK(usbserial_qmi_notify_kind(other_if, 8, 5) == USBSERIAL_QMI_NOTIFY_OTHER,
            "a notification for another interface is not ours");
    CHECK(usbserial_qmi_notify_kind(bad_type, 8, 5) == USBSERIAL_QMI_NOTIFY_OTHER,
            "a wrong request type is not a notification");
    CHECK(usbserial_qmi_notify_kind(resp_avail, 7, 5) == USBSERIAL_QMI_NOTIFY_OTHER,
            "a short notification is ignored");
    CHECK(usbserial_qmi_notify_kind(resp_avail, 0, 5) == USBSERIAL_QMI_NOTIFY_OTHER,
            "an empty read is ignored");
}

static void test_fetch(void) {
    usbserial_qmi_fetch_t f;

    printf("response fetch state machine\n");

    memset(&f, 0, sizeof(f));

    /* One notification, one frame, then empty */
    CHECK(usbserial_qmi_fetch_notify(&f) == 1, "first notification starts a fetch");
    CHECK(usbserial_qmi_fetch_done(&f, 1) == 1, "a frame fetches again");
    CHECK(usbserial_qmi_fetch_done(&f, 0) == 0, "empty ends the drain");
    CHECK(f.busy == 0, "idle after the drain");

    /* A backlog behind one notification is drained to empty */
    CHECK(usbserial_qmi_fetch_notify(&f) == 1, "notification after idle starts a fetch");
    for (int i = 0; i < 7; i++)
        CHECK(usbserial_qmi_fetch_done(&f, 1) == 1, "each queued frame fetches again");
    CHECK(usbserial_qmi_fetch_done(&f, 0) == 0, "backlog drained");

    /* A notification while a fetch is in flight doesn't start a second one,
     * and isn't lost: one more fetch follows the drain */
    CHECK(usbserial_qmi_fetch_notify(&f) == 1, "start");
    CHECK(usbserial_qmi_fetch_notify(&f) == 0, "notification during a fetch waits");
    CHECK(usbserial_qmi_fetch_notify(&f) == 0, "and so does a third");
    CHECK(usbserial_qmi_fetch_done(&f, 0) == 1, "the waiting notification fetches again");
    CHECK(usbserial_qmi_fetch_done(&f, 0) == 0, "only once, however many waited");
    CHECK(f.busy == 0 && f.again == 0, "idle and nothing waiting");
}

/* A fetch the modem announced waits as long as a reply may take; a fetch that
 * only asks whether more is queued must not hold the default pipe, because a
 * modem that answers "nothing" by not answering at all would block every
 * request queued behind it */
static void test_fetch_timeout(void) {
    usbserial_qmi_fetch_t f;

    printf("response fetch timeouts\n");

    CHECK(USBSERIAL_QMI_DRAIN_TIMEOUT_MS < USBSERIAL_QMI_FETCH_TIMEOUT_MS,
            "a drain fetch gives up sooner than an announced one");
    CHECK(USBSERIAL_QMI_DRAIN_TIMEOUT_MS <= 250,
            "a drain fetch holds the pipe briefly");

    memset(&f, 0, sizeof(f));

    CHECK(usbserial_qmi_fetch_notify(&f) == 1, "notification starts a fetch");
    CHECK(usbserial_qmi_fetch_timeout_ms(&f) == USBSERIAL_QMI_FETCH_TIMEOUT_MS,
            "the announced fetch waits the full time");

    CHECK(usbserial_qmi_fetch_done(&f, 1) == 1, "a frame fetches again");
    CHECK(usbserial_qmi_fetch_timeout_ms(&f) == USBSERIAL_QMI_DRAIN_TIMEOUT_MS,
            "the fetch after a frame is a drain");

    CHECK(usbserial_qmi_fetch_done(&f, 1) == 1, "another frame");
    CHECK(usbserial_qmi_fetch_timeout_ms(&f) == USBSERIAL_QMI_DRAIN_TIMEOUT_MS,
            "still a drain");

    /* A notification during the drain may be for a frame the drain already
     * took, so the fetch made for it is brief too */
    CHECK(usbserial_qmi_fetch_notify(&f) == 0, "notification during the drain waits");
    CHECK(usbserial_qmi_fetch_done(&f, 0) == 1, "the waiting notification fetches again");
    CHECK(usbserial_qmi_fetch_timeout_ms(&f) == USBSERIAL_QMI_DRAIN_TIMEOUT_MS,
            "a fetch for a waiting notification is brief");

    CHECK(usbserial_qmi_fetch_done(&f, 0) == 0, "empty ends it");

    /* The next notification after idle is announced again */
    CHECK(usbserial_qmi_fetch_notify(&f) == 1, "notification after idle");
    CHECK(usbserial_qmi_fetch_timeout_ms(&f) == USBSERIAL_QMI_FETCH_TIMEOUT_MS,
            "a new announced fetch waits the full time");
}

/* Two frames were queued, so the first notification's drain takes both and the
 * second notification finds nothing.  A reply that becomes ready while its
 * fetch is outstanding isn't given to that fetch: the modem answers only the
 * next one.  Add up how long the reply waits. */
static void test_fetch_stale_notify(void) {
    usbserial_qmi_fetch_t f;
    unsigned int held = 0;

    printf("a notification whose frame was already taken\n");
    memset(&f, 0, sizeof(f));

    CHECK(usbserial_qmi_fetch_notify(&f) == 1, "the first notification starts a fetch");
    CHECK(usbserial_qmi_fetch_done(&f, 1) == 1, "the first queued frame");
    CHECK(usbserial_qmi_fetch_done(&f, 1) == 1, "the second, in the same drain");
    CHECK(usbserial_qmi_fetch_notify(&f) == 0, "the second frame's notification waits");

    held += usbserial_qmi_fetch_timeout_ms(&f);
    CHECK(usbserial_qmi_fetch_done(&f, 0) == 1, "the drain ends, one more fetch");

    held += usbserial_qmi_fetch_timeout_ms(&f);
    CHECK(usbserial_qmi_fetch_notify(&f) == 0, "a new reply is ready, its notification waits");
    CHECK(usbserial_qmi_fetch_done(&f, 0) == 1, "the outstanding fetch gives up, the next asks");

    CHECK(held <= 500, "the new reply waits well under a second");
    CHECK(usbserial_qmi_fetch_done(&f, 1) == 1, "and is fetched");
    CHECK(usbserial_qmi_fetch_done(&f, 0) == 0, "then idle");
}

static void test_pick(void) {
    printf("qmi interface pick\n");

    /* Primary rule: vendor class, protocol 0x50, interrupt-IN */
    {
        usbserial_qmi_iface_t ifs[] = {
            /* ifnum cls sub prot intr_mps bulk_in bulk_out serial */
            { 0, 0xff, 0xff, 0x30, 0, 1, 1, 1 },
            { 1, 0xff, 0x00, 0x40, 10, 1, 1, 1 },
            { 2, 0xff, 0xff, 0x60, 10, 1, 1, 1 },
            { 5, 0xff, 0xff, 0x50, 8, 1, 1, 0 },
        };
        CHECK(usbserial_qmi_pick(ifs, 4) == 5, "protocol 0x50 is picked");
    }

    /* Fallback: no 0x50, one vendor interface with an 8-byte interrupt-IN and
     * a bulk pair that isn't a serial port */
    {
        usbserial_qmi_iface_t ifs[] = {
            { 0, 0xff, 0xff, 0xff, 0, 1, 1, 1 },
            { 1, 0xff, 0x00, 0x00, 10, 1, 1, 1 },
            { 2, 0xff, 0x00, 0x00, 10, 1, 1, 1 },
            { 3, 0xff, 0x00, 0x00, 10, 1, 1, 1 },
            { 4, 0xff, 0xff, 0xff, 8, 1, 1, 0 },
            { 12, 0xff, 0x42, 0x01, 0, 1, 1, 0 },
        };
        CHECK(usbserial_qmi_pick(ifs, 6) == 4, "the 8-byte interrupt interface is picked");
    }

    /* The fallback doesn't take a serial port, nor a 64-byte interrupt endpoint */
    {
        usbserial_qmi_iface_t ifs[] = {
            { 2, 0xff, 0x00, 0x00, 8, 1, 1, 1 },
            { 4, 0xff, 0xfe, 0xff, 64, 1, 1, 0 },
        };
        CHECK(usbserial_qmi_pick(ifs, 2) < 0, "no candidate, no pick");
    }

    /* Two fallback candidates: ambiguous, so neither */
    {
        usbserial_qmi_iface_t ifs[] = {
            { 4, 0xff, 0xff, 0xff, 8, 1, 1, 0 },
            { 5, 0xff, 0xff, 0xff, 8, 1, 1, 0 },
        };
        CHECK(usbserial_qmi_pick(ifs, 2) < 0, "two candidates are ambiguous");
    }

    /* The fallback wants the bulk pair; a class other than vendor is never it */
    {
        usbserial_qmi_iface_t ifs[] = {
            { 4, 0xff, 0xff, 0xff, 8, 1, 0, 0 },
            { 6, 0x02, 0x06, 0x00, 8, 1, 1, 0 },
        };
        CHECK(usbserial_qmi_pick(ifs, 2) < 0, "no bulk pair or not vendor class");
    }

    /* Protocol 0x50 without an interrupt endpoint isn't usable */
    {
        usbserial_qmi_iface_t ifs[] = {
            { 5, 0xff, 0xff, 0x50, 0, 1, 1, 0 },
        };
        CHECK(usbserial_qmi_pick(ifs, 1) < 0, "0x50 needs an interrupt-IN");
    }

    /* The primary rule wins over a fallback candidate */
    {
        usbserial_qmi_iface_t ifs[] = {
            { 4, 0xff, 0xff, 0xff, 8, 1, 1, 0 },
            { 5, 0xff, 0xff, 0x50, 8, 1, 1, 0 },
        };
        CHECK(usbserial_qmi_pick(ifs, 2) == 5, "0x50 beats the fallback");
    }

    CHECK(usbserial_qmi_pick(NULL, 0) < 0, "no interfaces, no pick");
}

/* The line state each kind of port is opened with */
static void test_open_line_state(void) {
    uint16_t qmi = usbserial_open_line_state(1);
    uint16_t serial = usbserial_open_line_state(0);

    CHECK(qmi & USBSERIAL_CDC_LINE_DTR, "a QMI interface is opened with DTR");
    CHECK(!(qmi & USBSERIAL_CDC_LINE_RTS), "a QMI interface is opened without RTS");
    CHECK(qmi == 0x0001, "the QMI line state is exactly 0x0001");
    CHECK(serial == 0x0003, "a serial port is opened with DTR and RTS");
}

int main(void) {
    printf("usbserial qmi selftest\n\n");

    test_frame_len();
    test_tx_next();
    test_notify();
    test_fetch();
    test_fetch_timeout();
    test_fetch_stale_notify();
    test_pick();
    test_open_line_state();

    printf("\n%d checks, %d failed\n", g_checks, g_fails);
    return g_fails == 0 ? 0 : 1;
}
