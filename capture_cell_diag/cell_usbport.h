/* cell_usbport.h - a modem's serial interface over libusb, as a plain fd.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * For a modem whose serial interfaces have no host driver (a Quectel module
 * on macOS, or one whose option/qcserial binding was removed), the capture
 * helpers name the interface "usb:BUS-ADDR:IF" wherever they would name a tty.
 * cell_usbport_open() claims that one interface through ../usbserial and
 * returns one end of a socketpair; a thread moves bytes between the other end
 * and the bulk endpoints. To the helper it is a non-tty port, like an MHI node:
 * no termios, poll()-bounded reads, EOF when the modem goes away.
 *
 * The claim is the exclusive lock (another process gets EWOULDBLOCK, as from
 * a held flock), so a paired cellat and celldiag each claim only their own
 * interface. Closing the fd releases the interface; a host driver taken with
 * usb=force gets it back.
 *
 * The address in the name changes when the modem re-enumerates, so a name is
 * also the identity of one enumeration of the device.
 *
 * A modem's QMI control interface is listed with the role "qmi" and opens the
 * same way, where Linux would give a /dev/cdc-wdm node. Its fd is a stream of
 * whole QMUX frames in both directions: split what is read on each frame's
 * length field, as a read may hold part of a frame or several. What is written
 * is split the same way and each frame goes to the modem as one request, so
 * frames may be written in pieces; bytes that aren't a frame are dropped. Every
 * frame the modem sends is passed on unchanged, unsolicited ones (a CTL sync on
 * first contact, indications) included, so match replies on their transaction
 * id. A reader too far behind loses whole frames, never part of one. (A stream
 * rather than one frame per read, because macOS has no AF_UNIX SOCK_SEQPACKET,
 * and a SOCK_DGRAM pair there doesn't wake a reader when the other end closes,
 * which would hide a modem going away.)
 *
 * Without HAVE_CELL_USBSERIAL (configure --disable-usbserial, or a tool that
 * does not link libusb) the names are still recognised, and opening one fails
 * with ENODEV.
 */
#ifndef CELL_USBPORT_H
#define CELL_USBPORT_H

#include <errno.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CELL_USBPORT_PREFIX "usb:"
#define CELL_USBPORT_SPEC_MAX 32
#define CELL_USBPORT_MAX 64

/* usb= source option */
typedef enum {
    CELL_USB_AUTO = 0,    /* interfaces no host driver has */
    CELL_USB_FORCE = 1,   /* every interface, taken from its host driver */
    CELL_USB_OFF = 2,
} cell_usb_mode_t;

typedef struct {
    char spec[CELL_USBPORT_SPEC_MAX];   /* usb:BUS-ADDR:IF */
    char dev[CELL_USBPORT_SPEC_MAX];    /* usb:BUS-ADDR, one physical modem */
    char model[64];
    char role[16];                      /* at, modem, diag, nmea, qmi; "" when only a
                                         * probe can tell and none has */
    int ifnum;
    int cls, sub, prot;
    int driver;                         /* 1 host driver, 0 none, -1 unknown */
    int busy;                           /* role "" as another program has it */
    int late;                           /* role "" as the scan ran out of time */
    int maybe_diag;                     /* role "", and it may be DIAG */
} cell_usbport_info_t;

/* What an opener means to use an interface for */
typedef enum {
    CELL_USBPORT_ANY = 0,               /* only to read it */
    CELL_USBPORT_DIAG,
    CELL_USBPORT_AT,                    /* role at or modem */
} cell_usbport_kind_t;

static inline int cell_usbport_is_spec(const char *p) {
    return p != NULL && strncmp(p, CELL_USBPORT_PREFIX, 4) == 0;
}

/* "auto" / "force" / "off" (also yes/no); -1 for anything else */
int cell_usbport_mode_parse(const char *v);

/* Whether a modem ("usb:BUS-ADDR") may be written to, to find the roles its
 * descriptors don't give (usbserial_enum) */
typedef int (*cell_usbport_want_t)(const char *dev);

/* Strict: usb:<1-255>-<1-127>:<0-31>. 0, or -1 for a malformed name. */
int cell_usbport_parse(const char *spec, int *bus, int *addr, int *ifnum);

#ifdef HAVE_CELL_USBSERIAL

void cell_usbport_set_mode(cell_usb_mode_t mode);
cell_usb_mode_t cell_usbport_mode(void);

/* Enumerate the attached modems' serial interfaces, probing the modems `want`
 * takes (NULL for none), and return the ones the mode admits. The full
 * enumeration is kept for cell_usbport_info(). */
int cell_usbport_scan(cell_usbport_info_t *out, int max, cell_usbport_want_t want);

/* The last enumeration's entry for `spec` (enumerating, without a probe, if it
 * has none). 1 when found. */
int cell_usbport_info(const char *spec, cell_usbport_info_t *out);

/* Every interface of the modem `dev` ("usb:BUS-ADDR") in the last
 * enumeration, whatever the mode. When that left one of them without a role,
 * the modem is enumerated again and probed: another helper may have been
 * probing the interface then, or time had run out. */
int cell_usbport_siblings(const char *dev, cell_usbport_info_t *out, int max);

/* Whether an AT scan should try the interface: an AT one, or one that may be and
 * whose role is still to be found, which opening it does. */
int cell_usbport_may_be_at(const cell_usbport_info_t *p);

/* Which of a modem's `n` interfaces is DIAG: the one with the role, else one
 * that may be it and that couldn't be asked yet, so that opening it tells; else
 * -1. */
int cell_usbport_pick_diag(const cell_usbport_info_t *sib, int n);

/* Claim the interface and return the fd, or -1 with errno: EWOULDBLOCK held by
 * another process, EBUSY a host driver has it that usb=force would take,
 * ENOTSUP a host driver has it and usb=force wouldn't help (a port that must be
 * probed isn't taken from a driver), EPROTOTYPE its role isn't the `kind`
 * wanted, ENODEV no such modem or port, EACCES no permission, EPERM usb=off.
 * With EPROTOTYPE nothing but the probe has been written to it. */
int cell_usbport_open(const char *spec, cell_usbport_kind_t kind);

/* That errno in words, for a message */
const char *cell_usbport_strerror(int err, cell_usbport_kind_t kind);

#else

static inline void cell_usbport_set_mode(cell_usb_mode_t mode) { (void)mode; }
static inline cell_usb_mode_t cell_usbport_mode(void) { return CELL_USB_OFF; }
static inline int cell_usbport_scan(cell_usbport_info_t *out, int max,
                                    cell_usbport_want_t want) {
    (void)out; (void)max; (void)want;
    return 0;
}
static inline int cell_usbport_info(const char *spec, cell_usbport_info_t *out) {
    (void)spec; (void)out;
    return 0;
}
static inline int cell_usbport_siblings(const char *dev, cell_usbport_info_t *out,
                                        int max) {
    (void)dev; (void)out; (void)max;
    return 0;
}
static inline int cell_usbport_may_be_at(const cell_usbport_info_t *p) {
    (void)p;
    return 0;
}
static inline int cell_usbport_pick_diag(const cell_usbport_info_t *sib, int n) {
    (void)sib; (void)n;
    return -1;
}
static inline int cell_usbport_open(const char *spec, cell_usbport_kind_t kind) {
    (void)spec; (void)kind;
    errno = ENODEV;
    return -1;
}
static inline const char *cell_usbport_strerror(int err, cell_usbport_kind_t kind) {
    (void)kind;
    return strerror(err);
}

#endif

#ifdef __cplusplus
}
#endif

#endif
