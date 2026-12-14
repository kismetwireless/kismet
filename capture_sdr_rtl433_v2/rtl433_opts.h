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

#ifndef __RTL433_OPTS_H__
#define __RTL433_OPTS_H__

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Source definition options for the rtl433 helper.  Every option is parsed strictly
 * here and nothing from a definition reaches a path, a command or rtl_433's own option
 * parser.  Pure C with no librtlsdr, so tests drive it directly.  Each parser takes the
 * value as (pointer, length), as cf_find_flag returns it, and on failure writes the reason
 * into err (which must not be NULL) and returns -1. */

#define RTL433_IFACE_MAX 64
#define RTL433_SERIAL_MAX 256

/* Frequencies are accepted between these (rtl-sdr tuner range, roughly) */
#define RTL433_FREQ_MIN 1000000u
#define RTL433_FREQ_MAX 2200000000u

#define RTL433_GAIN_MAX 60.0

#define RTL433_PPM_MAX 1000

#define RTL433_PROTOCOLS_MAX 64

typedef enum {
    RTL433_IFACE_DEFAULT = 0,   /* "rtl433": the first device */
    RTL433_IFACE_ANY = 1,       /* "rtl433-X": serial X, else index X */
    RTL433_IFACE_SERIAL = 2,    /* "rtl433-sn-X": serial X only */
} rtl433_iface_kind_t;

typedef struct {
    rtl433_iface_kind_t kind;
    char sub[RTL433_IFACE_MAX + 1];
} rtl433_iface_t;

/* "rtl433", "rtl433-N", "rtl433-SERIAL" or "rtl433-sn-SERIAL" */
int rtl433_parse_interface(const char *name, size_t len, rtl433_iface_t *iface,
        char *err, size_t err_sz);

/* Reads device i's serial into serial (RTL433_SERIAL_MAX); returns 0 on success */
typedef int (*rtl433_serial_fn)(void *ctx, int i, char *serial);

/* The device index an interface names among count devices: a serial match first, then
 * (not for sn-) a decimal index with nothing else in it.  -1 if none. */
int rtl433_match_device(const rtl433_iface_t *iface, int count, rtl433_serial_fn serial_fn,
        void *ctx);

/* "nnn", "nnnHz", "nnnKHz", "nnnMHz", "nnnGHz" (any case), finite, rounded to whole Hz,
 * then in range; spaces or tabs around the value and before the unit, and a leading '+',
 * are allowed.  Takes every value rtl433_parse_channel takes, with the same result. */
int rtl433_parse_freq(const char *s, size_t len, uint32_t *hz, char *err, size_t err_sz);

/* A hop or tune target (channels= entries, channels from the server): exactly
 * <digits>[.<digits>]<unit>, unit Hz, kHz, MHz or GHz in any case, no spaces, sign or
 * exponent; finite and in range.  The server's channel parser reads these the same way. */
int rtl433_parse_channel(const char *s, size_t len, uint32_t *hz, char *err, size_t err_sz);

/* rtl_433's MAX_FREQS; each entry as written, at most RTL433_CHANNEL_LEN */
#define RTL433_CHANNELS_MAX 32
#define RTL433_CHANNEL_LEN 32

/* What an open tunes and reports: the channels= entries (split on ',' and trimmed of spaces
 * and tabs as the server does, blank ones skipped, repeats of a frequency dropped), plus the
 * initial frequency if it isn't one of them.  The initial frequency is channel= (lenient,
 * rtl433_parse_freq), else the first channels= entry, else 433.92MHz.  Entries are reported
 * as written; an added initial frequency as written if it passes rtl433_parse_channel, else
 * as %.6fMHz. */
typedef struct {
    unsigned int count;
    unsigned int initial;
    uint32_t hz[RTL433_CHANNELS_MAX + 1];
    char name[RTL433_CHANNELS_MAX + 1][RTL433_CHANNEL_LEN + 1];
} rtl433_chanplan_t;

/* chan (channel= or frequency=) and chans (channels=) may each be NULL with length 0 */
int rtl433_chanplan(const char *chan, size_t chan_len, const char *chans, size_t chans_len,
        rtl433_chanplan_t *plan, char *err, size_t err_sz);

/* How many options named key (any case) a definition has after its first ':', with quoted
 * values skipped as cf_find_flag skips them; -1 for an unterminated quote.  A repeated
 * option is refused: cf_find_flag takes the first and the server the last. */
int rtl433_count_option(const char *definition, const char *key);

/* librtlsdr's enum rtlsdr_tuner values (checked against rtl-sdr.h in the helper) */
#define RTL433_TUNER_UNKNOWN 0
#define RTL433_TUNER_E4000 1
#define RTL433_TUNER_FC0012 2
#define RTL433_TUNER_FC0013 3
#define RTL433_TUNER_FC2580 4
#define RTL433_TUNER_R820T 5
#define RTL433_TUNER_R828D 6

/* Whether hz is in the tuner's usual range.  Only a warning: some builds reach past these
 * ranges (direct sampling, the RTL-SDR Blog V4's HF upconverter), and the ranges are not
 * verified on hardware.  Unknown tuners cover everything.  The hard limit is
 * rtl433_tuner_refuses. */
int rtl433_tuner_covers(int tuner, uint32_t hz);

/* Whether an open or retune must refuse hz for this tuner.  Only R820T and R828D above
 * 1766 MHz: librtlsdr's R82XX PLL code finds no divider for an LO above its 1770 MHz VCO
 * limit (less the default 3.57 MHz IF), programs a truncated value and can report success
 * with the PLL unlocked, receiving nothing.  Other and unknown tuners are never refused;
 * their drivers return an error themselves. */
int rtl433_tuner_refuses(int tuner, uint32_t hz);

/* The refusal for hz into msg; 0 (msg untouched) when the tuner doesn't refuse it */
int rtl433_tuner_refusal(int tuner, uint32_t hz, char *msg, size_t msg_sz);

/* The frequency an open tunes, once the device's tuner is known: the plan's initial
 * frequency when the tuner takes it; when that came from channel= or frequency=
 * (explicit), a refusal is an error.  Otherwise the first channels= entry the tuner takes,
 * and an error only when it takes none.  The index into *idx; -1 with the reason in err. */
int rtl433_chanplan_pick(const rtl433_chanplan_t *plan, int explicit_initial, int tuner,
        unsigned int *idx, char *err, size_t err_sz);

/* libusb error codes, as librtlsdr's rtlsdr_open returns them (checked against libusb.h
 * in the helper) */
#define RTL433_USB_ERROR_ACCESS -3
#define RTL433_USB_ERROR_NO_DEVICE -4
#define RTL433_USB_ERROR_NOT_FOUND -5
#define RTL433_USB_ERROR_BUSY -6

/* rtlsdr_open returned 0 without a device: a librtlsdr built to detach the kernel driver
 * (Debian's is) does that when the detach fails */
#define RTL433_OPEN_NO_HANDLE 1

/* Why rtlsdr_open failed, from its return code (or RTL433_OPEN_NO_HANDLE): fixed text
 * naming the cause, or NULL when the code doesn't say */
const char *rtl433_open_error_cause(int rc);

/* "R820T (24 to 1766 MHz)", for messages */
const char *rtl433_tuner_range(int tuner);

/* The warning for a frequency outside the tuner's usual range into msg; 0 (msg untouched)
 * when it is in range */
int rtl433_tuner_warning(int tuner, uint32_t hz, char *msg, size_t msg_sz);

/* "auto", or 0 / 0.0 as in rtl_433, for automatic gain (out is ""), else dB 0.1..60 with
 * at most one decimal, normalized into out as rtl_433's -g takes it */
int rtl433_parse_gain(const char *s, size_t len, char *out, size_t out_sz, char *err, size_t err_sz);

/* Whole number -1000..1000 */
int rtl433_parse_ppm(const char *s, size_t len, int *ppm, char *err, size_t err_sz);

/* Comma list of decoder numbers (1..num_decoders): either all positive, to run only those,
 * or all negative, to remove those from the default set.  No repeats.  Whether a decoder
 * may be enabled at all is the engine's check. */
typedef struct {
    unsigned int count;
    int negate;
    uint16_t num[RTL433_PROTOCOLS_MAX];
} rtl433_protocols_t;

int rtl433_parse_protocols(const char *s, size_t len, unsigned int num_decoders,
        rtl433_protocols_t *protos, char *err, size_t err_sz);

/* What the helper does with an rtl_433 log line, by logger.h level.  LOG_CRITICAL (2) is
 * rtl_433's "essential information" (the device in use with its serial, gain mode), not
 * an error, so it is quiet like the notices. */
typedef enum {
    RTL433_LOG_KIND_ERROR = 0,      /* LOG_FATAL, LOG_ERROR: Kismet error, last error */
    RTL433_LOG_KIND_WARNING = 1,    /* LOG_WARNING: Kismet info message */
    RTL433_LOG_KIND_QUIET = 2,      /* the rest: stderr with --verbose */
} rtl433_log_kind_t;

rtl433_log_kind_t rtl433_log_kind(int level);

#ifdef __cplusplus
}
#endif

#endif
