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

/* "nnn", "nnnHz", "nnnKHz", "nnnMHz" (any case), finite and in range; spaces or tabs
 * around the value and before the unit, and a leading '+', are allowed */
int rtl433_parse_freq(const char *s, size_t len, uint32_t *hz, char *err, size_t err_sz);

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
