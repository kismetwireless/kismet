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

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "rtl433_opts.h"

/* Option values are short; anything longer is refused before parsing */
#define OPT_VAL_MAX 32

static int fail(char *err, size_t err_sz, const char *msg) {
    if (err != NULL && err_sz > 0)
        snprintf(err, err_sz, "%s", msg);
    return -1;
}

/* Copy a (pointer, length) value into a NUL terminated buffer */
static int copy_val(char *dst, size_t dst_sz, const char *s, size_t len) {
    if (s == NULL || len == 0 || len >= dst_sz || memchr(s, '\0', len) != NULL)
        return -1;

    memcpy(dst, s, len);
    dst[len] = '\0';
    return 0;
}

static int is_digit(char c) {
    return c >= '0' && c <= '9';
}

static int is_blank(char c) {
    return c == ' ' || c == '\t';
}

/* Digits only, at most 9 of them */
static int parse_uint(const char *s, long *out) {
    size_t n = strlen(s), i;
    long v = 0;

    if (n == 0 || n > 9)
        return -1;

    for (i = 0; i < n; i++) {
        if (!is_digit(s[i]))
            return -1;
        v = v * 10 + (s[i] - '0');
    }

    *out = v;
    return 0;
}

int rtl433_parse_interface(const char *name, size_t len, rtl433_iface_t *iface,
        char *err, size_t err_sz) {
    char buf[RTL433_IFACE_MAX + 1];
    const char *sub;
    size_t i;

    memset(iface, 0, sizeof(*iface));

    if (copy_val(buf, sizeof(buf), name, len) < 0)
        return fail(err, err_sz, "Invalid rtl433 interface name (empty or too long)");

    if (strncmp(buf, "rtl433", 6) != 0 || (buf[6] != '\0' && buf[6] != '-'))
        return fail(err, err_sz, "Expected an rtl433 interface (rtl433, rtl433-N, rtl433-SERIAL "
                "or rtl433-sn-SERIAL)");

    if (buf[6] == '\0') {
        iface->kind = RTL433_IFACE_DEFAULT;
        return 0;
    }

    sub = buf + 7;
    iface->kind = RTL433_IFACE_ANY;

    if (strncmp(sub, "sn-", 3) == 0) {
        sub += 3;
        iface->kind = RTL433_IFACE_SERIAL;
    }

    if (*sub == '\0')
        return fail(err, err_sz, "Missing rtl433 device index or serial after '-'");

    /* Serials and indexes are only compared, but keep them to visible ASCII */
    for (i = 0; sub[i] != '\0'; i++) {
        unsigned char c = (unsigned char) sub[i];
        if (c <= 0x20 || c >= 0x7F)
            return fail(err, err_sz, "Invalid character in rtl433 device index or serial");
    }

    snprintf(iface->sub, sizeof(iface->sub), "%s", sub);
    return 0;
}

int rtl433_match_device(const rtl433_iface_t *iface, int count, rtl433_serial_fn serial_fn,
        void *ctx) {
    char serial[RTL433_SERIAL_MAX];
    long idx;
    int i;

    if (iface == NULL || count <= 0)
        return -1;

    if (iface->kind == RTL433_IFACE_DEFAULT)
        return 0;

    for (i = 0; i < count && serial_fn != NULL; i++) {
        memset(serial, 0, sizeof(serial));
        if ((*serial_fn)(ctx, i, serial) != 0)
            continue;
        serial[sizeof(serial) - 1] = '\0';
        if (strcmp(serial, iface->sub) == 0)
            return i;
    }

    if (iface->kind == RTL433_IFACE_SERIAL)
        return -1;

    if (parse_uint(iface->sub, &idx) < 0 || idx >= count)
        return -1;

    return (int) idx;
}

int rtl433_parse_freq(const char *s, size_t len, uint32_t *hz, char *err, size_t err_sz) {
    char buf[OPT_VAL_MAX];
    char *num, *end = NULL, *unit;
    double v, scale = 1.0;
    size_t n;

    if (copy_val(buf, sizeof(buf), s, len) < 0)
        return fail(err, err_sz, "Invalid channel / frequency, expected nnn, nnnHz, nnnKHz or nnnMHz");

    /* Spaces and tabs around the value and before the unit, and a leading '+', as the old
     * helper's sscanf took them */
    n = strlen(buf);
    while (n > 0 && is_blank(buf[n - 1]))
        buf[--n] = '\0';

    num = buf;
    while (is_blank(*num))
        num++;
    if (*num == '+')
        num++;

    /* Otherwise plain decimal: no '-', hex, inf or nan, which strtod also takes */
    if ((!is_digit(num[0]) && !(num[0] == '.' && is_digit(num[1]))) ||
            strncasecmp(num, "0x", 2) == 0)
        return fail(err, err_sz, "Invalid channel / frequency, expected nnn, nnnHz, nnnKHz or nnnMHz");

    v = strtod(num, &end);

    if (end == num)
        return fail(err, err_sz, "Invalid channel / frequency, expected nnn, nnnHz, nnnKHz or nnnMHz");

    unit = end;
    while (is_blank(*unit))
        unit++;

    if (*unit == '\0' || strcasecmp(unit, "hz") == 0)
        scale = 1.0;
    else if (strcasecmp(unit, "khz") == 0)
        scale = 1e3;
    else if (strcasecmp(unit, "mhz") == 0)
        scale = 1e6;
    else
        return fail(err, err_sz, "Invalid channel / frequency, expected nnn, nnnHz, nnnKHz or nnnMHz");

    v *= scale;

    if (!isfinite(v) || v < (double) RTL433_FREQ_MIN || v > (double) RTL433_FREQ_MAX)
        return fail(err, err_sz, "Channel / frequency out of range (1MHz to 2200MHz)");

    *hz = (uint32_t) llround(v);
    return 0;
}

#define GAIN_EXPECT "expected auto (or 0, also automatic) or 0.1 to 60 dB"

int rtl433_parse_gain(const char *s, size_t len, char *out, size_t out_sz, char *err, size_t err_sz) {
    char buf[OPT_VAL_MAX];
    size_t i, n;
    int dot = -1;
    double v;

    if (out == NULL || out_sz < 8)
        return fail(err, err_sz, "Internal error parsing gain");

    out[0] = '\0';

    if (copy_val(buf, sizeof(buf), s, len) < 0)
        return fail(err, err_sz, "Invalid gain, " GAIN_EXPECT);

    /* 0 is automatic gain, as in rtl_433 */
    if (strcasecmp(buf, "auto") == 0 || strcmp(buf, "0") == 0)
        return 0;

    /* Digits with at most one '.' and one digit after it */
    n = strlen(buf);
    for (i = 0; i < n; i++) {
        if (buf[i] == '.') {
            if (dot >= 0)
                return fail(err, err_sz, "Invalid gain, " GAIN_EXPECT);
            dot = (int) i;
        } else if (!is_digit(buf[i])) {
            return fail(err, err_sz, "Invalid gain, " GAIN_EXPECT);
        }
    }

    if (dot == 0 || (dot > 0 && n - (size_t) dot != 2) || n > 5)
        return fail(err, err_sz, "Invalid gain, " GAIN_EXPECT ", one decimal at most");

    v = strtod(buf, NULL);

    if (!isfinite(v) || v < 0.0 || v > RTL433_GAIN_MAX)
        return fail(err, err_sz, "Gain out of range, " GAIN_EXPECT);

    /* 0.0 is automatic gain to rtl_433, as "0" is */
    if (v == 0.0)
        return 0;

    snprintf(out, out_sz, "%.1f", v);
    return 0;
}

int rtl433_parse_ppm(const char *s, size_t len, int *ppm, char *err, size_t err_sz) {
    char buf[OPT_VAL_MAX];
    const char *p;
    int neg = 0;
    long v;

    if (copy_val(buf, sizeof(buf), s, len) < 0)
        return fail(err, err_sz, "Invalid ppm error, expected a whole number -1000 to 1000");

    p = buf;
    if (*p == '-' || *p == '+') {
        neg = *p == '-';
        p++;
    }

    if (parse_uint(p, &v) < 0 || v > RTL433_PPM_MAX)
        return fail(err, err_sz, "Invalid ppm error, expected a whole number -1000 to 1000");

    *ppm = neg ? (int) -v : (int) v;
    return 0;
}

int rtl433_parse_protocols(const char *s, size_t len, unsigned int num_decoders,
        rtl433_protocols_t *protos, char *err, size_t err_sz) {
    char item[OPT_VAL_MAX];
    size_t pos = 0;
    unsigned int i;

    memset(protos, 0, sizeof(*protos));

    if (s == NULL || len == 0 || memchr(s, '\0', len) != NULL)
        return fail(err, err_sz, "Empty protocols list");

    while (pos <= len) {
        const char *start = s + pos;
        const char *comma = (const char *) memchr(start, ',', len - pos);
        size_t ilen = comma != NULL ? (size_t) (comma - start) : len - pos;
        const char *p;
        int neg = 0;
        long v;

        if (copy_val(item, sizeof(item), start, ilen) < 0)
            return fail(err, err_sz, "Invalid protocols list, expected decoder numbers separated "
                    "by commas");

        p = item;
        if (*p == '-') {
            neg = 1;
            p++;
        }

        if (parse_uint(p, &v) < 0 || v < 1 || (unsigned long) v > num_decoders || v > UINT16_MAX) {
            snprintf(err, err_sz, "Invalid protocol '%s', expected decoder numbers 1 to %u",
                    item, num_decoders);
            return -1;
        }

        if (protos->count > 0 && neg != protos->negate)
            return fail(err, err_sz, "Invalid protocols list: list decoders to run, or -N "
                    "entries to remove from the defaults, not both");

        if (protos->count >= RTL433_PROTOCOLS_MAX)
            return fail(err, err_sz, "Too many protocols listed (64 at most)");

        for (i = 0; i < protos->count; i++) {
            if (protos->num[i] == (uint16_t) v) {
                snprintf(err, err_sz, "Protocol %ld listed twice", v);
                return -1;
            }
        }

        protos->negate = neg;
        protos->num[protos->count++] = (uint16_t) v;

        if (comma == NULL)
            break;

        pos += ilen + 1;
    }

    return 0;
}

rtl433_log_kind_t rtl433_log_kind(int level) {
    /* logger.h: LOG_FATAL 1, LOG_CRITICAL 2, LOG_ERROR 3, LOG_WARNING 4 */
    if (level == 1 || level == 3)
        return RTL433_LOG_KIND_ERROR;

    if (level == 4)
        return RTL433_LOG_KIND_WARNING;

    return RTL433_LOG_KIND_QUIET;
}
