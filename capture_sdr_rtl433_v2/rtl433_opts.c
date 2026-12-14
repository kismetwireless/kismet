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
    /* A strict channel plus blanks around it, so every channel is a channel= value */
    char buf[RTL433_CHANNEL_LEN + 1 + 16];
    char *num, *end = NULL, *unit;
    double v, scale = 1.0;
    long long r;
    size_t n;

    if (copy_val(buf, sizeof(buf), s, len) < 0)
        return fail(err, err_sz, "Invalid channel / frequency, expected nnn, nnnHz, nnnKHz, nnnMHz or nnnGHz");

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
        return fail(err, err_sz, "Invalid channel / frequency, expected nnn, nnnHz, nnnKHz, nnnMHz or nnnGHz");

    v = strtod(num, &end);

    if (end == num)
        return fail(err, err_sz, "Invalid channel / frequency, expected nnn, nnnHz, nnnKHz, nnnMHz or nnnGHz");

    unit = end;
    while (is_blank(*unit))
        unit++;

    if (*unit == '\0' || strcasecmp(unit, "hz") == 0)
        scale = 1.0;
    else if (strcasecmp(unit, "khz") == 0)
        scale = 1e3;
    else if (strcasecmp(unit, "mhz") == 0)
        scale = 1e6;
    else if (strcasecmp(unit, "ghz") == 0)
        scale = 1e9;
    else
        return fail(err, err_sz, "Invalid channel / frequency, expected nnn, nnnHz, nnnKHz, nnnMHz or nnnGHz");

    v *= scale;

    /* Rounded to whole Hz before the range check, as rtl433_parse_channel does */
    if (!(v >= 0.0 && v < (double) RTL433_FREQ_MAX + 1.0))
        return fail(err, err_sz, "Channel / frequency out of range (1MHz to 2200MHz)");

    r = llround(v);

    if (r < (long long) RTL433_FREQ_MIN || r > (long long) RTL433_FREQ_MAX)
        return fail(err, err_sz, "Channel / frequency out of range (1MHz to 2200MHz)");

    *hz = (uint32_t) r;
    return 0;
}

#define CHANNEL_EXPECT "expected a number and unit such as 433.92MHz, 868300kHz or 915000000Hz"

int rtl433_parse_channel(const char *s, size_t len, uint32_t *hz, char *err, size_t err_sz) {
    char buf[RTL433_CHANNEL_LEN + 1];
    const char *unit;
    double v, scale;
    long long r;
    size_t i = 0;

    if (copy_val(buf, sizeof(buf), s, len) < 0)
        return fail(err, err_sz, "Invalid channel (empty or too long), " CHANNEL_EXPECT);

    while (is_digit(buf[i]))
        i++;

    if (i == 0)
        return fail(err, err_sz, "Invalid channel, " CHANNEL_EXPECT);

    if (buf[i] == '.') {
        size_t frac = ++i;

        while (is_digit(buf[i]))
            i++;

        if (i == frac)
            return fail(err, err_sz, "Invalid channel, " CHANNEL_EXPECT);
    }

    unit = buf + i;

    if (strcasecmp(unit, "hz") == 0)
        scale = 1.0;
    else if (strcasecmp(unit, "khz") == 0)
        scale = 1e3;
    else if (strcasecmp(unit, "mhz") == 0)
        scale = 1e6;
    else if (strcasecmp(unit, "ghz") == 0)
        scale = 1e9;
    else
        return fail(err, err_sz, "Invalid channel, " CHANNEL_EXPECT);

    /* Digits and one '.' only, so strtod reads exactly the number part.  Rounded to whole
     * Hz before the range check, so 0.001GHz isn't refused for a rounding error. */
    v = strtod(buf, NULL) * scale;

    if (!(v >= 0.0 && v < (double) RTL433_FREQ_MAX + 1.0))
        return fail(err, err_sz, "Channel out of range (1MHz to 2200MHz)");

    r = llround(v);

    if (r < (long long) RTL433_FREQ_MIN || r > (long long) RTL433_FREQ_MAX)
        return fail(err, err_sz, "Channel out of range (1MHz to 2200MHz)");

    *hz = (uint32_t) r;
    return 0;
}

/* At most RTL433_CHANNEL_LEN bytes of a definition value, printable ASCII only */
static void printable_copy(char *dst, size_t dst_sz, const char *s, size_t len) {
    size_t i, n = 0;

    for (i = 0; i < len && i < RTL433_CHANNEL_LEN && n + 1 < dst_sz; i++) {
        unsigned char c = (unsigned char) s[i];
        dst[n++] = (c >= 0x20 && c < 0x7F && c != '\'') ? (char) c : '?';
    }

    dst[n] = '\0';
}

/* The value trimmed of spaces and tabs at both ends, as the server's channel lists are */
static void trim_blank(const char **s, size_t *len) {
    while (*len > 0 && is_blank(**s)) {
        (*s)++;
        (*len)--;
    }

    while (*len > 0 && is_blank((*s)[*len - 1]))
        (*len)--;
}

static int plan_find(const rtl433_chanplan_t *plan, uint32_t hz) {
    unsigned int i;

    for (i = 0; i < plan->count; i++) {
        if (plan->hz[i] == hz)
            return (int) i;
    }

    return -1;
}

int rtl433_chanplan(const char *chan, size_t chan_len, const char *chans, size_t chans_len,
        rtl433_chanplan_t *plan, char *err, size_t err_sz) {
    uint32_t hz;
    size_t pos = 0;
    int found;

    memset(plan, 0, sizeof(*plan));

    if (chans != NULL && chans_len > 0) {
        if (memchr(chans, '\0', chans_len) != NULL)
            return fail(err, err_sz, "Invalid channels list");

        while (pos <= chans_len) {
            const char *start = chans + pos;
            const char *comma = (const char *) memchr(start, ',', chans_len - pos);
            size_t ilen = comma != NULL ? (size_t) (comma - start) : chans_len - pos;
            const char *tok = start;
            size_t tlen = ilen;
            char msg[160];
            char shown[RTL433_CHANNEL_LEN + 1];

            pos += ilen + 1;

            trim_blank(&tok, &tlen);

            if (tlen > 0) {
                if (rtl433_parse_channel(tok, tlen, &hz, msg, sizeof(msg)) < 0) {
                    printable_copy(shown, sizeof(shown), tok, tlen);
                    snprintf(err, err_sz, "Invalid channels entry '%s': %s", shown, msg);
                    return -1;
                }

                if (plan_find(plan, hz) < 0) {
                    if (plan->count >= RTL433_CHANNELS_MAX)
                        return fail(err, err_sz, "Too many channels (32 at most)");

                    plan->hz[plan->count] = hz;
                    memcpy(plan->name[plan->count], tok, tlen);
                    plan->name[plan->count][tlen] = '\0';
                    plan->count++;
                }
            }

            if (comma == NULL)
                break;
        }

        if (plan->count == 0)
            return fail(err, err_sz, "Empty channels list");
    }

    if (chan != NULL && chan_len > 0) {
        const char *tok = chan;
        size_t tlen = chan_len;
        uint32_t strict;

        if (rtl433_parse_freq(chan, chan_len, &hz, err, err_sz) < 0)
            return -1;

        trim_blank(&tok, &tlen);

        if ((found = plan_find(plan, hz)) >= 0) {
            plan->initial = (unsigned int) found;
            return 0;
        }

        plan->hz[plan->count] = hz;

        if (rtl433_parse_channel(tok, tlen, &strict, NULL, 0) == 0 && strict == hz) {
            memcpy(plan->name[plan->count], tok, tlen);
            plan->name[plan->count][tlen] = '\0';
        } else {
            snprintf(plan->name[plan->count], sizeof(plan->name[0]), "%.6fMHz",
                    (double) hz / 1000000.0);
        }

        plan->initial = plan->count++;
        return 0;
    }

    if (plan->count > 0) {
        plan->initial = 0;
        return 0;
    }

    plan->hz[0] = 433920000u;
    snprintf(plan->name[0], sizeof(plan->name[0]), "%.6fMHz", 433.92);
    plan->initial = 0;
    plan->count = 1;

    return 0;
}

int rtl433_count_option(const char *definition, const char *key) {
    const char *p = definition != NULL ? strchr(definition, ':') : NULL;
    size_t klen = key != NULL ? strlen(key) : 0;
    int n = 0;

    if (p == NULL || klen == 0)
        return 0;

    p++;

    while (*p != '\0') {
        const char *eq = strchr(p, '=');
        const char *comma, *quote;

        if (eq == NULL)
            break;

        if ((size_t) (eq - p) == klen && strncasecmp(p, key, klen) == 0)
            n++;

        /* As cf_find_flag walks: the next comma from the start of this item, so a bare
         * word before it ("foo,channel=...") doesn't hide the option after it */
        comma = strchr(p, ',');
        quote = strchr(eq + 1, '"');

        /* A quote before the next comma: the value runs to the closing quote */
        if (quote != NULL && (comma == NULL || quote < comma)) {
            const char *equote = strchr(quote + 1, '"');

            if (equote == NULL)
                return -1;

            comma = strchr(equote + 1, ',');
        }

        if (comma == NULL)
            break;

        p = comma + 1;
    }

    return n;
}

typedef struct {
    int tuner;
    const char *text;
    uint32_t lo[2];
    uint32_t hi[2];
    /* Refused above this (0: never), see rtl433_tuner_refuses */
    uint32_t refuse_above;
} tuner_range_t;

/* The tuners' usual ranges (rtl-sdr.com and osmocom docs, not verified on hardware), for
 * warnings; a 0 hi ends the list.  The R82XX limit is librtlsdr 0.6.0's VCO limit, 1770 MHz,
 * less the 3.57 MHz IF it uses at the default bandwidth. */
static const tuner_range_t tuner_ranges[] = {
    { RTL433_TUNER_E4000, "E4000 (52 to 1100 and 1250 to 2200 MHz)",
        { 52000000u, 1250000000u }, { 1100000000u, 2200000000u }, 0 },
    { RTL433_TUNER_FC0012, "FC0012 (22 to 948.6 MHz)", { 22000000u, 0 }, { 948600000u, 0 }, 0 },
    { RTL433_TUNER_FC0013, "FC0013 (22 to 1100 MHz)", { 22000000u, 0 }, { 1100000000u, 0 }, 0 },
    { RTL433_TUNER_FC2580, "FC2580 (146 to 308 and 438 to 924 MHz)",
        { 146000000u, 438000000u }, { 308000000u, 924000000u }, 0 },
    { RTL433_TUNER_R820T, "R820T (24 to 1766 MHz)", { 24000000u, 0 }, { 1766000000u, 0 },
        1766000000u },
    { RTL433_TUNER_R828D, "R828D (24 to 1766 MHz)", { 24000000u, 0 }, { 1766000000u, 0 },
        1766000000u },
};

static const tuner_range_t *tuner_find(int tuner) {
    size_t i;

    for (i = 0; i < sizeof(tuner_ranges) / sizeof(tuner_ranges[0]); i++) {
        if (tuner_ranges[i].tuner == tuner)
            return &tuner_ranges[i];
    }

    return NULL;
}

int rtl433_tuner_covers(int tuner, uint32_t hz) {
    const tuner_range_t *t = tuner_find(tuner);
    size_t i;

    if (t == NULL)
        return 1;

    for (i = 0; i < 2 && t->hi[i] != 0; i++) {
        if (hz >= t->lo[i] && hz <= t->hi[i])
            return 1;
    }

    return 0;
}

const char *rtl433_tuner_range(int tuner) {
    const tuner_range_t *t = tuner_find(tuner);

    return t != NULL ? t->text : "unknown tuner";
}

int rtl433_tuner_refuses(int tuner, uint32_t hz) {
    const tuner_range_t *t = tuner_find(tuner);

    return t != NULL && t->refuse_above != 0 && hz > t->refuse_above;
}

int rtl433_tuner_refusal(int tuner, uint32_t hz, char *msg, size_t msg_sz) {
    if (!rtl433_tuner_refuses(tuner, hz))
        return 0;

    snprintf(msg, msg_sz, "%.6fMHz is above what this rtl-sdr's tuner, %s, can tune; "
            "librtlsdr can report success there with the PLL unlocked, receiving nothing",
            (double) hz / 1000000.0, rtl433_tuner_range(tuner));
    return 1;
}

int rtl433_chanplan_pick(const rtl433_chanplan_t *plan, int explicit_initial, int tuner,
        unsigned int *idx, char *err, size_t err_sz) {
    unsigned int i;

    if (plan->count == 0 || plan->count > RTL433_CHANNELS_MAX + 1 || plan->initial >= plan->count)
        return fail(err, err_sz, "No frequency to tune");

    if (!rtl433_tuner_refuses(tuner, plan->hz[plan->initial])) {
        *idx = plan->initial;
        return 0;
    }

    if (explicit_initial) {
        rtl433_tuner_refusal(tuner, plan->hz[plan->initial], err, err_sz);
        return -1;
    }

    for (i = 0; i < plan->count; i++) {
        if (!rtl433_tuner_refuses(tuner, plan->hz[i])) {
            *idx = i;
            return 0;
        }
    }

    snprintf(err, err_sz, "Every channel is above what this rtl-sdr's tuner, %s, can tune; "
            "librtlsdr can report success there with the PLL unlocked, receiving nothing",
            rtl433_tuner_range(tuner));
    return -1;
}

const char *rtl433_open_error_cause(int rc) {
    switch (rc) {
        case RTL433_USB_ERROR_BUSY:
            return "in use by another program (rtl_433, rtl_tcp, dump1090, another Kismet "
                "source) or held by the dvb_usb_rtl28xxu kernel driver";
        case RTL433_USB_ERROR_ACCESS:
            return "no permission to open it; install the rtl-sdr udev rules or run as a user "
                "in the group they name";
        case RTL433_USB_ERROR_NO_DEVICE:
        case RTL433_USB_ERROR_NOT_FOUND:
            return "it was removed";
        case RTL433_OPEN_NO_HANDLE:
            return "the dvb_usb_rtl28xxu kernel driver holds it and librtlsdr could not detach "
                "it; unload or blacklist that module";
        default:
            return NULL;
    }
}

int rtl433_tuner_warning(int tuner, uint32_t hz, char *msg, size_t msg_sz) {
    if (rtl433_tuner_covers(tuner, hz))
        return 0;

    snprintf(msg, msg_sz, "%.6fMHz is outside the usual range of this rtl-sdr's tuner, %s; "
            "it may receive nothing there unless the device or its driver extends the range",
            (double) hz / 1000000.0, rtl433_tuner_range(tuner));
    return 1;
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
