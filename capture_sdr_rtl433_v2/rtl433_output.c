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
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "data.h"

#include "rtl433_output.h"

typedef struct {
    char *buf;
    size_t sz;
    size_t len;
    int err;
} kis_jw_t;

/* Keeps len < sz so the buffer always holds a terminating NUL */
static void jw_put(kis_jw_t *w, const char *s, size_t n) {
    if (w->err)
        return;

    if (n >= w->sz - w->len) {
        w->err = 1;
        return;
    }

    memcpy(w->buf + w->len, s, n);
    w->len += n;
    w->buf[w->len] = '\0';
}

static void jw_puts(kis_jw_t *w, const char *s) {
    jw_put(w, s, strlen(s));
}

/* Length of the valid UTF-8 sequence at s (1-4), or 0 if the bytes there aren't one:
 * no overlong forms, no surrogates, nothing above U+10FFFF */
static size_t utf8_seq_len(const unsigned char *s) {
    unsigned char c = s[0];

    if (c < 0x80)
        return 1;

    if (c >= 0xC2 && c <= 0xDF)
        return (s[1] & 0xC0) == 0x80 ? 2 : 0;

    if (c >= 0xE0 && c <= 0xEF) {
        unsigned char lo = 0x80, hi = 0xBF;

        if (c == 0xE0)
            lo = 0xA0;
        else if (c == 0xED)
            hi = 0x9F;

        if (s[1] < lo || s[1] > hi)
            return 0;
        return (s[2] & 0xC0) == 0x80 ? 3 : 0;
    }

    if (c >= 0xF0 && c <= 0xF4) {
        unsigned char lo = 0x80, hi = 0xBF;

        if (c == 0xF0)
            lo = 0x90;
        else if (c == 0xF4)
            hi = 0x8F;

        if (s[1] < lo || s[1] > hi)
            return 0;
        if ((s[2] & 0xC0) != 0x80)
            return 0;
        return (s[3] & 0xC0) == 0x80 ? 4 : 0;
    }

    return 0;
}

static void jw_string(kis_jw_t *w, const char *str) {
    const unsigned char *s = (const unsigned char *) str;
    char esc[8];

    if (str == NULL) {
        jw_puts(w, "null");
        return;
    }

    jw_put(w, "\"", 1);

    while (*s != '\0' && !w->err) {
        size_t n;

        if (*s == '"' || *s == '\\') {
            esc[0] = '\\';
            esc[1] = (char) *s;
            jw_put(w, esc, 2);
            s++;
            continue;
        }

        if (*s == '\r') {
            jw_put(w, "\\r", 2);
            s++;
            continue;
        }

        if (*s == '\n') {
            jw_put(w, "\\n", 2);
            s++;
            continue;
        }

        if (*s == '\t') {
            jw_put(w, "\\t", 2);
            s++;
            continue;
        }

        if (*s < 0x20 || *s == 0x7F) {
            snprintf(esc, sizeof(esc), "\\u%04x", *s);
            jw_put(w, esc, 6);
            s++;
            continue;
        }

        /* The NUL terminator fails every continuation check, so a sequence cut
         * short at the end of the string never reads past it */
        n = utf8_seq_len(s);

        if (n == 0) {
            jw_put(w, "\\ufffd", 6);
            s++;
            continue;
        }

        jw_put(w, (const char *) s, n);
        s += n;
    }

    jw_put(w, "\"", 1);
}

static void jw_int(kis_jw_t *w, int v) {
    char num[16];
    int r = snprintf(num, sizeof(num), "%d", v);

    if (r < 0 || (size_t) r >= sizeof(num)) {
        w->err = 1;
        return;
    }

    jw_put(w, num, (size_t) r);
}

static void jw_double(kis_jw_t *w, double v) {
    /* %.3f of DBL_MAX is 313 characters */
    char num[400];
    int r;

    if (!isfinite(v)) {
        jw_puts(w, "null");
        return;
    }

    r = snprintf(num, sizeof(num), "%.3f", v);

    if (r < 0 || (size_t) r >= sizeof(num)) {
        w->err = 1;
        return;
    }

    jw_put(w, num, (size_t) r);
}

static void jw_object(kis_jw_t *w, const data_t *data, int depth);
static void jw_array(kis_jw_t *w, const data_array_t *array, int depth);

static void jw_value(kis_jw_t *w, data_type_t type, data_value_t value, int depth) {
    switch (type) {
        case DATA_INT:
            jw_int(w, value.v_int);
            break;
        case DATA_DOUBLE:
            jw_double(w, value.v_dbl);
            break;
        case DATA_STRING:
            jw_string(w, (const char *) value.v_ptr);
            break;
        case DATA_DATA:
            jw_object(w, (const data_t *) value.v_ptr, depth + 1);
            break;
        case DATA_ARRAY:
            jw_array(w, (const data_array_t *) value.v_ptr, depth + 1);
            break;
        default:
            /* DATA_FORMAT, DATA_COND and DATA_COUNT never survive data_make */
            w->err = 1;
            break;
    }
}

static void jw_array(kis_jw_t *w, const data_array_t *array, int depth) {
    data_value_t v;
    int i;

    if (depth > KIS_RTL433_JSON_DEPTH || array == NULL) {
        w->err = 1;
        return;
    }

    if (array->num_values > 0 && array->values == NULL) {
        w->err = 1;
        return;
    }

    jw_put(w, "[", 1);

    for (i = 0; i < array->num_values && !w->err; i++) {
        if (i)
            jw_put(w, ", ", 2);

        memset(&v, 0, sizeof(v));

        /* Element layout follows data.c's dmt table: ints and doubles are packed,
         * everything else is an array of pointers */
        switch (array->type) {
            case DATA_INT:
                v.v_int = ((const int *) array->values)[i];
                break;
            case DATA_DOUBLE:
                v.v_dbl = ((const double *) array->values)[i];
                break;
            case DATA_STRING:
            case DATA_DATA:
            case DATA_ARRAY:
                v.v_ptr = ((void * const *) array->values)[i];
                break;
            default:
                w->err = 1;
                return;
        }

        if (array->type == DATA_DATA && v.v_ptr == NULL) {
            jw_puts(w, "null");
            continue;
        }

        jw_value(w, array->type, v, depth);
    }

    jw_put(w, "]", 1);
}

static void jw_object(kis_jw_t *w, const data_t *data, int depth) {
    int sep = 0;

    if (depth > KIS_RTL433_JSON_DEPTH) {
        w->err = 1;
        return;
    }

    jw_put(w, "{", 1);

    for (; data != NULL && !w->err; data = data->next) {
        if (sep)
            jw_put(w, ", ", 2);

        jw_string(w, data->key);
        jw_put(w, " : ", 3);
        jw_value(w, data->type, data->value, depth);
        sep = 1;
    }

    jw_put(w, "}", 1);
}

int kis_rtl433_json_write(const struct data *data, char *buf, size_t buf_sz) {
    kis_jw_t w;

    if (buf == NULL || buf_sz == 0)
        return -1;

    w.buf = buf;
    w.sz = buf_sz;
    w.len = 0;
    w.err = 0;
    buf[0] = '\0';

    jw_object(&w, data, 0);

    if (w.err || w.len > (size_t) INT32_MAX) {
        buf[0] = '\0';
        return -1;
    }

    return (int) w.len;
}

typedef struct {
    struct data_output output;
    kis_rtl433_record_cb cb;
    void *ctx;
    unsigned long dropped;
    char buf[KIS_RTL433_JSON_MAX];
} kis_rtl433_output_t;

static void R_API_CALLCONV output_print(struct data_output *output, data_t *data) {
    kis_rtl433_output_t *ko = (kis_rtl433_output_t *) output;
    int r = kis_rtl433_json_write(data, ko->buf, sizeof(ko->buf));

    if (r < 0) {
        ko->dropped++;
        return;
    }

    if (ko->cb != NULL)
        (*ko->cb)(ko->ctx, ko->buf, (size_t) r);
}

static void R_API_CALLCONV output_free(struct data_output *output) {
    free(output);
}

/* Only output_print is used; the per-type hooks are for print_value callers,
 * which never see this output, so they print nothing */
static void R_API_CALLCONV print_none_data(struct data_output *o, data_t *d, char const *f) {
    (void) o; (void) d; (void) f;
}

static void R_API_CALLCONV print_none_array(struct data_output *o, data_array_t *d, char const *f) {
    (void) o; (void) d; (void) f;
}

static void R_API_CALLCONV print_none_string(struct data_output *o, const char *d, char const *f) {
    (void) o; (void) d; (void) f;
}

static void R_API_CALLCONV print_none_double(struct data_output *o, double d, char const *f) {
    (void) o; (void) d; (void) f;
}

static void R_API_CALLCONV print_none_int(struct data_output *o, int d, char const *f) {
    (void) o; (void) d; (void) f;
}

struct data_output *kis_rtl433_output_new(kis_rtl433_record_cb cb, void *ctx) {
    kis_rtl433_output_t *ko = (kis_rtl433_output_t *) calloc(1, sizeof(*ko));

    if (ko == NULL)
        return NULL;

    ko->output.print_data = print_none_data;
    ko->output.print_array = print_none_array;
    ko->output.print_string = print_none_string;
    ko->output.print_double = print_none_double;
    ko->output.print_int = print_none_int;
    ko->output.output_start = NULL;
    ko->output.output_print = output_print;
    ko->output.output_free = output_free;
    /* No log records: decoder log calls need log_level >= their level */
    ko->output.log_level = 0;
    ko->cb = cb;
    ko->ctx = ctx;

    return &ko->output;
}

unsigned long kis_rtl433_output_dropped(const struct data_output *output) {
    if (output == NULL)
        return 0;

    return ((const kis_rtl433_output_t *) output)->dropped;
}
