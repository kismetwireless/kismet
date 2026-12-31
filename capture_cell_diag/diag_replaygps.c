/* diag_replaygps.c - see diag_replaygps.h.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "diag_replaygps.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    double when, lat, lon;
    size_t line;        /* keeps the file's order between equal times */
} gpsfix_t;

struct diag_replaygps {
    gpsfix_t *fix;
    size_t n;
};

#define REPLAYGPS_LINE_MAX 1024

/* A number in a flat JSON object. 0 when the key is absent or its value is
 * anything else (null, a string). */
static int json_number_at(const char *line, const char *key, double *out) {
    char quoted[64];
    snprintf(quoted, sizeof(quoted), "\"%s\"", key);
    const char *p = strstr(line, quoted);
    if (p == NULL)
        return 0;
    p += strlen(quoted);
    p += strspn(p, " \t");
    if (*p++ != ':')
        return 0;
    p += strspn(p, " \t");

    size_t len = strspn(p, "+-.0123456789eE");
    char *end;
    double v = strtod(p, &end);
    if (len == 0 || end != p + len || !isfinite(v))
        return 0;
    *out = v;
    return 1;
}

static int parse_line(const char *line, gpsfix_t *f) {
    size_t n = strlen(line);
    while (n > 0 && strchr(" \t\r\n", line[n - 1]) != NULL)
        n--;
    /* A recording that was cut off ends in half a line */
    if (n == 0 || line[strspn(line, " \t")] != '{' || line[n - 1] != '}')
        return 0;
    return json_number_at(line, "latest_packet_timestamp", &f->when) &&
           json_number_at(line, "lat", &f->lat) &&
           json_number_at(line, "lon", &f->lon) &&
           fabs(f->lat) <= 90.0 && fabs(f->lon) <= 180.0 &&
           (f->lat != 0.0 || f->lon != 0.0);
}

static int by_time(const void *a, const void *b) {
    const gpsfix_t *x = (const gpsfix_t *) a, *y = (const gpsfix_t *) b;
    if (x->when != y->when)
        return x->when < y->when ? -1 : 1;
    return x->line < y->line ? -1 : x->line > y->line;
}

diag_replaygps_t *diag_replaygps_read(FILE *f, size_t *skipped) {
    diag_replaygps_t *t = (diag_replaygps_t *) calloc(1, sizeof(*t));
    size_t cap = 0;
    char line[REPLAYGPS_LINE_MAX];
    *skipped = 0;
    if (t == NULL)
        return NULL;

    while (fgets(line, sizeof(line), f) != NULL) {
        gpsfix_t fix;
        size_t len = strlen(line);
        int whole = (len > 0 && line[len - 1] == '\n') || feof(f);
        if (!whole) {
            int c;
            while ((c = fgetc(f)) != EOF && c != '\n')
                ;
        }
        if (whole && line[strspn(line, " \t\r\n")] == '\0')
            continue;
        if (!whole || !parse_line(line, &fix)) {
            (*skipped)++;
            continue;
        }
        if (t->n == cap) {
            size_t want = cap ? cap * 2 : 256;
            gpsfix_t *grown = (gpsfix_t *) realloc(t->fix, want * sizeof(*grown));
            if (grown == NULL) {
                diag_replaygps_free(t);
                return NULL;
            }
            t->fix = grown;
            cap = want;
        }
        fix.line = t->n;
        t->fix[t->n++] = fix;
    }
    if (ferror(f)) {
        diag_replaygps_free(t);
        return NULL;
    }
    if (t->n > 1)
        qsort(t->fix, t->n, sizeof(t->fix[0]), by_time);
    return t;
}

void diag_replaygps_free(diag_replaygps_t *t) {
    if (t != NULL)
        free(t->fix);
    free(t);
}

size_t diag_replaygps_count(const diag_replaygps_t *t) {
    return t != NULL ? t->n : 0;
}

int diag_replaygps_at(const diag_replaygps_t *t, double when,
                      double *lat, double *lon, double *fix_time) {
    if (t == NULL || t->n == 0)
        return 0;

    /* The first fix at or after `when`. With no packet between them, several
     * fixes share a time: the first is the nearest to that packet, and the last
     * is the nearest to what follows. */
    size_t lo = 0, hi = t->n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (t->fix[mid].when < when)
            lo = mid + 1;
        else
            hi = mid;
    }
    const gpsfix_t *after = lo < t->n ? &t->fix[lo] : NULL;
    const gpsfix_t *before = lo > 0 ? &t->fix[lo - 1] : NULL;
    double da = after != NULL ? after->when - when : INFINITY;
    double db = before != NULL ? when - before->when : INFINITY;
    const gpsfix_t *near = da <= db ? after : before;

    if (fmin(da, db) > DIAG_REPLAYGPS_MAX_GAP_S)
        return 0;
    *lat = near->lat;
    *lon = near->lon;
    *fix_time = near->when;
    /* Not across the 180th meridian, where the line between them would run
     * round the world */
    if (da > 0 && fmax(da, db) <= DIAG_REPLAYGPS_MAX_GAP_S &&
            fabs(after->lon - before->lon) <= 180.0) {
        double part = db / (db + da);
        *lat = before->lat + part * (after->lat - before->lat);
        *lon = before->lon + part * (after->lon - before->lon);
    }
    return 1;
}
