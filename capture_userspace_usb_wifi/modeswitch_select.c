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

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "modeswitch_select.h"

/* A bus or port number: 1-255, at most 3 digits */
static int ms_parse_num(const char **p, unsigned int *out) {
    unsigned int v = 0;
    size_t digits = 0;

    while (**p >= '0' && **p <= '9') {
        if (++digits > 3)
            return -EINVAL;
        v = v * 10 + (unsigned int) (**p - '0');
        (*p)++;
    }

    if (digits == 0 || v == 0 || v > 255)
        return -EINVAL;

    *out = v;
    return 0;
}

/* 1-4 hex digits */
static int ms_parse_hex16(const char **p, uint16_t *out) {
    unsigned int v = 0;
    size_t digits = 0;

    for (;; (*p)++) {
        unsigned int d;
        char c = **p;

        if (c >= '0' && c <= '9')
            d = (unsigned int) (c - '0');
        else if (c >= 'a' && c <= 'f')
            d = (unsigned int) (c - 'a') + 10;
        else if (c >= 'A' && c <= 'F')
            d = (unsigned int) (c - 'A') + 10;
        else
            break;

        if (++digits > 4)
            return -EINVAL;
        v = (v << 4) | d;
    }

    if (digits == 0)
        return -EINVAL;

    *out = (uint16_t) v;
    return 0;
}

static int ms_parse_id(const char *p, struct ms_selector *sel) {
    if (ms_parse_hex16(&p, &sel->vid) < 0 || *p++ != ':')
        return -EINVAL;
    if (ms_parse_hex16(&p, &sel->pid) < 0 || *p != '\0')
        return -EINVAL;

    sel->kind = MS_SELECT_ID;
    return 0;
}

/* bus-port[.port...], rewritten without leading zeros */
static int ms_parse_path(const char *p, struct ms_selector *sel) {
    unsigned int num;
    size_t ports = 0;
    int off;

    if (ms_parse_num(&p, &num) < 0 || *p++ != '-')
        return -EINVAL;

    off = snprintf(sel->path, sizeof(sel->path), "%u", num);

    for (;;) {
        if (ms_parse_num(&p, &num) < 0 || ++ports > MS_PATH_MAX_PORTS)
            return -EINVAL;

        if (off < 0 || (size_t) off >= sizeof(sel->path))
            return -EINVAL;
        off += snprintf(sel->path + off, sizeof(sel->path) - (size_t) off, "%c%u", ports == 1 ? '-' : '.', num);

        if (*p == '\0')
            break;
        if (*p++ != '.')
            return -EINVAL;
    }

    if (off < 0 || (size_t) off >= sizeof(sel->path))
        return -EINVAL;

    sel->kind = MS_SELECT_PATH;
    return 0;
}

int ms_parse_selector(const char *arg, struct ms_selector *sel) {
    size_t len;
    int r;

    memset(sel, 0, sizeof(*sel));

    if (arg == NULL)
        return -EINVAL;

    len = strnlen(arg, MS_SELECTOR_MAX_LEN + 1);
    if (len == 0 || len > MS_SELECTOR_MAX_LEN)
        return -EINVAL;

    if (memchr(arg, ':', len) != NULL)
        r = ms_parse_id(arg, sel);
    else
        r = ms_parse_path(arg, sel);

    if (r < 0)
        memset(sel, 0, sizeof(*sel));

    return r;
}

bool ms_selector_match(const struct ms_selector *sel, uint16_t vid, uint16_t pid, const char *path) {
    switch (sel->kind) {
        case MS_SELECT_ALL:
            return true;
        case MS_SELECT_PATH:
            return path != NULL && strncmp(path, sel->path, sizeof(sel->path)) == 0;
        case MS_SELECT_ID:
            return vid == sel->vid && pid == sel->pid;
    }

    return false;
}
