/* Fuzzes cf_fputs_printable: whatever the input, the output is well-formed UTF-8
 * with no C0, DEL, C1 or bidi controls, and is bounded by the input limit.
 *
 *   tools/unit.sh <tree> test/capture_framework/printable_fuzz.c --set framework \
 *       --libs "-llzma -lcap" --flavor fuzz
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "capture_framework.h"

static int term_safe(const unsigned char *p, size_t sz) {
    const unsigned char *end = p + sz;
    unsigned int cp, len, i;

    while (p < end) {
        if (*p >= 0x20 && *p < 0x7f) {
            p++;
            continue;
        }

        if (*p >= 0xc2 && *p <= 0xdf) {
            len = 2;
            cp = *p & 0x1f;
        } else if (*p >= 0xe0 && *p <= 0xef) {
            len = 3;
            cp = *p & 0x0f;
        } else if (*p >= 0xf0 && *p <= 0xf4) {
            len = 4;
            cp = *p & 0x07;
        } else {
            return 0;
        }

        if ((size_t) (end - p) < len)
            return 0;

        for (i = 1; i < len; i++) {
            if ((p[i] & 0xc0) != 0x80)
                return 0;
            cp = (cp << 6) | (p[i] & 0x3f);
        }

        if ((len == 3 && cp < 0x800) || (len == 4 && cp < 0x10000) || cp > 0x10ffff ||
                (cp >= 0xd800 && cp <= 0xdfff) || cp <= 0x9f || cp == 0x061c || cp == 0x200e || cp == 0x200f ||
                (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069))
            return 0;

        p += len;
    }

    return 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char *in, *out = NULL;
    size_t out_sz = 0;
    size_t max_len;
    FILE *f;

    if (size < 1)
        return 0;

    /* First byte picks the limit */
    max_len = data[0];
    data++;
    size--;

    if ((in = (char *) malloc(size + 1)) == NULL)
        return 0;
    memcpy(in, data, size);
    in[size] = 0;

    if ((f = open_memstream(&out, &out_sz)) == NULL) {
        free(in);
        return 0;
    }

    cf_fputs_printable(f, in, max_len);
    fclose(f);

    /* Each input byte becomes at most 4 output bytes, plus "..." */
    if (out_sz > max_len * 4 + 3 || !term_safe((const unsigned char *) out, out_sz))
        abort();

    free(out);
    free(in);
    return 0;
}
