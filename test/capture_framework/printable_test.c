/* Device text printed to a terminal by --list.
 *
 *   tools/unit.sh <tree> test/capture_framework/printable_test.c --set framework \
 *       --libs "-llzma -lcap" --flavor asan
 *
 * cf_fputs_printable passes printable ASCII and well-formed, printable UTF-8 and
 * writes every other byte as \xNN: C0 controls, DEL, C1 controls (raw or UTF-8
 * encoded), bidi controls, overlong forms, surrogates, code points past U+10FFFF,
 * stray continuation bytes and cut-off sequences.  A backslash is doubled so an
 * escape can't be forged.  Input past max_len bytes is dropped with "...", never
 * splitting a character.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "capture_framework.h"

static int failures = 0;

/* Prints s escaped, so a failing case can't put control bytes on the terminal */
static void dump(const char *label, const char *s) {
    const unsigned char *p;

    fprintf(stderr, "  %s [", label);
    for (p = (const unsigned char *) s; *p; p++) {
        if (*p >= 0x20 && *p < 0x7f)
            fputc(*p, stderr);
        else
            fprintf(stderr, "<%02x>", *p);
    }
    fprintf(stderr, "]\n");
}

static void check(const char *in, size_t max_len, const char *want, int line) {
    char *out = NULL;
    size_t out_sz = 0;
    FILE *f;

    if ((f = open_memstream(&out, &out_sz)) == NULL) {
        fprintf(stderr, "FAIL line %d: open_memstream\n", line);
        failures++;
        return;
    }

    cf_fputs_printable(f, in, max_len);
    fclose(f);

    if (out == NULL || strcmp(out, want) != 0) {
        fprintf(stderr, "FAIL line %d\n", line);
        dump("got ", out != NULL ? out : "(null)");
        dump("want", want);
        failures++;
    }

    free(out);
}

#define CHECK_P(in, max, want) check(in, max, want, __LINE__)

int main(void) {
    /* Printable text is unchanged */
    CHECK_P("wlan0", 512, "wlan0");
    CHECK_P("", 512, "");
    CHECK_P(NULL, 512, "");
    CHECK_P(" ~!az", 512, " ~!az");

    /* Backslashes are doubled */
    CHECK_P("a\\x1b", 512, "a\\\\x1b");

    /* C0 controls and DEL */
    CHECK_P("\x1b]0;x\x07", 512, "\\x1b]0;x\\x07");
    CHECK_P("a\tb\r\nc\x7f", 512, "a\\x09b\\x0d\\x0ac\\x7f");
    CHECK_P("\x01\x1f", 512, "\\x01\\x1f");

    /* Valid UTF-8 passes: 2, 3 and 4 byte forms, NBSP, U+10FFFF */
    CHECK_P("caf\xc3\xa9", 512, "caf\xc3\xa9");
    CHECK_P("\xc2\xa0", 512, "\xc2\xa0");
    CHECK_P("\xe2\x82\xac", 512, "\xe2\x82\xac");
    CHECK_P("\xf0\x9f\x98\x80", 512, "\xf0\x9f\x98\x80");
    CHECK_P("\xf4\x8f\xbf\xbf", 512, "\xf4\x8f\xbf\xbf");

    /* C1 controls, raw and encoded (U+0080, U+009B CSI, U+009F) */
    CHECK_P("\x9b" "31m", 512, "\\x9b31m");
    CHECK_P("\xc2\x80", 512, "\\xc2\\x80");
    CHECK_P("\xc2\x9b" "2J", 512, "\\xc2\\x9b2J");
    CHECK_P("\xc2\x9f", 512, "\\xc2\\x9f");

    /* Bidi marks (ALM, LRM, RLM), embeddings, overrides and isolates */
    CHECK_P("\xd8\x9c", 512, "\\xd8\\x9c");
    CHECK_P("\xe2\x80\x8e", 512, "\\xe2\\x80\\x8e");
    CHECK_P("\xe2\x80\x8f", 512, "\\xe2\\x80\\x8f");
    CHECK_P("\xe2\x80\xaa", 512, "\\xe2\\x80\\xaa");
    CHECK_P("\xe2\x80\xae", 512, "\\xe2\\x80\\xae");
    CHECK_P("\xe2\x81\xa6", 512, "\\xe2\\x81\\xa6");
    CHECK_P("\xe2\x81\xa9", 512, "\\xe2\\x81\\xa9");
    /* Neighbours of those ranges pass */
    CHECK_P("\xe2\x80\x8d\xe2\x80\xaf\xe2\x81\xaa", 512, "\xe2\x80\x8d\xe2\x80\xaf\xe2\x81\xaa");

    /* Overlong forms, surrogates, past U+10FFFF, bad lead bytes */
    CHECK_P("\xc0\x80", 512, "\\xc0\\x80");
    CHECK_P("\xc1\xbf", 512, "\\xc1\\xbf");
    CHECK_P("\xe0\x80\xaf", 512, "\\xe0\\x80\\xaf");
    CHECK_P("\xf0\x80\x80\x80", 512, "\\xf0\\x80\\x80\\x80");
    CHECK_P("\xed\xa0\x80", 512, "\\xed\\xa0\\x80");
    CHECK_P("\xf4\x90\x80\x80", 512, "\\xf4\\x90\\x80\\x80");
    CHECK_P("\xf5\x80\x80\x80", 512, "\\xf5\\x80\\x80\\x80");
    CHECK_P("\xff\xfe", 512, "\\xff\\xfe");

    /* Stray continuation bytes and cut-off sequences */
    CHECK_P("\x80" "a", 512, "\\x80a");
    CHECK_P("a\xe2\x82", 512, "a\\xe2\\x82");
    CHECK_P("\xe2\x82" "A", 512, "\\xe2\\x82A");
    CHECK_P("\xf0\x9f\x98", 512, "\\xf0\\x9f\\x98");

    /* Length bound: cut with "...", never inside a character */
    CHECK_P("abcdef", 3, "abc...");
    CHECK_P("abc", 3, "abc");
    CHECK_P("abc", 0, "...");
    CHECK_P("", 0, "");
    CHECK_P("ab\xc3\xa9", 3, "ab...");
    CHECK_P("ab\xc3\xa9", 4, "ab\xc3\xa9");
    CHECK_P("ab\x1b" "c", 3, "ab\\x1b...");

    if (failures) {
        fprintf(stderr, "printable_test: %d failures\n", failures);
        return 1;
    }

    fprintf(stderr, "printable_test: all passed\n");
    return 0;
}
