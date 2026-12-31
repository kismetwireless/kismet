/* test_diag_replaygps.c - unit tests for the replaygps= track.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Links only diag_replaygps.c. Every position is made up, in mid-ocean.
 */

#ifdef CELL_SELFTEST

#include "diag_replaygps.h"

#include <math.h>
#include <string.h>

static int failures = 0;

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        failures++; \
    } \
} while (0)

static diag_replaygps_t *track(const char *text, size_t *skipped) {
    FILE *f = tmpfile();
    if (f == NULL)
        return NULL;
    fputs(text, f);
    rewind(f);
    diag_replaygps_t *t = diag_replaygps_read(f, skipped);
    fclose(f);
    return t;
}

/* The track places `when` at lat/lon, from a fix of time `ft` */
static int at(const diag_replaygps_t *t, double when, double lat, double lon, double ft) {
    double la = 999, lo = 999, fx = 999;
    return diag_replaygps_at(t, when, &la, &lo, &fx) == 1 &&
           fabs(la - lat) < 1e-9 && fabs(lo - lon) < 1e-9 && fx == ft;
}

static int nowhere(const diag_replaygps_t *t, double when) {
    double la = 999, lo = 999, fx = 999;
    return diag_replaygps_at(t, when, &la, &lo, &fx) == 0 &&
           la == 999 && lo == 999 && fx == 999;
}

#define FIX(t, la, lo) "{\"system_time\":5,\"latest_packet_timestamp\":" t \
                       ",\"lat\":" la ",\"lon\":" lo "}\n"

static void test_join(void) {
    size_t skipped = 9;
    diag_replaygps_t *t = track(FIX("1000", "30.0", "-40.0") FIX("1010", "31.0", "-42.0")
                                FIX("1100", "35.0", "-45.0"), &skipped);
    CHECK(diag_replaygps_count(t) == 3 && skipped == 0, "3 fixes, %zu skipped", skipped);

    CHECK(at(t, 1000, 30.0, -40.0, 1000), "at a fix");
    CHECK(at(t, 1002.5, 30.25, -40.5, 1000), "between two, nearer the first");
    CHECK(at(t, 1007.5, 30.75, -41.5, 1010), "between two, nearer the second");
    /* 1010 and 1100 are too far apart to draw a line between */
    CHECK(at(t, 1020, 31.0, -42.0, 1010), "in a hole, after its first end");
    CHECK(at(t, 1040, 31.0, -42.0, 1010), "30 s after a fix is near enough");
    CHECK(nowhere(t, 1040.5), "more than 30 s from both ends is nowhere");
    CHECK(at(t, 1070, 35.0, -45.0, 1100), "30 s before a fix is near enough");
    CHECK(nowhere(t, 1069.5), "just before that is nowhere");
    CHECK(at(t, 970, 30.0, -40.0, 1000) && nowhere(t, 969), "before the first fix");
    CHECK(at(t, 1130, 35.0, -45.0, 1100) && nowhere(t, 1131), "after the last fix");
    CHECK(nowhere(t, NAN) && nowhere(t, INFINITY) && nowhere(NULL, 1000), "no time, no track");
    diag_replaygps_free(t);

    /* Both ends near enough, though more than 30 s apart */
    t = track(FIX("1000", "30.0", "-40.0") FIX("1040", "34.0", "-40.0"), &skipped);
    CHECK(at(t, 1030, 33.0, -40.0, 1040), "a 40 s gap, both ends within 30 s");
    CHECK(at(t, 1035, 34.0, -40.0, 1040), "one end 35 s away: the near fix alone");
    diag_replaygps_free(t);
}

static void test_order(void) {
    size_t skipped;
    /* No packet came between the three fixes stamped 1010 */
    diag_replaygps_t *t = track(FIX("1010", "31.0", "-40.0") FIX("1010", "33.0", "-40.0")
                                FIX("1010", "32.0", "-40.0") FIX("1020", "36.0", "-40.0")
                                FIX("1000", "30.0", "-40.0"), &skipped);
    CHECK(diag_replaygps_count(t) == 5, "5 fixes");
    CHECK(at(t, 1010, 31.0, -40.0, 1010), "at a shared time: the first fix");
    CHECK(at(t, 1005, 30.5, -40.0, 1010), "before a shared time: the first fix");
    CHECK(at(t, 1015, 34.0, -40.0, 1020), "after a shared time: the last fix");
    diag_replaygps_free(t);

    t = track(FIX("1000", "10.0", "179.0") FIX("1010", "12.0", "-179.0"), &skipped);
    CHECK(at(t, 1004, 10.0, 179.0, 1000) && at(t, 1006, 12.0, -179.0, 1010),
          "across the 180th meridian: the near fix");
    diag_replaygps_free(t);
}

static void test_lines(void) {
    size_t skipped;
    diag_replaygps_t *t = track(
        FIX("null", "30.0", "-40.0")            /* no packet yet */
        FIX("1000", "0.0", "0.0")
        FIX("1000", "90.5", "-40.0")
        FIX("1000", "30.0", "-180.5")
        FIX("1000", "\"30.0\"", "-40.0")
        FIX("1000", "0x1e", "-40.0")
        FIX("1000", "nan", "-40.0")
        FIX("1000", "1e999", "-40.0")
        FIX("1e999", "30.0", "-40.0")
        "5," FIX("1000", "30.0", "-40.0")       /* its start is missing */
        "{\"latest_packet_timestamp\":1000,\"lon\":-40.0}\n"
        "[1000,30.0,-40.0]\n"
        "\n  \r\n"
        "{ \"lon\" : -40 , \"lat\" : 3e1 , \"latest_packet_timestamp\" : 1000 }\r\n"
        "{\"latest_packet_timestamp\":1010,\"lat\":31.0,\"lon\":-4", &skipped);
    CHECK(diag_replaygps_count(t) == 1 && skipped == 13, "%zu fixes, %zu skipped",
          diag_replaygps_count(t), skipped);
    CHECK(at(t, 1000, 30.0, -40.0, 1000), "spaces, key order and exponents");
    diag_replaygps_free(t);

    /* A last line without a newline is whole when the object is */
    t = track("{\"latest_packet_timestamp\":1000,\"lat\":-30.0,\"lon\":0}", &skipped);
    CHECK(at(t, 1000, -30.0, 0.0, 1000) && skipped == 0, "no newline at the end");
    diag_replaygps_free(t);

    t = track("", &skipped);
    CHECK(t != NULL && diag_replaygps_count(t) == 0 && skipped == 0 && nowhere(t, 0),
          "an empty file is a track of none");
    diag_replaygps_free(t);

    /* A line too long to be one is skipped whole, and the next is read */
    char big[4096];
    memset(big, 'x', sizeof(big));
    snprintf(big + 3000, sizeof(big) - 3000, "\n%s", FIX("1000", "30.0", "-40.0"));
    t = track(big, &skipped);
    CHECK(diag_replaygps_count(t) == 1 && skipped == 1, "over-long line: %zu fixes, %zu skipped",
          diag_replaygps_count(t), skipped);
    diag_replaygps_free(t);

    CHECK(diag_replaygps_count(NULL) == 0, "no track has no fixes");
    diag_replaygps_free(NULL);
}

/* More fixes than one allocation holds, out of order */
static void test_many(void) {
    FILE *f = tmpfile();
    size_t skipped;
    CHECK(f != NULL, "tmpfile");
    if (f == NULL)
        return;
    for (int i = 0; i < 2000; i++) {
        int k = (i * 7) % 2000;
        fprintf(f, "{\"latest_packet_timestamp\":%d,\"lat\":%.4f,\"lon\":-40.0}\n",
                1000 + 100 * k, 10.0 + k * 0.01);
    }
    rewind(f);
    diag_replaygps_t *t = diag_replaygps_read(f, &skipped);
    fclose(f);
    CHECK(diag_replaygps_count(t) == 2000 && skipped == 0, "2000 fixes");
    for (int k = 0; k < 2000; k += 37)
        CHECK(at(t, 1005 + 100 * k, 10.0 + k * 0.01, -40.0, 1000 + 100 * k), "fix %d", k);
    diag_replaygps_free(t);
}

int main(void) {
    test_join();
    test_order();
    test_lines();
    test_many();
    if (failures) {
        fprintf(stderr, "test_diag_replaygps: %d FAILED\n", failures);
        return 1;
    }
    printf("test_diag_replaygps: all passed\n");
    return 0;
}

#endif /* CELL_SELFTEST */
