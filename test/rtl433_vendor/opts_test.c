/* The rtl433 helper's definition option parsers (rtl433_opts.c): interface names and device
 * matching, frequency, gain, ppm and protocols, with the inputs the external-binary helper
 * got wrong (its human_to_hz cast unchecked doubles, its index match took trailing junk).
 *
 *   tools/unit.sh <tree> test/rtl433_vendor/opts_test.c --src capture_sdr_rtl433_v2/rtl433_opts.c \
 *       --cflags "-Icapture_sdr_rtl433_v2" --flavor asan
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "rtl433_opts.h"

static int failures = 0;

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

static char err[256];

/* The old helper's index match, for showing what it accepted */
static int old_index(const char *sub, int n) {
    int v = -1;

    if (sscanf(sub, "%d", &v) == 1 && v >= 0 && v < n)
        return v;

    return -1;
}

/* Whether the old helper's human_to_hz gave a non-zero result (its parse, without the
 * unchecked cast) */
static int old_freq_ok(const char *s) {
    char scale[5];
    double f;
    int r = sscanf(s, "%lf%4s", &f, scale);

    if (r == 2)
        return (strcasecmp(scale, "mhz") == 0 || strcasecmp(scale, "khz") == 0 ||
                strcasecmp(scale, "hz") == 0) && f != 0.0;

    return r == 1 && f != 0.0;
}

static int freq(const char *s, uint32_t *hz) {
    return rtl433_parse_freq(s, strlen(s), hz, err, sizeof(err));
}

static void test_freq(void) {
    static const struct { const char *s; uint32_t hz; } good[] = {
        { "433920000", 433920000u },
        { "433.92MHz", 433920000u },
        { "433.92mhz", 433920000u },
        { "433.92MHZ", 433920000u },
        { "868300KHz", 868300000u },
        { "868300khz", 868300000u },
        { "915000000Hz", 915000000u },
        { "1MHz", 1000000u },
        { "2200MHz", 2200000000u },
        { ".5e7", 5000000u },
        { "433.9200004MHz", 433920000u },
        /* Forms the old helper's sscanf("%lf%4s") took and still work */
        { "+433.92MHz", 433920000u },
        { " 433.92MHz", 433920000u },
        { "433.92 MHz", 433920000u },
        { "433.92\tmhz", 433920000u },
        { "433.92  MHz", 433920000u },
        { "433.92MHz ", 433920000u },
        { "433920000 ", 433920000u },
        { "\t868.3 MHz\t", 868300000u },
        { "4.3392e2MHz", 433920000u },
    };
    static const char *bad[] = {
        "", " ", "MHz", "+", "+-433.92MHz", "++433.92MHz", "433.92 M Hz", "433.92+MHz",
        "nan", "NaN", "inf", "infinity", "1e300", "1e300MHz", "0X1Ap20",
        "433.92GHz", "433.92xyz", "433.92M", "0", "0.999MHz", "999999", "2200.000001MHz",
        "4294967296", "1e10", ".", ".MHz", "433..92MHz", "433.92MHzMHz",
        "433920000000000000000000000000000000000000",
    };
    /* The old helper took these but produced garbage or ignored part of the value; now
     * refused (the compatibility changes) */
    static const char *old_only[] = {
        "-433.92MHz", "433.92 MHz extra", "433.92 MHz 5", "0x1A000000", "inf", "-inf",
        "0.5MHz", "5000MHz", "1e300MHz", "433.92\nMHz", "433.92\vMHz",
    };
    uint32_t hz;
    size_t i;

    for (i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
        hz = 0;
        CHECK(freq(good[i].s, &hz) == 0);
        if (hz != good[i].hz)
            fprintf(stderr, "  %s -> %u\n", good[i].s, hz);
        CHECK(hz == good[i].hz);
    }

    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        hz = 12345;
        if (freq(bad[i], &hz) != -1)
            fprintf(stderr, "  accepted '%s'\n", bad[i]);
        CHECK(freq(bad[i], &hz) == -1);
        CHECK(hz == 12345);
        CHECK(err[0] != '\0');
    }

    for (i = 0; i < sizeof(old_only) / sizeof(old_only[0]); i++) {
        CHECK(old_freq_ok(old_only[i]));
        CHECK(freq(old_only[i], &hz) == -1);
    }

    for (i = 0; i < sizeof(good) / sizeof(good[0]); i++)
        CHECK(old_freq_ok(good[i].s));

    /* Length bounded: the value isn't NUL terminated where cf_find_flag returns it */
    CHECK(rtl433_parse_freq("433.92MHz,gain=10", 9, &hz, err, sizeof(err)) == 0 && hz == 433920000u);
    CHECK(rtl433_parse_freq("433.92MHz", 0, &hz, err, sizeof(err)) == -1);
    CHECK(rtl433_parse_freq("433\0.92", 7, &hz, err, sizeof(err)) == -1);
}

static void test_interface(void) {
    rtl433_iface_t i;

    CHECK(rtl433_parse_interface("rtl433", 6, &i, err, sizeof(err)) == 0 && i.kind == RTL433_IFACE_DEFAULT);
    CHECK(rtl433_parse_interface("rtl433-1", 8, &i, err, sizeof(err)) == 0 &&
            i.kind == RTL433_IFACE_ANY && strcmp(i.sub, "1") == 0);
    CHECK(rtl433_parse_interface("rtl433-00000001", 15, &i, err, sizeof(err)) == 0 &&
            i.kind == RTL433_IFACE_ANY && strcmp(i.sub, "00000001") == 0);
    CHECK(rtl433_parse_interface("rtl433-sn-ABC", 13, &i, err, sizeof(err)) == 0 &&
            i.kind == RTL433_IFACE_SERIAL && strcmp(i.sub, "ABC") == 0);
    /* Length bounded, as cf_parse_interface returns it */
    CHECK(rtl433_parse_interface("rtl433-2:channel=1", 8, &i, err, sizeof(err)) == 0 &&
            strcmp(i.sub, "2") == 0);

    CHECK(rtl433_parse_interface("rtl4330", 7, &i, err, sizeof(err)) == -1);
    CHECK(rtl433_parse_interface("rtl433x", 7, &i, err, sizeof(err)) == -1);
    CHECK(rtl433_parse_interface("rtl43", 5, &i, err, sizeof(err)) == -1);
    CHECK(rtl433_parse_interface("rtlsdr-0", 8, &i, err, sizeof(err)) == -1);
    CHECK(rtl433_parse_interface("xrtl433", 7, &i, err, sizeof(err)) == -1);
    CHECK(rtl433_parse_interface("rtl433-", 7, &i, err, sizeof(err)) == -1);
    CHECK(rtl433_parse_interface("rtl433-sn-", 10, &i, err, sizeof(err)) == -1);
    CHECK(rtl433_parse_interface("rtl433-a b", 10, &i, err, sizeof(err)) == -1);
    CHECK(rtl433_parse_interface("rtl433-a\tb", 10, &i, err, sizeof(err)) == -1);
    CHECK(rtl433_parse_interface("rtl433-\xc3\xa9", 9, &i, err, sizeof(err)) == -1);
    CHECK(rtl433_parse_interface("rtl433-a\0b", 10, &i, err, sizeof(err)) == -1);
    CHECK(rtl433_parse_interface("", 0, &i, err, sizeof(err)) == -1);
    CHECK(rtl433_parse_interface(NULL, 4, &i, err, sizeof(err)) == -1);

    {
        char longname[200];
        memset(longname, 'A', sizeof(longname));
        memcpy(longname, "rtl433-", 7);
        CHECK(rtl433_parse_interface(longname, RTL433_IFACE_MAX, &i, err, sizeof(err)) == 0);
        CHECK(rtl433_parse_interface(longname, RTL433_IFACE_MAX + 1, &i, err, sizeof(err)) == -1);
        CHECK(rtl433_parse_interface(longname, sizeof(longname), &i, err, sizeof(err)) == -1);
    }
}

/* Three devices with these serials */
static const char *serials[] = { "00000001", "2", "ABC" };

static int fake_serial(void *ctx, int i, char *serial) {
    (void) ctx;

    if (i < 0 || i >= 3)
        return -1;

    snprintf(serial, RTL433_SERIAL_MAX, "%s", serials[i]);
    return 0;
}

static int fail_serial(void *ctx, int i, char *serial) {
    (void) ctx;
    (void) i;
    memset(serial, 'Z', RTL433_SERIAL_MAX);
    return -1;
}

/* A serial reader that fills the whole buffer without a terminator */
static int long_serial(void *ctx, int i, char *serial) {
    (void) ctx;
    (void) i;
    memset(serial, 'Q', RTL433_SERIAL_MAX);
    return 0;
}

static int match(const char *name, rtl433_serial_fn fn) {
    rtl433_iface_t i;

    if (rtl433_parse_interface(name, strlen(name), &i, err, sizeof(err)) < 0)
        return -100;

    return rtl433_match_device(&i, 3, fn, NULL);
}

static void test_match(void) {
    CHECK(match("rtl433", fake_serial) == 0);
    CHECK(match("rtl433-0", fake_serial) == 0);
    CHECK(match("rtl433-1", fake_serial) == 1);
    /* Serial first: "2" is device 1's serial, not index 2 */
    CHECK(match("rtl433-2", fake_serial) == 1);
    CHECK(match("rtl433-00000001", fake_serial) == 0);
    CHECK(match("rtl433-ABC", fake_serial) == 2);
    CHECK(match("rtl433-sn-ABC", fake_serial) == 2);
    CHECK(match("rtl433-sn-1", fake_serial) == -1);
    CHECK(match("rtl433-3", fake_serial) == -1);
    CHECK(match("rtl433-999999999", fake_serial) == -1);
    CHECK(match("rtl433-9999999999", fake_serial) == -1);
    CHECK(match("rtl433-01", fake_serial) == 1);

    /* The old match took trailing junk and signs as an index */
    CHECK(old_index("1abc", 3) == 1);
    CHECK(match("rtl433-1abc", fake_serial) == -1);
    CHECK(old_index("+1", 3) == 1);
    CHECK(match("rtl433-+1", fake_serial) == -1);
    CHECK(match("rtl433--1", fake_serial) == -1);

    CHECK(match("rtl433-1", fail_serial) == 1);
    CHECK(match("rtl433-sn-ZZZ", fail_serial) == -1);
    CHECK(match("rtl433-1", long_serial) == 1);
    CHECK(match("rtl433-1", NULL) == 1);

    {
        rtl433_iface_t i;
        CHECK(rtl433_parse_interface("rtl433-0", 8, &i, err, sizeof(err)) == 0);
        CHECK(rtl433_match_device(&i, 0, fake_serial, NULL) == -1);
        CHECK(rtl433_match_device(NULL, 3, fake_serial, NULL) == -1);
    }
}

/* 0 is automatic gain, as in rtl_433 (documented); the smallest manual gain is 0.1 */
static void test_gain(void) {
    static const struct { const char *s; const char *out; } good[] = {
        { "auto", "" }, { "AUTO", "" }, { "0", "" }, { "0.0", "" }, { "00", "" }, { "00.0", "" },
        { "0.1", "0.1" }, { "1", "1.0" }, { "49.6", "49.6" }, { "60", "60.0" }, { "60.0", "60.0" }, { "007", "7.0" },
    };
    static const char *bad[] = {
        "", "-1", "+1", "60.1", "61", "100", "1e1", "nan", "inf", "1.25", ".5", "5.", "1..2",
        "1.2.3", " 1", "1 ", "0x10", "auto1", "123456", "49,6", "0.05", "-0", "-0.0",
    };
    char out[16];
    size_t i;

    for (i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
        strcpy(out, "junk");
        CHECK(rtl433_parse_gain(good[i].s, strlen(good[i].s), out, sizeof(out), err, sizeof(err)) == 0);
        CHECK(strcmp(out, good[i].out) == 0);
    }

    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        if (rtl433_parse_gain(bad[i], strlen(bad[i]), out, sizeof(out), err, sizeof(err)) != -1)
            fprintf(stderr, "  gain accepted '%s'\n", bad[i]);
        CHECK(rtl433_parse_gain(bad[i], strlen(bad[i]), out, sizeof(out), err, sizeof(err)) == -1);
        CHECK(out[0] == '\0');
    }

    CHECK(rtl433_parse_gain("10", 2, out, 4, err, sizeof(err)) == -1);
    CHECK(rtl433_parse_gain("10", 2, NULL, 16, err, sizeof(err)) == -1);
}

static void test_ppm(void) {
    int p;

    CHECK(rtl433_parse_ppm("0", 1, &p, err, sizeof(err)) == 0 && p == 0);
    CHECK(rtl433_parse_ppm("55", 2, &p, err, sizeof(err)) == 0 && p == 55);
    CHECK(rtl433_parse_ppm("-55", 3, &p, err, sizeof(err)) == 0 && p == -55);
    CHECK(rtl433_parse_ppm("+55", 3, &p, err, sizeof(err)) == 0 && p == 55);
    CHECK(rtl433_parse_ppm("1000", 4, &p, err, sizeof(err)) == 0 && p == 1000);
    CHECK(rtl433_parse_ppm("-1000", 5, &p, err, sizeof(err)) == 0 && p == -1000);

    p = 7;
    CHECK(rtl433_parse_ppm("1001", 4, &p, err, sizeof(err)) == -1 && p == 7);
    CHECK(rtl433_parse_ppm("-1001", 5, &p, err, sizeof(err)) == -1);
    CHECK(rtl433_parse_ppm("", 0, &p, err, sizeof(err)) == -1);
    CHECK(rtl433_parse_ppm("-", 1, &p, err, sizeof(err)) == -1);
    CHECK(rtl433_parse_ppm("--5", 3, &p, err, sizeof(err)) == -1);
    CHECK(rtl433_parse_ppm("5.5", 3, &p, err, sizeof(err)) == -1);
    CHECK(rtl433_parse_ppm("5x", 2, &p, err, sizeof(err)) == -1);
    CHECK(rtl433_parse_ppm(" 5", 2, &p, err, sizeof(err)) == -1);
    CHECK(rtl433_parse_ppm("99999999999999999999", 20, &p, err, sizeof(err)) == -1);
    CHECK(rtl433_parse_ppm("4294967297", 10, &p, err, sizeof(err)) == -1 && p == 7);
}

static int protos(const char *s, unsigned int n, rtl433_protocols_t *p) {
    return rtl433_parse_protocols(s, strlen(s), n, p, err, sizeof(err));
}

static void test_protocols(void) {
    rtl433_protocols_t p;
    char big[1024];
    size_t i;

    CHECK(protos("1", 300, &p) == 0 && p.count == 1 && !p.negate && p.num[0] == 1);
    CHECK(protos("19,40,300", 300, &p) == 0 && p.count == 3 && !p.negate &&
            p.num[0] == 19 && p.num[1] == 40 && p.num[2] == 300);
    CHECK(protos("-19,-40", 300, &p) == 0 && p.count == 2 && p.negate &&
            p.num[0] == 19 && p.num[1] == 40);

    CHECK(protos("", 300, &p) == -1);
    CHECK(protos("0", 300, &p) == -1);
    CHECK(protos("-0", 300, &p) == -1);
    CHECK(protos("301", 300, &p) == -1);
    CHECK(protos("1,-2", 300, &p) == -1);
    CHECK(protos("-1,2", 300, &p) == -1);
    CHECK(protos("1,1", 300, &p) == -1);
    CHECK(protos("1,", 300, &p) == -1);
    CHECK(protos(",1", 300, &p) == -1);
    CHECK(protos("1,,2", 300, &p) == -1);
    CHECK(protos("1 ,2", 300, &p) == -1);
    CHECK(protos("+1", 300, &p) == -1);
    CHECK(protos("--1", 300, &p) == -1);
    CHECK(protos("1x", 300, &p) == -1);
    CHECK(protos("65536", 300, &p) == -1);
    CHECK(protos("65537", 70000, &p) == -1);
    CHECK(protos("1:v", 300, &p) == -1);
    CHECK(protos("1", 0, &p) == -1);
    CHECK(rtl433_parse_protocols("1\0", 2, 300, &p, err, sizeof(err)) == -1);
    /* Length bounded */
    CHECK(rtl433_parse_protocols("1,2,uuid=x", 3, 300, &p, err, sizeof(err)) == 0 && p.count == 2);

    /* 64 entries fit, 65 don't */
    big[0] = '\0';
    for (i = 1; i <= 64; i++)
        snprintf(big + strlen(big), sizeof(big) - strlen(big), "%s%zu", i > 1 ? "," : "", i);
    CHECK(protos(big, 300, &p) == 0 && p.count == 64);
    snprintf(big + strlen(big), sizeof(big) - strlen(big), ",65");
    CHECK(protos(big, 300, &p) == -1);
}

/* logger.h: FATAL 1, CRITICAL 2 (essential information, not an error), ERROR 3, WARNING 4,
 * NOTICE 5, INFO 6, DEBUG 7, TRACE 8 */
static void test_log_kind(void) {
    CHECK(rtl433_log_kind(1) == RTL433_LOG_KIND_ERROR);
    CHECK(rtl433_log_kind(2) == RTL433_LOG_KIND_QUIET);
    CHECK(rtl433_log_kind(3) == RTL433_LOG_KIND_ERROR);
    CHECK(rtl433_log_kind(4) == RTL433_LOG_KIND_WARNING);
    CHECK(rtl433_log_kind(5) == RTL433_LOG_KIND_QUIET);
    CHECK(rtl433_log_kind(8) == RTL433_LOG_KIND_QUIET);
    CHECK(rtl433_log_kind(0) == RTL433_LOG_KIND_QUIET);
    CHECK(rtl433_log_kind(-1) == RTL433_LOG_KIND_QUIET);
}

int main(void) {
    test_freq();
    test_interface();
    test_match();
    test_gain();
    test_ppm();
    test_protocols();
    test_log_kind();

    if (failures) {
        fprintf(stderr, "opts_test: %d failures\n", failures);
        return 1;
    }

    printf("opts_test: ok\n");
    return 0;
}
