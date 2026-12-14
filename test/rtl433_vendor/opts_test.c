/* The rtl433 helper's definition option parsers (rtl433_opts.c): interface names and device
 * matching, frequency, gain, ppm and protocols, with the inputs the external-binary helper
 * got wrong (its human_to_hz cast unchecked doubles, its index match took trailing junk);
 * the strict channel grammar, channels= lists and the initial frequency, tuner ranges and
 * repeated options.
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

    /* GHz, which the old helper didn't take, and rounding to whole Hz before the range
     * check, as the strict channel grammar does */
    CHECK(freq("1.2GHz", &hz) == 0 && hz == 1200000000u);
    CHECK(freq("0.001ghz", &hz) == 0 && hz == 1000000u);
    CHECK(freq("2.2 GHz", &hz) == 0 && hz == 2200000000u);
    CHECK(freq("2.3GHz", &hz) == -1);
    CHECK(freq("999999.5", &hz) == 0 && hz == 1000000u);
    CHECK(freq("999999.4", &hz) == -1);
    CHECK(freq("2200000000.4Hz", &hz) == 0 && hz == 2200000000u);
    CHECK(freq("2200000000.6Hz", &hz) == -1);
    /* The longest strict channel, 32 characters, is a channel= value too */
    CHECK(rtl433_parse_channel("0.773333333333333333333333337Ghz", 32, &hz, err, sizeof(err)) == 0);
    CHECK(freq("0.773333333333333333333333337Ghz", &hz) == 0 && hz == 773333333u);
    CHECK(freq("  0.773333333333333333333333337Ghz\t", &hz) == 0 && hz == 773333333u);
    CHECK(freq("0.7733333333333333333333333333333333333333333333337Ghz", &hz) == -1);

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

static int chan(const char *s, uint32_t *hz) {
    return rtl433_parse_channel(s, strlen(s), hz, err, sizeof(err));
}

/* The strict hop / tune grammar: number and unit, nothing else */
static void test_channel(void) {
    static const struct { const char *s; uint32_t hz; } good[] = {
        { "433.92MHz", 433920000u },
        { "433.92mhz", 433920000u },
        { "433.92MHZ", 433920000u },
        { "433.92mHz", 433920000u },
        { "868300kHz", 868300000u },
        { "868300KHZ", 868300000u },
        { "915000000Hz", 915000000u },
        { "915000000hz", 915000000u },
        { "1.2GHz", 1200000000u },
        { "2.2ghz", 2200000000u },
        { "1MHz", 1000000u },
        { "1000000Hz", 1000000u },
        { "2200MHz", 2200000000u },
        { "2200000000Hz", 2200000000u },
        { "0.001GHz", 1000000u },
        { "433.9200004MHz", 433920000u },
        { "000433.92MHz", 433920000u },
        { "315MHz", 315000000u },
        { "1000001.5Hz", 1000002u },
    };
    static const char *bad[] = {
        "", "MHz", "433920000", "433.92", " 433.92MHz", "433.92MHz ", "433.92 MHz", "+433.92MHz",
        "-433.92MHz", "4.3392e2MHz", "433.92e0MHz", "0x1AMHz", "nan", "nanMHz", "infMHz",
        "433.MHz", ".92MHz", "433..92MHz", "433.92.1MHz", "433.92M", "433.92Mhzz", "433.92THz",
        "999999Hz", "999999.4Hz", "0MHz", "0.999999MHz", "2200000001Hz", "2200.0000006MHz",
        "2200000000.6Hz", "2.3GHz", "4294967296Hz", "433,92MHz", "433.92\tMHz", "433.92MHz\n",
        "000000000000000000000000433.92MHz",
    };
    uint32_t hz;
    size_t i;

    for (i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
        hz = 0;
        if (chan(good[i].s, &hz) != 0 || hz != good[i].hz)
            fprintf(stderr, "  %s -> %u (%s)\n", good[i].s, hz, err);
        CHECK(chan(good[i].s, &hz) == 0);
        CHECK(hz == good[i].hz);
        /* Every strict channel is also a valid channel= value, the same */
        hz = 0;
        CHECK(freq(good[i].s, &hz) == 0 && hz == good[i].hz);
    }

    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        hz = 12345;
        if (chan(bad[i], &hz) != -1)
            fprintf(stderr, "  accepted '%s'\n", bad[i]);
        CHECK(chan(bad[i], &hz) == -1);
        CHECK(hz == 12345);
        CHECK(err[0] != '\0');
    }

    /* The edges +-1 Hz */
    CHECK(chan("999999Hz", &hz) == -1);
    CHECK(chan("1000000Hz", &hz) == 0 && hz == 1000000u);
    CHECK(chan("2200000000Hz", &hz) == 0 && hz == 2200000000u);
    CHECK(chan("2200000001Hz", &hz) == -1);

    /* Rounded to whole Hz first: these round into range, for channel= too */
    CHECK(chan("999999.5Hz", &hz) == 0 && hz == 1000000u);
    CHECK(chan("2200000000.4Hz", &hz) == 0 && hz == 2200000000u);
    CHECK(freq("999999.5Hz", &hz) == 0 && hz == 1000000u);
    CHECK(freq("2200000000.4Hz", &hz) == 0 && hz == 2200000000u);

    /* Bounded by length, not NUL */
    CHECK(rtl433_parse_channel("433.92MHz,915MHz", 9, &hz, err, sizeof(err)) == 0 && hz == 433920000u);
    CHECK(rtl433_parse_channel("433\0.92MHz", 10, &hz, err, sizeof(err)) == -1);
    CHECK(rtl433_parse_channel("123456789012345678901234567890MHz", 33, &hz, err, sizeof(err)) == -1);
    CHECK(rtl433_parse_channel(NULL, 0, &hz, err, sizeof(err)) == -1);
    /* A NULL err is allowed (the channel callback has nowhere to put it) */
    CHECK(rtl433_parse_channel("x", 1, &hz, NULL, 0) == -1);
}

static int plan(const char *c, const char *cs, rtl433_chanplan_t *p) {
    return rtl433_chanplan(c, c != NULL ? strlen(c) : 0, cs, cs != NULL ? strlen(cs) : 0, p, err,
            sizeof(err));
}

static void test_chanplan(void) {
    static rtl433_chanplan_t p;
    static char many[2048];
    size_t i, n;

    /* Nothing: today's single default */
    CHECK(plan(NULL, NULL, &p) == 0);
    CHECK(p.count == 1 && p.initial == 0 && p.hz[0] == 433920000u);
    CHECK(strcmp(p.name[0], "433.920000MHz") == 0);

    /* channel= only, lenient: canonical when not strict, as written when strict */
    CHECK(plan("433920000", NULL, &p) == 0);
    CHECK(p.count == 1 && p.hz[0] == 433920000u && strcmp(p.name[0], "433.920000MHz") == 0);
    CHECK(plan(" 868.3 MHz ", NULL, &p) == 0);
    CHECK(p.count == 1 && strcmp(p.name[0], "868.300000MHz") == 0);
    CHECK(plan(" 868.3MHz\t", NULL, &p) == 0);
    CHECK(p.count == 1 && strcmp(p.name[0], "868.3MHz") == 0);
    CHECK(plan("433.92GHz", NULL, &p) == -1);
    CHECK(plan("0.43392GHz", NULL, &p) == 0);
    CHECK(p.count == 1 && p.hz[0] == 433920000u && strcmp(p.name[0], "0.43392GHz") == 0);

    /* channels=: trimmed as the server trims, blanks skipped, repeats by Hz dropped */
    CHECK(plan(NULL, " 433.92MHz ,\t915MHz,, 433920kHz ,315MHz,", &p) == 0);
    CHECK(p.count == 3);
    CHECK(p.initial == 0 && p.hz[0] == 433920000u);
    CHECK(strcmp(p.name[0], "433.92MHz") == 0);
    CHECK(strcmp(p.name[1], "915MHz") == 0 && p.hz[1] == 915000000u);
    CHECK(strcmp(p.name[2], "315MHz") == 0 && p.hz[2] == 315000000u);

    /* channel= picks the initial one; in the list it isn't added again */
    CHECK(plan("915000000", "433.92MHz,915MHz", &p) == 0);
    CHECK(p.count == 2 && p.initial == 1);

    /* channel= outside the list is added (as written when strict) */
    CHECK(plan("868.3MHz", "433.92MHz,915MHz", &p) == 0);
    CHECK(p.count == 3 && p.initial == 2 && strcmp(p.name[2], "868.3MHz") == 0);
    CHECK(plan("868300000", "433.92MHz,915MHz", &p) == 0);
    CHECK(p.count == 3 && p.initial == 2 && strcmp(p.name[2], "868.300000MHz") == 0);

    /* Strict entries only, and the message names the entry */
    CHECK(plan(NULL, "433.92MHz,915000000", &p) == -1);
    CHECK(strstr(err, "'915000000'") != NULL);
    CHECK(plan(NULL, "433.92MHz,9\x01" "15MHz", &p) == -1);
    CHECK(strstr(err, "'9?15MHz'") != NULL);
    CHECK(plan(NULL, " , ,", &p) == -1);
    CHECK(plan(NULL, "433.92MHz,0123456789012345678901234567890123MHz", &p) == -1);
    CHECK(rtl433_chanplan(NULL, 0, "433.92MHz\0", 10, &p, err, sizeof(err)) == -1);

    /* 32 distinct entries, then 33; repeats don't count */
    many[0] = '\0';
    for (i = 0; i < RTL433_CHANNELS_MAX; i++) {
        n = strlen(many);
        snprintf(many + n, sizeof(many) - n, "%s%zuMHz", i ? "," : "", 400 + i);
    }
    CHECK(plan(NULL, many, &p) == 0 && p.count == RTL433_CHANNELS_MAX);
    n = strlen(many);
    snprintf(many + n, sizeof(many) - n, ",400MHz,401000kHz");
    CHECK(plan(NULL, many, &p) == 0 && p.count == RTL433_CHANNELS_MAX);
    /* With channel= outside a full list the report has 33 */
    CHECK(plan("300MHz", many, &p) == 0 && p.count == RTL433_CHANNELS_MAX + 1 &&
            p.initial == RTL433_CHANNELS_MAX);
    n = strlen(many);
    snprintf(many + n, sizeof(many) - n, ",999MHz");
    CHECK(plan(NULL, many, &p) == -1);
    CHECK(strstr(err, "Too many") != NULL);

    /* Length bounded: the value isn't NUL terminated where cf_find_flag returns it */
    CHECK(rtl433_chanplan(NULL, 0, "433.92MHz,915MHz\",gain=10", 16, &p, err, sizeof(err)) == 0);
    CHECK(p.count == 2);
}

static void test_tuner(void) {
    static rtl433_chanplan_t p;

    CHECK(rtl433_tuner_covers(RTL433_TUNER_R820T, 24000000u));
    CHECK(!rtl433_tuner_covers(RTL433_TUNER_R820T, 23999999u));
    CHECK(rtl433_tuner_covers(RTL433_TUNER_R820T, 1766000000u));
    CHECK(!rtl433_tuner_covers(RTL433_TUNER_R820T, 1766000001u));
    CHECK(!rtl433_tuner_covers(RTL433_TUNER_R828D, 1900000000u));
    CHECK(rtl433_tuner_covers(RTL433_TUNER_R828D, 433920000u));

    CHECK(rtl433_tuner_covers(RTL433_TUNER_E4000, 52000000u));
    CHECK(!rtl433_tuner_covers(RTL433_TUNER_E4000, 51999999u));
    CHECK(rtl433_tuner_covers(RTL433_TUNER_E4000, 1100000000u));
    CHECK(!rtl433_tuner_covers(RTL433_TUNER_E4000, 1100000001u));
    CHECK(!rtl433_tuner_covers(RTL433_TUNER_E4000, 1249999999u));
    CHECK(rtl433_tuner_covers(RTL433_TUNER_E4000, 1250000000u));
    CHECK(rtl433_tuner_covers(RTL433_TUNER_E4000, 2200000000u));

    CHECK(rtl433_tuner_covers(RTL433_TUNER_FC0012, 22000000u));
    CHECK(!rtl433_tuner_covers(RTL433_TUNER_FC0012, 21999999u));
    CHECK(rtl433_tuner_covers(RTL433_TUNER_FC0012, 948600000u));
    CHECK(!rtl433_tuner_covers(RTL433_TUNER_FC0012, 948600001u));

    CHECK(rtl433_tuner_covers(RTL433_TUNER_FC0013, 1100000000u));
    CHECK(!rtl433_tuner_covers(RTL433_TUNER_FC0013, 1100000001u));

    CHECK(!rtl433_tuner_covers(RTL433_TUNER_FC2580, 145999999u));
    CHECK(rtl433_tuner_covers(RTL433_TUNER_FC2580, 146000000u));
    CHECK(rtl433_tuner_covers(RTL433_TUNER_FC2580, 308000000u));
    CHECK(!rtl433_tuner_covers(RTL433_TUNER_FC2580, 308000001u));
    CHECK(!rtl433_tuner_covers(RTL433_TUNER_FC2580, 433920000u));
    CHECK(rtl433_tuner_covers(RTL433_TUNER_FC2580, 438000000u));
    CHECK(rtl433_tuner_covers(RTL433_TUNER_FC2580, 924000000u));
    CHECK(!rtl433_tuner_covers(RTL433_TUNER_FC2580, 924000001u));

    /* Unknown tuners, and ids past librtlsdr's list, take anything in the parser's range */
    CHECK(rtl433_tuner_covers(RTL433_TUNER_UNKNOWN, 2200000000u));
    CHECK(rtl433_tuner_covers(99, 1000000u));
    CHECK(rtl433_tuner_covers(-1, 1000000u));
    CHECK(strcmp(rtl433_tuner_range(RTL433_TUNER_R820T), "R820T (24 to 1766 MHz)") == 0);
    CHECK(strcmp(rtl433_tuner_range(99), "unknown tuner") == 0);

    /* Outside the usual range is a warning, never a refusal: the RTL-SDR Blog V3 (direct
     * sampling) and V4 (an R828D with an HF upconverter) receive below 24 MHz */
    err[0] = '\0';
    CHECK(rtl433_tuner_warning(RTL433_TUNER_R820T, 433920000u, err, sizeof(err)) == 0 && err[0] == '\0');
    CHECK(rtl433_tuner_warning(RTL433_TUNER_R820T, 1900000000u, err, sizeof(err)) == 1);
    CHECK(strstr(err, "1900.000000MHz") != NULL && strstr(err, "R820T (24 to 1766 MHz)") != NULL);
    CHECK(rtl433_tuner_warning(RTL433_TUNER_R828D, 13560000u, err, sizeof(err)) == 1);
    CHECK(strstr(err, "13.560000MHz") != NULL && strstr(err, "R828D") != NULL);
    CHECK(rtl433_tuner_warning(RTL433_TUNER_E4000, 1900000000u, err, sizeof(err)) == 0);
    CHECK(rtl433_tuner_warning(RTL433_TUNER_UNKNOWN, 1000000u, err, sizeof(err)) == 0);

    /* A definition that opened before still plans: channel=13.56MHz */
    CHECK(plan("13.56MHz", NULL, &p) == 0 && p.count == 1 && p.hz[0] == 13560000u);
    CHECK(plan(NULL, "433.92MHz,1900MHz,13.56MHz", &p) == 0 && p.count == 3);
}

/* R820T/R828D above the PLL's VCO limit; nothing else, so the soft edges stay warnings */
static void test_tuner_refuses(void) {
    static const int r82xx[] = { RTL433_TUNER_R820T, RTL433_TUNER_R828D };
    static const int never[] = { RTL433_TUNER_UNKNOWN, RTL433_TUNER_E4000, RTL433_TUNER_FC0012,
        RTL433_TUNER_FC0013, RTL433_TUNER_FC2580, 99, -1 };
    size_t i;

    for (i = 0; i < sizeof(r82xx) / sizeof(r82xx[0]); i++) {
        CHECK(!rtl433_tuner_refuses(r82xx[i], 1766000000u));
        CHECK(rtl433_tuner_refuses(r82xx[i], 1766000001u));
        CHECK(rtl433_tuner_refuses(r82xx[i], 1900000000u));
        CHECK(rtl433_tuner_refuses(r82xx[i], 2200000000u));
        CHECK(!rtl433_tuner_refuses(r82xx[i], 433920000u));
        CHECK(!rtl433_tuner_refuses(r82xx[i], 24000000u));
        /* Below the usual range is only a warning (the Blog V4 upconverts HF) */
        CHECK(!rtl433_tuner_refuses(r82xx[i], 13560000u));
        CHECK(!rtl433_tuner_refuses(r82xx[i], RTL433_FREQ_MIN));
    }

    for (i = 0; i < sizeof(never) / sizeof(never[0]); i++) {
        CHECK(!rtl433_tuner_refuses(never[i], 2200000000u));
        CHECK(!rtl433_tuner_refuses(never[i], 1900000000u));
        CHECK(!rtl433_tuner_refuses(never[i], RTL433_FREQ_MIN));
    }

    strcpy(err, "untouched");
    CHECK(rtl433_tuner_refusal(RTL433_TUNER_R820T, 1766000000u, err, sizeof(err)) == 0);
    CHECK(strcmp(err, "untouched") == 0);
    CHECK(rtl433_tuner_refusal(RTL433_TUNER_E4000, 2200000000u, err, sizeof(err)) == 0);
    CHECK(strcmp(err, "untouched") == 0);
    CHECK(rtl433_tuner_refusal(RTL433_TUNER_R820T, 2200000000u, err, sizeof(err)) == 1);
    CHECK(strstr(err, "2200.000000MHz") != NULL && strstr(err, "R820T (24 to 1766 MHz)") != NULL);
    CHECK(strstr(err, "PLL") != NULL);
    CHECK(rtl433_tuner_refusal(RTL433_TUNER_R828D, 1766000001u, err, sizeof(err)) == 1);
    CHECK(strstr(err, "1766.000001MHz") != NULL && strstr(err, "R828D") != NULL);

    /* Cut to the buffer, terminated */
    {
        char small[8];
        memset(small, 'x', sizeof(small));
        CHECK(rtl433_tuner_refusal(RTL433_TUNER_R820T, 2200000000u, small, sizeof(small)) == 1);
        CHECK(small[sizeof(small) - 1] == '\0');
    }
}

/* The initial frequency once the tuner is known */
static void test_chanplan_pick(void) {
    static rtl433_chanplan_t p;
    unsigned int idx;

    /* channel= refused: an error, whatever channels= holds */
    CHECK(plan("2200MHz", NULL, &p) == 0);
    idx = 99;
    CHECK(rtl433_chanplan_pick(&p, 1, RTL433_TUNER_R820T, &idx, err, sizeof(err)) == -1);
    CHECK(idx == 99);
    CHECK(strstr(err, "2200.000000MHz") != NULL && strstr(err, "R820T") != NULL);
    CHECK(plan("2200MHz", "433.92MHz,915MHz", &p) == 0);
    CHECK(rtl433_chanplan_pick(&p, 1, RTL433_TUNER_R820T, &idx, err, sizeof(err)) == -1);
    CHECK(plan("1900MHz", "433.92MHz,1900MHz", &p) == 0 && p.initial == 1);
    CHECK(rtl433_chanplan_pick(&p, 1, RTL433_TUNER_R828D, &idx, err, sizeof(err)) == -1);

    /* The same definitions on an E4000, or a tuner librtlsdr doesn't name */
    CHECK(plan("2200MHz", "433.92MHz,915MHz", &p) == 0);
    CHECK(rtl433_chanplan_pick(&p, 1, RTL433_TUNER_E4000, &idx, err, sizeof(err)) == 0);
    CHECK(idx == p.initial && p.hz[idx] == 2200000000u);
    CHECK(rtl433_chanplan_pick(&p, 1, RTL433_TUNER_UNKNOWN, &idx, err, sizeof(err)) == 0);
    CHECK(p.hz[idx] == 2200000000u);

    /* channel= in range: taken, even with refused channels= entries */
    CHECK(plan("433.92MHz", "1900MHz,433.92MHz,2200MHz", &p) == 0);
    CHECK(rtl433_chanplan_pick(&p, 1, RTL433_TUNER_R820T, &idx, err, sizeof(err)) == 0);
    CHECK(idx == 1 && p.hz[idx] == 433920000u);

    /* From channels= only: the first entry the tuner takes */
    CHECK(plan(NULL, "2200MHz,1900MHz,915MHz,433.92MHz", &p) == 0 && p.initial == 0);
    CHECK(rtl433_chanplan_pick(&p, 0, RTL433_TUNER_R820T, &idx, err, sizeof(err)) == 0);
    CHECK(idx == 2 && p.hz[idx] == 915000000u);
    CHECK(rtl433_chanplan_pick(&p, 0, RTL433_TUNER_E4000, &idx, err, sizeof(err)) == 0);
    CHECK(idx == 0);
    CHECK(plan(NULL, "433.92MHz,2200MHz", &p) == 0);
    CHECK(rtl433_chanplan_pick(&p, 0, RTL433_TUNER_R828D, &idx, err, sizeof(err)) == 0);
    CHECK(idx == 0);

    /* None the tuner takes */
    CHECK(plan(NULL, "2200MHz,1900MHz", &p) == 0);
    idx = 99;
    CHECK(rtl433_chanplan_pick(&p, 0, RTL433_TUNER_R820T, &idx, err, sizeof(err)) == -1);
    CHECK(idx == 99);
    CHECK(strstr(err, "R820T (24 to 1766 MHz)") != NULL);

    /* The default */
    CHECK(plan(NULL, NULL, &p) == 0);
    CHECK(rtl433_chanplan_pick(&p, 0, RTL433_TUNER_R820T, &idx, err, sizeof(err)) == 0);
    CHECK(idx == 0 && p.hz[0] == 433920000u);

    /* A plan with no entries (never made by rtl433_chanplan) or out of order is refused */
    memset(&p, 0, sizeof(p));
    CHECK(rtl433_chanplan_pick(&p, 0, RTL433_TUNER_R820T, &idx, err, sizeof(err)) == -1);
    CHECK(plan(NULL, "433.92MHz", &p) == 0);
    p.initial = 5;
    CHECK(rtl433_chanplan_pick(&p, 0, RTL433_TUNER_R820T, &idx, err, sizeof(err)) == -1);
}

/* Fixed text per libusb code; nothing from the device */
static void test_open_error_cause(void) {
    const char *c;

    c = rtl433_open_error_cause(RTL433_USB_ERROR_BUSY);
    CHECK(c != NULL && strstr(c, "in use by another program") != NULL);
    CHECK(c != NULL && strstr(c, "dvb_usb_rtl28xxu") != NULL);
    c = rtl433_open_error_cause(RTL433_USB_ERROR_ACCESS);
    CHECK(c != NULL && strstr(c, "no permission") != NULL && strstr(c, "udev") != NULL);
    c = rtl433_open_error_cause(RTL433_USB_ERROR_NO_DEVICE);
    CHECK(c != NULL && strstr(c, "removed") != NULL);
    c = rtl433_open_error_cause(RTL433_USB_ERROR_NOT_FOUND);
    CHECK(c != NULL && strstr(c, "removed") != NULL);
    c = rtl433_open_error_cause(RTL433_OPEN_NO_HANDLE);
    CHECK(c != NULL && strstr(c, "kernel driver") != NULL && strstr(c, "dvb_usb_rtl28xxu") != NULL);

    /* -1 is librtlsdr's own "no such device" as well as LIBUSB_ERROR_IO; -12 is -ENOMEM */
    CHECK(rtl433_open_error_cause(-1) == NULL);
    CHECK(rtl433_open_error_cause(-12) == NULL);
    CHECK(rtl433_open_error_cause(0) == NULL);
    CHECK(rtl433_open_error_cause(-99) == NULL);
    CHECK(rtl433_open_error_cause(2) == NULL);
    CHECK(rtl433_open_error_cause(-2147483647 - 1) == NULL);
    CHECK(rtl433_open_error_cause(2147483647) == NULL);
}

static void test_count_option(void) {
    CHECK(rtl433_count_option("rtl433-0", "channel") == 0);
    CHECK(rtl433_count_option("rtl433-0:channel=433.92MHz", "channel") == 1);
    CHECK(rtl433_count_option("rtl433-0:channel=433.92MHz,channels=1MHz", "channel") == 1);
    CHECK(rtl433_count_option("rtl433-0:channel=433.92MHz,gain=10,CHANNEL=915MHz", "channel") == 2);
    CHECK(rtl433_count_option("rtl433-0:channels=\"433.92MHz,915MHz\",channels=1MHz", "channels") == 2);
    /* A key inside a quoted value isn't an option */
    CHECK(rtl433_count_option("rtl433-0:name=\"a,channels=1MHz\",channels=2MHz", "channels") == 1);
    CHECK(rtl433_count_option("rtl433-0:name=\"a,channels=1MHz", "channels") == -1);
    CHECK(rtl433_count_option("rtl433-0:name=a\"b\"c,channel=1MHz", "channel") == 1);
    /* A bare word before an option: cf_find_flag skips to the comma after it and finds
     * the first channel=, so both count */
    CHECK(rtl433_count_option("rtl433-0:foo,channel=315MHz,channel=433.92MHz", "channel") == 2);
    CHECK(rtl433_count_option("rtl433-0:foo,channel=315MHz", "channel") == 1);
    CHECK(rtl433_count_option("rtl433-0:foo,bar,channels=1MHz,gain=1,channels=2MHz", "channels") == 2);
    CHECK(rtl433_count_option("rtl433-0:channel", "channel") == 0);
    CHECK(rtl433_count_option("rtl433-0:", "channel") == 0);
    CHECK(rtl433_count_option(NULL, "channel") == 0);
    CHECK(rtl433_count_option("rtl433-0:channel=1MHz", "") == 0);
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
    test_channel();
    test_chanplan();
    test_tuner();
    test_tuner_refuses();
    test_chanplan_pick();
    test_open_error_cause();
    test_count_option();

    if (failures) {
        fprintf(stderr, "opts_test: %d failures\n", failures);
        return 1;
    }

    printf("opts_test: ok\n");
    return 0;
}
