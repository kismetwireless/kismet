/* Retuning the rtl433 engine (rtl433_engine.c retune_begin/retune_end), without a device:
 * an engine that decoded at 433.92 MHz and was retuned gives byte-identical output to a
 * fresh engine at the new frequency, both for OOK at 315 MHz and for FSK at 868.3 MHz (where
 * rtl_433 switches to its other FSK pulse detector); a burst cut by a retune is labelled
 * with the old frequency, never the new one; the detector choice follows the retune.
 *
 *   vendored_archive.sh <tree> <out> asan     (then, with the archive copied into <dir>)
 *   tools/unit.sh <tree> test/rtl433_vendor/engine_retune_test.c \
 *       --src capture_sdr_rtl433_v2/rtl433_engine.c capture_sdr_rtl433_v2/rtl433_output.c \
 *             test/rtl433_vendor/fake_rtlsdr.c \
 *       --cflags "-Icapture_sdr_rtl433_v2/rtl_433/include -Icapture_sdr_rtl433_v2 -Itest/rtl433_vendor" \
 *       --libs "<dir>/librtl433v.a -lusb-1.0 -lm" --flavor asan --out <dir>
 */

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "rtl_433.h"
#include "r_private.h"

#include "rtl433_engine.h"
#include "synth_iq.h"

static int failures = 0;

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

#define SINK_MAX (1 << 16)

typedef struct {
    char buf[SINK_MAX];
    size_t len;
    unsigned int records;
} sink_t;

static void sink_cb(void *ctx, const char *json, size_t len) {
    sink_t *s = (sink_t *) ctx;

    if (s->len + len + 2 < sizeof(s->buf)) {
        memcpy(s->buf + s->len, json, len);
        s->len += len;
        s->buf[s->len++] = '\n';
        s->buf[s->len] = '\0';
    }

    s->records++;
}

static void sink_reset(sink_t *s) {
    s->len = 0;
    s->buf[0] = '\0';
    s->records = 0;
}

static kis_rtl433_engine_t *engine(uint32_t freq, sink_t *s) {
    kis_rtl433_engine_opts_t o;
    kis_rtl433_engine_t *e;
    char err[256];

    kis_rtl433_engine_opts_init(&o);
    o.frequency = freq;
    o.report_time = KIS_RTL433_TIME_OFF;

    e = kis_rtl433_engine_new(&o, sink_cb, s, err, sizeof(err));
    if (e == NULL)
        fprintf(stderr, "engine_new: %s\n", err);

    return e;
}

static void retune(kis_rtl433_engine_t *e, uint32_t freq) {
    kis_rtl433_engine_retune_begin(e);
    kis_rtl433_engine_retune_end(e, freq);
}

/* Records whose freq (OOK) or freq1 (FSK) starts with prefix */
static unsigned int count_label(const sink_t *s, const char *prefix) {
    char needle[64];
    unsigned int n = 0;
    const char *p;

    snprintf(needle, sizeof(needle), "\"freq\" : %s", prefix);
    for (p = s->buf; (p = strstr(p, needle)) != NULL; p++)
        n++;

    snprintf(needle, sizeof(needle), "\"freq1\" : %s", prefix);
    for (p = s->buf; (p = strstr(p, needle)) != NULL; p++)
        n++;

    return n;
}

/* A fresh engine at f2 against one that decoded other traffic at f1 and was retuned */
static void test_equivalence(uint32_t f1, uint32_t f2, const syn_buf_t *before, const syn_buf_t *after,
        unsigned int expect) {
    static sink_t fresh, tuned;
    kis_rtl433_engine_t *e;
    unsigned int pre;
    size_t off;

    sink_reset(&fresh);
    sink_reset(&tuned);

    e = engine(f2, &fresh);
    CHECK(e != NULL);
    if (e == NULL)
        return;
    kis_rtl433_engine_feed(e, after->iq, after->len, SYN_RATE, f2);
    kis_rtl433_engine_flush(e);
    kis_rtl433_engine_free(e);

    e = engine(f1, &tuned);
    CHECK(e != NULL);
    if (e == NULL)
        return;
    kis_rtl433_engine_feed(e, before->iq, before->len, SYN_RATE, f1);
    retune(e, f2);
    CHECK(kis_rtl433_engine_frequency(e) == f2);
    CHECK(kis_rtl433_engine_cfg(e)->frequency[0] == f2);
    CHECK(kis_rtl433_engine_cfg(e)->center_frequency == f2);

    pre = tuned.records;
    off = tuned.len;
    kis_rtl433_engine_feed(e, after->iq, after->len, SYN_RATE, f2);
    kis_rtl433_engine_flush(e);
    kis_rtl433_engine_free(e);

    CHECK(pre > 0);
    CHECK(fresh.records == expect);
    CHECK(tuned.records - pre == fresh.records);
    CHECK(strcmp(tuned.buf + off, fresh.buf) == 0);

    if (strcmp(tuned.buf + off, fresh.buf) != 0)
        fprintf(stderr, "--- fresh\n%s--- retuned\n%s", fresh.buf, tuned.buf + off);
}

/* Only the centre moved and frequency[0] left behind: above 800 MHz the wrong FSK detector
 * runs and the output differs, so retune_end must move it */
static void test_detector_follows(const syn_buf_t *ook, const syn_buf_t *fsk) {
    static sink_t fresh, stale;
    kis_rtl433_engine_t *e;
    size_t off;

    sink_reset(&fresh);
    sink_reset(&stale);

    e = engine(868300000u, &fresh);
    CHECK(e != NULL);
    if (e == NULL)
        return;
    kis_rtl433_engine_feed(e, fsk->iq, fsk->len, SYN_RATE, 868300000u);
    kis_rtl433_engine_flush(e);
    kis_rtl433_engine_free(e);

    e = engine(433920000u, &stale);
    CHECK(e != NULL);
    if (e == NULL)
        return;
    kis_rtl433_engine_feed(e, ook->iq, ook->len, SYN_RATE, 433920000u);
    kis_rtl433_engine_retune_begin(e);
    off = stale.len;
    kis_rtl433_engine_feed(e, fsk->iq, fsk->len, SYN_RATE, 868300000u);
    kis_rtl433_engine_flush(e);
    kis_rtl433_engine_free(e);

    CHECK(fresh.records > 0);
    CHECK(strcmp(stale.buf + off, fresh.buf) != 0);
}

/* One Nexus burst with a retune to 915 MHz in the middle of it */
static void test_straddle(void) {
    static sink_t s;
    syn_sensor_t sens;
    syn_buf_t one;
    kis_rtl433_engine_t *e;
    size_t cut;
    int with_begin;

    CHECK(syn_init(&one, 1.0, 3) == 0);
    syn_emit(&one, 0, 50000);
    syn_pick(&one.rng, SYN_NEXUS, &sens);
    syn_nexus(&one, &sens);
    cut = (one.len / 2) & ~(size_t) 1;
    syn_emit(&one, 0, 300000);

    for (with_begin = 0; with_begin < 2; with_begin++) {
        sink_reset(&s);

        e = engine(433920000u, &s);
        CHECK(e != NULL);
        if (e == NULL)
            break;

        kis_rtl433_engine_feed(e, one.iq, cut, SYN_RATE, 433920000u);
        if (with_begin)
            kis_rtl433_engine_retune_begin(e);
        kis_rtl433_engine_retune_end(e, 915000000u);
        kis_rtl433_engine_feed(e, one.iq + cut, one.len - cut, SYN_RATE, 915000000u);
        kis_rtl433_engine_flush(e);
        kis_rtl433_engine_free(e);

        if (with_begin) {
            /* The half before the retune ends at 433.92; nothing is labelled 915 */
            CHECK(count_label(&s, "433.") >= 1);
            CHECK(count_label(&s, "915.") == 0);
        } else {
            /* Control: without the flush the half-old burst is labelled 915 (the bug the
             * flush prevents), so this test can tell */
            CHECK(count_label(&s, "915.") >= 1);
        }
    }

    free(one.iq);
}

/* A retune to the frequency already set changes nothing the decoders see */
static void test_same(const syn_buf_t *ook) {
    static sink_t a, b;
    kis_rtl433_engine_t *e;

    sink_reset(&a);
    sink_reset(&b);

    e = engine(433920000u, &a);
    CHECK(e != NULL);
    if (e == NULL)
        return;
    kis_rtl433_engine_feed(e, ook->iq, ook->len, SYN_RATE, 0);
    kis_rtl433_engine_flush(e);
    CHECK(kis_rtl433_engine_frequency(e) == 433920000u);
    kis_rtl433_engine_retune_end(e, 433920000u);
    CHECK(kis_rtl433_engine_frequency(e) == 433920000u);
    CHECK(kis_rtl433_engine_cfg(e)->frequency[0] == 433920000u);
    kis_rtl433_engine_free(e);

    /* No device: tuning fails, the engine stays put */
    e = engine(433920000u, &b);
    CHECK(e != NULL);
    if (e == NULL)
        return;
    CHECK(kis_rtl433_engine_tune_sdr(e, 315000000u) == KIS_RTL433_TUNE_FREQ_FAILED);
    CHECK(kis_rtl433_engine_tuner(e) == 0);
    CHECK(kis_rtl433_engine_frequency(e) == 433920000u);
    kis_rtl433_engine_free(e);

    CHECK(kis_rtl433_engine_frequency(NULL) == 0);
    kis_rtl433_engine_retune_end(NULL, 1);
}

int main(void) {
    syn_buf_t ook1, ook2, fsk;
    syn_sensor_t sens[6];

    if (syn_init(&ook1, 8.0, 1) != 0 || syn_init(&ook2, 8.0, 2) != 0 || syn_init(&fsk, 3.0, 7) != 0) {
        fprintf(stderr, "engine_retune_test: out of memory\n");
        return 1;
    }

    syn_scene(&ook1, sens, 6);
    syn_scene(&ook2, sens, 6);
    syn_scene_of(&fsk, SYN_BRESSER5, sens, 4);

    test_equivalence(433920000u, 315000000u, &ook1, &ook2, 6);
    test_equivalence(433920000u, 868300000u, &ook1, &fsk, 4);
    test_equivalence(868300000u, 433920000u, &fsk, &ook2, 6);
    test_detector_follows(&ook1, &fsk);
    test_straddle();
    test_same(&ook1);

    free(ook1.iq);
    free(ook2.iq);
    free(fsk.iq);

    if (failures) {
        fprintf(stderr, "engine_retune_test: %d failures\n", failures);
        return 1;
    }

    printf("engine_retune_test: ok\n");
    return 0;
}
