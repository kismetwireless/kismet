/* Retuning the rtl433 helper's SDR (rtl433_hop.c with rtl433_acquire.c and rtl433_engine.c)
 * against fake_rtlsdr.c, which plays a different synthetic stream per frequency: Nexus OOK
 * sensors at 433.92 MHz and Bresser FSK sensors at 868.3 MHz, so a record's id names the
 * stream it came from.  Covers hopping back and forth (every record labelled with its own
 * stream's frequency, every buffer fed with the engine's frequency, counts as a no-hop
 * baseline, the device never tuned while its read loop runs), a retune before the first
 * start, a retune while no buffers flow, the same frequency, tune failure and the skip after
 * it, tuner refusals (also with the bad set full, their reports capped), a failed tune back,
 * a close between stop and restart, the minimum interval, the settle
 * skip with an odd-length buffer, the mailbox hammered from four threads, and last a read
 * thread that won't stop during a retune, which is detached and leaks by design.
 *
 *   vendored_archive.sh <tree> <out> tsan     (then, with the archive copied into <dir>)
 *   tools/unit.sh <tree> test/rtl433_vendor/hop_test.c \
 *       --src capture_sdr_rtl433_v2/rtl433_hop.c capture_sdr_rtl433_v2/rtl433_engine.c \
 *             capture_sdr_rtl433_v2/rtl433_output.c capture_sdr_rtl433_v2/rtl433_acquire.c \
 *             capture_sdr_rtl433_v2/rtl433_opts.c test/rtl433_vendor/fake_rtlsdr.c \
 *       --cflags "-Icapture_sdr_rtl433_v2/rtl_433/include -Icapture_sdr_rtl433_v2 -Itest/rtl433_vendor" \
 *       --libs "<dir>/librtl433v.a -lusb-1.0 -lm" --flavor tsan --out <dir>
 *
 * No -lrtlsdr: fake_rtlsdr.c is the library.  Also run as normal, asan and ubsan.
 */

#define _GNU_SOURCE

#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <rtl-sdr.h>

#include "fake_rtlsdr.h"
#include "rtl433_acquire.h"
#include "rtl433_engine.h"
#include "rtl433_hop.h"
#include "synth_iq.h"

static int failures = 0;

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

#define FREQ_A 433920000u
#define FREQ_B 868300000u
#define FREQ_C 315000000u

/* Labels are the tuned centre plus the detector's offset (the synth's carrier is +50 kHz) */
#define LABEL_TOL_HZ 150000.0

#define CYCLES 20
#define BUF_LEN (16 * 32 * 512)

static syn_buf_t stream_a, stream_b;
static int id_a, id_b;

static const uint8_t *iq_for(uint32_t freq, size_t *len) {
    if (freq == FREQ_A) {
        *len = stream_a.len;
        return stream_a.iq;
    }

    if (freq == FREQ_B) {
        *len = stream_b.len;
        return stream_b.iq;
    }

    *len = 0;
    return NULL;
}

#define RECORDS_MAX 256

typedef struct {
    unsigned int count;
    unsigned int bad_parse;
    int id[RECORDS_MAX];
    double mhz[RECORDS_MAX];
} sink_t;

static double field_num(const char *json, size_t len, const char *key) {
    char buf[1024];
    const char *p;

    snprintf(buf, sizeof(buf), "%.*s", (int) (len < sizeof(buf) ? len : sizeof(buf) - 1), json);
    if ((p = strstr(buf, key)) == NULL)
        return NAN;

    return strtod(p + strlen(key), NULL);
}

static void sink_cb(void *ctx, const char *json, size_t len) {
    sink_t *s = (sink_t *) ctx;
    double id = field_num(json, len, "\"id\" : ");
    double mhz = field_num(json, len, "\"freq\" : ");

    if (isnan(mhz))
        mhz = field_num(json, len, "\"freq1\" : ");

    if (isnan(id) || isnan(mhz)) {
        s->bad_parse++;
        return;
    }

    if (s->count < RECORDS_MAX) {
        s->id[s->count] = (int) id;
        s->mhz[s->count] = mhz;
    }

    s->count++;
}

static unsigned int records_for(const sink_t *s, int id) {
    unsigned int i, n = 0;

    for (i = 0; i < s->count && i < RECORDS_MAX; i++)
        n += s->id[i] == id;

    return n;
}

/* Every record carries its stream's frequency */
static void check_labels(const sink_t *s) {
    unsigned int i;

    CHECK(s->bad_parse == 0);
    CHECK(s->count <= RECORDS_MAX);

    for (i = 0; i < s->count && i < RECORDS_MAX; i++) {
        double centre = s->id[i] == id_a ? FREQ_A : s->id[i] == id_b ? FREQ_B : 0;

        CHECK(centre != 0);
        if (fabs(s->mhz[i] * 1e6 - centre) > LABEL_TOL_HZ) {
            fprintf(stderr, "  record id %d labelled %.3f MHz\n", s->id[i], s->mhz[i]);
            CHECK(0);
        }
    }
}

static int never_stop(void *ctx) {
    (void) ctx;
    return 0;
}

/* Says stop from the nth call on */
static int stop_from(void *ctx) {
    int *n = (int *) ctx;
    return --(*n) <= 0;
}

static void reset_fake(void) {
    fake_ctl.count = 1;
    fake_ctl.start_delay_ms = 0;
    fake_ctl.mode = FAKE_STREAM;
    fake_ctl.after = 0;
    fake_ctl.hang_ms = 0;
    fake_ctl.swap = 0;
    fake_ctl.iq = NULL;
    fake_ctl.iq_len = 0;
    fake_ctl.iq_for = iq_for;
    fake_ctl.iq_once = 1;
    fake_ctl.tuner = RTLSDR_TUNER_R820T;
    fake_ctl.fail_freq = 0;
    fake_ctl.fail_tunes = 0;
    fake_ctl.fail_resets = 0;
}

static kis_rtl433_engine_t *open_engine(sink_t *sink, uint32_t freq) {
    kis_rtl433_engine_opts_t opts;
    kis_rtl433_usb_id_t u;
    kis_rtl433_engine_t *eng;
    char err[256];

    memset(&u, 0, sizeof(u));
    snprintf(u.manuf, sizeof(u.manuf), "Fakeco");
    snprintf(u.product, sizeof(u.product), "Fake SDR");
    snprintf(u.serial, sizeof(u.serial), "%08u", 1u);

    kis_rtl433_engine_opts_init(&opts);
    opts.report_time = KIS_RTL433_TIME_OFF;
    opts.frequency = freq;

    if ((eng = kis_rtl433_engine_new(&opts, sink_cb, sink, err, sizeof(err))) == NULL) {
        fprintf(stderr, "engine_new: %s\n", err);
        return NULL;
    }

    if (kis_rtl433_engine_open_sdr(eng, 0, &u, "", 0, err, sizeof(err)) < 0) {
        fprintf(stderr, "open_sdr: %s\n", err);
        kis_rtl433_engine_free(eng);
        return NULL;
    }

    return eng;
}

/* The helper's capture loop body: feed until the read loop has delivered `buffers` since its
 * start; each buffer must be labelled with the engine's frequency */
static void pump(kis_rtl433_engine_t *eng, rtl433_acq_t *acq, rtl433_hop_state_t *st,
        unsigned long buffers, unsigned int ms) {
    uint64_t end = rtl433_now_ms() + ms;
    rtl433_slot_t slot;
    int loop_rc = 0, r;

    while (rtl433_acq_buffers(acq) < buffers && rtl433_now_ms() < end) {
        r = rtl433_acq_wait(acq, 100, 0, &slot, &loop_rc);

        if (r > 0) {
            const uint8_t *buf = slot.buf;
            size_t len = slot.len;

            CHECK(slot.center_freq == kis_rtl433_engine_frequency(eng));
            rtl433_hop_settle(st, &buf, &len);
            if (len > 0)
                kis_rtl433_engine_feed(eng, buf, len, slot.sample_rate, slot.center_freq);
            rtl433_acq_release(acq);
        } else if (r < 0) {
            CHECK(r >= 0);
            break;
        }
    }

    CHECK(rtl433_acq_buffers(acq) >= buffers);
}

/* Post and step until the retune happens, as the capture loop does between buffers */
static rtl433_retune_t hop_to(rtl433_hop_state_t *st, rtl433_hop_box_t *box, rtl433_acq_t *acq,
        kis_rtl433_engine_t *eng, uint32_t hz) {
    rtl433_retune_t r;
    uint32_t want = 0;

    rtl433_hop_post(box, hz, 0);
    r = rtl433_hop_step(st, box, acq, eng, 2200, never_stop, NULL, &want);
    CHECK(want == hz);
    CHECK(st->from_set == 0);
    return r;
}

static unsigned int baseline(const syn_buf_t *b, uint32_t freq) {
    kis_rtl433_engine_opts_t opts;
    kis_rtl433_engine_t *eng;
    static sink_t s;
    char err[256];

    memset(&s, 0, sizeof(s));
    kis_rtl433_engine_opts_init(&opts);
    opts.report_time = KIS_RTL433_TIME_OFF;
    opts.frequency = freq;

    if ((eng = kis_rtl433_engine_new(&opts, sink_cb, &s, err, sizeof(err))) == NULL)
        return 0;

    kis_rtl433_engine_feed(eng, b->iq, b->len, SYN_RATE, freq);
    kis_rtl433_engine_flush(eng);
    kis_rtl433_engine_free(eng);

    return s.count;
}

static void test_hop_sequence(void) {
    static sink_t sink;
    rtl433_hop_state_t st;
    rtl433_hop_box_t box;
    kis_rtl433_engine_t *eng;
    rtl433_acq_t *acq;
    unsigned int base_a = baseline(&stream_a, FREQ_A), base_b = baseline(&stream_b, FREQ_B);
    /* The stream once, then silence for the last burst to end */
    unsigned long dwell_a = stream_a.len / BUF_LEN + 3, dwell_b = stream_b.len / BUF_LEN + 3;
    int i, ok = 0;

    CHECK(base_a == 1 && base_b == 1);

    reset_fake();
    memset(&sink, 0, sizeof(sink));
    rtl433_hop_box_init(&box);
    rtl433_hop_state_init(&st);
    st.min_ms = 0;

    eng = open_engine(&sink, FREQ_A);
    CHECK(eng != NULL);
    if (eng == NULL)
        return;
    acq = rtl433_acq_new();
    CHECK(rtl433_acq_start(acq, kis_rtl433_engine_sdr(eng)) == 0);

    for (i = 0; i < CYCLES; i++) {
        pump(eng, acq, &st, dwell_a, 20000);
        ok += hop_to(&st, &box, acq, eng, FREQ_B) == RTL433_RETUNE_OK;
        CHECK(kis_rtl433_engine_frequency(eng) == FREQ_B);
        CHECK(st.settle_left == RTL433_SETTLE_BYTES);

        pump(eng, acq, &st, dwell_b, 20000);
        if (i + 1 < CYCLES)
            ok += hop_to(&st, &box, acq, eng, FREQ_A) == RTL433_RETUNE_OK;
    }

    CHECK(rtl433_acq_stop(acq, rtl433_now_ms() + 2500) == 0);
    kis_rtl433_engine_flush(eng);

    CHECK(ok == 2 * CYCLES - 1);
    CHECK(st.hops == (unsigned long) (2 * CYCLES - 1));
    check_labels(&sink);
    CHECK(records_for(&sink, id_a) == CYCLES * base_a);
    CHECK(records_for(&sink, id_b) == CYCLES * base_b);
    CHECK(atomic_load(&fake_tunes_while_running) == 0);

    rtl433_acq_free(acq);
    kis_rtl433_engine_free(eng);
    rtl433_hop_box_destroy(&box);
}

/* A channel set before the read loop ever ran tunes and starts it */
static void test_before_start(void) {
    static sink_t sink;
    rtl433_hop_state_t st;
    rtl433_hop_box_t box;
    kis_rtl433_engine_t *eng;
    rtl433_acq_t *acq;
    int lost = atomic_load(&fake_lost_cancels);

    reset_fake();
    memset(&sink, 0, sizeof(sink));
    rtl433_hop_box_init(&box);
    rtl433_hop_state_init(&st);

    eng = open_engine(&sink, FREQ_A);
    CHECK(eng != NULL);
    if (eng == NULL)
        return;
    acq = rtl433_acq_new();

    CHECK(!rtl433_acq_running(acq));
    CHECK(hop_to(&st, &box, acq, eng, FREQ_B) == RTL433_RETUNE_OK);
    CHECK(rtl433_acq_running(acq));
    CHECK(atomic_load(&fake_lost_cancels) == lost);

    pump(eng, acq, &st, stream_b.len / BUF_LEN + 3, 20000);
    CHECK(rtl433_acq_stop(acq, rtl433_now_ms() + 2500) == 0);
    kis_rtl433_engine_flush(eng);

    check_labels(&sink);
    CHECK(records_for(&sink, id_b) == 1);
    CHECK(records_for(&sink, id_a) == 0);

    /* The minimum interval holds the newest request only */
    CHECK(rtl433_acq_start(acq, kis_rtl433_engine_sdr(eng)) == 0);
    st.min_ms = 0;
    CHECK(hop_to(&st, &box, acq, eng, FREQ_A) == RTL433_RETUNE_OK);
    st.min_ms = 300;
    {
        uint32_t want = 0;
        uint64_t t0;

        rtl433_hop_post(&box, FREQ_B, 0);
        rtl433_hop_post(&box, FREQ_C, 1);
        CHECK(rtl433_hop_step(&st, &box, acq, eng, 2200, never_stop, NULL, &want) == RTL433_RETUNE_NONE);

        t0 = rtl433_now_ms();
        while (rtl433_now_ms() - t0 < 2000 &&
                rtl433_hop_step(&st, &box, acq, eng, 2200, never_stop, NULL, &want) == RTL433_RETUNE_NONE) {
            struct timespec ts = { 0, 20 * 1000000L };
            nanosleep(&ts, NULL);
        }

        CHECK(want == FREQ_C);
        /* The newest request's origin, a channel set */
        CHECK(st.from_set == 1);
        CHECK(rtl433_now_ms() - t0 >= 250);
        CHECK(kis_rtl433_engine_frequency(eng) == FREQ_C);
        CHECK(rtl433_hop_step(&st, &box, acq, eng, 2200, never_stop, NULL, &want) == RTL433_RETUNE_NONE);
    }

    CHECK(rtl433_acq_stop(acq, rtl433_now_ms() + 2500) == 0);
    rtl433_acq_free(acq);
    kis_rtl433_engine_free(eng);
    rtl433_hop_box_destroy(&box);
}

/* No buffers flowing: the retune still happens from the loop's timeouts */
static void test_no_buffers(void) {
    static sink_t sink;
    rtl433_hop_state_t st;
    rtl433_hop_box_t box;
    kis_rtl433_engine_t *eng;
    rtl433_acq_t *acq;
    rtl433_slot_t slot;
    rtl433_retune_t r = RTL433_RETUNE_NONE;
    uint32_t want = 0;
    int loop_rc = 0, i;

    reset_fake();
    fake_ctl.mode = FAKE_STALL;
    fake_ctl.after = 0;
    memset(&sink, 0, sizeof(sink));
    rtl433_hop_box_init(&box);
    rtl433_hop_state_init(&st);

    eng = open_engine(&sink, FREQ_A);
    CHECK(eng != NULL);
    if (eng == NULL)
        return;
    acq = rtl433_acq_new();
    CHECK(rtl433_acq_start(acq, kis_rtl433_engine_sdr(eng)) == 0);

    rtl433_hop_post(&box, FREQ_B, 0);

    for (i = 0; i < 5 && r == RTL433_RETUNE_NONE; i++) {
        CHECK(rtl433_acq_wait(acq, 100, 0, &slot, &loop_rc) == 0);
        r = rtl433_hop_step(&st, &box, acq, eng, 2200, never_stop, NULL, &want);
    }

    CHECK(r == RTL433_RETUNE_OK);
    CHECK(kis_rtl433_engine_frequency(eng) == FREQ_B);
    CHECK(rtl433_acq_buffers(acq) == 0);

    CHECK(rtl433_acq_stop(acq, rtl433_now_ms() + 2500) == 0);
    rtl433_acq_free(acq);
    kis_rtl433_engine_free(eng);
    rtl433_hop_box_destroy(&box);
}

/* An R820T can't lock above 1766 MHz, though librtlsdr may say it tuned: the hop is refused
 * before the read loop stops, costs no blind time or settle, and the frequency joins the bad
 * set (so it is skipped and the channel callback refuses it).  An E4000 tunes there. */
static void test_tuner_refusal(void) {
    static sink_t sink;
    rtl433_hop_state_t st;
    rtl433_hop_box_t box;
    kis_rtl433_engine_t *eng;
    rtl433_acq_t *acq;
    uint64_t blind;
    unsigned long hops;
    int tunes, resets;

    reset_fake();
    memset(&sink, 0, sizeof(sink));
    rtl433_hop_box_init(&box);
    rtl433_hop_state_init(&st);
    st.min_ms = 0;

    eng = open_engine(&sink, FREQ_A);
    CHECK(eng != NULL);
    if (eng == NULL)
        return;
    acq = rtl433_acq_new();
    CHECK(rtl433_acq_start(acq, kis_rtl433_engine_sdr(eng)) == 0);

    CHECK(hop_to(&st, &box, acq, eng, FREQ_B) == RTL433_RETUNE_OK);
    pump(eng, acq, &st, 2, 20000);
    st.settle_left = 0;

    tunes = atomic_load(&fake_tunes);
    resets = atomic_load(&fake_resets);
    blind = st.blind_ms;
    hops = st.hops;
    st.took_ms = 12345;

    CHECK(hop_to(&st, &box, acq, eng, 2200000000u) == RTL433_RETUNE_REFUSED);
    CHECK(atomic_load(&fake_tunes) == tunes);
    CHECK(atomic_load(&fake_resets) == resets);
    CHECK(rtl433_acq_running(acq));
    CHECK(kis_rtl433_engine_frequency(eng) == FREQ_B);
    CHECK(st.blind_ms == blind && st.hops == hops && st.settle_left == 0 && st.took_ms == 12345);
    CHECK(rtl433_hop_bad_has(&box, 2200000000u, rtl433_now_ms()));

    /* Then skipped, as any bad frequency */
    CHECK(hop_to(&st, &box, acq, eng, 2200000000u) == RTL433_RETUNE_SKIPPED);
    CHECK(atomic_load(&fake_tunes) == tunes);

    /* The edge itself tunes */
    CHECK(hop_to(&st, &box, acq, eng, 1766000000u) == RTL433_RETUNE_OK);
    CHECK(atomic_load(&fake_tunes) == tunes + 1);

    /* rtl433_retune refuses on its own too, before touching anything */
    CHECK(rtl433_retune(acq, eng, 1900000000u, rtl433_now_ms() + 2200, never_stop, NULL) ==
            RTL433_RETUNE_REFUSED);
    CHECK(atomic_load(&fake_tunes) == tunes + 1);
    CHECK(rtl433_acq_running(acq));

    /* R828D the same; E4000 tunes there */
    fake_ctl.tuner = RTLSDR_TUNER_R828D;
    CHECK(hop_to(&st, &box, acq, eng, 1900000000u) == RTL433_RETUNE_REFUSED);
    CHECK(atomic_load(&fake_tunes) == tunes + 1);
    fake_ctl.tuner = RTLSDR_TUNER_E4000;
    CHECK(hop_to(&st, &box, acq, eng, 2100000000u) == RTL433_RETUNE_OK);
    CHECK(atomic_load(&fake_tunes) == tunes + 2);
    CHECK(kis_rtl433_engine_frequency(eng) == 2100000000u);
    CHECK(fake_tunes_while_running == 0);

    CHECK(rtl433_acq_stop(acq, rtl433_now_ms() + 2500) == 0);
    rtl433_acq_free(acq);
    kis_rtl433_engine_free(eng);
    rtl433_hop_box_destroy(&box);
    reset_fake();
}

/* Refused frequencies don't depend on room in the bad set: with it full, a refused hop is
 * still never tuned, reported once and then skipped, and reports are capped per period */
static void test_refused_full_bad_set(void) {
    static sink_t sink;
    rtl433_hop_state_t st;
    rtl433_hop_box_t box;
    kis_rtl433_engine_t *eng;
    rtl433_acq_t *acq;
    struct timespec ts = { 0, 150 * 1000000L };
    unsigned int i, reported = 0, skipped = 0;
    rtl433_retune_t r;
    int tunes;

    reset_fake();
    memset(&sink, 0, sizeof(sink));
    rtl433_hop_box_init(&box);
    rtl433_hop_state_init(&st);
    st.min_ms = 0;
    CHECK(st.noted_expire_ms == RTL433_HOP_BAD_EXPIRE_MS);

    eng = open_engine(&sink, FREQ_A);
    CHECK(eng != NULL);
    if (eng == NULL)
        return;
    acq = rtl433_acq_new();
    CHECK(rtl433_acq_start(acq, kis_rtl433_engine_sdr(eng)) == 0);

    for (i = 0; i < RTL433_HOP_BAD_MAX; i++)
        rtl433_hop_bad_add(&box, 100000000u + i, rtl433_now_ms());
    CHECK(box.bad_count == RTL433_HOP_BAD_MAX);

    tunes = atomic_load(&fake_tunes);
    st.noted_expire_ms = 100;

    CHECK(hop_to(&st, &box, acq, eng, 1900000000u) == RTL433_RETUNE_REFUSED);
    CHECK(!rtl433_hop_bad_has(&box, 1900000000u, rtl433_now_ms()));
    CHECK(hop_to(&st, &box, acq, eng, 1900000000u) == RTL433_RETUNE_SKIPPED);
    CHECK(hop_to(&st, &box, acq, eng, 1900000000u) == RTL433_RETUNE_SKIPPED);

    for (i = 0; i < RTL433_HOP_NOTED_MAX + 8; i++) {
        r = hop_to(&st, &box, acq, eng, 2000000000u + i * 1000u);
        if (r == RTL433_RETUNE_REFUSED)
            reported++;
        else if (r == RTL433_RETUNE_SKIPPED)
            skipped++;
    }
    CHECK(reported == RTL433_HOP_NOTED_MAX - 1);
    CHECK(skipped == 9);
    CHECK(st.noted_count == RTL433_HOP_NOTED_MAX);

    CHECK(atomic_load(&fake_tunes) == tunes);
    CHECK(rtl433_acq_running(acq));
    CHECK(kis_rtl433_engine_frequency(eng) == FREQ_A);
    CHECK(st.blind_ms == 0 && st.hops == 0 && st.settle_left == 0);

    /* Reported again once its period is over */
    nanosleep(&ts, NULL);
    CHECK(hop_to(&st, &box, acq, eng, 1900000000u) == RTL433_RETUNE_REFUSED);
    CHECK(hop_to(&st, &box, acq, eng, 1900000000u) == RTL433_RETUNE_SKIPPED);

    /* A frequency it can tune still does */
    CHECK(hop_to(&st, &box, acq, eng, FREQ_B) == RTL433_RETUNE_OK);
    CHECK(atomic_load(&fake_tunes) == tunes + 1);
    CHECK(atomic_load(&fake_tunes_while_running) == 0);

    CHECK(rtl433_acq_stop(acq, rtl433_now_ms() + 2500) == 0);
    rtl433_acq_free(acq);
    kis_rtl433_engine_free(eng);
    rtl433_hop_box_destroy(&box);
    reset_fake();
}

static void test_tune_failures(void) {
    static sink_t sink;
    rtl433_hop_state_t st;
    rtl433_hop_box_t box;
    kis_rtl433_engine_t *eng;
    rtl433_acq_t *acq;
    uint32_t want = 0;
    int tunes, stop_n;

    reset_fake();
    fake_ctl.fail_freq = FREQ_C;
    memset(&sink, 0, sizeof(sink));
    rtl433_hop_box_init(&box);
    rtl433_hop_state_init(&st);
    st.min_ms = 0;

    eng = open_engine(&sink, FREQ_A);
    CHECK(eng != NULL);
    if (eng == NULL)
        return;
    acq = rtl433_acq_new();
    CHECK(rtl433_acq_start(acq, kis_rtl433_engine_sdr(eng)) == 0);

    /* Same frequency: nothing touched */
    tunes = atomic_load(&fake_tunes);
    CHECK(hop_to(&st, &box, acq, eng, FREQ_A) == RTL433_RETUNE_SAME);
    CHECK(atomic_load(&fake_tunes) == tunes);

    /* A failed tune goes back (two tunes), keeps reading at A, labels A */
    CHECK(hop_to(&st, &box, acq, eng, FREQ_C) == RTL433_RETUNE_BAD_FREQ);
    CHECK(atomic_load(&fake_tunes) == tunes + 2);
    CHECK(kis_rtl433_engine_frequency(eng) == FREQ_A);
    CHECK(rtl433_acq_running(acq));
    CHECK(rtl433_hop_bad_has(&box, FREQ_C, rtl433_now_ms()));
    CHECK(!rtl433_hop_bad_has(&box, FREQ_B, rtl433_now_ms()));
    pump(eng, acq, &st, stream_a.len / BUF_LEN + 3, 20000);

    /* Then skipped without touching the device */
    CHECK(hop_to(&st, &box, acq, eng, FREQ_C) == RTL433_RETUNE_SKIPPED);
    CHECK(atomic_load(&fake_tunes) == tunes + 2);

    /* Other frequencies still work */
    CHECK(hop_to(&st, &box, acq, eng, FREQ_B) == RTL433_RETUNE_OK);
    pump(eng, acq, &st, stream_b.len / BUF_LEN + 3, 20000);

    CHECK(rtl433_acq_stop(acq, rtl433_now_ms() + 2500) == 0);
    kis_rtl433_engine_flush(eng);
    check_labels(&sink);
    CHECK(records_for(&sink, id_a) == 1);
    CHECK(records_for(&sink, id_b) == 1);

    /* A failed buffer reset after a good tune: back to B, reading, and A isn't
     * remembered as bad */
    CHECK(rtl433_acq_start(acq, kis_rtl433_engine_sdr(eng)) == 0);
    fake_ctl.fail_resets = 1;
    tunes = atomic_load(&fake_tunes);
    CHECK(hop_to(&st, &box, acq, eng, FREQ_A) == RTL433_RETUNE_RESET);
    CHECK(atomic_load(&fake_tunes) == tunes + 2);
    CHECK(kis_rtl433_engine_frequency(eng) == FREQ_B);
    CHECK(rtl433_acq_running(acq));
    CHECK(!rtl433_hop_bad_has(&box, FREQ_A, rtl433_now_ms()));
    CHECK(rtl433_acq_stop(acq, rtl433_now_ms() + 2500) == 0);

    /* Closing seen right after the stop: nothing tuned, not restarted, so a close during
     * the stop doesn't also wait on a tune */
    CHECK(rtl433_acq_start(acq, kis_rtl433_engine_sdr(eng)) == 0);
    tunes = atomic_load(&fake_tunes);
    stop_n = 2;
    rtl433_hop_post(&box, FREQ_A, 0);
    CHECK(rtl433_hop_step(&st, &box, acq, eng, 2200, stop_from, &stop_n, &want) == RTL433_RETUNE_CLOSING);
    CHECK(!rtl433_acq_running(acq));
    CHECK(kis_rtl433_engine_frequency(eng) == FREQ_B);
    CHECK(atomic_load(&fake_tunes) == tunes);

    /* Closing seen between the tune and the restart: tuned, not restarted */
    CHECK(rtl433_acq_start(acq, kis_rtl433_engine_sdr(eng)) == 0);
    stop_n = 3;
    rtl433_hop_post(&box, FREQ_A, 0);
    CHECK(rtl433_hop_step(&st, &box, acq, eng, 2200, stop_from, &stop_n, &want) == RTL433_RETUNE_CLOSING);
    CHECK(!rtl433_acq_running(acq));
    CHECK(kis_rtl433_engine_frequency(eng) == FREQ_A);
    CHECK(atomic_load(&fake_tunes) == tunes + 1);

    /* Closing seen first: nothing touched, the read loop is the teardown's */
    CHECK(rtl433_acq_start(acq, kis_rtl433_engine_sdr(eng)) == 0);
    tunes = atomic_load(&fake_tunes);
    stop_n = 1;
    rtl433_hop_post(&box, FREQ_B, 0);
    CHECK(rtl433_hop_step(&st, &box, acq, eng, 2200, stop_from, &stop_n, &want) == RTL433_RETUNE_CLOSING);
    CHECK(rtl433_acq_running(acq));
    CHECK(atomic_load(&fake_tunes) == tunes);

    /* Tuning back fails too: the device is gone, the read loop stays stopped */
    fake_ctl.fail_tunes = 1;
    CHECK(hop_to(&st, &box, acq, eng, FREQ_B) == RTL433_RETUNE_DEVICE);
    CHECK(!rtl433_acq_running(acq));

    CHECK(atomic_load(&fake_tunes_while_running) == 0);
    CHECK(rtl433_acq_stop(acq, rtl433_now_ms() + 2500) == 0);
    rtl433_acq_free(acq);
    kis_rtl433_engine_free(eng);
    rtl433_hop_box_destroy(&box);
}

static void test_settle(void) {
    static uint8_t data[RTL433_SETTLE_BYTES * 2];
    rtl433_hop_state_t st;
    const uint8_t *buf;
    size_t len, total = 0;

    rtl433_hop_state_init(&st);

    /* Nothing pending: untouched */
    buf = data;
    len = 100;
    rtl433_hop_settle(&st, &buf, &len);
    CHECK(buf == data && len == 100);

    /* Odd buffers below the settle: dropped whole, counted up to whole pairs */
    st.settle_left = RTL433_SETTLE_BYTES;
    buf = data;
    len = 1001;
    rtl433_hop_settle(&st, &buf, &len);
    CHECK(len == 0 && buf == data + 1001);
    CHECK(st.settle_left == RTL433_SETTLE_BYTES - 1002);
    total += 1002;

    /* Exactly the rest, then the remainder of a longer buffer passes, pair aligned */
    buf = data;
    len = st.settle_left + 7;
    rtl433_hop_settle(&st, &buf, &len);
    CHECK(len == 7 && buf == data + (RTL433_SETTLE_BYTES - total));
    CHECK((size_t) (buf - data) % 2 == 0);
    CHECK(st.settle_left == 0);

    /* One buffer exactly the settle size */
    st.settle_left = RTL433_SETTLE_BYTES;
    buf = data;
    len = RTL433_SETTLE_BYTES;
    rtl433_hop_settle(&st, &buf, &len);
    CHECK(len == 0 && st.settle_left == 0);
}

/* The bad set: entries expire, a repeat failure extends one, full means not remembered,
 * a new open clears it */
static void test_bad_set(void) {
    rtl433_hop_box_t box;
    uint64_t t = 1000000;
    unsigned int i;

    rtl433_hop_box_init(&box);
    CHECK(box.bad_expire_ms == RTL433_HOP_BAD_EXPIRE_MS);
    CHECK(RTL433_HOP_BAD_EXPIRE_MS == 600000u);

    CHECK(!rtl433_hop_bad_has(&box, FREQ_C, t));
    rtl433_hop_bad_add(&box, FREQ_C, t);
    CHECK(rtl433_hop_bad_has(&box, FREQ_C, t));
    CHECK(rtl433_hop_bad_has(&box, FREQ_C, t + RTL433_HOP_BAD_EXPIRE_MS - 1));
    CHECK(!rtl433_hop_bad_has(&box, FREQ_C, t + RTL433_HOP_BAD_EXPIRE_MS));
    CHECK(box.bad_count == 0);

    /* Failing again restarts the time rather than adding a second entry */
    rtl433_hop_bad_add(&box, FREQ_C, t);
    rtl433_hop_bad_add(&box, FREQ_C, t + 1000);
    CHECK(box.bad_count == 1);
    CHECK(rtl433_hop_bad_has(&box, FREQ_C, t + RTL433_HOP_BAD_EXPIRE_MS));
    CHECK(!rtl433_hop_bad_has(&box, FREQ_C, t + 1000 + RTL433_HOP_BAD_EXPIRE_MS));

    /* Full: the next isn't remembered until one expires */
    for (i = 0; i < RTL433_HOP_BAD_MAX; i++)
        rtl433_hop_bad_add(&box, 100000000u + i, t + i);
    CHECK(box.bad_count == RTL433_HOP_BAD_MAX);
    rtl433_hop_bad_add(&box, FREQ_C, t + 100);
    CHECK(!rtl433_hop_bad_has(&box, FREQ_C, t + 100));
    CHECK(box.bad_count == RTL433_HOP_BAD_MAX);
    rtl433_hop_bad_add(&box, FREQ_C, t + RTL433_HOP_BAD_EXPIRE_MS);
    CHECK(rtl433_hop_bad_has(&box, FREQ_C, t + RTL433_HOP_BAD_EXPIRE_MS));
    CHECK(!rtl433_hop_bad_has(&box, 100000000u, t + RTL433_HOP_BAD_EXPIRE_MS));
    CHECK(rtl433_hop_bad_has(&box, 100000000u + RTL433_HOP_BAD_MAX - 1, t + RTL433_HOP_BAD_EXPIRE_MS));

    rtl433_hop_clear(&box);
    CHECK(box.bad_count == 0 && !rtl433_hop_bad_has(&box, FREQ_C, t + RTL433_HOP_BAD_EXPIRE_MS));

    rtl433_hop_box_destroy(&box);
}

/* A frequency the tuner refused is tried again after it expires */
static void test_bad_expiry_retry(void) {
    static sink_t sink;
    rtl433_hop_state_t st;
    rtl433_hop_box_t box;
    kis_rtl433_engine_t *eng;
    rtl433_acq_t *acq;
    struct timespec ts = { 0, 150 * 1000000L };
    int tunes;

    reset_fake();
    fake_ctl.fail_freq = FREQ_C;
    memset(&sink, 0, sizeof(sink));
    rtl433_hop_box_init(&box);
    box.bad_expire_ms = 100;
    rtl433_hop_state_init(&st);
    st.min_ms = 0;

    eng = open_engine(&sink, FREQ_A);
    CHECK(eng != NULL);
    if (eng == NULL)
        return;
    acq = rtl433_acq_new();
    CHECK(rtl433_acq_start(acq, kis_rtl433_engine_sdr(eng)) == 0);

    CHECK(hop_to(&st, &box, acq, eng, FREQ_C) == RTL433_RETUNE_BAD_FREQ);
    CHECK(hop_to(&st, &box, acq, eng, FREQ_C) == RTL433_RETUNE_SKIPPED);

    nanosleep(&ts, NULL);
    tunes = atomic_load(&fake_tunes);
    CHECK(hop_to(&st, &box, acq, eng, FREQ_C) == RTL433_RETUNE_BAD_FREQ);
    CHECK(atomic_load(&fake_tunes) == tunes + 2);

    /* Now it works: tried again after expiry and tuned */
    fake_ctl.fail_freq = 0;
    nanosleep(&ts, NULL);
    CHECK(hop_to(&st, &box, acq, eng, FREQ_C) == RTL433_RETUNE_OK);
    CHECK(kis_rtl433_engine_frequency(eng) == FREQ_C);

    CHECK(atomic_load(&fake_tunes_while_running) == 0);
    CHECK(rtl433_acq_stop(acq, rtl433_now_ms() + 2500) == 0);
    rtl433_acq_free(acq);
    kis_rtl433_engine_free(eng);
    rtl433_hop_box_destroy(&box);
}

#define POSTERS 4
#define POSTS 20000

static rtl433_hop_box_t hammer_box;

static void *poster(void *arg) {
    uint32_t t = (uint32_t) (uintptr_t) arg;
    uint32_t i;

    for (i = 0; i < POSTS; i++)
        rtl433_hop_post(&hammer_box, (t << 20) | i, (int) (i & 1));

    return NULL;
}

/* Several posters (service and hop threads) and one taker: every take is a value someone
 * posted, sequence numbers only grow, the last take is a poster's last value */
static void test_mailbox(void) {
    pthread_t th[POSTERS];
    uint64_t seen = 0, prev = 0;
    uint32_t hz;
    unsigned long takes = 0;
    int i, running = 1, from_set = -1;

    rtl433_hop_box_init(&hammer_box);

    CHECK(rtl433_hop_take(&hammer_box, &seen, &hz, NULL) == 0);

    for (i = 0; i < POSTERS; i++)
        CHECK(pthread_create(&th[i], NULL, poster, (void *) (uintptr_t) i) == 0);

    while (running) {
        if (rtl433_hop_take(&hammer_box, &seen, &hz, &from_set)) {
            CHECK(seen > prev);
            CHECK((hz >> 20) < POSTERS && (hz & 0xFFFFF) < POSTS);
            /* The origin is taken with its own frequency */
            CHECK(from_set == (int) (hz & 1));
            prev = seen;
            takes++;
        }

        pthread_mutex_lock(&hammer_box.mutex);
        running = hammer_box.seq < (uint64_t) POSTERS * POSTS;
        pthread_mutex_unlock(&hammer_box.mutex);
    }

    for (i = 0; i < POSTERS; i++)
        pthread_join(th[i], NULL);

    if (rtl433_hop_take(&hammer_box, &seen, &hz, NULL))
        takes++;

    CHECK(seen == (uint64_t) POSTERS * POSTS);
    CHECK((hz & 0xFFFFF) == POSTS - 1);
    CHECK(rtl433_hop_take(&hammer_box, &seen, &hz, NULL) == 0);
    CHECK(takes > 0);

    /* A new open: a request left untaken is dropped, and a fresh capture loop (seen 0)
     * takes the next one */
    rtl433_hop_post(&hammer_box, 868300000u, 1);
    rtl433_hop_clear(&hammer_box);
    seen = 0;
    CHECK(rtl433_hop_take(&hammer_box, &seen, &hz, NULL) == 0);
    rtl433_hop_post(&hammer_box, 315000000u, 0);
    CHECK(rtl433_hop_take(&hammer_box, &seen, &hz, &from_set) == 1 && hz == 315000000u &&
            from_set == 0);

    rtl433_hop_box_destroy(&hammer_box);
}

/* Kept reachable: the detached read thread may still use them */
static kis_rtl433_engine_t *leaked_eng = NULL;
static rtl433_acq_t *leaked_acq = NULL;

static void test_hang_during_retune(void) {
    static sink_t sink;
    rtl433_hop_state_t st;
    static rtl433_hop_box_t box;
    uint32_t want = 0;
    uint64_t t0;

    reset_fake();
    fake_ctl.mode = FAKE_HANG;
    fake_ctl.after = 1;
    fake_ctl.hang_ms = 1500;
    memset(&sink, 0, sizeof(sink));
    rtl433_hop_box_init(&box);
    rtl433_hop_state_init(&st);

    leaked_eng = open_engine(&sink, FREQ_A);
    CHECK(leaked_eng != NULL);
    if (leaked_eng == NULL)
        return;
    leaked_acq = rtl433_acq_new();
    CHECK(rtl433_acq_start(leaked_acq, kis_rtl433_engine_sdr(leaked_eng)) == 0);
    pump(leaked_eng, leaked_acq, &st, 1, 2000);

    t0 = rtl433_now_ms();
    rtl433_hop_post(&box, FREQ_B, 0);
    CHECK(rtl433_hop_step(&st, &box, leaked_acq, leaked_eng, 300, never_stop, NULL, &want) ==
            RTL433_RETUNE_STOP_TIMEOUT);
    CHECK(rtl433_now_ms() - t0 < 1000);
    /* Nothing tuned with the read loop still in the device */
    CHECK(kis_rtl433_engine_frequency(leaked_eng) == FREQ_A);
    CHECK(atomic_load(&fake_tunes_while_running) == 0);

    /* Let the detached thread finish its late buffer before exit */
    {
        struct timespec ts = { 2, 0 };
        nanosleep(&ts, NULL);
    }
}

int main(void) {
    syn_sensor_t sens;

    if (syn_init(&stream_a, 1.5, 11) != 0 || syn_init(&stream_b, 1.5, 12) != 0) {
        fprintf(stderr, "hop_test: out of memory\n");
        return 1;
    }

    syn_scene_of(&stream_a, SYN_NEXUS, &sens, 1);
    id_a = sens.id;
    syn_scene_of(&stream_b, SYN_BRESSER5, &sens, 1);
    id_b = sens.id;
    CHECK(id_a != id_b);

    test_settle();
    test_mailbox();
    test_bad_set();
    test_hop_sequence();
    test_before_start();
    test_no_buffers();
    test_tune_failures();
    test_tuner_refusal();
    test_refused_full_bad_set();
    test_bad_expiry_retry();
    test_hang_during_retune();

    free(stream_a.iq);
    free(stream_b.iq);

    if (failures) {
        fprintf(stderr, "hop_test: %d failures\n", failures);
        return 1;
    }

    printf("hop_test: ok\n");
    return 0;
}
