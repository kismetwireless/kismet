/* The rtl433 helper's SDR path (rtl433_engine.c's open, rtl433_acquire.c) against fake_rtlsdr.c:
 * open then close at once, including a close that lands before the read loop runs (its cancel
 * is lost); synthetic sensors decoded from the read thread's buffers; a read loop that fails
 * (logging from the read thread) followed by a reopen; the stall watchdog; a device swapped
 * between resolve and open; a cancelled wait; protocols= selection; log levels (the device
 * and serial line is not an error) and which queue drops count; an open whose USB claim
 * fails; the exit hook's last
 * error; and last, a read thread
 * that won't stop, which is detached and leaks by design.
 *
 *   vendored_archive.sh <tree> <out> asan     (then)
 *   tools/unit.sh <tree> test/rtl433_vendor/acquire_test.c \
 *       --src capture_sdr_rtl433_v2/rtl433_engine.c capture_sdr_rtl433_v2/rtl433_output.c \
 *             capture_sdr_rtl433_v2/rtl433_acquire.c capture_sdr_rtl433_v2/rtl433_opts.c \
 *             test/rtl433_vendor/fake_rtlsdr.c \
 *       --cflags "-Icapture_sdr_rtl433_v2/rtl_433/include -Icapture_sdr_rtl433_v2 -Itest/rtl433_vendor" \
 *       --libs "<out>/asan/librtl433v.a -lusb-1.0" --flavor asan --out <out>
 *
 * No -lrtlsdr: fake_rtlsdr.c is the library.  Also run as tsan.
 */

#define _GNU_SOURCE

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "logger.h"
#include "r_device.h"
#include "r_private.h"
#include "rtl_433.h"

#include "fake_rtlsdr.h"
#include "rtl433_acquire.h"
#include "rtl433_engine.h"
#include "rtl433_opts.h"
#include "synth_iq.h"

static int failures = 0;

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

#define NSENSORS 6

typedef struct {
    unsigned int records;
    char last[512];
} sink_t;

static void sink_cb(void *ctx, const char *json, size_t len) {
    sink_t *s = (sink_t *) ctx;

    s->records++;
    snprintf(s->last, sizeof(s->last), "%.*s", (int) len, json);
}

static kis_rtl433_usb_id_t usb_id(unsigned int index) {
    kis_rtl433_usb_id_t u;

    memset(&u, 0, sizeof(u));
    snprintf(u.manuf, sizeof(u.manuf), "Fakeco");
    snprintf(u.product, sizeof(u.product), "Fake SDR");
    snprintf(u.serial, sizeof(u.serial), "%08u", index + 1);
    return u;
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
    fake_ctl.claim_rc = -5;
    fake_ctl.tuner = RTL433_TUNER_R820T;
}

static kis_rtl433_engine_t *open_engine(sink_t *sink, const kis_rtl433_engine_opts_t *o) {
    kis_rtl433_engine_opts_t opts;
    kis_rtl433_usb_id_t u = usb_id(0);
    kis_rtl433_engine_t *eng;
    char err[256];

    if (o != NULL) {
        opts = *o;
    } else {
        kis_rtl433_engine_opts_init(&opts);
        opts.report_time = KIS_RTL433_TIME_OFF;
    }

    eng = kis_rtl433_engine_new(&opts, sink_cb, sink, err, sizeof(err));
    if (eng == NULL) {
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

/* The log line queued with text containing needle, draining the queue */
static int log_has(kis_rtl433_engine_t *eng, const char *needle, int max_level) {
    char buf[KIS_RTL433_LOG_LEN];
    int level, found = 0;

    while (kis_rtl433_engine_take_log(eng, &level, buf, sizeof(buf))) {
        if (level <= max_level && strstr(buf, needle) != NULL)
            found = 1;
    }

    return found;
}

/* Close at once after start; with delay, the close comes while read_async is starting
 * (pre_ms in), before its cancel can work */
static void test_close_at_once(unsigned int delay_ms, unsigned int pre_ms) {
    sink_t sink = { 0 };
    kis_rtl433_engine_t *eng;
    rtl433_acq_t *acq;
    uint64_t t0;
    int closes = atomic_load(&fake_closes);

    reset_fake();
    fake_ctl.start_delay_ms = delay_ms;

    eng = open_engine(&sink, NULL);
    CHECK(eng != NULL);
    if (eng == NULL)
        return;

    acq = rtl433_acq_new();
    CHECK(acq != NULL);
    CHECK(rtl433_acq_start(acq, kis_rtl433_engine_sdr(eng)) == 0);

    if (pre_ms > 0) {
        struct timespec ts = { 0, (long) pre_ms * 1000000L };
        nanosleep(&ts, NULL);
    }

    t0 = rtl433_now_ms();
    CHECK(rtl433_acq_stop(acq, t0 + 2500) == 0);
    /* At most the start delay, a re-cancel slice and the post-cancel buffer */
    CHECK(rtl433_now_ms() - t0 < (uint64_t) delay_ms + 600);

    rtl433_acq_free(acq);
    kis_rtl433_engine_free(eng);
    CHECK(atomic_load(&fake_closes) == closes + 1);
}

/* The helper's capture loop, without the framework */
static int pump(kis_rtl433_engine_t *eng, rtl433_acq_t *acq, sink_t *sink, unsigned int want,
        unsigned int ms, int *loop_rc) {
    uint64_t end = rtl433_now_ms() + ms;
    rtl433_slot_t slot;
    int r = 0;

    while (rtl433_now_ms() < end && sink->records < want) {
        r = rtl433_acq_wait(acq, 100, 0, &slot, loop_rc);
        if (r > 0) {
            CHECK(slot.len == 16 * 32 * 512);
            CHECK(slot.sample_rate == KIS_RTL433_SAMPLE_RATE);
            CHECK(slot.center_freq == 433920000u);
            kis_rtl433_engine_feed(eng, slot.buf, slot.len, slot.sample_rate, slot.center_freq);
            rtl433_acq_release(acq);
        } else if (r < 0) {
            break;
        }
    }

    return r;
}

static void test_decode(const syn_buf_t *b, size_t nsensors) {
    sink_t sink = { 0 };
    kis_rtl433_engine_t *eng;
    rtl433_acq_t *acq;
    int loop_rc = 0;

    reset_fake();
    fake_ctl.iq = b->iq;
    fake_ctl.iq_len = b->len;

    eng = open_engine(&sink, NULL);
    CHECK(eng != NULL);
    if (eng == NULL)
        return;

    acq = rtl433_acq_new();
    CHECK(rtl433_acq_start(acq, kis_rtl433_engine_sdr(eng)) == 0);

    CHECK(pump(eng, acq, &sink, (unsigned int) nsensors, 20000, &loop_rc) >= 0);
    CHECK(sink.records >= nsensors);
    CHECK(strstr(sink.last, "\"model\" : ") != NULL);
    CHECK(rtl433_acq_buffers(acq) > 0);
    CHECK(!rtl433_acq_stalled(acq, rtl433_now_ms(), 3000));

    CHECK(rtl433_acq_stop(acq, rtl433_now_ms() + 2500) == 0);
    rtl433_acq_free(acq);
    kis_rtl433_engine_free(eng);
}

/* The read loop fails as on unplug; sdr.c logs it from the read thread.  Then reopen. */
static void test_read_error_reopen(void) {
    sink_t sink = { 0 };
    kis_rtl433_engine_t *eng;
    rtl433_acq_t *acq;
    int loop_rc = 0;

    reset_fake();
    fake_ctl.mode = FAKE_ERROR;
    fake_ctl.after = 3;

    eng = open_engine(&sink, NULL);
    CHECK(eng != NULL);
    if (eng == NULL)
        return;

    acq = rtl433_acq_new();
    CHECK(rtl433_acq_start(acq, kis_rtl433_engine_sdr(eng)) == 0);

    CHECK(pump(eng, acq, &sink, 1000000, 5000, &loop_rc) == -1);
    CHECK(loop_rc < 0);
    CHECK(rtl433_acq_buffers(acq) == 3);

    CHECK(rtl433_acq_stop(acq, rtl433_now_ms() + 2500) == 0);
    CHECK(log_has(eng, "Check your RTL-SDR dongle", 3));
    rtl433_acq_free(acq);
    kis_rtl433_engine_free(eng);

    /* A fresh engine on the same device */
    reset_fake();
    eng = open_engine(&sink, NULL);
    CHECK(eng != NULL);
    if (eng == NULL)
        return;
    acq = rtl433_acq_new();
    CHECK(rtl433_acq_start(acq, kis_rtl433_engine_sdr(eng)) == 0);
    sink.records = 0;
    pump(eng, acq, &sink, 1000000, 300, &loop_rc);
    CHECK(rtl433_acq_buffers(acq) > 0);
    CHECK(rtl433_acq_stop(acq, rtl433_now_ms() + 2500) == 0);
    rtl433_acq_free(acq);
    kis_rtl433_engine_free(eng);
}

static void test_stall(void) {
    sink_t sink = { 0 };
    kis_rtl433_engine_t *eng;
    rtl433_acq_t *acq;
    uint64_t t0;
    int loop_rc = 0;

    reset_fake();
    fake_ctl.mode = FAKE_STALL;
    fake_ctl.after = 2;

    eng = open_engine(&sink, NULL);
    CHECK(eng != NULL);
    if (eng == NULL)
        return;

    acq = rtl433_acq_new();
    CHECK(rtl433_acq_start(acq, kis_rtl433_engine_sdr(eng)) == 0);

    t0 = rtl433_now_ms();
    while (!rtl433_acq_stalled(acq, rtl433_now_ms(), 300) && rtl433_now_ms() - t0 < 5000)
        pump(eng, acq, &sink, 1000000, 100, &loop_rc);

    CHECK(rtl433_acq_stalled(acq, rtl433_now_ms(), 300));
    CHECK(rtl433_acq_buffers(acq) == 2);

    CHECK(rtl433_acq_stop(acq, rtl433_now_ms() + 2500) == 0);
    rtl433_acq_free(acq);
    kis_rtl433_engine_free(eng);
}

/* A consumer holding a buffer (blocked sending) isn't a stall */
static void test_hold_not_stall(void) {
    sink_t sink = { 0 };
    kis_rtl433_engine_t *eng;
    rtl433_acq_t *acq;
    rtl433_slot_t slot;
    int loop_rc = 0, r = 0;
    uint64_t t0;

    reset_fake();
    eng = open_engine(&sink, NULL);
    CHECK(eng != NULL);
    if (eng == NULL)
        return;

    acq = rtl433_acq_new();
    CHECK(rtl433_acq_start(acq, kis_rtl433_engine_sdr(eng)) == 0);

    t0 = rtl433_now_ms();
    while (r != 1 && rtl433_now_ms() - t0 < 3000)
        r = rtl433_acq_wait(acq, 100, 0, &slot, &loop_rc);
    CHECK(r == 1);

    {
        struct timespec ts = { 0, 400 * 1000000L };
        nanosleep(&ts, NULL);
    }

    CHECK(!rtl433_acq_stalled(acq, rtl433_now_ms(), 300));
    rtl433_acq_release(acq);

    CHECK(rtl433_acq_stop(acq, rtl433_now_ms() + 2500) == 0);
    rtl433_acq_free(acq);
    kis_rtl433_engine_free(eng);
}

static void test_swap(void) {
    kis_rtl433_engine_opts_t opts;
    kis_rtl433_usb_id_t u = usb_id(0);
    kis_rtl433_engine_t *eng;
    sink_t sink = { 0 };
    char err[256];
    int closes = atomic_load(&fake_closes);

    reset_fake();
    fake_ctl.swap = 1;

    kis_rtl433_engine_opts_init(&opts);
    eng = kis_rtl433_engine_new(&opts, sink_cb, &sink, err, sizeof(err));
    CHECK(eng != NULL);
    if (eng == NULL)
        return;

    CHECK(kis_rtl433_engine_open_sdr(eng, 0, &u, "", 0, err, sizeof(err)) == -1);
    CHECK(strstr(err, "changed") != NULL);
    kis_rtl433_engine_free(eng);
    CHECK(atomic_load(&fake_closes) == closes + 1);

    /* Unknown index */
    reset_fake();
    eng = kis_rtl433_engine_new(&opts, sink_cb, &sink, err, sizeof(err));
    CHECK(eng != NULL);
    if (eng == NULL)
        return;
    CHECK(kis_rtl433_engine_open_sdr(eng, 5, &u, "", 0, err, sizeof(err)) == -1);
    CHECK(kis_rtl433_engine_sdr(eng) == NULL);
    kis_rtl433_engine_free(eng);

    /* Gain and ppm reach the device path */
    eng = kis_rtl433_engine_new(&opts, sink_cb, &sink, err, sizeof(err));
    CHECK(eng != NULL);
    if (eng == NULL)
        return;
    CHECK(kis_rtl433_engine_open_sdr(eng, 0, &u, "49.6", -55, err, sizeof(err)) == 0);
    CHECK(kis_rtl433_engine_open_sdr(eng, 0, &u, "", 0, err, sizeof(err)) == -1);
    kis_rtl433_engine_free(eng);
}

typedef struct {
    rtl433_acq_t *acq;
    int r;
} waiter_t;

static void *waiter(void *arg) {
    waiter_t *w = (waiter_t *) arg;
    rtl433_slot_t slot;
    int loop_rc = 0;

    pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, NULL);

    while (1)
        w->r = rtl433_acq_wait(w->acq, 100, 1, &slot, &loop_rc);

    return NULL;
}

/* Cancelled in its wait, the consumer leaves the stop flag set and the mutex free */
static void test_cancel_wait(void) {
    sink_t sink = { 0 };
    kis_rtl433_engine_t *eng;
    rtl433_acq_t *acq;
    pthread_t t;
    waiter_t w;
    void *res = NULL;

    reset_fake();
    fake_ctl.mode = FAKE_STALL;
    fake_ctl.after = 0;

    eng = open_engine(&sink, NULL);
    CHECK(eng != NULL);
    if (eng == NULL)
        return;

    acq = rtl433_acq_new();
    CHECK(rtl433_acq_start(acq, kis_rtl433_engine_sdr(eng)) == 0);

    w.acq = acq;
    w.r = 0;
    CHECK(pthread_create(&t, NULL, waiter, &w) == 0);
    {
        struct timespec ts = { 0, 250 * 1000000L };
        nanosleep(&ts, NULL);
    }
    pthread_cancel(t);
    pthread_join(t, &res);
    CHECK(res == PTHREAD_CANCELED);

    {
        rtl433_slot_t slot;
        int loop_rc = 0;
        /* Stopped: returns at once, and the mutex isn't held */
        CHECK(rtl433_acq_wait(acq, 100, 0, &slot, &loop_rc) == -1);
    }

    CHECK(rtl433_acq_stop(acq, rtl433_now_ms() + 2500) == 0);
    rtl433_acq_free(acq);
    kis_rtl433_engine_free(eng);
}

static unsigned int registered(kis_rtl433_engine_t *eng) {
    return (unsigned int) kis_rtl433_engine_cfg(eng)->demod->r_devs.len;
}

static void test_protocols(void) {
    kis_rtl433_engine_opts_t opts;
    kis_rtl433_engine_t *eng;
    struct r_cfg *cfg;
    unsigned int defaults = 0, i, n = kis_rtl433_decoder_count(), off = 0, hidden = 0;
    char err[256];

    CHECK(n > 200 && n < 1000);

    kis_rtl433_engine_opts_init(&opts);
    eng = kis_rtl433_engine_new(&opts, NULL, NULL, err, sizeof(err));
    CHECK(eng != NULL);
    if (eng == NULL)
        return;

    cfg = kis_rtl433_engine_cfg(eng);
    CHECK(cfg->num_r_devices == n);
    defaults = registered(eng);

    /* A default-off decoder and a hidden one, if any */
    for (i = 0; i < n; i++) {
        if (off == 0 && cfg->devices[i].disabled == 1)
            off = i + 1;
        if (hidden == 0 && cfg->devices[i].disabled > 1)
            hidden = i + 1;
    }
    kis_rtl433_engine_free(eng);

    CHECK(off != 0);

    kis_rtl433_engine_opts_init(&opts);
    opts.proto_count = 2;
    opts.proto_num[0] = 1;
    opts.proto_num[1] = (uint16_t) off;
    eng = kis_rtl433_engine_new(&opts, NULL, NULL, err, sizeof(err));
    CHECK(eng != NULL);
    if (eng != NULL) {
        CHECK(registered(eng) == 2);
        kis_rtl433_engine_free(eng);
    }

    kis_rtl433_engine_opts_init(&opts);
    opts.proto_count = 2;
    opts.proto_negate = 1;
    opts.proto_num[0] = 1;
    opts.proto_num[1] = (uint16_t) off;
    eng = kis_rtl433_engine_new(&opts, NULL, NULL, err, sizeof(err));
    CHECK(eng != NULL);
    if (eng != NULL) {
        /* Decoder 1 is on by default; the default-off one wasn't registered */
        CHECK(registered(eng) == defaults - 1);
        kis_rtl433_engine_free(eng);
    }

    kis_rtl433_engine_opts_init(&opts);
    opts.proto_count = 1;
    opts.proto_num[0] = (uint16_t) (n + 1);
    CHECK(kis_rtl433_engine_new(&opts, NULL, NULL, err, sizeof(err)) == NULL);

    opts.proto_num[0] = 0;
    CHECK(kis_rtl433_engine_new(&opts, NULL, NULL, err, sizeof(err)) == NULL);

    opts.proto_count = KIS_RTL433_PROTOCOLS_MAX + 1;
    opts.proto_num[0] = 1;
    CHECK(kis_rtl433_engine_new(&opts, NULL, NULL, err, sizeof(err)) == NULL);

    if (hidden != 0) {
        opts.proto_count = 1;
        opts.proto_num[0] = (uint16_t) hidden;
        CHECK(kis_rtl433_engine_new(&opts, NULL, NULL, err, sizeof(err)) == NULL);
    }

    /* The guard was released by every failure */
    kis_rtl433_engine_opts_init(&opts);
    eng = kis_rtl433_engine_new(&opts, NULL, NULL, err, sizeof(err));
    CHECK(eng != NULL);
    kis_rtl433_engine_free(eng);
}

/* rtl_433 logs the device in use, with its serial, at LOG_CRITICAL ("essential
 * information"); it must not be read as an error */
static void test_log_levels(void) {
    sink_t sink = { 0 };
    kis_rtl433_engine_t *eng;
    char buf[KIS_RTL433_LOG_LEN];
    int level, found = 0, serial_in_error = 0;

    reset_fake();

    eng = open_engine(&sink, NULL);
    CHECK(eng != NULL);
    if (eng == NULL)
        return;

    while (kis_rtl433_engine_take_log(eng, &level, buf, sizeof(buf))) {
        if (strstr(buf, "Using device") != NULL) {
            found = 1;
            CHECK(level == LOG_CRITICAL);
            CHECK(rtl433_log_kind(level) == RTL433_LOG_KIND_QUIET);
        }

        if (strstr(buf, "SN:") != NULL && rtl433_log_kind(level) != RTL433_LOG_KIND_QUIET)
            serial_in_error = 1;
    }

    CHECK(found);
    CHECK(!serial_in_error);

    kis_rtl433_engine_free(eng);
}

/* rtlsdr_open fails on the claim (another program has the dongle, or it was deauthorized):
 * the open fails with the reason, nothing is left open, and the engine frees */
static void test_claim_fail(void) {
    sink_t sink = { 0 };
    kis_rtl433_engine_opts_t opts;
    kis_rtl433_usb_id_t u = usb_id(0);
    kis_rtl433_engine_t *eng;
    char err[256] = "";
    int opens = atomic_load(&fake_opens);
    int closes = atomic_load(&fake_closes);

    reset_fake();
    fake_ctl.mode = FAKE_CLAIM;

    kis_rtl433_engine_opts_init(&opts);
    eng = kis_rtl433_engine_new(&opts, sink_cb, &sink, err, sizeof(err));
    CHECK(eng != NULL);
    if (eng == NULL)
        return;

    CHECK(kis_rtl433_engine_open_sdr(eng, 0, &u, "", 0, err, sizeof(err)) == -1);
    CHECK(strstr(err, "could not open rtl-sdr device 0") != NULL);
    CHECK(kis_rtl433_engine_sdr(eng) == NULL);
    CHECK(log_has(eng, "Unable to open a device", LOG_ERROR));

    kis_rtl433_engine_free(eng);
    CHECK(atomic_load(&fake_opens) == opens);
    CHECK(atomic_load(&fake_closes) == closes);

    reset_fake();
}

/* Each libusb code rtlsdr_open returns is kept for the helper's message, which names the
 * cause; a librtlsdr that returns 0 without a device (failed kernel driver detach) fails
 * the open too, leaving nothing open */
static void test_open_causes(void) {
    static const struct {
        fake_mode_t mode;
        int rc;
        int want;
        const char *cause;
    } cases[] = {
        { FAKE_CLAIM, -6, -6, "in use by another program" },
        { FAKE_CLAIM, -3, -3, "no permission" },
        { FAKE_CLAIM, -4, -4, "removed" },
        { FAKE_CLAIM, -5, -5, "removed" },
        { FAKE_CLAIM, -1, -1, NULL },
        { FAKE_CLAIM, -12, -12, NULL },
        { FAKE_NOHANDLE, 0, KIS_RTL433_OPEN_NO_HANDLE, "kernel driver" },
    };
    sink_t sink = { 0 };
    kis_rtl433_engine_opts_t opts;
    kis_rtl433_usb_id_t u = usb_id(0);
    kis_rtl433_engine_t *eng;
    char err[256] = "";
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        int opens = atomic_load(&fake_opens);
        int closes = atomic_load(&fake_closes);
        int tunes = atomic_load(&fake_tunes);
        const char *cause;

        reset_fake();
        fake_ctl.mode = cases[i].mode;
        fake_ctl.claim_rc = cases[i].rc;

        kis_rtl433_engine_opts_init(&opts);
        eng = kis_rtl433_engine_new(&opts, sink_cb, &sink, err, sizeof(err));
        CHECK(eng != NULL);
        if (eng == NULL)
            return;

        CHECK(kis_rtl433_engine_open_rc(eng) == 0);
        CHECK(kis_rtl433_engine_open_sdr(eng, 0, &u, "", 0, err, sizeof(err)) == -1);
        CHECK(strstr(err, "could not open rtl-sdr device 0") != NULL);
        CHECK(kis_rtl433_engine_open_rc(eng) == cases[i].want);
        CHECK(kis_rtl433_engine_sdr(eng) == NULL);

        cause = rtl433_open_error_cause(kis_rtl433_engine_open_rc(eng));
        if (cases[i].cause == NULL)
            CHECK(cause == NULL);
        else
            CHECK(cause != NULL && strstr(cause, cases[i].cause) != NULL);

        kis_rtl433_engine_free(eng);
        CHECK(atomic_load(&fake_opens) == opens);
        CHECK(atomic_load(&fake_closes) == closes);
        CHECK(atomic_load(&fake_tunes) == tunes);
    }

    /* A good open clears the code */
    reset_fake();
    fake_ctl.mode = FAKE_CLAIM;
    fake_ctl.claim_rc = -6;
    kis_rtl433_engine_opts_init(&opts);
    eng = kis_rtl433_engine_new(&opts, sink_cb, &sink, err, sizeof(err));
    CHECK(eng != NULL);
    if (eng == NULL)
        return;
    CHECK(kis_rtl433_engine_open_sdr(eng, 0, &u, "", 0, err, sizeof(err)) == -1);
    CHECK(kis_rtl433_engine_open_rc(eng) == -6);
    fake_ctl.mode = FAKE_STREAM;
    CHECK(kis_rtl433_engine_open_sdr(eng, 0, &u, "", 0, err, sizeof(err)) == 0);
    CHECK(kis_rtl433_engine_open_rc(eng) == 0);
    kis_rtl433_engine_free(eng);

    reset_fake();
}

typedef struct {
    int calls;
    int tuner;
    uint32_t preset;
    uint32_t give;
    int fail;
} pick_t;

static int test_pick(void *ctx, int tuner, uint32_t *hz, char *err, size_t err_sz) {
    pick_t *p = (pick_t *) ctx;

    p->calls++;
    p->tuner = tuner;
    p->preset = *hz;

    if (p->fail) {
        rtl433_tuner_refusal(tuner, *hz, err, err_sz);
        return -1;
    }

    *hz = p->give;
    return 0;
}

/* The open asks for its frequency once the tuner is known: a refusal fails the open before
 * the device is tuned; another choice is tuned and followed */
static void test_open_pick(void) {
    sink_t sink = { 0 };
    kis_rtl433_engine_opts_t opts;
    kis_rtl433_usb_id_t u = usb_id(0);
    kis_rtl433_engine_t *eng;
    char err[256] = "";
    pick_t pick;
    int tunes;

    reset_fake();

    memset(&pick, 0, sizeof(pick));
    pick.fail = 1;
    kis_rtl433_engine_opts_init(&opts);
    opts.frequency = 2200000000u;
    opts.pick_freq = test_pick;
    opts.pick_ctx = &pick;
    eng = kis_rtl433_engine_new(&opts, sink_cb, &sink, err, sizeof(err));
    CHECK(eng != NULL);
    if (eng == NULL)
        return;

    tunes = atomic_load(&fake_tunes);
    CHECK(kis_rtl433_engine_open_sdr(eng, 0, &u, "", 0, err, sizeof(err)) == -1);
    CHECK(atomic_load(&fake_tunes) == tunes);
    CHECK(pick.calls == 1 && pick.tuner == RTL433_TUNER_R820T && pick.preset == 2200000000u);
    CHECK(strstr(err, "2200.000000MHz") != NULL && strstr(err, "R820T") != NULL);
    CHECK(kis_rtl433_engine_open_rc(eng) == 0);
    CHECK(kis_rtl433_engine_frequency(eng) == 2200000000u);
    kis_rtl433_engine_free(eng);

    /* A choice of 0 is a failure too */
    memset(&pick, 0, sizeof(pick));
    eng = kis_rtl433_engine_new(&opts, sink_cb, &sink, err, sizeof(err));
    CHECK(eng != NULL);
    if (eng == NULL)
        return;
    tunes = atomic_load(&fake_tunes);
    CHECK(kis_rtl433_engine_open_sdr(eng, 0, &u, "", 0, err, sizeof(err)) == -1);
    CHECK(atomic_load(&fake_tunes) == tunes);
    kis_rtl433_engine_free(eng);

    memset(&pick, 0, sizeof(pick));
    pick.give = 915000000u;
    eng = kis_rtl433_engine_new(&opts, sink_cb, &sink, err, sizeof(err));
    CHECK(eng != NULL);
    if (eng == NULL)
        return;
    tunes = atomic_load(&fake_tunes);
    CHECK(kis_rtl433_engine_open_sdr(eng, 0, &u, "", 0, err, sizeof(err)) == 0);
    CHECK(atomic_load(&fake_tunes) == tunes + 1);
    CHECK(kis_rtl433_engine_frequency(eng) == 915000000u);
    CHECK(kis_rtl433_engine_cfg(eng)->center_frequency == 915000000u);
    kis_rtl433_engine_free(eng);

    reset_fake();
}

/* A full queue counts as suppressed only the lines that would reach Kismet */
static void test_log_drop_count(void) {
    sink_t sink = { 0 };
    kis_rtl433_engine_t *eng;
    char buf[KIS_RTL433_LOG_LEN];
    int level, i;

    reset_fake();

    eng = open_engine(&sink, NULL);
    CHECK(eng != NULL);
    if (eng == NULL)
        return;

    while (kis_rtl433_engine_take_log(eng, &level, buf, sizeof(buf)))
        ;

    for (i = 0; i < KIS_RTL433_LOG_MAX + 10; i++)
        print_log(LOG_NOTICE, "T", "a notice");
    print_log(LOG_CRITICAL, "T", "essential information");
    CHECK(kis_rtl433_engine_logs_dropped(eng) == 0);

    print_log(LOG_WARNING, "T", "a warning");
    print_log(LOG_ERROR, "T", "an error");
    CHECK(kis_rtl433_engine_logs_dropped(eng) == 2);

    kis_rtl433_engine_free(eng);
}

static int exit_pipe = -1;

static void exit_hook(int code, const char *last_error) {
    char buf[KIS_RTL433_LOG_LEN + 16];
    int n = snprintf(buf, sizeof(buf), "%d|%s", code, last_error != NULL ? last_error : "(null)");

    if (n > 0) {
        ssize_t w = write(exit_pipe, buf, (size_t) n < sizeof(buf) ? (size_t) n : sizeof(buf) - 1);
        (void) w;
    }
}

/* kis_rtl433_exit in a child: the hook's text, and the exit status */
static int exit_child(char *out, size_t out_sz) {
    int fds[2], status = 0;
    ssize_t n;
    pid_t pid;

    out[0] = '\0';

    if (pipe(fds) != 0)
        return -1;

    fflush(NULL);

    if ((pid = fork()) == 0) {
        close(fds[0]);
        exit_pipe = fds[1];
        kis_rtl433_set_exit_hook(exit_hook);
        kis_rtl433_exit(7);
    }

    close(fds[1]);
    n = read(fds[0], out, out_sz - 1);
    out[n > 0 ? n : 0] = '\0';
    close(fds[0]);

    if (pid < 0 || waitpid(pid, &status, 0) != pid)
        return -1;

    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* The exit hook gets the newest queued fatal or error line, not later notices */
static void test_exit_last_error(void) {
    sink_t sink = { 0 };
    kis_rtl433_engine_t *eng;
    char out[KIS_RTL433_LOG_LEN + 16];

    reset_fake();

    eng = open_engine(&sink, NULL);
    CHECK(eng != NULL);
    if (eng == NULL)
        return;

    print_log(LOG_ERROR, "T", "first error");
    print_log(LOG_ERROR, "T", "second error");
    print_log(LOG_CRITICAL, "T", "essential information");
    print_log(LOG_NOTICE, "T", "a notice");

    CHECK(exit_child(out, sizeof(out)) == 1);
    CHECK(strcmp(out, "7|T: second error") == 0);

    kis_rtl433_engine_free(eng);

    /* No engine: no text */
    CHECK(exit_child(out, sizeof(out)) == 1);
    CHECK(strcmp(out, "7|") == 0);
}

/* Kept reachable: a detached read thread may still use them */
static kis_rtl433_engine_t *leaked_eng = NULL;
static rtl433_acq_t *leaked_acq = NULL;

static void test_hang_detach(void) {
    sink_t sink = { 0 };
    kis_rtl433_engine_opts_t opts;
    char err[256];
    uint64_t t0;
    int loop_rc = 0;
    static sink_t hang_sink;

    reset_fake();
    fake_ctl.mode = FAKE_HANG;
    fake_ctl.after = 1;
    fake_ctl.hang_ms = 1500;

    leaked_eng = open_engine(&hang_sink, NULL);
    CHECK(leaked_eng != NULL);
    if (leaked_eng == NULL)
        return;

    leaked_acq = rtl433_acq_new();
    CHECK(rtl433_acq_start(leaked_acq, kis_rtl433_engine_sdr(leaked_eng)) == 0);
    pump(leaked_eng, leaked_acq, &sink, 1000000, 200, &loop_rc);

    t0 = rtl433_now_ms();
    CHECK(rtl433_acq_stop(leaked_acq, t0 + 300) == -1);
    CHECK(rtl433_now_ms() - t0 < 1000);

    /* The leaked engine still holds the one-engine guard */
    kis_rtl433_engine_opts_init(&opts);
    CHECK(kis_rtl433_engine_new(&opts, NULL, NULL, err, sizeof(err)) == NULL);

    /* Let the detached thread finish its late buffer before exit */
    {
        struct timespec ts = { 2, 0 };
        nanosleep(&ts, NULL);
    }
}

int main(void) {
    syn_buf_t b;
    syn_sensor_t sensors[NSENSORS];
    size_t n;

    test_close_at_once(0, 0);
    test_close_at_once(300, 50);
    CHECK(atomic_load(&fake_lost_cancels) > 0);

    if (syn_init(&b, 8.0, 0x5eed4321abcdULL) != 0) {
        fprintf(stderr, "acquire_test: out of memory\n");
        return 1;
    }
    n = syn_scene(&b, sensors, NSENSORS);
    test_decode(&b, n);

    test_read_error_reopen();
    test_stall();
    test_hold_not_stall();
    test_swap();
    test_cancel_wait();
    test_protocols();
    test_log_levels();
    test_log_drop_count();
    test_claim_fail();
    test_open_causes();
    test_open_pick();
    test_exit_last_error();

    free(b.iq);

    test_hang_detach();

    if (failures) {
        fprintf(stderr, "acquire_test: %d failures\n", failures);
        return 1;
    }

    printf("acquire_test: ok\n");
    return 0;
}
