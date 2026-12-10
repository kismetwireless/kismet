/* The in-process rtl_433 engine (rtl433_engine.c) on synthetic IQ: every generated Nexus-TH
 * and Prologue-TH burst decodes to the generated values, two engines in one process (one
 * after the other, as a helper that closes and reopens) produce the same records, odd block
 * sizes give the same records as live-sized ones, logs stay printable, and an engine with
 * no input frees cleanly.
 *
 * Build the vendored archive for the same flavor with vendored_archive.sh (here), into a
 * directory unit.sh mounts (its --out), then:
 *
 *   tools/unit.sh <tree> test/rtl433_vendor/engine_file_test.c \
 *       --src capture_sdr_rtl433_v2/rtl433_engine.c capture_sdr_rtl433_v2/rtl433_output.c \
 *       --cflags "-Icapture_sdr_rtl433_v2/rtl_433/include -Icapture_sdr_rtl433_v2" \
 *       --libs "<out>/asan/librtl433v.a -lrtlsdr -lusb-1.0" --flavor asan --out <out> [-- DIR]
 *
 * With DIR it also writes DIR/synth.cu8 and DIR/engine.json (records with time off) for a
 * byte comparison against the upstream rtl_433 binary built from the vendored tree:
 *
 *   rtl_433 -r DIR/synth.cu8 -s 1024k -F json -M level -M time:off
 */

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "rtl433_engine.h"
#include "synth_iq.h"

static int failures = 0;

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

#define NSENSORS 8

typedef struct {
    char *buf;
    size_t len;
    size_t cap;
    unsigned int records;
    int bad;
} sink_t;

static void sink_cb(void *ctx, const char *json, size_t len) {
    sink_t *s = (sink_t *) ctx;
    size_t i;

    if (len != strlen(json) || len == 0 || json[0] != '{' || json[len - 1] != '}')
        s->bad = 1;

    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char) json[i];
        if (c < 0x20 || c == 0x7F)
            s->bad = 1;
    }

    if (s->len + len + 2 > s->cap) {
        size_t nc = (s->cap + len + 2) * 2;
        char *nb = (char *) realloc(s->buf, nc);

        if (nb == NULL) {
            s->bad = 1;
            return;
        }

        s->buf = nb;
        s->cap = nc;
    }

    memcpy(s->buf + s->len, json, len);
    s->len += len;
    s->buf[s->len++] = '\n';
    s->buf[s->len] = '\0';
    s->records++;
}

static void sink_free(sink_t *s) {
    free(s->buf);
    memset(s, 0, sizeof(*s));
}

static void drain_logs(kis_rtl433_engine_t *eng) {
    char line[KIS_RTL433_LOG_LEN];
    int level;
    size_t i;

    while (kis_rtl433_engine_take_log(eng, &level, line, sizeof(line))) {
        CHECK(level >= 1 && level <= 5);
        for (i = 0; line[i] != '\0'; i++)
            CHECK(line[i] >= 0x20 && line[i] < 0x7F);
    }
}

/* One engine over the whole buffer in blocks of blk bytes (0 = all at once) */
static int run(const syn_buf_t *b, size_t blk, sink_t *out) {
    kis_rtl433_engine_opts_t opts;
    kis_rtl433_engine_t *eng;
    char err[256];
    size_t off;

    kis_rtl433_engine_opts_init(&opts);
    opts.report_time = KIS_RTL433_TIME_OFF;

    memset(out, 0, sizeof(*out));
    eng = kis_rtl433_engine_new(&opts, sink_cb, out, err, sizeof(err));
    CHECK(eng != NULL);
    if (eng == NULL) {
        fprintf(stderr, "engine: %s\n", err);
        return -1;
    }

    CHECK(kis_rtl433_engine_cfg(eng) != NULL);

    if (blk == 0)
        blk = b->len;

    for (off = 0; off < b->len; off += blk) {
        size_t n = b->len - off < blk ? b->len - off : blk;
        kis_rtl433_engine_feed(eng, b->iq + off, n, 0, 0);
        drain_logs(eng);
    }

    kis_rtl433_engine_flush(eng);
    drain_logs(eng);

    CHECK(kis_rtl433_engine_records_dropped(eng) == 0);
    kis_rtl433_engine_free(eng);

    CHECK(!out->bad);
    return 0;
}

/* The record each generated sensor must produce, through the meta fields */
static void expect(const syn_sensor_t *s, char *buf, size_t sz) {
    if (s->kind == SYN_NEXUS) {
        /* nexus.c computes in float */
        float t = (float) s->temp_raw * 0.1f;
        snprintf(buf, sz, "{\"model\" : \"Nexus-TH\", \"id\" : %d, \"channel\" : %d, \"battery_ok\" : 1, "
                "\"temperature_C\" : %.3f, \"humidity\" : %d, \"mod\" : \"ASK\", \"freq\" : ",
                s->id, s->channel, (double) t, s->humidity);
    } else {
        snprintf(buf, sz, "{\"model\" : \"Prologue-TH\", \"subtype\" : 9, \"id\" : %d, \"channel\" : %d, "
                "\"battery_ok\" : 1, \"temperature_C\" : %.3f, \"humidity\" : %d, \"button\" : 0, "
                "\"mod\" : \"ASK\", \"freq\" : ",
                s->id, s->channel, s->temp_raw * 0.1, s->humidity);
    }
}

static int write_file(const char *dir, const char *name, const void *data, size_t len) {
    char path[4096];
    FILE *f;
    size_t w;

    snprintf(path, sizeof(path), "%s/%s", dir, name);
    f = fopen(path, "wb");
    if (f == NULL)
        return -1;
    w = fwrite(data, 1, len, f);
    return (fclose(f) == 0 && w == len) ? 0 : -1;
}

static void test_empty(void) {
    kis_rtl433_engine_opts_t opts;
    kis_rtl433_engine_t *eng;
    char err[256];

    kis_rtl433_engine_opts_init(&opts);
    eng = kis_rtl433_engine_new(&opts, NULL, NULL, err, sizeof(err));
    CHECK(eng != NULL);
    /* One at a time: the log hook is process wide */
    err[0] = '\0';
    CHECK(kis_rtl433_engine_new(&opts, NULL, NULL, err, sizeof(err)) == NULL);
    CHECK(err[0] != '\0');
    kis_rtl433_engine_free(eng);

    opts.frequency = 0;
    err[0] = '\0';
    CHECK(kis_rtl433_engine_new(&opts, NULL, NULL, err, sizeof(err)) == NULL);
    CHECK(err[0] != '\0');

    kis_rtl433_engine_free(NULL);
    kis_rtl433_engine_feed(NULL, NULL, 0, 0, 0);
    kis_rtl433_engine_flush(NULL);
    CHECK(kis_rtl433_engine_take_log(NULL, NULL, err, sizeof(err)) == 0);
}

int main(int argc, char **argv) {
    syn_buf_t b;
    syn_sensor_t sensors[NSENSORS];
    sink_t r0, r1, r2;
    size_t n, i;
    char want[512];

    test_empty();

    if (syn_init(&b, 12.0, 0x5eed1234abcdULL) != 0) {
        fprintf(stderr, "engine_file_test: out of memory\n");
        return 1;
    }

    n = syn_scene(&b, sensors, NSENSORS);
    CHECK(b.len < b.cap);

    CHECK(run(&b, 0, &r0) == 0);
    CHECK(run(&b, 0, &r1) == 0);
    /* Blocks off the live size; even, so I/Q pairs stay whole */
    CHECK(run(&b, 100002, &r2) == 0);

    CHECK(r0.records >= n);
    CHECK(r0.len == r1.len && r0.buf != NULL && r1.buf != NULL && memcmp(r0.buf, r1.buf, r0.len) == 0);
    CHECK(r0.len == r2.len && r2.buf != NULL && memcmp(r0.buf, r2.buf, r0.len) == 0);

    for (i = 0; i < n && r0.buf != NULL; i++) {
        expect(&sensors[i], want, sizeof(want));
        if (strstr(r0.buf, want) == NULL) {
            fprintf(stderr, "FAIL: sensor %zu (%s) not decoded\n", i,
                    sensors[i].kind == SYN_NEXUS ? "Nexus-TH" : "Prologue-TH");
            failures++;
        }
    }

    if (argc > 1) {
        CHECK(write_file(argv[1], "synth.cu8", b.iq, b.len) == 0);
        CHECK(r0.buf != NULL && write_file(argv[1], "engine.json", r0.buf, r0.len) == 0);
    }

    free(b.iq);
    sink_free(&r0);
    sink_free(&r1);
    sink_free(&r2);

    if (failures) {
        fprintf(stderr, "engine_file_test: %d failure(s)\n", failures);
        return 1;
    }

    printf("engine_file_test: ok, %zu sensors\n", n);
    return 0;
}
