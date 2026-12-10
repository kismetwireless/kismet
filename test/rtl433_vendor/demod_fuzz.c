/* Arbitrary IQ through the vendored rtl_433 demodulators and every decoder, the default-off
 * ones included (register_all_protocols level 1), in the helper's engine: no memory errors,
 * no undefined behaviour, and every record is one line of printable, brace-delimited JSON.
 * The demodulator is reset per input, so inputs don't carry state.
 *
 *   tools/unit.sh <tree> test/rtl433_vendor/demod_fuzz.c \
 *       --src capture_sdr_rtl433_v2/rtl433_engine.c capture_sdr_rtl433_v2/rtl433_output.c \
 *       --cflags "-Icapture_sdr_rtl433_v2/rtl_433/include -Icapture_sdr_rtl433_v2" \
 *       --libs "<out>/fuzz/librtl433v.a -lrtlsdr -lusb-1.0" --flavor fuzz --out <out> \
 *       -- -max_len=262144
 *
 * with the archive from vendored_archive.sh (here).
 *
 * Built without KIS_UNIT_FUZZ it runs seeded noise and synthetic bursts instead.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "rtl433_engine.h"
#include "synth_iq.h"

static kis_rtl433_engine_t *eng = NULL;
static unsigned long records = 0;

static void record_cb(void *ctx, const char *json, size_t len) {
    size_t i;

    (void) ctx;

    if (len == 0 || len != strlen(json) || json[0] != '{' || json[len - 1] != '}')
        abort();

    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char) json[i];
        if (c < 0x20 || c == 0x7F)
            abort();
    }

    records++;
}

static void setup(void) {
    kis_rtl433_engine_opts_t opts;
    char err[256];

    if (eng != NULL)
        return;

    kis_rtl433_engine_opts_init(&opts);
    opts.report_time = KIS_RTL433_TIME_OFF;
    opts.disabled_level = 1;

    eng = kis_rtl433_engine_new(&opts, record_cb, NULL, err, sizeof(err));
    if (eng == NULL) {
        fprintf(stderr, "demod_fuzz: %s\n", err);
        abort();
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char line[KIS_RTL433_LOG_LEN];
    int level;

    setup();

    /* An SDR always delivers whole I/Q pairs */
    kis_rtl433_engine_feed(eng, data, size & ~(size_t) 1, 0, 0);
    kis_rtl433_reset(kis_rtl433_engine_cfg(eng));

    while (kis_rtl433_engine_take_log(eng, &level, line, sizeof(line)))
        ;

    return 0;
}

#ifndef KIS_UNIT_FUZZ
int main(void) {
    uint64_t rng = 0xfeedULL;
    syn_buf_t b;
    syn_sensor_t s[4];
    size_t i, off;

    /* Noise of various sizes */
    for (i = 0; i < 64; i++) {
        size_t n = (size_t) syn_range(&rng, 0, 300000);
        uint8_t *buf = (uint8_t *) malloc(n + 1);
        size_t k;

        if (buf == NULL)
            return 1;
        for (k = 0; k < n; k++)
            buf[k] = (uint8_t) syn_rand(&rng);
        LLVMFuzzerTestOneInput(buf, n);
        free(buf);
    }

    /* Synthetic bursts, cut into odd-sized pieces */
    if (syn_init(&b, 6.0, 0xabcdefULL) != 0)
        return 1;
    syn_scene(&b, s, 4);
    for (off = 0; off < b.len; ) {
        size_t n = (size_t) syn_range(&rng, 1, 400000);
        if (n > b.len - off)
            n = b.len - off;
        LLVMFuzzerTestOneInput(b.iq + off, n);
        off += n;
    }
    LLVMFuzzerTestOneInput(b.iq, b.len);
    free(b.iq);

    kis_rtl433_engine_free(eng);
    printf("demod_fuzz: ok, %lu records\n", records);
    return records > 0 ? 0 : 1;
}
#endif
