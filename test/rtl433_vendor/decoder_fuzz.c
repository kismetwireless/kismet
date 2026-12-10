/* Arbitrary bits straight into one vendored rtl_433 decoder's decode_fn (mode 0), or
 * arbitrary pulse trains into one decoder's OOK or FSK slicer (modes 1 and 2), every
 * decoder including the default-off ones.  Any nearby transmitter reaches the decoders,
 * and random IQ (demod_fuzz.c) rarely gets past the pulse detector into them.  Records must
 * be one line of printable, brace-delimited JSON; ASan's leak check catches decoders that
 * drop a record on an early return.
 *
 * Input: [mode][decoder hi][decoder lo], then for mode 0 bytes where 0xFF starts a row,
 * 0xFE adds a sync and anything else adds 8 bits; for modes 1 and 2 (pulse, gap) u16 pairs,
 * each plus one.  Decoder numbers are positions in registration order, so inputs are tied
 * to the vendored release.
 *
 *   tools/unit.sh <tree> test/rtl433_vendor/decoder_fuzz.c \
 *       --src capture_sdr_rtl433_v2/rtl433_engine.c capture_sdr_rtl433_v2/rtl433_output.c \
 *       --cflags "-Icapture_sdr_rtl433_v2/rtl_433/include -Icapture_sdr_rtl433_v2" \
 *       --libs "<out>/fuzz/librtl433v.a -lrtlsdr -lusb-1.0" --flavor fuzz --out <out> \
 *       --corpus test/rtl433_vendor/decoder_fuzz_corpus
 *
 * with the archive from vendored_archive.sh (here).  Built without KIS_UNIT_FUZZ it replays
 * the directories named on the command line (the committed regression inputs, or a fuzz
 * corpus under msan or tsan), then seeded random inputs.  unit.sh runs tests from their out
 * directory, so name the corpus by its absolute path:
 *
 *   ... --flavor asan -- <tree>/test/rtl433_vendor/decoder_fuzz_corpus
 *
 * Regression inputs:
 *   acurite_atlas_leak  Acurite Atlas record leaked on a failed sanity check (VENDOR)
 */

#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bitbuffer.h"
#include "list.h"
#include "pulse_data.h"
#include "r_api.h"
#include "r_device.h"
#include "r_private.h"
#include "rtl_433.h"

#include "rtl433_engine.h"
#include "synth_iq.h"

static kis_rtl433_engine_t *eng = NULL;
static r_device **devs = NULL;
static size_t ndevs = 0;
static pulse_data_t pd;
static bitbuffer_t bb;
static const char *last_decoder = NULL;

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
}

static void setup(void) {
    kis_rtl433_engine_opts_t opts;
    struct dm_state *demod;
    char err[256];

    if (eng != NULL)
        return;

    kis_rtl433_engine_opts_init(&opts);
    opts.report_time = KIS_RTL433_TIME_OFF;
    opts.disabled_level = 1;

    eng = kis_rtl433_engine_new(&opts, record_cb, NULL, err, sizeof(err));
    if (eng == NULL) {
        fprintf(stderr, "decoder_fuzz: %s\n", err);
        abort();
    }

    demod = kis_rtl433_engine_cfg(eng)->demod;
    ndevs = demod->r_devs.len;
    devs = (r_device **) demod->r_devs.elems;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char line[KIS_RTL433_LOG_LEN];
    unsigned int mode;
    r_device *dev;
    int level;
    size_t i;

    setup();

    if (size < 3 || ndevs == 0)
        return 0;

    mode = data[0] % 3;
    dev = devs[(((size_t) data[1] << 8) | data[2]) % ndevs];
    last_decoder = dev->name;
    data += 3;
    size -= 3;

    if (mode == 0) {
        if (size > 4096)
            size = 4096;

        bitbuffer_clear(&bb);

        for (i = 0; i < size; i++) {
            if (data[i] == 0xFF) {
                bitbuffer_add_row(&bb);
            } else if (data[i] == 0xFE) {
                bitbuffer_add_sync(&bb);
            } else {
                int b;
                for (b = 7; b >= 0; b--)
                    bitbuffer_add_bit(&bb, (data[i] >> b) & 1);
            }
        }

        dev->decode_fn(dev, &bb);
    } else {
        list_t single = { 0 };

        memset(&pd, 0, sizeof(pd));
        pd.sample_rate = KIS_RTL433_SAMPLE_RATE;
        pd.depth_bits = 8;

        for (i = 0; i + 4 <= size && pd.num_pulses < PD_MAX_PULSES; i += 4) {
            pd.pulse[pd.num_pulses] = ((data[i] << 8) | data[i + 1]) + 1;
            pd.gap[pd.num_pulses] = ((data[i + 2] << 8) | data[i + 3]) + 1;
            pd.num_pulses++;
        }

        list_push(&single, dev);
        if (mode == 1)
            run_ook_demods(&single, &pd);
        else
            run_fsk_demods(&single, &pd);
        list_free_elems(&single, NULL);
    }

    while (kis_rtl433_engine_take_log(eng, &level, line, sizeof(line)))
        ;

    return 0;
}

#ifndef KIS_UNIT_FUZZ
static uint8_t replay_buf[1 << 20];

static int replay_dir(const char *dir, unsigned long *n) {
    char path[4096];
    struct dirent *de;
    DIR *d = opendir(dir);
    int fail = 0;

    if (d == NULL) {
        fprintf(stderr, "decoder_fuzz: can't open %s\n", dir);
        return 1;
    }

    while ((de = readdir(d)) != NULL) {
        size_t len;
        FILE *f;

        if (de->d_name[0] == '.')
            continue;

        snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
        if ((f = fopen(path, "rb")) == NULL)
            continue;
        len = fread(replay_buf, 1, sizeof(replay_buf), f);
        fclose(f);

        last_decoder = NULL;
        LLVMFuzzerTestOneInput(replay_buf, len);
        (*n)++;

        /* A vendor bump that reorders decoders silently retargets the regression input */
        if (strcmp(de->d_name, "acurite_atlas_leak") == 0 &&
                (last_decoder == NULL || strstr(last_decoder, "Atlas") == NULL)) {
            fprintf(stderr, "FAIL: acurite_atlas_leak reached \"%s\", not the Acurite Atlas decoder\n",
                    last_decoder != NULL ? last_decoder : "nothing");
            fail = 1;
        }
    }

    closedir(d);
    return fail;
}

int main(int argc, char **argv) {
    uint64_t rng = 0xdec0de5ULL;
    unsigned long n = 0;
    uint8_t buf[600];
    int fail = 0, i;

    for (i = 1; i < argc; i++)
        fail |= replay_dir(argv[i], &n);

    for (i = 0; i < 100000; i++) {
        size_t len = (size_t) syn_range(&rng, 3, (int) sizeof(buf));
        size_t k;

        for (k = 0; k < len; k++)
            buf[k] = (uint8_t) syn_rand(&rng);
        LLVMFuzzerTestOneInput(buf, len);
        n++;
    }

    kis_rtl433_engine_free(eng);

    if (fail)
        return 1;

    printf("decoder_fuzz: ok, %lu inputs over %zu decoders\n", n, ndevs);
    return 0;
}
#endif
