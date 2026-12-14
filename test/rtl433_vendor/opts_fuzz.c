/* Arbitrary bytes through every rtl433 helper option parser (rtl433_opts.c), as an unterminated
 * (pointer, length) value the way cf_find_flag returns it: no memory errors, no undefined
 * behaviour, and whatever is accepted is in range; an accepted channel round-trips, and every
 * channel list entry reported is a strict channel naming its own frequency.
 *
 *   tools/unit.sh <tree> test/rtl433_vendor/opts_fuzz.c --src capture_sdr_rtl433_v2/rtl433_opts.c \
 *       --cflags "-Icapture_sdr_rtl433_v2" --flavor fuzz
 *
 * Built without KIS_UNIT_FUZZ it runs seeded random inputs instead.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../capture_framework.h"

#include "rtl433_opts.h"

#define NUM_DECODERS 300

static void check(int c, const char *what) {
    if (!c) {
        fprintf(stderr, "FAIL opts_fuzz: %s\n", what);
        abort();
    }
}

/* Every reported name is a strict channel naming its own frequency, the initial one is in
 * the list, and nothing is past the limits */
static void check_plan(const char *chans, size_t chans_len, const char *chan, size_t chan_len) {
    static rtl433_chanplan_t plan;
    char err[256];
    unsigned int i, j;
    uint32_t hz;

    if (rtl433_chanplan(chan, chan_len, chans, chans_len, &plan, err, sizeof(err)) < 0)
        return;

    check(plan.count >= 1 && plan.count <= RTL433_CHANNELS_MAX + 1, "plan count");
    check(plan.initial < plan.count, "plan initial");

    for (i = 0; i < plan.count; i++) {
        check(memchr(plan.name[i], '\0', sizeof(plan.name[i])) != NULL, "plan name terminated");
        check(rtl433_parse_channel(plan.name[i], strlen(plan.name[i]), &hz, err, sizeof(err)) == 0 &&
                hz == plan.hz[i], "plan name parses to its frequency");

        for (j = 0; j < i; j++)
            check(plan.hz[j] != plan.hz[i], "plan without repeats");
    }

    /* The open's pick: an index in the plan the tuner takes, the initial one if it can */
    for (j = 0; j < 2; j++) {
        static const int tuners[] = { RTL433_TUNER_R820T, RTL433_TUNER_E4000 };
        unsigned int k;

        for (k = 0; k < 2; k++) {
            unsigned int idx = RTL433_CHANNELS_MAX + 5;

            if (rtl433_chanplan_pick(&plan, (int) j, tuners[k], &idx, err, sizeof(err)) == 0) {
                check(idx < plan.count, "pick in the plan");
                check(!rtl433_tuner_refuses(tuners[k], plan.hz[idx]), "pick tunable");
                check(rtl433_tuner_refuses(tuners[k], plan.hz[plan.initial]) || idx == plan.initial,
                        "pick keeps a tunable initial");
            } else {
                check(idx == RTL433_CHANNELS_MAX + 5, "failed pick leaves idx");
                check(memchr(err, '\0', sizeof(err)) != NULL, "pick error terminated");
                check(rtl433_tuner_refuses(tuners[k], plan.hz[plan.initial]), "pick fails only on refusal");
            }
        }
    }
}

/* As a definition string */
static void count_options(const uint8_t *data, size_t size) {
    char *def = (char *) malloc(size + 1);
    int n;

    if (def == NULL)
        return;

    memcpy(def, data, size);
    def[size] = '\0';

    n = rtl433_count_option(def, "channels");
    check(n >= -1 && (size_t) (n < 0 ? 0 : n) <= size, "option count");

    /* Against the framework's walk: an option cf_find_flag finds is counted, unless an
     * unterminated quote anywhere refuses the definition (-1) */
    {
        static const char *keys[] = { "channel", "channels", "frequency" };
        char *val = NULL;
        size_t k;

        for (k = 0; k < sizeof(keys) / sizeof(keys[0]); k++) {
            if (cf_find_flag(&val, keys[k], def) > 0)
                check(rtl433_count_option(def, keys[k]) != 0, "cf_find_flag's option counted");
        }
    }

    free(def);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    rtl433_iface_t iface;
    rtl433_protocols_t protos;
    char err[256];
    char gain[16];
    uint32_t hz;
    unsigned int i;
    int ppm;
    char *copy;

    /* An exact-size heap copy, so a read past the length is caught */
    copy = (char *) malloc(size > 0 ? size : 1);
    if (copy == NULL)
        return 0;
    if (size > 0)
        memcpy(copy, data, size);

    if (rtl433_parse_interface(copy, size, &iface, err, sizeof(err)) == 0) {
        check(iface.sub[RTL433_IFACE_MAX] == '\0', "interface sub terminated");
        if (iface.kind != RTL433_IFACE_DEFAULT)
            check(iface.sub[0] != '\0', "interface sub not empty");
    }

    if (rtl433_parse_freq(copy, size, &hz, err, sizeof(err)) == 0)
        check(hz >= RTL433_FREQ_MIN && hz <= RTL433_FREQ_MAX, "frequency in range");

    if (rtl433_parse_gain(copy, size, gain, sizeof(gain), err, sizeof(err)) == 0) {
        double g = gain[0] != '\0' ? strtod(gain, NULL) : 0.0;
        check(g >= 0.0 && g <= RTL433_GAIN_MAX, "gain in range");
    }

    if (rtl433_parse_ppm(copy, size, &ppm, err, sizeof(err)) == 0)
        check(ppm >= -RTL433_PPM_MAX && ppm <= RTL433_PPM_MAX, "ppm in range");

    if (rtl433_parse_protocols(copy, size, NUM_DECODERS, &protos, err, sizeof(err)) == 0) {
        check(protos.count >= 1 && protos.count <= RTL433_PROTOCOLS_MAX, "protocol count");
        for (i = 0; i < protos.count; i++)
            check(protos.num[i] >= 1 && protos.num[i] <= NUM_DECODERS, "protocol number");
    }

    if (rtl433_parse_channel(copy, size, &hz, err, sizeof(err)) == 0) {
        char again[32];
        uint32_t hz2 = 0;

        check(hz >= RTL433_FREQ_MIN && hz <= RTL433_FREQ_MAX, "channel in range");
        snprintf(again, sizeof(again), "%uHz", hz);
        check(rtl433_parse_channel(again, strlen(again), &hz2, err, sizeof(err)) == 0 && hz2 == hz,
                "channel round trip");
        hz2 = 0;
        check(rtl433_parse_freq(copy, size, &hz2, err, sizeof(err)) == 0 && hz2 == hz,
                "every channel is the same channel= value");
        rtl433_tuner_warning(RTL433_TUNER_FC2580, hz, err, sizeof(err));
        check(rtl433_tuner_refusal(RTL433_TUNER_R828D, hz, err, sizeof(err)) == (hz > 1766000000u),
                "refusal above the R82XX limit only");
    }

    /* The input as channels=, then as channel= with a fixed list */
    check_plan(copy, size, NULL, 0);
    check_plan("433.92MHz,915MHz", 16, copy, size);

    count_options(data, size);

    free(copy);
    return 0;
}

#ifndef KIS_UNIT_FUZZ
static const char *seeds[] = {
    "rtl433", "rtl433-0", "rtl433-sn-ABC", "433.92MHz", "868300KHz", "1e300", "nan",
    "auto", "49.6", "-1000", "+55", "1,2,3", "-19,-40", "1,,2",
    "433.92MHz,915MHz", " 868300kHz , 1.2GHz,,", "rtl433-0:channels=\"1MHz,2MHz\",channels=3MHz",
    "0.001GHz", "2200000000.4Hz",
    "rtl433-0:foo,channel=315MHz,channel=433.92MHz", "rtl433-0:foo,channel=315MHz",
    "rtl433-0:a,b,frequency=1.2 GHz,channels=\"1MHz,2MHz\"", "999999.5", "13.56MHz",
    "x:channels=0,nels=nfreq,c=n,channels=% \"rtl433,0\t*,,,,,",
    "0.773333333333333333333333337Ghz",
};

static uint32_t rng = 0x5eed1234;

static uint32_t next(void) {
    rng ^= rng << 13;
    rng ^= rng >> 17;
    rng ^= rng << 5;
    return rng;
}

int main(void) {
    static const char alphabet[] = "0123456789.,-+eExXkKmMgGhHzZ:sn rtl433auto\t=\"";
    uint8_t buf[96];
    size_t i, j, n;

    for (i = 0; i < sizeof(seeds) / sizeof(seeds[0]); i++)
        LLVMFuzzerTestOneInput((const uint8_t *) seeds[i], strlen(seeds[i]));

    for (i = 0; i < 200000; i++) {
        n = next() % sizeof(buf);
        for (j = 0; j < n; j++) {
            uint32_t r = next();
            buf[j] = (r & 0x300) ? (uint8_t) alphabet[r % (sizeof(alphabet) - 1)] : (uint8_t) (r >> 16);
        }
        LLVMFuzzerTestOneInput(buf, n);
    }

    printf("opts_fuzz: ok\n");
    return 0;
}
#endif
