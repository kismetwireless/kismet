/* Arbitrary bytes through every rtl433 helper option parser (rtl433_opts.c), as an unterminated
 * (pointer, length) value the way cf_find_flag returns it: no memory errors, no undefined
 * behaviour, and whatever is accepted is in range.
 *
 *   tools/unit.sh <tree> test/rtl433_vendor/opts_fuzz.c --src capture_sdr_rtl433_v2/rtl433_opts.c \
 *       --cflags "-Icapture_sdr_rtl433_v2" --flavor fuzz
 *
 * Built without KIS_UNIT_FUZZ it runs seeded random inputs instead.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "rtl433_opts.h"

#define NUM_DECODERS 300

static void check(int c, const char *what) {
    if (!c) {
        fprintf(stderr, "FAIL opts_fuzz: %s\n", what);
        abort();
    }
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

    free(copy);
    return 0;
}

#ifndef KIS_UNIT_FUZZ
static const char *seeds[] = {
    "rtl433", "rtl433-0", "rtl433-sn-ABC", "433.92MHz", "868300KHz", "1e300", "nan",
    "auto", "49.6", "-1000", "+55", "1,2,3", "-19,-40", "1,,2",
};

static uint32_t rng = 0x5eed1234;

static uint32_t next(void) {
    rng ^= rng << 13;
    rng ^= rng >> 17;
    rng ^= rng << 5;
    return rng;
}

int main(void) {
    static const char alphabet[] = "0123456789.,-+eExXkKmMhHzZ:sn rtl433auto\t";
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
