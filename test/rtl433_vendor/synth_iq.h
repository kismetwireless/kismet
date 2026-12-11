/* Synthetic CU8 IQ for the vendored rtl_433 tests: noise plus OOK PPM bursts in the Nexus-TH
 * and Prologue-TH formats, and FSK PCM bursts in the Bresser 5-in-1 format (an 868 MHz
 * sensor, decoded by the FSK pulse detector rtl_433 picks above 800 MHz), with values from a
 * seeded generator.  No recorded signals and no real sensor ids: every id here is generated.
 */

#ifndef __RTL433_SYNTH_IQ_H__
#define __RTL433_SYNTH_IQ_H__

#include <math.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define SYN_RATE 1024000u

#define SYN_NEXUS 0
#define SYN_PROLOGUE 1
#define SYN_BRESSER5 2

typedef struct {
    int kind;
    int id;
    int channel;
    int temp_raw;
    int humidity;
} syn_sensor_t;

typedef struct {
    uint8_t *iq;
    size_t len;
    size_t cap;
    size_t pos;
    uint64_t rng;
    double phase;
} syn_buf_t;

static uint32_t syn_rand(uint64_t *s) {
    /* xorshift64* */
    *s ^= *s >> 12;
    *s ^= *s << 25;
    *s ^= *s >> 27;
    return (uint32_t) ((*s * 0x2545F4914F6CDD1DULL) >> 32);
}

static int syn_range(uint64_t *s, int lo, int hi) {
    return lo + (int) (syn_rand(s) % (uint32_t) (hi - lo + 1));
}

/* Roughly gaussian, sd about 3 counts */
static double syn_noise(uint64_t *s) {
    double a = 0;
    int i;

    for (i = 0; i < 4; i++)
        a += (double) (syn_rand(s) & 0xFFFF) / 65535.0 - 0.5;

    return a * 5.2;
}

static int syn_init(syn_buf_t *b, double seconds, uint64_t seed) {
    memset(b, 0, sizeof(*b));
    b->cap = (size_t) (seconds * SYN_RATE) * 2;
    b->iq = (uint8_t *) malloc(b->cap);
    b->rng = seed != 0 ? seed : 1;
    return b->iq != NULL ? 0 : -1;
}

static uint8_t syn_clip(double v) {
    long r = lround(127.5 + v);
    return (uint8_t) (r < 0 ? 0 : r > 255 ? 255 : r);
}

/* us microseconds of carrier (on) or silence, as samples */
static void syn_emit(syn_buf_t *b, int on, unsigned int us) {
    size_t n = (size_t) us * SYN_RATE / 1000000u;

    while (n-- > 0 && b->len + 2 <= b->cap) {
        double i = syn_noise(&b->rng), q = syn_noise(&b->rng);

        if (on) {
            b->phase += 2.0 * M_PI * 50000.0 / SYN_RATE;
            i += 60.0 * cos(b->phase);
            q += 60.0 * sin(b->phase);
        }

        b->iq[b->len++] = syn_clip(i);
        b->iq[b->len++] = syn_clip(q);
    }
}

static void syn_ppm(syn_buf_t *b, uint64_t word, unsigned int bits, unsigned int g0, unsigned int g1,
        unsigned int sync, unsigned int reps) {
    unsigned int r, i;

    for (r = 0; r < reps; r++) {
        for (i = 0; i < bits; i++) {
            syn_emit(b, 1, 500);
            syn_emit(b, 0, ((word >> (bits - 1 - i)) & 1) ? g1 : g0);
        }
        syn_emit(b, 1, 500);
        syn_emit(b, 0, sync);
    }
}

/* Nexus-TH: [id8][B T C C][temp12][0xF][hum8], 36 bits x 12 */
static void syn_nexus(syn_buf_t *b, const syn_sensor_t *s) {
    uint64_t w = ((uint64_t) (s->id & 0xFF) << 28) | ((uint64_t) (0x8 | ((s->channel - 1) & 0x3)) << 24) |
        ((uint64_t) (s->temp_raw & 0xFFF) << 12) | (0xFULL << 8) | (uint64_t) (s->humidity & 0xFF);

    syn_ppm(b, w, 36, 1000, 2000, 4000, 12);
}

/* Prologue-TH: [type 9][id8][B btn C C][temp12][hum8], 36 bits x 7 */
static void syn_prologue(syn_buf_t *b, const syn_sensor_t *s) {
    uint64_t w = (0x9ULL << 32) | ((uint64_t) (s->id & 0xFF) << 24) |
        ((uint64_t) (0x8 | ((s->channel - 1) & 0x3)) << 20) | ((uint64_t) (s->temp_raw & 0xFFF) << 8) |
        (uint64_t) (s->humidity & 0xFF);

    syn_ppm(b, w, 36, 2000, 4000, 9000, 7);
}

#define SYN_FSK_DEV 40000.0

/* PCM bits, MSB first, mark high; bit boundaries from the running time so a 124 us bit
 * doesn't drift at 1024 ksps */
static void syn_fsk_pcm(syn_buf_t *b, const uint8_t *bytes, size_t n, unsigned int bit_us) {
    size_t start = b->len / 2, i;
    unsigned int bit;

    for (i = 0; i < n * 8; i++) {
        size_t end = start + (size_t) ((double) (i + 1) * bit_us * SYN_RATE / 1e6 + 0.5);
        bit = (bytes[i / 8] >> (7 - i % 8)) & 1;

        while (b->len / 2 < end && b->len + 2 <= b->cap) {
            b->phase += 2.0 * M_PI * (50000.0 + (bit ? SYN_FSK_DEV : -SYN_FSK_DEV)) / SYN_RATE;
            b->iq[b->len++] = syn_clip(syn_noise(&b->rng) + 60.0 * cos(b->phase));
            b->iq[b->len++] = syn_clip(syn_noise(&b->rng) + 60.0 * sin(b->phase));
        }
    }
}

/* Bresser 5-in-1: preamble aa aa aa aa aa 2d d4, then 26 bytes whose first 13 are the
 * inverse of the last 13 (id in byte 14, BCD temperature and humidity), and a short tail */
static void syn_bresser5(syn_buf_t *b, const syn_sensor_t *s) {
    uint8_t frame[7 + 26 + 2] = { 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0x2d, 0xd4 };
    uint8_t *msg = frame + 7;
    int t = s->temp_raw < 0 ? -s->temp_raw : s->temp_raw;
    int i;

    memset(msg + 13, 0, 13);
    msg[14] = (uint8_t) (s->id & 0xFF);
    msg[15] = 0x01;
    msg[20] = (uint8_t) (((t / 10) % 10) << 4 | (t % 10));
    msg[21] = (uint8_t) ((t / 100) % 10);
    msg[22] = (uint8_t) (((s->humidity / 10) % 10) << 4 | (s->humidity % 10));
    msg[25] = s->temp_raw < 0 ? 0x01 : 0x00;

    for (i = 0; i < 13; i++)
        msg[i] = (uint8_t) ~msg[i + 13];

    frame[33] = 0xaa;
    frame[34] = 0xaa;

    syn_fsk_pcm(b, frame, sizeof(frame), 124);
}

/* Random sensor values; ids never 0 or 0xFF, which Nexus treats as false positives */
static void syn_pick(uint64_t *rng, int kind, syn_sensor_t *s) {
    s->kind = kind;
    s->id = syn_range(rng, 1, 254);
    s->channel = syn_range(rng, 1, 3);
    s->temp_raw = syn_range(rng, -200, 400);
    s->humidity = syn_range(rng, 10, 99);
}

/* Silence, then each sensor's burst with silence between; returns the sensors used */
static inline size_t syn_scene(syn_buf_t *b, syn_sensor_t *sensors, size_t max) {
    size_t n = 0;

    syn_emit(b, 0, 50000);

    while (n < max) {
        syn_pick(&b->rng, (n & 1) ? SYN_PROLOGUE : SYN_NEXUS, &sensors[n]);

        if (sensors[n].kind == SYN_NEXUS)
            syn_nexus(b, &sensors[n]);
        else
            syn_prologue(b, &sensors[n]);

        n++;
        syn_emit(b, 0, (unsigned int) syn_range(&b->rng, 120000, 250000));
    }

    return n;
}

/* As syn_scene, every sensor of one kind.  Both are inline so tests using only one of them
 * don't warn. */
static inline size_t syn_scene_of(syn_buf_t *b, int kind, syn_sensor_t *sensors, size_t max) {
    size_t n;

    syn_emit(b, 0, 50000);

    for (n = 0; n < max; n++) {
        syn_pick(&b->rng, kind, &sensors[n]);

        if (kind == SYN_NEXUS)
            syn_nexus(b, &sensors[n]);
        else if (kind == SYN_PROLOGUE)
            syn_prologue(b, &sensors[n]);
        else
            syn_bresser5(b, &sensors[n]);

        syn_emit(b, 0, (unsigned int) syn_range(&b->rng, 120000, 250000));
    }

    return n;
}

#endif
