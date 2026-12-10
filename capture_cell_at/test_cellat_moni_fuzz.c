/*
    This file is part of Kismet

    Kismet is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

    Kismet is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with Kismet; if not, write to the Free Software
    Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
*/

/*
    libFuzzer harness for the Telit AT#MONI decode core (parse_moni in
    cellat_moni.inc, the text capture_cell_at.c compiles).

    Input: one byte choosing the serving (odd) or neighbour (even) form, then
    the AT#MONI reply.  Checked on every input: the count stays within
    max_obs, nothing is written past it, every observation is one flat JSON
    object of printable ASCII that a strict parse accepts, and an rssi or pci
    in it is inside the range the decoder promises.

    Built only on request, never by `make all`:

      make -C capture_cell_at test_cellat_moni_fuzz CC=clang \
          FUZZ_CFLAGS="-DKIS_UNIT_FUZZ -fsanitize=fuzzer,address,undefined"
      capture_cell_at/test_cellat_moni_fuzz -max_len=4096 -max_total_time=60

    or tools/unit.sh <tree> capture_cell_at/test_cellat_moni_fuzz.c
    --flavor fuzz.  Built without KIS_UNIT_FUZZ it runs the seed inputs and
    then seeded random inputs (argv[1] of them, default 200000).

    Every identifier in the seeds is synthetic, from test_cellat_moni.c.
*/

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>

#define JSON_BUF_MAX 4096
#define FUZZ_MAX_OBS 4

#include "cellat_qeng.inc"
#include "cellat_moni.inc"

#define SENTINEL 0x5a

/* LTE physical cell ids, TS 36.211 6.11 */
#define FUZZ_LTE_PCI_MAX 503

static void fail(const char *what) {
    fprintf(stderr, "test_cellat_moni_fuzz: %s\n", what);
    abort();
}

/* Strict parse of the flat object build_cell_json writes: string keys,
 * values that are strings, integers or true/false, no trailing bytes. */
static const char *json_string(const char *p) {
    if (*p++ != '"')
        return NULL;
    while (*p != '"') {
        if (*p == '\0' || (unsigned char) *p < 0x20)
            return NULL;
        if (*p == '\\') {
            p++;
            if (*p == 'u') {
                for (int i = 1; i <= 4; i++)
                    if (!isxdigit((unsigned char) p[i]))
                        return NULL;
                p += 4;
            } else if (strchr("\"\\/bfnrt", *p) == NULL || *p == '\0') {
                return NULL;
            }
        }
        p++;
    }
    return p + 1;
}

static const char *json_value(const char *p) {
    if (*p == '"')
        return json_string(p);
    if (strncmp(p, "true", 4) == 0)
        return p + 4;
    if (strncmp(p, "false", 5) == 0)
        return p + 5;
    if (*p == '-')
        p++;
    if (!isdigit((unsigned char) *p))
        return NULL;
    if (*p == '0' && isdigit((unsigned char) p[1]))
        return NULL;
    while (isdigit((unsigned char) *p))
        p++;
    return p;
}

static int json_flat_object(const char *p) {
    if (*p++ != '{')
        return 0;
    if (*p == '}')
        return p[1] == '\0';
    for (;;) {
        if ((p = json_string(p)) == NULL || *p++ != ':')
            return 0;
        if ((p = json_value(p)) == NULL)
            return 0;
        if (*p == '}')
            return p[1] == '\0';
        if (*p++ != ',')
            return 0;
    }
}

/* The integer after "key": in a flat object, if the key is there */
static int json_int_field(const char *obs, const char *key, long *out) {
    char k[32];
    snprintf(k, sizeof(k), "\"%s\":", key);
    const char *p = strstr(obs, k);
    if (p == NULL)
        return 0;
    *out = strtol(p + strlen(k), NULL, 10);
    return 1;
}

static void check_obs(const char *obs) {
    const char *end = memchr(obs, '\0', JSON_BUF_MAX);
    long v;

    if (end == NULL)
        fail("observation not terminated");
    if (end == obs)
        return;
    for (const char *p = obs; p < end; p++)
        if ((unsigned char) *p < 0x20 || (unsigned char) *p >= 0x7f)
            fail("observation byte outside printable ASCII");
    if (!json_flat_object(obs))
        fail("observation is not a flat JSON object");
    if (json_int_field(obs, "rssi", &v) && (v < MONI_PWR_MIN_DBM || v > MONI_PWR_MAX_DBM))
        fail("rssi outside the PWR range");
    if (json_int_field(obs, "pci", &v) && (v < 0 || v > FUZZ_LTE_PCI_MAX))
        fail("pci outside 0..503");
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static char obs[FUZZ_MAX_OBS + 1][JSON_BUF_MAX];
    char *buf;
    int n;

    if (size < 1)
        return 0;
    int is_serving = data[0] & 1;
    if ((buf = malloc(size)) == NULL)
        return 0;
    memcpy(buf, data + 1, size - 1);
    buf[size - 1] = '\0';

    /* obs[FUZZ_MAX_OBS] is past max_obs and must stay untouched */
    memset(obs, SENTINEL, sizeof(obs));
    n = parse_moni(buf, obs, FUZZ_MAX_OBS, is_serving);
    if (n < 0 || n > FUZZ_MAX_OBS)
        fail("observation count out of range");
    for (int i = 0; i < n; i++)
        check_obs(obs[i]);
    for (size_t i = 0; i < JSON_BUF_MAX; i++)
        if ((unsigned char) obs[FUZZ_MAX_OBS][i] != SENTINEL)
            fail("wrote past max_obs");

    if (parse_moni(buf, obs, 0, is_serving) != 0)
        fail("max_obs 0 gave an observation");

    free(buf);
    return 0;
}

#ifndef KIS_UNIT_FUZZ
static const char *const seeds[] = {
    "\x01#MONI: Cc:001 Nc:01 RSRP:-100 RSRQ:-10 TAC:1 Id:ABCDE1 EARFCN:1950 PWR:-70dbm DRX:128\r\n",
    /* Two neighbour lines in one seed */
    ("\x00#MONI: RSRP:-110 RSRQ:-12 Id:1 EARFCN:1950 PWR:-80dbm\r\n"
     "#MONI: RSRP:-111 RSRQ:-13 Id:1F8 EARFCN:1950 PWR:-81DBM\r\n"),
    "\x01#MONI: NetA RSRP:-100 RSRQ:-10 TAC:1 Id:ABCDE1 EARFCN:1950\r\n",
    "\x01#MONI: NetA\r\n#MONI: \r\nOK\r\n",
    "\x00#MONI: RSRP:-99999999999999999999 Id:FFFFFFFF PWR:-99999999999999999999dbm\n",
};

/* Pieces of the reply, so random inputs keep reaching the field decoders */
static const char *const pool[] = {
    "#MONI:", " Cc:", " Nc:", " RSRP:", " RSRQ:", " TAC:", " Id:", " EARFCN:",
    " PWR:", "dbm", "DBM", " DRX:", " PSC:", " NetA", "001", "01", "-70", "-150",
    "-151", "0", "1", "1F7", "1F8", "ABCDE1", "FFFFFFFF", "99999999999999999999",
    "-", "\r", "\n", "\r\n", " ", "\t", "\"", "\\",
};

static void run_one(const char *seed) {
    size_t len = 1 + strlen(seed + 1);
    LLVMFuzzerTestOneInput((const uint8_t *) seed, len);
}

int main(int argc, char **argv) {
    const size_t nseeds = sizeof(seeds) / sizeof(seeds[0]);
    const size_t npool = sizeof(pool) / sizeof(pool[0]);
    unsigned long runs = argc > 1 ? strtoul(argv[1], NULL, 10) : 200000;
    static uint8_t buf[4096];

    for (size_t i = 0; i < nseeds; i++)
        run_one(seeds[i]);

    srand(42);
    for (unsigned long r = 0; r < runs; r++) {
        size_t len = 0;

        if (r % 2 == 0) {
            /* A seed with a few bytes changed and maybe cut short */
            const char *s = seeds[(size_t) rand() % nseeds];
            size_t sl = 1 + strlen(s + 1);

            memcpy(buf, s, sl);
            len = sl;
            for (int k = rand() % 4; k >= 0; k--)
                buf[(size_t) rand() % len] = (uint8_t) rand();
            if (rand() % 4 == 0)
                len = 1 + (size_t) rand() % len;
        } else {
            /* Pieces strung together, the odd random byte */
            size_t pieces = 1 + (size_t) rand() % 48;

            buf[len++] = (uint8_t) rand();
            for (size_t p = 0; p < pieces; p++) {
                if (rand() % 16 == 0) {
                    if (len < sizeof(buf))
                        buf[len++] = (uint8_t) rand();
                    continue;
                }
                const char *t = pool[(size_t) rand() % npool];
                size_t tl = strlen(t);
                if (len + tl > sizeof(buf))
                    break;
                memcpy(buf + len, t, tl);
                len += tl;
            }
        }

        LLVMFuzzerTestOneInput(buf, len);
    }

    printf("test_cellat_moni_fuzz: %zu seeds, %lu inputs\n", nseeds, runs);
    return 0;
}
#endif
