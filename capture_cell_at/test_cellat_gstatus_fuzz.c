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
    libFuzzer harness for the Sierra AT!GSTATUS? decode core
    (parse_gstatus_reply in cellat_gstatus.inc, the text capture_cell_at.c
    compiles).

    Input: the !GSTATUS reply, then optionally a NUL and the AT!NRPCI? or
    AT!LTEINFO? reply.  Checked on every input: at most one observation,
    nothing written past max_obs, and the observation is empty or one flat
    JSON object of printable ASCII that a strict parse accepts.

    Built only on request, never by `make all`:

      make -C capture_cell_at test_cellat_gstatus_fuzz CC=clang \
          FUZZ_CFLAGS="-DKIS_UNIT_FUZZ -fsanitize=fuzzer,address,undefined"
      capture_cell_at/test_cellat_gstatus_fuzz -max_len=8192 -max_total_time=60

    or tools/unit.sh <tree> capture_cell_at/test_cellat_gstatus_fuzz.c
    --flavor fuzz.  Built without KIS_UNIT_FUZZ it runs the seed inputs and
    then seeded random inputs (argv[1] of them, default 200000).

    Every identifier in the seeds is synthetic, from test_cellat_gstatus.c.
*/

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>

#define JSON_BUF_MAX 4096

#include "cellat_qeng.inc"
#include "cellat_gstatus.inc"

#define SENTINEL 0x5a

static void fail(const char *what) {
    fprintf(stderr, "test_cellat_gstatus_fuzz: %s\n", what);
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

static void check_obs(const char *obs) {
    const char *end = memchr(obs, '\0', JSON_BUF_MAX);

    if (end == NULL)
        fail("observation not terminated");
    if (end == obs)
        return;
    for (const char *p = obs; p < end; p++)
        if ((unsigned char) *p < 0x20 || (unsigned char) *p >= 0x7f)
            fail("observation byte outside printable ASCII");
    if (!json_flat_object(obs))
        fail("observation is not a flat JSON object");
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static char obs[2][JSON_BUF_MAX];
    const char *follow = NULL;
    char *buf;
    size_t rlen;
    int n;

    if ((buf = malloc(size + 1)) == NULL)
        return 0;
    memcpy(buf, data, size);
    buf[size] = '\0';

    rlen = strlen(buf);
    if (rlen < size)
        follow = buf + rlen + 1;

    /* obs[1] is past max_obs and must stay untouched */
    memset(obs, SENTINEL, sizeof(obs));
    n = parse_gstatus_reply(buf, follow, obs, 1);
    if (n < 0 || n > 1)
        fail("observation count out of range");
    if (n == 1) {
        check_obs(obs[0]);
    } else {
        for (size_t i = 0; i < JSON_BUF_MAX; i++)
            if ((unsigned char) obs[0][i] != SENTINEL)
                fail("wrote an observation it did not count");
    }
    for (size_t i = 0; i < JSON_BUF_MAX; i++)
        if ((unsigned char) obs[1][i] != SENTINEL)
            fail("wrote past max_obs");

    if (parse_gstatus_reply(buf, follow, obs, 0) != 0)
        fail("max_obs 0 gave an observation");

    free(buf);
    return 0;
}

#ifndef KIS_UNIT_FUZZ
struct gstatus_seed {
    const char *response;
    const char *follow;
};

static const struct gstatus_seed seeds[] = {
    { "!GSTATUS: \r\n"
      "System mode:   LTE        \tPS state:    Attached\r\n"
      "LTE band:      B66    \t\tLTE dl bw:   20 MHz\r\n"
      "LTE Rx chan:   66436\t\tLTE Tx chan: 132436\r\n"
      "PCC Rx0 RSRP:  -98\t\tPCC Rx1 RSRP: -101\r\n"
      "TAC:           1a2b (6699)\r\n"
      "RSRQ (dB):     -12\t\tCell ID:     01a2b302 (27439874)\r\n"
      "SINR (dB):     8.4\r\n"
      "\r\nOK\r\n", NULL },
    { "\r\n!GSTATUS: \r\n"
      "System mode:   LTE        \tPS state:    Not attached \r\n"
      "LTE band:      B8     \t\tLTE bw:      10 MHz  \r\n"
      "LTE Rx chan:   3450\t\tLTE Tx chan: 4294967295\r\n"
      "PCC RxM RSSI:  -94\t\tRSRP (dBm):  -124\r\n"
      "PCC RxD RSSI:  -60\t\tRSRP (dBm):  -86\r\n"
      "Tx Power:      0\t\tTAC:         1a2b (6699)\r\n"
      "RSRQ (dB):     -8.0\t\tCell ID:     01a2b302 (27439874)\r\n"
      "SINR (dB):     18.2\r\n"
      "\r\n\r\nOK\r\n",
      "\r\n!LTEINFO: \r\n"
      "Serving:   EARFCN MCC MNC   TAC      CID Bd D U SNR PCI  RSRQ   RSRP   RSSI RXLV\r\n"
      "             3450 001  01  6699 01a2b302  8 3 3  18   1  -8.0  -86.0  -60.8  42\r\n"
      "\r\nOK\r\n" },
    { "!GSTATUS: \r\n"
      "System mode:   NR5G           PS state:    Not attached\r\n"
      "NR5G TAC:        1a2b00       NR5G Cell ID:    1A2B9D138 (7025054008)\r\n"
      "NR5G MCC-MNC:    001-001\r\n"
      "NR5G band:       n41          NR5G Carrier ID: 0\r\n"
      "NR5G dl bw:      20 MHz\r\n"
      "NR5G Rx chan:    499200\r\n"
      "NR5G RSRP (dBm): -104        NR5G RSRQ (dB):  -15\r\n"
      "NR5G SINR (dB):   0.5\r\n"
      "\r\nOK\r\n",
      "!NRPCI: 123\r\n\r\nOK\r\n" },
    { "!GSTATUS: \r\n"
      "System mode:   WCDMA      \tPS state:    Attached     \r\n"
      "LAC:           1a2b (6699)\t\tCell ID:     01a2b302 (27439874)\r\n"
      "\r\nOK\r\n", NULL },
    { "!GSTATUS: \r\n"
      "System mode:   LTE\r\n"
      "PCC Rx0 RSRP:  1e300\r\n"
      "MCC-MNC:       001-0011234567\r\n"
      "Cell ID:       FFFFFFFFFFFFFFFFFFFF (99999999999999999999)\r\n", NULL },
};

/* Pieces of the reply, so random inputs keep reaching the field decoders */
static const char *const pool[] = {
    "System mode:", " LTE", " NR5G", " ENDC", " GSM", " WCDMA",
    "Cell ID:", "NR5G Cell ID:", "MCC-MNC:", "NR5G MCC-MNC:",
    "TAC:", "NR5G TAC:", "LTE band:", " B66", " n41", "LTE bw:",
    "LTE dl bw:", "NR5G dl bw:", " MHz", "LTE Rx chan:", "NR5G Rx chan:",
    "PCC Rx0 RSRP:", "RSRP (dBm):", "RSRQ (dB):", "SINR (dB):",
    "NR5G RSRP (dBm):", "NR5G RSRQ (dB):", "NR5G SINR (dB):",
    "!NRPCI:", "!LTEINFO:", "Serving:", " 001-001", " 001", " 01",
    " 1a2b", " (6699)", " 01a2b302", " (27439874)", " -98", " 8.4",
    " 1e300", " nan", " -inf", " 99999999999999999999", " -",
    "\r\n", "\t", " ", "(", ")", "-", ".",
};

static void run_one(const char *response, const char *follow) {
    size_t rl = strlen(response);
    size_t fl = follow ? strlen(follow) + 1 : 0;
    uint8_t *in = malloc(rl + fl + 1);

    if (in == NULL)
        return;
    memcpy(in, response, rl);
    if (follow) {
        in[rl] = '\0';
        memcpy(in + rl + 1, follow, fl - 1);
    }
    LLVMFuzzerTestOneInput(in, rl + fl);
    free(in);
}

int main(int argc, char **argv) {
    const size_t nseeds = sizeof(seeds) / sizeof(seeds[0]);
    const size_t npool = sizeof(pool) / sizeof(pool[0]);
    unsigned long runs = argc > 1 ? strtoul(argv[1], NULL, 10) : 200000;
    static uint8_t buf[8192];

    for (size_t i = 0; i < nseeds; i++)
        run_one(seeds[i].response, seeds[i].follow);

    srand(42);
    for (unsigned long r = 0; r < runs; r++) {
        size_t len = 0;

        if (r % 2 == 0) {
            /* A seed with a few bytes changed and maybe cut short */
            const struct gstatus_seed *s = &seeds[(size_t) rand() % nseeds];
            size_t rl = strlen(s->response);

            memcpy(buf, s->response, rl);
            len = rl;
            if (s->follow) {
                size_t fl = strlen(s->follow);
                buf[len++] = '\0';
                memcpy(buf + len, s->follow, fl);
                len += fl;
            }
            for (int k = rand() % 4; k >= 0; k--)
                buf[(size_t) rand() % len] = (uint8_t) rand();
            if (rand() % 4 == 0)
                len = (size_t) rand() % (len + 1);
        } else {
            /* Pieces strung together, the odd random byte, maybe a NUL split */
            size_t pieces = 1 + (size_t) rand() % 48;

            for (size_t p = 0; p < pieces; p++) {
                if (rand() % 16 == 0) {
                    if (len < sizeof(buf))
                        buf[len++] = rand() % 8 == 0 ? '\0' : (uint8_t) rand();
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

    printf("test_cellat_gstatus_fuzz: %zu seeds, %lu inputs\n", nseeds, runs);
    return 0;
}
#endif
