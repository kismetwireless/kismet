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
    libFuzzer harness for the generic 3GPP decode cores and poll
    (cellat_std3gpp.inc, the text capture_cell_at.c compiles).

    Input: up to STDAT_GENERIC_N replies separated by NULs, in
    STDAT_GENERIC_READ order.  Each one goes through every single-command
    parser and the setting reader, all of them through parse_generic_serving,
    and the same pieces are then served, in turn, as the replies to a
    stdat_generic_poll.  Checked on every input: counts in range, nothing
    written past max_obs, every observation empty or one flat JSON object of
    printable ASCII that a strict parse accepts, and settings only ever
    recorded with a prior value in range.

    Built only on request, never by `make all`:

      make -C capture_cell_at test_cellat_std3gpp_fuzz CC=clang \
          FUZZ_CFLAGS="-DKIS_UNIT_FUZZ -fsanitize=fuzzer,address,undefined"
      capture_cell_at/test_cellat_std3gpp_fuzz -max_len=4096 -max_total_time=60

    or tools/unit.sh <tree> capture_cell_at/test_cellat_std3gpp_fuzz.c
    --flavor fuzz.  Built without KIS_UNIT_FUZZ it runs the seed inputs and
    then seeded random inputs (argv[1] of them, default 200000).

    Every identifier in the seeds is synthetic (PLMN 001/01, TAC 1, cell
    11259361).
*/

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>

#define JSON_BUF_MAX 4096

#include "cellat_qeng.inc"
#include "cellat_std3gpp.inc"

#define SENTINEL 0x5a

static void fail(const char *what) {
    fprintf(stderr, "test_cellat_std3gpp_fuzz: %s\n", what);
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

static char obs[2][JSON_BUF_MAX];

/* One parse into obs[0] with max_obs 1; obs[1] must stay untouched */
static void check_one(int n) {
    if (n < 0 || n > 1)
        fail("observation count out of range");
    if (n == 1)
        check_obs(obs[0]);
    for (size_t i = 0; i < JSON_BUF_MAX; i++)
        if ((unsigned char) obs[1][i] != SENTINEL)
            fail("wrote past max_obs");
}

/* The replies a fuzzed modem serves, in turn, to stdat_generic_poll */
typedef struct {
    const char *const *pieces;
    int count;
    int next;
} fuzz_modem_t;

static int fuzz_at(void *ctx, const char *cmd, char *resp, size_t sz, int timeout_ms) {
    fuzz_modem_t *m = (fuzz_modem_t *) ctx;
    (void) cmd;
    (void) timeout_ms;
    if (m->count == 0 || sz == 0)
        return 0;
    const char *p = m->pieces[m->next++ % m->count];
    size_t pl = strlen(p);
    if (pl >= sz)
        pl = sz - 1;
    memcpy(resp, p, pl);
    resp[pl] = '\0';
    return (int) pl;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static char replies[STDAT_GENERIC_N][STDAT_GENERIC_REPLY_MAX];
    const char *reads[STDAT_GENERIC_N];
    char *buf;
    int n;

    if ((buf = malloc(size + 1)) == NULL)
        return 0;
    memcpy(buf, data, size);
    buf[size] = '\0';

    int count = 0;
    for (size_t off = 0; count < STDAT_GENERIC_N; count++) {
        reads[count] = buf + off;
        off += strlen(buf + off) + 1;
        if (off > size) {
            count++;
            break;
        }
    }
    for (int i = count; i < STDAT_GENERIC_N; i++)
        reads[i] = "";

    for (int i = 0; i < count; i++) {
        memset(obs, SENTINEL, sizeof(obs));
        check_one(parse_csq(reads[i], obs, 1));
        memset(obs, SENTINEL, sizeof(obs));
        check_one(parse_cesq(reads[i], obs, 1));
        memset(obs, SENTINEL, sizeof(obs));
        check_one(parse_cops_query(reads[i], obs, 1));
        for (int r = 0; r < STDAT_GENERIC_REG_N; r++) {
            memset(obs, SENTINEL, sizeof(obs));
            check_one(parse_reg(reads[i], STDAT_GENERIC_REG[r].prefix,
                                STDAT_GENERIC_REG[r].rat_hint, obs, 1));
        }
        for (int v = 0; v < STDAT_GENERIC_N; v++) {
            long cur = stdat_setting_current(v, reads[i]);
            if (cur < -1 || cur > 5)
                fail("setting out of range");
        }
    }

    memset(obs, SENTINEL, sizeof(obs));
    check_one(parse_generic_serving(reads, obs, 1));
    if (parse_generic_serving(reads, obs, 0) != 0)
        fail("max_obs 0 gave an observation");

    /* The same pieces as a modem's replies, over a few polls and a restore */
    stdat_generic_t g;
    stdat_poll_events_t ev;
    fuzz_modem_t m = { reads, count, 0 };
    stdat_generic_reset(&g);
    for (int poll = 0; poll < 3; poll++) {
        memset(obs, SENTINEL, sizeof(obs));
        int c = stdat_generic_poll(&g, fuzz_at, &m, replies, obs, 1, &n, &ev);
        check_one(c);
        if (n < -1 || n > 1)
            fail("poll result out of range");
        if ((ev.changed | ev.refused) & ~((1u << STDAT_GENERIC_N) - 1))
            fail("event for a verb that does not exist");
    }
    for (int i = 0; i < STDAT_GENERIC_N; i++)
        if ((g.set_changed & (1u << i)) && (!stdat_setting_verb(i) || g.prior[i] > 5))
            fail("setting recorded out of range");
    stdat_generic_restore_ex(&g, fuzz_at, &m, 0);
    if (g.set_changed != 0)
        fail("restore left a change behind");

    free(buf);
    return 0;
}

#ifndef KIS_UNIT_FUZZ
/* Each seed: replies in STDAT_GENERIC_READ order, NUL separated */
static const char seed_camped[] =
    "ERROR\0"
    "+CEREG: 1,\"0002\",\"00ABCDE2\",7\r\n+CEREG: 2,1,\"0001\",\"00ABCDE1\",7\r\n\r\nOK\0"
    "+CGREG: 2,0\r\n\r\nOK\0"
    "+CREG: 0,1\r\n\r\nOK\0"
    "+COPS: 0,2,\"00101\",7\r\n\r\nOK\0"
    "+CESQ: 99,99,255,255,30,60\r\n\r\nOK\0"
    "+CSQ: 20,99\r\n\r\nOK";
static const char seed_settings[] =
    "+C5GREG: 0,1\r\n\r\nOK\0"
    "+CEREG: 0,1\r\n\r\nOK\0"
    "\r\nOK\r\n\0"
    "+CREG: 1,5\r\n\r\nOK\0"
    "+COPS: 0,0,\"Op, A\",7\r\n\r\nOK\0"
    "\r\n+CME ERROR: 14\r\n\0"
    "+CSQ: 99,99\r\n\r\nOK";
static const char seed_nr[] =
    "+C5GREG: 2,1,\"FFFFFF\",\"FFFFFFFFF\",11,1,\"01\"\r\n\r\nOK\0"
    "+CEREG: 2,2\r\n\r\nOK\0"
    "+CGREG: 3,5,\"FFFF\",\"FFFFFFF\",6\r\n\r\nOK\0"
    "+CREG: 2,1,\"-1\",\"10000\"\r\n\r\nOK\0"
    "+COPS: 0,2,\"0010123\",12\r\n\r\nOK\0"
    "+CESQ: 63,7,96,49,34,97\r\n\r\nOK\0"
    "+CSQ: 31,7\r\n\r\nOK";

static const struct {
    const char *data;
    size_t len;
} seeds[] = {
    { seed_camped, sizeof(seed_camped) - 1 },
    { seed_settings, sizeof(seed_settings) - 1 },
    { seed_nr, sizeof(seed_nr) - 1 },
};

/* Pieces of the replies, so random inputs keep reaching the field decoders */
static const char *const pool[] = {
    "+C5GREG:", "+CEREG:", "+CGREG:", "+CREG:", "+COPS:", "+CESQ:", "+CSQ:",
    " 0", " 1", " 2", " 5", "0", "1", "2", "3", "5", "7", "11", "99", "255",
    ",", ",\"", "\",\"", "\"", "0001", "00ABCDE1", "FFFFFF", "1000000000",
    "FFFFFFFFFFFFFFFFFFFF", "00101", "001001", "Operator A", "(", ")",
    "\r\n", "OK", "ERROR", "+CME ERROR: 4", "+CME ERROR: 14", "-", " ",
};

int main(int argc, char **argv) {
    const size_t nseeds = sizeof(seeds) / sizeof(seeds[0]);
    const size_t npool = sizeof(pool) / sizeof(pool[0]);
    unsigned long runs = argc > 1 ? strtoul(argv[1], NULL, 10) : 200000;
    static uint8_t buf[4096];

    for (size_t i = 0; i < nseeds; i++)
        LLVMFuzzerTestOneInput((const uint8_t *) seeds[i].data, seeds[i].len);

    srand(42);
    for (unsigned long r = 0; r < runs; r++) {
        size_t len = 0;

        if (r % 2 == 0) {
            /* A seed with a few bytes changed and maybe cut short */
            size_t si = (size_t) rand() % nseeds;
            len = seeds[si].len;
            memcpy(buf, seeds[si].data, len);
            for (int k = rand() % 4; k >= 0; k--)
                buf[(size_t) rand() % len] = (uint8_t) rand();
            if (rand() % 4 == 0)
                len = (size_t) rand() % (len + 1);
        } else {
            /* Pieces strung together, the odd random byte or NUL split */
            size_t pieces = 1 + (size_t) rand() % 64;

            for (size_t p = 0; p < pieces; p++) {
                if (rand() % 12 == 0) {
                    if (len < sizeof(buf))
                        buf[len++] = rand() % 3 == 0 ? (uint8_t) rand() : '\0';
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

    printf("test_cellat_std3gpp_fuzz: %zu seeds, %lu inputs\n", nseeds, runs);
    return 0;
}
#endif
