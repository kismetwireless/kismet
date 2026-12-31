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

    Selftest for the AT+QSCAN=3,1 decode core.

    parse_qscan maps <bandwidth>, a resource-block count, to MHz: on an LTE
    row by itself, on an NR5G row together with the subcarrier spacing. This
    harness includes cellat_qscan.inc -- the exact text the shipping binary
    compiles -- and drives it over QSCAN responses, so the choice of
    table and the field indexes are pinned.

    Every +QSCAN line below marked "corpus" keeps the SHAPE of an AT+QSCAN=3,1
    transcript captured on an RM520N-GL (RM520NGLAAR03A04M4G), with synthetic
    identifiers. Do not "tidy" them: the "-" placeholders, the extra NR5G
    trailing fields, and the two-PLMN rows are the parser's actual input.

    The free oracle for the choice of table: 100 is an RB count on an LTE row
    (-> 20 MHz) and not one on an NR5G row, whatever its spacing, so two rows
    that differ only in the RAT must disagree on the "bandwidth" key.
*/

#ifdef CELL_SELFTEST

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cellat_selftest_json.h"
#include <sys/time.h>

/* cellat_qeng.inc / cellat_qscan.inc expect the includer to have defined this,
 * exactly as capture_cell_at.c does. Keep in sync with capture_cell_at.c. */
#define JSON_BUF_MAX 4096

/* Local to the harness -- the shipping binary sizes this as MAX_OBS_PER_RESP.
 * Any value larger than the biggest response below is fine. */
#define MAX_OBS 64

/* qscan reuses the qeng decode core (split_fields, parse_int, parse_hex,
 * plmn_field, normalize_rat, lte_bw_rb_to_mhz, build_cell_json), so it must be
 * pulled in first -- the same order capture_cell_at.c uses. */
#include "cellat_qeng.inc"
#include "cellat_qscan.inc"

static int g_fails = 0;

static void check(int cond, const char *what) {
    if (cond) {
        printf("  OK    %s\n", what);
    } else {
        printf("  FAIL  %s\n", what);
        g_fails++;
    }
}

/* Return the first emitted observation JSON that contains `needle`, or NULL. */
static const char *obs_with(char json[][JSON_BUF_MAX], int n, const char *needle) {
    for (int i = 0; i < n; i++)
        if (json_has(json[i], needle))
            return json[i];
    return NULL;
}

/* --- The SHAPE of a recorded AT+QSCAN=3,1 slice (RM520N-GL R03A04). The
 * identifiers are synthetic: PLMN 001/001 and 001/002, PCI 1-9, band-first
 * channel numbers (499200 n41, 620000 n77, 173800 n5, 66436 B66, 600 B2,
 * 5010 B12, 5180 B13), placeholder TAC and cell IDs. --- */
static const char *QSCAN_CORPUS =
    "AT+QSCAN=3,1\n"
    "+QSCAN: \"NR5G\",001,001,499200,1,-95,-11,16,1,1A2B97138,1A2B00,245,41,34,14,1\n"
    "+QSCAN: \"NR5G\",001,002,620000,2,-111,-16,-1,1,0BBB9002A,BBB00,273,77,28,6,1\n"
    "+QSCAN: \"NR5G\",001,002,173800,3,-102,-18,26,0,0BBB7C028,BBB00,52,5,20,2,-\n"
    "+QSCAN: \"LTE\",001,001,66436,8,-106,-17,18,17,1A2D601,1A2B,100,4\n"
    "+QSCAN: \"LTE\",001,001,600,9,-104,-16,21,18,1A2E70C,1A2B,50,2\n"
    "+QSCAN: \"LTE\",001,001,5010,4,-88,-8,36,23,1A2E816,1A2B,25,12\n"
    "+QSCAN: \"LTE\",001,002,5180,1,-99,-22,29,107,BBB202,BBB,50,13\n"
    "\nOK\n";

/* The free oracle: same field[11]=100, LTE vs NR5G, differ only in RAT. */
static const char *QSCAN_GATE =
    "+QSCAN: \"LTE\",001,001,66436,8,-106,-17,18,17,1A2D601,1A2B,100,4\n"   /* corpus */
    "+QSCAN: \"NR5G\",001,001,499200,1,-95,-11,16,1,000ABCDE1,001234,100,41\n"; /* field[11] forced to an LTE RB */

int main(void) {
    char json[MAX_OBS][JSON_BUF_MAX];

    /* The matcher every value check below relies on, with a positive and a
     * negative control for each rule it adds to strstr(). */
    printf("== json_has: the fragment matcher itself ==\n");
    check(json_has("{\"band\":4,\"x\":1}", "\"band\":4"),    "band 4 followed by ',' matches");
    check(json_has("{\"band\":4}", "\"band\":4"),             "band 4 followed by '}' matches");
    check(!json_has("{\"band\":41}", "\"band\":4"),           "band 41 is not band 4");
    check(!json_has("{\"rsrp\":-98}", "\"rsrp\":-9"),         "rsrp -98 is not rsrp -9");
    check(!json_has("{\"lat\":1.5}", "\"lat\":1"),            "1.5 is not 1");
    check(json_has("{\"band\":41,\"b\":{\"band\":4}}", "\"band\":4"),
          "a later exact occurrence still matches after a longer one");
    check(json_has("{\"rat\":\"LTE5\"}", "\"rat\":\"LTE"),  "a non-numeric fragment stays a substring match");
    check(!json_has(NULL, "\"band\":4"),                           "NULL json never matches");

    printf("== parse_qscan: verbatim corpus response ==\n");
    int n = parse_qscan(QSCAN_CORPUS, json, MAX_OBS);
    check(n == 7, "seven +QSCAN rows decode to seven observations");

    const char *lte4 = obs_with(json, n, "\"earfcn\":66436");
    check(lte4 != NULL, "LTE B4 EARFCN 66436 row is present");
    if (lte4) {
        check(strstr(lte4, "\"rat\":\"LTE\"") != NULL, "  66436 rat=LTE");
        check(json_has(lte4, "\"pci\":8"),     "  66436 pci=8");
        check(json_has(lte4, "\"band\":4"),       "  66436 band=4");
        check(json_has(lte4, "\"bandwidth\":20"), "  66436 RB 100 -> bandwidth=20 MHz");
        check(json_has(lte4, "\"rsrp\":-106"),    "  66436 rsrp=-106");
    }

    const char *lte900 = obs_with(json, n, "\"earfcn\":600");
    check(lte900 && json_has(lte900, "\"bandwidth\":10"), "LTE 600 RB 50 -> bandwidth=10 MHz");
    check(lte900 && json_has(lte900, "\"band\":2"),        "LTE 600 band=2");

    const char *lte5035 = obs_with(json, n, "\"earfcn\":5010");
    check(lte5035 && json_has(lte5035, "\"bandwidth\":5"), "LTE 5010 RB 25 -> bandwidth=5 MHz");
    check(lte5035 && json_has(lte5035, "\"band\":12"),      "LTE 5010 band=12");

    const char *nr41 = obs_with(json, n, "\"earfcn\":499200");
    check(nr41 != NULL, "NR5G n41 ARFCN 499200 row is present");
    if (nr41) {
        check(strstr(nr41, "\"rat\":\"NR\"") != NULL,   "  499200 rat=NR (normalize_rat folds NR5G -> NR)");
        check(json_has(nr41, "\"band\":41"),       "  499200 band=41 (field[12], not field[11])");
        check(json_has(nr41, "\"bandwidth\":90"),   "  499200 245 RB at 30 kHz -> bandwidth=90 MHz");
    }

    const char *nr77 = obs_with(json, n, "\"earfcn\":620000");
    check(nr77 && json_has(nr77, "\"band\":77"),       "NR5G 620000 band=77");
    check(nr77 && json_has(nr77, "\"bandwidth\":100"), "NR5G 620000 273 RB at 30 kHz -> bandwidth=100 MHz");

    const char *nr5 = obs_with(json, n, "\"earfcn\":173800");
    check(nr5 && json_has(nr5, "\"bandwidth\":10"),  "NR5G 173800 52 RB at 15 kHz -> bandwidth=10 MHz");

    /* Every pair of TS 38.101-1 Table 5.3.2-1, written out again here. */
    printf("== nr_bw_rb_to_mhz: 15 and 30 kHz ==\n");
    {
        static const struct { long scs, rb, mhz; } ok[] = {
            {0, 25, 5}, {0, 52, 10}, {0, 79, 15}, {0, 106, 20}, {0, 133, 25},
            {0, 160, 30}, {0, 188, 35}, {0, 216, 40}, {0, 242, 45}, {0, 270, 50},
            {1, 11, 5}, {1, 24, 10}, {1, 38, 15}, {1, 51, 20}, {1, 65, 25},
            {1, 78, 30}, {1, 92, 35}, {1, 106, 40}, {1, 119, 45}, {1, 133, 50},
            {1, 162, 60}, {1, 189, 70}, {1, 217, 80}, {1, 245, 90}, {1, 273, 100},
        };
        for (size_t i = 0; i < sizeof(ok) / sizeof(ok[0]); i++) {
            long mhz = -1;
            char what[64];
            snprintf(what, sizeof(what), "scs %ld, %ld RB -> %ld MHz", ok[i].scs, ok[i].rb, ok[i].mhz);
            check(nr_bw_rb_to_mhz(ok[i].scs, ok[i].rb, &mhz) == 1 && mhz == ok[i].mhz, what);
        }
        long mhz = -1;
        check(!nr_bw_rb_to_mhz(0, 273, &mhz) && mhz == -1, "273 RB does not exist at 15 kHz");
        check(!nr_bw_rb_to_mhz(1, 52, &mhz), "52 RB does not exist at 30 kHz");
        check(!nr_bw_rb_to_mhz(1, 0, &mhz) && !nr_bw_rb_to_mhz(0, 0, &mhz), "0 RB is no bandwidth");
        check(!nr_bw_rb_to_mhz(2, 106, &mhz) && !nr_bw_rb_to_mhz(-1, 106, &mhz),
              "a spacing with no table gives no bandwidth");
    }

    printf("== parse_qscan: LTE and NR use different tables (free oracle) ==\n");
    int g = parse_qscan(QSCAN_GATE, json, MAX_OBS);
    check(g == 2, "gate response decodes to two observations");
    const char *g_lte = obs_with(json, g, "\"rat\":\"LTE\"");
    const char *g_nr  = obs_with(json, g, "\"rat\":\"NR\"");
    check(g_lte && json_has(g_lte, "\"bandwidth\":20"),
          "field[11]=100 on an LTE row -> bandwidth=20");
    check(g_nr && strstr(g_nr, "\"bandwidth\"") == NULL,
          "field[11]=100 on an NR5G row -> no bandwidth");
    check(g_nr && json_has(g_nr, "\"band\":41"),
          "NR5G row still reads band=41 from field[12]");

    /* The capability is PROBED with the test form, not asserted from a
     * firmware prefix. The two supported answers are verbatim from real
     * modems: the RM500Q-AE R11A03 -- the prefix-matched part, which is
     * known to full-scan, so it is the positive control -- and the RM520N-GL
     * R01A08, which the prefix list left out. The EG25-G answers ERROR. */
    printf("== qscan_probe_supported: AT+QSCAN=? verdict ==\n");
    check(qscan_probe_supported(28, "AT+QSCAN=?\r\r\n+QSCAN: (1-3)\r\n\r\nOK\r\n") == 1,
          "RM500Q-AE R11A03 '+QSCAN: (1-3)' / OK -> supported (positive control)");
    check(qscan_probe_supported(24, "\r\n+QSCAN: (1-3)\r\n\r\nOK\r\n") == 1,
          "RM520N-GL R01A08 '+QSCAN: (1-3)' / OK -> supported (the prefix list missed it)");
    check(qscan_probe_supported(9, "\r\nERROR\r\n") == 0,
          "EG25-G ERROR -> unsupported");
    check(qscan_probe_supported(20, "\r\n+CME ERROR: 58\r\n") == 0,
          "+CME ERROR -> unsupported");
    check(qscan_probe_supported(17, "\r\n+QSCAN: (1-3)\r\n") == 0,
          "a +QSCAN: row with no final OK (read cut short) -> unsupported");
    check(qscan_probe_supported(6, "\r\nOK\r\n") == 0,
          "a bare OK with no +QSCAN: row -> unsupported (nothing says the verb exists)");
    check(qscan_probe_supported(0, "\r\n+QSCAN: (1-3)\r\n\r\nOK\r\n") == 0,
          "n == 0 (timeout) -> unsupported even if the buffer holds a stale answer");
    check(qscan_probe_supported(-1, "\r\n+QSCAN: (1-3)\r\n\r\nOK\r\n") == 0,
          "n < 0 (I/O error) -> unsupported");
    check(qscan_probe_supported(5, NULL) == 0, "NULL response -> unsupported");

    printf("== parse_qscan: pci LTE 0..503, NR 0..1007 ==\n");
    {
        static const char *QSCAN_PCI =
            "+QSCAN: \"LTE\",001,01,66436,504,-106,-17,18,17,ABCDE1,1,100,4\n"
            "+QSCAN: \"LTE\",001,01,66436,503,-106,-17,18,17,ABCDE2,1,100,4\n"
            "+QSCAN: \"NR5G\",001,01,499200,1008,-95,-11,16,1,ABCDE1,1,245,41\n"
            "+QSCAN: \"NR5G\",001,01,499200,1007,-95,-11,16,1,ABCDE2,1,245,41\n"
            "OK\n";
        int p = parse_qscan(QSCAN_PCI, json, MAX_OBS);
        check(p == 4, "four rows decode, out-of-range pci or not");
        if (p == 4) {
            check(!strstr(json[0], "\"pci\"") && json_has(json[0], "\"cell_id\":11259361"),
                  "LTE pci 504: no pci, rest kept");
            check(json_has(json[1], "\"pci\":503"), "LTE pci 503 kept");
            check(!strstr(json[2], "\"pci\"") && json_has(json[2], "\"cell_id\":11259361"),
                  "NR pci 1008: no pci, rest kept");
            check(json_has(json[3], "\"pci\":1007"), "NR pci 1007 kept");
        }
    }

    printf("\n%s: %d check(s) failed\n", g_fails ? "FAIL" : "PASS", g_fails);
    return g_fails ? 1 : 0;
}

#endif /* CELL_SELFTEST */
