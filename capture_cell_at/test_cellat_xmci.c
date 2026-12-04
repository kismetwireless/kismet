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

    Selftest for the Intel XMM AT+XMCI=1 decode core.

    The reply LAYOUT below is the one a Fibocom L850-GL (XMM7360, FW
    18500.5001.00.02.24.09) returns: a "+XMCI: " prefix on every row, quoted
    "0x" hex identity fields, the unknown sentinels on neighbour rows, and the
    3GPP signal indices. Every IDENTITY value is synthetic (test PLMN 001/01,
    TAC 0x1234, cell ID 0xABCDE1, EARFCN 100 with its uplink 18100, PCI 1-9),
    so no fixture names a real cell.
*/

#ifdef CELL_SELFTEST

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cellat_selftest_json.h"
#include <sys/time.h>

#define JSON_BUF_MAX 4096
#define MAX_OBS 8

#include "cellat_qeng.inc"
#include "cellat_gtccinfo.inc"
#include "cellat_xmci.inc"

static int g_fails = 0;

static void check(int cond, const char *what) {
    if (cond) {
        printf("  OK    %s\n", what);
    } else {
        printf("  FAIL  %s\n", what);
        g_fails++;
    }
}

static void check_has(const char *json, const char *frag, const char *what) {
    if (json_has(json, frag)) {
        printf("  OK    %s\n", what);
    } else {
        printf("  FAIL  %s (expected %s)\n     in: %s\n", what, frag, json);
        g_fails++;
    }
}

static void check_lacks(const char *json, const char *frag, const char *what) {
    if (!strstr(json, frag)) {
        printf("  OK    %s\n", what);
    } else {
        printf("  FAIL  %s (unexpected %s)\n     in: %s\n", what, frag, json);
        g_fails++;
    }
}

/* Serving cell then one neighbour: RSRP idx 50 / RSRQ idx 21 / RSSNR 26 on
 * the serving row; the neighbour carries the unknown sentinels for its PLMN,
 * TAC, CI and RSSNR, as the live unit's neighbour rows do. */
static const char *XMCI_SERVING_NEIGHBOUR =
    "+XMCI: 4,001,01,\"0x1234\",\"0x00ABCDE1\",\"0x0001\",\"0x00000064\","
    "\"0x000046B4\",\"0xFFFFFFFF\",50,21,26,\"0x00000003\",\"0x00000000\"\r\n"
    "+XMCI: 5,000,000,\"0xFFFE\",\"0xFFFFFFFF\",\"0x0002\",\"0x00000064\","
    "\"0xFFFFFFFF\",\"0xFFFFFFFF\",40,15,255,\"0x7FFFFFFF\",\"0x00000000\"\r\n"
    "OK\r\n";

/* No measured cell: OK alone. */
static const char *XMCI_EMPTY = "OK\r\n";

/* A refusal. */
static const char *XMCI_ERROR = "+CME ERROR: operation not supported\r\n";

/* The echoed command line and a three-digit MNC. */
static const char *XMCI_ECHO_MNC3 =
    "AT+XMCI=1\r\n"
    "+XMCI: 4,001,001,\"0x1234\",\"0x00ABCDE1\",\"0x0003\",\"0x00000064\","
    "\"0x000046B4\",\"0xFFFFFFFF\",50,21,26,\"0x00000003\",\"0x00000000\"\r\n"
    "OK\r\n";

/* A firmware that dropped the MNC's leading zero. */
static const char *XMCI_MNC1 =
    "+XMCI: 4,001,1,\"0x1234\",\"0x00ABCDE1\",\"0x0004\",\"0x00000064\","
    "\"0x000046B4\",\"0xFFFFFFFF\",50,21,26,\"0x00000003\",\"0x00000000\"\r\n"
    "OK\r\n";

/* Every signal unknown (255). */
static const char *XMCI_UNKNOWN_SIGNAL =
    "+XMCI: 4,001,01,\"0x1234\",\"0x00ABCDE1\",\"0x0005\",\"0x00000064\","
    "\"0x000046B4\",\"0xFFFFFFFF\",255,255,255,\"0x7FFFFFFF\",\"0x00000000\"\r\n"
    "OK\r\n";

/* Out-of-range identities: a 29-bit cell ID on a row PCI + EARFCN still
 * place, then PCI 504 and EARFCN past 262143 on a row the cell ID places. */
static const char *XMCI_OUT_OF_RANGE =
    "+XMCI: 4,001,01,\"0x1234\",\"0x1FFFFFFF\",\"0x0001\",\"0x00000064\","
    "\"0x000046B4\",\"0xFFFFFFFF\",50,21,26,\"0x00000003\",\"0x00000000\"\r\n"
    "+XMCI: 4,001,01,\"0x1234\",\"0x00ABCDE1\",\"0x01F8\",\"0x00040000\","
    "\"0x000046B4\",\"0xFFFFFFFF\",50,21,26,\"0x00000003\",\"0x00000000\"\r\n"
    "OK\r\n";

/* Every identity out of range: nothing left to place the cell on. */
static const char *XMCI_ALL_OUT_OF_RANGE =
    "+XMCI: 4,001,01,\"0x1234\",\"0x1FFFFFFF\",\"0x01F8\",\"0x00040000\","
    "\"0x000046B4\",\"0xFFFFFFFF\",50,21,26,\"0x00000003\",\"0x00000000\"\r\n"
    "OK\r\n";

/* LTE rows with every field empty: no identity at all. */
static const char *XMCI_EMPTY_FIELDS =
    "+XMCI: 5,,,,,,,,,,,,,\r\n"
    "+XMCI: 4,,,,,,,,,,,,,\r\n"
    "OK\r\n";

/* A cell ID with no PLMN, and a PCI with no EARFCN: neither places a cell. */
static const char *XMCI_PARTIAL_IDENTITY =
    "+XMCI: 4,000,000,\"0x1234\",\"0x00ABCDE1\",\"0xFFFF\",\"0xFFFFFFFF\","
    "\"0xFFFFFFFF\",\"0xFFFFFFFF\",50,21,26,\"0x00000003\",\"0x00000000\"\r\n"
    "+XMCI: 5,000,000,\"0xFFFE\",\"0xFFFFFFFF\",\"0x0002\",\"0xFFFFFFFF\","
    "\"0xFFFFFFFF\",\"0xFFFFFFFF\",40,15,255,\"0x7FFFFFFF\",\"0x00000000\"\r\n"
    "OK\r\n";

/* GSM (TYPE 0, 11 fields) and UMTS (TYPE 2, 12 fields) rows, then an LTE
 * neighbour. Only the LTE row is decoded. */
static const char *XMCI_OTHER_RATS =
    "+XMCI: 0,001,01,\"0x1234\",\"0x00ABCDE1\",7,40,0,\"0x0064\",0,\"0x00000000\"\r\n"
    "+XMCI: 2,001,01,\"0x1234\",\"0x00ABCDE1\",\"0x0006\",\"0x00002A30\","
    "\"0x00002620\",\"-1\",32,43,31\r\n"
    "+XMCI: 5,000,000,\"0xFFFE\",\"0xFFFFFFFF\",\"0x0007\",\"0x00000064\","
    "\"0xFFFFFFFF\",\"0xFFFFFFFF\",40,15,255,\"0x7FFFFFFF\",\"0x00000000\"\r\n"
    "OK\r\n";

/* DL EARFCN 0xFFFF is the unknown marker, not channel 65535: the serving row
 * keeps its global identity, the neighbour is left with no channel. */
static const char *XMCI_EARFCN_UNKNOWN =
    "+XMCI: 4,001,01,\"0x1234\",\"0x00ABCDE1\",\"0x0002\",\"0x0000FFFF\","
    "\"0xFFFFFFFF\",\"0xFFFFFFFF\",50,21,26,\"0x00000003\",\"0x00000000\"\r\n"
    "+XMCI: 5,000,000,\"0xFFFE\",\"0xFFFFFFFF\",\"0x0002\",\"0x0000FFFF\","
    "\"0xFFFFFFFF\",\"0xFFFFFFFF\",40,15,255,\"0x7FFFFFFF\",\"0x00000000\"\r\n"
    "OK\r\n";

int main(void) {
    char obs[MAX_OBS][JSON_BUF_MAX];
    int n;

    printf("[1] serving row decodes every bound field\n");
    n = parse_xmci(XMCI_SERVING_NEIGHBOUR, obs, MAX_OBS);
    check(n == 2, "two observations");
    if (n == 2) {
        check_has(obs[0], "\"rat\":\"LTE\"", "type 4 -> LTE");
        check_has(obs[0], "\"mcc\":\"001\"", "mcc zero-padded string");
        check_has(obs[0], "\"mnc\":\"01\"", "two-digit mnc keeps its width");
        check_has(obs[0], "\"tac\":4660", "tac is hex 0x1234");
        check_has(obs[0], "\"cell_id\":11259361", "cell id 0x00ABCDE1");
        check_has(obs[0], "\"pci\":1", "pci is hex 0x0001");
        check_has(obs[0], "\"earfcn\":100", "downlink earfcn, not the uplink");
        check_lacks(obs[0], "\"earfcn\":18100", "uplink earfcn not emitted");
        check_has(obs[0], "\"rsrp\":-91", "rsrp index 50 -> -91 dBm");
        check_has(obs[0], "\"rsrq\":-9", "rsrq index 21 -> -9 dB (half truncated)");
        check_has(obs[0], "\"snr\":13", "rssnr 26 -> 13 dB (0.5 dB steps)");
        check_has(obs[0], "\"observation_type\":\"serving\"", "serving observation_type");
        check_lacks(obs[0], "\"band\"", "no band: the verb does not report one");
    }

    printf("\n[2] neighbour row: radio fields only, no sentinel emitted\n");
    if (n == 2) {
        check_has(obs[1], "\"observation_type\":\"observation\"", "neighbour observation_type");
        check_has(obs[1], "\"pci\":2", "neighbour pci");
        check_has(obs[1], "\"earfcn\":100", "neighbour earfcn");
        check_has(obs[1], "\"rsrp\":-101", "neighbour rsrp index 40 -> -101");
        check_has(obs[1], "\"rsrq\":-12", "neighbour rsrq index 15 -> -12");
        check_lacks(obs[1], "\"mcc\"", "mcc 000 is unknown, not emitted");
        check_lacks(obs[1], "\"mnc\"", "mnc 000 is unknown, not emitted");
        check_lacks(obs[1], "\"tac\"", "tac 0xFFFE is unknown, not emitted");
        check_lacks(obs[1], "\"cell_id\"", "ci 0xFFFFFFFF is unknown, not emitted");
        check_lacks(obs[1], "\"snr\"", "rssnr 255 is unknown, not emitted");
    }

    printf("\n[3] no rows and refusals yield nothing\n");
    check(parse_xmci(XMCI_EMPTY, obs, MAX_OBS) == 0, "OK alone -> zero observations");
    check(parse_xmci(XMCI_ERROR, obs, MAX_OBS) == 0, "+CME ERROR -> zero observations");
    check(parse_xmci("", obs, MAX_OBS) == 0, "empty reply -> zero observations");

    printf("\n[4] echo line skipped; three-digit mnc kept\n");
    n = parse_xmci(XMCI_ECHO_MNC3, obs, MAX_OBS);
    check(n == 1, "one observation");
    if (n == 1) {
        check_has(obs[0], "\"mnc\":\"001\"", "three-digit mnc string");
        check_has(obs[0], "\"pci\":3", "fields aligned after the echo");
    }

    printf("\n[5] a one-digit mnc has lost its width: integer, never a guessed string\n");
    n = parse_xmci(XMCI_MNC1, obs, MAX_OBS);
    check(n == 1, "one observation");
    if (n == 1) {
        check_has(obs[0], "\"mnc\":1", "mnc as integer 1");
        check_lacks(obs[0], "\"mnc\":\"", "no mnc string invented");
    }

    printf("\n[6] unknown signals are left out, identity kept\n");
    n = parse_xmci(XMCI_UNKNOWN_SIGNAL, obs, MAX_OBS);
    check(n == 1, "one observation");
    if (n == 1) {
        check_lacks(obs[0], "\"rsrp\"", "rsrp 255 not emitted");
        check_lacks(obs[0], "\"rsrq\"", "rsrq 255 not emitted");
        check_lacks(obs[0], "\"snr\"", "rssnr 255 not emitted");
        check_has(obs[0], "\"pci\":5", "pci still decoded");
    }

    printf("\n[7] out-of-range identities are dropped, a row still placed is kept\n");
    n = parse_xmci(XMCI_OUT_OF_RANGE, obs, MAX_OBS);
    check(n == 2, "two observations");
    if (n == 2) {
        check_lacks(obs[0], "\"cell_id\"", "29-bit cell id rejected");
        check_has(obs[0], "\"pci\":1", "pci + earfcn place the first row");
        check_has(obs[0], "\"earfcn\":100", "earfcn still decoded");
        check_lacks(obs[1], "\"pci\"", "pci 504 rejected");
        check_lacks(obs[1], "\"earfcn\"", "earfcn 262144 rejected");
        check_has(obs[1], "\"cell_id\":11259361", "plmn + cell id place the second row");
        check_has(obs[1], "\"tac\":4660", "tac still decoded");
        check_has(obs[1], "\"rsrp\":-91", "rsrp still decoded");
    }
    check(parse_xmci(XMCI_ALL_OUT_OF_RANGE, obs, MAX_OBS) == 0,
          "every identity out of range -> no observation");

    printf("\n[8] GSM and UMTS rows are skipped, an LTE row after them is not\n");
    n = parse_xmci(XMCI_OTHER_RATS, obs, MAX_OBS);
    check(n == 1, "one observation");
    if (n == 1) {
        check_has(obs[0], "\"pci\":7", "the LTE neighbour");
        check_has(obs[0], "\"rat\":\"LTE\"", "rat LTE");
    }

    printf("\n[9] max_obs bounds the output\n");
    check(parse_xmci(XMCI_SERVING_NEIGHBOUR, obs, 1) == 1, "max_obs 1 -> one observation");

    printf("\n[10] earfcn 0xFFFF is unknown, not channel 65535\n");
    n = parse_xmci(XMCI_EARFCN_UNKNOWN, obs, MAX_OBS);
    check(n == 1, "one observation: the neighbour has nothing left to place it");
    if (n == 1) {
        check_lacks(obs[0], "\"earfcn\"", "earfcn 0xFFFF not emitted");
        check_has(obs[0], "\"pci\":2", "pci still decoded");
        check_has(obs[0], "\"observation_type\":\"serving\"", "the serving row is kept");
    }

    printf("\n[11] rows with no identity yield nothing\n");
    check(parse_xmci(XMCI_EMPTY_FIELDS, obs, MAX_OBS) == 0,
          "every field empty -> no observation");
    check(parse_xmci(XMCI_PARTIAL_IDENTITY, obs, MAX_OBS) == 0,
          "cell id without plmn, pci without earfcn -> no observation");

    printf("\n%s (%d failures)\n", g_fails ? "FAILED" : "PASSED", g_fails);
    return g_fails ? 1 : 0;
}

#endif /* CELL_SELFTEST */
