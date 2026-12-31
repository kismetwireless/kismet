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

    Selftest for the Orbic AT^SCELLINFO and AT$QCRSRP? decode cores.

    The fixture keeps the reply's key:value-per-line shape with synthetic
    identities (PLMN 001/001, PCI 1, placeholder cell id and TAC). The trap
    under test: LAC_ID was parsed as a signed long straight into the unsigned
    TAC, so "-1" became 2^64-1 and a value past 16 bits was kept.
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
#include "cellat_scellinfo.inc"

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

static char obs[MAX_OBS][JSON_BUF_MAX];

#define SCELL_HEAD "^SCELLINFO:\r\nCELL_ID:1234567\r\n"
#define SCELL_TAIL "RSSI:71\r\nRSRP:-105\r\nRSRQ:-15\r\nBAND:4\r\nCHANNEL:1950\r\n" \
                   "SINR:1.0\r\nCGI:001001\r\nTX_PWR:0\r\nPCI:1\r\n\r\nOK\r\n"
#define SCELL_LAC(lac) SCELL_HEAD "LAC_ID:" lac "\r\n" SCELL_TAIL

static int scell(const char *resp) {
    memset(obs, 0, sizeof obs);
    return parse_scellinfo(resp, obs, MAX_OBS);
}

int main(void) {
    int n;

    printf("[serving] reply shape, synthetic identity\n");
    n = scell(SCELL_LAC("6699"));
    check(n == 1, "reply parsed");
    check_has(obs[0], "\"cell_id\":1234567", "decimal cell id");
    check_has(obs[0], "\"tac\":6699", "decimal tac from LAC_ID");
    check_has(obs[0], "\"pci\":1", "pci");
    check_has(obs[0], "\"earfcn\":1950", "earfcn");
    check_has(obs[0], "\"band\":4", "band");
    check_has(obs[0], "\"mcc\":\"001\"", "mcc from CGI");
    check_has(obs[0], "\"mnc\":\"001\"", "3-digit mnc from CGI");
    check_has(obs[0], "\"sinr\":1", "fractional sinr truncated");
    check_has(obs[0], "\"freq_khz\":2110000", "dl frequency from the earfcn");

    printf("\n[LAC_ID] a 16-bit TAC only\n");
    n = scell(SCELL_LAC("0"));
    check(n == 1 && !strstr(obs[0], "\"tac\""), "tac 0 is no tac");
    n = scell(SCELL_LAC("1"));
    check(n == 1 && json_has(obs[0], "\"tac\":1"), "tac 1 kept");
    n = scell(SCELL_LAC("65533"));
    check(n == 1 && json_has(obs[0], "\"tac\":65533"), "tac 65533 kept");
    n = scell(SCELL_LAC("65534"));
    check(n == 1 && !strstr(obs[0], "\"tac\""), "tac 65534 is no tac");
    n = scell(SCELL_LAC("65535"));
    check(n == 1 && !strstr(obs[0], "\"tac\""), "tac 65535 is no tac");
    n = scell(SCELL_LAC("-1"));
    check(n == 1, "LAC_ID -1 reply parsed");
    check_lacks(obs[0], "\"tac\"", "LAC_ID -1 does not wrap to 2^64-1");
    check_has(obs[0], "\"pci\":1", "rest of the -1 reply still decoded");
    n = scell(SCELL_LAC("65536"));
    check(n == 1, "LAC_ID 65536 reply parsed");
    check_lacks(obs[0], "\"tac\"", "LAC_ID 65536 is no tac");
    n = scell(SCELL_LAC("4294967296"));
    check(n == 1, "LAC_ID 2^32 reply parsed");
    check_lacks(obs[0], "\"tac\"", "LAC_ID 2^32 is no tac");
    n = scell(SCELL_LAC("99999999999999999999"));
    check(n == 1, "LAC_ID past 64 bits reply parsed");
    check_lacks(obs[0], "\"tac\"", "LAC_ID past 64 bits is not saturated");
    n = scell(SCELL_LAC("1A2B"));
    check(n == 1, "hex LAC_ID reply parsed");
    check_lacks(obs[0], "\"tac\"", "hex LAC_ID is no tac");
    n = scell(SCELL_HEAD "LAC_ID:6699\r\nLAC_ID:-1\r\n" SCELL_TAIL);
    check(n == 1, "repeated LAC_ID reply parsed");
    check_lacks(obs[0], "\"tac\"", "a bad repeated LAC_ID clears the earlier one");

    printf("\n[PCI] LTE 0..503 only\n");
    n = scell(SCELL_HEAD "LAC_ID:1\r\nRSRP:-105\r\nCHANNEL:1950\r\nPCI:503\r\n\r\nOK\r\n");
    check(n == 1 && json_has(obs[0], "\"pci\":503"), "PCI 503 kept");
    n = scell(SCELL_HEAD "LAC_ID:1\r\nRSRP:-105\r\nCHANNEL:1950\r\nPCI:504\r\n\r\nOK\r\n");
    check(n == 1, "PCI 504 reply parsed");
    check_lacks(obs[0], "\"pci\"", "PCI 504 is no pci");
    check_has(obs[0], "\"earfcn\":1950", "rest of the PCI 504 reply still decoded");
    n = scell(SCELL_HEAD "LAC_ID:1\r\nRSRP:-105\r\nPCI:504\r\n\r\nOK\r\n");
    check(n == 0, "PCI 504 and no CHANNEL places nothing");

    printf("\n[QCRSRP] PCI, EARFCN, RSRP triplets\n");
    n = parse_qcrsrp("$QCRSRP: 001,100,\"-115.80\",002,100,\"-118.20\"\r\n\r\nOK\r\n", obs, MAX_OBS);
    check(n == 2, "two cells");
    if (n == 2) {
        check_has(obs[0], "\"rat\":\"LTE\",\"pci\":1,\"earfcn\":100,\"band\":1,\"rsrp\":-115", "first cell");
        check_has(obs[0], "\"freq_khz\":2120000", "its downlink frequency");
        check_has(obs[1], "\"pci\":2,\"earfcn\":100,\"band\":1,\"rsrp\":-118", "second cell");
    }
    n = parse_qcrsrp("$QCRSRP: 000,100,\"000.00\",001,100,\"-115.80\",000,100,\"000.00\"\r\nOK", obs, MAX_OBS);
    check(n == 1 && json_has(obs[0], "\"pci\":1"), "slots at 000.00 are no cell, the one between is");
    n = parse_qcrsrp("$QCRSRP: 000,100,\"-115.80\"\r\nOK", obs, MAX_OBS);
    check(n == 1 && json_has(obs[0], "\"pci\":0"), "PCI 0 with a level is a cell");
    check(parse_qcrsrp("$QCRSRP: 001,100,\"000.00\"\r\nOK", obs, MAX_OBS) == 0, "0 dBm is no level");
    check(parse_qcrsrp("$QCRSRP: 001,100,\"32.70\"\r\nOK", obs, MAX_OBS) == 0, "nor is a positive one");
    n = parse_qcrsrp("$QCRSRP: 503,100,\"-115.80\",504,100,\"-115.80\"\r\nOK", obs, MAX_OBS);
    check(n == 1 && json_has(obs[0], "\"pci\":503"), "PCI 503 is the last");
    check(parse_qcrsrp("\r\n+CME ERROR: no network service\r\n", obs, MAX_OBS) == 0, "an error gives nothing");
    check(parse_qcrsrp("$QCRSRP: 001,100,\"-115.80\",002,100,\"-118.20\"\r\nOK", obs, 1) == 1,
          "no more than the caller's limit");

    printf("\n[RSSI] printed without its sign\n");
    n = scell(SCELL_LAC("1"));
    check(n == 1 && json_has(obs[0], "\"rssi\":-71"), "RSSI:71 is -71 dBm");
    n = scell("^SCELLINFO:\nRSSI:-71\nCHANNEL:100\nPCI:1\nOK\n");
    check(n == 1 && json_has(obs[0], "\"rssi\":-71"), "a sign is accepted");
    n = scell("^SCELLINFO:\nRSSI:0\nCHANNEL:100\nPCI:1\nOK\n");
    check(n == 1 && !strstr(obs[0], "\"rssi\""), "RSSI:0 is no reading");
    n = scell("^SCELLINFO:\nRSSI:151\nCHANNEL:100\nPCI:1\nOK\n");
    check(n == 1 && !strstr(obs[0], "\"rssi\""), "RSSI:151 is no reading");

    printf("\n[no service] a cell the modem isn't registered on\n");
#define SCELL_NOSRV(cid, band, ch) "^SCELLINFO:\nMCC:0, MNC:00\nCELL_ID:" cid "\nLAC_ID:65535\n" \
                                   "BAND:" band "\nCHANNEL:" ch "\nRSCP:0\nOK\n"
    n = scell(SCELL_NOSRV("11259361", "1", "100"));
    check(n == 1, "one row");
    check_has(obs[0], "\"cell_id\":11259361", "cell id");
    check_has(obs[0], "\"earfcn\":100", "earfcn");
    check_has(obs[0], "\"observation_type\":\"observation\"", "not a serving cell");
    check_has(obs[0], "\"is_serving\":false", "nor marked as one");
    check_lacks(obs[0], "\"tac\"", "65535 is no tac");
    check_lacks(obs[0], "\"mcc\"", "MCC 0 is no mcc");
    n = scell(SCELL_NOSRV("11259361", "0", "100"));
    check(n == 1 && json_has(obs[0], "\"band\":1"), "band 0: the band of the channel");
    n = scell(SCELL_NOSRV("11259361", "256", "100"));
    check(n == 1 && json_has(obs[0], "\"band\":1"), "band 256: the band of the channel");
    n = scell(SCELL_NOSRV("0", "4294967295", "0"));
    check(n == 0, "no cell, no row");
    n = scell(SCELL_NOSRV("0", "1", "100"));
    check(n == 1, "a channel with no cell id is kept");
    check_lacks(obs[0], "\"cell_id\"", "cell id 0 is no cell id");
    n = scell("^SCELLINFO:\nCELL_ID:0\nCHANNEL:0\nPCI:1\nOK\n");
    check(n == 1 && json_has(obs[0], "\"earfcn\":0"), "channel 0 of a registered cell is kept");

    printf("\n%s: %d failure(s)\n", g_fails ? "FAIL" : "PASS", g_fails);
    return g_fails ? 1 : 0;
}

#endif /* CELL_SELFTEST */
