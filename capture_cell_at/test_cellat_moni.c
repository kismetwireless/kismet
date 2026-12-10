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

    Selftest for the Telit AT#MONI decode core.

    The fixtures keep the manual's line shapes (LM960 AT reference §5.6.1.24)
    with synthetic identities: PLMN 001/01, placeholder TAC and cell ID. The
    traps under test: a value longer than the extractor's buffer was cut to a
    prefix and parsed as another number, a key matched inside a longer token,
    a neighbour PCI past 503 was kept, and a signed hex TAC wrapped.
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
#include "cellat_moni.inc"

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

/* One serving or neighbour line; returns the observation count. */
static int moni1(const char *line, int is_serving) {
    memset(obs, 0, sizeof obs);
    return parse_moni(line, obs, MAX_OBS, is_serving);
}

/* 30 zeros: with the value after them, past the old 31-character buffer */
#define ZEROS30 "000000000000000000000000000000"

int main(void) {
    int n;

    printf("[serving] manual shape, synthetic identity\n");
    n = moni1("#MONI: Cc:001 Nc:01 RSRP:-100 RSRQ:-10 TAC:1A2B Id:1234567 EARFCN:1950 "
              "PWR:-70dbm DRX:128\r\n", 1);
    check(n == 1, "serving line parsed");
    check_has(obs[0], "\"mcc\":\"001\"", "mcc kept with its digit count");
    check_has(obs[0], "\"mnc\":\"01\"", "mnc kept with its digit count");
    check_has(obs[0], "\"cell_id\":19088743", "hex cell id");
    check_has(obs[0], "\"tac\":6699", "hex tac");
    check_has(obs[0], "\"earfcn\":1950", "earfcn");
    check_has(obs[0], "\"rsrp\":-100", "rsrp");
    check_has(obs[0], "\"rsrq\":-10", "rsrq");

    printf("\n[truncation] a value longer than the buffer is no value\n");
    n = moni1("#MONI: Cc:001 Nc:01 RSRP:-100 TAC:1A2B Id:" ZEROS30 "1A2B EARFCN:1950\n", 1);
    check(n == 1, "long cell id line parsed");
    check_lacks(obs[0], "\"cell_id\"", "34-character cell id is not cut to 0...01");
    check_has(obs[0], "\"tac\":6699", "rest of the row still decoded");
    n = moni1("#MONI: RSRP:-100 RSRQ:-10 TAC:1A2B Id:1234567 EARFCN:" ZEROS30 "1950\n", 1);
    check(n == 1, "long earfcn line parsed");
    check_lacks(obs[0], "\"earfcn\"", "34-character earfcn is not cut to 1");
    n = moni1("#MONI: RSRP:-100 RSRQ:-10 TAC:" ZEROS30 "1A2B Id:1234567 EARFCN:1950\n", 1);
    check(n == 1, "long tac line parsed");
    check_lacks(obs[0], "\"tac\"", "34-character tac is not cut to 1");
    n = moni1("#MONI: RSRP:-110 RSRQ:-12 Id:" ZEROS30 "1F7 EARFCN:1950\n", 0);
    check(n == 1, "long neighbour id line parsed");
    check_lacks(obs[0], "\"pci\"", "33-character neighbour pci is not cut to 1");
    n = moni1("#MONI: Cc:0010000 Nc:01 RSRP:-100\n", 1);
    check(n == 1 && !strstr(obs[0], "\"mcc\""), "7-digit Cc: is no mcc");
    n = moni1("#MONI: Cc:00100000 Nc:01 RSRP:-100\n", 1);
    check(n == 1 && !strstr(obs[0], "\"mcc\""), "8-digit Cc: past the buffer is no mcc");
    n = moni1("#MONI: RSRP:-100 RSRQ:-10 Id:1234567 EARFCN:" ZEROS30 "1\n", 1);
    check(n == 1 && json_has(obs[0], "\"earfcn\":1"), "31-character earfcn fits the buffer");

    printf("\n[range] out-of-range numbers are no value\n");
    n = moni1("#MONI: RSRP:-99999999999999999999 RSRQ:-10 Id:1234567 EARFCN:1950\n", 1);
    check(n == 1, "huge rsrp line parsed");
    check_lacks(obs[0], "\"rsrp\"", "rsrp past 64 bits is not saturated");
    n = moni1("#MONI: RSRP:-100 RSRQ:-10 TAC:-1 Id:1234567 EARFCN:1950\n", 1);
    check(n == 1, "negative tac line parsed");
    check_lacks(obs[0], "\"tac\"", "signed hex tac does not wrap");

    printf("\n[neighbour pci] 0..503 only\n");
    n = moni1("#MONI: RSRP:-110 RSRQ:-12 Id:0 EARFCN:1950 PWR:-80dbm\n", 0);
    check(n == 1 && json_has(obs[0], "\"pci\":0"), "pci 0 kept");
    n = moni1("#MONI: RSRP:-110 RSRQ:-12 Id:1F7 EARFCN:1950 PWR:-80dbm\n", 0);
    check(n == 1 && json_has(obs[0], "\"pci\":503"), "pci 503 kept");
    n = moni1("#MONI: RSRP:-110 RSRQ:-12 Id:1F8 EARFCN:1950 PWR:-80dbm\n", 0);
    check(n == 1, "pci 504 line parsed");
    check_lacks(obs[0], "\"pci\"", "pci 504 is no pci");
    check_has(obs[0], "\"earfcn\":1950", "rest of the pci 504 row still decoded");
    n = moni1("#MONI: RSRP:-110 RSRQ:-12 Id:FFFFFFFF EARFCN:1950\n", 0);
    check(n == 1, "pci 2^32-1 line parsed");
    check_lacks(obs[0], "\"pci\"", "pci 2^32-1 is no pci");
    check_lacks(obs[0], "\"cell_id\"", "a neighbour id is never a cell id");

    printf("\n[keys] a key only matches at the start of a token\n");
    n = moni1("#MONI: XId:9 RSRP:-100 RSRQ:-10 TAC:1A2B EARFCN:1950\n", 1);
    check(n == 1, "network-name line parsed");
    check_lacks(obs[0], "\"cell_id\"", "\"Id:\" inside the network name is no cell id");
    check_has(obs[0], "\"operator_name\":\"XId:9\"", "network name kept");
    n = moni1("#MONI: XTAC:1 RSRP:-100 TAC:1A2B\n", 1);
    check(n == 1 && json_has(obs[0], "\"tac\":6699"), "TAC: after a longer XTAC: token");

    printf("\n[PWR] <n>dbm is the rssi\n");
    n = moni1("#MONI: Cc:001 Nc:01 RSRP:-100 RSRQ:-10 TAC:1 Id:ABCDE1 EARFCN:1950 "
              "PWR:-70dbm DRX:128\r\n", 1);
    check(n == 1 && json_has(obs[0], "\"rssi\":-70"), "serving PWR:-70dbm -> rssi -70");
    check(json_has(obs[0], "\"cell_id\":11259361"), "serving cell id beside it");
    n = moni1("#MONI: RSRP:-110 RSRQ:-12 Id:1 EARFCN:1950 PWR:-80dbm\r\n", 0);
    check(n == 1 && json_has(obs[0], "\"rssi\":-80"), "neighbour PWR:-80dbm at the end of the line");
    n = moni1("#MONI: RSRP:-110 RSRQ:-12 Id:1 EARFCN:1950 PWR:-80DBM\n", 0);
    check(n == 1 && json_has(obs[0], "\"rssi\":-80"), "PWR:-80DBM, upper case");
    n = moni1("#MONI: RSRP:-110 RSRQ:-12 Id:1 EARFCN:1950 PWR:-80\n", 0);
    check(n == 1 && json_has(obs[0], "\"rssi\":-80"), "PWR:-80 with no unit");
    n = moni1("#MONI: RSRP:-110 RSRQ:-12 Id:1 EARFCN:1950 PWR:dbm\n", 0);
    check(n == 1 && !strstr(obs[0], "\"rssi\""), "PWR:dbm is no rssi");
    n = moni1("#MONI: RSRP:-110 RSRQ:-12 Id:1 EARFCN:1950 PWR:-80dbmx\n", 0);
    check(n == 1 && !strstr(obs[0], "\"rssi\""), "PWR:-80dbmx is no rssi");
    n = moni1("#MONI: RSRP:-110 RSRQ:-12 Id:1 EARFCN:1950 PWR:-8-0dbm\n", 0);
    check(n == 1 && !strstr(obs[0], "\"rssi\""), "PWR:-8-0dbm is no rssi");
    n = moni1("#MONI: RSRP:-110 RSRQ:-12 Id:1 EARFCN:1950 PWR:1dbm\n", 0);
    check(n == 1 && !strstr(obs[0], "\"rssi\""), "PWR:1dbm, above 0 dBm, is no rssi");
    n = moni1("#MONI: RSRP:-110 RSRQ:-12 Id:1 EARFCN:1950 PWR:-151dbm\n", 0);
    check(n == 1 && !strstr(obs[0], "\"rssi\""), "PWR:-151dbm is no rssi");
    n = moni1("#MONI: RSRP:-110 RSRQ:-12 Id:1 EARFCN:1950 PWR:-150dbm\n", 0);
    check(n == 1 && json_has(obs[0], "\"rssi\":-150"), "PWR:-150dbm kept");
    n = moni1("#MONI: RSRP:-110 RSRQ:-12 Id:1 EARFCN:1950 PWR:0dbm\n", 0);
    check(n == 1 && json_has(obs[0], "\"rssi\":0"), "PWR:0dbm kept");
    n = moni1("#MONI: RSRP:-110 RSRQ:-12 Id:1 EARFCN:1950 PWR:-99999999999999999999dbm\n", 0);
    check(n == 1 && !strstr(obs[0], "\"rssi\""), "PWR past 64 bits is no rssi");

    printf("\n[name] the network name ends at the line's \\r\n");
    n = moni1("#MONI: NetA\r\n", 1);
    check(n == 1, "name-only line parsed");
    check_has(obs[0], "\"operator_name\":\"NetA\"", "name has no trailing \\r");
    check_lacks(obs[0], "\\u000d", "no escaped \\r in the record");
    n = moni1("#MONI: NetA RSRP:-100 RSRQ:-10 TAC:1 Id:ABCDE1 EARFCN:1950\r\n", 1);
    check(n == 1 && json_has(obs[0], "\"operator_name\":\"NetA\""), "name before the keys");
    n = moni1("#MONI: \r\n", 1);
    check(n == 1, "empty line parsed");
    check_lacks(obs[0], "\"operator_name\"", "a bare \\r is no network name");

    printf("\n%s: %d failure(s)\n", g_fails ? "FAIL" : "PASS", g_fails);
    return g_fails ? 1 : 0;
}

#endif /* CELL_SELFTEST */
