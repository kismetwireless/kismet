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

/* Orbic RC400L / Qualcomm MDM9607 AT^SCELLINFO and AT$QCRSRP? decode cores,
 * and the EARFCN table they share.
 *
 * Same contract as cellat_qeng.inc: pure string -> string, no globals, no I/O,
 * #included by capture_cell_at.c and by test_cellat_scellinfo.c. Requires
 * JSON_BUF_MAX and the helpers in cellat_qeng.inc (parse_int, parse_u64,
 * plmn_split_mccmnc, build_cell_json), so it must be included AFTER that file.
 */

/* EARFCN → LTE band and DL frequency lookup (3GPP TS 36.101 Tables 5.7.3-1, 5.5-1).
 *
 * Each entry: N_offs_DL (low EARFCN), N_offs_DL_hi (high EARFCN), band,
 *             F_DL_low (kHz), channel widths supported (MHz, bitmask).
 *
 * Frequency: F_DL(kHz) = F_DL_low + 100 * (EARFCN - N_offs_DL)
 * Channel width bitmask: bit0=1.4 bit1=3 bit2=5 bit3=10 bit4=15 bit5=20 */
typedef struct {
    long n_offs_dl;     /* Low EARFCN */
    long n_offs_dl_hi;  /* High EARFCN */
    long band;
    long f_dl_low_khz;  /* DL low edge frequency (kHz) */
    int  bw_mask;       /* Supported channel widths bitmask */
} earfcn_band_entry_t;

#define BW_1_4  (1 << 0)
#define BW_3    (1 << 1)
#define BW_5    (1 << 2)
#define BW_10   (1 << 3)
#define BW_15   (1 << 4)
#define BW_20   (1 << 5)

static const earfcn_band_entry_t earfcn_table[] = {
    /*  N_offs_DL  hi     band  F_DL_low(kHz)  BW mask */
    {0,     599,    1,  2110000, BW_5|BW_10|BW_15|BW_20},
    {600,   1199,   2,  1930000, BW_1_4|BW_3|BW_5|BW_10|BW_15|BW_20},
    {1200,  1949,   3,  1805000, BW_1_4|BW_3|BW_5|BW_10|BW_15|BW_20},
    {1950,  2399,   4,  2110000, BW_1_4|BW_3|BW_5|BW_10|BW_15|BW_20},
    {2400,  2649,   5,  869000,  BW_1_4|BW_3|BW_5|BW_10},
    {2650,  2749,   6,  875000,  BW_5|BW_10},
    {2750,  3449,   7,  2620000, BW_5|BW_10|BW_15|BW_20},
    {3450,  3799,   8,  925000,  BW_1_4|BW_3|BW_5|BW_10},
    {3800,  4149,   9,  1844900, BW_5|BW_10|BW_15|BW_20},
    {4150,  4749,   10, 2110000, BW_5|BW_10|BW_15|BW_20},
    {4750,  4949,   11, 1475900, BW_5|BW_10},
    {5010,  5179,   12, 729000,  BW_1_4|BW_3|BW_5|BW_10},
    {5180,  5279,   13, 746000,  BW_5|BW_10},
    {5280,  5379,   14, 758000,  BW_5|BW_10},
    {5730,  5849,   17, 734000,  BW_5|BW_10},
    {5850,  5999,   18, 860000,  BW_5|BW_10|BW_15},
    {6000,  6149,   19, 875000,  BW_5|BW_10|BW_15},
    {6150,  6449,   20, 791000,  BW_5|BW_10|BW_15|BW_20},
    {6450,  6599,   21, 1495900, BW_5|BW_10|BW_15},
    {8040,  8689,   25, 1930000, BW_1_4|BW_3|BW_5|BW_10|BW_15|BW_20},
    {8690,  9039,   26, 859000,  BW_1_4|BW_3|BW_5|BW_10|BW_15},
    {9040,  9209,   27, 852000,  BW_1_4|BW_3|BW_5|BW_10},
    {9210,  9659,   28, 758000,  BW_3|BW_5|BW_10|BW_15|BW_20},
    {9770,  9869,   30, 2350000, BW_5|BW_10},
    {9870,  9919,   31, 462500,  BW_1_4|BW_3|BW_5},
    {36000, 36199,  33, 1900000, BW_5|BW_10|BW_15|BW_20},
    {36200, 36349,  34, 2010000, BW_5|BW_10|BW_15},
    {36350, 36949,  35, 1850000, BW_1_4|BW_3|BW_5|BW_10|BW_15|BW_20},
    {36950, 37549,  36, 1930000, BW_1_4|BW_3|BW_5|BW_10|BW_15|BW_20},
    {37550, 37749,  37, 1910000, BW_5|BW_10|BW_15|BW_20},
    {37750, 38249,  38, 2570000, BW_5|BW_10|BW_15|BW_20},
    {38250, 38649,  39, 1880000, BW_5|BW_10|BW_15|BW_20},
    {38650, 39649,  40, 2300000, BW_5|BW_10|BW_15|BW_20},
    {39650, 41589,  41, 2496000, BW_5|BW_10|BW_15|BW_20},
    {41590, 43589,  42, 3400000, BW_5|BW_10|BW_15|BW_20},
    {43590, 45589,  43, 3600000, BW_5|BW_10|BW_15|BW_20},
    {45590, 46589,  44, 703000,  BW_3|BW_5|BW_10|BW_15|BW_20},
    {46590, 46789,  45, 1447000, BW_5|BW_10|BW_15|BW_20},
    {46790, 54539,  46, 5150000, BW_10|BW_20},
    {54540, 55239,  47, 5855000, BW_10|BW_20},
    {55240, 56739,  48, 3550000, BW_5|BW_10|BW_15|BW_20},
    {65536, 66435,  65, 2110000, BW_1_4|BW_3|BW_5|BW_10|BW_15|BW_20},
    {66436, 67335,  66, 2110000, BW_1_4|BW_3|BW_5|BW_10|BW_15|BW_20},
    {67336, 67535,  67, 738000,  BW_5|BW_10|BW_15|BW_20},
    {67536, 67835,  68, 753000,  BW_5|BW_10|BW_15},
    {67836, 68335,  69, 2570000, BW_5|BW_10|BW_15|BW_20},
    {68336, 68585,  70, 1995000, BW_5|BW_10|BW_15|BW_20},
    {68586, 68935,  71, 617000,  BW_5|BW_10|BW_15|BW_20},
};

#define EARFCN_TABLE_SIZE (sizeof(earfcn_table) / sizeof(earfcn_table[0]))

/* Look up band from EARFCN */
static long earfcn_to_band(long earfcn) {
    for (int i = 0; i < (int)EARFCN_TABLE_SIZE; i++) {
        if (earfcn >= earfcn_table[i].n_offs_dl && earfcn <= earfcn_table[i].n_offs_dl_hi)
            return earfcn_table[i].band;
    }
    return 0;
}

/* Compute DL center frequency in kHz from EARFCN.
 * Returns 0 if EARFCN is not in a known band. */
static long earfcn_to_freq_khz(long earfcn) {
    for (int i = 0; i < (int)EARFCN_TABLE_SIZE; i++) {
        if (earfcn >= earfcn_table[i].n_offs_dl && earfcn <= earfcn_table[i].n_offs_dl_hi)
            return earfcn_table[i].f_dl_low_khz + 100 * (earfcn - earfcn_table[i].n_offs_dl);
    }
    return 0;
}

/*
 * Parse AT^SCELLINFO response (Orbic RC400L, registered mode).
 *
 * Response format — key:value pairs on separate lines:
 *   ^SCELLINFO:
 *   CELL_ID:27439874
 *   LAC_ID:6699
 *   RSSI:71
 *   RSRP:-105
 *   RSRQ:-15
 *   BAND:4
 *   CHANNEL:1950
 *   SINR:1.0
 *   CGI:001001
 *   TX_PWR:0
 *   PCI:1
 *
 * RSSI is printed without its minus sign.
 *
 * Without service it is shorter:
 *   ^SCELLINFO:
 *   MCC:0, MNC:00
 *   CELL_ID:11259361
 *   LAC_ID:65535
 *   BAND:1
 *   CHANNEL:100
 *   RSCP:0
 * It names a cell the modem isn't registered on, so that is no serving cell,
 * and its LAC_ID is no TAC. TS 23.003 reserves TAC 0000 and FFFE too.
 */
static int parse_scellinfo(const char *response, char json_out[][JSON_BUF_MAX],
                           int max_obs) {
    if (max_obs < 1 || !response)
        return 0;

    /* Must contain the ^SCELLINFO marker */
    if (strstr(response, "^SCELLINFO") == NULL)
        return 0;

    /* Extract key:value pairs into a simple map */
    char *resp_copy = strdup(response);
    if (!resp_copy) return 0;

    long pci = 0, earfcn = 0, band = 0, rsrp = 0, rsrq = 0, sinr = 0, rssi = 0;
    uint64_t cell_id = 0;
    unsigned long tac = 0;
    const char *mcc = NULL, *mnc = NULL;   /* as-broadcast digit strings */
    char mcc_buf[8] = "", mnc_buf[8] = "";
    int h_pci = 0, h_earfcn = 0, h_band = 0, h_rsrp = 0, h_rsrq = 0, h_sinr = 0;
    int h_cell_id = 0, h_tac = 0, h_rssi = 0;
    int serving = 1;

    char *saveptr = NULL;
    char *line = strtok_r(resp_copy, "\n", &saveptr);
    while (line) {
        while (*line == ' ' || *line == '\r') line++;

        /* Skip the header line and non-key:value lines */
        if (*line == '^' || *line == '\0' || strchr(line, ':') == NULL) {
            line = strtok_r(NULL, "\n", &saveptr);
            continue;
        }

        char *colon = strchr(line, ':');
        *colon = '\0';
        char *key = line;
        char *val = colon + 1;
        /* Trim trailing whitespace from val */
        size_t vlen = strlen(val);
        while (vlen > 0 && (val[vlen - 1] == '\r' || val[vlen - 1] == ' '))
            val[--vlen] = '\0';

        if (strcmp(key, "PCI") == 0)
            h_pci = parse_int(val, &pci) && cell_pci_ok("LTE", pci);
        else if (strcmp(key, "CHANNEL") == 0)
            h_earfcn = parse_int(val, &earfcn);
        else if (strcmp(key, "BAND") == 0)
            h_band = parse_int(val, &band) && band > 0 && band <= 255;
        else if (strcmp(key, "RSRP") == 0)
            h_rsrp = parse_int(val, &rsrp);
        else if (strcmp(key, "RSRQ") == 0)
            h_rsrq = parse_int(val, &rsrq);
        else if (strcmp(key, "RSSI") == 0) {
            h_rssi = parse_int(val, &rssi) && rssi != 0 && rssi >= -150 && rssi <= 150;
            if (rssi > 0)
                rssi = -rssi;
        } else if (strcmp(key, "MCC") == 0) {
            /* "MCC:0, MNC:00" */
            serving = atoi(val) != 0;
        } else if (strcmp(key, "SINR") == 0) {
            /* SINR may be fractional (e.g. "1.0") — truncate */
            char *dot = strchr(val, '.');
            if (dot) *dot = '\0';
            h_sinr = parse_int(val, &sinr);
        } else if (strcmp(key, "CELL_ID") == 0) {
            const char *v = val;
            while (*v == ' ' || *v == '\t') v++;
            h_cell_id = parse_u64(v, 10, &cell_id) && cell_id != 0;
        } else if (strcmp(key, "LAC_ID") == 0) {
            /* Decimal TAC, 16 bits (TS 24.301 9.9.3.32) */
            long lac = 0;
            h_tac = parse_int(val, &lac) && lac > 0 && lac < 0xFFFE;
            tac = h_tac ? (unsigned long) lac : 0;
        } else if (strcmp(key, "CGI") == 0) {
            /* CGI is PLMN as concatenated MCC+MNC, e.g. "001001";
             * split preserving the broadcast digit count */
            if (plmn_split_mccmnc(val, mcc_buf, sizeof mcc_buf,
                                  mnc_buf, sizeof mnc_buf)) {
                mcc = mcc_buf;
                mnc = mnc_buf;
            }
        }

        line = strtok_r(NULL, "\n", &saveptr);
    }

    free(resp_copy);

    if (!h_pci && !h_earfcn)
        return 0;
    /* Without service and without a cell, CHANNEL is 0 too */
    if (!serving && !h_cell_id && earfcn == 0)
        return 0;

    /* Derive band from EARFCN if not reported */
    if (!h_band && h_earfcn) {
        band = earfcn_to_band(earfcn);
        h_band = (band > 0);
    }

    int len = build_cell_json(json_out[0], JSON_BUF_MAX,
                              "LTE", NULL,
                              mcc, mnc,
                              cell_id, h_cell_id, pci, h_pci,
                              tac, h_tac, earfcn, h_earfcn,
                              band, h_band, 0, 0,
                              rsrp, h_rsrp, rsrq, h_rsrq,
                              sinr, h_sinr, rssi, h_rssi,
                              serving ? "serving" : "observation", serving, NULL);

    /* Append DL frequency derived from EARFCN */
    if (len > 0 && h_earfcn) {
        long freq = earfcn_to_freq_khz(earfcn);
        if (freq > 0 && len > 1 && json_out[0][len - 1] == '}') {
            json_out[0][len - 1] = '\0';
            snprintf(json_out[0] + len - 1, JSON_BUF_MAX - len,
                     ",\"freq_khz\":%ld}", freq);
        }
    }

    return 1;
}

/*
 * Parse AT$QCRSRP? response (Orbic RC400L, passive multi-cell scan).
 *
 * Response format — comma-separated PCI,EARFCN,"RSRP" triplets:
 *   $QCRSRP: 001,100,"-115.80",002,100,"-118.80",003,100,"-125.00"
 *
 * In COPS=2 (deregistered) mode, returns ALL visible cells across ALL bands.
 * In registered mode, returns only the serving cell.
 */
static int parse_qcrsrp(const char *response, char json_out[][JSON_BUF_MAX],
                        int max_obs) {
    if (!response || max_obs < 1)
        return 0;

    /* Find the data payload after "$QCRSRP:" */
    const char *marker = strstr(response, "$QCRSRP:");
    if (!marker)
        return 0;
    marker += 8; /* skip "$QCRSRP:" */
    while (*marker == ' ') marker++;

    /* Copy payload for destructive parsing */
    char *data = strdup(marker);
    if (!data) return 0;

    /* Strip newlines and quotes */
    char *wp = data, *rp = data;
    while (*rp) {
        if (*rp != '"' && *rp != '\n' && *rp != '\r')
            *wp++ = *rp;
        rp++;
    }
    *wp = '\0';

    /* Split on commas and process in groups of 3 */
    int obs_count = 0;
    char *fields[256];
    int nf = 0;
    char *p = data;
    while (p && nf < 256) {
        while (*p == ' ') p++;
        if (!*p) break;
        fields[nf++] = p;
        char *comma = strchr(p, ',');
        if (comma) {
            *comma = '\0';
            p = comma + 1;
        } else {
            break;
        }
    }

    for (int i = 0; i + 2 < nf && obs_count < max_obs; i += 3) {
        long pci = 0, earfcn = 0, rsrp = 0;
        int h_pci = 0, h_earfcn = 0, h_rsrp = 0;

        h_pci = parse_int(fields[i], &pci);
        h_earfcn = parse_int(fields[i + 1], &earfcn);

        /* RSRP is a float string like "-115.80" — truncate to integer */
        if (fields[i + 2] && *fields[i + 2]) {
            char *dot = strchr(fields[i + 2], '.');
            if (dot) *dot = '\0';
            h_rsrp = parse_int(fields[i + 2], &rsrp);
        }

        if (!h_pci && !h_earfcn)
            continue;

        /* A slot with no cell in it: PCI 000 at 000.00 on most, a PCI past
         * 503 at a positive level on the Quectel BG95. PCI 0 alone is valid. */
        if ((h_rsrp && rsrp >= 0) || (h_pci && !cell_pci_ok("LTE", pci)))
            continue;

        long band = earfcn_to_band(earfcn);
        long freq = earfcn_to_freq_khz(earfcn);

        int len = build_cell_json(json_out[obs_count], JSON_BUF_MAX,
                                  "LTE", NULL,
                                  NULL, NULL,   /* neighbour: PLMN not in this line */
                                  0, 0, pci, h_pci,
                                  0, 0, earfcn, h_earfcn,
                                  band, (band > 0), 0, 0,
                                  rsrp, h_rsrp, 0, 0,
                                  0, 0, 0, 0,
                                  "observation", 0, NULL);

        /* Append DL frequency derived from EARFCN */
        if (len > 0 && freq > 0 && json_out[obs_count][len - 1] == '}') {
            json_out[obs_count][len - 1] = '\0';
            snprintf(json_out[obs_count] + len - 1, JSON_BUF_MAX - len,
                     ",\"freq_khz\":%ld}", freq);
        }

        obs_count++;
    }

    free(data);
    return obs_count;
}
