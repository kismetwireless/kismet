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

/* Intel XMM AT+XMCI=1 measured-cell decode core (Fibocom L850-GL / L860-GL).
 *
 * Same contract as cellat_gtccinfo.inc: pure string -> string, no globals, no
 * I/O, #included by capture_cell_at.c and by test_cellat_xmci.c. It uses the
 * helpers in cellat_qeng.inc (split_fields, parse_int, parse_hex,
 * build_cell_json, cell_json_add_long) and the 3GPP TS 36.133 index
 * conversions in cellat_gtccinfo.inc (gtcc_rsrp_dbm, gtcc_rsrq_db,
 * gtcc_rssnr_db), so it must be included AFTER both.
 *
 * The Intel-based Fibocom modules answer AT+CGMI with "Fibocom" like the
 * MediaTek FM350-GL, but have no AT+GTCCINFO?. Their measurement verb is
 * AT+XMCI.
 *
 * Sources: the Fibocom L8-Family AT Commands User Manual V2.0.2, section
 * 10.1.24, and live output of a Fibocom L850-GL (XMM7360), firmware
 * 18500.5001.00.02.24.09, over USB CDC-ACM on macOS. The live uplink EARFCN
 * was the band's downlink EARFCN + 18000 on every serving row, as 36.101
 * requires, which pins the field order of the LTE layout.
 *
 * Reply shape. Every row carries its own prefix:
 *
 *     +XMCI: <TYPE>,<MCC>,<MNC>,<TAC>,<CI>,<PCI>,<DL EARFCN>,<UL EARFCN>,
 *            <PATHLOSS_LTE>,<RSRP>,<RSRQ>,<RSSNR>,<TA>,<CQI>
 *     ...one line per cell...
 *     OK
 *
 *   field  meaning      encoding (LTE, TYPE 4 or 5)
 *   1      TYPE         4 = LTE serving, 5 = LTE neighbour; 0-3 are GSM and
 *                       UMTS rows with other layouts, skipped here
 *   2      MCC          decimal; 000 = unknown (every neighbour row)
 *   3      MNC          decimal AS PRINTED; 000 = unknown (see trap 2)
 *   4      TAC          "0x" hex, 2 octets; 0xFFFE = unknown
 *   5      CI           "0x" hex, 28-bit E-UTRAN cell ID; 0xFFFFFFFF = unknown
 *   6      PCI          "0x" hex; 0xFFFF = unknown
 *   7      DL EARFCN    "0x" hex; 0xFFFF / 0xFFFFFFFF = unknown
 *   8      UL EARFCN    "0x" hex; not emitted
 *   9      pathloss     "0x" hex, 1/16 dB; not emitted
 *   10     RSRP         36.133 index 0..97, dBm = idx - 141; 255 = unknown
 *   11     RSRQ         36.133 index 0..34, dB = idx / 2 - 20; 255 = unknown
 *   12     RSSNR        -100..100 in 0.5 dB steps; 255 = unknown. Emitted as
 *                       "snr", the key the +GTCCINFO and +CPSI RSSNR use.
 *   13     TA           "0x" hex; not emitted
 *   14     CQI          "0x" hex; not emitted
 *
 * A modem with no measured cell answers OK with no rows: a valid reply with
 * zero observations, like +GTCCINFO with no rows.
 *
 * Traps:
 *
 * 1. IDENTITY FIELDS ARE HEX STRINGS, SIGNALS ARE DECIMAL INDICES. "0x0010" is
 *    PCI 16, not 10, while RSRP 50 is index 50 (-91 dBm), not 50 dBm.
 *
 * 2. THE MNC KEEPS ITS PRINTED WIDTH. The manual's example prints MNC "01" and
 *    a live serving row printed a three-digit MNC, so the digit count is taken
 *    as broadcast when it is two or three digits. A one-digit MNC has lost its
 *    width; it is emitted as a JSON integer, like +GTCCINFO's (see trap 1
 *    there).
 *
 * 3. NEIGHBOUR ROWS CARRY ONLY RADIO FIELDS. Their PLMN, TAC and CI are the
 *    unknown sentinels, so a neighbour is an EARFCN + PCI + signal observation.
 *    A sentinel is never emitted as a value.
 *
 * 4. A ROW CAN CARRY NO IDENTITY AT ALL. Sentinels, out-of-range values or
 *    empty fields ("+XMCI: 5,,,,,,,,,,,,,") can leave a row with neither a
 *    global identity (PLMN + cell ID) nor a PCI + EARFCN pair, the two keys
 *    Kismet places a cell on. Such a row is skipped rather than sent as an
 *    LTE observation of nothing.
 */

#define XMCI_LTE_FIELDS 14
#define XMCI_TYPE_LTE_SERVING 4
#define XMCI_TYPE_LTE_NEIGHBOUR 5

/* The longest MNC string a row may carry. */
#define XMCI_MNC_MAX 3

/*
 * Parse an AT+XMCI=1 response into cell_observation JSON objects.
 *
 * Returns the number of observations written; 0 when no LTE row was measured.
 */
static int parse_xmci(const char *response, char json_out[][JSON_BUF_MAX],
                      int max_obs) {
    char *resp_copy = strdup(response);
    if (!resp_copy) return 0;

    int obs_count = 0;
    char *saveptr = NULL;
    char *line = strtok_r(resp_copy, "\n", &saveptr);

    for (; line && obs_count < max_obs; line = strtok_r(NULL, "\n", &saveptr)) {
        while (*line == ' ' || *line == '\r') line++;
        size_t ll = strlen(line);
        while (ll > 0 && (line[ll - 1] == '\r' || line[ll - 1] == ' '))
            line[--ll] = '\0';

        if (strncmp(line, "+XMCI:", 6) != 0)
            continue;

        char *fields[32];
        char body_copy[512];
        strncpy(body_copy, line + 6, sizeof(body_copy) - 1);
        body_copy[sizeof(body_copy) - 1] = '\0';
        int nf = split_fields(body_copy, fields, 32);

        long type = 0;
        if (nf != XMCI_LTE_FIELDS || !parse_int(fields[0], &type) ||
            (type != XMCI_TYPE_LTE_SERVING && type != XMCI_TYPE_LTE_NEIGHBOUR))
            continue;

        long mcc_n = 0, mnc_n = 0, rsrp_idx = 0, rsrq_idx = 0, snr_v = 0;
        long rsrp = 0, rsrq = 0, snr = 0;
        unsigned long tac = 0, pci_u = 0, earfcn_u = 0;
        uint64_t cell_id = 0;

        int h_mcc = parse_int(fields[1], &mcc_n) && mcc_n > 0 && mcc_n <= 999;
        size_t mnc_len = strlen(fields[2]);
        int h_mnc = h_mcc && parse_int(fields[2], &mnc_n) && mnc_n >= 0 &&
                    mnc_n <= 999 && mnc_len <= XMCI_MNC_MAX;
        int h_tac = parse_hex(fields[3], &tac) && tac <= 0xFFFF && tac != 0xFFFE;
        int h_cell_id = parse_u64(fields[4], 16, &cell_id) && cell_id <= 0x0FFFFFFF;
        int h_pci = parse_hex(fields[5], &pci_u) && pci_u <= CELL_LTE_PCI_MAX;
        int h_earfcn = parse_hex(fields[6], &earfcn_u) && earfcn_u <= 262143 && earfcn_u != 0xFFFF;
        int h_ri = parse_int(fields[9], &rsrp_idx);
        int h_qi = parse_int(fields[10], &rsrq_idx);
        int h_sv = parse_int(fields[11], &snr_v);
        int h_rsrp = gtcc_rsrp_dbm(rsrp_idx, h_ri, &rsrp);
        int h_rsrq = gtcc_rsrq_db(rsrq_idx, h_qi, &rsrq);
        int h_snr = gtcc_rssnr_db(snr_v, h_sv, &snr);

        /* Trap 4: a row places a cell only by PLMN + cell ID or PCI + EARFCN */
        if (!(h_mcc && h_mnc && h_cell_id && cell_id > 0) && !(h_pci && h_earfcn))
            continue;

        /* sized for any long so newer compilers can't see a truncation; values are 0..999 */
        char mcc_buf[24] = "", mnc_buf[24] = "";
        const char *mcc = NULL, *mnc_str = NULL;
        if (h_mcc) {
            snprintf(mcc_buf, sizeof mcc_buf, "%03ld", mcc_n);
            mcc = mcc_buf;
        }
        /* Trap 2: a two- or three-digit MNC is taken at its printed width. */
        if (h_mnc && mnc_len >= 2) {
            snprintf(mnc_buf, sizeof mnc_buf, "%0*ld", (int) mnc_len, mnc_n);
            mnc_str = mnc_buf;
        }

        int is_serving = type == XMCI_TYPE_LTE_SERVING;
        build_cell_json(json_out[obs_count], JSON_BUF_MAX,
                        "LTE", NULL,
                        mcc, mnc_str,
                        cell_id, h_cell_id, (long) pci_u, h_pci,
                        tac, h_tac, (long) earfcn_u, h_earfcn,
                        0, 0, 0, 0,
                        rsrp, h_rsrp, rsrq, h_rsrq,
                        0, 0, 0, 0,
                        is_serving ? "serving" : "observation",
                        is_serving, NULL);
        if (h_mnc && !mnc_str)
            cell_json_add_long(json_out[obs_count], JSON_BUF_MAX, "mnc", mnc_n);
        if (h_snr)
            cell_json_add_long(json_out[obs_count], JSON_BUF_MAX, "snr", snr);
        obs_count++;
    }

    free(resp_copy);
    return obs_count;
}
