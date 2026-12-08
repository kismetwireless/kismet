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

/* Sierra Wireless AT!GSTATUS? serving-cell decode core.
 *
 * Same contract as cellat_qeng.inc: pure string -> string, no I/O,
 * #included by capture_cell_at.c and by test_cellat_gstatus.c. Requires
 * JSON_BUF_MAX and the helpers in cellat_qeng.inc (parse_int, parse_hex,
 * plmn_split_dash, plmn_field, build_cell_json), so it must be included AFTER
 * that file. The AT!NRPCI? / AT!LTEINFO? follow-up for the PCI is sent by the
 * caller and its reply passed in.
 *
 * Sierra EM9190/EM919x:
 *   "EM9 Series AT Command Reference" Rev.14, 2026-01-01
 *
 * The response is a multi-line key-value format with tab/space delimiters.
 * Fields vary by RAT (LTE vs NR5G). Key fields are extracted by searching
 * for known labels in the full response text.
 *
 * Example NR5G SA response:
 *   !GSTATUS:
 *   Current Time:  423212         Temperature: 36
 *   System mode:   NR5G           PS state:    Not attached
 *   NR5G TAC:        1a2b00       NR5G Cell ID:    1A2B9D138 (7025054008)
 *   NR5G MCC-MNC:    001-001
 *   NR5G band:       n41          NR5G Carrier ID: 0
 *   NR5G dl bw:      20 MHz
 *   NR5G Rx chan:    499200
 *   NR5G RSRP (dBm): -104        NR5G RSRQ (dB):  -15
 *   NR5G SINR (dB):   0.5
 *
 * The older MDM9x15 / MDM9x30 modules (EM7305, EM7455, MC7455) label the LTE
 * serving cell differently: "LTE bw:" instead of "LTE dl bw:", and RSRP as
 * "RSRP (dBm):" instead of "PCC Rx0 RSRP:". The MDM9x30 writes one per receive
 * branch, beside "PCC RxM RSSI:" and "PCC RxD RSSI:"; the MDM9x15 writes one,
 * at the start of its line. Both spellings are read. RSRQ may carry a decimal
 * ("-8.0" on the MDM9x30).
 *
 * "System mode:" names the RAT the modem is on. Only LTE (also as the EN-DC
 * anchor) and NR5G carry the fields below; in GSM or WCDMA the reply still has
 * a "Cell ID:", so an LTE observation built from it would be a 2G/3G cell
 * reported as LTE with nothing but that ID. Such a reply yields nothing.
 */

/*
 * Extract a whitespace-delimited token after a label in a multiline response.
 * Copies the token to a NUL-terminated buffer for safe parsing.
 * Returns pointer to static buffer, or NULL if label not found.
 */
static const char *extract_gstatus_field(const char *response, const char *label) {
    static char field_buf[64];
    const char *p = strstr(response, label);
    if (!p) return NULL;
    p += strlen(label);
    while (*p == ' ' || *p == '\t') p++;
    int i = 0;
    while (p[i] && p[i] != ' ' && p[i] != '\t' && p[i] != '\r' && p[i] != '\n'
           && i < (int)sizeof(field_buf) - 1)
        field_buf[i] = p[i], i++;
    field_buf[i] = '\0';
    return field_buf;
}

/*
 * As extract_gstatus_field(), for an LTE label that is also the tail of an
 * NR5G one ("RSRP (dBm):" in "NR5G RSRP (dBm):", "TAC:" in "NR5G TAC:"):
 * skip the occurrences that belong to the NR5G label.
 */
static const char *extract_gstatus_lte_field(const char *response, const char *label) {
    const char *p = response;
    size_t label_len = strlen(label);
    while ((p = strstr(p, label)) != NULL) {
        if (p - response >= 5 && strncmp(p - 5, "NR5G ", 5) == 0) {
            p += label_len;
            continue;
        }
        return extract_gstatus_field(p, label);
    }
    return NULL;
}

/*
 * A signal value: an integer, or a decimal truncated toward zero ("-8.0",
 * "18.2"). Returns 1 if `s` starts with a number within +/-GSTATUS_DB_MAX;
 * anything else (out of range, nan, inf) is taken as not present.
 */
#define GSTATUS_DB_MAX 200

static int gstatus_parse_num(const char *s, long *out) {
    long l;
    if (parse_int(s, &l)) {
        if (l < -GSTATUS_DB_MAX || l > GSTATUS_DB_MAX)
            return 0;
        *out = l;
        return 1;
    }
    char *end;
    double v = strtod(s, &end);
    if (end == s)
        return 0;
    /* also false for nan */
    if (!(v >= -GSTATUS_DB_MAX && v <= GSTATUS_DB_MAX))
        return 0;
    *out = (long) v;
    return 1;
}

/*
 * The LTE RSRP of an MDM9x15/9x30 reply: the highest "RSRP (dBm):" outside
 * the NR5G lines. The MDM9x30 lists one per receive branch (RxM, RxD); TS
 * 36.214 5.1.1 has the reported RSRP of a UE with receiver diversity no lower
 * than that of any single branch. On an EM7455 the !LTEINFO serving RSRP
 * matched the stronger branch. Returns 1 if one was found.
 */
static int gstatus_lte_branch_rsrp(const char *response, long *out) {
    const char *label = "RSRP (dBm):";
    size_t label_len = strlen(label);
    const char *p = response;
    int have = 0;
    while ((p = strstr(p, label)) != NULL) {
        if (!(p - response >= 5 && strncmp(p - 5, "NR5G ", 5) == 0)) {
            const char *f = extract_gstatus_field(p, label);
            long v;
            if (f && gstatus_parse_num(f, &v) && (!have || v > *out)) {
                *out = v;
                have = 1;
            }
        }
        p += label_len;
    }
    return have;
}

/*
 * The decimal in parentheses after a Cell ID label ("Cell ID:    01a2b302
 * (27439874)"), on the label's own line. In LTE mode "Cell ID:" occurrences
 * that are the tail of "NR5G Cell ID:" are skipped. Returns 1 if found.
 */
static int gstatus_cell_id(const char *response, int is_nr, uint64_t *out) {
    const char *label = is_nr ? "NR5G Cell ID:" : "Cell ID:";
    size_t label_len = strlen(label);
    const char *p = response;
    while ((p = strstr(p, label)) != NULL) {
        if (!is_nr && p - response >= 5 && strncmp(p - 5, "NR5G ", 5) == 0) {
            p += label_len;
            continue;
        }
        break;
    }
    if (p == NULL)
        return 0;
    p += label_len;
    size_t line_len = strcspn(p, "\r\n");
    const char *paren = memchr(p, '(', line_len);
    if (paren == NULL)
        return 0;
    paren++;
    const char *eol = p + line_len;
    while (paren < eol && (*paren == ' ' || *paren == '\t'))
        paren++;
    char cid_buf[32];
    int bi = 0;
    while (paren + bi < eol && paren[bi] != ')' && bi < (int)sizeof(cid_buf) - 1)
        cid_buf[bi] = paren[bi], bi++;
    cid_buf[bi] = '\0';
    return parse_u64(cid_buf, 10, out);
}

/*
 * The RAT of a !GSTATUS reply: "NR" for NR5G, "LTE" for LTE or an EN-DC
 * anchor, NULL for any other mode (GSM, WCDMA, no service, ...). A reply
 * without a "System mode:" line is taken as LTE, as before.
 */
static const char *gstatus_rat(const char *response) {
    const char *f = extract_gstatus_field(response, "System mode:");
    if (f == NULL)
        return "LTE";
    if (strstr(f, "NR5G"))
        return "NR";
    if (strstr(f, "LTE") || strstr(f, "ENDC") || strstr(f, "EN-DC"))
        return "LTE";
    return NULL;
}

/*
 * Decode a !GSTATUS reply into one serving-cell observation. `follow` is the
 * reply to AT!NRPCI? (NR) or AT!LTEINFO? (LTE), or NULL; it supplies the PCI
 * and, for LTE, the MCC/MNC when !GSTATUS has none. Returns the number of
 * observations written (0 or 1).
 */
static int parse_gstatus_reply(const char *response, const char *follow,
                               char json_out[][JSON_BUF_MAX], int max_obs) {
    if (max_obs < 1) return 0;

    const char *rat = gstatus_rat(response);
    if (rat == NULL)
        return 0;
    int is_nr = (strcmp(rat, "NR") == 0);

    const char *mcc = NULL, *mnc = NULL;   /* as-broadcast digit strings */
    char mcc_buf[8] = "", mnc_buf[8] = "";
    long rsrp = 0, rsrq = 0, band = 0, bandwidth = 0;
    unsigned long tac = 0;
    uint64_t cell_id = 0;
    long earfcn = 0, pci = -1;
    int h_rsrp = 0, h_rsrq = 0, h_band = 0;
    int h_tac = 0, h_cell_id = 0, h_earfcn = 0, h_pci = 0;
    int h_bandwidth = 0, h_sinr = 0;
    long sinr = 0;
    const char *f;

    /* Parse MCC-MNC (format: "001-001") */
    f = is_nr ? extract_gstatus_field(response, "NR5G MCC-MNC:")
              : extract_gstatus_lte_field(response, "MCC-MNC:");
    if (f) {
        char mcc_mnc_buf[16];
        strncpy(mcc_mnc_buf, f, sizeof(mcc_mnc_buf) - 1);
        mcc_mnc_buf[sizeof(mcc_mnc_buf) - 1] = '\0';
        /* "001-001" split, preserving the broadcast digit count */
        if (plmn_split_dash(mcc_mnc_buf, mcc_buf, sizeof mcc_buf,
                            mnc_buf, sizeof mnc_buf)) {
            mcc = mcc_buf;
            mnc = mnc_buf;
        }
    }

    /* Cell ID: "... Cell ID:    1A2B9D138 (7025054008)" — use decimal in parens */
    h_cell_id = gstatus_cell_id(response, is_nr, &cell_id);

    /* TAC (hex) */
    f = is_nr ? extract_gstatus_field(response, "NR5G TAC:")
              : extract_gstatus_lte_field(response, "TAC:");
    if (f) h_tac = parse_hex(f, &tac);

    /* Band: "n41" or "B66" */
    f = extract_gstatus_field(response, is_nr ? "NR5G band:" : "LTE band:");
    if (f) {
        const char *bp = f;
        if (*bp == 'n' || *bp == 'N' || *bp == 'B' || *bp == 'b') bp++;
        h_band = parse_int(bp, &band);
    }

    /* DL bandwidth: "LTE dl bw:" on EM919x, "LTE bw:" on MDM9x15/9x30 */
    if (is_nr) {
        f = extract_gstatus_field(response, "NR5G dl bw:");
    } else {
        f = extract_gstatus_field(response, "LTE dl bw:");
        if (!f) f = extract_gstatus_field(response, "LTE bw:");
    }
    if (f) h_bandwidth = parse_int(f, &bandwidth);

    /* Rx channel (EARFCN / NR-ARFCN) */
    f = extract_gstatus_field(response, is_nr ? "NR5G Rx chan:" : "LTE Rx chan:");
    if (f) h_earfcn = parse_int(f, &earfcn);

    /* RSRP: "NR5G RSRP (dBm):" for NR; "PCC Rx0 RSRP:" on EM919x, else the
     * strongest "RSRP (dBm):" branch on MDM9x15/9x30 for LTE */
    if (is_nr) {
        f = extract_gstatus_field(response, "NR5G RSRP (dBm):");
        if (f) h_rsrp = gstatus_parse_num(f, &rsrp);
    } else {
        f = extract_gstatus_field(response, "PCC Rx0 RSRP:");
        if (f)
            h_rsrp = gstatus_parse_num(f, &rsrp);
        else
            h_rsrp = gstatus_lte_branch_rsrp(response, &rsrp);
    }

    /* RSRQ — may be fractional (e.g. "-8.0"), truncate to integer */
    f = is_nr ? extract_gstatus_field(response, "NR5G RSRQ (dB):")
              : extract_gstatus_lte_field(response, "RSRQ (dB):");
    if (f) h_rsrq = gstatus_parse_num(f, &rsrq);

    /* SINR — may be fractional (e.g. "0.5"), truncate to integer */
    f = is_nr ? extract_gstatus_field(response, "NR5G SINR (dB):")
              : extract_gstatus_lte_field(response, "SINR (dB):");
    if (f) h_sinr = gstatus_parse_num(f, &sinr);

    /* PCI — from AT!NRPCI? (NR) or AT!LTEINFO? serving line (LTE) */
    if (follow != NULL) {
        if (is_nr) {
            f = extract_gstatus_field(follow, "!NRPCI:");
            if (f) h_pci = parse_int(f, &pci);
        } else if (strstr(follow, "Serving:")) {
            /* LTE — parse AT!LTEINFO? serving line for PCI and MCC/MNC.
             *
             * EM9 Series AT Command Reference Rev.14, 2026-01-01:
             * Serving line format (space-delimited, after header):
             *   EARFCN MCC MNC TAC CID(hex) Bd D U SNR PCI RSRQ RSRP RSSI RXLV
             *
             * Example:
             *   66436 001 001 6699 01A2B302 66 5 5 -1 1 -14.9 -103.3 -66.6 20
             */
            /* Find the data line after "Serving:" header line */
            const char *serving = strstr(follow, "Serving:");
            const char *data_line = NULL;
            if (serving) {
                /* Skip to next line */
                const char *nl = strchr(serving, '\n');
                if (nl) {
                    data_line = nl + 1;
                    while (*data_line == ' ') data_line++;
                }
            }
            if (data_line && *data_line && strncmp(data_line, "IntraFreq", 9) != 0) {
                /* Parse space-delimited serving line */
                char srv_copy[512];
                strncpy(srv_copy, data_line, sizeof(srv_copy) - 1);
                srv_copy[sizeof(srv_copy) - 1] = '\0';
                /* Truncate at newline */
                char *nl2 = strchr(srv_copy, '\n');
                if (nl2) *nl2 = '\0';

                /* Split on whitespace */
                char *fields[20];
                int nf = 0;
                char *tok = strtok(srv_copy, " \t");
                while (tok && nf < 20) {
                    fields[nf++] = tok;
                    tok = strtok(NULL, " \t");
                }
                /* EARFCN MCC MNC TAC CID Bd D U SNR PCI RSRQ RSRP RSSI RXLV */
                /*   0     1   2   3   4  5  6 7  8   9   10   11   12   13  */
                if (nf >= 10) {
                    /* fall back to the QSCAN-style columns, copying into
                     * the function-scope buffers so the pointer outlives
                     * this local field split */
                    if (!mcc && plmn_field(fields[1])) {
                        snprintf(mcc_buf, sizeof mcc_buf, "%s", fields[1]);
                        mcc = mcc_buf;
                    }
                    if (!mnc && plmn_field(fields[2])) {
                        snprintf(mnc_buf, sizeof mnc_buf, "%s", fields[2]);
                        mnc = mnc_buf;
                    }
                    h_pci = parse_int(fields[9], &pci);
                }
            }
        }
    }

    build_cell_json(json_out[0], JSON_BUF_MAX,
                    rat, NULL,
                    mcc, mnc,
                    cell_id, h_cell_id, pci, h_pci,
                    tac, h_tac, earfcn, h_earfcn,
                    band, h_band, bandwidth, h_bandwidth,
                    rsrp, h_rsrp, rsrq, h_rsrq,
                    sinr, h_sinr, 0, 0,
                    "serving", 1, NULL);
    return 1;
}
