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
 * ("-8.0" on the MDM9x30). The MDM9x50 modules (EM7565, EM7511, MC7411) and early
 * EM919x firmware write it as "PCC RxM RSRP:" and "PCC RxD RSRP:".
 *
 * Early EM919x firmware puts the frequency range in three NR5G labels:
 * "NR5G(Sub6) band:", "NR5G(Sub6) bw:" and "NR5G(Sub6) Rx chan:". It prints
 * neither TAC nor cell ID, so the cell is known by its AT!NRPCI? reply.
 *
 * Netgear firmware on Sierra modules (AirCard 791L "NTG9X35C", Nighthawk
 * MR1100 "NTG9X50C") prints TAC and cell ID in decimal, with no hex form, and
 * SINR as "RSSNR". The MR1100 writes the serving cell under a "PCC:" header
 * line and each aggregated carrier under "SCC1:", "SCC2:", ..., which repeat
 * the band, channel and signal labels; the reply is cut at the first SCC
 * header, so only the serving cell is read. The PCC block is left out when no
 * cell is camped. The 791L appends "(cell 1)" to its serving-cell labels
 * ("LTE band (cell 1):", "RSRP (cell 1) (dBm):"). Both name the PCI
 * ("Physical Cell ID:", "Phy Cell ID (cell 1):"), and neither answers
 * AT!LTEINFO?. "RSSNR (" marks the Netgear layout.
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
static const char *extract_gstatus_field_skip(const char *response, const char *label,
                                              const char *skip) {
    const char *p = response;
    size_t label_len = strlen(label), skip_len = strlen(skip);
    while ((p = strstr(p, label)) != NULL) {
        if ((size_t)(p - response) >= skip_len && strncmp(p - skip_len, skip, skip_len) == 0) {
            p += label_len;
            continue;
        }
        return extract_gstatus_field(p, label);
    }
    return NULL;
}

static const char *extract_gstatus_lte_field(const char *response, const char *label) {
    return extract_gstatus_field_skip(response, label, "NR5G ");
}

/* Netgear firmware: TAC and cell ID in decimal, SINR as "RSSNR". */
static int gstatus_is_ntg(const char *response) {
    return strstr(response, "RSSNR (") != NULL;
}

/*
 * The first secondary-carrier header of a Netgear reply: a line that is only
 * "SCC<n>:". Everything from there on belongs to an aggregated carrier, not
 * to the serving cell. NULL if there is none.
 */
static const char *gstatus_scc_header(const char *response) {
    const char *p = response;
    while ((p = strstr(p, "SCC")) != NULL) {
        if (p == response || p[-1] == '\n') {
            const char *q = p + 3;
            if (*q >= '0' && *q <= '9') {
                while (*q >= '0' && *q <= '9') q++;
                if (*q == ':') {
                    q++;
                    while (*q == ' ' || *q == '\t') q++;
                    if (*q == '\r' || *q == '\n' || *q == '\0')
                        return p;
                }
            }
        }
        p += 3;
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
 * The LTE RSRP of a reply that lists one per receive branch: the highest of
 * "RSRP (dBm):" (MDM9x15/9x30) outside the NR5G lines, "PCC RxM RSRP:" and
 * "PCC RxD RSRP:" (MDM9x50, early EM919x). TS 36.214 5.1.1 has the reported RSRP
 * of a UE with receiver diversity no lower than that of any single branch. On
 * an EM7455 the !LTEINFO serving RSRP matched the stronger branch. A branch
 * with no measurement prints 0, which is not a reading. Returns 1 if one was
 * found.
 */
static int gstatus_lte_branch_rsrp(const char *response, long *out) {
    static const char *const labels[] = { "RSRP (dBm):", "PCC RxM RSRP:", "PCC RxD RSRP:" };
    int have = 0;
    for (size_t i = 0; i < sizeof(labels) / sizeof(labels[0]); i++) {
        const char *p = response;
        while ((p = strstr(p, labels[i])) != NULL) {
            if (!(p - response >= 5 && strncmp(p - 5, "NR5G ", 5) == 0)) {
                const char *f = extract_gstatus_field(p, labels[i]);
                long v;
                if (f && gstatus_parse_num(f, &v) && v < 0 && (!have || v > *out)) {
                    *out = v;
                    have = 1;
                }
            }
            p += strlen(labels[i]);
        }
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
 * A tracking area code that names one. TS 23.003 19.4.2.3 and 28.6 reserve
 * all-zeros and the last-but-one value for "no valid TAC"; a module without a
 * cell also prints all-ones. A longer value (16 bits in LTE, 24 in NR) is no TAC.
 */
static int gstatus_tac_ok(int is_nr, unsigned long tac) {
    return tac > 0 && tac < (is_nr ? 0xFFFFFEUL : 0xFFFEUL);
}

/*
 * A channel number that names one. A module that does not know the channel
 * prints 0, on which no carrier can be centred, or all-ones in 16 or 32 bits;
 * 65535 is in no LTE or NR band. The top is the last NR-ARFCN (TS 38.104).
 */
static int gstatus_chan_ok(long chan) {
    return chan > 0 && chan != 0xFFFF && chan <= 3279165;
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
 * and, for LTE, the MCC/MNC and the channel when !GSTATUS has none. A reply with no PCI, cell
 * ID or TAC names no cell and yields nothing, whatever else it prints: with no
 * service a module still writes "1.4 MHz", channel 0 or a leftover signal
 * value. Returns the number of observations written (0 or 1).
 *
 * parse_gstatus_reply() below cuts a Netgear reply at its first SCC header
 * and hands the rest to this function.
 */
static int parse_gstatus_serving(const char *response, const char *follow,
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
    int ntg = !is_nr && gstatus_is_ntg(response);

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

    /* Netgear: the cell ID is a bare decimal, "LTE Cell ID:" or
     * "Cell ID (cell 1):" (not the "Phy Cell ID (cell 1):" PCI line). */
    if (ntg) {
        f = extract_gstatus_field(response, "LTE Cell ID:");
        if (!f) f = extract_gstatus_field_skip(response, "Cell ID (cell 1):", "Phy ");
        if (f) h_cell_id = parse_u64(f, 10, &cell_id);
    } else {
        /* Cell ID: hex, then the decimal in parens, which is the one read */
        h_cell_id = gstatus_cell_id(response, is_nr, &cell_id);
    }

    /* TAC: hex ("1234 (4660)"); decimal on Netgear */
    f = is_nr ? extract_gstatus_field(response, "NR5G TAC:")
              : extract_gstatus_lte_field(response, "TAC:");
    if (f && ntg) {
        long v;
        if (parse_int(f, &v) && v >= 0) {
            tac = (unsigned long)v;
            h_tac = 1;
        }
    } else if (f) {
        h_tac = parse_hex(f, &tac);
    }

    /* Band: "n41" or "B66" */
    f = extract_gstatus_field(response, is_nr ? "NR5G band:" : "LTE band:");
    if (!f)
        f = extract_gstatus_field(response, is_nr ? "NR5G(Sub6) band:" : "LTE band (cell 1):");
    if (f) {
        const char *bp = f;
        if (*bp == 'n' || *bp == 'N' || *bp == 'B' || *bp == 'b') bp++;
        h_band = parse_int(bp, &band) && band >= 1 && band <= 1024;
    }

    /* DL bandwidth: "LTE dl bw:" on EM919x, "LTE bw:" on MDM9x15/9x30 */
    if (is_nr) {
        f = extract_gstatus_field(response, "NR5G dl bw:");
        if (!f) f = extract_gstatus_field(response, "NR5G(Sub6) bw:");
    } else {
        f = extract_gstatus_field(response, "LTE dl bw:");
        if (!f) f = extract_gstatus_field(response, "LTE bw:");
        if (!f) f = extract_gstatus_field(response, "LTE bw (cell 1):");
    }
    if (f) h_bandwidth = parse_int(f, &bandwidth) && bandwidth >= 1 && bandwidth <= 400;

    /* Rx channel (EARFCN / NR-ARFCN) */
    f = extract_gstatus_field(response, is_nr ? "NR5G Rx chan:" : "LTE Rx chan:");
    if (!f)
        f = extract_gstatus_field(response,
                                  is_nr ? "NR5G(Sub6) Rx chan:" : "LTE Rx chan (cell 1):");
    if (f) h_earfcn = parse_int(f, &earfcn) && gstatus_chan_ok(earfcn);

    /* RSRP: "NR5G RSRP (dBm):" for NR; "PCC Rx0 RSRP:" on EM919x, else the
     * strongest receive branch on the older modules for LTE */
    if (is_nr) {
        f = extract_gstatus_field(response, "NR5G RSRP (dBm):");
        if (f) h_rsrp = gstatus_parse_num(f, &rsrp);
    } else {
        f = extract_gstatus_field(response, "PCC Rx0 RSRP:");
        if (f)
            h_rsrp = gstatus_parse_num(f, &rsrp);
        else
            h_rsrp = gstatus_lte_branch_rsrp(response, &rsrp);
        if (!h_rsrp) {
            f = extract_gstatus_field(response, "RSRP (cell 1) (dBm):");
            if (f) h_rsrp = gstatus_parse_num(f, &rsrp);
        }
    }

    /* RSRQ — may be fractional (e.g. "-8.0"), truncate to integer */
    f = is_nr ? extract_gstatus_field(response, "NR5G RSRQ (dB):")
              : extract_gstatus_lte_field(response, "RSRQ (dB):");
    if (!f && !is_nr) f = extract_gstatus_field(response, "RSRQ (cell 1) (dB):");
    if (f) h_rsrq = gstatus_parse_num(f, &rsrq);

    /* SINR — may be fractional (e.g. "0.5"), truncate to integer; "RSSNR"
     * on Netgear */
    f = is_nr ? extract_gstatus_field(response, "NR5G SINR (dB):")
              : extract_gstatus_lte_field(response, "SINR (dB):");
    if (!f && ntg) f = extract_gstatus_field(response, "RSSNR (dB):");
    if (!f && ntg) f = extract_gstatus_field(response, "RSSNR (cell 1) (dB):");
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
                /* With no serving cell the line is still printed: an all-ones
                 * channel, and a PCI of 0 that is not a PCI */
                uint64_t srv_chan;
                const int no_cell = nf > 0 && parse_u64(fields[0], 10, &srv_chan) &&
                                    (srv_chan == 0xFFFFFFFFUL || srv_chan == 0xFFFF);
                if (nf >= 10 && !no_cell) {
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
                    /* The channel, if both replies name the same cell: the
                     * module may have moved between the two commands */
                    uint64_t srv_cid;
                    if (!h_earfcn && h_cell_id && parse_u64(fields[4], 16, &srv_cid) &&
                        srv_cid == cell_id)
                        h_earfcn = parse_int(fields[0], &earfcn) && gstatus_chan_ok(earfcn);
                }
            }
        }
    }

    /* Netgear names the serving PCI in the reply itself */
    if (ntg && !h_pci) {
        f = extract_gstatus_field(response, "Physical Cell ID:");
        if (!f) f = extract_gstatus_field(response, "Phy Cell ID (cell 1):");
        if (f) h_pci = parse_int(f, &pci);
    }

    h_pci = h_pci && cell_pci_ok(rat, pci);
    h_cell_id = h_cell_id && cell_id > 0 && cell_id <= cell_id_max(rat);
    h_tac = h_tac && gstatus_tac_ok(is_nr, tac);
    if (!h_pci && !h_cell_id && !h_tac)
        return 0;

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

/*
 * Decode a !GSTATUS reply; see parse_gstatus_serving(). A Netgear reply in
 * carrier aggregation repeats the band, channel and signal labels for each
 * secondary carrier after an "SCC<n>:" header, so it is cut there first:
 * otherwise the strongest-branch RSRP could be a secondary carrier's.
 */
static int parse_gstatus_reply(const char *response, const char *follow,
                               char json_out[][JSON_BUF_MAX], int max_obs) {
    const char *scc = gstatus_scc_header(response);
    if (scc == NULL)
        return parse_gstatus_serving(response, follow, json_out, max_obs);

    size_t len = (size_t)(scc - response);
    char *pcc = malloc(len + 1);
    if (pcc == NULL)
        return 0;
    memcpy(pcc, response, len);
    pcc[len] = '\0';
    int n = parse_gstatus_serving(pcc, follow, json_out, max_obs);
    free(pcc);
    return n;
}
