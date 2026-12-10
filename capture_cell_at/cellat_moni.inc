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

/* Telit AT#MONI decode core.
 *
 * Same contract as cellat_qeng.inc: pure string -> string, no globals, no I/O,
 * #included by capture_cell_at.c and by test_cellat_moni.c. Requires
 * JSON_BUF_MAX and the helpers in cellat_qeng.inc (parse_int, parse_hex,
 * parse_u64, plmn_field, build_cell_json), so it must be included AFTER that
 * file.
 */

/* Longest "Key:Value" value the numeric extractors take; a 64-bit value in
 * decimal is 20 digits plus a sign. */
#define MONI_KV_VAL_MAX 32

/* Copy the space/EOL-terminated value after `key` into `out`. The key must
 * start a token, so "Id:" never matches inside a longer token (a network
 * name such as "XId:9"). Returns 1 iff the key is present and its whole
 * value fits `out`; a value that would be cut short is refused, since a
 * prefix of a number is another number. Used for PLMN components whose
 * broadcast digit count must be preserved, and by the numeric extractors
 * below. */
static int extract_kv_str(const char *str, const char *key, char *out, size_t out_sz) {
    if (out_sz == 0)
        return 0;
    out[0] = '\0';
    const char *p = strstr(str, key);
    while (p && p != str && p[-1] != ' ')
        p = strstr(p + 1, key);
    if (!p) return 0;
    p += strlen(key);
    size_t i = 0;
    while (p[i] && p[i] != ' ' && p[i] != '\r' && p[i] != '\n') {
        if (i >= out_sz - 1) {
            out[0] = '\0';
            return 0;
        }
        out[i] = p[i];
        i++;
    }
    out[i] = '\0';
    return 1;
}

/* A decimal "Key:Value" value, e.g. "RSRP:-102"; see parse_int. */
static int extract_kv_int(const char *str, const char *key, long *out) {
    char val[MONI_KV_VAL_MAX];
    if (!extract_kv_str(str, key, val, sizeof(val)))
        return 0;
    return parse_int(val, out);
}

/* A hex "Key:Value" value, e.g. "TAC:1A2B"; see parse_hex. */
static int extract_kv_hex(const char *str, const char *key, unsigned long *out) {
    char val[MONI_KV_VAL_MAX];
    if (!extract_kv_str(str, key, val, sizeof(val)))
        return 0;
    return parse_hex(val, out);
}

/* PWR:<n>dbm, the received power (RSSI). The unit may be missing; anything
 * outside what a receiver can report is no reading. */
#define MONI_PWR_MIN_DBM (-150)
#define MONI_PWR_MAX_DBM 0

static int extract_moni_pwr(const char *str, long *out) {
    char val[MONI_KV_VAL_MAX];
    if (!extract_kv_str(str, "PWR:", val, sizeof(val)))
        return 0;
    size_t n = strlen(val);
    if (n > 3 && (val[n - 3] | 0x20) == 'd' && (val[n - 2] | 0x20) == 'b' &&
        (val[n - 1] | 0x20) == 'm')
        val[n - 3] = '\0';
    long v = 0;
    if (!parse_int(val, &v) || v < MONI_PWR_MIN_DBM || v > MONI_PWR_MAX_DBM)
        return 0;
    *out = v;
    return 1;
}

/* The hex value after `key` as a 64-bit integer; see parse_u64. */
static int extract_kv_hex64(const char *str, const char *key, uint64_t *out) {
    char val[MONI_KV_VAL_MAX];
    if (!extract_kv_str(str, key, val, sizeof(val)))
        return 0;
    return parse_u64(val, 16, out);
}

/*
 * Parse Telit AT#MONI response.
 *
 * Telit LM960/LM960A18:
 *   "LM960 Series AT Command Reference Guide" Rev.8, 2022-03-21, §5.6.1.24
 *
 * Serving cell format (AT#MONI=0 then AT#MONI):
 *   #MONI: <netname> RSRP:<rsrp> RSRQ:<rsrq> TAC:<tac> Id:<id> EARFCN:<earfcn> PWR:<dBm>dbm DRX:<drx>
 *   #MONI: Cc:<cc> Nc:<nc> RSRP:<rsrp> RSRQ:<rsrq> TAC:<tac> Id:<id> EARFCN:<earfcn> PWR:<dBm>dbm DRX:<drx>
 *
 * Neighbor cell format (AT#MONI=1 or AT#MONI=2 then AT#MONI):
 *   #MONI: RSRP:<rsrp> RSRQ:<rsrq> Id:<id> EARFCN:<earfcn> PWR:<dBm>dbm
 *
 * Id is cell ID in hex for serving, PCI in hex for neighbors.
 */
static int parse_moni(const char *response, char json_out[][JSON_BUF_MAX],
                      int max_obs, int is_serving) {
    char *resp_copy = strdup(response);
    if (!resp_copy) return 0;

    int obs_count = 0;
    char *saveptr = NULL;
    char *line = strtok_r(resp_copy, "\n", &saveptr);

    while (line && obs_count < max_obs) {
        while (*line == ' ') line++;

        if (strncmp(line, "#MONI:", 6) != 0) {
            line = strtok_r(NULL, "\n", &saveptr);
            continue;
        }

        char *body = line + 6;
        while (*body == ' ') body++;

        long rsrp = 0, rsrq = 0, rssi = 0, earfcn = 0;
        const char *mcc = NULL, *mnc = NULL;   /* as-broadcast digit strings */
        char mcc_buf[8] = "", mnc_buf[8] = "";
        unsigned long tac = 0;
        uint64_t cell_id = 0;
        long pci = 0;
        int h_rsrp = 0, h_rsrq = 0, h_rssi = 0, h_earfcn = 0;
        int h_tac = 0, h_cell_id = 0, h_pci = 0;
        char *operator_name = NULL;
        char name_buf[64];

        /* Extract key:value pairs from the space-delimited response.
         * Cc:/Nc: are the MCC/MNC -- keep the broadcast digit count. */
        if (extract_kv_str(body, "Cc:", mcc_buf, sizeof mcc_buf) && plmn_field(mcc_buf))
            mcc = mcc_buf;
        if (extract_kv_str(body, "Nc:", mnc_buf, sizeof mnc_buf) && plmn_field(mnc_buf))
            mnc = mnc_buf;
        h_rsrp = extract_kv_int(body, "RSRP:", &rsrp);
        h_rsrq = extract_kv_int(body, "RSRQ:", &rsrq);
        h_tac = extract_kv_hex(body, "TAC:", &tac);
        h_earfcn = extract_kv_int(body, "EARFCN:", &earfcn);
        h_rssi = extract_moni_pwr(body, &rssi);

        /* Id field: cell ID (hex) for serving, PCI (hex) for neighbors */
        uint64_t id_val = 0;
        if (extract_kv_hex64(body, "Id:", &id_val)) {
            if (is_serving) {
                cell_id = id_val;
                h_cell_id = 1;
            } else if (id_val <= CELL_LTE_PCI_MAX) {
                pci = (long)id_val;
                h_pci = 1;
            }
        }

        /* Network name: first token if it doesn't start with a known key */
        if (body[0] != '\0' && strncmp(body, "Cc:", 3) != 0 &&
            strncmp(body, "RSRP:", 5) != 0 && strncmp(body, "PSC:", 4) != 0) {
            /* Network name is the first space-delimited token */
            int ni = 0;
            while (body[ni] && body[ni] != ' ' && body[ni] != '\r' &&
                   ni < (int)sizeof(name_buf) - 1)
                name_buf[ni] = body[ni], ni++;
            name_buf[ni] = '\0';
            if (ni > 0)
                operator_name = name_buf;
        }

        const char *obs_type = is_serving ? "serving" : "observation";

        build_cell_json(json_out[obs_count], JSON_BUF_MAX,
                        "LTE", NULL,
                        mcc, mnc,
                        cell_id, h_cell_id, pci, h_pci,
                        tac, h_tac, earfcn, h_earfcn,
                        0, 0, 0, 0,
                        rsrp, h_rsrp, rsrq, h_rsrq,
                        0, 0, rssi, h_rssi,
                        obs_type, is_serving, operator_name);
        obs_count++;

        line = strtok_r(NULL, "\n", &saveptr);
    }

    free(resp_copy);
    return obs_count;
}
