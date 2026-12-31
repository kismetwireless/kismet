/*
 * cellat_std3gpp.inc -- standard 3GPP AT command decode cores (TS 27.007).
 *
 * Generic 3GPP support plus the AT+COPS=? PLMN scan. These are the
 * VENDOR-NEUTRAL fallback: a modem with no engineering command (no AT+QENG,
 * #RFSTS, AT+CPSI?, AT^SCELLINFO), or one whose engineering command stops
 * giving a serving cell, still answers these, so the source can place a
 * tower and a signal reading from any 3GPP-compliant modem.
 *
 * REQUIRES the shared helpers from cellat_qeng.inc (parse_int, parse_hex,
 * parse_u64, cell_id_max, strip_quotes, split_fields, plmn_split_mccmnc,
 * build_cell_json) and JSON_BUF_MAX -- include this file AFTER
 * cellat_qeng.inc, exactly as cellat_qscan.inc does.
 *
 * Each read has one decoder (stdat_*_decode) into a struct; the parse_* fns
 * and parse_generic_serving() build their observations from those, so the
 * single-command records and the merged serving record decode alike. Every
 * parse_* fn takes the raw AT response and fills json_out[][JSON_BUF_MAX]
 * with build_cell_json-shaped Cell observation objects, returning the count.
 * All emitted objects carry "observation_type" so phy_cell can attribute the
 * source command, and "is_serving" per the TS 27.007 semantics of the command.
 *
 * Ground truth: the shapes were captured live from
 * EG25-G (no SIM), LM960A18 (SIM, unregistered), RM520N-GL (SIM, 5G-SA,
 * registered). See the fixtures in test_cellat_std3gpp.c -- each keeps the
 * shape of a transcript, with synthetic operators. CESQ populated-signal
 * conversions are anchored to the TS 27.007 mapping tables (neither Quectel
 * supports CESQ; the LM960 was unregistered), and are flagged as such in the
 * test.
 */

#include <strings.h>

#include "cellat_generic.h"

/* --- <AcT> / COPS access-technology code -> canonical RAT string (TS 27.007
 * §7.3 <AcT>). Returns a string normalize_rat() also returns, or NULL for a
 * code we do not model. 11 (NR connected to 5GCN) is the value a real
 * RM520N-GL reports for 5G-SA.
 *
 * 8 is not modelled because it has two meanings: EC-GSM-IoT in the standard,
 * and LTE Cat-M on the Quectel BG95. The command it comes from can still tell:
 * a +CEREG read is always about an LTE cell. */
static const char *stdat_act_to_rat(long act) {
    switch (act) {
        case 0:  return "GSM";    /* GSM */
        case 1:  return "GSM";    /* GSM Compact */
        case 2:  return "WCDMA";  /* UTRAN */
        case 3:  return "GSM";    /* GSM w/EGPRS */
        case 4:  return "WCDMA";  /* UTRAN w/HSDPA */
        case 5:  return "WCDMA";  /* UTRAN w/HSUPA */
        case 6:  return "WCDMA";  /* UTRAN w/HSDPA and HSUPA */
        case 7:  return "LTE";    /* E-UTRAN */
        case 9:  return "LTE";    /* E-UTRAN (NB-S1 mode) */
        case 10: return "LTE";    /* E-UTRA connected to a 5GCN */
        case 11: return "NR";     /* NR connected to a 5GCN */
        case 12: return "NR";     /* NG-RAN */
        case 13: return "LTE";    /* E-UTRA-NR dual connectivity (LTE anchor) */
        default: return NULL;
    }
}

/* Widest location area per RAT: the 5GS TAC is 24 bits (TS 23.003 §19.4.2.3);
 * the LAC and the EPS TAC are 16. An unknown RAT gets 16, since only
 * +C5GREG reports the 24-bit form and it always names NR. */
static unsigned long stdat_area_max(const char *rat) {
    if (rat != NULL && strcmp(rat, "NR") == 0)
        return 0xFFFFFFUL;
    return 0xFFFFUL;
}

/* CSQ <rssi> index (TS 27.007 §8.5): 0 -> -113 dBm, step 2 dB, 31 -> -51 dBm.
 * 99 = not known/detectable; 100..199 extended (TD-SCDMA) not modelled here.
 * Returns 1 and sets *dbm on a mappable index, else 0. */
static int stdat_csq_rssi_dbm(long idx, long *dbm) {
    if (idx < 0 || idx > 31)
        return 0;
    *dbm = -113 + 2 * idx;
    return 1;
}

/* CESQ <rsrp> index (TS 36.133): 0 -> < -140 dBm, step 1 dB, 97 -> >= -44 dBm.
 * 255 = not known/detectable. */
static int stdat_cesq_rsrp_dbm(long idx, long *dbm) {
    if (idx < 0 || idx > 97)
        return 0;
    *dbm = -140 + idx;
    return 1;
}

/* CESQ <rsrq> index (TS 36.133): 0 -> < -19.5 dB, step 0.5 dB, 34 -> >= -3 dB.
 * build_cell_json stores rsrq as an integer dB, so we report the half-dB
 * mapping truncated to a whole dB: rsrq_dB = (idx - 40) / 2 (C integer
 * division). idx 34 -> -3, idx 30 -> -5, idx 20 -> -10. 255 = unknown. */
static int stdat_cesq_rsrq_db(long idx, long *db) {
    if (idx < 0 || idx > 34)
        return 0;
    *db = (idx - 40) / 2;
    return 1;
}

/* CESQ <ss_rsrp> index (TS 38.133): 1 dB steps, 0 -> < -156 dBm. 126 (>= -31
 * dBm) is above anything a modem receives, and is what some print for an NR
 * cell they have not measured; 255 = not known. Neither is a reading. */
static int stdat_cesq_ss_rsrp_dbm(long idx, long *dbm) {
    if (idx < 0 || idx > 125)
        return 0;
    *dbm = -156 + idx;
    return 1;
}

/* CESQ <ss_rsrq> (0 -> < -43 dB, 0..126) and <ss_sinr> (0 -> < -23 dB, 0..127)
 * indexes (TS 38.133), both in 0.5 dB steps and truncated as <rsrq> is */
static int stdat_cesq_ss_db(long idx, long max, long zero, long *db) {
    if (idx < 0 || idx > max)
        return 0;
    *db = (idx - zero) / 2;
    return 1;
}

/* CESQ <rxlev> index (TS 45.008 RXLEV): 0 -> < -110 dBm, step 1 dB,
 * 63 -> >= -48 dBm. Reported as an RSSI dBm. 99 = unknown. GSM-centric; on an
 * LTE/NR modem this field is almost always 99. */
static int stdat_cesq_rxlev_dbm(long idx, long *dbm) {
    if (idx < 0 || idx > 63)
        return 0;
    *dbm = -110 + idx;
    return 1;
}

/* Locate the value body of an AT response line beginning with `prefix`
 * (e.g. "+CSQ:"). Returns a pointer past the prefix + spaces into a private
 * strtok'd copy, or NULL. The caller owns `*heap` and must free it. */
static char *stdat_find_prefix_body(const char *response, const char *prefix,
                                    char **heap) {
    *heap = NULL;
    char *copy = strdup(response);
    if (!copy)
        return NULL;
    size_t plen = strlen(prefix);
    char *saveptr = NULL;
    char *line = strtok_r(copy, "\n", &saveptr);
    while (line) {
        while (*line == ' ' || *line == '\r')
            line++;
        if (strncmp(line, prefix, plen) == 0) {
            char *body = line + plen;
            while (*body == ' ')
                body++;
            /* trim trailing CR */
            char *cr = strchr(body, '\r');
            if (cr) *cr = '\0';
            *heap = copy;
            return body;
        }
        line = strtok_r(NULL, "\n", &saveptr);
    }
    free(copy);
    return NULL;
}

/* Split a body ("2,\"Operator A\",...") into fields on commas that are NOT
 * inside double quotes, then de-quote each. Distinct from split_fields (which
 * splits on every comma) because operator names may in principle contain a
 * comma. Returns the field count. */
static int stdat_split_quoted_fields(char *s, char **fields, int max_fields) {
    int count = 0;
    int in_q = 0;
    char *start = s;
    fields[count] = start;
    for (char *p = s; ; p++) {
        if (*p == '"') {
            in_q = !in_q;
        } else if ((*p == ',' && !in_q) || *p == '\0') {
            int last = (*p == '\0');
            *p = '\0';
            if (count < max_fields)
                fields[count] = start;
            count++;
            if (last || count >= max_fields)
                break;
            start = p + 1;
        }
    }
    for (int i = 0; i < count && i < max_fields; i++) {
        while (*fields[i] == ' ') fields[i]++;
        fields[i] = strip_quotes(fields[i]);
    }
    return count;
}

/* The read form of a registration reply starts "<n>,<stat>": <n> one digit
 * 0..5, <stat> one or two unquoted digits, spaces allowed after the comma.
 * The unsolicited form, which the modem sends once <n> is 1 or more, is
 * "<stat>[,\"<lac>\",...]": no comma, or a quoted second field. */
static int stdat_reg_read_shape(const char *s, size_t len) {
    if (len < 3 || s[0] < '0' || s[0] > '5' || s[1] != ',')
        return 0;
    size_t i = 2, digits = 0;
    while (i < len && s[i] == ' ')
        i++;
    while (i < len && s[i] >= '0' && s[i] <= '9' && digits < 3) {
        i++;
        digits++;
    }
    return digits >= 1 && digits <= 2 && (i == len || s[i] == ',');
}

/* Copy into buf the body of the first line of `response` that starts with
 * `prefix` and has the read form's shape, so an unsolicited +CxREG line that
 * landed in the reply is passed over. A line too long for buf is refused, not
 * cut. Returns 1 when found. */
static int stdat_reg_body(const char *response, const char *prefix,
                          char *buf, size_t buf_sz) {
    const size_t plen = strlen(prefix);
    const char *p = response;

    while (p != NULL && *p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t ll = nl != NULL ? (size_t)(nl - p) : strlen(p);
        const char *line = p;
        p = nl != NULL ? nl + 1 : NULL;

        while (ll > 0 && (*line == ' ' || *line == '\r')) {
            line++;
            ll--;
        }
        while (ll > 0 && (line[ll - 1] == '\r' || line[ll - 1] == ' '))
            ll--;
        if (ll < plen || strncmp(line, prefix, plen) != 0)
            continue;
        line += plen;
        ll -= plen;
        while (ll > 0 && *line == ' ') {
            line++;
            ll--;
        }
        if (ll >= buf_sz || !stdat_reg_read_shape(line, ll))
            continue;
        memcpy(buf, line, ll);
        buf[ll] = '\0';
        return 1;
    }
    return 0;
}

/* Drop the spaces after a field: some modems pad each one, unquoted */
static void stdat_trim_right(char *s) {
    size_t n = strlen(s);
    while (n > 0 && s[n - 1] == ' ')
        s[--n] = '\0';
}

/* 1 when the cell id is the fifth field and not the fourth. Some releases of
 * TS 27.007 have a <rac> in the +CEREG read: <tac>,<rac>,<ci>,<AcT>. A RAC is
 * one octet, two hex digits, or empty; and an <AcT> never has three digits, so
 * three or more hex digits after such a field are the cell id. */
static int stdat_reg_has_rac(char *const *f, int nf) {
    uint64_t v;

    if (nf < 5 || strlen(f[3]) > 2 || strlen(f[4]) < 3)
        return 0;
    return (f[3][0] == '\0' || parse_u64(f[3], 16, &v)) && parse_u64(f[4], 16, &v);
}

/* --- Registration read:
 * +C(E|G|5G)REG: <n>,<stat>[,"<tac/lac>"[,"<rac>"],"<ci>"[,<AcT>...]] --- */
typedef struct {
    long          n;            /* -1 when absent */
    long          stat;         /* -1 when absent */
    int           registered;   /* stat 1 (home) or 5 (roaming) */
    const char   *rat;          /* from <AcT>, else the caller's hint */
    unsigned long tac;
    int           have_tac;
    uint64_t      ci;
    int           have_ci;
} stdat_reg_t;

/* Decode the registration read in `response` (NULL or "" when not run).
 * `prefix` selects the command ("+CREG:" / "+CGREG:" / "+CEREG:" /
 * "+C5GREG:"); `rat_hint` is the RAT to use when no <AcT> field is present.
 * The area and the cell id are range-checked for that RAT and dropped when
 * out of range. Returns 1 when a read-form line was found. */
static int stdat_reg_decode(const char *response, const char *prefix,
                            const char *rat_hint, stdat_reg_t *out) {
    char line[256];
    char *f[10];
    long act = -1;

    memset(out, 0, sizeof(*out));
    out->n = -1;
    out->stat = -1;
    out->rat = rat_hint;

    if (response == NULL || !stdat_reg_body(response, prefix, line, sizeof(line)))
        return 0;

    int nf = split_fields(line, f, 10);
    for (int i = 0; i < nf; i++)
        stdat_trim_right(f[i]);
    const int ci = stdat_reg_has_rac(f, nf) ? 4 : 3;
    if (!parse_int(f[0], &out->n))
        out->n = -1;
    if (nf >= 2 && !parse_int(f[1], &out->stat))
        out->stat = -1;
    if (nf >= 3) out->have_tac = parse_hex(f[2], &out->tac);
    if (nf > ci) out->have_ci  = parse_u64(f[ci], 16, &out->ci);
    if (nf > ci + 1 && parse_int(f[ci + 1], &act)) {
        const char *m = stdat_act_to_rat(act);
        if (m) out->rat = m;
    }

    /* Range-checked here, so an out-of-range field alone is no identity */
    if (out->have_tac && out->tac > stdat_area_max(out->rat))
        out->have_tac = 0;
    if (out->have_ci && out->ci > cell_id_max(out->rat))
        out->have_ci = 0;

    out->registered = (out->stat == 1 || out->stat == 5);
    return 1;
}

/* The status in a +CEREG? reply for a message, as "registered, home (1)".
 * Returns 0, with out empty, when the reply holds no status. */
static int stdat_eps_reg_text(const char *response, char *out, size_t out_sz) {
    stdat_reg_t reg;
    const char *text;

    out[0] = '\0';
    if (!stdat_reg_decode(response, "+CEREG:", "LTE", &reg))
        return 0;

    switch (reg.stat) {
        case 0: text = "not registered, not searching"; break;
        case 1: text = "registered, home"; break;
        case 2: text = "not registered, searching"; break;
        case 3: text = "registration denied"; break;
        case 5: text = "registered, roaming"; break;
        default: text = "unknown"; break;
    }
    snprintf(out, out_sz, "%s (%ld)", text, reg.stat);
    return 1;
}

/* The PLMN in an operator name that is only its digits, "001 010" with or
 * without text after a further space, which a modem prints when it has no name
 * for the network. Returns 1 when it is one. */
static int stdat_name_plmn(const char *name, char *mcc, size_t mcc_sz,
                           char *mnc, size_t mnc_sz) {
    char digits[8];
    size_t n;

    if (strspn(name, "0123456789") != 3 || name[3] != ' ')
        return 0;
    n = strspn(name + 4, "0123456789");
    if (name[4 + n] != '\0' && name[4 + n] != ' ')
        return 0;
    snprintf(digits, sizeof(digits), "%.3s%.*s", name, (int) n, name + 4);
    return plmn_split_mccmnc(digits, mcc, mcc_sz, mnc, mnc_sz);
}

/* --- COPS? current operator: +COPS: <mode>[,<format>,"<oper>"[,<AcT>]] --- */
typedef struct {
    long        mode;           /* -1 when absent */
    long        fmt;            /* -1 when absent (not registered) */
    const char *rat;            /* from <AcT>, NULL when absent or with no operator */
    char        name[64];       /* <oper> in an alphanumeric format */
    int         have_name;
    char        mcc[4];         /* <oper> in the numeric format, as broadcast */
    char        mnc[4];
    int         have_plmn;
} stdat_cops_t;

/* Decode the COPS? read in `response`. The scan form (+COPS: (...)) is not a
 * read and is refused. A numeric <oper> that is not 5 or 6 digits is no PLMN;
 * a blank name, or the service state some Sierra modems put there, is no
 * operator. Returns 1 when a read was found. */
static int stdat_cops_decode(const char *response, stdat_cops_t *out) {
    char *heap = NULL;
    char *f[6];
    long act = -1;

    memset(out, 0, sizeof(*out));
    out->mode = -1;
    out->fmt = -1;

    if (response == NULL || *response == '\0')
        return 0;
    char *body = stdat_find_prefix_body(response, "+COPS:", &heap);
    if (!body)
        return 0;
    if (*body == '(') {
        free(heap);
        return 0;
    }

    int nf = stdat_split_quoted_fields(body, f, 6);
    if (!parse_int(f[0], &out->mode))
        out->mode = -1;
    if (nf >= 2 && !parse_int(f[1], &out->fmt))
        out->fmt = -1;
    if (nf >= 3) {
        static const char no_service[] = "Limited Service";

        stdat_trim_right(f[2]);
        if (out->fmt == 2) {
            out->have_plmn = plmn_split_mccmnc(f[2], out->mcc, sizeof(out->mcc),
                                               out->mnc, sizeof(out->mnc));
        } else if (stdat_name_plmn(f[2], out->mcc, sizeof(out->mcc),
                                   out->mnc, sizeof(out->mnc))) {
            out->have_plmn = 1;
        } else if (*f[2] && strncmp(f[2], no_service, sizeof(no_service) - 1) != 0) {
            snprintf(out->name, sizeof(out->name), "%s", f[2]);
            out->have_name = 1;
        }
    }
    /* With no operator the <AcT> is a filler 0, which would read as GSM */
    if ((out->have_plmn || out->have_name) && nf >= 4 && parse_int(f[3], &act))
        out->rat = stdat_act_to_rat(act);

    free(heap);
    return 1;
}

/* --- Signal: CESQ and CSQ --- */
typedef struct {
    long rsrp, rsrq, sinr, rssi;
    int  have_rsrp, have_rsrq, have_sinr, have_rssi;
    int  nr;                    /* rsrp, rsrq and sinr are of the NR cell */
} stdat_signal_t;

/* +CESQ: <rxlev>,<ber>,<rscp>,<ecno>,<rsrq>,<rsrp>[,<ss_rsrq>,<ss_rsrp>,
 * <ss_sinr>]. Fills rsrp (LTE, clean integer dBm), rsrq (LTE), and rssi (from
 * rxlev). The NR three are taken instead, with the sinr, when the cell is NR
 * (`rat`), or when `rat` is NULL and the LTE two are unknown; a modem on LTE
 * and NR at once prints both sets, and the record is one cell. They count
 * only with an <ss_rsrp>: without one the other two are fillers. rscp and ecno
 * (UMTS) are intentionally not decoded: build_cell_json has no field whose
 * semantics they match (ecno != sinr), and the target modems are LTE/NR.
 * Unknown fields (99/255) stay unset. */
static void stdat_cesq_decode(const char *response, const char *rat, stdat_signal_t *sig) {
    char *heap = NULL;
    char *f[10];
    long v, dbm;

    if (response == NULL || *response == '\0')
        return;
    char *body = stdat_find_prefix_body(response, "+CESQ:", &heap);
    if (!body)
        return;

    int nf = split_fields(body, f, 10);
    if (nf >= 1 && parse_int(f[0], &v))
        sig->have_rssi = stdat_cesq_rxlev_dbm(v, &sig->rssi);
    if (nf >= 5 && parse_int(f[4], &v))
        sig->have_rsrq = stdat_cesq_rsrq_db(v, &sig->rsrq);
    if (nf >= 6 && parse_int(f[5], &v))
        sig->have_rsrp = stdat_cesq_rsrp_dbm(v, &sig->rsrp);

    const int want_nr = rat != NULL ? strcmp(rat, "NR") == 0
                                    : !sig->have_rsrp && !sig->have_rsrq;
    if (want_nr && nf >= 9 && parse_int(f[7], &v) && stdat_cesq_ss_rsrp_dbm(v, &dbm)) {
        sig->nr = 1;
        sig->rsrp = dbm;
        sig->have_rsrp = 1;
        sig->have_rsrq = parse_int(f[6], &v) && stdat_cesq_ss_db(v, 126, 86, &sig->rsrq);
        sig->have_sinr = parse_int(f[8], &v) && stdat_cesq_ss_db(v, 127, 46, &sig->sinr);
    }
    free(heap);
}

/* +CSQ: <rssi>,<ber>. Fills rssi only where nothing (CESQ's rxlev) did. */
static void stdat_csq_decode(const char *response, stdat_signal_t *sig) {
    char *heap = NULL;
    char *f[4];
    long idx;

    if (sig->have_rssi || response == NULL || *response == '\0')
        return;
    char *body = stdat_find_prefix_body(response, "+CSQ:", &heap);
    if (!body)
        return;

    int nf = split_fields(body, f, 4);
    if (nf >= 1 && parse_int(f[0], &idx))
        sig->have_rssi = stdat_csq_rssi_dbm(idx, &sig->rssi);
    free(heap);
}

/* --- CSQ alone: the serving-cell RSSI, no identity. --- */
static int parse_csq(const char *response, char json_out[][JSON_BUF_MAX],
                     int max_obs) {
    if (max_obs < 1) return 0;
    stdat_signal_t sig;
    memset(&sig, 0, sizeof(sig));
    stdat_csq_decode(response, &sig);
    if (!sig.have_rssi)
        return 0;   /* rssi=99 (unknown) or malformed -> no observable */

    int r = build_cell_json(json_out[0], JSON_BUF_MAX,
                            NULL, NULL, NULL, NULL,
                            0, 0,            /* cell_id */
                            0, 0,            /* pci */
                            0, 0,            /* tac */
                            0, 0,            /* earfcn */
                            0, 0,            /* band */
                            0, 0,            /* bandwidth */
                            0, 0,            /* rsrp */
                            0, 0,            /* rsrq */
                            0, 0,            /* sinr */
                            sig.rssi, 1,     /* rssi */
                            "csq", 1, NULL);
    return (r > 0) ? 1 : 0;
}

/* --- CESQ alone. --- */
static int parse_cesq(const char *response, char json_out[][JSON_BUF_MAX],
                      int max_obs) {
    if (max_obs < 1) return 0;
    stdat_signal_t sig;
    memset(&sig, 0, sizeof(sig));
    stdat_cesq_decode(response, NULL, &sig);
    if (!sig.have_rssi && !sig.have_rsrq && !sig.have_rsrp)
        return 0;   /* all fields 99/255 (unknown) -> no observable */

    int r = build_cell_json(json_out[0], JSON_BUF_MAX,
                            sig.nr ? "NR" : NULL, NULL, NULL, NULL,
                            0, 0,                        /* cell_id */
                            0, 0,                        /* pci */
                            0, 0,                        /* tac */
                            0, 0,                        /* earfcn */
                            0, 0,                        /* band */
                            0, 0,                        /* bandwidth */
                            sig.rsrp, sig.have_rsrp,     /* rsrp */
                            sig.rsrq, sig.have_rsrq,     /* rsrq */
                            sig.sinr, sig.have_sinr,     /* sinr */
                            sig.rssi, sig.have_rssi,     /* rssi */
                            "cesq", 1, NULL);
    return (r > 0) ? 1 : 0;
}

/* --- One registration read. ---
 * A record is emitted ONLY when the modem is registered AND reports a cell
 * identity (TAC/LAC or CI). An unregistered read (`+CEREG: 2,0`) carries no
 * cell, hence no observable, so 0 records. */
static int parse_reg(const char *response, const char *prefix,
                     const char *rat_hint,
                     char json_out[][JSON_BUF_MAX], int max_obs) {
    if (max_obs < 1) return 0;
    stdat_reg_t reg;
    if (!stdat_reg_decode(response, prefix, rat_hint, &reg))
        return 0;
    if (!reg.registered || (!reg.have_tac && !reg.have_ci))
        return 0;

    int r = build_cell_json(json_out[0], JSON_BUF_MAX,
                            reg.rat, NULL, NULL, NULL,
                            reg.ci, reg.have_ci,     /* cell_id */
                            0, 0,                    /* pci */
                            reg.tac, reg.have_tac,   /* tac */
                            0, 0,                    /* earfcn */
                            0, 0,                    /* band */
                            0, 0,                    /* bandwidth */
                            0, 0,                    /* rsrp */
                            0, 0,                    /* rsrq */
                            0, 0,                    /* sinr */
                            0, 0,                    /* rssi */
                            "reg", 1, NULL);
    return (r > 0) ? 1 : 0;
}

/* --- COPS? alone: an operator record. ---
 * A numeric <oper> becomes mcc/mnc; an alphanumeric one the operator name. A
 * mode-only read (deregistered, `+COPS: 0`) has no operator, hence 0
 * records. */
static int parse_cops_query(const char *response, char json_out[][JSON_BUF_MAX],
                            int max_obs) {
    if (max_obs < 1) return 0;
    stdat_cops_t cops;
    if (!stdat_cops_decode(response, &cops) || (!cops.have_name && !cops.have_plmn))
        return 0;

    int r = build_cell_json(json_out[0], JSON_BUF_MAX,
                            cops.rat, NULL,
                            cops.have_plmn ? cops.mcc : NULL,
                            cops.have_plmn ? cops.mnc : NULL,
                            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                            0, 0, 0, 0, 0, 0, 0, 0,
                            "cops", 1, cops.have_name ? cops.name : NULL);
    return (r > 0) ? 1 : 0;
}

/* --- COPS=? PLMN scan: +COPS: (<stat>,"<long>","<short>","<num>",<AcT>),
 * (…),,(<supported modes>),(<supported formats>) ---
 * One record per operator tuple. Some modems put each on a line of its own, so
 * the whole reply after the prefix is read, not its first line. A `(…)` group is
 * an operator IFF it contains a double quote -- the trailing capability lists
 * `(0-4),(0-2)` have none and are skipped. <stat>: 0 unknown, 1 available,
 * 2 current, 3 forbidden; is_serving is set only for the current operator
 * (stat 2). */
static int parse_cops_scan(const char *response, char json_out[][JSON_BUF_MAX],
                           int max_obs) {
    const char *p = strstr(response, "+COPS:");
    if (!p) return 0;

    int count = 0;
    while (count < max_obs) {
        const char *open = strchr(p, '(');
        if (!open) break;
        const char *close = strchr(open, ')');
        if (!close) break;

        size_t glen = (size_t)(close - open - 1);
        char group[512];
        if (glen >= sizeof(group)) glen = sizeof(group) - 1;
        memcpy(group, open + 1, glen);
        group[glen] = '\0';
        group[strcspn(group, "\r\n")] = '\0';   /* the ')' may be on the next line */
        p = close + 1;

        /* operator groups contain quoted names; capability lists do not */
        if (!strchr(group, '"'))
            continue;

        char *fields[6];
        int nf = stdat_split_quoted_fields(group, fields, 6);

        long stat = -1, act = -1;
        int have_act = 0;
        if (nf >= 1) parse_int(fields[0], &stat);
        const char *longname = (nf >= 2 && *fields[1]) ? fields[1] : NULL;
        const char *numeric  = (nf >= 4 && *fields[3]) ? fields[3] : NULL;
        if (nf >= 5) have_act = parse_int(fields[4], &act);

        const char *rat = have_act ? stdat_act_to_rat(act) : NULL;
        char mcc[4] = {0}, mnc[4] = {0};
        const char *mccp = NULL, *mncp = NULL;
        if (numeric && plmn_split_mccmnc(numeric, mcc, sizeof(mcc), mnc, sizeof(mnc))) {
            mccp = mcc; mncp = mnc;
        }

        int r = build_cell_json(json_out[count], JSON_BUF_MAX,
                                rat, NULL, mccp, mncp,
                                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                0, 0, 0, 0, 0, 0, 0, 0,
                                "cops_scan", (stat == 2) ? 1 : 0, longname);
        if (r > 0)
            count++;
    }

    return count;
}

/* The generic fallback's reads, in poll order (the index order
 * parse_generic_serving takes them in), and the TS 27.007 test form that
 * tells whether the modem has the verb at all. A verb whose test form answers
 * ERROR is left out of the poll: sending it every cycle only collects the same
 * refusal (an FX4200 ATCoP refused AT+CESQ on every poll of a 300 s run).
 * NULL = never probed, always sent: AT+COPS=? is the PLMN scan, not a cheap
 * test, and +COPS? names the operator on every modem. */
#define STDAT_G_C5GREG 0
#define STDAT_G_CEREG  1
#define STDAT_G_CGREG  2
#define STDAT_G_CREG   3
#define STDAT_G_COPS   4
#define STDAT_G_CESQ   5
#define STDAT_G_CSQ    6
static const char *const STDAT_GENERIC_READ[STDAT_GENERIC_N] = {
    "AT+C5GREG?", "AT+CEREG?", "AT+CGREG?", "AT+CREG?", "AT+COPS?", "AT+CESQ", "AT+CSQ",
};
static const char *const STDAT_GENERIC_TEST[STDAT_GENERIC_N] = {
    "AT+C5GREG=?", "AT+CEREG=?", "AT+CGREG=?", "AT+CREG=?", NULL, "AT+CESQ=?", "AT+CSQ=?",
};

/* Test-form rounds a verb answering only transient errors gets before it is
 * kept in the poll unprobed. */
#define STDAT_GENERIC_PROBE_ROUNDS 8

/* What a test-form reply says about the verb. */
enum stdat_test_class {
    STDAT_TEST_KEPT,        /* OK: the modem has it */
    STDAT_TEST_REFUSED,     /* any error not known to be transient */
    STDAT_TEST_TRANSIENT,   /* SIM busy / not ready / init, or no answer yet */
};

/* The body of a "+CME ERROR" line (colon optional, as at_serial.inc ends a
 * reply on any "+CME ERROR" prefix), spaces skipped; *len is its length up
 * to the line end, trailing spaces trimmed. NULL when the line is not one. */
static const char *stdat_cme_body(const char *line, size_t line_len, size_t *len) {
    static const char pfx[] = "+CME ERROR";
    const size_t plen = sizeof(pfx) - 1;
    if (line_len < plen || strncmp(line, pfx, plen) != 0)
        return NULL;
    size_t i = plen;
    while (i < line_len && line[i] == ' ')
        i++;
    if (i < line_len && line[i] == ':')
        i++;
    while (i < line_len && line[i] == ' ')
        i++;
    size_t e = line_len;
    while (e > i && line[e - 1] == ' ')
        e--;
    *len = e - i;
    return line + i;
}

static int stdat_text_is(const char *s, size_t len, const char *word) {
    return strlen(word) == len && strncasecmp(s, word, len) == 0;
}

/* Only a known transient CME error re-probes: 10 / 13 (SIM not inserted /
 * SIM failure, while the SIM comes up), 14 (SIM busy), 515 (init in
 * progress), and their verbose forms. Everything else refuses. */
static int stdat_cme_transient(const char *body, size_t len) {
    if (len > 0 && len <= 5 && body[0] >= '0' && body[0] <= '9') {
        long code = 0;
        for (size_t i = 0; i < len; i++) {
            if (body[i] < '0' || body[i] > '9')
                return 0;
            code = code * 10 + (body[i] - '0');
        }
        return code == 10 || code == 13 || code == 14 || code == 515;
    }
    return stdat_text_is(body, len, "busy") ||
           stdat_text_is(body, len, "SIM busy") ||
           stdat_text_is(body, len, "SIM not ready") ||
           stdat_text_is(body, len, "SIM not inserted") ||
           stdat_text_is(body, len, "SIM failure");
}

/* Classify a test-form reply from its terminal line, in one pass. A reply
 * with no OK / ERROR / +CME ERROR line ran out of time: transient, so the
 * verb is probed again rather than settled on nothing. */
static enum stdat_test_class stdat_test_classify(const char *resp) {
    if (resp == NULL)
        return STDAT_TEST_TRANSIENT;
    const char *p = resp;
    while (*p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t ll = nl != NULL ? (size_t)(nl - p) : strlen(p);
        const char *line = p;
        p = nl != NULL ? nl + 1 : p + ll;
        while (ll > 0 && (*line == ' ' || *line == '\r')) {
            line++;
            ll--;
        }
        while (ll > 0 && (line[ll - 1] == '\r' || line[ll - 1] == ' '))
            ll--;

        size_t blen;
        const char *body = stdat_cme_body(line, ll, &blen);
        if (body != NULL)
            return stdat_cme_transient(body, blen) ? STDAT_TEST_TRANSIENT
                                                   : STDAT_TEST_REFUSED;
        if (ll == 2 && strncmp(line, "OK", 2) == 0)
            return STDAT_TEST_KEPT;
        if (ll == 5 && strncmp(line, "ERROR", 5) == 0)
            return STDAT_TEST_REFUSED;
    }
    return STDAT_TEST_TRANSIENT;
}

/* Cleared on every open, so a re-opened (maybe different) modem is probed anew. */
static void stdat_generic_reset(stdat_generic_t *g) {
    memset(g, 0, sizeof(*g));
}

/* Record verb i's test-form reply (n is at_command_t's return; n <= 0, a
 * timeout or serial error, is transient). A transient verb stays unsettled and
 * is probed again, up to STDAT_GENERIC_PROBE_ROUNDS. Returns 1 when the verb
 * is refused and now left out of the poll. */
static int stdat_generic_note(stdat_generic_t *g, int i, int n, const char *resp) {
    if (i < 0 || i >= STDAT_GENERIC_N)
        return 0;
    enum stdat_test_class c = n > 0 ? stdat_test_classify(resp) : STDAT_TEST_TRANSIENT;
    if (c == STDAT_TEST_TRANSIENT)
        return 0;
    g->settled |= 1u << i;
    if (c == STDAT_TEST_REFUSED) {
        g->skip |= 1u << i;
        return 1;
    }
    return 0;
}

/* End one probe round: done when every probed verb settled or the cap hit. */
static void stdat_generic_round_done(stdat_generic_t *g) {
    unsigned want = 0;
    for (int i = 0; i < STDAT_GENERIC_N; i++)
        if (STDAT_GENERIC_TEST[i] != NULL)
            want |= 1u << i;
    if (++g->rounds >= STDAT_GENERIC_PROBE_ROUNDS || (g->settled & want) == want)
        g->probed = 1;
}

/* The registration verbs, STDAT_GENERIC_READ[0 .. STDAT_GENERIC_REG_N-1]: the
 * only reads parse_generic_serving() takes a cell identity from, each with
 * its reply prefix and the RAT to assume when the reply has no <AcT>. */
#define STDAT_GENERIC_REG_N 4
static const struct {
    const char *prefix;
    const char *rat_hint;
} STDAT_GENERIC_REG[STDAT_GENERIC_REG_N] = {
    { "+C5GREG:", "NR" },
    { "+CEREG:",  "LTE" },
    { "+CGREG:",  NULL },
    { "+CREG:",   NULL },
};

/* 1 when a registration verb's test form (STDAT_GENERIC_TEST[i], i below
 * STDAT_GENERIC_REG_N) says the modem has the verb. n is at_command's return.
 * A modem with no vendor survey command still opens on the generic poll when
 * any one of them is kept; one that refuses all of them has nothing the poll
 * could place, and is refused. A transient answer is not a yes: the open
 * fails and is retried, rather than opening on a verb that may not exist. */
static int stdat_reg_test_kept(int n, const char *resp) {
    return n > 0 && stdat_test_classify(resp) == STDAT_TEST_KEPT;
}

/* --- Unknown-vendor survey probes ---
 * The survey commands open_callback tries on a modem of unknown vendor, in
 * its order, each with the reply text the open takes as the capability. Keep
 * the two in step: --list leaves a modem out only when the open would refuse
 * it, so both judge a reply by the same marker. */
typedef struct {
    const char *cmd;
    const char *marker;
} stdat_survey_probe_t;

static const stdat_survey_probe_t STDAT_UNKNOWN_VENDOR_SURVEY[] = {
    { "AT+QENG=\"servingcell\"", "+QENG:" },
    { "AT#RFSTS",                "#RFSTS:" },
    { "AT!GSTATUS?",             "!GSTATUS:" },
    { "AT+CPSI?",                "+CPSI:" },
    { "AT^SCELLINFO",            "^SCELLINFO" },
    { "AT$QCRSRP?",              "$QCRSRP" },
    { "AT+GTCCINFO?",            "+GTCCINFO:" },
    { "AT+XMCI=1",               "+XMCI:" },
};

#define STDAT_UNKNOWN_VENDOR_SURVEY_N \
    (sizeof(STDAT_UNKNOWN_VENDOR_SURVEY) / sizeof(STDAT_UNKNOWN_VENDOR_SURVEY[0]))

/* A modem of unknown vendor that is known to have one of those commands and to
 * refuse the rest, by what it answers AT+CGMI and AT+CGMM. The open sends it
 * that command only, and the generic poll leaves out `no_generic`, a mask of
 * STDAT_G_ bits. */
typedef struct {
    const char *make;
    const char *model;
    const char *survey;
    unsigned no_generic;
} stdat_known_modem_t;

static const stdat_known_modem_t STDAT_KNOWN_MODEMS[] = {
    /* Qualcomm's reference identity, which some modems keep: the TCL MW513U, the
     * Wistron LV55 and the Foxconn FSNO21VA. All three have been seen to refuse
     * AT+CESQ */
    { "QUALCOMM INCORPORATED", "334", "AT$QCRSRP?", 1u << STDAT_G_CESQ },
};

/* How long the open waits for the model before it tries every command: once, as
 * those already take most of the time the server gives it */
#define STDAT_KNOWN_MODEL_MS 1000

/* The entry for `make` and `model`; with a NULL model, any entry for the make,
 * which says the model is worth asking for. NULL when there is none. */
static const stdat_known_modem_t *stdat_known_modem(const char *make, const char *model) {
    for (size_t i = 0; i < sizeof(STDAT_KNOWN_MODEMS) / sizeof(STDAT_KNOWN_MODEMS[0]); i++) {
        const stdat_known_modem_t *k = &STDAT_KNOWN_MODEMS[i];
        if (strcmp(k->make, make) == 0 && (model == NULL || strcmp(k->model, model) == 0))
            return k;
    }
    return NULL;
}

/* 1 when the open should try survey command `cmd` on `known` (NULL: a modem
 * nothing is known of, so yes) */
static int stdat_known_tries(const stdat_known_modem_t *known, const char *cmd) {
    return known == NULL || strcmp(known->survey, cmd) == 0;
}

/* 1 when the reply to `probe` (n is at_command's return) means the open
 * would not take the modem on it: an answer without the marker, whether
 * ERROR, a bare OK (an unknown modem's OK proves nothing about the verb) or
 * other text. No answer is not a refusal, nor is a timed-out reply holding
 * only unsolicited lines (+CEREG, RING): it must end in OK / ERROR /
 * +CME ERROR, and a transient CME error proves nothing either. */
static int stdat_survey_refused(const stdat_survey_probe_t *probe, int n,
                                const char *resp) {
    return n > 0 && resp != NULL && strstr(resp, probe->marker) == NULL &&
           stdat_test_classify(resp) != STDAT_TEST_TRANSIENT;
}

/* --- Settings the generic poll needs ---
 * A registration read carries the cell identity only when its <n> is 2 or
 * more, and +COPS? names the PLMN as digits only in <format> 2; out of the
 * box most modems have <n> 0 and <format> 0, which leaves the poll nothing
 * to place. So the first read of each sets them once, keeps the modem's own
 * value, and the capture puts it back at close (stdat_restore_cmd). <n> 2
 * also turns on unsolicited +CxREG lines on cell changes; stdat_reg_body
 * passes those over. */
#define STDAT_SET_WANT 2

/* 1 for the verbs whose setting the poll may change. */
static int stdat_setting_verb(int i) {
    return (i >= 0 && i < STDAT_GENERIC_REG_N) || i == STDAT_G_COPS;
}

/* Verb i's setting from its read reply: the registration <n> (0..5), or the
 * COPS? <format> (0..2). -1 when the reply does not say: no read-form line,
 * or a mode-only +COPS: from a modem that is not registered. */
static long stdat_setting_current(int i, const char *resp) {
    if (i >= 0 && i < STDAT_GENERIC_REG_N) {
        stdat_reg_t reg;
        if (!stdat_reg_decode(resp, STDAT_GENERIC_REG[i].prefix, NULL, &reg))
            return -1;
        return reg.n;
    }
    if (i == STDAT_G_COPS) {
        stdat_cops_t cops;
        if (!stdat_cops_decode(resp, &cops) || cops.fmt < 0 || cops.fmt > 2)
            return -1;
        return cops.fmt;
    }
    return -1;
}

/* 1 when verb i's setting, as its read reply `resp` shows it, must be changed
 * before the read is any use; *cur is then the modem's own value. A verb
 * already set as wanted is marked done and never asked about again. One
 * whose set went unanswered (set_pending) and now reads as wanted took the
 * set late: it counts as changed, so prior[i] is restored at close. */
static int stdat_setting_wanted(stdat_generic_t *g, int i, const char *resp, long *cur) {
    if (!stdat_setting_verb(i))
        return 0;
    long v = stdat_setting_current(i, resp);
    int ok = v >= 0 &&
        ((i == STDAT_G_COPS) ? (v == STDAT_SET_WANT) : (v >= STDAT_SET_WANT));
    if (ok && (g->set_pending & (1u << i))) {
        g->set_pending &= ~(1u << i);
        g->set_changed |= 1u << i;
        g->set_done |= 1u << i;
        return 0;
    }
    if ((g->set_done & (1u << i)) || v < 0)
        return 0;
    if (ok) {
        g->set_done |= 1u << i;
        return 0;
    }
    *cur = v;
    return 1;
}

/* The command that sets verb i to `value` (0..5): AT+CEREG=2, or AT+COPS=3,2
 * (mode 3 sets only the format and leaves registration alone, TS 27.007
 * §7.3). Returns 1 when written. */
static int stdat_setting_cmd(int i, long value, char *buf, size_t buf_sz) {
    int n;
    if (value < 0 || value > 5)
        return 0;
    if (i >= 0 && i < STDAT_GENERIC_REG_N) {
        size_t vl = strcspn(STDAT_GENERIC_READ[i], "?");
        n = snprintf(buf, buf_sz, "%.*s=%ld", (int) vl, STDAT_GENERIC_READ[i], value);
    } else if (i == STDAT_G_COPS) {
        n = snprintf(buf, buf_sz, "AT+COPS=3,%ld", value);
    } else {
        return 0;
    }
    return n > 0 && (size_t) n < buf_sz;
}

/* What the reply to a setting command did. */
enum stdat_set_result {
    STDAT_SET_RETRY,      /* no answer, or a transient error: asked again next poll */
    STDAT_SET_CHANGED,    /* set; prior[i] restores it */
    STDAT_SET_REFUSED,    /* the modem will not; never asked again */
};

/* Record the reply to verb i's setting command (n is at_command's return),
 * `cur` being the value it replaced. Transient answers retry up to
 * STDAT_GENERIC_PROBE_ROUNDS times, and keep `cur` in case the modem took
 * the set without answering in time (stdat_setting_wanted). */
static enum stdat_set_result stdat_setting_note(stdat_generic_t *g, int i, long cur,
                                                int n, const char *resp) {
    if (!stdat_setting_verb(i) || cur < 0 || cur > 5)
        return STDAT_SET_REFUSED;
    enum stdat_test_class c = n > 0 ? stdat_test_classify(resp) : STDAT_TEST_TRANSIENT;
    if (c == STDAT_TEST_KEPT) {
        g->set_done |= 1u << i;
        g->set_changed |= 1u << i;
        g->set_pending &= ~(1u << i);
        g->prior[i] = (unsigned char) cur;
        return STDAT_SET_CHANGED;
    }
    if (c == STDAT_TEST_REFUSED) {
        g->set_done |= 1u << i;
        g->set_pending &= ~(1u << i);
        return STDAT_SET_REFUSED;
    }
    if (!(g->set_pending & (1u << i))) {
        g->set_pending |= 1u << i;
        g->prior[i] = (unsigned char) cur;
    }
    if (++g->set_tries[i] >= STDAT_GENERIC_PROBE_ROUNDS)
        g->set_done |= 1u << i;
    return STDAT_SET_RETRY;
}

/* The command that puts verb i back as the modem had it; 0 when we never
 * changed it. */
static int stdat_restore_cmd(const stdat_generic_t *g, int i, char *buf, size_t buf_sz) {
    /* A pending set may have been taken; putting back prior[i] is harmless if not */
    if (!stdat_setting_verb(i) || !((g->set_changed | g->set_pending) & (1u << i)))
        return 0;
    return stdat_setting_cmd(i, g->prior[i], buf, buf_sz);
}

/* After verb i's restore was sent: forget the change, so a later generic
 * poll checks the setting afresh. */
static void stdat_restore_done(stdat_generic_t *g, int i) {
    if (!stdat_setting_verb(i))
        return;
    g->set_changed &= ~(1u << i);
    g->set_pending &= ~(1u << i);
    g->set_done &= ~(1u << i);
    g->set_tries[i] = 0;
}

/* --- Fallback for a vendor serving command that stops giving a cell ---
 * A modem with a vendor serving command (QENG, RFSTS, CPSI, ...) whose
 * answered replies give no serving cell STDAT_FALLBACK_AFTER polls in a row
 * is surveyed with the generic reads as well, until the vendor command gives
 * a cell again. While on the fallback the vendor command is retried every
 * STDAT_FALLBACK_VENDOR_EVERY polls rather than every poll, so a modem that
 * refuses it is not asked each time. */
#define STDAT_FALLBACK_AFTER 3
#define STDAT_FALLBACK_VENDOR_EVERY 10

/* 1 when this serving poll sends the vendor command. */
static int stdat_fallback_vendor_due(const stdat_generic_t *g) {
    return !g->fallback || g->vendor_wait <= 0;
}

/* A poll that left the vendor command out while on the fallback. */
static void stdat_fallback_vendor_skipped(stdat_generic_t *g) {
    if (g->vendor_wait > 0)
        g->vendor_wait--;
}

/* Record a poll that sent the vendor serving command: n is at_command's
 * return, obs the observations its parser took from `resp`. A reply ending
 * in OK / ERROR / +CME ERROR with no serving cell is a miss. A timeout, a
 * serial error or a transient CME error says nothing either way, so a modem
 * that has stopped answering, or whose SIM is busy, is not sent the generic
 * reads as well. Returns 1 when the fallback turns on, -1 when it turns off,
 * else 0. */
static int stdat_fallback_note(stdat_generic_t *g, int n, int obs, const char *resp) {
    if (obs > 0) {
        g->vendor_misses = 0;
        if (g->fallback) {
            g->fallback = 0;
            g->vendor_wait = 0;
            return -1;
        }
        return 0;
    }
    if (g->fallback) {
        g->vendor_wait = STDAT_FALLBACK_VENDOR_EVERY - 1;
        return 0;
    }
    if (n <= 0 || stdat_test_classify(resp) == STDAT_TEST_TRANSIENT)
        return 0;
    if (++g->vendor_misses < STDAT_FALLBACK_AFTER)
        return 0;
    g->fallback = 1;
    g->vendor_wait = STDAT_FALLBACK_VENDOR_EVERY - 1;
    return 1;
}

/* --- Generic 3GPP serving-cell merge ---
 * Merges the standard reads into ONE serving observation: cell identity + RAT
 * from the first registration read that camped (C5GREG->NR, else CEREG->LTE,
 * else CGREG, else CREG), the PLMN (numeric format) or operator name and a
 * RAT fallback from COPS?, and signal merged per-field from CESQ (rsrp/rsrq,
 * sinr on NR, and rssi from its rxlev) with CSQ filling rssi when CESQ's rxlev
 * is unknown. A record is emitted ONLY when a cell identity (TAC/CI) was
 * obtained -- without it there is no tower to place.
 *
 * reads[i] is the raw reply to STDAT_GENERIC_READ[i], or NULL / "" when that
 * command was not run or errored. PURE over its inputs: the runtime gathers
 * the responses and calls this, so the merge is unit-tested
 * (test_cellat_std3gpp). */
static int parse_generic_serving(const char *const reads[STDAT_GENERIC_N],
                                 char json_out[][JSON_BUF_MAX], int max_obs) {
    if (max_obs < 1) return 0;

    /* 1. identity + rat from the first registration read that camped. */
    stdat_reg_t reg;
    int found = 0;
    for (int i = 0; i < STDAT_GENERIC_REG_N && !found; i++) {
        if (stdat_reg_decode(reads[i], STDAT_GENERIC_REG[i].prefix,
                             STDAT_GENERIC_REG[i].rat_hint, &reg) &&
            reg.registered && (reg.have_tac || reg.have_ci))
            found = 1;
    }
    if (!found)
        return 0;

    /* 2. PLMN or operator name (+ RAT fallback) from COPS? */
    const char *rat = reg.rat;
    const char *mcc = NULL, *mnc = NULL, *opname = NULL;
    stdat_cops_t cops;
    if (stdat_cops_decode(reads[STDAT_G_COPS], &cops)) {
        if (cops.have_plmn) {
            mcc = cops.mcc;
            mnc = cops.mnc;
        }
        if (cops.have_name)
            opname = cops.name;
        if (!rat)
            rat = cops.rat;
    }

    /* 3. signal: CESQ preferred (rsrp/rsrq/rssi), CSQ fills rssi. */
    stdat_signal_t sig;
    memset(&sig, 0, sizeof(sig));
    stdat_cesq_decode(reads[STDAT_G_CESQ], rat, &sig);
    stdat_csq_decode(reads[STDAT_G_CSQ], &sig);

    int r = build_cell_json(json_out[0], JSON_BUF_MAX,
                            rat, NULL, mcc, mnc,
                            reg.ci, reg.have_ci,         /* cell_id */
                            0, 0,                        /* pci */
                            reg.tac, reg.have_tac,       /* tac */
                            0, 0,                        /* earfcn */
                            0, 0,                        /* band */
                            0, 0,                        /* bandwidth */
                            sig.rsrp, sig.have_rsrp,     /* rsrp */
                            sig.rsrq, sig.have_rsrq,     /* rsrq */
                            sig.sinr, sig.have_sinr,     /* sinr */
                            sig.rssi, sig.have_rssi,     /* rssi */
                            "generic", 1, opname);
    return (r > 0) ? 1 : 0;
}

/* --- The generic poll's exchanges ---
 * The runtime passes its AT exchange in, so the order of reads, settings and
 * restores below is the one test_cellat_std3gpp replays against a scripted
 * modem. An exchange returns what at_command does: the reply length, 0 on a
 * timeout, -1 on a serial error; STDAT_AT_STOP ends the poll at once (a
 * close was asked for). */
#define STDAT_AT_STOP (-2)
typedef int (*stdat_at_fn)(void *ctx, const char *cmd, char *resp, size_t resp_sz,
                           int timeout_ms);

#define STDAT_GENERIC_REPLY_MAX 512
#define STDAT_GENERIC_TIMEOUT_MS 3000

/* An exchange with less time than this left is not worth starting */
#define STDAT_DEADLINE_MIN_MS 100

/* The timeout an exchange may use at `now_ns` with a deadline (both
 * CLOCK_MONOTONIC ns; deadline 0 = none): `timeout_ms` cut to the time left,
 * or -1 when too little is left to start one. */
static int stdat_deadline_timeout(uint64_t now_ns, uint64_t deadline_ns, int timeout_ms) {
    if (deadline_ns == 0)
        return timeout_ms;
    uint64_t left_ms = now_ns < deadline_ns ? (deadline_ns - now_ns) / 1000000ULL : 0;
    if (left_ms < STDAT_DEADLINE_MIN_MS)
        return -1;
    if (timeout_ms >= 0 && (uint64_t) timeout_ms > left_ms)
        return (int) left_ms;
    return timeout_ms;
}

/* What a poll did to the modem's settings, for the caller's messages. */
typedef struct {
    unsigned changed;    /* bit i: verb i's setting was set this poll */
    unsigned refused;    /* bit i: the modem refused verb i's setting this poll */
} stdat_poll_events_t;

/* Before read i is used: set its setting when stdat_setting_wanted says so,
 * and read again into resp. Returns 0, or the exchange's -1 / STDAT_AT_STOP. */
static int stdat_generic_setting(stdat_generic_t *g, stdat_at_fn at, void *ctx, int i,
                                 char *resp, size_t resp_sz, stdat_poll_events_t *ev) {
    char cmd[32], r[256];
    long cur = -1;
    const unsigned changed_before = g->set_changed;

    if (!stdat_setting_wanted(g, i, resp, &cur) ||
        !stdat_setting_cmd(i, STDAT_SET_WANT, cmd, sizeof(cmd))) {
        ev->changed |= g->set_changed & ~changed_before;
        return 0;
    }

    r[0] = '\0';
    int n = at(ctx, cmd, r, sizeof(r), STDAT_GENERIC_TIMEOUT_MS);
    if (n < 0)
        return n;

    switch (stdat_setting_note(g, i, cur, n, r)) {
        case STDAT_SET_CHANGED:
            ev->changed |= 1u << i;
            resp[0] = '\0';
            n = at(ctx, STDAT_GENERIC_READ[i], resp, resp_sz, STDAT_GENERIC_TIMEOUT_MS);
            if (n < 0)
                return n;
            if (n == 0)
                resp[0] = '\0';
            break;
        case STDAT_SET_REFUSED:
            ev->refused |= 1u << i;
            break;
        case STDAT_SET_RETRY:
            break;
    }
    return 0;
}

/* One generic serving poll: every read the probe kept, each setting the
 * reads need, then parse_generic_serving. replies[] holds the raw replies.
 * Returns the observation count; *n_out is -1 on a serial error, else 1 with
 * an observation and 0 without. */
static int stdat_generic_poll(stdat_generic_t *g, stdat_at_fn at, void *ctx,
                              char replies[STDAT_GENERIC_N][STDAT_GENERIC_REPLY_MAX],
                              char json_out[][JSON_BUF_MAX], int max_obs,
                              int *n_out, stdat_poll_events_t *ev) {
    const char *reads[STDAT_GENERIC_N];

    memset(ev, 0, sizeof(*ev));
    *n_out = 0;
    for (int i = 0; i < STDAT_GENERIC_N; i++) {
        replies[i][0] = '\0';
        reads[i] = replies[i];
    }

    for (int i = 0; i < STDAT_GENERIC_N; i++) {
        if (g->skip & (1u << i))
            continue;
        int n = at(ctx, STDAT_GENERIC_READ[i], replies[i], STDAT_GENERIC_REPLY_MAX,
                   STDAT_GENERIC_TIMEOUT_MS);
        if (n == 0) {
            replies[i][0] = '\0';
            continue;
        }
        if (n > 0)
            n = stdat_generic_setting(g, at, ctx, i, replies[i], STDAT_GENERIC_REPLY_MAX, ev);
        if (n == STDAT_AT_STOP)
            return 0;
        if (n < 0) {
            *n_out = -1;
            return 0;
        }
    }

    int obs = parse_generic_serving(reads, json_out, max_obs);
    *n_out = obs > 0 ? 1 : 0;
    return obs;
}

/* Put back every setting the poll changed. Returns the verbs whose restore
 * did not answer OK, or was not sent because the exchange returned
 * STDAT_AT_STOP (out of time); their command is stdat_setting_cmd(i,
 * g->prior[i]). With keep_unsent, a restore STDAT_AT_STOP kept from being
 * sent is not counted and stays owed, for a later restore (the teardown's)
 * to send. */
static unsigned stdat_generic_restore_ex(stdat_generic_t *g, stdat_at_fn at, void *ctx,
                                         int keep_unsent) {
    char cmd[32], r[256];
    unsigned failed = 0;
    int stopped = 0;

    for (int i = 0; i < STDAT_GENERIC_N; i++) {
        if (!stdat_restore_cmd(g, i, cmd, sizeof(cmd)))
            continue;
        if (!stopped) {
            r[0] = '\0';
            int n = at(ctx, cmd, r, sizeof(r), STDAT_GENERIC_TIMEOUT_MS);
            if (n == STDAT_AT_STOP)
                stopped = 1;
            if (stopped && keep_unsent)
                continue;
            if (n <= 0 || stdat_test_classify(r) != STDAT_TEST_KEPT)
                failed |= 1u << i;
        } else if (keep_unsent) {
            continue;
        } else {
            failed |= 1u << i;
        }
        stdat_restore_done(g, i);
    }
    return failed;
}
