/*
 * test_cellat_std3gpp.c -- decode-core tests for cellat_std3gpp.inc
 * (generic 3GPP serving-cell commands + AT+COPS=? PLMN scan).
 *
 * Every fixture below is a VERBATIM transcript captured from three modems,
 * chosen for complementary
 * registration state:
 *   - EG25-G   : no SIM              (searching / deregistered edges)
 *   - LM960A18 : SIM, unregistered   (all-unknown signal; name-less scan ops)
 *   - RM520N-GL: SIM, 5G-SA, registered (the populated TAC/CI/AcT case)
 *
 * The one exception is CESQ_POPULATED, which is CONSTRUCTED from the TS 36.133
 * / TS 45.008 mapping tables: neither Quectel supports AT+CESQ (both ERROR) and
 * the only modem that does (the LM960) was unregistered and returned all-99/255.
 * It is labelled as constructed so no reader mistakes it for a real capture.
 *
 * Compile: includes cellat_qeng.inc (shared helpers) then cellat_std3gpp.inc,
 * exactly as the shipping binary does.
 */
#ifdef CELL_SELFTEST

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cellat_selftest_json.h"
#include <sys/time.h>

#define JSON_BUF_MAX 4096
#define MAX_OBS 16

#include "cellat_qeng.inc"
#include "cellat_std3gpp.inc"

static int g_fails = 0;

static void check(int cond, const char *what) {
    printf(cond ? "  OK    %s\n" : "  FAIL  %s\n", what);
    if (!cond) g_fails++;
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

/* NULL-safe string equality -- so a mutation that makes a mapper return NULL
 * fails a NAMED check here rather than segfaulting on strcmp() and killing the
 * run with no attribution. */
static int streq(const char *a, const char *b) {
    if (a == NULL || b == NULL) return a == b;
    return strcmp(a, b) == 0;
}

/* ------------------------- real modem fixtures ------------------------- */

/* CSQ: EG25-G no-SIM, rssi index 24 -> -113 + 2*24 = -65 dBm. */
static const char *CSQ_EG25 = "+CSQ: 24,99\r\n\r\nOK";
/* CSQ: LM960 unregistered -> rssi 99 (unknown) -> no observable. */
static const char *CSQ_UNKNOWN = "+CSQ: 99,99\r\n\r\nOK";

/* CESQ: LM960 unregistered -> every field unknown -> no observable. */
static const char *CESQ_UNKNOWN = "+CESQ: 99,99,255,255,255,255\r\n\r\nOK";
/* CESQ: CONSTRUCTED (see header). rxlev=99(unknown), ber=99, rscp=255,
 * ecno=255, rsrq=30 -> (30-40)/2 = -5 dB, rsrp=60 -> -140+60 = -80 dBm. */
static const char *CESQ_POPULATED = "+CESQ: 99,99,255,255,30,60\r\n\r\nOK";

/* Registration: unregistered edges (searching=2, not-searching=0). */
static const char *CEREG_SEARCHING   = "+CEREG: 2,2\r\n\r\nOK";
static const char *CREG_NOT_SEARCH   = "+CREG: 2,0\r\n\r\nOK";
/* C5GREG: RM520N-GL registered on 5G-SA. TAC 0x1A2B00, CI 0x1A2B4B017,
 * AcT 11 (NR connected to 5GCN). */
static const char *C5GREG_RM520N =
    "+C5GREG: 2,1,\"1A2B00\",\"1A2B4B017\",11,1,\"01\"\r\n\r\nOK";

/* COPS? : RM520N-GL, alphanumeric operator + AcT 11 (NR). */
static const char *COPS_Q_RM520N  = "+COPS: 0,0,\"Operator A\",11\r\n\r\nOK";
/* COPS? : deregistered, mode-only -> no operator. */
static const char *COPS_Q_DEREG   = "+COPS: 0\r\n\r\nOK";

/* COPS=? scans (the recorded shapes; the operators are synthetic). RM520N
 * leads with stat=2 (current). LM960 carries
 * two name-less operators (empty long/short, numeric present). */
static const char *COPS_SCAN_RM520N =
    "+COPS: (2,\"Operator A\",\"Operator A\",\"001001\",12),"
    "(1,\"Operator A\",\"Operator A\",\"001001\",7),"
    "(1,\"Operator B\",\"Operator B\",\"001002\",7),"
    "(1,\"001 010\",\"001 010\",\"001010\",7),"
    "(1,\"Operator B\",\"Operator B\",\"001002\",12),"
    "(1,\"Operator D\",\"Operator D\",\"001004\",7),"
    "(1,\"Operator C\",\"Operator C\",\"001003\",7),,(0-4),(0-2)\r\n\r\nOK";
static const char *COPS_SCAN_LM960 =
    "+COPS: (1,\"Operator A\",\"Operator A\",\"001001\",7),"
    "(1,\"Operator C\",\"Operator C\",\"001003\",7),"
    "(1,\"\",\"\",\"001010\",7),"
    "(1,\"Operator B\",\"Operator B\",\"001002\",7),"
    "(1,\"\",\"\",\"001004\",7),,(0-4),(0-2)\r\n\r\nOK";
static const char *COPS_SCAN_EG25 =
    "+COPS: (1,\"Operator B\",\"Operator B\",\"001002\",7),"
    "(1,\"Operator A\",\"Operator A\",\"001001\",7),,(0-4),(0-2)\r\n\r\nOK";

/* ---------------- synthetic fixtures for the fallback tests ----------------
 * PLMN 001/01, TAC 1, cell id 11259361 (0xABCDE1); none from a capture. */

static const char *CEREG_CAMPED = "+CEREG: 2,1,\"0001\",\"00ABCDE1\",7\r\n\r\nOK";
/* An unsolicited +CEREG (no <n>) landed ahead of the read's own line */
static const char *CEREG_URC_FIRST =
    "+CEREG: 1,\"0002\",\"00ABCDE2\",7\r\n+CEREG: 2,1,\"0001\",\"00ABCDE1\",7\r\n\r\nOK";
static const char *COPS_NUMERIC = "+COPS: 0,2,\"00101\",7\r\n\r\nOK";

static void test_reg_read_form(void) {
    stdat_reg_t reg;

    printf("== registration read form vs unsolicited lines ==\n");
    check(stdat_reg_decode(CEREG_CAMPED, "+CEREG:", "LTE", &reg) == 1 && reg.registered &&
          streq(reg.rat, "LTE") && reg.tac == 1 && reg.ci == 11259361,
          "camped read: TAC 1, cell 11259361");
    check(stdat_reg_decode(CEREG_URC_FIRST, "+CEREG:", "LTE", &reg) == 1 &&
          reg.n == 2 && reg.stat == 1 && reg.have_tac && reg.tac == 1 &&
          reg.have_ci && reg.ci == 11259361,
          "URC ahead of the read: the read's own line is decoded");
    check(stdat_reg_decode("+CEREG: 1,\"0001\",\"00ABCDE1\",7\r\n\r\nOK", "+CEREG:",
                           "LTE", &reg) == 0,
          "URC only (quoted second field): no read");
    check(stdat_reg_decode("+CEREG: 1\r\n\r\nOK", "+CEREG:", "LTE", &reg) == 0,
          "URC with <stat> only: no read");
    check(stdat_reg_decode("+CEREG: 2,100\r\n\r\nOK", "+CEREG:", "LTE", &reg) == 0,
          "three-digit <stat>: no read");
    check(stdat_reg_decode("+CEREG: 6,1\r\n\r\nOK", "+CEREG:", "LTE", &reg) == 0,
          "<n> 6: no read");
    check(stdat_reg_decode("+CEREG: 0,1\r\n\r\nOK", "+CEREG:", "LTE", &reg) == 1 &&
          reg.n == 0 && reg.registered && !reg.have_tac && !reg.have_ci,
          "<n> 0, registered: no identity");
    {
        char text[64];
        check(stdat_eps_reg_text("\r\n+CEREG: 0,5\r\n\r\nOK\r\n", text, sizeof(text)) &&
              strcmp(text, "registered, roaming (5)") == 0,
              "status text: the status is the last field");
        check(stdat_eps_reg_text(CEREG_CAMPED, text, sizeof(text)) &&
              strcmp(text, "registered, home (1)") == 0,
              "status text: area and cell id follow the status");
        check(stdat_eps_reg_text("+CEREG: 0,0\r\n\r\nOK", text, sizeof(text)) &&
              strcmp(text, "not registered, not searching (0)") == 0,
              "status text: a real 0 is still reported");
        check(!stdat_eps_reg_text("ERROR", text, sizeof(text)) && text[0] == '\0' &&
              !stdat_eps_reg_text("+CEREG: 0,x\r\n\r\nOK", text, sizeof(text)) && text[0] == '\0',
              "status text: no status, no text");
    }
    check(stdat_reg_decode(NULL, "+CEREG:", "LTE", &reg) == 0 && reg.n == -1,
          "NULL reply: no read");
    check(stdat_reg_decode("+CEREGX: 2,1\r\nOK", "+CEREG:", "LTE", &reg) == 0,
          "longer prefix is not +CEREG:");
    {
        /* a line longer than the decoder's buffer is refused, not cut */
        char big[600];
        int o = snprintf(big, sizeof(big), "+CEREG: 2,1,\"0001\",\"00ABCDE1\",7");
        while (o < (int) sizeof(big) - 8)
            big[o++] = ',';
        snprintf(big + o, sizeof(big) - (size_t) o, "\r\nOK");
        check(stdat_reg_decode(big, "+CEREG:", "LTE", &reg) == 0, "over-long read line refused");
    }
}

static void test_area_and_cgreg(void) {
    stdat_reg_t reg;
    char obs[MAX_OBS][JSON_BUF_MAX];

    printf("== area widths (LAC / EPS TAC 16 bits, 5GS TAC 24) and CGREG ==\n");
    check(stdat_reg_decode("+CEREG: 2,1,\"FFFF\",\"00ABCDE1\",7\r\nOK", "+CEREG:", "LTE", &reg) &&
          reg.have_tac && reg.tac == 0xFFFF, "EPS TAC 0xFFFF kept");
    check(stdat_reg_decode("+CEREG: 2,1,\"10000\",\"00ABCDE1\",7\r\nOK", "+CEREG:", "LTE", &reg) &&
          !reg.have_tac && reg.have_ci, "EPS TAC 0x10000 dropped, cell id kept");
    check(stdat_reg_decode("+C5GREG: 2,1,\"FFFFFF\",\"00ABCDE1\",11\r\nOK", "+C5GREG:", "NR", &reg) &&
          reg.have_tac && reg.tac == 0xFFFFFF, "5GS TAC 0xFFFFFF kept");
    check(stdat_reg_decode("+C5GREG: 2,1,\"1000000\",\"00ABCDE1\",11\r\nOK", "+C5GREG:", "NR", &reg) &&
          !reg.have_tac, "5GS TAC 0x1000000 dropped");
    check(stdat_reg_decode("+CREG: 2,1,\"-1\",\"00AB\",0\r\nOK", "+CREG:", NULL, &reg) &&
          !reg.have_tac, "signed LAC refused");

    int n = parse_reg("+CGREG: 2,1,\"0001\",\"00ABCDE1\",2\r\n\r\nOK", "+CGREG:", NULL, obs, MAX_OBS);
    check(n == 1, "CGREG registered on UTRAN -> 1 record");
    if (n == 1) {
        check_has(obs[0], "\"rat\":\"WCDMA\"", "CGREG AcT 2 -> WCDMA");
        check_has(obs[0], "\"tac\":1", "CGREG LAC 1");
        check_has(obs[0], "\"cell_id\":11259361", "CGREG cell id 11259361");
    }
}

/* The read with a <rac> between the TAC and the cell id */
static void test_reg_rac(void) {
    static const struct { const char *line; int have_ci; uint64_t ci; const char *rat, *what; } c[] = {
        { "+CEREG: 2,1,\"1234\",\"5A\",\"ABCDE1\",7", 1, 0xABCDE1, "LTE", "RAC, then the cell id" },
        { "+CEREG: 2,1,\"1234\",\"5\",\"ABCDE1\",7", 1, 0xABCDE1, "LTE", "one-digit RAC" },
        { "+CEREG: 2,1,\"1234\",\"\",\"ABCDE1\",7", 1, 0xABCDE1, "LTE", "empty RAC" },
        { "+CEREG: 2,1,\"1234\",\"5A\",\"ABCDE1\",7,0,0", 1, 0xABCDE1, "LTE", "RAC and a reject cause" },
        { "+CEREG: 2,1,\"1234\",\"5A\",\"ABCDE1\"", 1, 0xABCDE1, "LTE", "RAC, no <AcT>" },
        { "+CEREG: 2,1, 1234, 5A ,ABCDE1 ,7", 1, 0xABCDE1, "LTE", "RAC, unquoted and padded" },
        { "+CEREG: 2,1, 1234,ABCDE1 ,7 ", 1, 0xABCDE1, "LTE", "no RAC, unquoted and padded" },
        { "+CEREG: 2,1,\"1234\",\"ABCDE1\",7", 1, 0xABCDE1, "LTE", "no RAC" },
        { "+CGREG: 2,1,\"1234\",\"5A\",\"ABCDE1\",2", 1, 0xABCDE1, "WCDMA", "the <AcT> after the cell id" },
        { "+CEREG: 2,1,\"1234\",\"ABC\",\"ABCDE1\",7", 1, 0xABC, "LTE", "three digits are no RAC" },
        { "+CEREG: 2,1,\"1234\",\"1A\",7,0,0", 1, 0x1A, "LTE", "a two-digit cell id is not a RAC" },
        { "+CGREG: 2,1,\"1234\",\"5AB\",2,\"5A\"", 1, 0x5AB, "WCDMA", "RAC after the <AcT>" },
        { "+CEREG: 2,1,\"1234\",\"5A\",\"XYZ\",7", 1, 0x5A, "LTE", "no hex after it: not a RAC" },
        { "+CEREG: 2,1,\"1234\",\"ZZ\",\"ABCDE1\",7", 0, 0, "LTE", "a field that is not hex is no RAC" },
        { "+C5GREG: 2,1,\"1234\",\"ABCDE1\",11,2,\"01\"", 1, 0xABCDE1, "NR", "+C5GREG with an S-NSSAI" },
    };

    printf("== registration read with a RAC ==\n");
    for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
        stdat_reg_t reg;
        char prefix[16];
        size_t pl = strcspn(c[i].line, ":") + 1;

        snprintf(prefix, sizeof(prefix), "%.*s", (int) pl, c[i].line);
        check(stdat_reg_decode(c[i].line, prefix, "LTE", &reg) && reg.have_tac &&
              reg.tac == 0x1234 && reg.have_ci == c[i].have_ci && reg.ci == c[i].ci &&
              streq(reg.rat, c[i].rat), c[i].what);
    }
}

static void test_cops_numeric(void) {
    stdat_cops_t cops;
    char obs[MAX_OBS][JSON_BUF_MAX];

    printf("== COPS? numeric format ==\n");
    check(stdat_cops_decode(COPS_NUMERIC, &cops) && cops.fmt == 2 && cops.have_plmn &&
          streq(cops.mcc, "001") && streq(cops.mnc, "01") && !cops.have_name &&
          streq(cops.rat, "LTE"), "numeric 00101 -> mcc 001, mnc 01 (two digits kept)");
    int n = parse_cops_query(COPS_NUMERIC, obs, MAX_OBS);
    check(n == 1, "COPS? numeric -> 1 record");
    if (n == 1) {
        check_has(obs[0], "\"mcc\":\"001\"", "COPS? numeric mcc");
        check_has(obs[0], "\"mnc\":\"01\"", "COPS? numeric mnc");
        check_lacks(obs[0], "\"operator_name\"", "COPS? numeric carries no name");
    }
    check(stdat_cops_decode("+COPS: 0,2,\"0010\",7\r\nOK", &cops) && !cops.have_plmn &&
          !cops.have_name, "four digits: no PLMN, no name");
    check(parse_cops_query("+COPS: 0,2,\"0010\",7\r\nOK", obs, MAX_OBS) == 0,
          "COPS? malformed numeric -> 0 records");
    check(stdat_cops_decode("+COPS: 0,2,\"00101x\",7\r\nOK", &cops) && !cops.have_plmn,
          "non-digit PLMN refused");
    check(stdat_cops_decode("+COPS: 0,2,\"0010123\",7\r\nOK", &cops) && !cops.have_plmn,
          "seven-digit PLMN refused");
    check(stdat_cops_decode("+COPS: 0,0,\"Op, A\",7\r\nOK", &cops) && cops.have_name &&
          streq(cops.name, "Op, A"), "comma inside a quoted name kept");
    check(stdat_cops_decode("+COPS: 0\r\nOK", &cops) && cops.mode == 0 && cops.fmt == -1,
          "mode-only read: no format");
    check(stdat_cops_decode("+COPS: (1,\"A\",\"A\",\"00101\",7)\r\nOK", &cops) == 0,
          "scan form is not a read");
}

static void test_cops_names(void) {
    static const struct { const char *oper, *mcc, *mnc, *name, *rat, *what; } c[] = {
        { "\"001 010\",7", "001", "010", NULL, "LTE", "PLMN digits as the name" },
        { "\"001 01\",7", "001", "01", NULL, "LTE", "PLMN digits, two-digit MNC" },
        { "\"001 010 ABCD LTE+\",7", "001", "010", NULL, "LTE", "PLMN digits with text after them" },
        { "\"001 0101\",7", NULL, NULL, "001 0101", "LTE", "four digits are no MNC" },
        { "\"001 01x\",7", NULL, NULL, "001 01x", "LTE", "digits run into text: a name" },
        { "\"001-010\",7", NULL, NULL, "001-010", "LTE", "only a space parts the PLMN digits" },
        { "\"001 1\",7", NULL, NULL, "001 1", "LTE", "one digit is no MNC" },
        { "\"01 010\",7", NULL, NULL, "01 010", "LTE", "two digits are no MCC" },
        { "\"A\",7", NULL, NULL, "A", "LTE", "a one-letter name" },
        { "\"001 01010101\",7", NULL, NULL, "001 01010101", "LTE", "a long number is no PLMN" },
        { "\"Operator A \",7", NULL, NULL, "Operator A", "LTE", "spaces after a name dropped" },
        { "\" \",0", NULL, NULL, NULL, NULL, "blank name: no operator, no RAT" },
        { "\"\",0", NULL, NULL, NULL, NULL, "empty name: no operator, no RAT" },
        { "\"Limited Service\",7", NULL, NULL, NULL, NULL, "service state: no operator" },
        { "\"Limited Service ABCD LTE+\",7", NULL, NULL, NULL, NULL, "service state with text after it" },
    };
    char obs[MAX_OBS][JSON_BUF_MAX];

    printf("== COPS? names that are no name ==\n");
    for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
        stdat_cops_t cops;
        char r[96];

        snprintf(r, sizeof(r), "+COPS: 0,0,%s\r\n\r\nOK", c[i].oper);
        check(stdat_cops_decode(r, &cops) && cops.fmt == 0 &&
              cops.have_plmn == (c[i].mcc != NULL) && cops.have_name == (c[i].name != NULL) &&
              (!cops.have_plmn || (streq(cops.mcc, c[i].mcc) && streq(cops.mnc, c[i].mnc))) &&
              (!cops.have_name || streq(cops.name, c[i].name)) &&
              streq(cops.rat, c[i].rat), c[i].what);
        check(parse_cops_query(r, obs, MAX_OBS) == (c[i].mcc != NULL || c[i].name != NULL),
              "  and a record only with an operator");
    }
}

/* A scan with each operator, and each closing parenthesis, on its own line */
static void test_cops_scan_lines(void) {
    static const char *scan =
        "+COPS: (2,\"Operator A\",\"Operator A\",\"001001\",7\r\n),"
        "(1,\"Operator B\",\"Operator B\",\"001002\",12\r\n),"
        "(3,\"Operator C\",\"Operator C\",\"001003\",7)\r\n,,(0,1,2,3,4),(0,1,2)\r\n\r\nOK";
    static const char *lines =
        "AT+COPS=?\r\n+COPS: (2,\"Operator A\",\"Operator A\",\"001001\",7)\r\n"
        "),(1,\"Operator B\",\"Operator B\",\"001002\",12)\r\n"
        "),(3,\"Operator C\",\"Operator C\",\"001003\",7)\r\n),,(0-4),(0-2)\r\n\r\nOK";
    char obs[MAX_OBS][JSON_BUF_MAX];

    printf("== COPS=? over several lines ==\n");
    for (int i = 0; i < 2; i++) {
        int n = parse_cops_scan(i ? lines : scan, obs, MAX_OBS);
        check(n == 3, "three operators");
        if (n != 3)
            continue;
        check_has(obs[0], "\"rat\":\"LTE\",\"mcc\":\"001\",\"mnc\":\"001\"", "first: LTE, 001/001");
        check_has(obs[0], "\"is_serving\":true", "first is the current one");
        check_has(obs[1], "\"rat\":\"NR\",\"mcc\":\"001\",\"mnc\":\"002\"", "second: NR, 001/002");
        check_has(obs[2], "\"rat\":\"LTE\",\"mcc\":\"001\",\"mnc\":\"003\"", "third: LTE, 001/003");
    }
    check(parse_cops_scan("+COPS: (2,\"Operator A\",\"Operator A\",\"001001\"", obs, MAX_OBS) == 0,
          "a tuple cut short is not read");
    check(parse_cops_scan(scan, obs, 2) == 2, "no more than the caller's limit");
}

/* The nine-field CESQ, whose last three are the NR cell's */
static void test_cesq_nr(void) {
    enum { NONE = 999 };        /* no value */
    static const struct { const char *cesq, *rat; int nr; long rsrp, rsrq, sinr; const char *what; } c[] = {
        { "255,255,66,76,56", "NR", 1, -80, -10, 5, "NR: -156+76, (66-86)/2, (56-46)/2" },
        { "255,255,66,76,56", NULL, 1, -80, -10, 5, "no RAT, no LTE reading: NR" },
        { "255,255,66,76,56", "LTE", 0, NONE, NONE, NONE, "LTE cell: the NR three are not its" },
        { "30,60,66,76,56", "LTE", 0, -80, -5, NONE, "both sets, LTE cell: LTE" },
        { "30,60,66,76,56", "NR", 1, -80, -10, 5, "both sets, NR cell: NR" },
        { "30,60,255,76,255", "NR", 1, -80, NONE, NONE, "NR cell: a missing value is not filled from LTE" },
        { "30,60,66,76,56", NULL, 0, -80, -5, NONE, "both sets, no RAT: LTE" },
        { "255,255,87,126,47", "NR", 0, NONE, NONE, NONE, "ss_rsrp 126: not measured" },
        { "255,255,87,255,47", "NR", 0, NONE, NONE, NONE, "ss_rsrp 255: not known" },
        { "255,255,255,76,255", "NR", 1, -80, NONE, NONE, "ss_rsrp alone" },
        { "255,255,0,0,0", "NR", 1, -156, -43, -23, "lowest indexes" },
        { "255,255,126,125,127", "NR", 1, -31, 20, 40, "highest indexes" },
        { "255,255,127,76,128", "NR", 1, -80, NONE, NONE, "ss_rsrq 127 and ss_sinr 128 are out of range" },
        { "30,60", "NR", 0, -80, -5, NONE, "six fields on an NR cell: as before" },
        { "30,60,66,76", "NR", 0, -80, -5, NONE, "eight fields: not the NR form" },
    };

    printf("== CESQ with NR fields ==\n");
    for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
        stdat_signal_t s;
        char r[96];

        memset(&s, 0, sizeof(s));
        snprintf(r, sizeof(r), "+CESQ: 99,99,255,255,%s\r\n\r\nOK", c[i].cesq);
        stdat_cesq_decode(r, c[i].rat, &s);
        check(s.nr == c[i].nr && !s.have_rssi &&
              (s.have_rsrp ? s.rsrp : NONE) == c[i].rsrp &&
              (s.have_rsrq ? s.rsrq : NONE) == c[i].rsrq &&
              (s.have_sinr ? s.sinr : NONE) == c[i].sinr, c[i].what);
    }

    char obs[MAX_OBS][JSON_BUF_MAX];
    const char *cesq = "+CESQ:  99, 99, 255, 255, 255, 255, 66, 76, 56\r\n\r\nOK";
    int n = parse_cesq(cesq, obs, MAX_OBS);
    check(n == 1, "CESQ, NR only -> 1 record");
    if (n == 1)
        check_has(obs[0], "\"rat\":\"NR\",\"rsrp\":-80,\"rsrq\":-10,\"sinr\":5", "CESQ NR values, as NR");

    const char *reads[STDAT_GENERIC_N] = { C5GREG_RM520N, "", "", "", "", cesq, "" };
    n = parse_generic_serving(reads, obs, MAX_OBS);
    check(n == 1, "merge, NR cell -> 1 record");
    if (n == 1)
        check_has(obs[0], "\"rsrp\":-80,\"rsrq\":-10,\"sinr\":5", "merge takes the NR values");
    reads[STDAT_G_C5GREG] = "";
    reads[STDAT_G_CEREG] = CEREG_CAMPED;
    n = parse_generic_serving(reads, obs, MAX_OBS);
    check(n == 1, "merge, LTE cell -> 1 record");
    if (n == 1)
        check_lacks(obs[0], "\"rsrp\"", "merge: an LTE cell does not get the NR values");
}

static void test_merge_numeric_plmn(void) {
    char obs[MAX_OBS][JSON_BUF_MAX];
    const char *reads[STDAT_GENERIC_N] = { "", "", "", "", "", "", "" };

    printf("== generic merge with a numeric PLMN ==\n");
    reads[STDAT_G_CEREG] = CEREG_URC_FIRST;
    reads[STDAT_G_COPS] = COPS_NUMERIC;
    reads[STDAT_G_CSQ] = "+CSQ: 20,99\r\n\r\nOK";
    int n = parse_generic_serving(reads, obs, MAX_OBS);
    check(n == 1, "merge -> 1 record");
    if (n == 1) {
        check_has(obs[0], "\"rat\":\"LTE\"", "merge rat LTE");
        check_has(obs[0], "\"mcc\":\"001\"", "merge mcc from COPS? numeric");
        check_has(obs[0], "\"mnc\":\"01\"", "merge mnc from COPS? numeric");
        check_has(obs[0], "\"tac\":1", "merge TAC 1 from the read, not the URC");
        check_has(obs[0], "\"cell_id\":11259361", "merge cell id from the read, not the URC");
        check_has(obs[0], "\"rssi\":-73", "merge rssi from CSQ 20");
        check_has(obs[0], "\"is_serving\":true", "merge is serving");
    }

    /* No RAT from either registration read or a COPS? without an operator */
    reads[STDAT_G_CEREG] = "";
    reads[STDAT_G_CREG] = "+CREG: 2,1,\"0001\",\"00ABCDE1\"\r\n\r\nOK";
    reads[STDAT_G_COPS] = "+COPS: 0,0,\" \",0\r\n\r\nOK";
    n = parse_generic_serving(reads, obs, MAX_OBS);
    check(n == 1, "merge with a blank operator -> 1 record");
    if (n == 1)
        check_lacks(obs[0], "\"rat\"", "merge: a blank operator's <AcT> 0 is not GSM");
    reads[STDAT_G_CREG] = "";
    reads[STDAT_G_COPS] = COPS_NUMERIC;

    /* CGREG camps when CEREG does not */
    reads[STDAT_G_CEREG] = CEREG_SEARCHING;
    reads[STDAT_G_CGREG] = "+CGREG: 2,5,\"0001\",\"00ABCDE1\",6\r\n\r\nOK";
    n = parse_generic_serving(reads, obs, MAX_OBS);
    check(n == 1, "merge from CGREG (roaming) -> 1 record");
    if (n == 1)
        check_has(obs[0], "\"rat\":\"WCDMA\"", "merge rat from CGREG AcT 6");
}

static void test_settings(void) {
    stdat_generic_t g;
    char cmd[32];
    long cur = -1;

    printf("== settings: registration <n> and COPS? <format> ==\n");
    stdat_generic_reset(&g);
    check(stdat_setting_current(STDAT_G_CEREG, "+CEREG: 0,1\r\nOK") == 0, "CEREG <n> 0 read");
    check(stdat_setting_current(STDAT_G_COPS, "+COPS: 0,0,\"Op\",7\r\nOK") == 0, "COPS <format> 0 read");
    check(stdat_setting_current(STDAT_G_COPS, "+COPS: 0\r\nOK") == -1, "mode-only COPS: unknown");
    check(stdat_setting_current(STDAT_G_COPS, "+COPS: 0,7,\"Op\",7\r\nOK") == -1, "COPS <format> 7: unknown");
    check(stdat_setting_current(STDAT_G_CSQ, "+CSQ: 20,99\r\nOK") == -1, "CSQ has no setting");

    check(stdat_setting_wanted(&g, STDAT_G_CEREG, "+CEREG: 0,1\r\nOK", &cur) && cur == 0,
          "CEREG <n> 0 wants setting");
    check(stdat_setting_cmd(STDAT_G_CEREG, STDAT_SET_WANT, cmd, sizeof(cmd)) && streq(cmd, "AT+CEREG=2"),
          "CEREG setting command");
    check(stdat_setting_cmd(STDAT_G_C5GREG, 2, cmd, sizeof(cmd)) && streq(cmd, "AT+C5GREG=2"),
          "C5GREG setting command");
    check(stdat_setting_cmd(STDAT_G_COPS, 2, cmd, sizeof(cmd)) && streq(cmd, "AT+COPS=3,2"),
          "COPS format command uses mode 3 (format only)");
    check(!stdat_setting_cmd(STDAT_G_CSQ, 2, cmd, sizeof(cmd)), "no setting command for CSQ");
    check(!stdat_setting_cmd(STDAT_G_CEREG, 6, cmd, sizeof(cmd)), "value 6 refused");
    check(!stdat_setting_cmd(STDAT_G_CEREG, 2, cmd, 4), "short buffer refused");

    check(!stdat_setting_wanted(&g, STDAT_G_CREG, "+CREG: 2,1\r\nOK", &cur) &&
          (g.set_done & (1u << STDAT_G_CREG)), "CREG already <n> 2: done, untouched");
    check(!stdat_setting_wanted(&g, STDAT_G_CGREG, "+CGREG: 3,1\r\nOK", &cur),
          "CGREG <n> 3 carries location: untouched");
    check(!stdat_setting_wanted(&g, STDAT_G_COPS, "+COPS: 0\r\nOK", &cur) &&
          !(g.set_done & (1u << STDAT_G_COPS)), "mode-only COPS: asked again later");
    check(!stdat_setting_wanted(&g, STDAT_G_CESQ, "+CESQ: 99\r\nOK", &cur), "CESQ never set");

    check(stdat_setting_note(&g, STDAT_G_CEREG, 0, 6, "\r\nOK\r\n") == STDAT_SET_CHANGED &&
          (g.set_changed & (1u << STDAT_G_CEREG)) && g.prior[STDAT_G_CEREG] == 0,
          "OK: changed, prior 0 kept");
    check(!stdat_setting_wanted(&g, STDAT_G_CEREG, "+CEREG: 0,1\r\nOK", &cur),
          "changed verb is not set again");
    check(stdat_restore_cmd(&g, STDAT_G_CEREG, cmd, sizeof(cmd)) && streq(cmd, "AT+CEREG=0"),
          "restore puts <n> 0 back");
    check(!stdat_restore_cmd(&g, STDAT_G_CREG, cmd, sizeof(cmd)), "no restore for an untouched verb");
    stdat_restore_done(&g, STDAT_G_CEREG);
    check(!(g.set_changed & (1u << STDAT_G_CEREG)) && !(g.set_done & (1u << STDAT_G_CEREG)),
          "restore done: forgotten, checked afresh later");

    check(stdat_setting_note(&g, STDAT_G_COPS, 1, 7, "\r\nERROR\r\n") == STDAT_SET_REFUSED &&
          (g.set_done & (1u << STDAT_G_COPS)) && !(g.set_changed & (1u << STDAT_G_COPS)),
          "ERROR: refused, never asked again, nothing to restore");
    check(stdat_setting_note(&g, STDAT_G_CEREG, 7, 6, "\r\nOK\r\n") == STDAT_SET_REFUSED &&
          !(g.set_changed & (1u << STDAT_G_CEREG)), "prior out of range: not recorded");
    check(stdat_setting_note(&g, STDAT_G_CSQ, 0, 6, "\r\nOK\r\n") == STDAT_SET_REFUSED &&
          g.set_changed == 0, "CSQ setting note ignored");

    stdat_generic_reset(&g);
    for (int r = 0; r < STDAT_GENERIC_PROBE_ROUNDS; r++) {
        check(!(g.set_done & (1u << STDAT_G_CEREG)), "timeouts: still retried under the cap");
        check(stdat_setting_note(&g, STDAT_G_CEREG, 0, 0, "") == STDAT_SET_RETRY, "timeout: retry");
    }
    check((g.set_done & (1u << STDAT_G_CEREG)) && !(g.set_changed & (1u << STDAT_G_CEREG)),
          "timeouts: cap ends the retries");
    stdat_generic_reset(&g);
    check(stdat_setting_note(&g, STDAT_G_CEREG, 0, 6, "\r\n+CME ERROR: 14\r\n") == STDAT_SET_RETRY,
          "SIM busy: retry");
}

static void test_fallback_state(void) {
    stdat_generic_t g;
    const char *miss = "\r\n+CPSI: NO SERVICE,Online\r\n\r\nOK\r\n";

    printf("== fallback: when the generic reads join a vendor command ==\n");
    stdat_generic_reset(&g);
    check(stdat_fallback_vendor_due(&g), "vendor command sent while not on the fallback");
    check(stdat_fallback_note(&g, 30, 0, miss) == 0 && stdat_fallback_note(&g, 30, 0, miss) == 0 &&
          !g.fallback, "two misses: no fallback");
    check(stdat_fallback_note(&g, 30, 0, miss) == 1 && g.fallback, "third miss: fallback on");
    int skipped = 0;
    while (!stdat_fallback_vendor_due(&g) && skipped < 100) {
        stdat_fallback_vendor_skipped(&g);
        skipped++;
    }
    check(skipped == STDAT_FALLBACK_VENDOR_EVERY - 1, "vendor retried every tenth poll on the fallback");
    check(stdat_fallback_note(&g, 30, 0, miss) == 0 && g.fallback && !stdat_fallback_vendor_due(&g),
          "a miss on the fallback waits again");
    check(stdat_fallback_note(&g, 30, 1, "+CPSI: LTE\r\nOK") == -1 && !g.fallback &&
          stdat_fallback_vendor_due(&g) && g.vendor_misses == 0, "a serving cell turns it off");

    stdat_generic_reset(&g);
    for (int i = 0; i < 10; i++)
        stdat_fallback_note(&g, 0, 0, "");
    check(!g.fallback, "timeouts never count as misses");
    for (int i = 0; i < 10; i++)
        stdat_fallback_note(&g, 20, 0, "\r\n+CME ERROR: 14\r\n");
    check(!g.fallback, "SIM busy never counts as a miss");
    for (int i = 0; i < 10; i++)
        stdat_fallback_note(&g, 20, 0, "\r\n+CPSI: NO SERVICE");
    check(!g.fallback, "a reply cut off before OK never counts");
    stdat_fallback_note(&g, 30, 0, miss);
    stdat_fallback_note(&g, 30, 0, miss);
    stdat_fallback_note(&g, 30, 1, "+CPSI: LTE\r\nOK");
    stdat_fallback_note(&g, 30, 0, miss);
    stdat_fallback_note(&g, 30, 0, miss);
    check(!g.fallback, "misses must be in a row");
    check(stdat_fallback_note(&g, 6, 0, "\r\nERROR\r\n") == 1, "ERROR replies count as misses");
}

/* --- replay: a scripted modem behind the generic poll's AT exchange --- */

#define SIM_LOG_MAX 512

typedef struct {
    int  reg_n[STDAT_GENERIC_REG_N];   /* each registration verb's <n> */
    int  cops_fmt;
    int  vendor;            /* 1: has the vendor command */
    int  vendor_hit;        /* the vendor command gives a serving cell */
    int  urc;               /* an unsolicited +CEREG lands ahead of each read */
    int  stop_after;        /* > 0: STDAT_AT_STOP after this many exchanges */
    int  serial_error_on;   /* exchange number that fails, 0 = never */
    int  exchanges;
    int  log_n;
    char log[SIM_LOG_MAX][24];
} sim_modem_t;

static int sim_count(const sim_modem_t *s, const char *cmd) {
    int c = 0;
    for (int i = 0; i < s->log_n; i++)
        c += streq(s->log[i], cmd);
    return c;
}

static int sim_reg_index(const char *verb) {
    static const char *const v[STDAT_GENERIC_REG_N] = { "C5GREG", "CEREG", "CGREG", "CREG" };
    for (int i = 0; i < STDAT_GENERIC_REG_N; i++)
        if (strncmp(verb, v[i], strlen(v[i])) == 0 &&
            (verb[strlen(v[i])] == '?' || verb[strlen(v[i])] == '='))
            return i;
    return -1;
}

static int sim_reply(char *resp, size_t sz, const char *text) {
    snprintf(resp, sz, "%s", text);
    return (int) strlen(resp);
}

/* LTE, registered home on PLMN 001/01, TAC 1, cell 11259361. The modem has
 * CEREG, CGREG (not registered on PS UTRAN) and CREG (refuses <n> 2); no
 * C5GREG and no CESQ; CSQ index 20. */
static int sim_at(void *ctx, const char *cmd, char *resp, size_t sz, int timeout_ms) {
    sim_modem_t *s = (sim_modem_t *) ctx;
    (void) timeout_ms;

    s->exchanges++;
    if (s->log_n < SIM_LOG_MAX)
        snprintf(s->log[s->log_n++], sizeof(s->log[0]), "%s", cmd);
    if (s->stop_after > 0 && s->exchanges > s->stop_after)
        return STDAT_AT_STOP;
    if (s->serial_error_on > 0 && s->exchanges == s->serial_error_on)
        return -1;

    if (strncmp(cmd, "AT+", 3) != 0)
        return sim_reply(resp, sz, "\r\nERROR\r\n");
    const char *verb = cmd + 3;

    if (streq(cmd, "AT+CPSI?")) {
        if (!s->vendor)
            return sim_reply(resp, sz, "\r\nERROR\r\n");
        return sim_reply(resp, sz, s->vendor_hit ?
                         "\r\n+CPSI: LTE,Online,001-01,0x0001,11259361,1,EUTRAN-BAND3,100,5,5,-90,-1000,-60,15\r\n\r\nOK\r\n" :
                         "\r\n+CPSI: NO SERVICE,Online\r\n\r\nOK\r\n");
    }

    int ri = sim_reg_index(verb);
    if (ri >= 0) {
        const char *rest = verb + strcspn(verb, "?=");
        char pfx[16];
        snprintf(pfx, sizeof(pfx), "+%.*s:", (int) strcspn(verb, "?="), verb);
        if (ri == STDAT_G_C5GREG)
            return sim_reply(resp, sz, "\r\nERROR\r\n");
        if (streq(rest, "=?"))
            return sim_reply(resp, sz, "\r\n+CREG: (0-2)\r\n\r\nOK\r\n");
        if (rest[0] == '=') {
            long v = strtol(rest + 1, NULL, 10);
            if (ri == STDAT_G_CREG && v == 2)
                return sim_reply(resp, sz, "\r\n+CME ERROR: 4\r\n");
            s->reg_n[ri] = (int) v;
            return sim_reply(resp, sz, "\r\nOK\r\n");
        }
        char body[160];
        const char *urc = (s->urc && ri == STDAT_G_CEREG) ? "+CEREG: 1,\"0002\",\"00ABCDE2\",7\r\n" : "";
        if (ri == STDAT_G_CEREG && s->reg_n[ri] >= 2)
            snprintf(body, sizeof(body), "\r\n%s%s %d,1,\"0001\",\"00ABCDE1\",7\r\n\r\nOK\r\n",
                     urc, pfx, s->reg_n[ri]);
        else if (ri == STDAT_G_CGREG)
            snprintf(body, sizeof(body), "\r\n%s %d,0\r\n\r\nOK\r\n", pfx, s->reg_n[ri]);
        else
            snprintf(body, sizeof(body), "\r\n%s%s %d,1\r\n\r\nOK\r\n", urc, pfx, s->reg_n[ri]);
        return sim_reply(resp, sz, body);
    }

    if (streq(cmd, "AT+COPS?"))
        return sim_reply(resp, sz, s->cops_fmt == 2 ? "\r\n+COPS: 0,2,\"00101\",7\r\n\r\nOK\r\n" :
                                                      "\r\n+COPS: 0,0,\"Operator A\",7\r\n\r\nOK\r\n");
    if (strncmp(cmd, "AT+COPS=3,", 10) == 0) {
        s->cops_fmt = (int) strtol(cmd + 10, NULL, 10);
        return sim_reply(resp, sz, "\r\nOK\r\n");
    }
    if (streq(cmd, "AT+CESQ") || streq(cmd, "AT+CESQ=?"))
        return sim_reply(resp, sz, "\r\nERROR\r\n");
    if (streq(cmd, "AT+CSQ=?"))
        return sim_reply(resp, sz, "\r\n+CSQ: (0-31,99),(0-7,99)\r\n\r\nOK\r\n");
    if (streq(cmd, "AT+CSQ"))
        return sim_reply(resp, sz, "\r\n+CSQ: 20,99\r\n\r\nOK\r\n");
    return sim_reply(resp, sz, "\r\nERROR\r\n");
}

/* The probe generic_poll_probe runs on the first generic poll */
static void sim_probe(stdat_generic_t *g, sim_modem_t *s) {
    char r[256];
    for (int i = 0; i < STDAT_GENERIC_N; i++) {
        if (STDAT_GENERIC_TEST[i] == NULL || (g->settled & (1u << i)))
            continue;
        r[0] = '\0';
        int n = sim_at(s, STDAT_GENERIC_TEST[i], r, sizeof(r), 3000);
        stdat_generic_note(g, i, n, r);
    }
    stdat_generic_round_done(g);
}

/* One serving poll, in capture_thread's order: the vendor command when due
 * and its fallback note, then the generic reads when there is no vendor
 * command or the fallback is on. Returns the observation count. */
static int sim_serving_poll(stdat_generic_t *g, sim_modem_t *s, int has_vendor,
                            char obs[][JSON_BUF_MAX], int *n_out, int *vendor_sent) {
    static char replies[STDAT_GENERIC_N][STDAT_GENERIC_REPLY_MAX];
    char resp[512];
    stdat_poll_events_t ev;
    int n = 0, count = 0;

    *vendor_sent = has_vendor && stdat_fallback_vendor_due(g);
    resp[0] = '\0';
    if (!*vendor_sent) {
        if (has_vendor)
            stdat_fallback_vendor_skipped(g);
    } else {
        n = sim_at(s, "AT+CPSI?", resp, sizeof(resp), 5000);
        if (n > 0 && strstr(resp, "+CPSI: LTE") != NULL)
            count = 1;
    }
    if (*vendor_sent && n >= 0 && stdat_fallback_note(g, n, count, resp) == -1)
        stdat_generic_restore_ex(g, sim_at, s, 0);
    if (n >= 0 && count == 0 && (!has_vendor || g->fallback)) {
        if (!g->probed)
            sim_probe(g, s);
        count = stdat_generic_poll(g, sim_at, s, replies, obs, MAX_OBS, &n, &ev);
    }
    *n_out = n;
    return count;
}

static void test_replay_vendor_fallback(void) {
    stdat_generic_t g;
    static sim_modem_t s;
    char obs[MAX_OBS][JSON_BUF_MAX];
    int n, sent, count;

    printf("== replay: vendor command loses the cell, generic fallback, recovery ==\n");
    stdat_generic_reset(&g);
    memset(&s, 0, sizeof(s));
    s.vendor = 1;
    s.urc = 1;

    for (int p = 0; p < 2; p++) {
        count = sim_serving_poll(&g, &s, 1, obs, &n, &sent);
        check(sent && count == 0 && !g.fallback, "polls 1-2: vendor misses, no fallback yet");
    }
    check(sim_count(&s, "AT+CEREG?") == 0 && sim_count(&s, "AT+CSQ") == 0,
          "no generic reads before the fallback");

    count = sim_serving_poll(&g, &s, 1, obs, &n, &sent);
    check(sent && g.fallback && count == 1 && n == 1, "poll 3: fallback on, generic serving cell");
    if (count == 1) {
        check_has(obs[0], "\"observation_type\":\"generic\"", "fallback record is marked generic");
        check_has(obs[0], "\"rat\":\"LTE\"", "fallback rat LTE");
        check_has(obs[0], "\"mcc\":\"001\"", "fallback mcc 001");
        check_has(obs[0], "\"mnc\":\"01\"", "fallback mnc 01");
        check_has(obs[0], "\"tac\":1", "fallback TAC 1");
        check_has(obs[0], "\"cell_id\":11259361", "fallback cell id");
        check_has(obs[0], "\"rssi\":-73", "fallback rssi from CSQ");
        check_lacks(obs[0], "\"operator_name\"", "numeric COPS carries no name");
    }
    check(sim_count(&s, "AT+CEREG=2") == 1 && sim_count(&s, "AT+CGREG=2") == 1 &&
          sim_count(&s, "AT+COPS=3,2") == 1 && sim_count(&s, "AT+CREG=2") == 1,
          "each setting asked once");
    check(sim_count(&s, "AT+C5GREG?") == 0 && sim_count(&s, "AT+CESQ") == 0,
          "refused verbs never read");

    int vendor_polls = 0, generic_cells = 0;
    for (int p = 0; p < STDAT_FALLBACK_VENDOR_EVERY - 1; p++) {
        count = sim_serving_poll(&g, &s, 1, obs, &n, &sent);
        vendor_polls += sent;
        generic_cells += count;
    }
    check(vendor_polls == 0 && generic_cells == STDAT_FALLBACK_VENDOR_EVERY - 1,
          "next nine polls: generic cells, vendor command left out");
    check(sim_count(&s, "AT+CEREG=2") == 1 && sim_count(&s, "AT+CREG=2") == 1 &&
          sim_count(&s, "AT+COPS=3,2") == 1, "settings never asked twice, refusals not retried");
    check(sim_count(&s, "AT+CEREG=?") == 1, "test forms probed once");

    s.vendor_hit = 1;
    int before = s.log_n;
    count = sim_serving_poll(&g, &s, 1, obs, &n, &sent);
    check(sent && count == 1 && !g.fallback, "tenth poll: vendor retried, gives a cell, fallback off");
    check(s.reg_n[STDAT_G_CEREG] == 0 && s.reg_n[STDAT_G_CGREG] == 0 && s.cops_fmt == 0 &&
          s.reg_n[STDAT_G_CREG] == 0, "the modem's own settings are back");
    int generic_reads = 0;
    for (int i = before; i < s.log_n; i++)
        generic_reads += streq(s.log[i], "AT+CSQ");
    check(generic_reads == 0, "no generic reads once the vendor command answers");
    check(g.set_changed == 0, "nothing left to restore");

    count = sim_serving_poll(&g, &s, 1, obs, &n, &sent);
    check(sent && count == 1, "next poll: vendor command only");

    /* A serial error on the vendor command sends no generic reads */
    s.vendor_hit = 0;
    for (int p = 0; p < 3; p++)
        sim_serving_poll(&g, &s, 1, obs, &n, &sent);
    check(g.fallback, "fallback on again after three misses");
    while (!stdat_fallback_vendor_due(&g))
        stdat_fallback_vendor_skipped(&g);
    before = s.log_n;
    s.serial_error_on = s.exchanges + 1;
    count = sim_serving_poll(&g, &s, 1, obs, &n, &sent);
    check(n < 0 && count == 0 && s.log_n == before + 1, "serial error: no generic reads after it");
    s.serial_error_on = 0;

    /* Teardown restores what the fallback set */
    check(g.set_changed != 0, "settings changed again on the second fallback");
    check(stdat_generic_restore_ex(&g, sim_at, &s, 0) == 0 && g.set_changed == 0 &&
          s.reg_n[STDAT_G_CEREG] == 0 && s.cops_fmt == 0, "close restores them");
}

static void test_replay_no_vendor(void) {
    stdat_generic_t g;
    static sim_modem_t s;
    char obs[MAX_OBS][JSON_BUF_MAX];
    int n, sent;

    printf("== replay: modem with no vendor command ==\n");
    stdat_generic_reset(&g);
    memset(&s, 0, sizeof(s));
    int cells = 0;
    for (int p = 0; p < 5; p++)
        cells += sim_serving_poll(&g, &s, 0, obs, &n, &sent);
    check(cells == 5 && sim_count(&s, "AT+CPSI?") == 0, "every poll places the cell");
    check(sim_count(&s, "AT+CEREG=2") == 1 && sim_count(&s, "AT+CEREG?") == 6,
          "one setting, one re-read, then one read a poll");

    /* A modem already at <n> 2 and the numeric format is left alone */
    stdat_generic_reset(&g);
    memset(&s, 0, sizeof(s));
    for (int i = 0; i < STDAT_GENERIC_REG_N; i++)
        s.reg_n[i] = 2;
    s.cops_fmt = 2;
    cells = sim_serving_poll(&g, &s, 0, obs, &n, &sent);
    check(cells == 1 && g.set_changed == 0 && sim_count(&s, "AT+CEREG=2") == 0 &&
          sim_count(&s, "AT+COPS=3,2") == 0, "settings already right: nothing sent");
    check(stdat_generic_restore_ex(&g, sim_at, &s, 0) == 0 && sim_count(&s, "AT+CEREG=2") == 0,
          "nothing to restore");
}

static int fail_at(void *ctx, const char *cmd, char *resp, size_t sz, int timeout_ms) {
    (void) ctx; (void) cmd; (void) timeout_ms;
    snprintf(resp, sz, "\r\nOK\r\n");
    return 0;   /* every exchange times out */
}

static void test_poll_stop_and_error(void) {
    stdat_generic_t g;
    static sim_modem_t s;
    static char replies[STDAT_GENERIC_N][STDAT_GENERIC_REPLY_MAX];
    char obs[MAX_OBS][JSON_BUF_MAX];
    stdat_poll_events_t ev;
    int n;

    printf("== generic poll: close, serial error, timeouts ==\n");
    stdat_generic_reset(&g);
    memset(&s, 0, sizeof(s));
    s.stop_after = 2;
    check(stdat_generic_poll(&g, sim_at, &s, replies, obs, MAX_OBS, &n, &ev) == 0 && n == 0 &&
          s.exchanges == 3, "a close ends the poll at the next exchange, no error");

    stdat_generic_reset(&g);
    memset(&s, 0, sizeof(s));
    s.serial_error_on = 2;
    check(stdat_generic_poll(&g, sim_at, &s, replies, obs, MAX_OBS, &n, &ev) == 0 && n == -1 &&
          s.exchanges == 2, "a serial error ends the poll with -1");

    stdat_generic_reset(&g);
    memset(&s, 0, sizeof(s));
    s.serial_error_on = 3;   /* the AT+CEREG=2 after the CEREG read */
    check(stdat_generic_poll(&g, sim_at, &s, replies, obs, MAX_OBS, &n, &ev) == 0 && n == -1,
          "a serial error on a setting command ends the poll with -1");

    stdat_generic_reset(&g);
    check(stdat_generic_poll(&g, fail_at, NULL, replies, obs, MAX_OBS, &n, &ev) == 0 && n == 0 &&
          ev.changed == 0 && g.set_done == 0, "timeouts: no cell, no settings, no error");
    check(stdat_generic_poll(&g, sim_at, &s, replies, obs, 0, &n, &ev) == 0, "max_obs 0: nothing");
}

/* --- audit round 1 fixes --- */

/* CEREG <n> 0 until AT+CEREG=2; the first set is taken but its reply is late */
typedef struct {
    int cereg_n;
    int set_calls;
    int restores;
    int calls;
    int stop_from;          /* > 0: STDAT_AT_STOP from this call on */
} late_modem_t;

static int late_at(void *ctx, const char *cmd, char *resp, size_t sz, int timeout_ms) {
    late_modem_t *m = (late_modem_t *) ctx;
    (void) timeout_ms;
    m->calls++;
    if (m->stop_from > 0 && m->calls >= m->stop_from)
        return STDAT_AT_STOP;
    if (streq(cmd, "AT+CEREG?")) {
        char b[128];
        if (m->cereg_n >= 2)
            snprintf(b, sizeof(b), "+CEREG: %d,1,\"0001\",\"00ABCDE1\",7\r\n\r\nOK\r\n", m->cereg_n);
        else
            snprintf(b, sizeof(b), "+CEREG: %d,1\r\n\r\nOK\r\n", m->cereg_n);
        return sim_reply(resp, sz, b);
    }
    if (strncmp(cmd, "AT+CEREG=", 9) == 0) {
        int v = (int) strtol(cmd + 9, NULL, 10);
        if (v == 2 && m->set_calls++ == 0) {
            m->cereg_n = 2;
            return 0;
        }
        if (v != 2)
            m->restores++;
        m->cereg_n = v;
        return sim_reply(resp, sz, "\r\nOK\r\n");
    }
    if (streq(cmd, "AT+COPS?"))
        return sim_reply(resp, sz, "+COPS: 0,2,\"00101\",7\r\n\r\nOK\r\n");
    return sim_reply(resp, sz, "\r\nERROR\r\n");
}

static void test_audit_r1_fixes(void) {
    static char replies[STDAT_GENERIC_N][STDAT_GENERIC_REPLY_MAX];
    char obs[MAX_OBS][JSON_BUF_MAX];
    stdat_generic_t g;
    stdat_poll_events_t ev;
    stdat_reg_t reg;
    late_modem_t m;
    int n;

    printf("== a set taken after its reply timed out is still restored ==\n");
    stdat_generic_reset(&g);
    memset(&m, 0, sizeof(m));
    stdat_generic_poll(&g, late_at, &m, replies, obs, MAX_OBS, &n, &ev);
    check(m.cereg_n == 2 && (g.set_pending & (1u << STDAT_G_CEREG)) &&
          g.prior[STDAT_G_CEREG] == 0, "late set: pending, prior 0 kept");
    int c = stdat_generic_poll(&g, late_at, &m, replies, obs, MAX_OBS, &n, &ev);
    check(c == 1 && (g.set_changed & (1u << STDAT_G_CEREG)) && !(g.set_pending & (1u << STDAT_G_CEREG)) &&
          (ev.changed & (1u << STDAT_G_CEREG)) && m.set_calls == 1,
          "next read shows <n> 2: counted as changed, reported, not set again");
    check(stdat_generic_restore_ex(&g, late_at, &m, 0) == 0 && m.restores == 1 && m.cereg_n == 0,
          "close restores <n> 0");

    stdat_generic_reset(&g);
    memset(&m, 0, sizeof(m));
    stdat_generic_poll(&g, late_at, &m, replies, obs, MAX_OBS, &n, &ev);
    check(stdat_generic_restore_ex(&g, late_at, &m, 0) == 0 && m.restores == 1 && m.cereg_n == 0,
          "close while still pending restores too");

    stdat_generic_reset(&g);
    check(stdat_setting_note(&g, STDAT_G_CEREG, 1, 0, "") == STDAT_SET_RETRY &&
          stdat_setting_note(&g, STDAT_G_CEREG, 0, 0, "") == STDAT_SET_RETRY &&
          g.prior[STDAT_G_CEREG] == 1, "retries keep the first prior value");
    check(stdat_setting_note(&g, STDAT_G_CEREG, 1, 6, "\r\nERROR\r\n") == STDAT_SET_REFUSED &&
          !(g.set_pending & (1u << STDAT_G_CEREG)), "a refusal clears pending");
    for (int r = 0; r < STDAT_GENERIC_PROBE_ROUNDS; r++)
        stdat_setting_note(&g, STDAT_G_COPS, 0, 0, "");
    long cur = -1;
    check((g.set_done & (1u << STDAT_G_COPS)) &&
          !stdat_setting_wanted(&g, STDAT_G_COPS, COPS_NUMERIC, &cur) &&
          (g.set_changed & (1u << STDAT_G_COPS)),
          "retry cap reached, then the read shows it took: still changed");

    printf("== read form with spaces after commas ==\n");
    check(stdat_reg_decode("+CEREG: 2, 1, \"0001\", \"00ABCDE1\", 7\r\n\r\nOK\r\n", "+CEREG:", "LTE", &reg) &&
          reg.n == 2 && reg.registered && reg.have_tac && reg.tac == 1 && reg.have_ci &&
          reg.ci == 11259361 && streq(reg.rat, "LTE"), "spaced read form decodes");
    check(stdat_reg_decode("+CEREG: 2,  5\r\n\r\nOK\r\n", "+CEREG:", "LTE", &reg) && reg.stat == 5,
          "two spaces before <stat>");
    check(stdat_reg_decode("+CEREG: 1, \"0001\", \"00ABCDE1\", 7\r\n\r\nOK", "+CEREG:", "LTE", &reg) == 0,
          "spaced URC form still refused");
    check(stdat_reg_decode("+CEREG: 2, \r\n\r\nOK", "+CEREG:", "LTE", &reg) == 0,
          "comma and spaces but no <stat>: refused");

    printf("== restores bounded by the close grace ==\n");
    const uint64_t ms = 1000000ULL;
    check(stdat_deadline_timeout(5 * ms, 0, 3000) == 3000, "no deadline: timeout kept");
    check(stdat_deadline_timeout(0, 10000 * ms, 3000) == 3000, "plenty left: timeout kept");
    check(stdat_deadline_timeout(9000 * ms, 10000 * ms, 3000) == 1000, "1 s left: timeout cut to 1000");
    check(stdat_deadline_timeout(9950 * ms, 10000 * ms, 3000) == -1, "50 ms left: not started");
    check(stdat_deadline_timeout(11000 * ms, 10000 * ms, 3000) == -1, "past the deadline: not started");

    stdat_generic_reset(&g);
    g.set_changed = (1u << STDAT_G_CEREG) | (1u << STDAT_G_CREG) | (1u << STDAT_G_COPS);
    memset(&m, 0, sizeof(m));
    m.stop_from = 2;
    unsigned failed = stdat_generic_restore_ex(&g, late_at, &m, 0);
    check(m.calls == 2 && failed == ((1u << STDAT_G_CREG) | (1u << STDAT_G_COPS)) &&
          g.set_changed == 0, "out of time: no restore sent after the stop, the rest reported");
}

/* Every restore answers OK, until STDAT_AT_STOP from call stop_from on */
typedef struct {
    int calls;
    int stop_from;
    char sent[STDAT_GENERIC_N][32];
    int nsent;
} restore_modem_t;

static int restore_at(void *ctx, const char *cmd, char *resp, size_t sz, int timeout_ms) {
    restore_modem_t *m = (restore_modem_t *) ctx;
    (void) timeout_ms;
    m->calls++;
    if (m->stop_from > 0 && m->calls >= m->stop_from)
        return STDAT_AT_STOP;
    if (m->nsent < STDAT_GENERIC_N)
        snprintf(m->sent[m->nsent++], sizeof(m->sent[0]), "%s", cmd);
    return sim_reply(resp, sz, "\r\nOK\r\n");
}

static void test_restore_cut_by_close(void) {
    const unsigned three = (1u << STDAT_G_CEREG) | (1u << STDAT_G_CREG) | (1u << STDAT_G_COPS);
    stdat_generic_t g;
    restore_modem_t m;
    char cmd[32];

    printf("== a mid-capture restore cut short by a close leaves the rest for teardown ==\n");
    stdat_generic_reset(&g);
    g.set_changed = three;
    g.prior[STDAT_G_CEREG] = 0;
    g.prior[STDAT_G_CREG] = 1;
    g.prior[STDAT_G_COPS] = 0;
    memset(&m, 0, sizeof(m));
    m.stop_from = 2;
    unsigned failed = stdat_generic_restore_ex(&g, restore_at, &m, 1);
    check(m.nsent == 1 && streq(m.sent[0], "AT+CEREG=0") && failed == 0,
          "close after the first restore: one sent, the rest not counted as failed");
    check(g.set_changed == ((1u << STDAT_G_CREG) | (1u << STDAT_G_COPS)) &&
          stdat_restore_cmd(&g, STDAT_G_CREG, cmd, sizeof(cmd)) && streq(cmd, "AT+CREG=1") &&
          stdat_restore_cmd(&g, STDAT_G_COPS, cmd, sizeof(cmd)) && streq(cmd, "AT+COPS=3,0") &&
          !stdat_restore_cmd(&g, STDAT_G_CEREG, cmd, sizeof(cmd)),
          "the unsent restores are still owed");

    memset(&m, 0, sizeof(m));
    failed = stdat_generic_restore_ex(&g, restore_at, &m, 0);
    check(failed == 0 && m.nsent == 2 && streq(m.sent[0], "AT+CREG=1") &&
          streq(m.sent[1], "AT+COPS=3,0") && g.set_changed == 0,
          "the teardown restore sends what the close left");

    stdat_generic_reset(&g);
    g.set_changed = three;
    memset(&m, 0, sizeof(m));
    m.stop_from = 1;
    failed = stdat_generic_restore_ex(&g, restore_at, &m, 1);
    check(m.nsent == 0 && failed == 0 && g.set_changed == three,
          "close already asked for: nothing sent, every restore still owed");

    stdat_generic_reset(&g);
    g.set_changed = three;
    memset(&m, 0, sizeof(m));
    m.stop_from = 2;
    failed = stdat_generic_restore_ex(&g, restore_at, &m, 0);
    check(failed == ((1u << STDAT_G_CREG) | (1u << STDAT_G_COPS)) && g.set_changed == 0,
          "teardown form: out of time still reports the rest and forgets them");
}

int main(void) {
    char obs[MAX_OBS][JSON_BUF_MAX];
    int n;

    printf("== stdat_act_to_rat ==\n");
    check(streq(stdat_act_to_rat(7), "LTE"),  "AcT 7 -> LTE");
    check(streq(stdat_act_to_rat(11), "NR"),  "AcT 11 -> NR (NR connected to 5GCN)");
    check(streq(stdat_act_to_rat(12), "NR"),  "AcT 12 -> NR");
    check(streq(stdat_act_to_rat(2), "WCDMA"), "AcT 2 -> WCDMA");
    check(streq(stdat_act_to_rat(4), "WCDMA"), "AcT 4 (HSDPA) -> WCDMA");
    check(streq(stdat_act_to_rat(0), "GSM"),  "AcT 0 -> GSM");
    check(stdat_act_to_rat(99) == NULL,       "AcT 99 -> unmodelled (NULL)");
    check(stdat_act_to_rat(8) == NULL,        "AcT 8 -> two meanings (NULL)");
    {
        stdat_reg_t reg;
        check(stdat_reg_decode("+CEREG: 2,1,\"1234\",\"ABCDE1\",8", "+CEREG:", "LTE", &reg) &&
              streq(reg.rat, "LTE") && reg.have_ci && reg.ci == 0xABCDE1,
              "CEREG AcT 8 -> LTE, and the cell id fits");
    }

    printf("== CSQ ==\n");
    n = parse_csq(CSQ_EG25, obs, MAX_OBS);
    check(n == 1, "CSQ 24 -> 1 record");
    if (n == 1) {
        check_has(obs[0], "\"rssi\":-65", "CSQ rssi idx 24 -> -65 dBm");
        check_has(obs[0], "\"observation_type\":\"csq\"", "CSQ observation_type");
        check_has(obs[0], "\"is_serving\":true", "CSQ is_serving");
        check_lacks(obs[0], "\"cell_id\"", "CSQ carries no cell identity");
    }
    check(parse_csq(CSQ_UNKNOWN, obs, MAX_OBS) == 0, "CSQ 99 (unknown) -> 0 records");

    printf("== CESQ ==\n");
    check(parse_cesq(CESQ_UNKNOWN, obs, MAX_OBS) == 0, "CESQ all-unknown -> 0 records");
    n = parse_cesq(CESQ_POPULATED, obs, MAX_OBS);
    check(n == 1, "CESQ populated (constructed) -> 1 record");
    if (n == 1) {
        check_has(obs[0], "\"rsrp\":-80", "CESQ rsrp idx 60 -> -80 dBm");
        check_has(obs[0], "\"rsrq\":-5", "CESQ rsrq idx 30 -> -5 dB");
        check_lacks(obs[0], "\"rssi\"", "CESQ rxlev 99 (unknown) -> no rssi");
        check_has(obs[0], "\"observation_type\":\"cesq\"", "CESQ observation_type");
    }

    printf("== registration (CREG/CEREG/C5GREG) ==\n");
    check(parse_reg(CEREG_SEARCHING, "+CEREG:", "LTE", obs, MAX_OBS) == 0,
          "CEREG searching (stat 2) -> 0 records");
    check(parse_reg(CREG_NOT_SEARCH, "+CREG:", "GSM", obs, MAX_OBS) == 0,
          "CREG not-registered (stat 0) -> 0 records");
    n = parse_reg(C5GREG_RM520N, "+C5GREG:", "NR", obs, MAX_OBS);
    check(n == 1, "C5GREG registered -> 1 record");
    if (n == 1) {
        /* TAC 0x1A2B00 = 1714944; CI 0x1A2B4B017 = 7024717847, past 32 bits.
         * A literal, not strtoul(): on a 32-bit host strtoul saturates the
         * same way the parser under test did. */
        check_has(obs[0], "\"tac\":1714944", "C5GREG TAC hex 1A2B00 -> 1714944");
        check_has(obs[0], "\"cell_id\":7024717847", "C5GREG CI hex 1A2B4B017 decoded");
        check_has(obs[0], "\"rat\":\"NR\"", "C5GREG AcT 11 -> NR");
        check_has(obs[0], "\"observation_type\":\"reg\"", "reg observation_type");
    }

    printf("== registration cell id widths (GSM 16, UTRAN 28, LTE 28, NR 36 bits) ==\n");
    {
        static const struct {
            const char *resp;
            const char *prefix;
            const char *frag;   /* NULL: the cell id must be absent */
            const char *what;
        } cases[] = {
            { "+CREG: 2,1,\"1A2B\",\"FFFF\",0\r\n\r\nOK", "+CREG:",
              "\"cell_id\":65535", "GSM CI 0xFFFF kept" },
            { "+CREG: 2,1,\"1A2B\",\"10000\",0\r\n\r\nOK", "+CREG:",
              NULL, "GSM CI 0x10000 is no cell id" },
            { "+CREG: 2,1,\"1A2B\",\"FFFFFFF\",2\r\n\r\nOK", "+CREG:",
              "\"cell_id\":268435455", "UTRAN UC-Id 0xFFFFFFF kept" },
            { "+CREG: 2,1,\"1A2B\",\"10000000\",2\r\n\r\nOK", "+CREG:",
              NULL, "UTRAN UC-Id 0x10000000 is no cell id" },
            { "+CEREG: 2,1,\"1A2B\",\"10000000\",7\r\n\r\nOK", "+CEREG:",
              NULL, "LTE ECI 0x10000000 is no cell id" },
            { "+C5GREG: 2,1,\"1A2B00\",\"FFFFFFFFF\",11\r\n\r\nOK", "+C5GREG:",
              "\"cell_id\":68719476735", "NR NCI 2^36-1 kept" },
            { "+C5GREG: 2,1,\"1A2B00\",\"1000000000\",11\r\n\r\nOK", "+C5GREG:",
              NULL, "NR NCI 2^36 is no cell id" },
            { "+C5GREG: 2,1,\"1A2B00\",\"FFFFFFFFFFFFFFFFFFFF\",11\r\n\r\nOK", "+C5GREG:",
              NULL, "20-digit hex CI overflowing 64 bits is no cell id" },
            /* CREG without <AcT>: RAT unknown, so the widest width applies */
            { "+CREG: 2,1,\"1A2B\",\"1A2B9D138\"\r\n\r\nOK", "+CREG:",
              "\"cell_id\":7025054008", "no AcT: 36-bit CI kept" },
            { "+CREG: 2,1,\"1A2B\",\"1000000000\"\r\n\r\nOK", "+CREG:",
              NULL, "no AcT: CI 2^36 is no cell id" },
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            n = parse_reg(cases[i].resp, cases[i].prefix, NULL, obs, MAX_OBS);
            check(n == 1, cases[i].what);
            if (n != 1)
                continue;
            if (cases[i].frag)
                check_has(obs[0], cases[i].frag, cases[i].what);
            else
                check_lacks(obs[0], "\"cell_id\"", cases[i].what);
            check_has(obs[0], "\"tac\":", "TAC still decoded");
        }
        /* an out-of-range CI with no TAC carries no identity at all */
        check(parse_reg("+CREG: 2,1,\"\",\"10000\",0\r\n\r\nOK", "+CREG:", NULL,
                        obs, MAX_OBS) == 0,
              "GSM CI 0x10000 and no TAC -> 0 records");
        const char *reads[STDAT_GENERIC_N] = { "", "", "", "", "", "", "" };
        reads[STDAT_G_CREG] = "+CREG: 2,1,\"\",\"10000\",0\r\n\r\nOK";
        check(parse_generic_serving(reads, obs, MAX_OBS) == 0,
              "generic: GSM CI 0x10000 and no TAC -> 0 records");
    }

    printf("== COPS? (current operator) ==\n");
    n = parse_cops_query(COPS_Q_RM520N, obs, MAX_OBS);
    check(n == 1, "COPS? with operator -> 1 record");
    if (n == 1) {
        check_has(obs[0], "\"operator_name\":\"Operator A\"", "COPS? operator name");
        check_has(obs[0], "\"rat\":\"NR\"", "COPS? AcT 11 -> NR");
    }
    check(parse_cops_query(COPS_Q_DEREG, obs, MAX_OBS) == 0,
          "COPS? mode-only (deregistered) -> 0 records");
    /* the scan form must NOT be mis-parsed by the query parser */
    check(parse_cops_query(COPS_SCAN_EG25, obs, MAX_OBS) == 0,
          "COPS? parser rejects the '(' scan form");

    printf("== COPS=? (PLMN scan) ==\n");
    n = parse_cops_scan(COPS_SCAN_RM520N, obs, MAX_OBS);
    check(n == 7, "RM520N scan -> 7 operators (trailing (0-4),(0-2) skipped)");
    if (n == 7) {
        /* op 0 is stat=2 (current) -> is_serving true; AcT 12 -> NR */
        check_has(obs[0], "\"operator_name\":\"Operator A\"", "scan op0 name");
        check_has(obs[0], "\"mcc\":\"001\"", "scan op0 mcc 001");
        check_has(obs[0], "\"mnc\":\"001\"", "scan op0 mnc 001");
        check_has(obs[0], "\"rat\":\"NR\"", "scan op0 AcT 12 -> NR");
        check_has(obs[0], "\"is_serving\":true", "scan op0 stat 2 -> is_serving");
        check_has(obs[0], "\"observation_type\":\"cops_scan\"", "scan observation_type");
        /* op 1 is stat=1 (available) -> is_serving false; AcT 7 -> LTE */
        check_has(obs[1], "\"rat\":\"LTE\"", "scan op1 AcT 7 -> LTE");
        check_has(obs[1], "\"is_serving\":false", "scan op1 stat 1 -> not serving");
        /* op 3 is "001 010" with a space in the name + numeric 001010 */
        check_has(obs[3], "\"mnc\":\"010\"", "scan op3 mnc preserves leading zero (010)");
    }

    n = parse_cops_scan(COPS_SCAN_LM960, obs, MAX_OBS);
    check(n == 5, "LM960 scan -> 5 operators");
    if (n == 5) {
        /* op 2 and op 4 are name-less: mcc/mnc present, no operator_name */
        check_has(obs[2], "\"mcc\":\"001\"", "scan name-less op carries mcc");
        check_lacks(obs[2], "\"operator_name\"", "scan name-less op omits operator_name");
    }

    n = parse_cops_scan(COPS_SCAN_EG25, obs, MAX_OBS);
    check(n == 2, "EG25 scan -> 2 operators");

    printf("== generic serving merge (fallback) ==\n");
    /* RM520N-GL real reads: C5GREG populated (5G-SA), COPS? Operator A/NR, CESQ
     * ERROR, CSQ 99 -> a 5G serving cell with identity + operator, no signal. */
    {
        const char *reads[STDAT_GENERIC_N] = {
            C5GREG_RM520N, CEREG_SEARCHING, NULL, CREG_NOT_SEARCH,
            COPS_Q_RM520N, "ERROR", CSQ_UNKNOWN,
        };
        n = parse_generic_serving(reads, obs, MAX_OBS);
    }
    check(n == 1, "generic merge (RM520N reads) -> 1 serving record");
    if (n == 1) {
        check_has(obs[0], "\"rat\":\"NR\"", "merge rat NR (from C5GREG AcT 11)");
        check_has(obs[0], "\"tac\":1714944", "merge TAC from C5GREG");
        check_has(obs[0], "\"operator_name\":\"Operator A\"", "merge operator from COPS?");
        check_lacks(obs[0], "\"rssi\"", "merge: CSQ 99 + CESQ ERROR -> no signal");
        check_has(obs[0], "\"observation_type\":\"generic\"", "merge observation_type");
    }
    /* Signal merge is per-field: CESQ supplies rsrp/rsrq, and CSQ fills the
     * rssi gap because CESQ's rxlev here is 99 (unknown). The result is the
     * most complete signal picture, not an all-or-nothing pick. */
    {
        const char *reads[STDAT_GENERIC_N] = {
            C5GREG_RM520N, "", "", "", "", CESQ_POPULATED, CSQ_EG25,
        };
        n = parse_generic_serving(reads, obs, MAX_OBS);
    }
    check(n == 1, "generic merge with signal -> 1 record");
    if (n == 1) {
        check_has(obs[0], "\"rsrp\":-80", "merge takes CESQ rsrp");
        check_has(obs[0], "\"rsrq\":-5", "merge takes CESQ rsrq");
        check_has(obs[0], "\"rssi\":-65", "merge fills rssi from CSQ when CESQ rxlev is unknown");
    }
    /* Registration commands answered but unregistered -> no cell identity ->
     * no observable, even with a good signal and a known operator. */
    {
        const char *reads[STDAT_GENERIC_N] = {
            "ERROR", CEREG_SEARCHING, "", CREG_NOT_SEARCH,
            COPS_Q_RM520N, CESQ_POPULATED, CSQ_EG25,
        };
        check(parse_generic_serving(reads, obs, MAX_OBS) == 0,
              "generic merge: unregistered -> 0 records despite signal+operator");
    }

    printf("== generic poll: which verbs a test-form reply drops ==\n");
    /* Replies are the shapes TS 27.007 gives a test command; not captures. */
#define REFUSED(r, what)   check(stdat_test_classify(r) == STDAT_TEST_REFUSED, what)
#define TRANSIENT(r, what) check(stdat_test_classify(r) == STDAT_TEST_TRANSIENT, what)
#define KEPT(r, what)      check(stdat_test_classify(r) == STDAT_TEST_KEPT, what)
    REFUSED("\r\nERROR\r\n", "plain ERROR -> refused");
    REFUSED("\nERROR", "plain ERROR, no CR -> refused");
    REFUSED("\r\n+CME ERROR: 4\r\n", "CME 4 -> refused");
    REFUSED("\r\n+CME ERROR: 3\r\n", "CME 3 (not allowed) -> refused");
    REFUSED("\r\n+CME ERROR: 100\r\n", "CME 100 (unknown) -> refused");
    REFUSED("\r\n+CME ERROR: 40\r\n", "CME 40 -> refused");
    REFUSED("\r\n+CME ERROR: 140\r\n", "CME 140 is not 14 -> refused");
    REFUSED("\r\n+CME ERROR: 14x\r\n", "CME 14x -> refused");
    REFUSED("\r\n+CME ERROR: 99999999999999999999\r\n", "huge code -> refused");
    REFUSED("\r\n+CME ERROR: operation not supported\r\n", "verbose CME 4 -> refused");
    REFUSED("\r\n+CME ERROR: unknown\r\n", "verbose unknown -> refused");
    REFUSED("\r\n+CME ERROR: not supported\r\n", "verbose not supported -> refused");
    REFUSED("\r\n+CME ERROR:\r\n", "empty CME body -> refused");
    REFUSED("\r\n+CME ERROR: SIM busy now\r\n", "busy text with trailing words -> refused");
    TRANSIENT("\r\n+CME ERROR: 14\r\n", "CME 14 (SIM busy) -> transient");
    TRANSIENT("\r\n+CME ERROR: 515\r\n", "CME 515 (init) -> transient");
    TRANSIENT("\r\n+CME ERROR: 10\r\n", "CME 10 (SIM not inserted) -> transient");
    TRANSIENT("\r\n+CME ERROR: 13\r\n", "CME 13 (SIM failure) -> transient");
    TRANSIENT("\r\n+CME ERROR 14\r\n", "colon-less +CME ERROR 14 -> transient");
    TRANSIENT("\r\n+CME ERROR:515 \r\n", "no space, trailing space -> transient");
    TRANSIENT("\r\n+CME ERROR : 14\r\n", "space before colon -> transient");
    TRANSIENT("\r\n+CME ERROR: busy\r\n", "verbose busy -> transient");
    TRANSIENT("\r\n+CME ERROR: SIM busy\r\n", "verbose SIM busy -> transient");
    TRANSIENT("\r\n+CME ERROR: sim not ready\r\n", "verbose SIM not ready -> transient");
    REFUSED("\r\n+CME ERROR 4\r\n", "colon-less CME 4 -> refused");
    KEPT("\r\n+CESQ: (0-63,99),(0-7,99),(0-96,255),(0-49,255),(0-34,255),(0-97,255)\r\n\r\nOK\r\n",
         "test-form list + OK -> kept");
    KEPT("\r\nOK\r\n", "bare OK -> kept");
    KEPT("\r\n+COPS: \"NOT OK\"\r\nOK\r\n", "OK inside a value does not end early");
    TRANSIENT("", "empty reply (timeout) -> transient");
    TRANSIENT(NULL, "no reply -> transient");
    TRANSIENT("\r\n+CESQ: (0-63,99)\r\n", "no terminal line (timed out mid-reply) -> transient");
    TRANSIENT("\r\nERRORS\r\n", "ERROR as a prefix is not a terminal line");
#undef REFUSED
#undef TRANSIENT
#undef KEPT

    printf("== open: a modem with no vendor command opens on a kept registration verb ==\n");
    /* Shapes a test command answers with (TS 27.007); not captures. */
    check(stdat_reg_test_kept(22, "\r\n+CEREG: (0-2)\r\n\r\nOK\r\n"),
          "+CEREG: (0-2) + OK -> kept, the open goes ahead");
    check(stdat_reg_test_kept(6, "\r\nOK\r\n"), "bare OK -> kept");
    check(!stdat_reg_test_kept(9, "\r\nERROR\r\n"), "ERROR -> not kept");
    check(!stdat_reg_test_kept(22, "\r\n+CME ERROR: 4\r\n"), "CME 4 -> not kept");
    check(!stdat_reg_test_kept(22, "\r\n+CME ERROR: 14\r\n"),
          "transient CME 14 -> not kept (the open fails and is retried)");
    check(!stdat_reg_test_kept(0, ""), "timeout -> not kept");
    check(!stdat_reg_test_kept(-1, "\r\nOK\r\n"),
          "serial error with stale OK text -> not kept");
    check(!stdat_reg_test_kept(14, "\r\n+CEREG: (0-2)\r\n"),
          "no terminal line (cut off) -> not kept");

    printf("== list: an unknown-vendor survey probe counts only where the open would ==\n");
    {
        const stdat_survey_probe_t *qcrsrp = NULL, *xmci = NULL, *scell = NULL;
        for (size_t i = 0; i < STDAT_UNKNOWN_VENDOR_SURVEY_N; i++) {
            if (strcmp(STDAT_UNKNOWN_VENDOR_SURVEY[i].cmd, "AT$QCRSRP?") == 0)
                qcrsrp = &STDAT_UNKNOWN_VENDOR_SURVEY[i];
            else if (strcmp(STDAT_UNKNOWN_VENDOR_SURVEY[i].cmd, "AT+XMCI=1") == 0)
                xmci = &STDAT_UNKNOWN_VENDOR_SURVEY[i];
            else if (strcmp(STDAT_UNKNOWN_VENDOR_SURVEY[i].cmd, "AT^SCELLINFO") == 0)
                scell = &STDAT_UNKNOWN_VENDOR_SURVEY[i];
        }
        check(STDAT_UNKNOWN_VENDOR_SURVEY_N == 8 && qcrsrp && xmci && scell,
              "eight probes, QCRSRP, XMCI and SCELLINFO among them");
        if (qcrsrp && xmci && scell) {
            check(stdat_survey_refused(xmci, 6, "\r\nOK\r\n"),
                  "XMCI bare OK -> refused (the open needs a +XMCI: row)");
            check(stdat_survey_refused(qcrsrp, 6, "\r\nOK\r\n"),
                  "QCRSRP bare OK -> refused (the open needs $QCRSRP)");
            check(stdat_survey_refused(xmci, 20, "\r\n+CME ERROR: 4\r\n"),
                  "XMCI CME ERROR -> refused");
            check(stdat_survey_refused(xmci, 18, "\r\nNO CARRIER\r\nOK\r\n"),
                  "XMCI other text -> refused");
            check(!stdat_survey_refused(xmci, 13, "\r\n+CEREG: 1\r\n"),
                  "XMCI URC only, timed out -> not refused");
            check(!stdat_survey_refused(xmci, 20, "\r\n+CME ERROR: 14\r\n"),
                  "XMCI SIM busy -> not refused (transient)");
            check(!stdat_survey_refused(xmci, 40,
                                        "\r\n+XMCI: 5,000,000,\"0xFFFE\"\r\nOK\r\n"),
                  "XMCI row -> not refused");
            check(!stdat_survey_refused(qcrsrp, 30,
                                        "\r\n$QCRSRP: 001,1950,\"-115.80\"\r\nOK\r\n"),
                  "QCRSRP row -> not refused");
            check(!stdat_survey_refused(scell, 30, "\r\n^SCELLINFO: 1\r\nOK\r\n"),
                  "SCELLINFO row -> not refused");
            check(!stdat_survey_refused(xmci, 0, ""),
                  "timeout -> not refused (silence proves nothing)");
            check(!stdat_survey_refused(qcrsrp, -1, NULL),
                  "serial error -> not refused");
        }
    }
    {
        /* CESQ busy on round 1, refused on round 2; the rest answer OK. */
        const int cesq = STDAT_G_CESQ;
        stdat_generic_t g;
        stdat_generic_reset(&g);
        const char *ok = "\r\nOK\r\n";
        for (int i = 0; i < STDAT_GENERIC_N; i++)
            if (STDAT_GENERIC_TEST[i] != NULL)
                stdat_generic_note(&g, i, 6, i == cesq ? "\r\n+CME ERROR: 14\r\n" : ok);
        stdat_generic_round_done(&g);
        check(!g.probed, "transient CME: probe runs again next poll");
        check(!(g.skip & (1u << cesq)), "transient CME: verb stays in the poll");
        check(!(g.settled & (1u << cesq)), "transient CME: verb not settled");
        check(stdat_generic_note(&g, cesq, 6, "\r\n+CME ERROR: 4\r\n") == 1,
              "re-probe: CME 4 refuses");
        stdat_generic_round_done(&g);
        check(g.probed && (g.skip == (1u << cesq)), "re-probe settles; only CESQ left out");

        stdat_generic_reset(&g);
        check(!g.probed && g.skip == 0 && g.settled == 0 && g.rounds == 0,
              "reset (open) clears probe state");

        for (int r = 0; r < STDAT_GENERIC_PROBE_ROUNDS; r++) {
            check(!g.probed, "busy forever: still probing under the cap");
            stdat_generic_note(&g, 5, 6, "\r\n+CME ERROR: 515\r\n");
            stdat_generic_round_done(&g);
        }
        check(g.probed && g.skip == 0, "busy forever: cap ends probing, verb kept");

        stdat_generic_reset(&g);
        check(stdat_generic_note(&g, 1, 0, "") == 0 && !(g.settled & (1u << 1)),
              "timeout (n == 0): not settled, probed again");
        check(stdat_generic_note(&g, 1, -1, "\r\nERROR\r\n") == 0 && !(g.settled & (1u << 1)),
              "serial error (n < 0): transient even with stale ERROR text");
        check(stdat_generic_note(&g, 2, 6, "\r\n+CME ERROR: 3\r\n") == 1 &&
              (g.skip & (1u << 2)) && (g.settled & (1u << 2)),
              "CME 3 refuses and settles");
        check(stdat_generic_note(&g, 0, 7, "\r\nERROR\r\n") == 1 && (g.skip & 1u),
              "plain ERROR refuses");
        check(stdat_generic_note(&g, cesq, 6, "\r\n+CME ERROR 14\r\n") == 0 &&
              !(g.settled & (1u << cesq)), "colon-less CME 14: not settled");
        for (int r = 0; r < STDAT_GENERIC_PROBE_ROUNDS; r++) {
            check(!g.probed, "timeout forever: still probing under the cap");
            stdat_generic_note(&g, 1, 0, "");
            stdat_generic_round_done(&g);
        }
        check(g.probed && !(g.skip & (1u << 1)), "timeout forever: cap ends probing, verb kept");

        stdat_generic_reset(&g);
        check(stdat_generic_note(&g, -1, 6, "ERROR") == 0 &&
              stdat_generic_note(&g, STDAT_GENERIC_N, 6, "ERROR") == 0 && g.skip == 0,
              "out-of-range index ignored");
    }
    {
        int cops = -1, probed = 0;
        for (int i = 0; i < STDAT_GENERIC_N; i++) {
            if (streq(STDAT_GENERIC_READ[i], "AT+COPS?"))
                cops = i;
            if (STDAT_GENERIC_TEST[i] != NULL) {
                probed++;
                /* the test form is the read's verb + "=?", never a scan */
                char want[32];
                size_t vl = strcspn(STDAT_GENERIC_READ[i], "?");
                snprintf(want, sizeof(want), "%.*s=?", (int)vl, STDAT_GENERIC_READ[i]);
                check(streq(STDAT_GENERIC_TEST[i], want), "test form matches its read verb");
            }
        }
        check(cops >= 0 && STDAT_GENERIC_TEST[cops] == NULL,
              "AT+COPS? is never probed (AT+COPS=? is the PLMN scan)");
        check(probed == STDAT_GENERIC_N - 1, "every other generic verb is probed");
        /* the registration verbs the open asks for come first, in the order
         * parse_generic_serving takes them */
        check(STDAT_GENERIC_REG_N == 4 &&
              streq(STDAT_GENERIC_TEST[0], "AT+C5GREG=?") &&
              streq(STDAT_GENERIC_TEST[1], "AT+CEREG=?") &&
              streq(STDAT_GENERIC_TEST[2], "AT+CGREG=?") &&
              streq(STDAT_GENERIC_TEST[3], "AT+CREG=?"),
              "registration test forms are generic verbs 0..3");
        check(STDAT_G_C5GREG == 0 && STDAT_G_CEREG == 1 && STDAT_G_CGREG == 2 &&
              STDAT_G_CREG == 3 && STDAT_GENERIC_REG_N == STDAT_G_COPS,
              "registration indices come first, before COPS?");
        int prefixes_match = 1;
        for (int i = 0; i < STDAT_GENERIC_REG_N; i++) {
            /* "AT+CEREG?" reads "+CEREG:" */
            char want[32];
            size_t vl = strcspn(STDAT_GENERIC_READ[i] + 2, "?");
            snprintf(want, sizeof(want), "%.*s:", (int)vl, STDAT_GENERIC_READ[i] + 2);
            prefixes_match &= streq(STDAT_GENERIC_REG[i].prefix, want);
        }
        check(prefixes_match, "each registration read's reply prefix matches its verb");
        check(streq(STDAT_GENERIC_READ[STDAT_G_COPS], "AT+COPS?") &&
              streq(STDAT_GENERIC_READ[STDAT_G_CESQ], "AT+CESQ") &&
              streq(STDAT_GENERIC_READ[STDAT_G_CSQ], "AT+CSQ"),
              "COPS?, CESQ and CSQ sit at their named indices");
    }

    test_reg_read_form();
    test_area_and_cgreg();
    test_reg_rac();
    test_cops_numeric();
    test_cops_names();
    test_cops_scan_lines();
    test_cesq_nr();
    test_merge_numeric_plmn();
    test_settings();
    test_fallback_state();
    test_replay_vendor_fallback();
    test_replay_no_vendor();
    test_poll_stop_and_error();
    test_audit_r1_fixes();
    test_restore_cut_by_close();

    printf("\n%s: %d failure(s)\n", g_fails ? "FAIL" : "PASS", g_fails);
    return g_fails ? 1 : 0;
}

#endif /* CELL_SELFTEST */
