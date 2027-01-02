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

    Selftest for opening one cellat source again in the same process, as a
    websocket remote does after a failed open. Drives the real open_callback
    through its enabled=false path, which touches no port, with synthetic
    IMEIs. The traps: each open leaked the last one's strings, kept the last
    one's disabled flag, and left a still-held port open.

    Run under ASan/LSan for the leak check; plain glibc builds also compare
    heap use across many opens.
*/

#ifdef CELL_SELFTEST

#define main cellat_helper_main
#include "capture_cell_at.c"
#undef main

#if defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 33))
#include <malloc.h>
#define REOPEN_HEAP_CHECK 1
#endif

#define IMEI_A "001010000000001"
#define IMEI_B "001010000000002"

static int g_fails = 0;

static void check(int cond, const char *what) {
    if (cond) {
        printf("  OK    %s\n", what);
    } else {
        printf("  FAIL  %s\n", what);
        g_fails++;
    }
}

static int reopen(kis_capture_handler_t *caph, const char *def) {
    char msg[STATUS_MAX] = "";
    uint32_t dlt = 0;
    char *uuid = NULL;
    cf_params_interface_t *iface = NULL;
    cf_params_spectrum_t *spec = NULL;
    char *d = strdup(def);

    if (d == NULL)
        return -1;
    int r = open_callback(caph, 1, d, msg, &dlt, &uuid, &iface, &spec);
    free(uuid);
    if (iface != NULL)
        cf_params_interface_free(iface);
    free(d);
    return r;
}

typedef struct {
    int fd;
    int silent_reg;         /* stop answering at the first registration verb */
    volatile int stop;
    int cgmm;               /* AT+CGMM requests seen */
    const char *make, *model;       /* NULL: TESTMAKE, TESTMODEL */
    int no_model;           /* AT+CGMM gets ERROR (1) or no answer (2) */
    int qcrsrp;             /* answers AT$QCRSRP? with a cell */
    int cereg;              /* has AT+CEREG */
    char log[2048];         /* the commands seen, each ending in '|' */
} refuser_t;

/* A modem that names itself and refuses every survey and registration verb it
 * isn't told to have */
static void *refuser(void *arg) {
    refuser_t *f = (refuser_t *)arg;
    char line[256], r[128];
    size_t n = 0;
    int silent = 0;

    while (!f->stop) {
        struct pollfd p = { .fd = f->fd, .events = POLLIN };
        char c;

        if (poll(&p, 1, 20) <= 0)
            continue;
        if (read(f->fd, &c, 1) != 1) {
            usleep(5000);   /* no slave open: EIO */
            continue;
        }
        if (c != '\r' && c != '\n') {
            if (n < sizeof(line) - 1)
                line[n++] = c;
            continue;
        }
        line[n] = '\0';
        if (n == 0)
            continue;
        n = 0;

        const char *v = NULL;
        if (strcmp(line, "AT") == 0)
            v = "";
        else if (strcmp(line, "AT+CGMI") == 0)
            v = f->make ? f->make : "TESTMAKE\r\n\r\n";
        else if (strcmp(line, "AT+CGMM") == 0)
            v = f->no_model ? NULL : f->model ? f->model : "TESTMODEL\r\n\r\n";
        else if (strcmp(line, "AT+CGMR") == 0)
            v = "TESTFW01\r\n\r\n";
        else if (strcmp(line, "AT+CGSN") == 0)
            v = IMEI_A "\r\n\r\n";
        else if (f->qcrsrp && strcmp(line, "AT$QCRSRP?") == 0)
            v = "$QCRSRP: 1,100,\"-098.00\"\r\n\r\n";
        else if (f->cereg && strcmp(line, "AT+CEREG=?") == 0)
            v = "+CEREG: (0-2)\r\n\r\n";
        size_t l = strlen(f->log);
        snprintf(f->log + l, sizeof(f->log) - l, "%s|", line);
        if (strcmp(line, "AT+CGMM") == 0)
            f->cgmm++;
        if (f->silent_reg && strcmp(line, STDAT_GENERIC_TEST[0]) == 0)
            silent = 1;
        if (silent || (f->no_model == 2 && strcmp(line, "AT+CGMM") == 0))
            continue;

        snprintf(r, sizeof(r), "\r\n%s%s\r\n", v ? v : "", v ? "OK" : "ERROR");
        if (write(f->fd, r, strlen(r)) < 0)
            break;
    }
    return NULL;
}

/* Open on a refusing modem; the refusal's text goes to `msg` */
static int open_refuser(kis_capture_handler_t *caph, refuser_t *f, char *msg) {
    char def[512];
    uint32_t dlt = 0;
    char *uuid = NULL;
    cf_params_interface_t *iface = NULL;
    cf_params_spectrum_t *spec = NULL;
    pthread_t th;

    f->fd = posix_openpt(O_RDWR | O_NOCTTY);
    if (f->fd < 0 || grantpt(f->fd) != 0 || unlockpt(f->fd) != 0 ||
        pthread_create(&th, NULL, refuser, f) != 0) {
        printf("FAIL: no pseudo-terminal\n");
        exit(1);
    }
    snprintf(def, sizeof(def), "cellat:type=cellat,atport=%s", ptsname(f->fd));
    int r = open_callback(caph, 1, def, msg, &dlt, &uuid, &iface, &spec);
    f->stop = 1;
    pthread_join(th, NULL);
    close(f->fd);
    free(uuid);
    if (iface != NULL)
        cf_params_interface_free(iface);
    return r;
}

static void close_source(local_cell_t *local) {
    if (local->device_path != NULL)
        identvouch_withdraw(local->device_path);
    serial_close(&local->serial_fd);
}

/* The other survey commands an open tries on a modem of unknown vendor */
static int other_probes(const refuser_t *f) {
    static const char *const cmds[] = {
        "AT+QENG=\"servingcell\"|", "AT#RFSTS|", "AT!GSTATUS?|", "AT+CPSI?|",
        "AT^SCELLINFO|", "AT+GTCCINFO?|", "AT+XMCI=1|",
    };
    int n = 0;
    for (size_t i = 0; i < sizeof(cmds) / sizeof(cmds[0]); i++)
        n += strstr(f->log, cmds[i]) != NULL;
    return n;
}

#define MW513U_MAKE  "QUALCOMM INCORPORATED\r\n\r\n"
#define MW513U_MODEL "334\r\n\r\n"

int main(int argc, char **argv) {
    local_cell_t local = {
        .serial_fd = -1,
        .gnss_fd = -1,
        .cached_pci = -1,
        .optset_lock = PTHREAD_MUTEX_INITIALIZER,
    };
    /* Kept to exit, not freed: cf_handler_free may leave it to a framework
     * thread still exiting, which LSan would report against this test */
    static kis_capture_handler_t *caph;
    caph = cf_handler_init("cellat");

    if (caph == NULL) {
        printf("FAIL: no handler\n");
        return 1;
    }
    /* No server: messages go to stderr */
    caph->list_devices = 1;
    cf_handler_set_userdata(caph, &local);

    printf("[refusal] a modem with no known command is named, without its IMEI\n");
    {
        static refuser_t f;
        char msg[STATUS_MAX] = "";

        check(open_refuser(caph, &f, msg) == -1, "refused");
        check(strstr(msg, "(TESTMAKE TESTMODEL)") != NULL, "make and model in the message");
        check(strstr(msg, "TESTFW01") != NULL, "firmware in the message");
        check(strstr(msg, IMEI_A) == NULL, "no IMEI in the message");
        check(local.serial_fd == -1, "the port is released");
    }
    /* Waits out every registration verb's timeout, so only when asked for */
    if (argc > 1 && strcmp(argv[1], "--silent") == 0) {
        static refuser_t f = { .silent_reg = 1 };
        char msg[STATUS_MAX] = "";

        printf("\n[refusal] a port that went silent is not asked for its model\n");
        check(open_refuser(caph, &f, msg) == -1, "refused");
        check(f.cgmm == 0, "no AT+CGMM");
        check(strstr(msg, "model not reported") != NULL, "the message says so");
        check(strstr(msg, "stopped answering") != NULL && strstr(msg, "refuse") == NULL &&
              strstr(msg, "SIM") == NULL, "silence is not called a refusal");
    }

    printf("\n[known] a TCL MW513U is only sent the survey command it has\n");
    {
        static refuser_t f = { .make = MW513U_MAKE, .model = MW513U_MODEL, .qcrsrp = 1 };
        char msg[STATUS_MAX] = "";

        check(open_refuser(caph, &f, msg) == 1, "opens");
        check(local.has_qcrsrp && local.vendor == VENDOR_ORBIC, "on AT$QCRSRP?");
        check(other_probes(&f) == 0, "no other survey command is sent");
        check(strcmp(local.ident.model, "334") == 0 && f.cgmm == 1, "its model is asked for once");
        check((local.generic.skip & local.generic.settled) == 1u << STDAT_G_CESQ,
              "the generic poll neither probes nor sends AT+CESQ, and has the rest");
        close_source(&local);
    }
    {
        static refuser_t f = { .make = MW513U_MAKE, .model = MW513U_MODEL, .cereg = 1 };
        char msg[STATUS_MAX] = "";

        check(open_refuser(caph, &f, msg) == 1 && !local.has_qcrsrp,
              "with no cell in sight it opens on the generic poll");
        check(other_probes(&f) == 0, "and still gets no other survey command");
        close_source(&local);
    }
    {
        static refuser_t f = { .make = MW513U_MAKE, .model = MW513U_MODEL };
        char msg[STATUS_MAX] = "";

        check(open_refuser(caph, &f, msg) == -1, "refusing that too, it is refused");
        check(strstr(msg, "Probed: AT$QCRSRP?, AT+C5GREG=?") != NULL,
              "the message names only what was sent");
        check(f.cgmm == 1, "its model is asked for once");
    }

    printf("\n[known] another modem of that make gets every probe\n");
    {
        static refuser_t f = { .make = MW513U_MAKE, .model = "335\r\n\r\n", .cereg = 1 };
        char msg[STATUS_MAX] = "";

        check(open_refuser(caph, &f, msg) == 1, "opens on the generic poll");
        check(other_probes(&f) == 7 && strstr(f.log, "AT$QCRSRP?|") != NULL, "all eight are sent");
        check(strcmp(local.ident.model, "335") == 0 && f.cgmm == 1, "its model is asked for once");
        check(local.generic.skip == 0, "AT+CESQ is left to the poll's own probe");
        close_source(&local);
    }

    printf("\n[known] so does one that doesn't give its model\n");
    for (int how = 1; how <= 2; how++) {
        refuser_t f = { .make = MW513U_MAKE, .no_model = how, .cereg = 1 };
        char msg[STATUS_MAX] = "";

        check(open_refuser(caph, &f, msg) == 1, "opens on the generic poll");
        check(other_probes(&f) == 7 && strstr(f.log, "AT$QCRSRP?|") != NULL, "all eight are sent");
        /* Before the survey commands once only, as they need the time */
        check(f.cgmm == (how == 1 ? 2 : 3) && !local.ident.model[0], "its model is asked for again later");
        check(local.generic.skip == 0, "AT+CESQ is left to the poll's own probe");
        close_source(&local);
    }

    printf("\n[known] so does another make's modem of that name\n");
    {
        static refuser_t f = { .model = MW513U_MODEL, .qcrsrp = 1 };
        char msg[STATUS_MAX] = "";

        check(open_refuser(caph, &f, msg) == 1 && local.has_qcrsrp, "opens on AT$QCRSRP?");
        check(other_probes(&f) == 5, "after the five before it");
        check(f.cgmm == 1 && strcmp(local.ident.model, "334") == 0, "its model is asked for once");
        close_source(&local);
    }

    printf("\n[reopen] the second open's strings replace the first's\n");
    check(reopen(caph, "cellat-" IMEI_A ":enabled=false") == 1, "first disabled open");
    check(local.modem_imei && strcmp(local.modem_imei, IMEI_A) == 0, "first open's imei");
    check(reopen(caph, "cellat-" IMEI_B ":enabled=false") == 1, "second disabled open");
    check(local.modem_imei && strcmp(local.modem_imei, IMEI_B) == 0, "second open's imei");
    check(local.name && strstr(local.name, IMEI_B) && !strstr(local.name, IMEI_A),
          "second open's name");
    check(local.disabled, "enabled=false: disabled");

    printf("\n[reopen] the disabled flag is per open\n");
    check(reopen(caph, "cellat-" IMEI_A ":enabled=maybe") == -1, "bad enabled= refused");
    check(!local.disabled, "a refused open does not keep the last open's enabled=false");

    printf("\n[reopen] a port the last open left held is closed\n");
    {
        int p[2];
        if (pipe(p) != 0) {
            printf("  FAIL  pipe\n");
            g_fails++;
        } else {
            local.serial_fd = p[0];
            check(reopen(caph, "cellat-" IMEI_A ":enabled=false") == 1, "disabled open");
            check(local.serial_fd == -1 && fcntl(p[0], F_GETFD) == -1 && errno == EBADF,
                  "the held port is closed, not dropped");
            close(p[1]);
        }
    }

    printf("\n[reopen] a disabled open keeps no modem open's lock or uuid\n");
    local.lock_capable = 1;
    snprintf(local.lock_channel, sizeof(local.lock_channel), "LTE:1");
    snprintf(local.qeng_unknown_rat, sizeof(local.qeng_unknown_rat), "XRAT");
    free(local.source_uuid);
    local.source_uuid = strdup("00000000-0000-0000-0000-000000000001");
    check(reopen(caph, "cellat-" IMEI_A ":enabled=false") == 1, "disabled open");
    check(!local.lock_capable && local.lock_channel[0] == '\0', "lock state cleared");
    check(local.qeng_unknown_rat[0] == '\0', "unknown-RAT note cleared");
    check(local.source_uuid == NULL, "source uuid cleared");

    printf("\n[reopen] settings queued on an open that never captured, and its counters, "
           "are not the next open's\n");
    {
        static const cellat_strategy_t queued;

        local.pending_strategy = &queued;
        local.pending_anchor_set = 1;
        local.pending_anchor_ms = 5000;
        local.stats_now = 1;
        snprintf(local.pending_lock, sizeof(local.pending_lock), "LTE:1");
        local.rawat_records = 7;
        local.rawat_dropped = 3;
        local.rawat_oversize_said = 1;
        local.clock_anchor_seq = 4;
        local.obs_total = 11;
        local.last_obs_epoch = 1;
        local.anchor_sent = 2;
        local.anchor_last_epoch = 1;
        local.stats_last = 1;
        local.rate_mark_time = 1;
        local.rate_mark_obs = 5;
        local.serving_last_ms = 1;
        local.neighbor_last_ms = 1;
        local.fullscan_last_ms = 1;
        local.fullscan_started = 1;
        check(reopen(caph, "cellat-" IMEI_B ":enabled=false") == 1, "disabled open");
        check(local.pending_strategy == NULL && !local.pending_anchor_set &&
              local.pending_anchor_ms == 0 && !local.stats_now &&
              local.pending_lock[0] == '\0', "queued settings dropped");
        check(local.rawat_records == 0 && local.rawat_dropped == 0 &&
              !local.rawat_oversize_said, "RawAT counters reset");
        check(local.anchor_sent == 0 && local.anchor_last_epoch == 0, "clock anchor counts reset");
        /* One source uuid can reopen in a process: (source, seq) must not repeat */
        check(local.clock_anchor_seq == 4, "clock anchor sequence kept across opens");
        check(local.obs_total == 0 && local.last_obs_epoch == 0 && local.stats_last == 0 &&
              local.rate_mark_time == 0 && local.rate_mark_obs == 0, "stats counters reset");
        check(local.serving_last_ms == 0 && local.neighbor_last_ms == 0 &&
              local.fullscan_last_ms == 0 && local.fullscan_started == 0, "poll stamps reset");
    }

    printf("\n[neighbor] AT!LTEINFO? neighbours on the serving channel, when it is one\n");
    {
        static const struct {
            long chan;
            const char *frag;
            const char *what;
        } cases[] = {
            { 100, "\"earfcn\":100", "a real channel is kept" },
            { 65535, NULL, "no channel from 65535" },
            { 3279166, NULL, "nor from one past the last" },
            { 0, NULL, "nor from 0" },
            { -1, NULL, "nor from -1" },
        };
        static const char *reply =
            "IntraFreq: PCI  RSRQ   RSRP   RSSI RXLV\r\n"
            "             1 -11.0  -97.0  -68.0 25\r\n"
            "\r\nOK\r\n";

        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            char obs[2][JSON_BUF_MAX];
            int n = parse_lteinfo_neighbors(reply, cases[i].chan, obs, 2);
            check(n == 1 && strstr(obs[0], "\"pci\":1") != NULL &&
                  (cases[i].frag ? strstr(obs[0], cases[i].frag) != NULL :
                                   strstr(obs[0], "\"earfcn\"") == NULL), cases[i].what);
        }
    }

#ifdef REOPEN_HEAP_CHECK
    printf("\n[reopen] heap use stays flat across opens\n");
    {
        for (int i = 0; i < 8; i++)
            reopen(caph, "cellat-" IMEI_A ":enabled=false");
        size_t before = mallinfo2().uordblks;
        for (int i = 0; i < 500; i++)
            reopen(caph, (i & 1) ? "cellat-" IMEI_A ":enabled=false" :
                                   "cellat-" IMEI_B ":enabled=false");
        size_t after = mallinfo2().uordblks;
        printf("  heap in use: %zu -> %zu bytes\n", before, after);
        check(after <= before + 4096, "500 opens leave no per-open allocation behind");
    }
#endif

    free(local.device_path);
    free(local.modem_imei);
    free(local.modem_firmware);
    free(local.modem_model);
    free(local.name);
    free(local.source_uuid);

    printf("\n%s: %d failure(s)\n", g_fails ? "FAIL" : "PASS", g_fails);
    return g_fails ? 1 : 0;
}

#endif /* CELL_SELFTEST */
