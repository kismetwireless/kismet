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

    Selftest for the band/RAT lock's AT I/O: the real cellat_lock_open and
    cellat_lock_apply against a fake SIMCom modem on a socketpair, which keeps
    AT+CNMP and AT+CSYSSEL settings and answers as a SIM8202G-M2 does. It
    covers what test_cellat_lock cannot: which reads an open sends, the state
    file around the writes, a write that fails partway, and one the modem took
    but never answered. The last is run on both Quectel families as well.
*/

#ifdef CELL_SELFTEST

#define main cellat_helper_main
#include "capture_cell_at.c"
#undef main

#define IMEI "001010000000001"
#define LTE_ALL "1:2:3:4:5:7:8:12:13:14:17:18:19:20:25:26:28:29:30:32:34:38:39:40:41:42:" \
                "43:46:48:66:67:71"
#define NR_ALL  "1:2:3:5:7:8:12:20:28:38:40:41:48:66:71:77:78:79"
#define LTE_MASK "1e00b0e18df"

#define DEF "cellat-test:bandlock=true"

static int g_fails = 0;

static void check(int cond, const char *what) {
    if (cond) {
        printf("  OK    %s\n", what);
    } else {
        printf("  FAIL  %s\n", what);
        g_fails++;
    }
}

/* ── the fake modem ─────────────────────────────────────────────────── */

enum { SIM_CNMP, SIM_QNWPREF, SIM_QCFG };

typedef struct {
    int modem;
    char rat[8], lte[CELLAT_LOCK_BANDS_MAX], nr[CELLAT_LOCK_BANDS_MAX],
         nsa[CELLAT_LOCK_BANDS_MAX];
    int no_csyssel;              /* AT+CSYSSEL answers ERROR */
    const char *refuse;          /* a command starting with this answers ERROR */
    const char *mute;            /* one starting with this is never answered */
    const char *last;            /* the port is dead once one of these is answered */
    char log[1024];              /* the writes received, each ending in '|' */
    char reads[1024];            /* and the reads */
    int fd;
    pthread_t thread;
} sim_t;

static void sim_init_as(sim_t *s, int modem) {
    memset(s, 0, sizeof(*s));
    s->modem = modem;
    snprintf(s->rat, sizeof(s->rat), "%s",
             modem == SIM_CNMP ? "2" : modem == SIM_QNWPREF ? "AUTO" : "0");
    snprintf(s->lte, sizeof(s->lte), "%s", modem == SIM_QCFG ? LTE_MASK : LTE_ALL);
    snprintf(s->nr, sizeof(s->nr), "%s", NR_ALL);
    snprintf(s->nsa, sizeof(s->nsa), "%s", NR_ALL);
}

static void sim_init(sim_t *s) {
    sim_init_as(s, SIM_CNMP);
}

/* Every band of `list` in `all`: the modem refuses a list with any other */
static int sim_has_all(const char *list, const char *all) {
    char hay[CELLAT_LOCK_BANDS_MAX + 2], work[CELLAT_LOCK_BANDS_MAX], one[32], *save = NULL;
    snprintf(hay, sizeof(hay), ":%s:", all);
    snprintf(work, sizeof(work), "%s", list);
    for (char *t = strtok_r(work, ":", &save); t; t = strtok_r(NULL, ":", &save)) {
        snprintf(one, sizeof(one), ":%s:", t);
        if (strstr(hay, one) == NULL)
            return 0;
    }
    return 1;
}

/* AT+QCFG as an EG25-G has it: 0 for a mask means no change */
static void sim_qcfg(sim_t *s, const char *cmd, char *out, size_t out_sz) {
    char v[20];
    if (strcmp(cmd, "AT+QCFG=\"nwscanmode\"") == 0) {
        snprintf(out, out_sz, "\r\n+QCFG: \"nwscanmode\",%s\r\n\r\nOK\r\n", s->rat);
    } else if (strcmp(cmd, "AT+QCFG=\"band\"") == 0) {
        snprintf(out, out_sz, "\r\n+QCFG: \"band\",0xbff,0x%s,0x0\r\n\r\nOK\r\n", s->lte);
    } else if (sscanf(cmd, "AT+QCFG=\"nwscanmode\",%7[0-9],1", v) == 1) {
        snprintf(s->rat, sizeof(s->rat), "%s", v);
        snprintf(out, out_sz, "\r\nOK\r\n");
    } else if (sscanf(cmd, "AT+QCFG=\"band\",0,%19[0-9a-f],0,1", v) == 1) {
        snprintf(s->lte, sizeof(s->lte), "%s", v);
        snprintf(out, out_sz, "\r\nOK\r\n");
    }
}

static void sim_answer(sim_t *s, const char *cmd, char *out, size_t out_sz) {
    int quectel = s->modem == SIM_QNWPREF;
    const char *verb = quectel ? "QNWPREFCFG" : "CSYSSEL";
    const char *keys[] = { "lte_band", "nr5g_band", quectel ? "mode_pref" : "nsa_nr5g_band" };
    char *vals[] = { s->lte, s->nr, quectel ? s->rat : s->nsa };
    size_t sizes[] = { sizeof(s->lte), sizeof(s->nr), quectel ? sizeof(s->rat) : sizeof(s->nsa) };
    int is_write = strncmp(cmd, "AT+CNMP=", 8) == 0 && cmd[8] != '?';

    if (strstr(cmd, "=\"") != NULL && strchr(cmd, ',') != NULL)
        is_write = 1;
    char *log = is_write ? s->log : s->reads;
    size_t l = strlen(log);
    snprintf(log + l, sizeof(s->log) - l, "%s|", cmd);

    snprintf(out, out_sz, "\r\nERROR\r\n");
    if (s->refuse != NULL && strncmp(cmd, s->refuse, strlen(s->refuse)) == 0)
        return;
    if (s->modem == SIM_QCFG) {
        sim_qcfg(s, cmd, out, out_sz);
    } else if (strcmp(cmd, "AT+CNMP?") == 0) {
        snprintf(out, out_sz, "\r\n+CNMP: %s\r\n\r\nOK\r\n", s->rat);
    } else if (strcmp(cmd, "AT+CNMP=?") == 0) {
        snprintf(out, out_sz, "\r\n+CNMP: (2,14,38,71,54,55,109,100)\r\n\r\nOK\r\n");
    } else if (is_write && strncmp(cmd, "AT+CNMP=", 8) == 0) {
        if (strcmp(cmd + 8, "100") != 0) {
            snprintf(s->rat, sizeof(s->rat), "%s", cmd + 8);
            snprintf(out, out_sz, "\r\nOK\r\n");
        }
    } else if (!s->no_csyssel) {
        for (int i = 0; i < 3; i++) {
            char head[64];
            snprintf(head, sizeof(head), "AT+%s=\"%s\"", verb, keys[i]);
            size_t n = strlen(head);
            if (strncmp(cmd, head, n) != 0)
                continue;
            if (cmd[n] == '\0') {
                snprintf(out, out_sz, "\r\n+%s: \"%s\",%s\r\n\r\nOK\r\n", verb, keys[i], vals[i]);
            } else if ((quectel && i == 2) ||
                       sim_has_all(cmd + n + 1, i == 0 ? LTE_ALL : NR_ALL)) {
                snprintf(vals[i], sizes[i], "%s", cmd + n + 1);
                snprintf(out, out_sz, "\r\nOK\r\n");
            }
        }
    }
}

static void *sim_main(void *arg) {
    sim_t *s = (sim_t *) arg;
    char line[CELLAT_LOCK_CMD_MAX], out[1024], c;
    size_t n = 0;

    while (read(s->fd, &c, 1) == 1) {
        if (c != '\r' && c != '\n') {
            if (n < sizeof(line) - 1)
                line[n++] = c;
            continue;
        }
        if (n == 0)
            continue;
        line[n] = '\0';
        n = 0;
        sim_answer(s, line, out, sizeof(out));
        /* No answer is an EOF to the helper, which ends its read at once; the
         * fake still logs whatever is sent after it */
        if (s->mute != NULL && strncmp(line, s->mute, strlen(s->mute)) == 0)
            shutdown(s->fd, SHUT_WR);
        else if (s->last != NULL && strncmp(line, s->last, strlen(s->last)) == 0 &&
                 shutdown(s->fd, SHUT_RD) != 0)
            break;
        else if (write(s->fd, out, strlen(out)) < 0)
            break;
    }
    close(s->fd);
    return NULL;
}

/* The fake runs only while the helper talks to it, so everything it keeps is
 * read with its thread gone */
static void sim_start(sim_t *s, local_cell_t *local) {
    int sv[2];
    s->log[0] = s->reads[0] = '\0';
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        perror("socketpair");
        exit(1);
    }
    s->fd = sv[1];
    local->serial_fd = sv[0];
    if (pthread_create(&s->thread, NULL, sim_main, s) != 0) {
        perror("pthread_create");
        exit(1);
    }
}

static void sim_stop(sim_t *s, local_cell_t *local) {
    close(local->serial_fd);
    local->serial_fd = -1;
    pthread_join(s->thread, NULL);
}

/* ── the helper's side ──────────────────────────────────────────────── */

static kis_capture_handler_t *g_caph;
static char g_state[1024];

/* An open; returns the channels it reports, joined with ' ' */
static const char *do_open(sim_t *s, local_cell_t *local) {
    static char chans[4096];
    char def[] = DEF;
    cf_params_interface_t *iface = cf_params_interface_new();

    sim_start(s, local);
    cellat_lock_open(local, g_caph, IMEI, 0, def, iface);
    sim_stop(s, local);
    chans[0] = '\0';
    for (size_t i = 0; i < iface->channels_len; i++)
        snprintf(chans + strlen(chans), sizeof(chans) - strlen(chans), "%s%s",
                 i ? " " : "", iface->channels[i]);
    cf_params_interface_free(iface);
    return chans;
}

static void do_apply(sim_t *s, local_cell_t *local, const char *channel) {
    sim_start(s, local);
    cellat_lock_apply(local, g_caph, channel);
    sim_stop(s, local);
}

/* The same with the modem gone, as after a USB drop */
static void do_apply_dead(local_cell_t *local, const char *channel) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        perror("socketpair");
        exit(1);
    }
    close(sv[1]);
    local->serial_fd = sv[0];
    cellat_lock_apply(local, g_caph, channel);
    close(sv[0]);
    local->serial_fd = -1;
}

static int state_exists(void) {
    return access(g_state, F_OK) == 0;
}

static void write_state(const char *text) {
    FILE *f = fopen(g_state, "w");
    if (f == NULL) {
        perror(g_state);
        exit(1);
    }
    fputs(text, f);
    fclose(f);
}

static int as_found(const sim_t *s) {
    sim_t was;
    sim_init_as(&was, s->modem);
    return strcmp(s->rat, was.rat) == 0 && strcmp(s->lte, was.lte) == 0 &&
           strcmp(s->nr, was.nr) == 0 && strcmp(s->nsa, was.nsa) == 0;
}

/* `locked`, a write of the lock `channel`, is taken by the modem but its answer
 * is lost. `undo` is the write that puts that lever back, and `other` a
 * lock that has it as found (NULL for the RAT: every lock changes it). */
static void test_unanswered(local_cell_t *local, int modem, const char *channel,
                            const char *locked, const char *other, const char *undo) {
    sim_t sim;

    printf(" %s\n", locked);
    local->vendor = modem == SIM_CNMP ? VENDOR_SIMCOM : VENDOR_QUECTEL;
    for (int i = 0; i < (other != NULL ? 4 : 3); i++) {
        sim_init_as(&sim, modem);
        do_open(&sim, local);
        sim.mute = locked;
        do_apply(&sim, local, channel);
        sim.mute = NULL;
        check(!as_found(&sim) && strcmp(local->lock_channel, "?") == 0 && state_exists() &&
              strstr(local->lock_error, "no answer") != NULL,
              "it landed unanswered: no channel is in force, and the file is kept");
        if (i == 0) {
            do_apply(&sim, local, "AUTO");
            check(strstr(sim.log, undo) != NULL && as_found(&sim), "AUTO writes it back");
        } else if (i == 1) {
            do_apply_dead(local, "AUTO");
            check(state_exists() && strcmp(local->lock_channel, "?") == 0 &&
                  strstr(local->lock_error, "no answer") != NULL,
                  "AUTO on a dead port restores nothing, and the file is kept");
            do_apply(&sim, local, "AUTO");
            check(strstr(sim.log, undo) != NULL && as_found(&sim), "the next AUTO writes it back");
        } else if (i == 2) {
            do_apply_dead(local, "AUTO");
            do_open(&sim, local);
            check(strstr(sim.log, undo) != NULL && as_found(&sim), "the next open writes it back");
        } else {
            do_apply(&sim, local, other);
            check(strstr(sim.log, undo) != NULL && strcmp(local->lock_channel, other) == 0,
                  "so does a lock that has it as found");
            do_apply(&sim, local, "AUTO");
            check(as_found(&sim), "and AUTO after that");
        }
        check(!state_exists() && strcmp(local->lock_channel, "AUTO") == 0 &&
              local->lock_error[0] == '\0', "then the file is gone");
        unlink(g_state);
    }
}

#define STATE_HEAD "imei=" IMEI "\nbackend=cnmp\nmode_pref=2\n"
#define STATE_TAIL "rat_lte=38\nrat_nr=71\n"

int main(void) {
    local_cell_t local = {
        .serial_fd = -1,
        .gnss_fd = -1,
        .cached_pci = -1,
        .optset_lock = PTHREAD_MUTEX_INITIALIZER,
        .vendor = VENDOR_SIMCOM,
    };
    sim_t sim;
    const char *ch;
    char home[] = "/tmp/test_cellat_lock_io_XXXXXX", dir[256];

    signal(SIGPIPE, SIG_IGN);
    if (mkdtemp(home) == NULL) {
        perror("mkdtemp");
        return 1;
    }
    setenv("HOME", home, 1);
    snprintf(dir, sizeof(dir), "%s/.kismet", home);
    mkdir(dir, 0700);
    snprintf(g_state, sizeof(g_state), "%s/cellat-lock-" IMEI ".state", dir);

    g_caph = cf_handler_init("cellat");
    if (g_caph == NULL) {
        printf("FAIL: no handler\n");
        return 1;
    }
    /* No server: messages go to stderr */
    g_caph->list_devices = 1;
    local.name = strdup("fake");
    local.modem_imei = strdup(IMEI);

    printf("[lock_io] band channels, a lock, a step to another, and back\n");
    sim_init(&sim);
    ch = do_open(&sim, &local);
    check(strncmp(ch, "AUTO LTE NR5G LTE-B1 LTE-B2 ", 28) == 0 &&
          strstr(ch, " LTE-B71 NR-n1 ") != NULL && strlen(ch) > 7 &&
          strcmp(ch + strlen(ch) - 7, " NR-n79") == 0, "every band is a channel");
    check(sim.log[0] == '\0' && !state_exists(), "an open writes nothing");
    check(strcmp(local.lock_channel, "AUTO") == 0, "opens as AUTO");
    do_apply(&sim, &local, "LTE-B48+66");
    check(strcmp(sim.log, "AT+CSYSSEL=\"lte_band\",48:66|AT+CNMP=38|") == 0,
          "a set: the bands, then the RAT");
    check(state_exists() && strcmp(local.lock_channel, "LTE-B48+66") == 0,
          "the settings as found are saved");
    do_apply(&sim, &local, "NR-n41");
    check(strcmp(sim.log, "AT+CSYSSEL=\"lte_band\"," LTE_ALL
                 "|AT+CSYSSEL=\"nr5g_band\",41|AT+CNMP=71|") == 0,
          "LTE bands to NR bands: all three writes");
    do_apply(&sim, &local, "AUTO");
    check(as_found(&sim) && !state_exists(), "AUTO: the lists and the RAT as found");
    check(strcmp(local.lock_channel, "AUTO") == 0 && local.lock_error[0] == '\0', "in force: AUTO");

    printf("\n[lock_io] a crash while locked: the next open restores\n");
    do_apply(&sim, &local, "LTE-B48");
    check(state_exists() && !as_found(&sim), "locked");
    ch = do_open(&sim, &local);
    check(as_found(&sim) && !state_exists(), "the lists and the RAT restored from the file");
    check(strstr(ch, " LTE-B71 ") != NULL && strcmp(local.lock_channel, "AUTO") == 0,
          "the channels are the saved lists', not the locked one's");

    printf("\n[lock_io] a state file from before the band lists\n");
    snprintf(sim.rat, sizeof(sim.rat), "38");
    write_state(STATE_HEAD "lte_band=\nnr5g_band=\n" STATE_TAIL);
    ch = do_open(&sim, &local);
    check(strcmp(sim.log, "AT+CNMP=2|") == 0 && !state_exists(), "restores the RAT alone");
    check(strcmp(local.lock_channel, "AUTO") == 0 && strstr(ch, " LTE-B48 ") != NULL,
          "and the open goes on as usual, with band channels");

    printf("\n[lock_io] no AT+CSYSSEL, or a list that is not one: the RAT only\n");
    for (int i = 0; i < 3; i++) {
        sim_init(&sim);
        if (i == 0)
            sim.no_csyssel = 1;
        else
            snprintf(i == 1 ? sim.nr : sim.lte, sizeof(sim.nr), "0");
        ch = do_open(&sim, &local);
        check(local.lock_capable && strcmp(ch, "AUTO LTE NR5G") == 0, "RAT channels only");
        do_apply(&sim, &local, "LTE-B48");
        check(sim.log[0] == '\0' && strcmp(local.lock_error, "'LTE-B48': this modem locks the "
                     "RAT only (AT+CNMP), and its channels are AUTO, LTE, NR5G") == 0,
              "a band channel is refused as before");
        do_apply(&sim, &local, "LTE");
        check(strcmp(sim.log, "AT+CNMP=38|") == 0, "LTE writes the RAT alone");
        do_apply(&sim, &local, "AUTO");
        check(strcmp(sim.log, "AT+CNMP=2|") == 0 && !state_exists(), "AUTO writes it back");
        do_apply(&sim, &local, "LTE");
        do_open(&sim, &local);
        check(local.lock_capable && strcmp(sim.log, "AT+CNMP=2|") == 0 && !state_exists(),
              "so does the open after a crash");
    }

    printf("\n[lock_io] AT+CNMP reads 100: no lock\n");
    sim_init(&sim);
    snprintf(sim.rat, sizeof(sim.rat), "100");
    ch = do_open(&sim, &local);
    check(!local.lock_capable && ch[0] == '\0' && strcmp(sim.reads, "AT+CNMP?|") == 0,
          "not offered, and nothing more is asked");

    printf("\n[lock_io] a lock that fails partway\n");
    sim_init(&sim);
    do_open(&sim, &local);
    sim.refuse = "AT+CSYSSEL=\"lte_band\",48";
    do_apply(&sim, &local, "LTE-B48");
    check(as_found(&sim) && strcmp(sim.log, "AT+CSYSSEL=\"lte_band\",48|") == 0,
          "bands refused: the RAT is not written");
    check(strcmp(local.lock_channel, "AUTO") == 0 && strstr(local.lock_error, "ERROR") != NULL,
          "still AUTO, with the error");
    sim.refuse = "AT+CNMP=38";
    do_apply(&sim, &local, "LTE-B48");
    check(strcmp(sim.lte, "48") == 0 && strcmp(sim.rat, "2") == 0, "RAT refused after the bands");
    check(strcmp(local.lock_channel, "?") == 0 && state_exists(),
          "no channel is in force, and the file is kept");
    do_apply(&sim, &local, "AUTO");
    check(as_found(&sim) && !state_exists(), "AUTO takes back the write that landed");

    printf("\n[lock_io] a restore that fails partway\n");
    sim.refuse = NULL;
    do_apply(&sim, &local, "LTE-B48");
    sim.refuse = "AT+C";
    do_apply(&sim, &local, "AUTO");
    check(strstr(sim.log, "|AT+CNMP=2|") != NULL && strcmp(local.lock_channel, "LTE-B48") == 0 &&
          strstr(local.lock_error, "AT+CSYSSEL") != NULL,
          "all refused: still locked, and the first refusal is the error");
    sim.refuse = "AT+CSYSSEL=";
    do_apply(&sim, &local, "AUTO");
    check(strcmp(sim.rat, "2") == 0, "a refused band list does not keep the RAT locked");
    check(state_exists() && strstr(local.lock_error, "AT+CSYSSEL") != NULL &&
          strcmp(local.lock_channel, "?") == 0, "the file and the error are kept");
    ch = do_open(&sim, &local);
    check(state_exists() && strcmp(local.lock_channel, "?") == 0 && local.lock_error[0],
          "nor does a reopen that is refused again drop the file");
    sim.refuse = NULL;
    do_apply(&sim, &local, "AUTO");
    check(as_found(&sim) && !state_exists() && strcmp(local.lock_channel, "AUTO") == 0,
          "the next AUTO finishes it");

    printf("\n[lock_io] a modem that stops answering is not asked for more\n");
    do_apply(&sim, &local, "LTE-B48");
    sim.mute = "AT+CSYSSEL=";
    do_apply(&sim, &local, "AUTO");
    check(strstr(sim.log, "AT+CNMP") == NULL && state_exists(),
          "the restore stops at the write with no answer");
    check(strcmp(local.lock_channel, "?") == 0 &&
          strstr(local.lock_error, "no answer") != NULL, "and no channel is in force");
    sim.mute = NULL;
    do_apply(&sim, &local, "AUTO");
    check(as_found(&sim) && !state_exists(), "the next AUTO restores");
    sim.last = "AT+CSYSSEL=";
    do_apply(&sim, &local, "LTE-B48");
    check(strcmp(sim.lte, "48") == 0 && strcmp(local.lock_channel, "?") == 0 &&
          strstr(local.lock_error, "AT+CNMP=38 -> no answer") != NULL,
          "a port that dies after the bands: no answer, not the last one's OK");
    sim.last = NULL;
    do_apply(&sim, &local, "AUTO");
    check(as_found(&sim) && !state_exists(), "and the next AUTO restores");

    printf("\n[lock_io] a lock write the modem took but did not answer\n");
    test_unanswered(&local, SIM_CNMP, "LTE-B48", "AT+CSYSSEL=\"lte_band\",48",
                    "LTE", "AT+CSYSSEL=\"lte_band\"," LTE_ALL "|");
    test_unanswered(&local, SIM_CNMP, "NR-n41", "AT+CSYSSEL=\"nr5g_band\",41",
                    "NR5G", "AT+CSYSSEL=\"nr5g_band\"," NR_ALL "|");
    test_unanswered(&local, SIM_CNMP, "LTE-B48", "AT+CNMP=38", NULL, "AT+CNMP=2|");
    test_unanswered(&local, SIM_QNWPREF, "LTE-B48", "AT+QNWPREFCFG=\"lte_band\",48",
                    "LTE", "AT+QNWPREFCFG=\"lte_band\"," LTE_ALL "|");
    test_unanswered(&local, SIM_QNWPREF, "NR-n41", "AT+QNWPREFCFG=\"nr5g_band\",41",
                    "NR5G", "AT+QNWPREFCFG=\"nr5g_band\"," NR_ALL "|");
    test_unanswered(&local, SIM_QNWPREF, "LTE-B48", "AT+QNWPREFCFG=\"mode_pref\",LTE",
                    NULL, "AT+QNWPREFCFG=\"mode_pref\",AUTO|");
    test_unanswered(&local, SIM_QCFG, "LTE-B12", "AT+QCFG=\"band\",0,800,0,1",
                    "LTE", "AT+QCFG=\"band\",0," LTE_MASK ",0,1|");
    test_unanswered(&local, SIM_QCFG, "LTE-B12", "AT+QCFG=\"nwscanmode\",3,1",
                    NULL, "AT+QCFG=\"nwscanmode\",0,1|");

    unlink(g_state);
    rmdir(dir);
    rmdir(home);
    free(local.name);
    free(local.modem_imei);
    printf("\n%s: %d failure(s)\n", g_fails ? "FAIL" : "PASS", g_fails);
    return g_fails ? 1 : 0;
}

#endif /* CELL_SELFTEST */
