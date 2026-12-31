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

    Selftest for the server going away under a running cellat helper.  Runs the
    real main(), capture framework included, in a child: this process is its
    server, over a pair of pipes, and its modem, on a pty.  The server ends at
    a chosen command, and the helper must end too, inside the framework's exit
    limit, with a band/RAT lock undone -- also when a network scan holds the AT
    port at that moment.
*/

#ifdef CELL_SELFTEST

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "../config.h"

#include <signal.h>
#include <sys/wait.h>

#include "../capture_framework.h"
#include "../capture_cell_diag/cell_discover.h"

/* This process keeps the pty open, which must not read as another program's
 * use of the port, and the source is opened without a server's open request;
 * everything else is the helper's own */
static int loop_opened(kis_capture_handler_t *caph);
#define cell_port_busy(path, mm, out) ((void) (path), (void) (mm), (void) (out), 0)
#define cf_handler_loop(caph) loop_opened(caph)
#define main cellat_helper_main
#include "capture_cell_at.c"
#undef main
#undef cf_handler_loop

#define IMEI "001010000000001"

/* A helper still there this long after its server is stuck: the framework
 * gives up on its capture thread at 8 s */
#define EXIT_MAX_MS 9000

static int g_fails = 0;

static void check(int cond, const char *run, const char *what) {
    printf("  %s  %s: %s\n", cond ? "OK  " : "FAIL", run, what);
    if (!cond)
        g_fails++;
}

/* What the modem does with a command that arrives while it is busy */
enum { BUSY_DROPS = 0, BUSY_QUEUES, BUSY_STOPS };

typedef struct {
    const char *name;
    int quectel;            /* an EG25-G (AT+QCFG, two settings), else a Telit (AT+WS46) */
    const char *lock;       /* the channel locked to, NULL for none */
    const char *end_cmd;    /* the server ends when the modem gets this, once capturing */
    const char *hang_cmd;   /* the modem is busy from this one on, and gets end_cmd meanwhile */
    const char *options;    /* more source options */
    int moni;               /* a Telit with AT#MONI */
    int takes;              /* the modem does as that command says, not only stays busy */
    int graceful;           /* the server asks for a close instead, and stays */
    int fast;               /* poll without a pause, and run no scan */
    int busy_ms;            /* how long that command takes, -1 for ever */
    int busy;               /* BUSY_* */
    int each_ms;            /* how long a command kept for later then takes */
    int no_final;           /* it ends without its OK */
    const char *refuse;     /* a write starting with this gets ERROR after the server ended */
    int slow_ms;            /* how long a restoring write takes to be answered */
} scene_t;

typedef struct {
    int exited;             /* on its own, with status 0 */
    long exit_ms;           /* after the server ended, -1 if it never did */
    int gave_up;            /* the framework stopped waiting for the capture thread */
    int changed;            /* the modem's settings were not its own when the server ended */
    int restored;           /* the modem has the settings it started with */
    int state_file;         /* the saved settings are still on disk */
    long first_ms;          /* the first restoring write, after the server ended; -1 */
    int writes;             /* restoring writes */
    int polls;              /* survey commands after the server ended */
    int anchor_last;        /* a clock read came, after every restoring write */
} result_t;

static char g_definition[256], g_dir[64], g_state[256];
static const scene_t *g_scene;
static int g_close_fd;

/* The server's close request, as the framework records one */
static void *close_asked(void *arg) {
    char c;

    if (read(g_close_fd, &c, 1) == 1)
        __atomic_store_n(&((kis_capture_handler_t *) arg)->close_requested, 1,
                         __ATOMIC_RELEASE);
    return NULL;
}

static int loop_opened(kis_capture_handler_t *caph) {
    char msg[STATUS_MAX] = "";
    uint32_t dlt = 0;
    char *uuid = NULL;
    cf_params_interface_t *iface = NULL;
    cf_params_spectrum_t *spec = NULL;
    pthread_t closer;
    int ok = open_callback(caph, 1, g_definition, msg, &dlt, &uuid, &iface, &spec) == 1;

    if (ok && g_scene->lock != NULL)
        ok = cellat_chancontrol(caph, 1, cellat_chantranslate(caph, g_scene->lock), msg) == 1;
    if (g_scene->fast) {
        local_cell_t *local = (local_cell_t *) caph->userdata;
        local->serving_interval_ms = 1;
        local->fullscan_interval_ms = 0;
    }
    if (!ok || pthread_create(&closer, NULL, close_asked, caph) != 0 ||
        cf_handler_launch_capture_thread(caph) != 1) {
        printf("FAIL: the helper did not open: %s\n", msg);
        fflush(stdout);
        _exit(2);
    }
    return cf_handler_loop(caph);
}

/* ── the fake modem ─────────────────────────────────────────────────── */

typedef struct {
    int fd;
    char rat[8], band[20];      /* AT+WS46, or AT+QCFG's nwscanmode and band */
    char cereg[4];              /* AT+CEREG's report setting */
    char moni[4];               /* AT#MONI's mode */
    char gnss[4], outport[12];  /* AT+QGPS, and where its NMEA goes */
    int mute;                   /* do as a command says, and answer nothing */
    int capturing;              /* the start clock read has been seen */
    long ended_at;              /* the server ended, 0 = not yet */
    long busy_until;            /* 0 = idle, -1 = for ever */
    char queued[16][128];
    int nqueued;
    int on_queued;              /* it is busy with queued[0] */
} modem_t;

static void say(modem_t *m, const char *body, const char *final) {
    char out[512];
    int n = snprintf(out, sizeof(out), "%s%s%s\r\n%s\r\n", body[0] ? "\r\n" : "", body,
                     body[0] ? "\r\n" : "", final);

    if (!m->mute && write(m->fd, out, (size_t) n) != n) {
        printf("FAIL: the fake modem could not write\n");
        g_fails++;
    }
}

#define RAT_OWN(s) ((s)->quectel ? "0" : "31")
#define BAND_OWN "1e00b0e18df"

static int is_own(const modem_t *m, const scene_t *s) {
    return strcmp(m->rat, RAT_OWN(s)) == 0 && strcmp(m->band, BAND_OWN) == 0 &&
           strcmp(m->cereg, "0") == 0 && strcmp(m->moni, "0") == 0 &&
           strcmp(m->gnss, "0") == 0 && strcmp(m->outport, "none") == 0;
}

static int is_restore(const scene_t *s, const char *cmd) {
    if (strcmp(cmd, "AT+CEREG=0") == 0)
        return 1;
    if (s->quectel)
        return strcmp(cmd, "AT+QCFG=\"nwscanmode\",0,1") == 0 ||
               strcmp(cmd, "AT+QCFG=\"band\",0," BAND_OWN ",0,1") == 0;
    return strcmp(cmd, "AT+WS46=31") == 0;
}

static void answer(modem_t *m, const scene_t *s, const char *cmd) {
    char body[128] = "", v[20];

    if (m->ended_at != 0 && s->refuse != NULL && strncmp(cmd, s->refuse, strlen(s->refuse)) == 0) {
        say(m, "", "ERROR");
        return;
    }

    if (strcmp(cmd, "AT+CGMR") == 0) {
        snprintf(body, sizeof(body), "TESTFW01");
    } else if (strcmp(cmd, "AT+CGSN") == 0) {
        snprintf(body, sizeof(body), IMEI);
    } else if (strcmp(cmd, "AT+CGMI") == 0) {
        snprintf(body, sizeof(body), "%s", s->quectel ? "Quectel" : "Telit");
    } else if (strcmp(cmd, "AT+CGMM") == 0) {
        snprintf(body, sizeof(body), "TEST1");
    } else if (strcmp(cmd, "AT+CCLK?") == 0) {
        m->capturing = 1;
        snprintf(body, sizeof(body), "+CCLK: \"01/01/01,00:00:00+00\"");
    } else if (strcmp(cmd, "AT") == 0 || strcmp(cmd, "ATE0") == 0) {
        ;
    } else if (!s->quectel && strcmp(cmd, "AT+WS46?") == 0) {
        snprintf(body, sizeof(body), "+WS46: %s", m->rat);
    } else if (!s->quectel && strcmp(cmd, "AT+WS46=?") == 0) {
        snprintf(body, sizeof(body), "+WS46: (22,28,31)");
    } else if (!s->quectel && sscanf(cmd, "AT+WS46=%7[0-9]", v) == 1) {
        snprintf(m->rat, sizeof(m->rat), "%s", v);
    } else if (!s->quectel && strcmp(cmd, "AT#RFSTS") == 0 && strcmp(m->cereg, "2") == 0) {
        /* A cell to report again, once the generic reads have taken over */
        snprintf(body, sizeof(body),
                 "#RFSTS: \"001 01\",100,-98,-66,-12,1234,255,,640,19,0,ABCDE1");
    } else if (!s->quectel && strcmp(cmd, "AT+CEREG=?") == 0) {
        snprintf(body, sizeof(body), "+CEREG: (0-2)");
    } else if (!s->quectel && strcmp(cmd, "AT+CEREG?") == 0) {
        snprintf(body, sizeof(body), "+CEREG: %s,1", m->cereg);
    } else if (!s->quectel && sscanf(cmd, "AT+CEREG=%3[0-9]", v) == 1) {
        snprintf(m->cereg, sizeof(m->cereg), "%s", v);
    } else if (!s->quectel && (strcmp(cmd, "AT#RFSTS") == 0 || strcmp(cmd, "AT#CSURVC=?") == 0 ||
                               strcmp(cmd, "AT#CSURVC") == 0)) {
        ;                       /* supported, with no cell to report */
    } else if (s->moni && strcmp(cmd, "AT#MONI") == 0) {
        ;
    } else if (s->moni && sscanf(cmd, "AT#MONI=%3[0-9]", v) == 1) {
        snprintf(m->moni, sizeof(m->moni), "%s", v);
    } else if (s->quectel && strcmp(cmd, "AT+QGPS?") == 0) {
        snprintf(body, sizeof(body), "+QGPS: %s", m->gnss);
    } else if (s->quectel && strcmp(cmd, "AT+QGPS=1") == 0) {
        snprintf(m->gnss, sizeof(m->gnss), "1");
    } else if (s->quectel && strcmp(cmd, "AT+QGPSEND") == 0) {
        snprintf(m->gnss, sizeof(m->gnss), "0");
    } else if (s->quectel && strcmp(cmd, "AT+QGPSCFG=\"outport\"") == 0) {
        snprintf(body, sizeof(body), "+QGPSCFG: \"outport\",\"%s\"", m->outport);
    } else if (s->quectel && sscanf(cmd, "AT+QGPSCFG=\"outport\",\"%11[a-z]\"", v) == 1) {
        snprintf(m->outport, sizeof(m->outport), "%s", v);
    } else if (s->quectel && strcmp(cmd, "AT+QENG=\"servingcell\"") == 0) {
        snprintf(body, sizeof(body), "+QENG: \"servingcell\",\"SEARCH\"");
    } else if (s->quectel && strcmp(cmd, "AT+QSCAN=?") == 0) {
        snprintf(body, sizeof(body), "+QSCAN: (1-3)");
    } else if (s->quectel && strcmp(cmd, "AT+QSCAN=3,1") == 0) {
        ;
    } else if (s->quectel && strcmp(cmd, "AT+QCFG=\"nwscanmode\"") == 0) {
        snprintf(body, sizeof(body), "+QCFG: \"nwscanmode\",%s", m->rat);
    } else if (s->quectel && strcmp(cmd, "AT+QCFG=\"band\"") == 0) {
        snprintf(body, sizeof(body), "+QCFG: \"band\",0xbff,0x%s,0x0", m->band);
    } else if (s->quectel && sscanf(cmd, "AT+QCFG=\"nwscanmode\",%7[0-9],1", v) == 1) {
        snprintf(m->rat, sizeof(m->rat), "%s", v);
    } else if (s->quectel && sscanf(cmd, "AT+QCFG=\"band\",0,%19[0-9a-f],0,1", v) == 1) {
        snprintf(m->band, sizeof(m->band), "%s", v);
    } else {
        say(m, "", "ERROR");
        return;
    }
    say(m, body, "OK");
}

/* Run a helper on a fresh fake modem and end its server at the scene's command */
static result_t run(const scene_t *s) {
    result_t res = { .exit_ms = -1, .first_ms = -1 };
    modem_t m = { .fd = -1 };
    struct termios tio;
    int to[2], from[2], ask[2];
    char errpath[128];

    g_scene = s;
    snprintf(m.rat, sizeof(m.rat), "%s", RAT_OWN(s));
    snprintf(m.band, sizeof(m.band), "%s", BAND_OWN);
    snprintf(m.cereg, sizeof(m.cereg), "0");
    snprintf(m.moni, sizeof(m.moni), "0");
    snprintf(m.gnss, sizeof(m.gnss), "0");
    snprintf(m.outport, sizeof(m.outport), "none");
    unlink(g_state);
    snprintf(errpath, sizeof(errpath), "%s/stderr", g_dir);

    m.fd = posix_openpt(O_RDWR | O_NOCTTY);
    if (m.fd < 0 || grantpt(m.fd) < 0 || unlockpt(m.fd) < 0 || pipe(to) < 0 ||
        pipe(from) < 0 || pipe(ask) < 0) {
        printf("FAIL: cannot make a pty and pipes\n");
        exit(1);
    }
    snprintf(g_definition, sizeof(g_definition), "cellat-" IMEI ":atport=%s,bandlock=true,"
             "strategy=stationary%s", ptsname(m.fd), s->options ? s->options : "");
    /* Held open here too, so the pty keeps its settings */
    const int slave = open(ptsname(m.fd), O_RDWR | O_NOCTTY);
    if (slave < 0 || tcgetattr(slave, &tio) < 0) {
        printf("FAIL: cannot open the pty slave\n");
        exit(1);
    }
    cfmakeraw(&tio);
    tcsetattr(slave, TCSANOW, &tio);

    fflush(stdout);
    const pid_t pid = fork();
    if (pid == 0) {
        char name[] = "kismet_cap_cell_at", in_fd[32], out_fd[32];
        char *argv[] = { name, in_fd, out_fd, NULL };

        close(m.fd);
        close(slave);
        close(to[1]);
        close(from[0]);
        close(ask[1]);
        g_close_fd = ask[0];
        snprintf(in_fd, sizeof(in_fd), "--in-fd=%d", to[0]);
        snprintf(out_fd, sizeof(out_fd), "--out-fd=%d", from[1]);
        dup2(open(errpath, O_WRONLY | O_CREAT | O_TRUNC, 0600), STDERR_FILENO);
        exit(cellat_helper_main(3, argv));
    }
    close(to[0]);
    close(from[1]);
    close(ask[0]);

    char line[256];
    size_t len = 0;
    int status = 0, gone = 0;
    const int64_t start = (int64_t) now_ms();

    while (!gone) {
        /* Before the read, so the last thing a helper sent is still read */
        gone = waitpid(pid, &status, WNOHANG) == pid;
        const int64_t now = (int64_t) now_ms();

        if (!gone && now - (m.ended_at != 0 ? m.ended_at : start) >
            (m.ended_at != 0 ? EXIT_MAX_MS : 30000)) {
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
            status = -1;
            break;
        }

        /* Its scan is over: the result, then what it took in meanwhile */
        if (m.busy_until > 0 && now >= m.busy_until) {
            m.busy_until = 0;
            if (!m.on_queued && !s->no_final)
                say(&m, "", "OK");
            while (m.nqueued > 0 && (m.on_queued || s->each_ms == 0)) {
                answer(&m, s, m.queued[0]);
                memmove(m.queued[0], m.queued[1], sizeof(m.queued) - sizeof(m.queued[0]));
                m.nqueued--;
                m.on_queued = 0;
            }
            if (m.nqueued > 0) {
                m.on_queued = 1;
                m.busy_until = (long) now + s->each_ms;
            }
        }

        struct pollfd p[2] = {
            { .fd = m.fd, .events = POLLIN },
            { .fd = m.ended_at != 0 && !s->graceful ? -1 : from[0], .events = POLLIN },
        };
        poll(p, 2, 5);

        /* What the helper reports is not looked at, but the pipe must not fill */
        if (p[1].revents & POLLIN) {
            char sink[4096];
            (void) !read(from[0], sink, sizeof(sink));
        }

        char c;
        while (poll(p, 1, 0) > 0 && read(m.fd, &c, 1) == 1) {
            if (c != '\r' && c != '\n') {
                if (len + 1 < sizeof(line))
                    line[len++] = c;
                continue;
            }
            line[len] = '\0';
            if (len == 0)
                continue;
            len = 0;

            if (m.ended_at != 0) {
                if (is_restore(s, line)) {
                    res.writes++;
                    res.anchor_last = 0;
                    if (res.first_ms < 0)
                        res.first_ms = (long) (now - m.ended_at);
                } else if (strcmp(line, "AT+CCLK?") == 0) {
                    res.anchor_last = 1;
                } else {
                    res.polls++;
                }
            }

            const int now_capturing = m.ended_at == 0 && m.capturing &&
                                      (s->takes || s->lock == NULL || !is_own(&m, s));

            if (now_capturing && m.busy_until == 0 && s->hang_cmd != NULL &&
                strcmp(line, s->hang_cmd) == 0) {
                m.busy_until = -1;
                continue;
            }

            const int ends = now_capturing && strcmp(line, s->end_cmd) == 0 &&
                             (s->hang_cmd == NULL || m.busy_until != 0);

            if (m.busy_until != 0) {
                if (ends)
                    m.busy_until = (long) now + s->busy_ms + 1;
                if (s->busy == BUSY_QUEUES && m.nqueued < 16)
                    snprintf(m.queued[m.nqueued++], sizeof(m.queued[0]), "%.127s", line);
                else if (s->busy == BUSY_STOPS)
                    m.busy_until = 1;       /* the scan ends; the command that did it is lost */
                if (!ends)
                    continue;
            }

            const int slow = m.ended_at != 0 && s->slow_ms != 0 && is_restore(s, line);

            if (m.busy_until == 0 && (ends || slow)) {
                m.busy_until = ends && s->busy_ms < 0 ? -1 :
                               (long) now + (ends ? s->busy_ms : s->slow_ms) + 1;
                if (slow || s->takes) {
                    m.mute = 1;
                    answer(&m, s, line);
                    m.mute = 0;
                }
            }
            if (ends) {
                res.changed = !is_own(&m, s);
                m.ended_at = (long) now;
                if (s->graceful) {
                    (void) !write(ask[1], "c", 1);
                } else {
                    close(to[1]);
                    close(from[0]);
                }
            }
            if (ends || slow)
                continue;
            answer(&m, s, line);
        }
    }

    res.exit_ms = m.ended_at != 0 ? (long) ((int64_t) now_ms() - m.ended_at) : -1;
    res.exited = m.ended_at != 0 && status != -1 && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    res.restored = is_own(&m, s);
    res.state_file = access(g_state, F_OK) == 0;

    FILE *e = fopen(errpath, "r");
    char eline[512];
    while (e != NULL && fgets(eline, sizeof(eline), e) != NULL) {
        if (strstr(eline, "did not exit") != NULL)
            res.gave_up = 1;
        if (getenv("CELL_TEST_VERBOSE") != NULL)
            printf("    | %s", eline);
    }
    if (e != NULL)
        fclose(e);

    if (m.ended_at == 0 || s->graceful) {
        close(to[1]);
        close(from[0]);
    }
    close(ask[1]);
    close(slave);
    close(m.fd);
    printf("%s: exit %ld ms, first restore %ld ms, %d restoring write(s), state file %s\n",
           s->name, res.exit_ms, res.first_ms, res.writes, res.state_file ? "kept" : "gone");
    return res;
}

/* What every scene must do: end by itself, inside the framework's limit */
static result_t run_checked(const scene_t *s) {
    const result_t r = run(s);

    check(r.exited && !r.gave_up && r.exit_ms < 8000, s->name,
          "the helper ends by itself, inside the framework's limit");
    if (s->lock != NULL)
        check(r.changed, s->name, "the modem was locked when the server ended");
    return r;
}

static void check_undone(const scene_t *s, const result_t *r) {
    check(r->restored, s->name, "the modem has its own settings back");
    check(!r->state_file, s->name, "the saved settings are removed");
}

int main(void) {
    result_t r;
    scene_t s;

    setvbuf(stdout, NULL, _IOLBF, 0);
    snprintf(g_dir, sizeof(g_dir), "/tmp/test_cellat_server.XXXXXX");
    if (mkdtemp(g_dir) == NULL) {
        printf("FAIL: mkdtemp\n");
        return 1;
    }
    char path[128];
    snprintf(path, sizeof(path), "%s/.kismet", g_dir);
    mkdir(path, 0700);
    snprintf(g_state, sizeof(g_state), "%s/cellat-lock-" IMEI ".state", path);
    snprintf(path, sizeof(path), "%s/vouch", g_dir);
    setenv("HOME", g_dir, 1);
    setenv(IDENTVOUCH_ENV_DIR, path, 1);

    /* In a poll the modem answers */
    s = (scene_t) { .name = "poll", .lock = "LTE", .end_cmd = "AT#RFSTS", .busy_ms = 300 };
    r = run_checked(&s);
    check_undone(&s, &r);
    check(r.writes == 1, s.name, "one write undoes the lock");
    check(r.polls == 0 && !r.anchor_last, s.name, "nothing else is asked of the modem");

    /* In a poll that hangs */
    s = (scene_t) { .name = "poll that hangs", .lock = "LTE", .end_cmd = "AT#RFSTS",
                    .busy_ms = -1, .busy = BUSY_STOPS };
    r = run_checked(&s);
    check_undone(&s, &r);
    check(r.first_ms >= 0 && r.first_ms < 1000, s.name, "the lock is undone within a second");

    /* With no lock, nothing to undo */
    s = (scene_t) { .name = "no lock", .end_cmd = "AT#RFSTS", .busy_ms = 300 };
    r = run_checked(&s);
    check(r.writes == 0 && r.polls == 0, s.name, "nothing is written to the modem");

    /* While the lock itself is being written */
    s = (scene_t) { .name = "lock write", .lock = "LTE", .end_cmd = "AT+WS46=28", .takes = 1,
                    .busy_ms = 300 };
    r = run_checked(&s);
    check_undone(&s, &r);

    /* In a scan that any input ends, which loses the command that did it */
    s = (scene_t) { .name = "scan that stops", .lock = "LTE", .end_cmd = "AT#CSURVC",
                    .busy_ms = -1, .busy = BUSY_STOPS };
    r = run_checked(&s);
    check_undone(&s, &r);
    check(r.first_ms >= 0 && r.first_ms < 1000, s.name, "the lock is undone within a second");

    /* The same, and the scan never says it ended */
    s = (scene_t) { .name = "scan that stops without a word", .lock = "LTE",
                    .end_cmd = "AT#CSURVC", .busy_ms = -1, .busy = BUSY_STOPS, .no_final = 1 };
    r = run_checked(&s);
    check(r.restored, s.name, "the modem has its own settings back");
    check(r.exit_ms < 4500, s.name, "a lost write is not waited on for long");

    /* In a scan that ends by itself, on a modem that drops what it gets meanwhile:
     * the scan's OK is not the lock's */
    s = (scene_t) { .name = "scan that drops input", .lock = "LTE", .end_cmd = "AT#CSURVC",
                    .busy_ms = 3000, .busy = BUSY_DROPS };
    r = run_checked(&s);
    check_undone(&s, &r);

    /* The same, where the modem then refuses to undo the lock */
    s = (scene_t) { .name = "scan, then a refusal", .lock = "LTE", .end_cmd = "AT#CSURVC",
                    .busy_ms = 3000, .busy = BUSY_DROPS, .refuse = "AT+WS46=31" };
    r = run_checked(&s);
    check(!r.restored && r.state_file, s.name, "the saved settings stay for the next open");

    /* On a modem that keeps what it gets for after the scan */
    s = (scene_t) { .name = "scan that queues input", .lock = "LTE", .end_cmd = "AT#CSURVC",
                    .busy_ms = 3000, .busy = BUSY_QUEUES };
    r = run_checked(&s);
    check_undone(&s, &r);

    /* In a scan that outlasts the helper */
    s = (scene_t) { .name = "scan that goes on", .lock = "LTE", .end_cmd = "AT#CSURVC",
                    .busy_ms = -1, .busy = BUSY_DROPS };
    r = run_checked(&s);
    check(r.first_ms >= 0 && r.first_ms < 1000, s.name, "undoing the lock is tried at once");
    check(r.state_file, s.name, "the saved settings stay for the next open");

    /* The server goes between the two writes of a lock: the second is not made */
    s = (scene_t) { .name = "first of two lock writes", .quectel = 1, .lock = "LTE-B4",
                    .end_cmd = "AT+QCFG=\"nwscanmode\",3,1", .takes = 1, .busy_ms = 300 };
    r = run_checked(&s);
    check_undone(&s, &r);
    check(r.polls == 0, s.name, "nothing else is asked of the modem");

    /* A poll timed out and the modem still owes its reply when a scan is given up:
     * two OKs that are not the lock's come before the refusal */
    s = (scene_t) { .name = "two replies owed, then a refusal", .lock = "LTE",
                    .hang_cmd = "AT#RFSTS", .end_cmd = "AT#CSURVC", .busy_ms = 1000,
                    .busy = BUSY_QUEUES, .each_ms = 100, .refuse = "AT+WS46=31" };
    r = run_checked(&s);
    check(!r.restored && r.state_file, s.name, "the saved settings stay for the next open");

    /* Two settings, then with either refused: no reply may count for the wrong write */
    s = (scene_t) { .name = "two settings", .quectel = 1, .lock = "LTE-B4",
                    .end_cmd = "AT+QSCAN=3,1", .busy_ms = 3000, .busy = BUSY_QUEUES };
    r = run_checked(&s);
    check_undone(&s, &r);
    s.each_ms = 100;
    s.name = "two settings, one reply at a time";
    r = run_checked(&s);
    check_undone(&s, &r);
    s.name = "two settings, band refused";
    s.refuse = "AT+QCFG=\"band\"";
    r = run_checked(&s);
    check(!r.restored && r.state_file, s.name, "the saved settings stay for the next open");
    s.name = "two settings, RAT refused";
    s.refuse = "AT+QCFG=\"nwscanmode\"";
    r = run_checked(&s);
    check(!r.restored && r.state_file, s.name, "the saved settings stay for the next open");

    /* The server asks for a close and waits: the poll in flight has time to end,
     * and the end clock read still goes out, after the lock is undone */
    s = (scene_t) { .name = "close asked for", .lock = "LTE", .end_cmd = "AT#RFSTS",
                    .graceful = 1, .busy_ms = 1500 };
    r = run_checked(&s);
    check_undone(&s, &r);
    check(r.writes == 1 && r.first_ms >= 1500, s.name, "the poll in flight ends first");
    check(r.anchor_last, s.name, "the end clock read comes last");

    /* A modem that takes its time over the write is not asked twice */
    s = (scene_t) { .name = "close, slow modem", .lock = "LTE", .end_cmd = "AT#RFSTS",
                    .graceful = 1, .busy_ms = 300, .slow_ms = 3500, .busy = BUSY_QUEUES };
    r = run_checked(&s);
    check_undone(&s, &r);
    check(r.writes == 1, s.name, "one write undoes the lock");

    s = (scene_t) { .name = "close asked for in a scan", .lock = "LTE", .end_cmd = "AT#CSURVC",
                    .graceful = 1, .busy_ms = -1, .busy = BUSY_STOPS };
    r = run_checked(&s);
    check_undone(&s, &r);
    check(r.first_ms >= 0 && r.first_ms < 1000, s.name, "a scan is not waited for");
    check(r.anchor_last, s.name, "the end clock read comes last");

    /* Before the generic poll changes a setting: it is left alone */
    s = (scene_t) { .name = "setting not changed yet", .end_cmd = "AT+CEREG?", .fast = 1,
                    .busy_ms = 300 };
    r = run_checked(&s);
    check(!r.changed && r.writes == 0 && r.polls == 0, s.name, "nothing is written to the modem");

    /* A setting the generic poll changes, given up on while the modem takes it */
    s = (scene_t) { .name = "setting", .end_cmd = "AT+CEREG=2", .takes = 1, .fast = 1,
                    .busy_ms = 2000, .busy = BUSY_DROPS };
    r = run_checked(&s);
    check(r.changed && r.restored, s.name, "the modem has its own setting back");

    /* The setting being put back, and lost: it is still to be put back */
    s = (scene_t) { .name = "setting put back", .end_cmd = "AT+CEREG=0", .fast = 1,
                    .busy_ms = 2000, .busy = BUSY_DROPS };
    r = run_checked(&s);
    check(r.changed && r.restored, s.name, "the modem has its own setting back");

    /* The mode the neighbour poll sets */
    s = (scene_t) { .name = "neighbour poll", .moni = 1, .end_cmd = "AT#MONI=1", .takes = 1,
                    .graceful = 1, .busy_ms = 300 };
    r = run_checked(&s);
    check(r.changed && r.restored, s.name, "the modem has its own mode back");

    /* The GNSS being turned on, and where its NMEA goes, given up on */
    s = (scene_t) { .name = "GNSS turned on", .quectel = 1, .options = ",gps=true,gpsport=at",
                    .end_cmd = "AT+QGPS=1", .takes = 1, .busy_ms = 1000, .busy = BUSY_DROPS };
    r = run_checked(&s);
    check(r.changed && r.restored, s.name, "it is off again");
    s = (scene_t) { .name = "NMEA port set", .quectel = 1, .options = ",gps=true,gpsport=/dev/null",
                    .end_cmd = "AT+QGPSCFG=\"outport\",\"usbnmea\"", .takes = 1,
                    .busy_ms = 1000, .busy = BUSY_DROPS };
    r = run_checked(&s);
    check(r.changed && r.restored, s.name, "it is as it was");

    snprintf(path, sizeof(path), "rm -rf '%s'", g_dir);
    (void) !system(path);

    printf("\n%s: %d failure(s)\n", g_fails ? "FAIL" : "PASS", g_fails);
    return g_fails ? 1 : 0;
}

#endif /* CELL_SELFTEST */
