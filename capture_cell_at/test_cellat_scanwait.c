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

    Selftest for a cellat open whose modem's port another process holds, as a
    sibling source's scan does. Drives the real open_callback and list_callback
    against PTY fake modems named in CELLAT_SCAN_PORTS, so no real port is
    opened; the claim is held by a forked child. IMEIs are synthetic.

    The time limits are plain numbers, not the source's own constants: they are
    what the open must keep to inside the framework's deadlines.
*/

#ifdef CELL_SELFTEST

#define main cellat_helper_main
#include "capture_cell_at.c"
#undef main

#include <signal.h>
#include <sys/mman.h>
#include <sys/wait.h>

#define IMEI_A "001010000000001"
#define IMEI_B "001010000000002"
#define IMEI_C "001010000000003"

/* The longest a held port may delay an open, and the slack for the open's own
 * work on a busy test host */
#define WAIT_MAX_MS 5000
#define SLACK_MS    3000

/* A probe of a port that answers AT and then stays silent: its first info read
 * is asked twice at 3 s */
#define SILENT_PROBE_MS 6000

static int g_fails = 0;

static void check(int cond, const char *what) {
    if (cond) {
        printf("  OK    %s\n", what);
    } else {
        printf("  FAIL  %s\n", what);
        g_fails++;
    }
}

/* How a fake modem behaves, in memory it shares with the test */
enum { INFO_ANSWER = 0, INFO_SILENT, INFO_ERROR };

typedef struct {
    int mute;       /* ignore this many "AT"s */
    int info;       /* what the AT+ commands get */
    int asked;      /* "AT"s seen */
} fake_ctl_t;

typedef struct {
    int ptm;
    char path[128];
    pid_t pid;      /* the fake modem, 0 for a port nothing answers on */
    volatile fake_ctl_t *ctl;
} fake_port_t;

/* One modem: answers the identify and open commands, ERROR to the rest. The
 * firmware and IMEI reads take ident_ms each, everything else is at once. */
static void fake_modem(int ptm, volatile fake_ctl_t *ctl, const char *imei,
                       int ident_ms) {
    char line[256];
    size_t len = 0;
    char c;

    while (read(ptm, &c, 1) == 1) {
        if (c != '\r' && c != '\n') {
            if (len + 1 < sizeof(line))
                line[len++] = c;
            continue;
        }
        line[len] = '\0';
        if (len == 0)
            continue;
        len = 0;

        char out[256];
        if (strcmp(line, "AT") == 0) {
            ctl->asked++;
            if (ctl->mute > 0) {
                ctl->mute--;
                continue;
            }
        }
        if (strncmp(line, "AT+", 3) == 0 && ctl->info == INFO_SILENT)
            continue;

        if (strncmp(line, "AT+", 3) == 0 && ctl->info == INFO_ERROR)
            snprintf(out, sizeof(out), "\r\nERROR\r\n");
        else if (strcmp(line, "AT") == 0 || strcmp(line, "ATE0") == 0)
            snprintf(out, sizeof(out), "\r\nOK\r\n");
        else if (strcmp(line, "AT+CGMR") == 0)
            snprintf(out, sizeof(out), "\r\nTESTFW01\r\n\r\nOK\r\n");
        else if (strcmp(line, "AT+CGSN") == 0)
            snprintf(out, sizeof(out), "\r\n%s\r\n\r\nOK\r\n", imei);
        else if (strcmp(line, "AT+CGMI") == 0)
            snprintf(out, sizeof(out), "\r\nQuectel\r\n\r\nOK\r\n");
        else if (strcmp(line, "AT+CGMM") == 0)
            snprintf(out, sizeof(out), "\r\nTEST1\r\n\r\nOK\r\n");
        else if (strcmp(line, "AT+QENG=\"servingcell\"") == 0)
            snprintf(out, sizeof(out), "\r\n+QENG: \"servingcell\",\"SEARCH\"\r\n\r\nOK\r\n");
        else
            snprintf(out, sizeof(out), "\r\nERROR\r\n");
        if (strcmp(line, "AT+CGMR") == 0 || strcmp(line, "AT+CGSN") == 0)
            usleep((useconds_t)ident_ms * 1000);
        if (write(ptm, out, strlen(out)) < 0)
            break;
    }
}

static int fake_port_start(fake_port_t *p, const char *imei, int ident_ms) {
    p->pid = 0;
    void *ctl = mmap(NULL, sizeof(*p->ctl), PROT_READ | PROT_WRITE,
                     MAP_SHARED | MAP_ANON, -1, 0);
    if (ctl == MAP_FAILED)
        return -1;
    p->ctl = ctl;
    p->ptm = posix_openpt(O_RDWR | O_NOCTTY);
    if (p->ptm < 0 || grantpt(p->ptm) != 0 || unlockpt(p->ptm) != 0)
        return -1;
    snprintf(p->path, sizeof(p->path), "%s", ptsname(p->ptm));

    fflush(stdout);
    int ready[2];
    if (pipe(ready) != 0)
        return -1;
    p->pid = fork();
    if (p->pid == 0) {
        /* Kept open and raw, so the pair outlives each probe's close and a
         * reply is never echoed back as a command */
        int keep = open(p->path, O_RDWR | O_NOCTTY);
        struct termios t;
        if (keep < 0 || tcgetattr(keep, &t) != 0)
            _exit(1);
        cfmakeraw(&t);
        tcsetattr(keep, TCSANOW, &t);
        (void)!write(ready[1], "1", 1);
        alarm(120);     /* never outlives a killed test for long */
        fake_modem(p->ptm, p->ctl, imei, ident_ms);
        _exit(0);
    }
    close(ready[1]);
    char ok = '0';
    (void)!read(ready[0], &ok, 1);
    close(ready[0]);
    return ok == '1' ? 0 : -1;
}

static void reap(pid_t *pid) {
    if (*pid > 0) {
        kill(*pid, SIGKILL);
        waitpid(*pid, NULL, 0);
    }
    *pid = 0;
}

static void fake_port_stop(fake_port_t *p) {
    reap(&p->pid);
    close(p->ptm);
    munmap((void *)p->ctl, sizeof(*p->ctl));
}

static void fake_port_set(fake_port_t *p, int mute, int info) {
    p->ctl->mute = mute;
    p->ctl->info = info;
    p->ctl->asked = 0;
}

/* A sibling process holding the claim of one port, or two at once, for hold_ms.
 * With vouch_imei it publishes, vouch_after_ms in, that the port is that
 * modem's. */
static pid_t hold_ports(const char *path, const char *path2, long hold_ms,
                        const char *vouch_imei, long vouch_after_ms) {
    int ready[2];
    if (pipe(ready) != 0)
        return -1;
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        int fd = open(path, O_RDWR | O_NOCTTY | O_NONBLOCK);
        int ok = fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) == 0;
        if (path2 != NULL) {
            int fd2 = open(path2, O_RDWR | O_NOCTTY | O_NONBLOCK);
            ok = ok && fd2 >= 0 && flock(fd2, LOCK_EX | LOCK_NB) == 0;
        }
        modemident_t id;
        modemident_clear(&id);
        if (vouch_imei != NULL)
            snprintf(id.imei, sizeof(id.imei), "%s", vouch_imei);
        if (vouch_imei != NULL && vouch_after_ms == 0)
            ok = ok && identvouch_publish(path, &id) == 0;
        (void)!write(ready[1], ok ? "1" : "0", 1);
        if (vouch_imei != NULL && vouch_after_ms > 0) {
            usleep((useconds_t)vouch_after_ms * 1000);
            identvouch_publish(path, &id);
        }
        usleep((useconds_t)(hold_ms - vouch_after_ms) * 1000);
        _exit(0);
    }
    close(ready[1]);
    char ok = '0';
    (void)!read(ready[0], &ok, 1);
    close(ready[0]);
    check(ok == '1', "control: another process holds the port's claim");
    return pid;
}

static pid_t hold_port(const char *path, long hold_ms, const char *vouch_imei,
                       long vouch_after_ms) {
    return hold_ports(path, NULL, hold_ms, vouch_imei, vouch_after_ms);
}

/* A sibling that takes the port as soon as the scan has asked it once, and
 * keeps it */
static pid_t hold_port_after_ask(const fake_port_t *p) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        alarm(120);
        int fd = open(p->path, O_RDWR | O_NOCTTY | O_NONBLOCK);
        while (p->ctl->asked == 0)
            usleep(1000);
        if (fd < 0 || flock(fd, LOCK_EX) != 0)
            _exit(1);
        usleep(60 * 1000 * 1000);
        _exit(0);
    }
    return pid;
}

static kis_capture_handler_t *g_caph;
static local_cell_t g_local;
static char g_dir[256];

typedef struct {
    int r;
    long ms;
    long waited_ms;     /* what the open's message says it waited, -1 for no message */
    int held;           /* the ports it says were held, 0 for no message */
    int slow;           /* the open named a slow port */
    char msg[STATUS_MAX];
    char log[16384];
} open_result_t;

/* Send stderr, where a handler with no server puts its messages, to a file */
static int stderr_to_file(void) {
    char path[300];
    snprintf(path, sizeof(path), "%s/log.%ld", g_dir, (long)getpid());
    fflush(stderr);
    int saved = dup(STDERR_FILENO);
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    dup2(fd, STDERR_FILENO);
    close(fd);
    return saved;
}

static void stderr_back(int saved, char *log, size_t log_sz) {
    fflush(stderr);
    lseek(STDERR_FILENO, 0, SEEK_SET);
    ssize_t n = read(STDERR_FILENO, log, log_sz - 1);
    log[n > 0 ? n : 0] = '\0';
    dup2(saved, STDERR_FILENO);
    close(saved);
}

static void open_source(const char *def, open_result_t *o) {
    uint32_t dlt = 0;
    char *uuid = NULL;
    cf_params_interface_t *iface = NULL;
    cf_params_spectrum_t *spec = NULL;
    char d[128];
    struct timespec t0;

    snprintf(d, sizeof(d), "%s", def);
    o->msg[0] = '\0';
    int saved = stderr_to_file();
    clock_gettime(CLOCK_MONOTONIC, &t0);
    o->r = open_callback(g_caph, 1, d, o->msg, &dlt, &uuid, &iface, &spec);
    o->ms = scan_elapsed_ms(&t0);
    stderr_back(saved, o->log, sizeof(o->log));

    o->waited_ms = -1;
    o->held = 0;
    const char *held = strstr(o->log, " found while ");
    if (held != NULL)
        sscanf(held, " found while %d port(s) were held by another process; "
               "waited %ld ms", &o->held, &o->waited_ms);
    o->slow = strstr(o->log, "scan slow ports: ") != NULL;

    /* Let the port go, as the capture's end does */
    if (g_local.device_path != NULL)
        identvouch_withdraw(g_local.device_path);
    serial_close(&g_local.serial_fd);
    free(uuid);
    if (iface != NULL)
        cf_params_interface_free(iface);

    printf("  open: %d in %ld ms%s%s\n", o->r, o->ms, o->msg[0] ? ": " : "", o->msg);
    for (char *l = strtok(o->log, "\n"); l != NULL; l = strtok(NULL, "\n"))
        if (strstr(l, "held by") != NULL)
            printf("  %s\n", l);
}

static void scan_ports(const char *a, const char *b) {
    char list[300];
    snprintf(list, sizeof(list), "%s%s%s", a, b ? " " : "", b ? b : "");
    setenv("CELLAT_SCAN_PORTS", list, 1);
}

static int list_modems(long *ms) {
    char msg[STATUS_MAX] = "";
    cf_params_list_interface_t **ifs = NULL;
    struct timespec t0;

    clock_gettime(CLOCK_MONOTONIC, &t0);
    int n = list_callback(g_caph, 1, msg, &ifs);
    *ms = scan_elapsed_ms(&t0);
    for (int i = 0; i < n; i++) {
        free(ifs[i]->interface);
        free(ifs[i]->hardware);
        free(ifs[i]);
    }
    free(ifs);
    printf("  list: %d modem(s) in %ld ms\n", n, *ms);
    return n;
}

/* Each source's helper scans every port at once, as at a Kismet start. Every
 * modem has one AT port. The first one scanned is slow, and its own source
 * comes last, so a sibling is probing it by then. */
#define SIBLINGS 5

static void test_siblings(void) {
    fake_port_t m[SIBLINGS];
    pid_t pid[SIBLINGS];
    char list[SIBLINGS * 130] = "";
    int started = 1, opened = 0;

    printf("\n[scanwait] %d sources open %d modems at once\n", SIBLINGS, SIBLINGS);
    for (int i = 0; i < SIBLINGS; i++) {
        char imei[32];
        snprintf(imei, sizeof(imei), "00101000000010%d", i);
        started &= fake_port_start(&m[i], imei, i == 0 ? 800 : 100) == 0;
        size_t off = strlen(list);
        snprintf(list + off, sizeof(list) - off, "%s%s", i ? " " : "", m[i].path);
    }
    check(started, "control: the modems are up");
    setenv("CELLAT_SCAN_PORTS", list, 1);
    fflush(stdout);
    for (int i = SIBLINGS - 1; i >= 0; i--) {
        if (i == 0)
            usleep(200 * 1000);
        pid[i] = fork();
        if (pid[i] == 0) {
            char def[64];
            open_result_t o;
            snprintf(def, sizeof(def), "cellat-00101000000010%d", i);
            open_source(def, &o);
            fflush(stdout);
            _exit(o.r == 1 ? 0 : 1);
        }
    }
    for (int i = 0; i < SIBLINGS; i++) {
        int st = 0;
        if (pid[i] > 0 && waitpid(pid[i], &st, 0) == pid[i] && WIFEXITED(st) &&
            WEXITSTATUS(st) == 0)
            opened++;
    }
    /* After every sibling is done: one may still be probing another's modem */
    for (int i = 0; i < SIBLINGS; i++)
        fake_port_stop(&m[i]);
    check(opened == SIBLINGS, "every source opens on its first try");
}

static void test_step(void) {
    int apart = 1;

    printf("\n[scanwait] siblings do not ask in step\n");
    for (pid_t a = 1000; a < 1008; a++)
        for (pid_t b = a + 1; b < 1008; b++)
            apart &= scan_busy_step_ms(a) != scan_busy_step_ms(b);
    check(apart, "eight pids in a row have eight different steps");
}

static void test_nothing_held(fake_port_t *a, fake_port_t *b) {
    open_result_t o;

    printf("\n[scanwait] nothing held: no wait\n");
    scan_ports(a->path, NULL);
    open_source("cellat-" IMEI_A, &o);
    check(o.r == 1 && o.ms < SLACK_MS, "the modem opens at once");
    check(o.waited_ms == -1, "...with no word of a wait");
    open_source("cellat-" IMEI_B, &o);
    check(o.r == -1 && strstr(o.msg, "not found") != NULL, "an absent modem fails");
    check(o.ms < SLACK_MS && o.waited_ms == -1, "...at once");
    check(!o.slow, "...and names no slow port");
    scan_ports(b->path, NULL);
    open_source("cellat-" IMEI_A, &o);
    check(o.r == -1 && o.slow, "a port that took 600 ms to identify is named");
}

static void test_released(fake_port_t *a) {
    open_result_t o;

    printf("\n[scanwait] a sibling holds the only port for 2.5 s\n");
    scan_ports(a->path, NULL);
    pid_t h = hold_port(a->path, 2500, NULL, 0);
    open_source("cellat-" IMEI_A, &o);
    check(o.r == 1, "the open finds the modem once the port is released");
    check(o.ms >= 2000 && o.ms < 2500 + SLACK_MS, "...soon after the release");
    check(o.waited_ms >= 2000 && o.waited_ms <= o.ms, "...and says how long it waited");
    reap(&h);

    printf("\n[scanwait] the same for a bare cellat\n");
    h = hold_port(a->path, 2500, NULL, 0);
    open_source("cellat", &o);
    check(o.r == 1, "a bare name's open finds the modem once the port is released");
    check(o.ms >= 2000 && o.ms < 2500 + SLACK_MS, "...soon after the release");
    check(o.waited_ms >= 2000 && o.waited_ms <= o.ms, "...and says how long it waited");
    reap(&h);
}

static void test_found_beside_held(fake_port_t *a, fake_port_t *b) {
    open_result_t o;

    printf("\n[scanwait] the modem answers while another port is held for good\n");
    scan_ports(b->path, a->path);
    pid_t h = hold_port(b->path, 60000, NULL, 0);
    open_source("cellat-" IMEI_A, &o);
    check(o.r == 1 && o.ms < SLACK_MS, "an IMEI that answers opens at once");
    check(o.waited_ms == -1, "...with no word of a wait");
    open_source("cellat", &o);
    check(o.r == 1 && o.ms < SLACK_MS, "a bare name with a modem to use opens at once");

    printf("\n[scanwait] ...and is itself held for 1.2 s\n");
    pid_t h2 = hold_port(a->path, 1200, NULL, 0);
    open_source("cellat-" IMEI_A, &o);
    check(o.r == 1 && o.ms < 1200 + SLACK_MS, "an IMEI opens soon after the release");
    reap(&h2);
    h2 = hold_port(a->path, 1200, NULL, 0);
    open_source("cellat", &o);
    check(o.r == 1 && o.ms < 1200 + SLACK_MS, "a bare name opens soon after the release");
    reap(&h2);
    reap(&h);
}

static void test_released_together(fake_port_t *a, fake_port_t *b) {
    open_result_t o;

    printf("\n[scanwait] two modems' ports are released at once\n");
    scan_ports(a->path, b->path);
    pid_t h = hold_ports(a->path, b->path, 1000, NULL, 0);
    open_source("cellat", &o);
    check(o.r == -1 && strstr(o.msg, "2 cell modems are attached") != NULL,
          "a bare name sees both, and does not take the first");
    reap(&h);
}

/* A modem can miss the one short AT check a scan gives each port */
static void test_missed_at(fake_port_t *a, fake_port_t *b, fake_port_t *c) {
    open_result_t o;

    printf("\n[scanwait] a free modem misses its first AT, nothing is held\n");
    scan_ports(a->path, NULL);
    fake_port_set(a, 1, INFO_ANSWER);
    open_source("cellat-" IMEI_A, &o);
    check(o.r == -1 && o.waited_ms == -1 && a->ctl->asked == 1,
          "it is not asked again");

    printf("\n[scanwait] ...while another port is held for good\n");
    scan_ports(a->path, b->path);
    pid_t h = hold_port(b->path, 60000, NULL, 0);
    fake_port_set(a, 1, INFO_ANSWER);
    open_source("cellat-" IMEI_A, &o);
    check(o.r == 1 && a->ctl->asked == 2, "it is asked once more, and opens");
    check(o.ms < SLACK_MS, "...without waiting for the held port");

    printf("\n[scanwait] ...whose holder vouches for another modem\n");
    reap(&h);
    h = hold_port(b->path, 60000, IMEI_B, 0);
    fake_port_set(a, 1, INFO_ANSWER);
    open_source("cellat-" IMEI_A, &o);
    check(o.r == 1, "it still opens");
    reap(&h);

    printf("\n[scanwait] ...and a port before it ignores every AT\n");
    char list[400];
    snprintf(list, sizeof(list), "%s %s %s", c->path, b->path, a->path);
    setenv("CELLAT_SCAN_PORTS", list, 1);
    h = hold_port(b->path, 60000, NULL, 0);
    fake_port_set(c, 1000, INFO_ANSWER);
    fake_port_set(a, 1, INFO_ANSWER);
    open_source("cellat-" IMEI_A, &o);
    check(o.r == 1 && c->ctl->asked == 2, "both are asked once more, and it opens");

    printf("\n[scanwait] ...and that port is held after its first ask\n");
    fake_port_set(c, 1000, INFO_ANSWER);
    fake_port_set(a, 1, INFO_ANSWER);
    pid_t h2 = hold_port_after_ask(c);
    open_source("cellat-" IMEI_A, &o);
    check(c->ctl->asked == 1, "control: the other one is held after its first ask");
    check(o.r == 1 && o.ms < SLACK_MS, "it is still asked once more, and opens");
    reap(&h2);
    reap(&h);
    fake_port_set(c, 0, INFO_ANSWER);

    printf("\n[scanwait] a modem misses its first AT after its port's release\n");
    scan_ports(a->path, NULL);
    h = hold_port(a->path, 1000, NULL, 0);
    fake_port_set(a, 1, INFO_ANSWER);
    open_source("cellat-" IMEI_A, &o);
    check(o.r == 1 && a->ctl->asked == 2, "it is asked once more, and opens");
    reap(&h);
    fake_port_set(a, 0, INFO_ANSWER);
}

/* Two ports come free just inside the limit, and each answers AT and then
 * nothing. The first one's probe runs on past the limit. */
static void test_limit(fake_port_t *a, fake_port_t *b) {
    open_result_t o;

    printf("\n[scanwait] two silent ports are released just before the limit\n");
    scan_ports(a->path, b->path);
    fake_port_set(a, 0, INFO_SILENT);
    fake_port_set(b, 0, INFO_SILENT);
    pid_t h = hold_ports(a->path, b->path, WAIT_MAX_MS - 500, NULL, 0);
    open_source("cellat-" IMEI_A, &o);
    check(o.r == -1 && o.ms >= WAIT_MAX_MS - 500 + SILENT_PROBE_MS,
          "a probe begun inside the limit runs to its end");
    check(a->ctl->asked + b->ctl->asked == 1, "no port is asked past the limit");
    check(o.ms < WAIT_MAX_MS + SILENT_PROBE_MS + 1000,
          "the open takes the limit and one probe at most");
    reap(&h);
    fake_port_set(a, 0, INFO_ANSWER);
    fake_port_set(b, 0, INFO_ANSWER);
}

static void test_held_for_good(fake_port_t *a, fake_port_t *b, fake_port_t *c) {
    open_result_t o;

    printf("\n[scanwait] the port is held for good and nobody says for which modem\n");
    char list[400];
    snprintf(list, sizeof(list), "%s %s %s", a->path, b->path, c->path);
    setenv("CELLAT_SCAN_PORTS", list, 1);
    fake_port_set(b, 1000, INFO_ANSWER);
    fake_port_set(c, 0, INFO_ERROR);
    pid_t h = hold_port(a->path, 60000, NULL, 0);
    open_source("cellat-" IMEI_A, &o);
    check(o.r == -1 && strstr(o.msg, "not found") != NULL, "the open fails");
    check(o.ms < WAIT_MAX_MS + 500, "...within the wait's limit");
    check(o.waited_ms >= WAIT_MAX_MS - 1000 && o.waited_ms <= WAIT_MAX_MS + 100,
          "...and says it waited all of it");
    check(o.held == 1, "...for the one held port");
    check(b->ctl->asked == 2, "a port that ignores AT is asked just once more");
    check(c->ctl->asked == 1, "a port that answers AT but names no firmware is not");
    reap(&h);
    fake_port_set(b, 0, INFO_ANSWER);
    fake_port_set(c, 0, INFO_ANSWER);
}

static void test_vouched(fake_port_t *a) {
    open_result_t o;

    printf("\n[scanwait] the holder vouches for another modem\n");
    scan_ports(a->path, NULL);
    pid_t h = hold_port(a->path, 60000, IMEI_B, 0);
    open_source("cellat-" IMEI_A, &o);
    check(o.r == -1 && o.ms < SLACK_MS && o.waited_ms == 0, "its port is not waited for");
    reap(&h);

    printf("\n[scanwait] ...and vouches only 1.5 s into the wait\n");
    h = hold_port(a->path, 60000, IMEI_B, 1500);
    open_source("cellat-" IMEI_A, &o);
    check(o.r == -1 && o.ms >= 1000 && o.ms < 1500 + SLACK_MS,
          "the wait ends when it does");
    reap(&h);

    printf("\n[scanwait] the holder vouches for this modem, then lets go\n");
    h = hold_port(a->path, 1500, IMEI_A, 0);
    open_source("cellat-" IMEI_A, &o);
    check(o.r == 1 && o.ms >= 1000, "its port is waited for");
    reap(&h);
}

#define SILENT_PORTS 12

static void test_list(fake_port_t *a) {
    long ms;

    printf("\n[scanwait] a list waits less than an open\n");
    scan_ports(a->path, NULL);
    pid_t h = hold_port(a->path, 700, NULL, 0);
    check(list_modems(&ms) == 1, "a port held for 700 ms is still listed");
    reap(&h);
    h = hold_port(a->path, 60000, NULL, 0);
    check(list_modems(&ms) == 0 && ms >= 1000 && ms < 2500,
          "a port held for good costs a list 1.5 s");
    reap(&h);

    /* Their first asks alone take SILENT_PORTS * 150 ms, longer than a list's
     * whole wait */
    printf("\n[scanwait] a list with %d ports that ignore AT\n", SILENT_PORTS);
    fake_port_t s[SILENT_PORTS];
    char list[(SILENT_PORTS + 1) * 130] = "";
    int started = 1;
    for (int i = 0; i < SILENT_PORTS; i++) {
        started &= fake_port_start(&s[i], IMEI_B, 0) == 0;
        fake_port_set(&s[i], 1000, INFO_ANSWER);
        size_t off = strlen(list);
        snprintf(list + off, sizeof(list) - off, "%s ", s[i].path);
    }
    check(started, "control: the ports are up");
    size_t off = strlen(list);
    snprintf(list + off, sizeof(list) - off, "%s", a->path);
    setenv("CELLAT_SCAN_PORTS", list, 1);
    h = hold_port(a->path, SILENT_PORTS * 150 + 700, NULL, 0);
    check(list_modems(&ms) == 1, "asking them again does not lose the held port");
    reap(&h);
    for (int i = 0; i < SILENT_PORTS; i++)
        fake_port_stop(&s[i]);
}

int main(void) {
    fake_port_t a, b, c;

    setvbuf(stdout, NULL, _IOLBF, 0);

    /* Its own home and vouch directory: no real source's state is read */
    snprintf(g_dir, sizeof(g_dir), "/tmp/test_scanwait.XXXXXX");
    if (mkdtemp(g_dir) == NULL) {
        printf("FAIL: mkdtemp\n");
        return 1;
    }
    char vouch_dir[300];
    snprintf(vouch_dir, sizeof(vouch_dir), "%s/vouch", g_dir);
    setenv("HOME", g_dir, 1);
    setenv(IDENTVOUCH_ENV_DIR, vouch_dir, 1);
    unsetenv("CELLAT_EXTRA_PORTS");

    g_local.serial_fd = -1;
    g_local.gnss_fd = -1;
    g_local.cached_pci = -1;
    pthread_mutex_init(&g_local.optset_lock, NULL);
    g_caph = cf_handler_init("cellat");
    if (g_caph == NULL || fake_port_start(&a, IMEI_A, 0) != 0 ||
        fake_port_start(&b, IMEI_B, 300) != 0 ||
        fake_port_start(&c, IMEI_C, 0) != 0) {
        printf("FAIL: setup\n");
        return 1;
    }
    /* No server: messages go to stderr */
    g_caph->list_devices = 1;
    cf_handler_set_userdata(g_caph, &g_local);

    /* First: its children fork before this process has opened a port */
    test_siblings();
    test_step();
    test_nothing_held(&a, &b);
    test_released(&a);
    test_found_beside_held(&a, &b);
    test_released_together(&a, &b);
    test_missed_at(&a, &b, &c);
    test_limit(&a, &b);
    test_held_for_good(&a, &b, &c);
    test_vouched(&a);
    test_list(&a);

    fake_port_stop(&a);
    fake_port_stop(&b);
    fake_port_stop(&c);
    free(g_local.device_path);
    free(g_local.modem_imei);
    free(g_local.modem_firmware);
    free(g_local.modem_model);
    free(g_local.name);
    free(g_local.source_uuid);

    char cmd[400];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_dir);
    (void)!system(cmd);

    printf("\n%s: %d failure(s)\n", g_fails ? "FAIL" : "PASS", g_fails);
    return g_fails ? 1 : 0;
}

#endif /* CELL_SELFTEST */
