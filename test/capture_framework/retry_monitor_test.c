/* A remote helper run with retries (the default) is a monitor process that forks the
 * capture child, waits for it, and starts another after it exits.  The child must not
 * outlive the monitor, holding the device: a stop signal to the monitor goes to the
 * child, and the monitor exits once the child is gone; a monitor killed outright takes
 * the child with it through the parent-death signal, which must survive the child
 * changing its ids (the kernel clears it then).
 *
 *   tools/unit.sh <tree> test/capture_framework/retry_monitor_test.c --set framework \
 *       --libs "-llzma" [-- case]
 *
 * Under TSan add --cflags -DCF_MONITOR_IDLE_MS=1000U: TSan runs a signal's handler
 * only at the next call it intercepts, so the monitor sees a stop at its next wake
 * rather than when pselect returns, and the backoff cases time out on the 30 s default.
 *
 * The test is the server (TCP, loopback) and a child subreaper, so a capture child
 * left behind by its monitor comes to it.  Each capture child writes its pid to a FIFO
 * and holds a flock on a scratch file: the lock coming free is the child's resources
 * coming free.  Cases:
 *   term       SIGTERM to the monitor: the child goes, then the monitor, by SIGTERM
 *   kill       SIGKILL to the monitor: the child gets SIGTERM
 *   cleared    the child loses its death signal before the loop (an id change in
 *              main), then the monitor is killed
 *   openclear  the open callback loses it (an id change at open), then the monitor
 *              is killed
 *   respawn    the server drops the first child; the monitor starts a second, which
 *              is killed with the monitor too
 *   backoff    SIGTERM while the monitor waits to start the next child: it exits at
 *              once and starts none
 *   ignore     the child ignores SIGTERM: the monitor kills it after its grace
 *   nohup      SIGHUP inherited as ignored stays ignored
 *   handler    the helper's own SIGTERM handler runs in the child and, once the child
 *              is gone, in the monitor
 *   sigint     SIGINT is passed on and the monitor exits by it
 *   blocked    SIGTERM inherited blocked: a killed monitor takes the child with SIGKILL
 *   forkfail   the monitor can't fork: it starts nothing, and SIGTERM in its backoff
 *              ends it at once
 *   twice      the child ignores SIGTERM; a second SIGTERM kills it and ends the
 *              monitor without the grace
 *   grow       the server drops each child at once: the next comes 5 s, then 10 s,
 *              after (remote_backoff_test has the whole schedule)
 *
 * On Linux a monitor starts every capture child after the first by running this
 * binary again (--retry-child), unless no_new_privs or the like means a fresh start
 * couldn't give back what the monitor holds; then it forks them.  Such a child finds
 * its case in the environment (RMT_*) and reports over a FIFO.  These cases check the
 * second child, started fresh where the test runs as root, or as a user when built with
 * -DCF_MONITOR_REEXEC_UNPRIVILEGED, without no_new_privs (the host), and forked
 * otherwise (a user's plain build, sbox):
 *   xterm      SIGTERM to the monitor reaches it, and the monitor waits for it
 *   xkill      a killed monitor takes it along: the new process armed its death signal
 *   xcleared   it loses its death signal in main; the loop arms it again
 *   xblocked   SIGTERM and SIGUSR2 were blocked when the helper started: the new
 *              process starts with exactly those blocked, and its death signal is SIGKILL
 *   nnp        the helper sets no_new_privs: the monitor forks every child
 *   thread     the helper starts a thread before the monitor (libusb does): the drop
 *              wouldn't reach it, so the monitor forks every child
 *   xfail      every fresh child exits 255 at once: the monitor exits 3 after the third
 * Under TSan the runtime's own thread makes every monitor fork.
 */

#define _GNU_SOURCE 1

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "capture_framework.h"
#include "mpack/mpack.h"

#ifdef __linux__
#include <sys/prctl.h>

static int failures = 0;

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

/* A capture child must be gone this long after its monitor */
#define CHILD_GONE_MS       3000
#define CONNECT_MS          5000
/* The monitor's 5 s backoff, and some */
#define RESPAWN_MS          9000
/* The monitor's 5 s stop grace, and some */
#define IGNORE_MIN_MS       4500
#define IGNORE_MAX_MS       9000
/* A second stop ends the monitor well inside the grace */
#define TWICE_MAX_MS        2000
#define MAX_CONNS           4

enum test_case {
    CASE_TERM, CASE_KILL, CASE_CLEARED, CASE_OPENCLEAR, CASE_RESPAWN, CASE_BACKOFF,
    CASE_IGNORE, CASE_NOHUP, CASE_HANDLER, CASE_SIGINT, CASE_BLOCKED, CASE_FORKFAIL,
    CASE_TWICE, CASE_GROW, CASE_XTERM, CASE_XKILL, CASE_XCLEARED, CASE_XBLOCKED, CASE_NNP, CASE_THREAD,
    CASE_XFAIL, CASE_MAX
};

static const char *case_names[CASE_MAX] = {
    "term", "kill", "cleared", "openclear", "respawn", "backoff", "ignore", "nohup",
    "handler", "sigint", "blocked", "forkfail", "twice", "grow", "xterm", "xkill", "xcleared",
    "xblocked", "nnp", "thread", "xfail"
};

/* The monitor gives up after this many fresh children fail in a row, 5, 10 and 20 s
 * after the first child */
#define XFAIL_EXIT          3
#define XFAIL_MS            45000

/* grow: children dropped at once come 5 s, then 10 s, after the last one ended */
#define GROW1_MIN_MS        4500
#define GROW1_MAX_MS        8000
#define GROW2_MIN_MS        9500
#define GROW2_MAX_MS        13500

/* What a capture child started by running this binary again finds its case by */
#define ENV_HELPER  "RMT_HELPER"
#define ENV_CASE    "RMT_CASE"
#define ENV_LOCK    "RMT_LOCK"
#define ENV_FIFO    "RMT_FIFO"

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t) ts.tv_sec * 1000 + (uint64_t) ts.tv_nsec / 1000000;
}

/* Helper side */

static enum test_case helper_case;

/* The handler case: one byte per process the helper's handler ran in */
static int marker_fd = -1;

static void test_term_handler(int sig) {
    char c = 'H';

    if (write(marker_fd, &c, 1) < 0) { }
    signal(sig, SIG_DFL);
    raise(sig);
}

static int test_probe_cb(kis_capture_handler_t *caph, uint32_t seqno, char *definition,
        char *msg, char **uuid, cf_params_interface_t **ret_interface,
        cf_params_spectrum_t **ret_spectrum) {
    *uuid = strdup("5FE308BD-0000-0000-0000-020000000002");
    return 1;
}

static int test_open_cb(kis_capture_handler_t *caph, uint32_t seqno, char *definition,
        char *msg, uint32_t *dlt, char **uuid, cf_params_interface_t **ret_interface,
        cf_params_spectrum_t **ret_spectrum) {
    *dlt = 0;
    *uuid = strdup("5FE308BD-0000-0000-0000-020000000002");

    /* What the kernel does to the death signal when an open drops root */
    if (helper_case == CASE_OPENCLEAR)
        prctl(PR_SET_PDEATHSIG, 0);

    return 1;
}

static void *idle_thread(void *arg) {
    (void) arg;
    while (1)
        pause();
    return NULL;
}

static void test_capture_cb(kis_capture_handler_t *caph) {
    while (!caph->spindown && !caph->shutdown)
        usleep(50000);
}

/* The helper's main: argv is the one the monitor was started with, or that plus
 * --retry-child in a capture child started fresh */
static void run_helper(int argc, char **argv) {
    kis_capture_handler_t *caph;
    const char *lock_path = getenv(ENV_LOCK);
    const char *fifo_path = getenv(ENV_FIFO);
    const char *cname = getenv(ENV_CASE);
    int lock_fd, pid_fd, i, fresh = 0;
    pid_t self;

    if (lock_path == NULL || fifo_path == NULL || cname == NULL)
        _exit(104);

    for (i = 0; i < CASE_MAX && strcmp(case_names[i], cname) != 0; i++)
        ;
    if (i == CASE_MAX)
        _exit(104);
    helper_case = (enum test_case) i;

    for (i = 1; i < argc; i++)
        if (strncmp(argv[i], "--retry-child=", 14) == 0)
            fresh = 1;

    /* A fresh child starts with the mask the helper first had (SIGTERM and SIGUSR2
     * blocked), none of the monitor's */
    if (helper_case == CASE_XBLOCKED && fresh) {
        sigset_t cur;

        if (sigprocmask(SIG_BLOCK, NULL, &cur) < 0 || sigismember(&cur, SIGTERM) != 1 ||
                sigismember(&cur, SIGUSR2) != 1 || sigismember(&cur, SIGCHLD) != 0 ||
                sigismember(&cur, SIGINT) != 0 || sigismember(&cur, SIGHUP) != 0)
            _exit(107);
    }

    /* As if a fresh start refused its own arguments */
    if (helper_case == CASE_XFAIL && fresh)
        _exit(255);

    if (helper_case == CASE_NNP && prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0)
        _exit(105);

    if (helper_case == CASE_NOHUP)
        signal(SIGHUP, SIG_IGN);

    if (helper_case == CASE_HANDLER) {
        char mpath[300];
        struct sigaction sa;

        snprintf(mpath, sizeof(mpath), "%s.m", lock_path);
        marker_fd = open(mpath, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = test_term_handler;
        sigemptyset(&sa.sa_mask);
        sigaction(SIGTERM, &sa, NULL);
    }

    /* xblocked has it from the test, before this process started */
    if (helper_case == CASE_BLOCKED) {
        sigset_t b;

        sigemptyset(&b);
        sigaddset(&b, SIGTERM);
        sigprocmask(SIG_BLOCK, &b, NULL);
    }

    /* This uid's process count is already past 1, so every fork fails */
    if (helper_case == CASE_FORKFAIL) {
        struct rlimit rl = { 1, 1 };

        setrlimit(RLIMIT_NPROC, &rl);
    }

    caph = cf_handler_init("retrytest");
    if (caph == NULL)
        _exit(100);

    cf_handler_set_probe_cb(caph, test_probe_cb);
    cf_handler_set_open_cb(caph, test_open_cb);
    cf_handler_set_capture_cb(caph, test_capture_cb);

    if (cf_handler_parse_opts(caph, argc, argv) != 2)
        _exit(101);

    /* As libusb_init does in a helper's main */
    if (helper_case == CASE_THREAD) {
        pthread_t t;

        if (pthread_create(&t, NULL, idle_thread, NULL) != 0)
            _exit(106);
    }

    cf_handler_remote_capture(caph);

    /* The capture child from here */
    lock_fd = open(lock_path, O_RDWR | O_CLOEXEC);
    if (lock_fd < 0 || flock(lock_fd, LOCK_EX) < 0)
        _exit(102);

    if (helper_case == CASE_IGNORE || helper_case == CASE_TWICE)
        signal(SIGTERM, SIG_IGN);

    /* What the kernel does to the death signal when main drops root */
    if (helper_case == CASE_CLEARED || helper_case == CASE_XCLEARED)
        prctl(PR_SET_PDEATHSIG, 0);

    self = getpid();
    pid_fd = open(fifo_path, O_WRONLY | O_CLOEXEC);
    if (pid_fd < 0 || write(pid_fd, &self, sizeof(self)) != (ssize_t) sizeof(self))
        _exit(103);
    close(pid_fd);

    cf_handler_loop(caph);
    cf_handler_shutdown(caph);
    _exit(0);
}

/* Server side */

struct conn {
    int fd;
    uint8_t buf[65536];
    size_t used;
    int newsource;
    int opened;
};

struct server {
    int lfd;
    struct conn conns[MAX_CONNS];
    int nconns;
    int accepted;
    int send_open;
};

static int send_all(int fd, const uint8_t *buf, size_t len) {
    while (len > 0) {
        ssize_t r = send(fd, buf, len, MSG_NOSIGNAL);

        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return -1;
        buf += r;
        len -= (size_t) r;
    }
    return 0;
}

static int send_openreq(int fd) {
    uint8_t buf[256];
    kismet_external_frame_v3_t *f = (kismet_external_frame_v3_t *) buf;
    mpack_writer_t writer;
    size_t body;

    memset(buf, 0, sizeof(*f));

    mpack_writer_init(&writer, (char *) f->data, sizeof(buf) - sizeof(*f));
    mpack_build_map(&writer);
    mpack_write_uint(&writer, KIS_EXTERNAL_V3_KDS_OPENREQ_FIELD_DEFINITION);
    mpack_write_cstr(&writer, "retrytest:name=test");
    mpack_complete_map(&writer);
    body = mpack_writer_buffer_used(&writer);
    if (mpack_writer_destroy(&writer) != mpack_ok)
        return -1;

    f->signature = htonl(KIS_EXTERNAL_PROTO_SIG);
    f->v3_sentinel = htons(KIS_EXTERNAL_V3_SIG);
    f->v3_version = htons(3);
    f->length = htonl((uint32_t) body);
    f->pkt_type = htons(KIS_EXTERNAL_V3_KDS_OPENREQ);
    f->seqno = htonl(100);

    return send_all(fd, buf, sizeof(*f) + body);
}

static void conn_frames(struct server *s, struct conn *c) {
    size_t pos = 0;

    while (c->used - pos >= sizeof(kismet_external_frame_v3_t)) {
        const kismet_external_frame_v3_t *h = (const kismet_external_frame_v3_t *) (c->buf + pos);
        size_t plen = ntohl(h->length);
        uint16_t cmd;

        if (plen > sizeof(c->buf) - sizeof(*h)) {
            c->used = 0;
            return;
        }
        if (c->used - pos < sizeof(*h) + plen)
            break;

        cmd = ntohs(h->pkt_type);
        if (cmd == KIS_EXTERNAL_V3_KDS_NEWSOURCE && !c->newsource) {
            c->newsource = 1;
            if (s->send_open)
                send_openreq(c->fd);
        } else if (cmd == KIS_EXTERNAL_V3_KDS_OPENREPORT && ntohs(h->code) != 0) {
            c->opened = 1;
        }

        pos += sizeof(*h) + plen;
    }

    memmove(c->buf, c->buf + pos, c->used - pos);
    c->used -= pos;
}

/* Accepts and reads for ms; closed peers are dropped */
static void pump(struct server *s, uint64_t ms) {
    uint64_t end = now_ms() + ms;

    do {
        struct pollfd pfd[MAX_CONNS + 1];
        int i, n = 0;

        pfd[n].fd = s->lfd;
        pfd[n++].events = POLLIN;
        for (i = 0; i < s->nconns; i++) {
            pfd[n].fd = s->conns[i].fd;
            pfd[n++].events = POLLIN;
        }

        if (poll(pfd, n, 20) <= 0)
            continue;

        if ((pfd[0].revents & POLLIN) && s->nconns < MAX_CONNS) {
            int fd = accept(s->lfd, NULL, NULL);

            if (fd >= 0) {
                memset(&s->conns[s->nconns], 0, sizeof(s->conns[0]));
                s->conns[s->nconns++].fd = fd;
                s->accepted++;
            }
        }

        for (i = n - 1; i >= 1; i--) {
            struct conn *c = &s->conns[i - 1];
            ssize_t r;

            if (!(pfd[i].revents & (POLLIN | POLLHUP | POLLERR)))
                continue;

            r = recv(c->fd, c->buf + c->used, sizeof(c->buf) - c->used, 0);
            if (r < 0 && errno == EINTR)
                continue;
            if (r <= 0) {
                close(c->fd);
                memmove(c, c + 1, (size_t) (s->nconns - i) * sizeof(*c));
                s->nconns--;
                continue;
            }
            c->used += (size_t) r;
            conn_frames(s, c);
        }
    } while (now_ms() < end);
}

static void drop_conns(struct server *s) {
    int i;

    for (i = 0; i < s->nconns; i++)
        close(s->conns[i].fd);
    s->nconns = 0;
}

/* Next capture child pid from the FIFO, serving the connection meanwhile */
static pid_t next_child(struct server *s, int pid_rd, uint64_t ms) {
    uint64_t end = now_ms() + ms;
    pid_t pid;

    while (now_ms() < end) {
        struct pollfd pfd = { pid_rd, POLLIN, 0 };

        pump(s, 10);
        if (poll(&pfd, 1, 10) > 0 && read(pid_rd, &pid, sizeof(pid)) == (ssize_t) sizeof(pid))
            return pid;
    }

    return 0;
}

static int lock_free(const char *lock_path) {
    int fd = open(lock_path, O_RDWR | O_CLOEXEC);
    int r;

    if (fd < 0)
        return 0;
    r = flock(fd, LOCK_EX | LOCK_NB) == 0;
    close(fd);
    return r;
}

/* Waits for pid, which must be this process's child; its status, or -1 on timeout */
static int wait_status(pid_t pid, uint64_t ms, int *status) {
    uint64_t end = now_ms() + ms;

    do {
        pid_t w = waitpid(pid, status, WNOHANG);

        if (w == pid)
            return 0;
        if (w < 0 && errno != EINTR)
            return -1;
        usleep(10000);
    } while (now_ms() < end);

    return -1;
}

#if defined(__has_feature)
#if __has_feature(thread_sanitizer)
#define RETRY_TEST_TSAN 1
#endif
#endif
#if defined(__SANITIZE_THREAD__)
#define RETRY_TEST_TSAN 1
#endif

/* A monitor runs single-threaded, but under TSan the runtime's own thread can take a
 * process-directed signal and hold the handler back until that thread makes a call,
 * which it never does; there the signal goes to the monitor's main thread */
static void signal_monitor(pid_t pid, int sig) {
#ifdef RETRY_TEST_TSAN
    syscall(SYS_tgkill, pid, pid, sig);
#else
    kill(pid, sig);
#endif
}

static int alive(pid_t pid) {
    return pid > 0 && kill(pid, 0) == 0;
}

static void kill_reap(pid_t pid) {
    int status;

    if (pid > 0 && kill(pid, SIGKILL) == 0)
        waitpid(pid, &status, 0);
}

/* 1 when pid was started by running this binary again for monitor, 0 when it wasn't,
 * -1 when it can't be read */
static int started_fresh(pid_t pid, pid_t monitor) {
    char path[64], buf[4096], want[48];
    size_t used = 0, i;
    ssize_t r;
    int fd;

    snprintf(path, sizeof(path), "/proc/%ld/cmdline", (long) pid);
    snprintf(want, sizeof(want), "--retry-child=%ld", (long) monitor);

    if ((fd = open(path, O_RDONLY | O_CLOEXEC)) < 0)
        return -1;
    while (used < sizeof(buf) - 1 && (r = read(fd, buf + used, sizeof(buf) - 1 - used)) > 0)
        used += (size_t) r;
    close(fd);
    buf[used] = 0;

    for (i = 0; i < used; i += strlen(buf + i) + 1)
        if (strcmp(buf + i, want) == 0)
            return 1;

    return 0;
}

/* Whether this run can start a child fresh at all */
static int fresh_expected(enum test_case tc) {
#ifdef RETRY_TEST_TSAN
    (void) tc;
    return 0;
#else
#ifndef CF_MONITOR_REEXEC_UNPRIVILEGED
    /* A user's run has nothing to drop */
    if (geteuid() != 0)
        return 0;
#endif
    return tc != CASE_NNP && tc != CASE_THREAD && prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 0;
#endif
}

static void run_case(enum test_case tc) {
    struct server s;
    struct sockaddr_in sin;
    socklen_t slen = sizeof(sin);
    char lock_path[256], fifo_path[300];
    const char *tmp = getenv("TMPDIR");
    int pid_rd;
    int lock_fd;
    int status, cstatus;
    pid_t monitor, child, child2 = 0;
    uint64_t t0;
    int before = failures;

    fprintf(stderr, "case %s\n", case_names[tc]);

    memset(&s, 0, sizeof(s));
    s.send_open = (tc == CASE_OPENCLEAR);
    s.lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (s.lfd >= 0)
        fcntl(s.lfd, F_SETFD, FD_CLOEXEC);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (s.lfd < 0 || bind(s.lfd, (struct sockaddr *) &sin, sizeof(sin)) < 0 ||
            listen(s.lfd, 8) < 0 || getsockname(s.lfd, (struct sockaddr *) &sin, &slen) < 0) {
        CHECK(!"listener");
        return;
    }

    snprintf(lock_path, sizeof(lock_path), "%s/retry_monitor_XXXXXX", tmp != NULL ? tmp : "/tmp");
    lock_fd = mkstemp(lock_path);
    if (lock_fd < 0) {
        CHECK(!"scratch");
        return;
    }
    close(lock_fd);

    /* Read-write, so it never reads as closed between children */
    snprintf(fifo_path, sizeof(fifo_path), "%s.fifo", lock_path);
    if (mkfifo(fifo_path, 0600) < 0 ||
            (pid_rd = open(fifo_path, O_RDWR | O_NONBLOCK | O_CLOEXEC)) < 0) {
        CHECK(!"fifo");
        unlink(lock_path);
        return;
    }

    monitor = fork();
    if (monitor == 0) {
        char connect[64];
        char *argv[8];
        int argc = 0;

        close(pid_rd);
        close(s.lfd);

        setenv(ENV_HELPER, "1", 1);
        setenv(ENV_CASE, case_names[tc], 1);
        setenv(ENV_LOCK, lock_path, 1);
        setenv(ENV_FIFO, fifo_path, 1);

        if (tc == CASE_XBLOCKED) {
            sigset_t b;

            sigemptyset(&b);
            sigaddset(&b, SIGTERM);
            sigaddset(&b, SIGUSR2);
            sigprocmask(SIG_BLOCK, &b, NULL);
        }

        snprintf(connect, sizeof(connect), "127.0.0.1:%d", ntohs(sin.sin_port));

        argv[argc++] = "retry_monitor_test";
        argv[argc++] = "--connect";
        argv[argc++] = connect;
        argv[argc++] = "--source";
        argv[argc++] = "retrytest:name=test";
        argv[argc++] = "--tcp";
        argv[argc] = NULL;

        run_helper(argc, argv);
    }

    if (tc == CASE_FORKFAIL) {
        child = next_child(&s, pid_rd, 3000);
        CHECK(child == 0 && s.accepted == 0);
        CHECK(alive(monitor));
        t0 = now_ms();
        signal_monitor(monitor, SIGTERM);
        CHECK(wait_status(monitor, 2000, &status) == 0);
        CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM);
        CHECK(now_ms() - t0 < 2000);
        child = 0;
        goto out;
    }

    child = next_child(&s, pid_rd, CONNECT_MS);
    CHECK(child > 0 && child != monitor);
    if (child <= 0)
        goto out;

    /* The first child always runs on as forked */
    CHECK(started_fresh(child, monitor) == 0);

    /* Fresh children that die at once: the monitor stops after 3 in a row.  Where it
     * forks them they run, and it carries on */
    if (tc == CASE_XFAIL) {
        pump(&s, 200);
        drop_conns(&s);

        if (fresh_expected(tc)) {
            t0 = now_ms();
            status = 0;
            while (now_ms() - t0 < XFAIL_MS && waitpid(monitor, &status, WNOHANG) == 0)
                pump(&s, 20);
            CHECK(WIFEXITED(status) && WEXITSTATUS(status) == XFAIL_EXIT);
            CHECK(s.accepted == 1);
            monitor = 0;
        } else {
            child2 = next_child(&s, pid_rd, RESPAWN_MS);
            CHECK(child2 > 0 && started_fresh(child2, monitor) == 0);
            CHECK(alive(monitor));
            child = child2;
        }
        goto out;
    }

    /* The x cases and nnp work on the second child */
    if (tc >= CASE_XTERM) {
        pump(&s, 200);
        drop_conns(&s);
        child2 = next_child(&s, pid_rd, RESPAWN_MS);
        CHECK(child2 > 0 && child2 != child);
        if (child2 <= 0)
            goto out;
        CHECK(!alive(child));
        CHECK(started_fresh(child2, monitor) == fresh_expected(tc));
        fprintf(stderr, "case %s: second child %s\n", case_names[tc],
                started_fresh(child2, monitor) == 1 ? "started fresh" : "forked");
        child = child2;
    }

    if (tc == CASE_OPENCLEAR) {
        t0 = now_ms();
        while (now_ms() - t0 < CONNECT_MS && (s.nconns == 0 || !s.conns[0].opened))
            pump(&s, 20);
        CHECK(s.nconns > 0 && s.conns[0].opened);
    } else {
        pump(&s, 200);
    }

    CHECK(alive(child) && !lock_free(lock_path));

    switch (tc) {
        case CASE_TERM:
        case CASE_XTERM:
            signal_monitor(monitor, SIGTERM);
            CHECK(wait_status(monitor, CHILD_GONE_MS, &status) == 0);
            CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM);
            /* The monitor reaped the child before leaving: it never came to this
             * subreaper */
            CHECK(waitpid(child, &cstatus, WNOHANG) < 0 && errno == ECHILD);
            CHECK(!alive(child));
            CHECK(lock_free(lock_path));
            break;

        case CASE_KILL:
        case CASE_CLEARED:
        case CASE_OPENCLEAR:
        case CASE_XKILL:
        case CASE_XCLEARED:
        case CASE_NNP:
        case CASE_THREAD:
            kill(monitor, SIGKILL);
            CHECK(wait_status(monitor, CHILD_GONE_MS, &status) == 0);
            CHECK(wait_status(child, CHILD_GONE_MS, &cstatus) == 0);
            CHECK(WIFSIGNALED(cstatus) && WTERMSIG(cstatus) == SIGTERM);
            CHECK(lock_free(lock_path));
            break;

        case CASE_RESPAWN:
            drop_conns(&s);
            child2 = next_child(&s, pid_rd, RESPAWN_MS);
            CHECK(child2 > 0 && child2 != child);
            CHECK(!alive(child));
            if (child2 <= 0)
                break;
            CHECK(started_fresh(child2, monitor) == fresh_expected(tc));
            pump(&s, 200);
            CHECK(alive(child2) && !lock_free(lock_path));
            kill(monitor, SIGKILL);
            CHECK(wait_status(monitor, CHILD_GONE_MS, &status) == 0);
            CHECK(wait_status(child2, CHILD_GONE_MS, &cstatus) == 0);
            CHECK(WIFSIGNALED(cstatus) && WTERMSIG(cstatus) == SIGTERM);
            CHECK(lock_free(lock_path));
            child = child2;
            break;

        case CASE_BACKOFF:
            drop_conns(&s);
            t0 = now_ms();
            while (now_ms() - t0 < CHILD_GONE_MS && !lock_free(lock_path))
                pump(&s, 20);
            CHECK(lock_free(lock_path));
            pump(&s, 500);
            t0 = now_ms();
            signal_monitor(monitor, SIGTERM);
            CHECK(wait_status(monitor, 2000, &status) == 0);
            CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM);
            CHECK(now_ms() - t0 < 2000);
            pump(&s, 500);
            CHECK(s.accepted == 1);
            break;

        case CASE_GROW: {
            uint64_t gap;

            drop_conns(&s);
            t0 = now_ms();
            child2 = next_child(&s, pid_rd, GROW1_MAX_MS);
            gap = now_ms() - t0;
            CHECK(child2 > 0 && gap >= GROW1_MIN_MS && gap < GROW1_MAX_MS);
            fprintf(stderr, "case grow: second child after %llu ms\n", (unsigned long long) gap);
            if (child2 <= 0)
                break;
            child = child2;

            pump(&s, 200);
            drop_conns(&s);
            t0 = now_ms();
            child2 = next_child(&s, pid_rd, GROW2_MAX_MS);
            gap = now_ms() - t0;
            CHECK(child2 > 0 && gap >= GROW2_MIN_MS && gap < GROW2_MAX_MS);
            fprintf(stderr, "case grow: third child after %llu ms\n", (unsigned long long) gap);
            if (child2 > 0)
                child = child2;
            break;
        }

        case CASE_IGNORE:
            t0 = now_ms();
            signal_monitor(monitor, SIGTERM);
            CHECK(wait_status(monitor, IGNORE_MAX_MS, &status) == 0);
            CHECK(now_ms() - t0 >= IGNORE_MIN_MS);
            CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM);
            CHECK(!alive(child));
            CHECK(lock_free(lock_path));
            break;

        case CASE_NOHUP:
            signal_monitor(monitor, SIGHUP);
            pump(&s, 500);
            CHECK(alive(monitor) && alive(child) && !lock_free(lock_path));
            CHECK(waitpid(monitor, &status, WNOHANG) == 0);
            break;

        case CASE_HANDLER: {
            char mpath[300], m[16];
            int mfd, n;

            signal_monitor(monitor, SIGTERM);
            CHECK(wait_status(monitor, CHILD_GONE_MS, &status) == 0);
            CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM);
            CHECK(!alive(child));
            CHECK(lock_free(lock_path));

            snprintf(mpath, sizeof(mpath), "%s.m", lock_path);
            mfd = open(mpath, O_RDONLY | O_CLOEXEC);
            n = mfd >= 0 ? (int) read(mfd, m, sizeof(m)) : -1;
            CHECK(n == 2);
            if (mfd >= 0)
                close(mfd);
            unlink(mpath);
            break;
        }

        case CASE_SIGINT:
            signal_monitor(monitor, SIGINT);
            CHECK(wait_status(monitor, CHILD_GONE_MS, &status) == 0);
            CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGINT);
            CHECK(waitpid(child, &cstatus, WNOHANG) < 0 && errno == ECHILD);
            CHECK(!alive(child));
            CHECK(lock_free(lock_path));
            break;

        case CASE_BLOCKED:
        case CASE_XBLOCKED:
            kill(monitor, SIGKILL);
            CHECK(wait_status(monitor, CHILD_GONE_MS, &status) == 0);
            CHECK(wait_status(child, CHILD_GONE_MS, &cstatus) == 0);
            CHECK(WIFSIGNALED(cstatus) && WTERMSIG(cstatus) == SIGKILL);
            CHECK(lock_free(lock_path));
            break;

        case CASE_TWICE:
            t0 = now_ms();
            signal_monitor(monitor, SIGTERM);
            pump(&s, 300);
            CHECK(alive(monitor) && alive(child));
            signal_monitor(monitor, SIGTERM);
            CHECK(wait_status(monitor, TWICE_MAX_MS, &status) == 0);
            CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM);
            CHECK(now_ms() - t0 < IGNORE_MIN_MS);
            /* Killed, not waited for: it comes to this subreaper */
            CHECK(wait_status(child, CHILD_GONE_MS, &cstatus) == 0);
            CHECK(WIFSIGNALED(cstatus) && WTERMSIG(cstatus) == SIGKILL);
            CHECK(lock_free(lock_path));
            break;

        default:
            break;
    }

out:
    /* Whatever is left: the monitor first, so it starts nothing more */
    kill_reap(monitor);
    if (alive(child)) {
        kill(child, SIGKILL);
        wait_status(child, CHILD_GONE_MS, &cstatus);
    }
    drop_conns(&s);
    close(s.lfd);
    close(pid_rd);
    unlink(fifo_path);
    unlink(lock_path);

    fprintf(stderr, "case %s: %s\n", case_names[tc], failures == before ? "ok" : "FAILED");
}

int main(int argc, char **argv) {
    int i, ran = 0;

    /* A capture child its monitor started by running this binary again */
    if (getenv(ENV_HELPER) != NULL)
        run_helper(argc, argv);

    signal(SIGPIPE, SIG_IGN);

    if (prctl(PR_SET_CHILD_SUBREAPER, 1) < 0) {
        perror("PR_SET_CHILD_SUBREAPER");
        return 1;
    }

    for (i = 0; i < CASE_MAX; i++) {
        if (argc > 1 && strcmp(argv[1], case_names[i]) != 0)
            continue;

        /* Root isn't held to RLIMIT_NPROC, so its forks don't fail */
        if (i == CASE_FORKFAIL && geteuid() == 0) {
            fprintf(stderr, "case forkfail: skipped as root\n");
            ran++;
            continue;
        }

        run_case((enum test_case) i);
        ran++;
    }

    if (ran == 0) {
        fprintf(stderr, "unknown case %s\n", argv[1]);
        return 1;
    }

    if (failures) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }

    fprintf(stderr, "all passed\n");
    return 0;
}

#else

int main(void) {
    fprintf(stderr, "retry monitor test needs Linux (child subreaper); not run\n");
    return 0;
}

#endif
