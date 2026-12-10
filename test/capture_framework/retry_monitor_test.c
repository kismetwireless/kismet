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
 * left behind by its monitor comes to it.  Each capture child writes its pid to a pipe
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
 */

#define _GNU_SOURCE 1

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/socket.h>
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
    CASE_TWICE, CASE_MAX
};

static const char *case_names[CASE_MAX] = {
    "term", "kill", "cleared", "openclear", "respawn", "backoff", "ignore", "nohup",
    "handler", "sigint", "blocked", "forkfail", "twice"
};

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

static void test_capture_cb(kis_capture_handler_t *caph) {
    while (!caph->spindown && !caph->shutdown)
        usleep(50000);
}

static void run_helper(int port, int pid_fd, const char *lock_path) {
    kis_capture_handler_t *caph;
    char connect[64];
    char *argv[8];
    int argc = 0;
    int lock_fd;
    pid_t self;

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

    snprintf(connect, sizeof(connect), "127.0.0.1:%d", port);

    argv[argc++] = "retry_monitor_test";
    argv[argc++] = "--connect";
    argv[argc++] = connect;
    argv[argc++] = "--source";
    argv[argc++] = "retrytest:name=test";
    argv[argc++] = "--tcp";
    argv[argc] = NULL;

    caph = cf_handler_init("retrytest");
    if (caph == NULL)
        _exit(100);

    cf_handler_set_probe_cb(caph, test_probe_cb);
    cf_handler_set_open_cb(caph, test_open_cb);
    cf_handler_set_capture_cb(caph, test_capture_cb);

    if (cf_handler_parse_opts(caph, argc, argv) != 2)
        _exit(101);

    cf_handler_remote_capture(caph);

    /* The capture child from here */
    lock_fd = open(lock_path, O_RDWR | O_CLOEXEC);
    if (lock_fd < 0 || flock(lock_fd, LOCK_EX) < 0)
        _exit(102);

    if (helper_case == CASE_IGNORE || helper_case == CASE_TWICE)
        signal(SIGTERM, SIG_IGN);

    /* What the kernel does to the death signal when main drops root */
    if (helper_case == CASE_CLEARED)
        prctl(PR_SET_PDEATHSIG, 0);

    self = getpid();
    if (write(pid_fd, &self, sizeof(self)) != (ssize_t) sizeof(self))
        _exit(103);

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

/* Next capture child pid from the pipe, serving the connection meanwhile */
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

static void run_case(enum test_case tc) {
    struct server s;
    struct sockaddr_in sin;
    socklen_t slen = sizeof(sin);
    char lock_path[256];
    const char *tmp = getenv("TMPDIR");
    int pipefd[2];
    int lock_fd;
    int status, cstatus;
    pid_t monitor, child, child2;
    uint64_t t0;
    int before = failures;

    fprintf(stderr, "case %s\n", case_names[tc]);

    memset(&s, 0, sizeof(s));
    s.send_open = (tc == CASE_OPENCLEAR);
    s.lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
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
    if (lock_fd < 0 || pipe2(pipefd, O_CLOEXEC) < 0) {
        CHECK(!"scratch");
        return;
    }
    close(lock_fd);

    helper_case = tc;
    monitor = fork();
    if (monitor == 0) {
        close(pipefd[0]);
        close(s.lfd);
        /* Not cloexec in the helper; nothing execs */
        run_helper(ntohs(sin.sin_port), pipefd[1], lock_path);
    }
    close(pipefd[1]);

    if (tc == CASE_FORKFAIL) {
        child = next_child(&s, pipefd[0], 3000);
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

    child = next_child(&s, pipefd[0], CONNECT_MS);
    CHECK(child > 0 && child != monitor);
    if (child <= 0)
        goto out;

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
            kill(monitor, SIGKILL);
            CHECK(wait_status(monitor, CHILD_GONE_MS, &status) == 0);
            CHECK(wait_status(child, CHILD_GONE_MS, &cstatus) == 0);
            CHECK(WIFSIGNALED(cstatus) && WTERMSIG(cstatus) == SIGTERM);
            CHECK(lock_free(lock_path));
            break;

        case CASE_RESPAWN:
            drop_conns(&s);
            child2 = next_child(&s, pipefd[0], RESPAWN_MS);
            CHECK(child2 > 0 && child2 != child);
            CHECK(!alive(child));
            if (child2 <= 0)
                break;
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
    close(pipefd[0]);
    unlink(lock_path);

    fprintf(stderr, "case %s: %s\n", case_names[tc], failures == before ? "ok" : "FAILED");
}

int main(int argc, char **argv) {
    int i, ran = 0;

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
