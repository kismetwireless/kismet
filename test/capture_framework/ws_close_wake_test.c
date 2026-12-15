/* A websocket remote helper that spins down sends a close frame and closes the
 * connection at once, whichever thread spins it down and whether or not messages are
 * still queued (T-369, fixed by e8617d2a3).  Before that, a helper with nothing left
 * to send never woke its service loop: no close frame, and the connection stayed up
 * until the server dropped it.  lws 4.3 sends the close frame in a later service pass,
 * after the loop has seen shutdown; without the framework's close drain it was never
 * sent and the server saw a TCP drop.
 *
 *   tools/unit.sh <tree> test/capture_framework/ws_close_wake_test.c --set framework \
 *       --cflags -DHAVE_LIBWEBSOCKETS --libs "-llzma -lwebsockets -lcrypto -ldl"
 *
 * The test is the server: it listens on loopback, forks a helper built on the
 * framework, answers the websocket handshake and opens a source.  It never echoes the
 * close frame and never closes the socket itself, so a helper that waits on the peer
 * shows up as a late close frame or EOF.  Every spindown case needs a normal close frame
 * and EOF within CLOSE_MAX_MS of the spindown, a clean helper exit and no FATAL line.
 * The shutdown cases end the loop with no close under way, so the close drain runs to its
 * deadline: it must be bounded, answer nothing the server sends during it, and stop at
 * the first failed service call.  A shutdown while the server holds back its 101 must
 * not drain at all: no source announced, no added delay.
 *
 * The deadline cases (T-363) check the loop wakes by itself while the link is quiet, as
 * the TCP loop's select timeout does.  A server that stops sending PINGs ends the helper
 * 15 s after its last one, as over TCP: the FATAL ping line, no close frame, no drain and
 * no service call after it.  A server that keeps pinging past 15 s keeps it up, every PING
 * answered.  A capture thread that ignores a graceful close is spun down at its grace,
 * and the close frame follows everything it queued.  Before T-363 lws_service waited for
 * a socket event, so none of these woke the loop.
 *
 * The loop's exit wakes the ipc thread, which services child programs in its own select,
 * so the join is prompt; before it the exit waited out that thread's 500 ms select timeout.
 *
 * A server that resets the connection while the helper drains its queue after a spindown
 * (T-372) ends the helper at once, through the failed write or lws's own close.
 *
 * On macOS (T-398) libwebsockets' send() calls never reach the wrapper below, so the close
 * frame count is not checked there and the handshake case, which the wrapper triggers, is
 * skipped.
 *
 *   ws_close_wake_test [case...]   runs only the numbered cases
 *
 * Built without libwebsockets, the test prints SKIP and passes.
 *
 * The test also defines lws_service, send and select, reaching the library's through
 * dlsym(RTLD_NEXT).  The lws_service wrapper can hold the service thread between calls,
 * so the queued case knows messages are waiting when it spins down, and times the drain;
 * the send wrapper counts close frames sent inside and outside a service call; the select
 * wrapper tells the ipc wake case when the ipc thread has started a fresh select.
 */

#define _GNU_SOURCE 1

#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef __linux__
#include <sys/prctl.h>
#endif

#include <openssl/evp.h>

#include "capture_framework.h"
#include "mpack/mpack.h"

#ifndef HAVE_LIBWEBSOCKETS
int main(void) {
    fprintf(stderr, "ws_close_wake_test: SKIP, built without libwebsockets\n");
    return 0;
}
#else

static int failures = 0;

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

#define CASE_DEADLINE_MS    8000
#define CHILD_WAIT_MS       10000
#define REAP_WAIT_MS        5000
#define CAPTURE_MAX_MS      6000
#define GATE_MAX_MS         3000
/* Measured at under 15 ms on lws 4.0 and 4.3; the old tree never closed */
#define CLOSE_MAX_MS        1000

/* The socket closes at the helper's _exit, where TSan sleeps atexit_sleep_ms (1000 ms
 * by default) while other threads are alive */
#if defined(__SANITIZE_THREAD__)
#define TSAN_EXIT_MS        1000
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer)
#define TSAN_EXIT_MS        1000
#endif
#endif
#ifndef TSAN_EXIT_MS
#define TSAN_EXIT_MS        0
#endif
/* Slack for timing bounds that TSan's slowdown reaches */
#if TSAN_EXIT_MS > 0
#define TSAN_SLOW_MS        300
#else
#define TSAN_SLOW_MS        0
#endif
#define EOF_MAX_MS          (CLOSE_MAX_MS + TSAN_EXIT_MS)
/* Idle time after the open before the spindown */
#define IDLE_MS             400
#define BURST_COUNT         16
#define PEEK_MAX            512

#define EXIT_OK             40
#define EXIT_NO_REAL        98

/* Spindown on the service thread: CLOSEREQ with no close grace */
#define CASE_CLOSEREQ_NOGRACE   0
/* CLOSEREQ with close grace; the capture thread leaves and its tail spins down */
#define CASE_CLOSEREQ_THREAD    1
/* The capture thread ends with nothing queued */
#define CASE_THREAD_ENDS_IDLE   2
/* The capture thread ends right after queueing a message */
#define CASE_THREAD_ENDS_BUSY   3
/* A third thread spins down while messages are queued and the service thread is held */
#define CASE_QUEUED_OTHER       4
/* The service thread sees shutdown with no spindown, so no close is under way */
#define CASE_SHUTDOWN_NO_CLOSE  5
/* As 5; the server sends a ping and an OPENREQ once the drain starts */
#define CASE_DRAIN_RX           6
/* As 5; the first service call of the drain fails */
#define CASE_DRAIN_FAIL         7
/* Shutdown once the handshake request is out, while the server holds back its 101 */
#define CASE_HANDSHAKE          8
/* The server opens the source and never sends a PING */
#define CASE_PING_SILENT        9
/* The server pings every 2 s for 18 s, then sends CLOSEREQ with no grace */
#define CASE_PING_LIVE          10
/* Close grace 1 s; the capture thread ignores the CLOSEREQ */
#define CASE_CLOSE_STUCK        11
/* As 11; the capture thread queues messages while the service thread is held past the
 * deadline, so the loop spins down with them queued */
#define CASE_CLOSE_STUCK_QUEUED 12
/* The capture thread spins down just after the ipc thread starts a fresh 500 ms select,
 * so the loop's exit has to wake it; a stray byte already in the wake pipe must not
 * upset that */
#define CASE_IPC_WAKE           13
/* Messages queued and spun down with the service thread held; the server resets the
 * connection before it is let go, so the drain writes to a reset socket (T-372) */
#define CASE_DRAIN_RESET        14
#define CASE_COUNT              15

/* lws's own send() calls reach the wrapper below only where the library's references bind
 * to the first definition in the process.  macOS's two-level namespace binds them to
 * libSystem, so there the close frame count and the handshake trigger can't be seen (T-398) */
#if defined(__APPLE__)
#define SEND_WRAP_SEES_LWS      0
#else
#define SEND_WRAP_SEES_LWS      1
#endif

/* The deadline cases.  The framework's CF_PING_TIMEOUT_MS, written out so the test also
 * builds against a framework without it */
#define PING_TIMEOUT_MS         15000
#define PING_SILENT_DEADLINE_MS 22000
/* The helper's ping clock starts before its connect, so a little under 15 s after the
 * upgrade request */
#define PING_EOF_MIN_MS         (PING_TIMEOUT_MS - 100)
#define PING_EOF_MAX_MS         (PING_TIMEOUT_MS + 1000 + TSAN_EXIT_MS)
#define PING_LIVE_INTERVAL_MS   2000
#define PING_LIVE_MS            18000
#define PING_LIVE_DEADLINE_MS   24000
#define PING_SEQ_BASE           500
#define STUCK_GRACE_MS          1000
/* Idle before the CLOSEREQ, long enough for at least two 500 ms ticks */
#define STUCK_IDLE_MS           1500
#define STUCK_CLOSE_MIN_MS      (STUCK_GRACE_MS - 50)
#define STUCK_CLOSE_MAX_MS      (STUCK_GRACE_MS + 300 + TSAN_SLOW_MS)
/* CASE_CLOSE_STUCK_QUEUED holds the service thread from this long before the deadline to
 * this long after it */
#define STUCK_QUEUE_LEAD_MS     200
#define STUCK_HOLD_PAST_MS      100
#define LONG_CAPTURE_MAX_MS     30000
/* The link is quiet from this long after the capture thread starts */
#define QUIET_START_MS          100
#define PING_MIN_QUIET_CALLS    10
/* lws 4.0's own once-a-second timer can add a burst of quick passes, and host load makes
 * lws timers fire late and adds more (up to ~3000 seen 16 tests at once); a loop polling
 * every ms near each deadline made over 8000 */
#define PING_MAX_QUIET_CALLS    5000
#define STUCK_MIN_QUIET_CALLS   2

/* The framework's CF_WS_CLOSE_DRAIN_MS is 250; slack for sanitizer builds */
#define DRAIN_MIN_MS        200
#define DRAIN_MAX_MS        400
/* Under the drain, so a drain would finish the handshake and announce the source */
#define HANDSHAKE_DELAY_MS  150
/* From the last service call to cf_handler_loop's return, which joins the ipc thread.
 * Measured at 1 ms; before the wake the join waited out the ipc thread's 500 ms select
 * (500 ms measured). */
#define IPC_WAKE_MAX_MS     (100 + TSAN_SLOW_MS)
/* The ipc thread lives about 1.5 s in CASE_IPC_WAKE */
#define IPC_MAX_SELECTS     20
/* The exit joins the ipc thread too; the no-drain check is that no service call follows
 * the shutdown */
#define HANDSHAKE_EOF_MS    (IPC_WAKE_MAX_MS + 50 + TSAN_EXIT_MS)

#define HELPER_LOG_MAX      16384

#define ENV_HELPER          "WCW_HELPER"
#define ENV_CASE            "WCW_CASE"

/* Helper side */

static int helper_case = -1;
static int is_helper = 0;

/* Service thread only, but read by the send wrapper wherever lws calls it */
static unsigned int svc_calls = 0;
static int in_svc = 0;
static unsigned int close_in_svc = 0;
static unsigned int close_out_svc = 0;

/* CASE_SHUTDOWN_NO_CLOSE: 1 asks the wrapper to set shutdown after its next call, 2 once
 * it has; later calls are the drain.  The drain times are service thread only. */
static kis_capture_handler_t *helper_caph = NULL;
static int force_shutdown = 0;
static uint64_t drain_start_ms = 0;
static uint64_t drain_last_ms = 0;
static unsigned int drain_calls = 0;
/* CASE_DRAIN_RX: a byte here tells the server the drain has started.  CASE_DRAIN_RESET: it
 * asks the server to reset the connection, which answers on reset_ack_fd once it has. */
static int drain_signal_fd = -1;
static int reset_ack_fd = -1;

/* The deadline cases: service calls started on a quiet link (from quiet_from_ms, before
 * any close or timeout) and after the ping timeout, and the queue when the loop first
 * runs spun down.  Counted by the service thread. */
static uint64_t quiet_from_ms = 0;
static unsigned int quiet_calls = 0;
static unsigned int calls_after_timeout = 0;
static int queued_at_spindown = -1;

/* Holds the service thread at the start of its next lws_service call */
static pthread_mutex_t gate_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t gate_cond = PTHREAD_COND_INITIALIZER;
static int gate_closed = 0;
static int gate_parked = 0;
/* CASE_IPC_WAKE: the ipc thread's 500 ms selects started, under gate_lock, and when the
 * last service call returned */
static unsigned int ipc_selects = 0;
static uint64_t last_svc_ret_ms = 0;

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t) ts.tv_sec * 1000 + (uint64_t) ts.tv_nsec / 1000000;
}

/* A short realtime deadline for pthread_cond_timedwait; callers bound the total wait
 * on the monotonic clock */
static void gate_tick(struct timespec *ts) {
    clock_gettime(CLOCK_REALTIME, ts);
    ts->tv_nsec += 50 * 1000000L;
    if (ts->tv_nsec >= 1000000000L) {
        ts->tv_sec++;
        ts->tv_nsec -= 1000000000L;
    }
}

static void gate_pass(void) {
    uint64_t start = now_ms();
    struct timespec ts;

    pthread_mutex_lock(&gate_lock);
    if (gate_closed) {
        gate_parked = 1;
        pthread_cond_broadcast(&gate_cond);
        while (gate_closed && now_ms() - start < GATE_MAX_MS) {
            gate_tick(&ts);
            pthread_cond_timedwait(&gate_cond, &gate_lock, &ts);
        }
        gate_parked = 0;
    }
    pthread_mutex_unlock(&gate_lock);
}

static void gate_set(int closed) {
    pthread_mutex_lock(&gate_lock);
    gate_closed = closed;
    pthread_cond_broadcast(&gate_cond);
    pthread_mutex_unlock(&gate_lock);
}

static int gate_wait_parked(void) {
    uint64_t start = now_ms();
    struct timespec ts;
    int parked;

    pthread_mutex_lock(&gate_lock);
    while (!gate_parked && now_ms() - start < GATE_MAX_MS) {
        gate_tick(&ts);
        pthread_cond_timedwait(&gate_cond, &gate_lock, &ts);
    }
    parked = gate_parked;
    pthread_mutex_unlock(&gate_lock);

    return parked;
}

/* Service thread, at the start of each service call.  In CASE_PING_SILENT only the ping
 * timeout sets shutdown, until the server's own close at the case deadline. */
static void note_service_call(kis_capture_handler_t *caph) {
    uint64_t from = __atomic_load_n(&quiet_from_ms, __ATOMIC_ACQUIRE);
    int spun = atomic_load(&caph->spindown);
    int shut = atomic_load(&caph->shutdown);

    if (shut)
        calls_after_timeout++;

    if (from != 0 && now_ms() >= from && !spun && !shut &&
            !__atomic_load_n(&caph->close_requested, __ATOMIC_ACQUIRE))
        quiet_calls++;

    if (spun && queued_at_spindown < 0) {
        pthread_mutex_lock(&caph->out_ringbuf_lock);
        queued_at_spindown = caph->lwsring != NULL ?
            (int) lws_ring_get_count_waiting_elements(caph->lwsring, &caph->lwstail) : 0;
        pthread_mutex_unlock(&caph->out_ringbuf_lock);
    }
}

typedef int (*lws_service_fn)(struct lws_context *, int);

int lws_service(struct lws_context *context, int timeout_ms) {
    static lws_service_fn real = NULL;
    int r;

    if (real == NULL) {
        real = (lws_service_fn) dlsym(RTLD_NEXT, "lws_service");
        if (real == NULL) {
            fprintf(stderr, "wcw: no lws_service after this program: %s\n", dlerror());
            _exit(EXIT_NO_REAL);
        }
    }

    gate_pass();

    if (helper_caph != NULL)
        note_service_call(helper_caph);

    if (__atomic_load_n(&force_shutdown, __ATOMIC_ACQUIRE) == 2) {
        drain_calls++;
        drain_last_ms = now_ms();
        if (helper_case == CASE_DRAIN_FAIL)
            return -1;
    }

    __atomic_add_fetch(&svc_calls, 1, __ATOMIC_RELAXED);
    __atomic_store_n(&in_svc, 1, __ATOMIC_RELAXED);
    r = real(context, timeout_ms);
    __atomic_store_n(&in_svc, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&last_svc_ret_ms, now_ms(), __ATOMIC_RELAXED);

    /* Shutdown without spindown, as cf_handler_shutdown takes the locks */
    if (__atomic_load_n(&force_shutdown, __ATOMIC_ACQUIRE) == 1 && helper_caph != NULL) {
        pthread_mutex_lock(&helper_caph->handler_lock);
        pthread_mutex_lock(&helper_caph->out_ringbuf_lock);
        helper_caph->shutdown = 1;
        pthread_mutex_unlock(&helper_caph->out_ringbuf_lock);
        pthread_mutex_unlock(&helper_caph->handler_lock);
        drain_start_ms = now_ms();
        __atomic_store_n(&force_shutdown, 2, __ATOMIC_RELEASE);
        if (drain_signal_fd >= 0 && write(drain_signal_fd, "d", 1) != 1)
            fprintf(stderr, "wcw precondition: no drain signal: %s\n", strerror(errno));
    }

    return r;
}

typedef ssize_t (*send_fn)(int, const void *, size_t, int);

ssize_t send(int fd, const void *buf, size_t len, int flags) {
    static send_fn real_send = NULL;

    if (real_send == NULL) {
        real_send = (send_fn) dlsym(RTLD_NEXT, "send");
        if (real_send == NULL) {
            errno = ENOSYS;
            return -1;
        }
    }

    /* The handshake request is going out; shut down after this service call */
    if (is_helper && helper_case == CASE_HANDSHAKE && len >= 4 && memcmp(buf, "GET ", 4) == 0) {
        int idle = 0;

        __atomic_compare_exchange_n(&force_shutdown, &idle, 1, 0, __ATOMIC_ACQ_REL,
                __ATOMIC_ACQUIRE);
    }

    /* A client close frame: FIN and opcode 8 */
    if (is_helper && len >= 1 && ((const uint8_t *) buf)[0] == 0x88) {
        if (__atomic_load_n(&in_svc, __ATOMIC_RELAXED))
            __atomic_add_fetch(&close_in_svc, 1, __ATOMIC_RELAXED);
        else
            __atomic_add_fetch(&close_out_svc, 1, __ATOMIC_RELAXED);
    }

    return real_send(fd, buf, len, flags);
}

typedef int (*select_fn)(int, fd_set *, fd_set *, fd_set *, struct timeval *);

int select(int nfds, fd_set *rset, fd_set *wset, fd_set *eset, struct timeval *tv) {
    static select_fn real_select = NULL;
    select_fn fn = __atomic_load_n(&real_select, __ATOMIC_ACQUIRE);

    if (fn == NULL) {
        fn = (select_fn) dlsym(RTLD_NEXT, "select");
        if (fn == NULL) {
            errno = ENOSYS;
            return -1;
        }
        __atomic_store_n(&real_select, fn, __ATOMIC_RELEASE);
    }

    /* While the websocket loop runs only the ipc thread selects, every 500 ms */
    if (is_helper && helper_case == CASE_IPC_WAKE && rset != NULL && tv != NULL &&
            tv->tv_sec == 0 && tv->tv_usec == 500000) {
        pthread_mutex_lock(&gate_lock);
        ipc_selects++;
        pthread_cond_broadcast(&gate_cond);
        pthread_mutex_unlock(&gate_lock);
    }

    return fn(nfds, rset, wset, eset, tv);
}

static unsigned int ipc_select_count(void) {
    unsigned int n;

    pthread_mutex_lock(&gate_lock);
    n = ipc_selects;
    pthread_mutex_unlock(&gate_lock);

    return n;
}

/* 1 once the ipc thread has started at least n selects */
static int wait_ipc_selects(unsigned int n) {
    uint64_t start = now_ms();
    struct timespec ts;
    int seen;

    pthread_mutex_lock(&gate_lock);
    while (ipc_selects < n && now_ms() - start < GATE_MAX_MS) {
        gate_tick(&ts);
        pthread_cond_timedwait(&gate_cond, &gate_lock, &ts);
    }
    seen = ipc_selects >= n;
    pthread_mutex_unlock(&gate_lock);

    return seen;
}

static int test_probe_cb(kis_capture_handler_t *caph, uint32_t seqno, char *definition,
        char *msg, char **uuid, cf_params_interface_t **ret_interface,
        cf_params_spectrum_t **ret_spectrum) {
    *uuid = strdup("5FE308BD-0000-0000-0000-020000000003");
    return 1;
}

static int test_open_cb(kis_capture_handler_t *caph, uint32_t seqno, char *definition,
        char *msg, uint32_t *dlt, char **uuid, cf_params_interface_t **ret_interface,
        cf_params_spectrum_t **ret_spectrum) {
    *dlt = 0;
    *uuid = strdup("5FE308BD-0000-0000-0000-020000000003");
    snprintf(msg, STATUS_MAX, "test open ok");
    return 1;
}

/* The spindown time goes to the helper log; both clocks are the host's monotonic one */
static void log_trigger(void) {
    fprintf(stderr, "wcw trigger at %llu\n", (unsigned long long) now_ms());
}

static void *spindown_thread(void *arg) {
    kis_capture_handler_t *caph = (kis_capture_handler_t *) arg;
    size_t queued = 0;

    pthread_mutex_lock(&caph->out_ringbuf_lock);
    if (caph->lwsring != NULL)
        queued = lws_ring_get_count_waiting_elements(caph->lwsring, &caph->lwstail);
    pthread_mutex_unlock(&caph->out_ringbuf_lock);

    fprintf(stderr, "wcw queued %zu at spindown\n", queued);
    log_trigger();
    cf_handler_spindown(caph);

    return NULL;
}

static void capture_queued_other(kis_capture_handler_t *caph) {
    char msg[64];
    pthread_t t;
    unsigned int i;

    usleep(IDLE_MS * 1000);

    /* Wake the loop so it reaches the gate; this message may or may not go out first */
    gate_set(1);
    cf_send_message(caph, "wcw wake", MSGFLAG_INFO);
    if (!gate_wait_parked())
        fprintf(stderr, "wcw precondition: the service thread never parked\n");

    for (i = 0; i < BURST_COUNT; i++) {
        snprintf(msg, sizeof(msg), "wcw burst %u", i);
        cf_send_message(caph, msg, MSGFLAG_INFO);
    }

    if (pthread_create(&t, NULL, spindown_thread, caph) != 0) {
        fprintf(stderr, "wcw precondition: no spindown thread\n");
        gate_set(0);
        return;
    }
    pthread_join(t, NULL);

    gate_set(0);
}

static void mark_quiet(void) {
    __atomic_store_n(&quiet_from_ms, now_ms() + QUIET_START_MS, __ATOMIC_RELEASE);
}

/* Ignore the close; queue messages just before its deadline and hold the service thread
 * until just after it, so the loop's own spindown finds them queued */
static void capture_stuck_queued(kis_capture_handler_t *caph) {
    uint64_t start = now_ms(), seen;
    char msg[64];
    unsigned int i;

    while (!cf_handler_close_requested(caph) && now_ms() - start < LONG_CAPTURE_MAX_MS)
        usleep(1000);
    seen = now_ms();

    usleep((STUCK_GRACE_MS - STUCK_QUEUE_LEAD_MS) * 1000);

    gate_set(1);
    cf_send_message(caph, "wcw wake", MSGFLAG_INFO);
    if (!gate_wait_parked())
        fprintf(stderr, "wcw precondition: the service thread never parked\n");

    for (i = 0; i < BURST_COUNT; i++) {
        snprintf(msg, sizeof(msg), "wcw burst %u", i);
        cf_send_message(caph, msg, MSGFLAG_INFO);
    }

    while (now_ms() - seen < STUCK_GRACE_MS + STUCK_HOLD_PAST_MS)
        usleep(5000);
    gate_set(0);

    while (!caph->shutdown && now_ms() - start < LONG_CAPTURE_MAX_MS)
        usleep(10000);
}

/* Queue messages and spin down with the service thread held, have the server reset the
 * connection, then let the service thread drain into the reset socket */
static void capture_drain_reset(kis_capture_handler_t *caph) {
    struct pollfd pfd = { reset_ack_fd, POLLIN, 0 };
    char msg[64], ack;
    unsigned int i;

    usleep(IDLE_MS * 1000);

    gate_set(1);
    cf_send_message(caph, "wcw wake", MSGFLAG_INFO);
    if (!gate_wait_parked())
        fprintf(stderr, "wcw precondition: the service thread never parked\n");

    for (i = 0; i < BURST_COUNT; i++) {
        snprintf(msg, sizeof(msg), "wcw burst %u", i);
        cf_send_message(caph, msg, MSGFLAG_INFO);
    }

    cf_handler_spindown(caph);

    if (drain_signal_fd < 0 || write(drain_signal_fd, "r", 1) != 1 ||
            poll(&pfd, 1, GATE_MAX_MS) != 1 || read(reset_ack_fd, &ack, 1) != 1)
        fprintf(stderr, "wcw precondition: the server never reset the connection\n");

    gate_set(0);
}

/* Spin down just after the ipc thread starts a fresh select.  No child program: shutdown
 * kills children, and their EOF would end the select before the join */
static void capture_ipc_wake(kis_capture_handler_t *caph) {
    usleep(IDLE_MS * 1000);

    if (!wait_ipc_selects(ipc_select_count() + 1))
        fprintf(stderr, "wcw precondition: the ipc thread never selected\n");

    log_trigger();
    cf_handler_spindown(caph);
}

static void test_capture_cb(kis_capture_handler_t *caph) {
    uint64_t start = now_ms();

    switch (helper_case) {
        case CASE_CLOSEREQ_THREAD:
            /* The rtl433 pattern: leave on the close request, then the tail spins down */
            while (!cf_handler_close_requested(caph) && now_ms() - start < CAPTURE_MAX_MS)
                usleep(10000);
            return;
        case CASE_THREAD_ENDS_IDLE:
            usleep(IDLE_MS * 1000);
            log_trigger();
            return;
        case CASE_THREAD_ENDS_BUSY:
            usleep(IDLE_MS * 1000);
            cf_send_message(caph, "last words", MSGFLAG_INFO);
            log_trigger();
            return;
        case CASE_QUEUED_OTHER:
            capture_queued_other(caph);
            break;
        case CASE_SHUTDOWN_NO_CLOSE:
        case CASE_DRAIN_RX:
        case CASE_DRAIN_FAIL:
            usleep(IDLE_MS * 1000);
            log_trigger();
            __atomic_store_n(&force_shutdown, 1, __ATOMIC_RELEASE);
            lws_cancel_service(caph->lwscontext);
            /* Leaving would spin down and start a close during the drain; wait for the
             * cancel from cf_handler_shutdown instead */
            while (now_ms() - start < CAPTURE_MAX_MS)
                usleep(10000);
            return;
        case CASE_PING_SILENT:
        case CASE_PING_LIVE:
        case CASE_CLOSE_STUCK:
            /* Ignores any close request; only the loop's deadlines or the server end it */
            mark_quiet();
            while (!caph->shutdown && now_ms() - start < LONG_CAPTURE_MAX_MS)
                usleep(10000);
            return;
        case CASE_CLOSE_STUCK_QUEUED:
            capture_stuck_queued(caph);
            return;
        case CASE_IPC_WAKE:
            capture_ipc_wake(caph);
            return;
        case CASE_DRAIN_RESET:
            capture_drain_reset(caph);
            break;
        default:
            /* CASE_CLOSEREQ_NOGRACE: the service thread spins the helper down itself */
            break;
    }

    /* Stay up, so only the spindown under test can close the connection */
    while (!caph->shutdown && now_ms() - start < CAPTURE_MAX_MS)
        usleep(10000);
}

static void run_helper_main(int argc, char **argv) {
    kis_capture_handler_t *caph;
    int rv;

    is_helper = 1;
    helper_case = atoi(getenv(ENV_CASE));

    caph = cf_handler_init("wsclosewaketest");
    if (caph == NULL)
        _exit(100);

    cf_handler_set_probe_cb(caph, test_probe_cb);
    cf_handler_set_open_cb(caph, test_open_cb);
    cf_handler_set_capture_cb(caph, test_capture_cb);

    if (cf_handler_parse_opts(caph, argc, argv) != 2)
        _exit(101);

    cf_handler_remote_capture(caph);

    if (helper_case == CASE_CLOSEREQ_THREAD)
        cf_handler_set_close_grace(caph, 3000);
    else if (helper_case == CASE_CLOSE_STUCK || helper_case == CASE_CLOSE_STUCK_QUEUED)
        cf_handler_set_close_grace(caph, STUCK_GRACE_MS);

    helper_caph = caph;

    /* As an earlier retry capture sharing the pipe may leave: one spurious ipc pass */
    if (helper_case == CASE_IPC_WAKE && caph->out_ringbuf_wake[1] >= 0 &&
            write(caph->out_ringbuf_wake[1], "s", 1) != 1)
        fprintf(stderr, "wcw precondition: no stray wake byte: %s\n", strerror(errno));

    rv = cf_handler_loop(caph);
    fprintf(stderr, "wcw loop rv %d\n", rv);

    if (helper_case == CASE_IPC_WAKE) {
        fprintf(stderr, "wcw ipc join ms %llu\n",
                (unsigned long long) (now_ms() - __atomic_load_n(&last_svc_ret_ms, __ATOMIC_RELAXED)));
        fprintf(stderr, "wcw ipc selects %u\n", ipc_select_count());
    }

    if (__atomic_load_n(&force_shutdown, __ATOMIC_ACQUIRE) == 2)
        fprintf(stderr, "wcw drain calls %u span %llu ms\n", drain_calls,
                drain_calls > 0 ? (unsigned long long) (drain_last_ms - drain_start_ms) : 0ULL);

    cf_handler_shutdown(caph);

    fprintf(stderr, "wcw close frames in service %u outside %u, service calls %u\n",
            __atomic_load_n(&close_in_svc, __ATOMIC_RELAXED),
            __atomic_load_n(&close_out_svc, __ATOMIC_RELAXED),
            __atomic_load_n(&svc_calls, __ATOMIC_RELAXED));
    fprintf(stderr, "wcw quiet calls %u, after shutdown %u, queued at spindown %d\n",
            quiet_calls, calls_after_timeout, queued_at_spindown);

    /* The framework leaves the websocket context to process exit */
    _exit(EXIT_OK);
}

static void run_helper(int port, int c) {
    char connect[64], cs[16];
    char *argv[12];
    int argc = 0;

    snprintf(cs, sizeof(cs), "%d", c);
    setenv(ENV_HELPER, "1", 1);
    setenv(ENV_CASE, cs, 1);

    snprintf(connect, sizeof(connect), "127.0.0.1:%d", port);

    argv[argc++] = "ws_close_wake_test";
    argv[argc++] = "--connect";
    argv[argc++] = connect;
    argv[argc++] = "--source";
    argv[argc++] = "fail:name=test";
    argv[argc++] = "--disable-retry";
    argv[argc++] = "--user";
    argv[argc++] = "test";
    argv[argc++] = "--password";
    argv[argc++] = "test";
    argv[argc] = NULL;

    run_helper_main(argc, argv);
}

/* Server side */

struct case_result {
    int opened;
    int sent_closereq;
    int close_frame;
    int close_code;
    int eof;
    unsigned int bursts;
    unsigned int bursts_after_close;
    uint64_t t_opened;
    uint64_t t_closereq;
    uint64_t t_close_frame;
    uint64_t t_eof;
    int code;
    /* CASE_HANDSHAKE: when the upgrade request arrived */
    int got_request;
    uint64_t t_request;
    int newsource;
    /* CASE_DRAIN_RX: what the helper sent after the ping and OPENREQ */
    int poked;
    unsigned int pongs;
    unsigned int frames_after_poke;
    /* CASE_PING_LIVE: Kismet PINGs sent, and their PONGs by seqno */
    unsigned int pings_sent;
    uint64_t t_last_ping;
    uint32_t pong_seen;
    unsigned int pong_bad;
    /* CASE_DRAIN_RESET: when this side reset the connection, and when the helper had
     * exited */
    int reset;
    uint64_t t_reset;
    uint64_t t_exit;
};

/* CASE_DRAIN_RESET: the server's end of the helper's reset_ack_fd */
static int reset_ack_wfd = -1;

/* An RST instead of a FIN, as a server whose host dropped the connection */
static void reset_connection(int fd, struct case_result *res) {
    struct linger lg = { 1, 0 };

    if (setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg)) < 0)
        fprintf(stderr, "wcw: no SO_LINGER: %s\n", strerror(errno));
    close(fd);
    res->reset = 1;
    res->t_reset = now_ms();

    if (reset_ack_wfd >= 0 && write(reset_ack_wfd, "a", 1) != 1)
        fprintf(stderr, "wcw: no reset ack: %s\n", strerror(errno));
}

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

static size_t base64(const uint8_t *in, size_t len, char *out) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i, o = 0;

    for (i = 0; i + 2 < len; i += 3) {
        out[o++] = tbl[in[i] >> 2];
        out[o++] = tbl[((in[i] & 3) << 4) | (in[i + 1] >> 4)];
        out[o++] = tbl[((in[i + 1] & 15) << 2) | (in[i + 2] >> 6)];
        out[o++] = tbl[in[i + 2] & 63];
    }

    if (len - i == 1) {
        out[o++] = tbl[in[i] >> 2];
        out[o++] = tbl[(in[i] & 3) << 4];
        out[o++] = '=';
        out[o++] = '=';
    } else if (len - i == 2) {
        out[o++] = tbl[in[i] >> 2];
        out[o++] = tbl[((in[i] & 3) << 4) | (in[i + 1] >> 4)];
        out[o++] = tbl[(in[i + 1] & 15) << 2];
        out[o++] = '=';
    }

    out[o] = 0;
    return o;
}

/* Hold the 101 back up to delay_ms; 1 when the peer closed meanwhile */
static int delay_handshake(int fd, uint64_t delay_ms, struct case_result *res) {
    uint64_t start = now_ms();
    char b;

    while (now_ms() - start < delay_ms) {
        struct pollfd pfd = { fd, POLLIN, 0 };
        ssize_t r;

        if (poll(&pfd, 1, 5) <= 0)
            continue;

        r = recv(fd, &b, 1, 0);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0) {
            res->eof = 1;
            res->t_eof = now_ms();
            return 1;
        }
    }

    return 0;
}

/* Answer the upgrade; 0 when the peer closed first (the helper's reachability probe),
 * 2 when it closed while the answer was held back */
static int ws_accept_handshake(int fd, uint64_t delay_ms, struct case_result *res) {
    char req[4096];
    size_t used = 0;
    char *key, *end;
    char keybuf[128];
    char resp[512];
    uint8_t digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    char accept[64];

    while (used < sizeof(req) - 1) {
        ssize_t r = recv(fd, req + used, sizeof(req) - 1 - used, 0);

        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return 0;
        used += (size_t) r;
        req[used] = 0;
        if (strstr(req, "\r\n\r\n") != NULL)
            break;
    }

    res->got_request = 1;
    res->t_request = now_ms();

    key = strcasestr(req, "Sec-WebSocket-Key:");
    if (key == NULL)
        return -1;
    key += strlen("Sec-WebSocket-Key:");
    while (*key == ' ')
        key++;
    end = strstr(key, "\r\n");
    if (end == NULL || (size_t) (end - key) > 64)
        return -1;

    snprintf(keybuf, sizeof(keybuf), "%.*s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", (int) (end - key), key);

    if (!EVP_Digest(keybuf, strlen(keybuf), digest, &dlen, EVP_sha1(), NULL))
        return -1;
    base64(digest, dlen, accept);

    snprintf(resp, sizeof(resp), "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
            "Connection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n"
            "Sec-WebSocket-Protocol: kismet-remote\r\n\r\n", accept);

    if (delay_ms > 0 && delay_handshake(fd, delay_ms, res))
        return 2;

    return send_all(fd, (const uint8_t *) resp, strlen(resp)) == 0 ? 1 : -1;
}

static size_t v3_openreq(uint8_t *buf, size_t buf_sz, uint32_t seqno) {
    kismet_external_frame_v3_t *f = (kismet_external_frame_v3_t *) buf;
    mpack_writer_t writer;
    size_t body;

    memset(buf, 0, sizeof(*f));

    mpack_writer_init(&writer, (char *) f->data, buf_sz - sizeof(*f));
    mpack_build_map(&writer);
    mpack_write_uint(&writer, KIS_EXTERNAL_V3_KDS_OPENREQ_FIELD_DEFINITION);
    mpack_write_cstr(&writer, "fail:name=test");
    mpack_complete_map(&writer);
    body = mpack_writer_buffer_used(&writer);
    if (mpack_writer_destroy(&writer) != mpack_ok)
        return 0;

    f->signature = htonl(KIS_EXTERNAL_PROTO_SIG);
    f->v3_sentinel = htons(KIS_EXTERNAL_V3_SIG);
    f->v3_version = htons(3);
    f->length = htonl((uint32_t) body);
    f->pkt_type = htons(KIS_EXTERNAL_V3_KDS_OPENREQ);
    f->seqno = htonl(seqno);

    return sizeof(*f) + body;
}

/* A command with no content, such as CLOSEREQ or PING */
static size_t v3_empty(uint8_t *buf, uint16_t type, uint32_t seqno) {
    kismet_external_frame_v3_t *f = (kismet_external_frame_v3_t *) buf;

    memset(buf, 0, sizeof(*f));
    f->signature = htonl(KIS_EXTERNAL_PROTO_SIG);
    f->v3_sentinel = htons(KIS_EXTERNAL_V3_SIG);
    f->v3_version = htons(3);
    f->length = htonl(0);
    f->pkt_type = htons(type);
    f->seqno = htonl(seqno);

    return sizeof(*f);
}

/* Unmasked binary frame, as a server sends */
static size_t ws_wrap(const uint8_t *in, size_t len, uint8_t *out) {
    size_t h = 0;

    out[h++] = 0x82;
    if (len < 126) {
        out[h++] = (uint8_t) len;
    } else {
        out[h++] = 126;
        out[h++] = (uint8_t) (len >> 8);
        out[h++] = (uint8_t) len;
    }
    memcpy(out + h, in, len);
    return h + len;
}

/* One frame from the helper; the payload is unmasked up to PEEK_MAX bytes */
static int on_frame(int fd, int opcode, const uint8_t *pl, size_t plen, struct case_result *res) {
    uint8_t frame[256], wire[512];
    size_t flen;

    if (opcode == 0x8) {
        /* Never echoed: a helper that waits for the reply waits here */
        if (!res->close_frame) {
            res->close_frame = 1;
            res->t_close_frame = now_ms();
            res->close_code = plen >= 2 ? (pl[0] << 8) | pl[1] : -1;
        }
        return 0;
    }

    if (opcode == 0xa && res->poked)
        res->pongs++;

    if (opcode == 0x2 && res->poked)
        res->frames_after_poke++;

    if (opcode != 0x2 || plen < sizeof(kismet_external_frame_v3_t))
        return 0;

    if (memmem(pl, plen, "wcw burst", 9) != NULL) {
        res->bursts++;
        if (res->close_frame)
            res->bursts_after_close++;
    }

    switch (ntohs(((const kismet_external_frame_v3_t *) pl)->pkt_type)) {
        case KIS_EXTERNAL_V3_KDS_NEWSOURCE:
            res->newsource = 1;
            flen = v3_openreq(frame, sizeof(frame), 100);
            if (flen == 0)
                return -1;
            return send_all(fd, wire, ws_wrap(frame, flen, wire));
        case KIS_EXTERNAL_V3_KDS_OPENREPORT:
            res->opened = 1;
            res->t_opened = now_ms();
            break;
        case KIS_EXTERNAL_V3_CMD_PONG: {
            uint32_t s = ntohl(((const kismet_external_frame_v3_t *) pl)->seqno);

            if (s >= PING_SEQ_BASE && s - PING_SEQ_BASE < res->pings_sent &&
                    s - PING_SEQ_BASE < 32 && !(res->pong_seen & (1U << (s - PING_SEQ_BASE))))
                res->pong_seen |= 1U << (s - PING_SEQ_BASE);
            else
                res->pong_bad++;
            break;
        }
    }

    return 0;
}

static unsigned int bits_set(uint32_t v) {
    unsigned int n = 0;

    for (; v != 0; v &= v - 1)
        n++;
    return n;
}

static uint64_t case_deadline_ms(int c) {
    if (c == CASE_PING_SILENT)
        return PING_SILENT_DEADLINE_MS;
    if (c == CASE_PING_LIVE)
        return PING_LIVE_DEADLINE_MS;
    return CASE_DEADLINE_MS;
}

/* How long the source is open before the server sends its CLOSEREQ; 0 for never */
static uint64_t closereq_after_ms(int c) {
    switch (c) {
        case CASE_CLOSEREQ_NOGRACE:
        case CASE_CLOSEREQ_THREAD:
            return IDLE_MS;
        case CASE_PING_LIVE:
            return PING_LIVE_MS;
        case CASE_CLOSE_STUCK:
        case CASE_CLOSE_STUCK_QUEUED:
            return STUCK_IDLE_MS;
        default:
            return 0;
    }
}

/* CASE_PING_LIVE: a PING every interval, none in the last second before the CLOSEREQ */
static int ping_live(int fd, struct case_result *res) {
    uint8_t frame[64], wire[128];
    uint64_t now = now_ms();

    if (!res->opened || res->sent_closereq || res->pings_sent >= 32 ||
            now - res->t_opened + 1000 > PING_LIVE_MS)
        return 0;

    if (res->t_last_ping == 0)
        res->t_last_ping = res->t_opened;
    if (now - res->t_last_ping < PING_LIVE_INTERVAL_MS)
        return 0;

    res->t_last_ping = now;
    if (send_all(fd, wire, ws_wrap(frame, v3_empty(frame, KIS_EXTERNAL_V3_CMD_PING,
                        PING_SEQ_BASE + res->pings_sent), wire)) < 0)
        return -1;
    res->pings_sent++;

    return 0;
}

/* A Kismet PING, an OPENREQ and a websocket ping, sent while the helper drains */
static int poke_drain(int fd, struct case_result *res) {
    static const uint8_t ws_ping[] = { 0x89, 4, 'w', 'c', 'w', 'p' };
    uint8_t frame[256], wire[512];
    size_t flen;

    res->poked = 1;

    if (send_all(fd, wire, ws_wrap(frame, v3_empty(frame, KIS_EXTERNAL_V3_CMD_PING, 300),
                    wire)) < 0)
        return -1;

    flen = v3_openreq(frame, sizeof(frame), 301);
    if (flen == 0 || send_all(fd, wire, ws_wrap(frame, flen, wire)) < 0)
        return -1;

    return send_all(fd, ws_ping, sizeof(ws_ping));
}

/* Read frames until EOF or the case deadline; the CLOSEREQ cases ask for the close
 * once the source has been open closereq_after_ms, CASE_PING_LIVE pings until then,
 * and CASE_DRAIN_RX pokes the helper when drain_fd says its drain has started */
static void serve_connection(int fd, int drain_fd, int c, struct case_result *res) {
    uint8_t buf[65536], frame[64], wire[128];
    uint64_t start = now_ms();
    uint64_t closereq_after = closereq_after_ms(c);
    size_t used = 0;

    while (now_ms() - start < case_deadline_ms(c)) {
        struct pollfd pfd[2] = { { fd, POLLIN, 0 }, { drain_fd, POLLIN, 0 } };
        ssize_t r;
        size_t pos = 0;
        char sig;

        if (c == CASE_PING_LIVE && ping_live(fd, res) < 0)
            return;

        if (closereq_after > 0 && res->opened &&
                !res->sent_closereq && now_ms() - res->t_opened >= closereq_after) {
            if (send_all(fd, wire, ws_wrap(frame, v3_empty(frame, KIS_EXTERNAL_V3_KDS_CLOSEREQ, 200), wire)) < 0)
                return;
            res->sent_closereq = 1;
            res->t_closereq = now_ms();
        }

        if (poll(pfd, drain_fd >= 0 ? 2 : 1, 10) <= 0)
            continue;

        if (drain_fd >= 0 && (pfd[1].revents & (POLLIN | POLLHUP))) {
            if (read(drain_fd, &sig, 1) != 1) {
                drain_fd = -1;
            } else if (c == CASE_DRAIN_RESET) {
                /* The caller doesn't close it again */
                reset_connection(fd, res);
                return;
            } else if (!res->poked && poke_drain(fd, res) < 0) {
                return;
            }
        }

        if (!(pfd[0].revents & (POLLIN | POLLHUP | POLLERR)))
            continue;

        r = recv(fd, buf + used, sizeof(buf) - used, 0);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0) {
            res->eof = 1;
            res->t_eof = now_ms();
            return;
        }
        used += (size_t) r;

        while (1) {
            const uint8_t *p = buf + pos;
            size_t avail = used - pos;
            uint8_t pl[PEEK_MAX];
            size_t plen, hlen, i, n;
            const uint8_t *mask = NULL;

            if (avail < 2)
                break;
            plen = p[1] & 0x7f;
            hlen = 2;
            if (plen == 126) {
                if (avail < 4)
                    break;
                plen = ((size_t) p[2] << 8) | p[3];
                hlen = 4;
            } else if (plen == 127) {
                fprintf(stderr, "unexpected 64-bit websocket length\n");
                return;
            }
            if (p[1] & 0x80) {
                if (avail < hlen + 4)
                    break;
                mask = p + hlen;
                hlen += 4;
            }
            if (avail < hlen + plen)
                break;

            n = plen < sizeof(pl) ? plen : sizeof(pl);
            for (i = 0; i < n; i++)
                pl[i] = p[hlen + i] ^ (mask != NULL ? mask[i & 3] : 0);

            if (on_frame(fd, p[0] & 0x0f, pl, n, res) < 0)
                return;

            pos += hlen + plen;
        }

        memmove(buf, buf + pos, used - pos);
        used -= pos;
    }
}

/* The exit code without reaping, so the helper's process group can't be reused before
 * kill_group; -2 on timeout, -100 - the signal when killed */
static int peek_exit(pid_t pid, uint64_t wait_ms) {
    uint64_t start = now_ms();
    siginfo_t si;

    while (now_ms() - start < wait_ms) {
        memset(&si, 0, sizeof(si));
        if (waitid(P_PID, (id_t) pid, &si, WEXITED | WNOHANG | WNOWAIT) < 0) {
            if (errno != EINTR)
                return -1;
        } else if (si.si_pid == pid) {
            return si.si_code == CLD_EXITED ? si.si_status : -100 - si.si_status;
        }
        usleep(20000);
    }

    return -2;
}

/* The helper leads its own process group; kill it and every capture process its
 * monitor forked, then reap them all (they come back to this process as subreaper) */
static int kill_group(pid_t pid) {
    uint64_t start = now_ms();
    int status, left = 1;

    kill(-pid, SIGKILL);

    while (now_ms() - start < REAP_WAIT_MS) {
        pid_t w = waitpid(-pid, &status, WNOHANG);

        if (w < 0 && errno == ECHILD) {
            left = 0;
            break;
        }
        if (w <= 0)
            usleep(20000);
    }

    return left;
}

/* The websocket helper first opens and closes a plain connection to check the
 * address answers; skip it */
static int accept_peer(int lfd, uint64_t deadline_ms, uint64_t delay_ms,
        struct case_result *res) {
    uint64_t start = now_ms();
    int fd = -1;

    while (now_ms() - start < deadline_ms) {
        struct pollfd pfd = { lfd, POLLIN, 0 };
        int hs;

        if (poll(&pfd, 1, 100) <= 0)
            continue;

        fd = accept(lfd, NULL, NULL);
        if (fd < 0)
            continue;

        hs = ws_accept_handshake(fd, delay_ms, res);
        if (hs > 0)
            return fd;

        close(fd);
        if (hs < 0)
            break;
    }

    return -1;
}

static void read_helper_log(FILE *helper_log, char *out, size_t out_sz) {
    size_t n = 0;
    long end;

    out[0] = 0;
    if (helper_log == NULL)
        return;

    if (fseek(helper_log, 0, SEEK_END) == 0 && (end = ftell(helper_log)) > (long) (out_sz - 1))
        fseek(helper_log, end - (long) (out_sz - 1), SEEK_SET);
    else
        rewind(helper_log);
    n = fread(out, 1, out_sz - 1, helper_log);
    out[n] = 0;
    fclose(helper_log);

    fputs(out, stderr);
}

static const char *case_name(int c) {
    switch (c) {
        case CASE_CLOSEREQ_NOGRACE:
            return "closereq, no grace";
        case CASE_CLOSEREQ_THREAD:
            return "closereq, grace, capture thread spins down";
        case CASE_THREAD_ENDS_IDLE:
            return "capture thread ends, nothing queued";
        case CASE_THREAD_ENDS_BUSY:
            return "capture thread ends after a last message";
        case CASE_QUEUED_OTHER:
            return "third thread spins down, messages queued";
        case CASE_DRAIN_RX:
            return "ping and OPENREQ during the drain";
        case CASE_DRAIN_FAIL:
            return "service fails during the drain";
        case CASE_HANDSHAKE:
            return "shutdown during the handshake";
        case CASE_PING_SILENT:
            return "server never pings";
        case CASE_PING_LIVE:
            return "server pings past the ping timeout";
        case CASE_CLOSE_STUCK:
            return "capture thread ignores a graceful close";
        case CASE_CLOSE_STUCK_QUEUED:
            return "graceful close deadline with messages queued";
        case CASE_IPC_WAKE:
            return "spindown while the ipc thread waits in select";
        case CASE_DRAIN_RESET:
            return "server resets the connection during the drain";
        default:
            return "shutdown with no close under way";
    }
}

/* -1 when the line is missing */
static long long log_value(const char *log, const char *prefix) {
    const char *p = strstr(log, prefix);
    unsigned long long v;

    if (p == NULL || sscanf(p + strlen(prefix), "%llu", &v) != 1)
        return -1;
    return (long long) v;
}

/* 1 when a line of the log starts with text */
static int log_line_starts(const char *log, const char *text) {
    const char *p = log;

    while ((p = strstr(p, text)) != NULL) {
        if (p == log || p[-1] == '\n')
            return 1;
        p++;
    }
    return 0;
}

/* CASE_PING_SILENT: the ping timeout ends the helper as over TCP, after the loop woke by
 * itself on the quiet link, with no close frame, no drain and nothing serviced after it */
static void check_ping_silent(const struct case_result *res, const char *helper_out, int left) {
    long long eof_ms = res->got_request && res->eof ? (long long) (res->t_eof - res->t_request) : -1;
    unsigned int quiet = 0, after = 0;
    int queued = 0, rv = 0;
    const char *q = strstr(helper_out, "wcw quiet calls ");
    const char *r = strstr(helper_out, "wcw loop rv ");
    int parsed_q = q != NULL && sscanf(q, "wcw quiet calls %u, after shutdown %u, queued at spindown %d",
            &quiet, &after, &queued) == 3;
    int parsed_r = r != NULL && sscanf(r, "wcw loop rv %d", &rv) == 1;

    fprintf(stderr, "RESULT %s: opened %d, eof %d at +%lld ms from the upgrade request, close frame %d, "
            "loop rv %d, quiet service calls %u, calls after shutdown %u, exit %d\n",
            case_name(CASE_PING_SILENT), res->opened, res->eof, eof_ms, res->close_frame, rv, quiet,
            after, res->code);

    CHECK(res->opened);
    CHECK(res->eof);
    CHECK(eof_ms >= PING_EOF_MIN_MS && eof_ms < PING_EOF_MAX_MS);
    CHECK(!res->close_frame);
    CHECK(res->code == EXIT_OK);
    CHECK(left == 0);
    CHECK(strstr(helper_out, "did not get PING from Kismet for over 15 seconds") != NULL);
    CHECK(strstr(helper_out, "FATAL:  Datasource exiting libwebsocket loop") != NULL);
    CHECK(!log_line_starts(helper_out, "Datasource exiting libwebsocket loop"));
    CHECK(parsed_r && rv == -1);
    CHECK(parsed_q);
    /* Woken by its ticks, about two a second, not busy polling */
    CHECK(quiet >= PING_MIN_QUIET_CALLS && quiet <= PING_MAX_QUIET_CALLS);
    CHECK(after == 0);
    CHECK(strstr(helper_out, "wcw precondition") == NULL);
}

/* CASE_DRAIN_RESET: the drain's first write meets the reset, or lws sees it first; either
 * way the helper ends at once and cleanly, nothing more is sent */
static void check_drain_reset(const struct case_result *res, const char *helper_out, int left) {
    long long exit_ms = res->reset && res->t_exit >= res->t_reset ?
        (long long) (res->t_exit - res->t_reset) : -1;
    int write_failed = strstr(helper_out, "FATAL: Datasource could not write data to websocket") != NULL;
    int ws_closed = log_line_starts(helper_out, "Datasource websocket closed");

    fprintf(stderr, "RESULT %s: opened %d, reset %d, helper gone +%lld ms after, write failed %d, "
            "websocket closed %d, bursts %u, exit %d, unreaped %d\n",
            case_name(CASE_DRAIN_RESET), res->opened, res->reset, exit_ms, write_failed, ws_closed,
            res->bursts, res->code, left);

    CHECK(res->opened);
    CHECK(res->reset);
    CHECK(exit_ms >= 0 && exit_ms < EOF_MAX_MS);
    CHECK(write_failed || ws_closed);
    /* Held back until after the reset */
    CHECK(res->bursts == 0);
    CHECK(res->code == EXIT_OK);
    CHECK(left == 0);
    CHECK(strstr(helper_out, "wcw loop rv ") != NULL);
    CHECK(strstr(helper_out, "wcw precondition") == NULL);
}

static void check_case(int c, const struct case_result *res, const char *helper_out, int left) {
    long long trigger, queued, cf_ms = -1, eof_ms = -1;
    unsigned int in_svc_n = 0, out_svc_n = 0;
    const char *frames;
    int stuck = c == CASE_CLOSE_STUCK || c == CASE_CLOSE_STUCK_QUEUED;
    long long close_max = stuck ? STUCK_CLOSE_MAX_MS : CLOSE_MAX_MS;

    if (c == CASE_DRAIN_RESET) {
        if (res->code == EXIT_NO_REAL) {
            fprintf(stderr, "FAIL %s: the wrapper could not find the library's lws_service\n",
                    case_name(c));
            failures++;
            return;
        }
        check_drain_reset(res, helper_out, left);
        return;
    }

    if (c == CASE_PING_SILENT) {
        if (res->code == EXIT_NO_REAL) {
            fprintf(stderr, "FAIL %s: the wrapper could not find the library's lws_service\n",
                    case_name(c));
            failures++;
            return;
        }
        check_ping_silent(res, helper_out, left);
        return;
    }

    if (closereq_after_ms(c) > 0)
        trigger = res->sent_closereq ? (long long) res->t_closereq : -1;
    else if (c == CASE_HANDSHAKE)
        trigger = res->got_request ? (long long) res->t_request : -1;
    else
        trigger = log_value(helper_out, "wcw trigger at ");

    if (trigger >= 0 && res->close_frame)
        cf_ms = (long long) res->t_close_frame - trigger;
    if (trigger >= 0 && res->eof)
        eof_ms = (long long) res->t_eof - trigger;

    frames = strstr(helper_out, "wcw close frames in service ");
    if (frames != NULL)
        sscanf(frames, "wcw close frames in service %u outside %u", &in_svc_n, &out_svc_n);

    fprintf(stderr, "RESULT %s: opened %d, close frame %d (code %d) at +%lld ms, eof %d at "
            "+%lld ms, close frames in service %u outside %u, exit %d, unreaped %d\n",
            case_name(c), res->opened, res->close_frame, res->close_code, cf_ms, res->eof,
            eof_ms, in_svc_n, out_svc_n, res->code, left);

    if (res->code == EXIT_NO_REAL) {
        fprintf(stderr, "FAIL %s: the wrapper could not find the library's lws_service\n",
                case_name(c));
        failures++;
        return;
    }

    CHECK(trigger >= 0);

    if (c == CASE_SHUTDOWN_NO_CLOSE || c == CASE_DRAIN_RX || c == CASE_DRAIN_FAIL ||
            c == CASE_HANDSHAKE) {
        const char *drain = strstr(helper_out, "wcw drain calls ");
        unsigned int calls = 0;
        unsigned long long span = 0;
        int parsed = drain != NULL &&
            sscanf(drain, "wcw drain calls %u span %llu ms", &calls, &span) == 2;

        fprintf(stderr, "RESULT %s: drain calls %u, span %llu ms, newsource %d, pongs %u, "
                "frames after the poke %u\n", case_name(c), calls, span, res->newsource,
                res->pongs, res->frames_after_poke);
        CHECK(parsed);
        CHECK(res->eof);
        CHECK(res->code == EXIT_OK);
        CHECK(left == 0);
        CHECK(strstr(helper_out, "wcw precondition") == NULL);

        if (c == CASE_HANDSHAKE) {
            /* Nothing to close: no drain, so the 101 never arrives and the exit is prompt */
            CHECK(res->got_request);
            CHECK(calls == 0);
            CHECK(!res->newsource);
            CHECK(!res->opened);
            CHECK(eof_ms >= 0 && eof_ms < HANDSHAKE_EOF_MS);
            return;
        }

        CHECK(res->opened);
        CHECK(eof_ms >= 0 && eof_ms < EOF_MAX_MS);

        if (c == CASE_DRAIN_FAIL) {
            /* Never serviced again after a failure */
            CHECK(calls == 1);
            return;
        }

        /* Nothing closes the connection, so the drain runs to its deadline and no further */
        CHECK(calls >= 2);
        CHECK(span >= DRAIN_MIN_MS && span < DRAIN_MAX_MS);

        if (c == CASE_DRAIN_RX) {
            /* The framework answers nothing once shut down; lws itself still answers a
             * websocket ping, which is reported but allowed */
            CHECK(res->poked);
            CHECK(res->frames_after_poke == 0);
        }
        return;
    }

    CHECK(res->opened);

    CHECK(res->close_frame);
    CHECK(res->close_code == 1000);
    CHECK(res->eof);
    CHECK(cf_ms >= 0 && cf_ms < close_max);
    CHECK(eof_ms >= 0 && eof_ms < close_max + TSAN_EXIT_MS);
    CHECK(res->code == EXIT_OK);
    CHECK(left == 0);
    CHECK(frames != NULL);
    /* Exactly one close frame, sent in a service call (T-369); off Linux the wrapper
     * sees none of lws's sends */
    if (SEND_WRAP_SEES_LWS)
        CHECK(in_svc_n == 1 && out_svc_n == 0);
    CHECK(strstr(helper_out, "FATAL") == NULL);
    CHECK(strstr(helper_out, "wcw precondition") == NULL);

    if (c == CASE_PING_LIVE) {
        /* Up past the ping timeout, every PING answered */
        fprintf(stderr, "RESULT %s: open %llu ms before the CLOSEREQ, pings %u, answered %u, "
                "unexpected pongs %u\n", case_name(c),
                res->sent_closereq ? (unsigned long long) (res->t_closereq - res->t_opened) : 0ULL,
                res->pings_sent, bits_set(res->pong_seen), res->pong_bad);
        CHECK(res->sent_closereq && res->t_closereq - res->t_opened >= PING_LIVE_MS);
        CHECK(res->pings_sent >= PING_LIVE_MS / PING_LIVE_INTERVAL_MS - 1);
        CHECK(bits_set(res->pong_seen) == res->pings_sent);
        CHECK(res->pong_bad == 0);
    }

    if (stuck) {
        unsigned int quiet = 0, after = 0;
        int queued_spun = -1;
        const char *q = strstr(helper_out, "wcw quiet calls ");
        int parsed = q != NULL && sscanf(q, "wcw quiet calls %u, after shutdown %u, queued at "
                "spindown %d", &quiet, &after, &queued_spun) == 3;

        fprintf(stderr, "RESULT %s: quiet service calls %u, queued at spindown %d, bursts %u, "
                "after the close frame %u\n", case_name(c), quiet, queued_spun, res->bursts,
                res->bursts_after_close);

        /* Spun down by the loop at the grace, not by the capture thread or the server */
        CHECK(parsed);
        CHECK(cf_ms >= STUCK_CLOSE_MIN_MS);
        CHECK(strstr(helper_out, "did not finish its close within 1000 ms") != NULL);

        if (c == CASE_CLOSE_STUCK) {
            /* Woken by its tick while the link was quiet, before the CLOSEREQ */
            CHECK(quiet >= STUCK_MIN_QUIET_CALLS);
        } else {
            /* Everything queued at the spindown goes out before the close frame */
            CHECK(queued_spun >= 1);
            CHECK(res->bursts == BURST_COUNT);
            CHECK(res->bursts_after_close == 0);
        }
    }

    if (c == CASE_IPC_WAKE) {
        long long join = log_value(helper_out, "wcw ipc join ms ");
        long long selects = log_value(helper_out, "wcw ipc selects ");

        fprintf(stderr, "RESULT %s: last service call to loop return %lld ms, ipc selects %lld\n",
                case_name(c), join, selects);
        CHECK(join >= 0 && join < IPC_WAKE_MAX_MS);
        /* About two a second; an undrained stray byte would spin it */
        CHECK(selects >= 1 && selects <= IPC_MAX_SELECTS);
    }

    if (c == CASE_QUEUED_OTHER) {
        /* Everything queued at the spindown goes out before the close frame */
        queued = log_value(helper_out, "wcw queued ");
        CHECK(queued >= BURST_COUNT);
        CHECK(res->bursts == BURST_COUNT);
        CHECK(res->bursts_after_close == 0);
    }
}

static void run_case(int c) {
    struct sockaddr_in sin;
    socklen_t slen = sizeof(sin);
    struct case_result res;
    FILE *helper_log;
    char helper_out[HELPER_LOG_MAX];
    int lfd, fd = -1, left;
    int sig[2] = { -1, -1 };
    int ack[2] = { -1, -1 };
    pid_t pid;

    /* Its trigger is the handshake request going out through the send wrapper */
    if (c == CASE_HANDSHAKE && !SEND_WRAP_SEES_LWS) {
        fprintf(stderr, "RESULT %s: SKIP, the send wrapper can't see lws's sends here\n",
                case_name(c));
        return;
    }

    memset(&res, 0, sizeof(res));
    res.close_code = -1;

    /* No SOCK_CLOEXEC on macOS */
    lfd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(lfd >= 0);
    if (lfd < 0)
        return;
    fcntl(lfd, F_SETFD, FD_CLOEXEC);

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (bind(lfd, (struct sockaddr *) &sin, sizeof(sin)) < 0 || listen(lfd, 4) < 0 ||
            getsockname(lfd, (struct sockaddr *) &sin, &slen) < 0) {
        fprintf(stderr, "FAIL: cannot listen on loopback: %s\n", strerror(errno));
        failures++;
        close(lfd);
        return;
    }

    if ((c == CASE_DRAIN_RX || c == CASE_DRAIN_RESET) && pipe2(sig, O_CLOEXEC) < 0) {
        fprintf(stderr, "FAIL: no drain signal pipe: %s\n", strerror(errno));
        failures++;
        close(lfd);
        return;
    }

    if (c == CASE_DRAIN_RESET && pipe2(ack, O_CLOEXEC) < 0) {
        fprintf(stderr, "FAIL: no reset ack pipe: %s\n", strerror(errno));
        failures++;
        close(lfd);
        close(sig[0]);
        close(sig[1]);
        return;
    }

    helper_log = tmpfile();
    CHECK(helper_log != NULL);

    fflush(NULL);
    pid = fork();
    if (pid == 0) {
        setpgid(0, 0);
        close(lfd);
        if (sig[0] >= 0)
            close(sig[0]);
        if (ack[1] >= 0)
            close(ack[1]);
        drain_signal_fd = sig[1];
        reset_ack_fd = ack[0];
        if (helper_log != NULL)
            dup2(fileno(helper_log), STDERR_FILENO);
        run_helper(ntohs(sin.sin_port), c);
    }
    if (sig[1] >= 0)
        close(sig[1]);
    if (ack[0] >= 0)
        close(ack[0]);
    reset_ack_wfd = ack[1];
    CHECK(pid > 0);
    if (pid < 0) {
        close(lfd);
        if (sig[0] >= 0)
            close(sig[0]);
        if (ack[1] >= 0)
            close(ack[1]);
        reset_ack_wfd = -1;
        if (helper_log != NULL)
            fclose(helper_log);
        return;
    }
    /* Both sides, so kill_group can't race the child's own call */
    setpgid(pid, pid);

    fd = accept_peer(lfd, CASE_DEADLINE_MS, c == CASE_HANDSHAKE ? HANDSHAKE_DELAY_MS : 0, &res);
    CHECK(fd >= 0);
    if (fd >= 0) {
        if (!res.eof)
            serve_connection(fd, sig[0], c, &res);
        /* A reset closed it already */
        if (!res.reset)
            close(fd);
    }
    res.code = peek_exit(pid, CHILD_WAIT_MS);
    res.t_exit = now_ms();
    close(lfd);
    if (sig[0] >= 0)
        close(sig[0]);
    if (ack[1] >= 0)
        close(ack[1]);
    reset_ack_wfd = -1;

    left = kill_group(pid);
    read_helper_log(helper_log, helper_out, sizeof(helper_out));

    check_case(c, &res, helper_out, left);
}

int main(int argc, char **argv) {
    int c;

    if (getenv(ENV_HELPER) != NULL)
        run_helper_main(argc, argv);

    signal(SIGPIPE, SIG_IGN);

#ifdef __linux__
    /* Capture processes orphaned by kill_group come back here to be reaped */
    if (prctl(PR_SET_CHILD_SUBREAPER, 1) != 0)
        fprintf(stderr, "warning: no child subreaper: %s\n", strerror(errno));
#endif

    if (argc > 1) {
        int i;

        for (i = 1; i < argc; i++) {
            char *end = NULL;
            long v = strtol(argv[i], &end, 10);

            if (end == argv[i] || *end != 0 || v < 0 || v >= CASE_COUNT) {
                fprintf(stderr, "ws_close_wake_test: no case '%s'\n", argv[i]);
                return 2;
            }
            run_case((int) v);
        }
    } else {
        for (c = 0; c < CASE_COUNT; c++)
            run_case(c);
    }

    if (failures) {
        fprintf(stderr, "ws_close_wake_test: %d failures\n", failures);
        return 1;
    }

    fprintf(stderr, "ws_close_wake_test: PASS\n");
    return 0;
}

#endif
