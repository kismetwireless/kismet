/* A remote helper whose open fails answers with a failed OPENREPORT and then closes
 * the connection, and no frame after the failure is dispatched: a second OPENREQ
 * must not reach the open callback.  Each case runs over websockets and over TCP,
 * with the second OPENREQ sent with the first or after the failed report, and with
 * retries on, where the helper must connect again after its backoff.  The helper's
 * own close after the failure is reported without FATAL; a server that closes the
 * websocket first, or a malformed frame, is reported as fatal.
 *
 *   tools/unit.sh <tree> test/capture_framework/remote_failed_open_test.c --set framework \
 *       --cflags -DHAVE_LIBWEBSOCKETS --libs "-llzma -lwebsockets -lcrypto"
 *
 * The test is the server: it listens on loopback, forks a helper built on the
 * framework (its exit code is the number of open calls), answers the websocket
 * handshake, waits for NEWSOURCE and sends the OPENREQs.  The websocket transport
 * used to queue the report but never write it, keep the connection open until the
 * server's ping timeout, and run the second open.
 *
 * The deadline modes open a source whose capture thread ignores a close, and check the
 * service loop's own deadlines on both transports (T-363): a server that never sends a
 * PING ends the helper 15 s after it connected, with the FATAL ping line, a -1 from the
 * loop and, over websockets, no close frame; a graceful close the capture thread doesn't
 * finish is spun down at its 1 s grace, without FATAL; and the ping timeout still ends a
 * helper during a close whose grace is longer, reported as fatal only.  Before T-363 the
 * websocket loop enforced neither.
 *
 * A capture thread that ignores the close and keeps sending data (T-401) must not hold the
 * close open: from the deadline every send is refused at once, with -1, so only what was
 * queued then drains, inside the second the server allows past the grace, to a server
 * reading slower than the thread sends.  Before, the queue never emptied and only the
 * server ended the connection.
 *
 * A server that closes the connection during the close grace, before the helper spun down
 * (T-372), ends the helper without FATAL on both transports.  A websocket connection that
 * never comes up ends with the FATAL loop line whether the connect fails at once (nothing
 * listening) or through lws's connection error (the upgrade refused).
 *
 *   remote_failed_open_test [case...]   runs only the numbered cases (run_cases below)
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
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <openssl/evp.h>

#include "capture_framework.h"
#include "mpack/mpack.h"

static int failures = 0;

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

#define CASE_DEADLINE_MS    6000
#define CHILD_WAIT_MS       10000
#define RETRY_WAIT_MS       12000
#define FIRST_SEQNO         100

/* The second OPENREQ goes in the same write as the first, or after the failed
 * report; retry sends one and expects the supervisor to connect again; observe
 * only waits for NEWSOURCE; peer close waits for NEWSOURCE and then this side
 * closes, which the helper must report as fatal; short frame sends a message too
 * short for a header, and short v2 a v2 header cut short, which the helper must
 * report as fatal */
#define MODE_PIPELINED      0
#define MODE_SEPARATE       1
#define MODE_RETRY          2
#define MODE_OBSERVE        3
#define MODE_PEER_CLOSE     4
#define MODE_SHORT_FRAME    5
#define MODE_SHORT_V2       6
/* The deadline modes open the source; its capture thread ignores a close.  Ping silent
 * never pings; close stuck sends CLOSEREQ to a source with a 1 s grace; ping closing sends
 * CLOSEREQ to one with a 20 s grace, past the ping timeout, and never pings */
#define MODE_PING_SILENT    7
#define MODE_CLOSE_STUCK    8
#define MODE_PING_CLOSING   9
/* Close busy is close stuck with a capture thread that keeps sending data; peer close
 * grace sends CLOSEREQ to a source with a 3 s grace and closes the connection soon after;
 * connect refused has nothing listening; upgrade reject answers the upgrade with a 403 */
#define MODE_CLOSE_BUSY         10
#define MODE_PEER_CLOSE_GRACE   11
#define MODE_CONNECT_REFUSED    12
#define MODE_UPGRADE_REJECT     13

/* The tail of the helper's stderr */
#define HELPER_LOG_MAX      16384

/* The socket closes at the helper's _exit, where TSan sleeps atexit_sleep_ms (1000 ms by
 * default) while other threads are alive */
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

/* The framework's CF_PING_TIMEOUT_MS, written out so the test also builds against a
 * framework without it */
#define PING_TIMEOUT_MS     15000
#define PING_DEADLINE_MS    22000
/* From the connection; the TCP loop checks every 500 ms, and the websocket exit joins
 * its ipc thread (up to 500 ms) */
#define PING_CLOSE_MIN_MS   (PING_TIMEOUT_MS - 200)
#define PING_CLOSE_MAX_MS   (PING_TIMEOUT_MS + 1500 + TSAN_EXIT_MS)
#define STUCK_GRACE_MS      1000
#define LONG_GRACE_MS       20000
#define CLOSEREQ_AFTER_MS   400
/* From the CLOSEREQ: the websocket loop wakes at the deadline, the TCP loop on its next
 * 500 ms pass */
#define STUCK_CLOSE_MIN_MS  (STUCK_GRACE_MS - 50)
#define STUCK_WS_MAX_MS     (STUCK_GRACE_MS + 300 + TSAN_EXIT_MS)
#define STUCK_TCP_MAX_MS    (STUCK_GRACE_MS + 700 + TSAN_EXIT_MS)
#define CAPTURE_MAX_MS      30000
#define PEER_GRACE_MS       3000
/* From the CLOSEREQ to the server's close, and from that to the helper's exit */
#define PEER_CLOSE_AFTER_MS 200
#define PEER_EXIT_MAX_MS    (1000 + TSAN_EXIT_MS)
/* The longest send, or wait for room, once sends are refused; they return at once */
#define BUSY_SLOWEST_MAX_MS 50
#define BUSY_DATA_SZ        1000
/* After the CLOSEREQ the server reads at most 64 KB per pause, about 32 MB/s: well under
 * the capture thread's rate, and the full 4 MB queue still drains in well under the slack */
#define BUSY_READ_PAUSE_US  2000
/* From the CLOSEREQ: the grace, then what was queued at the deadline drains at that rate
 * (about 350-450 ms measured), within the 1 s the server allows past the grace */
#define BUSY_CLOSE_MAX_MS   (STUCK_GRACE_MS + 1000 + TSAN_EXIT_MS)

/* Helper side */

static int open_calls = 0;
static int helper_mode = -1;

/* MODE_CLOSE_BUSY, from the capture thread */
static unsigned int busy_sent = 0;
static unsigned int busy_refused = 0;
static uint64_t busy_slowest_ms = 0;

/* The modes whose source opens and whose capture thread ignores a close */
static int deadline_mode(int mode) {
    return mode == MODE_PING_SILENT || mode == MODE_CLOSE_STUCK || mode == MODE_PING_CLOSING ||
        mode == MODE_CLOSE_BUSY || mode == MODE_PEER_CLOSE_GRACE;
}

static int test_probe_cb(kis_capture_handler_t *caph, uint32_t seqno, char *definition,
        char *msg, char **uuid, cf_params_interface_t **ret_interface,
        cf_params_spectrum_t **ret_spectrum) {
    *uuid = strdup("5FE308BD-0000-0000-0000-020000000001");
    return 1;
}

static int test_open_cb(kis_capture_handler_t *caph, uint32_t seqno, char *definition,
        char *msg, uint32_t *dlt, char **uuid, cf_params_interface_t **ret_interface,
        cf_params_spectrum_t **ret_spectrum) {
    open_calls++;
    *dlt = 0;

    if (deadline_mode(helper_mode)) {
        *uuid = strdup("5FE308BD-0000-0000-0000-020000000001");
        snprintf(msg, STATUS_MAX, "test open ok");
        return 1;
    }

    snprintf(msg, STATUS_MAX, "test open failure %d", open_calls);
    return -1;
}

static uint64_t now_ms(void);

/* Sends data as fast as the queue takes it and ignores the close.  A refused send is
 * reported and spun down once, as helpers do, then it carries on as a stuck thread would */
static void capture_busy(kis_capture_handler_t *caph) {
    uint8_t pkt[BUSY_DATA_SZ];
    struct timeval tv = { 0, 0 };
    uint64_t start = now_ms(), t, took;
    int r;

    memset(pkt, 0x5a, sizeof(pkt));

    while (!caph->shutdown && now_ms() - start < CAPTURE_MAX_MS) {
        t = now_ms();
        r = cf_send_data(caph, NULL, 0, NULL, NULL, tv, 1, sizeof(pkt), sizeof(pkt), pkt);

        if (r > 0) {
            __atomic_add_fetch(&busy_sent, 1, __ATOMIC_RELAXED);
        } else if (r == 0) {
            cf_handler_wait_ringbuffer(caph);
        } else {
            if (__atomic_add_fetch(&busy_refused, 1, __ATOMIC_RELAXED) == 1) {
                cf_send_error(caph, 0, "unable to send DATA frame");
                cf_handler_spindown(caph);
            }
            /* A refused send says nothing about room; don't spin */
            cf_handler_wait_ringbuffer(caph);
            usleep(1000);
        }

        took = now_ms() - t;
        if (r < 0 && took > __atomic_load_n(&busy_slowest_ms, __ATOMIC_RELAXED))
            __atomic_store_n(&busy_slowest_ms, took, __ATOMIC_RELAXED);
    }
}

/* Ignores any close request; only the loop's deadlines or the server end it */
static void test_capture_cb(kis_capture_handler_t *caph) {
    uint64_t start = now_ms();

    if (helper_mode == MODE_CLOSE_BUSY) {
        capture_busy(caph);
        return;
    }

    while (!caph->shutdown && now_ms() - start < CAPTURE_MAX_MS)
        usleep(10000);
}

/* Set in the helper, so a capture process its retry monitor starts by running this
 * binary again runs the helper too */
#define ENV_HELPER "RFO_HELPER"
#define ENV_MODE "RFO_MODE"

static void run_helper_main(int argc, char **argv) {
    kis_capture_handler_t *caph;
    const char *m = getenv(ENV_MODE);
    int rv;

    helper_mode = m != NULL ? atoi(m) : -1;

    caph = cf_handler_init("remotefailtest");
    if (caph == NULL)
        _exit(100);

    cf_handler_set_probe_cb(caph, test_probe_cb);
    cf_handler_set_open_cb(caph, test_open_cb);
    if (deadline_mode(helper_mode))
        cf_handler_set_capture_cb(caph, test_capture_cb);

    if (cf_handler_parse_opts(caph, argc, argv) != 2)
        _exit(101);

    cf_handler_remote_capture(caph);

    /* Over the 10 s the framework asks for, so the ping timeout comes first */
    if (helper_mode == MODE_CLOSE_STUCK || helper_mode == MODE_CLOSE_BUSY)
        cf_handler_set_close_grace(caph, STUCK_GRACE_MS);
    else if (helper_mode == MODE_PING_CLOSING)
        cf_handler_set_close_grace(caph, LONG_GRACE_MS);
    else if (helper_mode == MODE_PEER_CLOSE_GRACE)
        cf_handler_set_close_grace(caph, PEER_GRACE_MS);

    rv = cf_handler_loop(caph);
    fprintf(stderr, "rfo loop rv %d\n", rv);
    cf_handler_shutdown(caph);

    if (helper_mode == MODE_CLOSE_BUSY)
        fprintf(stderr, "rfo busy sent %u refused %u slowest %llu ms\n",
                __atomic_load_n(&busy_sent, __ATOMIC_RELAXED),
                __atomic_load_n(&busy_refused, __ATOMIC_RELAXED),
                (unsigned long long) __atomic_load_n(&busy_slowest_ms, __ATOMIC_RELAXED));

    /* The framework leaves the websocket context to process exit */
    _exit(open_calls);
}

static void run_helper(int port, int use_tcp, int mode) {
    char connect[64], ms[16];
    char *argv[12];
    int argc = 0;
    int retry = mode == MODE_RETRY;

    setenv(ENV_HELPER, "1", 1);
    snprintf(ms, sizeof(ms), "%d", mode);
    setenv(ENV_MODE, ms, 1);

    snprintf(connect, sizeof(connect), "127.0.0.1:%d", port);

    argv[argc++] = "remote_failed_open_test";
    argv[argc++] = "--connect";
    argv[argc++] = connect;
    argv[argc++] = "--source";
    argv[argc++] = "fail:name=test";
    if (!retry)
        argv[argc++] = "--disable-retry";
    if (use_tcp) {
        argv[argc++] = "--tcp";
    } else {
        argv[argc++] = "--user";
        argv[argc++] = "test";
        argv[argc++] = "--password";
        argv[argc++] = "test";
    }
    argv[argc] = NULL;

    run_helper_main(argc, argv);
}

/* Server side */

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t) ts.tv_sec * 1000 + (uint64_t) ts.tv_nsec / 1000000;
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

/* Answer the upgrade; 0 when the peer closed first (the helper's reachability probe) */
static int ws_accept_handshake(int fd) {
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

/* A command with no content, such as CLOSEREQ */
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

struct case_result {
    int reports;
    int report_code;
    uint32_t report_seqno;
    int closed;
    uint64_t close_ms;
    int open_calls;
    int reconnected;
    int close_frame;
    int newsource;
    /* The deadline modes, on the monotonic clock */
    uint64_t t_accept;
    uint64_t t_opened;
    uint64_t t_closereq;
    uint64_t t_closed;
    int sent_closereq;
    /* MODE_PEER_CLOSE_GRACE: when this side closed, and when the helper had exited */
    int server_closed;
    uint64_t t_server_close;
    uint64_t t_exit;
};

static int send_closereq(int fd, int use_ws) {
    uint8_t frame[64], wire[128];
    size_t flen = v3_empty(frame, KIS_EXTERNAL_V3_KDS_CLOSEREQ, 200);

    if (use_ws)
        return send_all(fd, wire, ws_wrap(frame, flen, wire));
    return send_all(fd, frame, flen);
}

static int send_openreq(int fd, int use_ws, uint32_t seqno, int count) {
    uint8_t frame[256], wire[1024];
    size_t flen, wlen = 0;
    int i;

    flen = v3_openreq(frame, sizeof(frame), seqno);
    if (flen == 0)
        return -1;

    for (i = 0; i < count; i++) {
        /* Later requests in one write carry the next seqnos */
        ((kismet_external_frame_v3_t *) frame)->seqno = htonl(seqno + (uint32_t) i);
        if (use_ws) {
            wlen += ws_wrap(frame, flen, wire + wlen);
        } else {
            memcpy(wire + wlen, frame, flen);
            wlen += flen;
        }
    }

    return send_all(fd, wire, wlen);
}

static uint32_t report_seqno(const uint8_t *data, size_t len) {
    mpack_tree_t tree;
    uint32_t s = 0;

    mpack_tree_init_data(&tree, (const char *) data, len);
    if (mpack_tree_try_parse(&tree)) {
        mpack_node_t n = mpack_node_map_uint_optional(mpack_tree_root(&tree),
                KIS_EXTERNAL_V3_KDS_OPENREPORT_FIELD_SEQNO);
        if (!mpack_node_is_missing(n))
            s = mpack_node_u32(n);
        if (mpack_tree_error(&tree) != mpack_ok)
            s = 0;
    }
    mpack_tree_destroy(&tree);
    return s;
}

/* Returns 1 to stop reading */
static int handle_v3(int fd, int use_ws, int mode, const uint8_t *f, size_t len,
        int *sent_open, uint64_t *open_at, struct case_result *res) {
    const kismet_external_frame_v3_t *h = (const kismet_external_frame_v3_t *) f;
    uint16_t cmd;

    if (len < sizeof(*h))
        return 0;

    cmd = ntohs(h->pkt_type);

    if (cmd == KIS_EXTERNAL_V3_KDS_NEWSOURCE && mode == MODE_OBSERVE) {
        res->reconnected = 1;
        return 1;
    } else if (cmd == KIS_EXTERNAL_V3_KDS_NEWSOURCE && mode == MODE_PEER_CLOSE) {
        res->newsource = 1;
        return 1;
    } else if (cmd == KIS_EXTERNAL_V3_KDS_NEWSOURCE && mode == MODE_SHORT_FRAME) {
        uint8_t junk[4] = { 0xde, 0xad, 0xbe, 0xef }, wire[16];

        *sent_open = 1;
        *open_at = now_ms();
        send_all(fd, wire, ws_wrap(junk, sizeof(junk), wire));
    } else if (cmd == KIS_EXTERNAL_V3_KDS_NEWSOURCE && mode == MODE_SHORT_V2) {
        /* A v2 header's first 12 bytes, without its command and seqno */
        kismet_external_frame_t stub;
        uint8_t wire[32];

        stub.signature = htonl(KIS_EXTERNAL_PROTO_SIG);
        stub.data_checksum = htonl((uint32_t) KIS_EXTERNAL_V2_SIG << 16 | 2);
        stub.data_sz = 0;

        *sent_open = 1;
        *open_at = now_ms();
        send_all(fd, wire, ws_wrap((const uint8_t *) &stub, sizeof(stub), wire));
    } else if (cmd == KIS_EXTERNAL_V3_KDS_NEWSOURCE && !*sent_open) {
        *sent_open = 1;
        *open_at = now_ms();
        if (send_openreq(fd, use_ws, FIRST_SEQNO, mode == MODE_PIPELINED ? 2 : 1) < 0)
            return 1;
    } else if (cmd == KIS_EXTERNAL_V3_KDS_OPENREPORT) {
        res->reports++;
        if (res->reports == 1) {
            res->t_opened = now_ms();
            res->report_code = ntohs(h->code);
            res->report_seqno = report_seqno(h->data, len - sizeof(*h));

            /* The helper may already be gone; a failed send is fine */
            if (mode == MODE_SEPARATE)
                send_openreq(fd, use_ws, FIRST_SEQNO + 1, 1);
        }
    }

    return 0;
}

/* Pull whole v3 frames out of the stream (TCP) or out of each websocket message; the
 * close deadline modes send CLOSEREQ once the source has been open CLOSEREQ_AFTER_MS */
static int serve_connection(int fd, int use_ws, int mode, struct case_result *res) {
    uint8_t buf[65536];
    size_t used = 0;
    int sent_open = 0;
    uint64_t open_at = 0;
    uint64_t start = now_ms();
    uint64_t deadline = mode == MODE_PING_SILENT || mode == MODE_PING_CLOSING ?
        PING_DEADLINE_MS : CASE_DEADLINE_MS;

    while (now_ms() - start < deadline) {
        struct pollfd pfd = { fd, POLLIN, 0 };
        ssize_t r;
        size_t pos = 0;

        if ((mode == MODE_CLOSE_STUCK || mode == MODE_PING_CLOSING || mode == MODE_CLOSE_BUSY ||
                    mode == MODE_PEER_CLOSE_GRACE) && res->reports > 0 &&
                !res->sent_closereq && now_ms() - res->t_opened >= CLOSEREQ_AFTER_MS) {
            if (send_closereq(fd, use_ws) < 0)
                return -1;
            res->sent_closereq = 1;
            res->t_closereq = now_ms();
        }

        /* Inside the grace, before the helper spins down: a normal close frame over
         * websockets, then the caller closes the socket */
        if (mode == MODE_PEER_CLOSE_GRACE && res->sent_closereq &&
                now_ms() - res->t_closereq >= PEER_CLOSE_AFTER_MS) {
            static const uint8_t ws_close[] = { 0x88, 2, 0x03, 0xe8 };

            if (use_ws)
                send_all(fd, ws_close, sizeof(ws_close));
            res->server_closed = 1;
            res->t_server_close = now_ms();
            return 0;
        }

        if (poll(&pfd, 1, 10) <= 0)
            continue;

        /* A server slower than the capture thread, as over a real link: the queue never
         * empties by itself while the thread keeps sending */
        if (mode == MODE_CLOSE_BUSY && res->sent_closereq)
            usleep(BUSY_READ_PAUSE_US);

        r = recv(fd, buf + used, sizeof(buf) - used, 0);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0) {
            res->closed = 1;
            res->t_closed = now_ms();
            res->close_ms = sent_open ? now_ms() - open_at : 0;
            return 0;
        }
        used += (size_t) r;

        while (1) {
            const uint8_t *p = buf + pos;
            size_t avail = used - pos;
            size_t plen, hlen;

            if (use_ws) {
                uint8_t mask[4];
                uint8_t msg[65536];
                size_t i;
                int opcode;

                if (avail < 2)
                    break;
                opcode = p[0] & 0x0f;
                plen = p[1] & 0x7f;
                hlen = 2;
                if (plen == 126) {
                    if (avail < 4)
                        break;
                    plen = ((size_t) p[2] << 8) | p[3];
                    hlen = 4;
                } else if (plen == 127) {
                    fprintf(stderr, "unexpected 64-bit websocket length\n");
                    return -1;
                }
                if (p[1] & 0x80)
                    hlen += 4;
                if (avail < hlen + plen)
                    break;
                if (p[1] & 0x80) {
                    memcpy(mask, p + hlen - 4, 4);
                    for (i = 0; i < plen; i++)
                        msg[i] = p[hlen + i] ^ mask[i & 3];
                } else {
                    memcpy(msg, p + hlen, plen);
                }
                pos += hlen + plen;

                if (opcode == 0x8) {
                    res->closed = 1;
                    res->t_closed = now_ms();
                    res->close_frame = 1;
                    res->close_ms = sent_open ? now_ms() - open_at : 0;
                    return 0;
                }
                if (opcode == 0x2 && handle_v3(fd, use_ws, mode, msg, plen,
                            &sent_open, &open_at, res))
                    return 0;
            } else {
                const kismet_external_frame_v3_t *h = (const kismet_external_frame_v3_t *) p;

                if (avail < sizeof(*h))
                    break;
                plen = ntohl(h->length);
                if (plen > sizeof(buf) - sizeof(*h)) {
                    fprintf(stderr, "frame too large\n");
                    return -1;
                }
                if (avail < sizeof(*h) + plen)
                    break;
                pos += sizeof(*h) + plen;
                if (handle_v3(fd, use_ws, mode, p, sizeof(*h) + plen, &sent_open, &open_at, res))
                    return 0;
            }
        }

        memmove(buf, buf + pos, used - pos);
        used -= pos;
    }

    return 0;
}

static int wait_child(pid_t pid) {
    uint64_t start = now_ms();
    int status;

    while (now_ms() - start < CHILD_WAIT_MS) {
        pid_t w = waitpid(pid, &status, WNOHANG);

        if (w == pid)
            return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        if (w < 0 && errno != EINTR)
            return -1;
        usleep(20000);
    }

    kill(pid, SIGKILL);
    waitpid(pid, &status, 0);
    return -2;
}

/* The websocket helper first opens and closes a plain connection to check the
 * address answers; skip it */
static int accept_peer(int lfd, int use_tcp, uint64_t deadline_ms) {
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

        if (use_tcp)
            return fd;

        hs = ws_accept_handshake(fd);
        if (hs > 0)
            return fd;

        close(fd);
        if (hs < 0)
            break;
    }

    return -1;
}

/* MODE_UPGRADE_REJECT: refuse the upgrade request with a 403 and close; the helper's
 * reachability probe sends nothing and is skipped.  1 once one was refused. */
static int reject_upgrade(int lfd, uint64_t deadline_ms) {
    static const char resp[] = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";
    uint64_t start = now_ms();

    while (now_ms() - start < deadline_ms) {
        struct pollfd pfd = { lfd, POLLIN, 0 };
        char req[4096];
        size_t used = 0;
        int fd;

        if (poll(&pfd, 1, 100) <= 0)
            continue;

        fd = accept(lfd, NULL, NULL);
        if (fd < 0)
            continue;

        while (used < sizeof(req) - 1) {
            ssize_t r = recv(fd, req + used, sizeof(req) - 1 - used, 0);

            if (r < 0 && errno == EINTR)
                continue;
            if (r <= 0)
                break;
            used += (size_t) r;
            req[used] = 0;
            if (strstr(req, "\r\n\r\n") != NULL)
                break;
        }

        if (used > 0 && strstr(req, "\r\n\r\n") != NULL) {
            send_all(fd, (const uint8_t *) resp, sizeof(resp) - 1);
            close(fd);
            return 1;
        }

        close(fd);
    }

    return 0;
}

static const char *mode_name(int mode) {
    switch (mode) {
        case MODE_PIPELINED:
            return "pipelined";
        case MODE_SEPARATE:
            return "separate";
        case MODE_PEER_CLOSE:
            return "peer close";
        case MODE_SHORT_FRAME:
            return "short frame";
        case MODE_SHORT_V2:
            return "short v2";
        case MODE_PING_SILENT:
            return "ping silent";
        case MODE_CLOSE_STUCK:
            return "close stuck";
        case MODE_PING_CLOSING:
            return "ping timeout while closing";
        case MODE_CLOSE_BUSY:
            return "close stuck, still sending";
        case MODE_PEER_CLOSE_GRACE:
            return "server closes during the grace";
        case MODE_CONNECT_REFUSED:
            return "connect refused";
        case MODE_UPGRADE_REJECT:
            return "upgrade rejected";
        default:
            return "retry";
    }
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

/* The deadline modes: the loop's own ping timeout and close deadline, on either transport */
static void check_deadline(int use_tcp, int mode, const struct case_result *res,
        const char *helper_out) {
    const char *r = strstr(helper_out, "rfo loop rv ");
    int rv = 0;
    int parsed = r != NULL && sscanf(r, "rfo loop rv %d", &rv) == 1;
    long long from_accept = res->closed ? (long long) (res->t_closed - res->t_accept) : -1;
    long long from_closereq = res->closed && res->sent_closereq ?
        (long long) (res->t_closed - res->t_closereq) : -1;

    fprintf(stderr, "%s %s: opened %d, closed %d (close frame %d) at +%lld ms from the connection, "
            "+%lld ms from the CLOSEREQ, loop rv %d, open calls %d\n", use_tcp ? "tcp" : "ws",
            mode_name(mode), res->reports, res->closed, res->close_frame, from_accept,
            from_closereq, rv, res->open_calls);

    CHECK(res->reports == 1);
    CHECK(res->open_calls == 1);
    CHECK(parsed);

    if (mode == MODE_PEER_CLOSE_GRACE) {
        long long exit_ms = res->server_closed && res->t_exit >= res->t_server_close ?
            (long long) (res->t_exit - res->t_server_close) : -1;

        fprintf(stderr, "%s %s: server closed %d, helper gone +%lld ms after\n",
                use_tcp ? "tcp" : "ws", mode_name(mode), res->server_closed, exit_ms);

        /* The server asked for the close, so its going away isn't fatal */
        CHECK(res->sent_closereq);
        CHECK(res->server_closed);
        CHECK(exit_ms >= 0 && exit_ms < PEER_EXIT_MAX_MS);
        CHECK(strstr(helper_out, "FATAL") == NULL);
        CHECK(strstr(helper_out, "did not finish its close") == NULL);
        if (use_tcp) {
            CHECK(log_line_starts(helper_out, "Remote side closed read pipe during the close"));
        } else {
            CHECK(log_line_starts(helper_out, "Datasource websocket closed"));
            CHECK(log_line_starts(helper_out, "Datasource exiting libwebsocket loop"));
        }
        return;
    }

    CHECK(res->closed);

    if (mode == MODE_CLOSE_BUSY) {
        const char *b = strstr(helper_out, "rfo busy sent ");
        unsigned int sent = 0, refused = 0;
        unsigned long long slowest = 0;
        int parsed_b = b != NULL && sscanf(b, "rfo busy sent %u refused %u slowest %llu ms",
                &sent, &refused, &slowest) == 3;

        fprintf(stderr, "%s %s: data sent %u, refused %u, slowest refused send %llu ms\n",
                use_tcp ? "tcp" : "ws", mode_name(mode), sent, refused, slowest);

        /* Spun down at the grace, every later send refused at once, so the queue
         * drains and closes as for an idle capture thread */
        CHECK(res->sent_closereq);
        CHECK(from_closereq >= STUCK_CLOSE_MIN_MS && from_closereq < BUSY_CLOSE_MAX_MS);
        CHECK(strstr(helper_out, "did not finish its close within 1000 ms") != NULL);
        CHECK(strstr(helper_out, "is past its close deadline; refused") != NULL);
        CHECK(strstr(helper_out, "FATAL") == NULL);
        CHECK(rv == 0);
        CHECK(parsed_b);
        CHECK(sent > 0);
        CHECK(refused > 0);
        CHECK(slowest < BUSY_SLOWEST_MAX_MS);
        if (!use_tcp) {
            CHECK(res->close_frame);
            CHECK(log_line_starts(helper_out, "Datasource exiting libwebsocket loop"));
        }
        return;
    }

    if (mode == MODE_CLOSE_STUCK) {
        /* Spun down at the grace, which sends what's queued and closes normally */
        CHECK(res->sent_closereq);
        CHECK(from_closereq >= STUCK_CLOSE_MIN_MS &&
                from_closereq < (use_tcp ? STUCK_TCP_MAX_MS : STUCK_WS_MAX_MS));
        CHECK(strstr(helper_out, "did not finish its close within 1000 ms") != NULL);
        CHECK(strstr(helper_out, "FATAL") == NULL);
        CHECK(rv == 0);
        if (!use_tcp) {
            CHECK(res->close_frame);
            CHECK(log_line_starts(helper_out, "Datasource exiting libwebsocket loop"));
        }
        return;
    }

    /* The ping timeout, during a close or not: fatal, -1, and no close frame */
    CHECK(from_accept >= PING_CLOSE_MIN_MS && from_accept < PING_CLOSE_MAX_MS);
    CHECK(strstr(helper_out, "did not get PING from Kismet for over 15 seconds") != NULL);
    CHECK(strstr(helper_out, "did not finish its close") == NULL);
    CHECK(rv == -1);
    if (mode == MODE_PING_CLOSING)
        CHECK(res->sent_closereq);
    if (!use_tcp) {
        CHECK(!res->close_frame);
        CHECK(strstr(helper_out, "FATAL:  Datasource exiting libwebsocket loop") != NULL);
        CHECK(!log_line_starts(helper_out, "Datasource exiting libwebsocket loop"));
    }
}

/* A websocket connection that never came up is fatal however it failed: at once (nothing
 * listening) or through lws's connection error (the upgrade refused) */
static void check_connect_failed(int mode, int rejected, const struct case_result *res,
        const char *helper_out) {
    fprintf(stderr, "ws %s: upgrade refused %d, helper exit %d\n", mode_name(mode), rejected,
            res->open_calls);

    CHECK(res->open_calls == 0);
    if (mode == MODE_UPGRADE_REJECT) {
        CHECK(rejected);
        CHECK(strstr(helper_out, "FATAL: Datasource could not connect websocket") != NULL);
    } else {
        CHECK(strstr(helper_out, "FATAL: Could not connect to remote host") != NULL);
    }
    CHECK(strstr(helper_out, "FATAL:  Datasource exiting libwebsocket loop") != NULL);
    CHECK(!log_line_starts(helper_out, "Datasource exiting libwebsocket loop"));
}

/* The end of what the helper wrote to stderr, echoed into this log */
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

static void run_case(int use_tcp, int mode) {
    struct sockaddr_in sin;
    socklen_t slen = sizeof(sin);
    struct case_result res;
    FILE *helper_log;
    char helper_out[HELPER_LOG_MAX];
    int lfd, fd = -1;
    pid_t pid;

    memset(&res, 0, sizeof(res));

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

    /* Nothing listening on the port the helper is given */
    if (mode == MODE_CONNECT_REFUSED) {
        close(lfd);
        lfd = -1;
    }

    helper_log = tmpfile();
    CHECK(helper_log != NULL);

    fflush(NULL);
    pid = fork();
    if (pid == 0) {
        if (lfd >= 0)
            close(lfd);
        if (helper_log != NULL)
            dup2(fileno(helper_log), STDERR_FILENO);
        run_helper(ntohs(sin.sin_port), use_tcp, mode);
    }
    CHECK(pid > 0);
    if (pid < 0) {
        if (lfd >= 0)
            close(lfd);
        if (helper_log != NULL)
            fclose(helper_log);
        return;
    }

    if (mode == MODE_CONNECT_REFUSED || mode == MODE_UPGRADE_REJECT) {
        int rejected = mode == MODE_UPGRADE_REJECT ? reject_upgrade(lfd, CASE_DEADLINE_MS) : 0;

        if (lfd >= 0)
            close(lfd);
        res.open_calls = wait_child(pid);
        read_helper_log(helper_log, helper_out, sizeof(helper_out));
        check_connect_failed(mode, rejected, &res, helper_out);
        return;
    }

    fd = accept_peer(lfd, use_tcp, CASE_DEADLINE_MS);
    res.t_accept = now_ms();
    CHECK(fd >= 0);
    if (fd >= 0) {
        serve_connection(fd, !use_tcp, mode, &res);
        close(fd);
    }

    /* The helper's supervisor connects again after its 5 s backoff; the connection
     * it makes closes when this side does */
    if (mode == MODE_RETRY && res.closed) {
        fd = accept_peer(lfd, use_tcp, RETRY_WAIT_MS);
        if (fd >= 0) {
            serve_connection(fd, !use_tcp, MODE_OBSERVE, &res);
            kill(pid, SIGKILL);
            close(fd);
        }
    }
    close(lfd);

    res.open_calls = wait_child(pid);
    res.t_exit = now_ms();
    read_helper_log(helper_log, helper_out, sizeof(helper_out));

    if (deadline_mode(mode)) {
        check_deadline(use_tcp, mode, &res, helper_out);
        return;
    }

    fprintf(stderr, "%s %s: reports %d code %d seqno %u closed %d (close frame %d) after %llu ms, "
            "open calls %d, reconnected %d\n", use_tcp ? "tcp" : "ws", mode_name(mode),
            res.reports, res.report_code, res.report_seqno, res.closed, res.close_frame,
            (unsigned long long) res.close_ms, res.open_calls, res.reconnected);

    /* The server going away is fatal to the helper; its own close after a
     * spindown is still reported, without FATAL */
    if (mode == MODE_PEER_CLOSE) {
        CHECK(res.newsource);
        CHECK(res.open_calls == 0);
        CHECK(strstr(helper_out, "FATAL: Datasource websocket closed") != NULL);
        CHECK(strstr(helper_out, "FATAL:  Datasource exiting libwebsocket loop") != NULL);
        return;
    }
    /* An error spindown drains and closes like a graceful one; the reason is fatal */
    if (mode == MODE_SHORT_FRAME || mode == MODE_SHORT_V2) {
        CHECK(res.closed);
        CHECK(res.open_calls == 0);
        CHECK(strstr(helper_out, "FATAL: Capture source") != NULL);
        CHECK(strstr(helper_out, mode == MODE_SHORT_FRAME ? "too short for a Kismet header" :
                    "too short for a v2 header") != NULL);
        CHECK(strstr(helper_out, "Datasource exiting libwebsocket loop") != NULL);
        CHECK(strstr(helper_out, "FATAL:  Datasource exiting libwebsocket loop") == NULL);
        return;
    }
    if (mode != MODE_RETRY) {
        CHECK(strstr(helper_out, "FATAL") == NULL);
        if (!use_tcp)
            CHECK(strstr(helper_out, "Datasource exiting libwebsocket loop") != NULL);
    }

    CHECK(res.reports == 1);
    CHECK(res.report_code == 0);
    CHECK(res.report_seqno == FIRST_SEQNO);
    CHECK(res.closed);
    if (!use_tcp)
        CHECK(res.close_frame);
    CHECK(res.close_ms < 3000);
    if (mode == MODE_RETRY)
        CHECK(res.reconnected);
    else
        CHECK(res.open_calls == 1);
}

/* { use_tcp, mode }, numbered from 0 for the command line */
static const int run_cases[][2] = {
    { 0, MODE_PIPELINED },
    { 0, MODE_SEPARATE },
    { 0, MODE_RETRY },
    { 0, MODE_PEER_CLOSE },
    { 0, MODE_SHORT_FRAME },
    { 0, MODE_SHORT_V2 },
    { 1, MODE_PIPELINED },
    { 1, MODE_SEPARATE },
    { 1, MODE_RETRY },
    { 0, MODE_PING_SILENT },
    { 1, MODE_PING_SILENT },
    { 0, MODE_CLOSE_STUCK },
    { 1, MODE_CLOSE_STUCK },
    { 0, MODE_PING_CLOSING },
    { 1, MODE_PING_CLOSING },
    { 0, MODE_CLOSE_BUSY },
    { 1, MODE_CLOSE_BUSY },
    { 0, MODE_PEER_CLOSE_GRACE },
    { 1, MODE_PEER_CLOSE_GRACE },
    { 0, MODE_CONNECT_REFUSED },
    { 0, MODE_UPGRADE_REJECT },
};
#define CASE_COUNT ((long) (sizeof(run_cases) / sizeof(run_cases[0])))

int main(int argc, char **argv) {
    long c;
    int i;

    if (getenv(ENV_HELPER) != NULL)
        run_helper_main(argc, argv);

    signal(SIGPIPE, SIG_IGN);

    if (argc > 1) {
        for (i = 1; i < argc; i++) {
            char *end = NULL;

            c = strtol(argv[i], &end, 10);
            if (end == argv[i] || *end != 0 || c < 0 || c >= CASE_COUNT) {
                fprintf(stderr, "remote_failed_open_test: no case '%s'\n", argv[i]);
                return 2;
            }
            run_case(run_cases[c][0], run_cases[c][1]);
        }
    } else {
        for (c = 0; c < CASE_COUNT; c++)
            run_case(run_cases[c][0], run_cases[c][1]);
    }

    if (failures) {
        fprintf(stderr, "remote_failed_open_test: %d failures\n", failures);
        return 1;
    }

    fprintf(stderr, "remote_failed_open_test: PASS\n");
    return 0;
}
