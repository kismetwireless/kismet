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
 */

#define _GNU_SOURCE 1

#include <arpa/inet.h>
#include <errno.h>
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

/* The tail of the helper's stderr */
#define HELPER_LOG_MAX      16384

/* Helper side */

static int open_calls = 0;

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

    snprintf(msg, STATUS_MAX, "test open failure %d", open_calls);
    return -1;
}

/* Set in the helper, so a capture process its retry monitor starts by running this
 * binary again runs the helper too */
#define ENV_HELPER "RFO_HELPER"

static void run_helper_main(int argc, char **argv) {
    kis_capture_handler_t *caph;

    caph = cf_handler_init("remotefailtest");
    if (caph == NULL)
        _exit(100);

    cf_handler_set_probe_cb(caph, test_probe_cb);
    cf_handler_set_open_cb(caph, test_open_cb);

    if (cf_handler_parse_opts(caph, argc, argv) != 2)
        _exit(101);

    cf_handler_remote_capture(caph);
    cf_handler_loop(caph);
    cf_handler_shutdown(caph);

    /* The framework leaves the websocket context to process exit */
    _exit(open_calls);
}

static void run_helper(int port, int use_tcp, int retry) {
    char connect[64];
    char *argv[12];
    int argc = 0;

    setenv(ENV_HELPER, "1", 1);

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
};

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
            res->report_code = ntohs(h->code);
            res->report_seqno = report_seqno(h->data, len - sizeof(*h));

            /* The helper may already be gone; a failed send is fine */
            if (mode == MODE_SEPARATE)
                send_openreq(fd, use_ws, FIRST_SEQNO + 1, 1);
        }
    }

    return 0;
}

/* Pull whole v3 frames out of the stream (TCP) or out of each websocket message */
static int serve_connection(int fd, int use_ws, int mode, struct case_result *res) {
    uint8_t buf[65536];
    size_t used = 0;
    int sent_open = 0;
    uint64_t open_at = 0;
    uint64_t start = now_ms();

    while (now_ms() - start < CASE_DEADLINE_MS) {
        struct pollfd pfd = { fd, POLLIN, 0 };
        ssize_t r;
        size_t pos = 0;

        if (poll(&pfd, 1, 100) <= 0)
            continue;

        r = recv(fd, buf + used, sizeof(buf) - used, 0);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0) {
            res->closed = 1;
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
        default:
            return "retry";
    }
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

    lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(lfd >= 0);
    if (lfd < 0)
        return;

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

    helper_log = tmpfile();
    CHECK(helper_log != NULL);

    fflush(NULL);
    pid = fork();
    if (pid == 0) {
        close(lfd);
        if (helper_log != NULL)
            dup2(fileno(helper_log), STDERR_FILENO);
        run_helper(ntohs(sin.sin_port), use_tcp, mode == MODE_RETRY);
    }
    CHECK(pid > 0);
    if (pid < 0) {
        close(lfd);
        if (helper_log != NULL)
            fclose(helper_log);
        return;
    }

    fd = accept_peer(lfd, use_tcp, CASE_DEADLINE_MS);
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
    read_helper_log(helper_log, helper_out, sizeof(helper_out));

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

int main(int argc, char **argv) {
    if (getenv(ENV_HELPER) != NULL)
        run_helper_main(argc, argv);

    signal(SIGPIPE, SIG_IGN);

    run_case(0, MODE_PIPELINED);
    run_case(0, MODE_SEPARATE);
    run_case(0, MODE_RETRY);
    run_case(0, MODE_PEER_CLOSE);
    run_case(0, MODE_SHORT_FRAME);
    run_case(0, MODE_SHORT_V2);
    run_case(1, MODE_PIPELINED);
    run_case(1, MODE_SEPARATE);
    run_case(1, MODE_RETRY);

    if (failures) {
        fprintf(stderr, "remote_failed_open_test: %d failures\n", failures);
        return 1;
    }

    fprintf(stderr, "remote_failed_open_test: PASS\n");
    return 0;
}
