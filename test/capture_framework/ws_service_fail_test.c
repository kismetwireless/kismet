/* A websocket helper whose lws_service fails stops servicing the context and exits,
 * where it used to call lws_service again forever at full CPU, so its retry monitor
 * never reconnected.  The failure is fatal unless the helper was already spinning
 * down or closing; a normal close never reports it.
 *
 *   tools/unit.sh <tree> test/capture_framework/ws_service_fail_test.c --set framework \
 *       --cflags -DHAVE_LIBWEBSOCKETS --libs "-llzma -lwebsockets -lcrypto -ldl"
 *
 * The test defines lws_service itself: the framework's call binds to it at link time,
 * and it reaches the library's through dlsym(RTLD_NEXT).  When its trigger holds it
 * returns -1 without calling the library.  The test is the server: it listens on
 * loopback, forks a helper built on the framework (its exit code is 40 plus the number
 * of failed calls) and answers the websocket handshake.
 */

#define _GNU_SOURCE 1

#include <arpa/inet.h>
#include <dlfcn.h>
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

#ifdef __linux__
#include <sys/prctl.h>
#endif

#include <openssl/evp.h>

#include "capture_framework.h"
#include "mpack/mpack.h"

static int failures = 0;

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

#define CASE_DEADLINE_MS    6000
#define CHILD_WAIT_MS       10000
#define RETRY_WAIT_MS       12000
#define REAP_WAIT_MS        5000
#define CLOSE_MAX_MS        3000

/* Helper exit codes: 40 plus the failed calls, so a stray exit(1) can't pass */
#define EXIT_BASE           40
#define EXIT_COUNT_MAX      50
#define EXIT_SPIN           97
#define EXIT_NO_REAL        98
#define SPIN_CALLS          1000

/* Server side of each case */
#define CASE_ESTABLISHED    0
#define CASE_SPUN           1
#define CASE_RETRY          2
#define CASE_CONTROL_PEER   3
#define CASE_CONTROL_OWN    4

#define HELPER_LOG_MAX      16384

/* Helper side */

/* Which state makes the wrapper fail: none, once established, once spinning down */
#define ENV_HELPER          "WSF_HELPER"
#define ENV_TRIGGER         "WSF_TRIGGER"

static unsigned int svc_failed = 0;
static unsigned int svc_real = 0;

typedef int (*lws_service_fn)(struct lws_context *, int);

int lws_service(struct lws_context *context, int timeout_ms) {
    static lws_service_fn real = NULL;
    static const char *trigger = NULL;
    kis_capture_handler_t *caph;
    int fail = 0;

    if (real == NULL) {
        real = (lws_service_fn) dlsym(RTLD_NEXT, "lws_service");
        if (real == NULL) {
            fprintf(stderr, "svcwrap: no lws_service after this program: %s\n", dlerror());
            _exit(EXIT_NO_REAL);
        }
        trigger = getenv(ENV_TRIGGER);
        if (trigger == NULL)
            trigger = "none";
    }

    caph = context != NULL ? (kis_capture_handler_t *) lws_context_user(context) : NULL;

    /* Called on the service thread, which also writes lwsestablished */
    if (caph != NULL && strcmp(trigger, "established") == 0)
        fail = caph->lwsestablished;
    else if (caph != NULL && strcmp(trigger, "spun") == 0)
        fail = caph->spindown;

    if (!fail) {
        svc_real++;
        return real(context, timeout_ms);
    }

    if (++svc_failed >= SPIN_CALLS) {
        fprintf(stderr, "svcfail spin\n");
        _exit(EXIT_SPIN);
    }

    return -1;
}

static int test_probe_cb(kis_capture_handler_t *caph, uint32_t seqno, char *definition,
        char *msg, char **uuid, cf_params_interface_t **ret_interface,
        cf_params_spectrum_t **ret_spectrum) {
    *uuid = strdup("5FE308BD-0000-0000-0000-020000000002");
    return 1;
}

/* Refused, which spins the helper down */
static int test_open_cb(kis_capture_handler_t *caph, uint32_t seqno, char *definition,
        char *msg, uint32_t *dlt, char **uuid, cf_params_interface_t **ret_interface,
        cf_params_spectrum_t **ret_spectrum) {
    *dlt = 0;
    snprintf(msg, STATUS_MAX, "test open refused");
    return -1;
}

static void run_helper_main(int argc, char **argv) {
    kis_capture_handler_t *caph;

    caph = cf_handler_init("wsservicefailtest");
    if (caph == NULL)
        _exit(100);

    cf_handler_set_probe_cb(caph, test_probe_cb);
    cf_handler_set_open_cb(caph, test_open_cb);

    if (cf_handler_parse_opts(caph, argc, argv) != 2)
        _exit(101);

    cf_handler_remote_capture(caph);
    cf_handler_loop(caph);
    cf_handler_shutdown(caph);

    fprintf(stderr, "svcwrap real %u failed %u\n", svc_real, svc_failed);

    /* The framework leaves the websocket context to process exit */
    _exit(EXIT_BASE + (int) (svc_failed > EXIT_COUNT_MAX ? EXIT_COUNT_MAX : svc_failed));
}

static void run_helper(int port, const char *trigger, int retry) {
    char connect[64];
    char *argv[12];
    int argc = 0;

    setenv(ENV_HELPER, "1", 1);
    setenv(ENV_TRIGGER, trigger, 1);

    snprintf(connect, sizeof(connect), "127.0.0.1:%d", port);

    argv[argc++] = "ws_service_fail_test";
    argv[argc++] = "--connect";
    argv[argc++] = connect;
    argv[argc++] = "--source";
    argv[argc++] = "fail:name=test";
    if (!retry)
        argv[argc++] = "--disable-retry";
    argv[argc++] = "--user";
    argv[argc++] = "test";
    argv[argc++] = "--password";
    argv[argc++] = "test";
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
    int newsource;
    int closed;
    int close_frame;
    uint64_t close_ms;
    int reconnected;
    int code;
    unsigned int real_calls;
};

/* After NEWSOURCE: the spun and own-close cases send an OPENREQ the helper refuses;
 * the peer-close control closes from this side */
static int on_newsource(int fd, int c) {
    uint8_t frame[256], wire[512];
    size_t flen;

    if (c == CASE_SPUN || c == CASE_CONTROL_OWN) {
        flen = v3_openreq(frame, sizeof(frame), 100);
        if (flen == 0)
            return -1;
        return send_all(fd, wire, ws_wrap(frame, flen, wire));
    }

    if (c == CASE_CONTROL_PEER) {
        static const uint8_t close_frame[] = { 0x88, 0x02, 0x03, 0xe8 };
        return send_all(fd, close_frame, sizeof(close_frame));
    }

    return 0;
}

/* Read websocket frames until the helper closes or sends a close frame */
static int serve_connection(int fd, int c, struct case_result *res) {
    uint8_t buf[65536];
    size_t used = 0;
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
            res->close_ms = now_ms() - start;
            return 0;
        }
        used += (size_t) r;

        while (1) {
            const uint8_t *p = buf + pos;
            size_t avail = used - pos;
            size_t plen, hlen;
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

            /* Only the opcode and the v3 command matter; the mask covers the payload */
            if (opcode == 0x8) {
                res->closed = 1;
                res->close_frame = 1;
                res->close_ms = now_ms() - start;
                return 0;
            } else if (opcode == 0x2 && plen >= sizeof(kismet_external_frame_v3_t)) {
                kismet_external_frame_v3_t h;
                size_t i;

                for (i = 0; i < sizeof(h); i++)
                    ((uint8_t *) &h)[i] = p[hlen + i] ^ ((p[1] & 0x80) ? p[hlen - 4 + (i & 3)] : 0);

                if (ntohs(h.pkt_type) == KIS_EXTERNAL_V3_KDS_NEWSOURCE) {
                    res->newsource = 1;
                    if (on_newsource(fd, c) < 0)
                        return -1;
                }
            }
            pos += hlen + plen;
        }

        memmove(buf, buf + pos, used - pos);
        used -= pos;
    }

    return 0;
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
static int accept_peer(int lfd, uint64_t deadline_ms) {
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

        hs = ws_accept_handshake(fd);
        if (hs > 0)
            return fd;

        close(fd);
        if (hs < 0)
            break;
    }

    return -1;
}

static const char *case_name(int c) {
    switch (c) {
        case CASE_ESTABLISHED:
            return "established";
        case CASE_SPUN:
            return "spun";
        case CASE_RETRY:
            return "retry";
        case CASE_CONTROL_PEER:
            return "control peer close";
        default:
            return "control own close";
    }
}

static const char *case_trigger(int c) {
    switch (c) {
        case CASE_ESTABLISHED:
        case CASE_RETRY:
            return "established";
        case CASE_SPUN:
            return "spun";
        default:
            return "none";
    }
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

static void run_case(int c) {
    struct sockaddr_in sin;
    socklen_t slen = sizeof(sin);
    struct case_result res;
    FILE *helper_log;
    char helper_out[HELPER_LOG_MAX];
    const char *real;
    int lfd, fd = -1, left;
    pid_t pid;

    memset(&res, 0, sizeof(res));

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

    helper_log = tmpfile();
    CHECK(helper_log != NULL);

    fflush(NULL);
    pid = fork();
    if (pid == 0) {
        setpgid(0, 0);
        close(lfd);
        if (helper_log != NULL)
            dup2(fileno(helper_log), STDERR_FILENO);
        run_helper(ntohs(sin.sin_port), case_trigger(c), c == CASE_RETRY);
    }
    CHECK(pid > 0);
    if (pid < 0) {
        close(lfd);
        if (helper_log != NULL)
            fclose(helper_log);
        return;
    }
    /* Both sides, so kill_group can't race the child's own call */
    setpgid(pid, pid);

    fd = accept_peer(lfd, CASE_DEADLINE_MS);
    CHECK(fd >= 0);
    if (fd >= 0) {
        serve_connection(fd, c, &res);
        close(fd);
    }

    /* The monitor connects again after its 5 s backoff */
    if (c == CASE_RETRY && res.closed) {
        /* The new capture process fails at once too, before its NEWSOURCE goes out */
        fd = accept_peer(lfd, RETRY_WAIT_MS);
        if (fd >= 0) {
            res.reconnected = 1;
            close(fd);
        }
        res.code = -3;
    } else {
        res.code = peek_exit(pid, CHILD_WAIT_MS);
    }
    close(lfd);

    left = kill_group(pid);
    read_helper_log(helper_log, helper_out, sizeof(helper_out));

    real = strstr(helper_out, "svcwrap real ");
    if (real != NULL)
        sscanf(real, "svcwrap real %u", &res.real_calls);

    fprintf(stderr, "%s: exit %d newsource %d closed %d (close frame %d) after %llu ms, "
            "reconnected %d, real calls %u, unreaped %d\n", case_name(c), res.code,
            res.newsource, res.closed, res.close_frame, (unsigned long long) res.close_ms,
            res.reconnected, res.real_calls, left);

    CHECK(left == 0);
    CHECK(strstr(helper_out, "svcfail spin") == NULL);

    if (res.code == EXIT_NO_REAL) {
        fprintf(stderr, "FAIL %s: the wrapper could not find the library's lws_service\n",
                case_name(c));
        failures++;
        return;
    }

    switch (c) {
        case CASE_ESTABLISHED:
            CHECK(res.code == EXIT_BASE + 1);
            CHECK(strstr(helper_out, "FATAL: Datasource websocket service failed") != NULL);
            CHECK(strstr(helper_out, "FATAL:  Datasource exiting libwebsocket loop") != NULL);
            CHECK(res.closed);
            CHECK(res.close_ms < CLOSE_MAX_MS);
            break;
        case CASE_SPUN:
            /* Spindown reaches a service call through lws_cancel_service, EVENT_WAIT_CANCELLED
             * and WRITEABLE; anything that sets shutdown directly removes that window */
            if (res.code == EXIT_BASE) {
                fprintf(stderr, "FAIL spun: precondition: lws_service was never called while "
                        "spinning down, so the case tested nothing\n");
                failures++;
                break;
            }
            CHECK(res.code == EXIT_BASE + 1);
            CHECK(res.newsource);
            CHECK(strstr(helper_out, "Datasource websocket service failed") != NULL);
            CHECK(strstr(helper_out, "FATAL") == NULL);
            CHECK(strstr(helper_out, "Datasource exiting libwebsocket loop") != NULL);
            CHECK(res.closed);
            CHECK(res.close_ms < CLOSE_MAX_MS);
            break;
        case CASE_RETRY:
            CHECK(res.reconnected);
            CHECK(strstr(helper_out, "FATAL: Datasource websocket service failed") != NULL);
            break;
        case CASE_CONTROL_PEER:
            CHECK(res.code == EXIT_BASE);
            CHECK(res.real_calls > 0);
            CHECK(res.newsource);
            CHECK(strstr(helper_out, "FATAL: Datasource websocket closed") != NULL);
            CHECK(strstr(helper_out, "service failed") == NULL);
            break;
        case CASE_CONTROL_OWN:
            CHECK(res.code == EXIT_BASE);
            CHECK(res.real_calls > 0);
            CHECK(res.newsource);
            CHECK(res.close_frame);
            CHECK(strstr(helper_out, "FATAL") == NULL);
            CHECK(strstr(helper_out, "Datasource exiting libwebsocket loop") != NULL);
            break;
    }
}

int main(int argc, char **argv) {
    if (getenv(ENV_HELPER) != NULL)
        run_helper_main(argc, argv);

    signal(SIGPIPE, SIG_IGN);

#ifdef __linux__
    /* Capture processes orphaned by kill_group come back here to be reaped */
    if (prctl(PR_SET_CHILD_SUBREAPER, 1) != 0)
        fprintf(stderr, "warning: no child subreaper: %s\n", strerror(errno));
#endif

    run_case(CASE_ESTABLISHED);
    run_case(CASE_SPUN);
    run_case(CASE_RETRY);
    run_case(CASE_CONTROL_PEER);
    run_case(CASE_CONTROL_OWN);

    if (failures) {
        fprintf(stderr, "ws_service_fail_test: %d failures\n", failures);
        return 1;
    }

    fprintf(stderr, "ws_service_fail_test: PASS\n");
    return 0;
}
