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

    Selftest for the server going away under a running cellqmi helper.  Runs
    the real main(), capture framework included, in a child: this process is
    its server, over a pair of pipes, and its modem, on a pty.  The server
    ends at a chosen request, and the helper must end too, with its client id
    given back.
*/

#define _GNU_SOURCE

#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <termios.h>

#include "../capture_framework.h"
#include "qmi_node.h"

/* The pty stands in for a control node, and the source is opened without a
 * server's open request; everything else is the helper's own */
static int loop_opened(kis_capture_handler_t *caph);
#define qmi_node_path_ok(path) ((void) (path), 1)
#define cf_handler_loop(caph) loop_opened(caph)
#define main cellqmi_helper_main
#include "capture_cell_qmi.c"
#undef main
#undef cf_handler_loop

static int failures = 0;

#define CHECK(cond, ...) do {                                              \
    if (!(cond)) {                                                         \
        printf("FAIL %s:%d: ", __FILE__, __LINE__);                        \
        printf(__VA_ARGS__);                                               \
        printf("\n");                                                      \
        failures++;                                                        \
    }                                                                      \
} while (0)

/* The client id the fake modem grants */
#define FAKE_CID 8
/* How long the grant takes when the server ends during the open */
#define GRANT_DELAY_MS 300
/* A helper still there this long after its server is stuck: the most it has
 * left to do is one request (CELLQMI_TIMEOUT_MS) and the close */
#define EXIT_MAX_MS 8000

static char g_definition[256];

static int loop_opened(kis_capture_handler_t *caph) {
    char msg[STATUS_MAX] = "";
    uint32_t dlt = 0;
    char *uuid = NULL;
    cf_params_interface_t *iface = NULL;
    cf_params_spectrum_t *spec = NULL;

    if (open_callback(caph, 1, g_definition, msg, &dlt, &uuid, &iface, &spec) != 1 ||
        cf_handler_launch_capture_thread(caph) != 1) {
        printf("FAIL: the helper did not open: %s\n", msg);
        fflush(stdout);
        _exit(2);
    }

    return cf_handler_loop(caph);
}

typedef struct {
    int exited;             /* on its own, with status 0 */
    long exit_ms;           /* after the server ended, -1 if it never did */
    int allocs, releases;   /* client id requests and releases */
    int released_cid;
    int polls;              /* requests for cell data */
} result_t;

static void node_write(int fd, const uint8_t *b, size_t n) {
    if (write(fd, b, n) != (ssize_t) n) {
        printf("FAIL: the fake node could not write\n");
        failures++;
    }
}

/* A successful response: in CTL it names a NAS client id, granted or released */
static void qmi_reply(int fd, const qmux_msg_t *req) {
    static const uint8_t tlv[] = {
        0x02, 4, 0, 0, 0, 0, 0, 0x01, 2, 0, QMI_SVC_NAS, FAKE_CID,
    };
    const int ctl = req->service == QMI_SVC_CTL;
    uint8_t f[64];
    const size_t n = qmux_build(f, sizeof(f), req->service, req->client, req->tid,
                                req->msg_id, tlv, ctl ? sizeof(tlv) : 7);

    f[3] = 0x80;                /* from the service */
    f[6] = ctl ? 0x01 : 0x02;   /* response */
    node_write(fd, f, n);
}

static uint8_t *le32(uint8_t *p, uint32_t v) {
    for (int i = 0; i < 4; i++)
        *p++ = (uint8_t) (v >> (8 * i));
    return p;
}

/* Answer the MBIM query `req`: DEVICE_SERVICES with every native cell read and
 * no QMI, anything else with a failure */
static void mbim_reply(int fd, const uint8_t *req) {
    const int devsvc = req[36] == MBIM_CID_DEVICE_SERVICES;
    const uint32_t info_len = devsvc ? 8 + 2 * 8 + 32 + 36 : 0;
    uint8_t f[256], *p = f;

    p = le32(p, MBIM_COMMAND_DONE);
    p = le32(p, 48 + info_len);
    memcpy(p, req + 8, 4);      /* its transaction id */
    p = le32(p + 4, 1);         /* one fragment */
    p = le32(p, 0);
    memcpy(p, req + 20, 20);    /* its service and CID */
    p = le32(p + 20, devsvc ? 0 : 2);
    p = le32(p, info_len);

    if (devsvc) {
        p = le32(p, 2);         /* services, each at an offset with a size */
        p = le32(p, 0);
        p = le32(p, 24);
        p = le32(p, 32);
        p = le32(p, 56);
        p = le32(p, 36);
        memcpy(p, mbim_uuid_ms_basic_connect_ext, 16);
        p = le32(le32(le32(p + 16, 0), 0), 1);
        p = le32(p, MBIM_CID_BASE_STATIONS);
        memcpy(p, mbim_uuid_atds, 16);
        p = le32(le32(le32(p + 16, 0), 0), 2);
        p = le32(le32(p, MBIM_CID_ATDS_SIGNAL), MBIM_CID_ATDS_LOCATION);
    }

    node_write(fd, f, (size_t) (p - f));
}

/* Run a helper on a fresh fake node, and end its server when the modem gets
 * the request `end_msg` (a QMI message id, or an MBIM CID).  The modem answers
 * every request but that one, whose answer comes GRANT_DELAY_MS later if it is
 * for a client id, and otherwise never. */
static result_t run(const char *options, int mbim, uint16_t end_msg) {
    result_t res = { 0 };
    struct termios tio;
    int to[2], from[2];

    const int master = posix_openpt(O_RDWR | O_NOCTTY);
    if (master < 0 || grantpt(master) < 0 || unlockpt(master) < 0 || pipe(to) < 0 ||
        pipe(from) < 0) {
        printf("FAIL: cannot make a pty and pipes\n");
        failures++;
        return res;
    }
    snprintf(g_definition, sizeof(g_definition), "cellqmi:device=%s,open=direct,%s",
             ptsname(master), options);
    /* Held open here too, so the pty keeps its settings */
    const int slave = open(ptsname(master), O_RDWR | O_NOCTTY);
    if (slave < 0 || tcgetattr(slave, &tio) < 0) {
        printf("FAIL: cannot open the pty slave\n");
        failures++;
        return res;
    }
    cfmakeraw(&tio);
    tcsetattr(slave, TCSANOW, &tio);

    fflush(stdout);
    const pid_t pid = fork();
    if (pid == 0) {
        char name[] = "kismet_cap_cell_qmi", in_fd[32], out_fd[32];
        char *argv[] = { name, in_fd, out_fd, NULL };

        close(master);
        close(slave);
        close(to[1]);
        close(from[0]);
        snprintf(in_fd, sizeof(in_fd), "--in-fd=%d", to[0]);
        snprintf(out_fd, sizeof(out_fd), "--out-fd=%d", from[1]);
        dup2(open("/dev/null", O_WRONLY), STDERR_FILENO);
        exit(cellqmi_helper_main(3, argv));
    }
    close(to[0]);
    close(from[1]);

    uint8_t in[4096];
    size_t inlen = 0;
    int status = 0, gone = 0, granting = 0;
    qmux_msg_t grant = { 0 };
    long ended_at = 0;
    const long start = now_ms();

    while (!gone) {
        /* Before the read, so the last thing a helper sent is still read */
        gone = waitpid(pid, &status, WNOHANG) == pid;
        const long now = now_ms();

        if (!gone && now - (ended_at != 0 ? ended_at : start) > EXIT_MAX_MS) {
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
            break;
        }

        if (granting && now - ended_at >= GRANT_DELAY_MS) {
            qmi_reply(master, &grant);
            granting = 0;
        }

        struct pollfd p = { .fd = master, .events = POLLIN };
        if (poll(&p, 1, 20) > 0) {
            const ssize_t r = read(master, in + inlen, sizeof(in) - inlen);
            if (r > 0)
                inlen += (size_t) r;
        }

        for (;;) {
            int bad = 0, end = 0;
            const size_t fl = mbim ? mbim_frame_len(in, inlen, &bad) :
                qmux_frame_len(in, inlen, &bad);
            qmux_msg_t m;

            if (bad || fl == 0 || fl > inlen)
                break;

            if (mbim) {
                res.polls += in[36] != MBIM_CID_DEVICE_SERVICES;
                end = in[36] == end_msg;
                if (!end)
                    mbim_reply(master, in);
            } else if (qmux_parse(in, fl, &m)) {
                end = m.msg_id == end_msg;
                res.polls += m.service == QMI_SVC_NAS;
                if (m.msg_id == QMI_CTL_GET_CLIENT_ID) {
                    res.allocs++;
                    granting = end;
                    grant = m;
                } else if (m.msg_id == QMI_CTL_RELEASE_CLIENT_ID) {
                    res.releases++;
                    res.released_cid = in[fl - 1];
                }
                if (!end)
                    qmi_reply(master, &m);
            }
            memmove(in, in + fl, inlen - fl);
            inlen -= fl;

            /* The server is gone: both its ends close */
            if (end && ended_at == 0) {
                close(to[1]);
                close(from[0]);
                ended_at = now_ms();
            }
        }
    }

    res.exit_ms = ended_at != 0 ? now_ms() - ended_at : -1;
    res.exited = ended_at != 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    if (ended_at == 0) {
        close(to[1]);
        close(from[0]);
    }
    close(slave);
    close(master);
    return res;
}

int main(void) {
    char tmp[] = "/tmp/test_cellqmi_server.XXXXXX";

    if (mkdtemp(tmp) == NULL) {
        printf("FAIL: mkdtemp\n");
        return 1;
    }
    /* No ~/.kismet to record client ids in, no /proc to look for holders in */
    setenv("HOME", tmp, 1);
    qmi_node_set_root(tmp);

    result_t r = run("framing=qmux", 0, QMI_NAS_GET_SYSTEM_INFO);
    CHECK(r.exited, "poll: the helper ends after its server (%ld ms)", r.exit_ms);
    CHECK(r.polls == 1, "poll: it sends no more of the poll (%d requests)", r.polls);
    CHECK(r.allocs == 1 && r.releases == 1 && r.released_cid == FAKE_CID,
          "poll: its client id is given back (%d of %d, id %d)", r.releases, r.allocs,
          r.released_cid);

    r = run("framing=qmux", 0, QMI_NAS_GET_SIGNAL_INFO);
    CHECK(r.exited, "poll's end: the helper ends after its server (%ld ms)", r.exit_ms);
    CHECK(r.polls == 3, "poll's end: with a server, a whole poll goes out (%d requests)",
          r.polls);
    CHECK(r.releases == 1, "poll's end: its client id is given back");

    r = run("framing=qmux", 0, QMI_CTL_GET_CLIENT_ID);
    CHECK(r.exited, "open: the helper ends after its server (%ld ms)", r.exit_ms);
    CHECK(r.allocs == 1 && r.releases == 1 && r.released_cid == FAKE_CID,
          "open: a client id granted after the server ended is given back (%d of %d, id %d)",
          r.releases, r.allocs, r.released_cid);
    CHECK(r.polls == 0, "open: nothing is polled (%d requests)", r.polls);

    r = run("framing=mbim", 1, MBIM_CID_REGISTER_STATE);
    CHECK(r.exited, "MBIM poll: the helper ends after its server (%ld ms)", r.exit_ms);
    CHECK(r.polls == 1, "MBIM poll: it sends no more of the poll (%d requests)", r.polls);

    r = run("framing=mbim", 1, MBIM_CID_ATDS_SIGNAL);
    CHECK(r.exited, "MBIM poll's end: the helper ends after its server (%ld ms)", r.exit_ms);
    CHECK(r.polls == 4, "MBIM poll's end: with a server, a whole poll goes out "
          "(%d requests)", r.polls);

    rmdir(tmp);

    if (failures) {
        printf("test_cellqmi_server: %d FAILED\n", failures);
        return 1;
    }

    printf("test_cellqmi_server: all passed\n");
    return 0;
}
