/* Device and callback text in verbose output reaches the terminal escaped.
 *
 *   tools/unit.sh <tree> test/capture_framework/verbose_escape_test.c --set framework \
 *       --libs "-llzma -lwebsockets" --flavor asan
 *
 * Remote helpers always run verbose, so the messages a source's list, probe,
 * open and configure callbacks return, and the messages riding on data and
 * json records, are printed to stderr.  A hostile device name or reply with
 * terminal escapes must come out as \xNN text, one line per message, and the
 * probe a remote runs before connecting must escape its failure text too.
 */

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>

#include "capture_framework.h"
#include "mpack/mpack.h"

static int failures = 0;

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

/* OSC title set, screen clear, a C1 CSI, a bidi override and a stray byte */
#define HOSTILE "\x1b]0;owned\x07 \x1b[2J \xc2\x9b" "31m \xe2\x80\xae" "evil \xff end"
#define HOSTILE_ESC "\\x1b]0;owned\\x07 \\x1b[2J \\xc2\\x9b31m \\xe2\\x80\\xae" "evil \\xff end"

#ifdef HAVE_LIBWEBSOCKETS
void ws_connect_attempt(kis_capture_handler_t *caph);
#endif

/* stderr goes to a file while a case runs */
static int saved_stderr = -1;
static int cap_fd = -1;
static char captured[16384];

static void capture_begin(void) {
    char path[] = "/tmp/verbose_escape_XXXXXX";

    fflush(stderr);
    cap_fd = mkstemp(path);
    if (cap_fd < 0) {
        perror("mkstemp");
        exit(1);
    }
    unlink(path);

    saved_stderr = dup(STDERR_FILENO);
    if (saved_stderr < 0 || dup2(cap_fd, STDERR_FILENO) < 0) {
        perror("dup");
        exit(1);
    }
}

static size_t capture_end(void) {
    ssize_t r;

    fflush(stderr);
    dup2(saved_stderr, STDERR_FILENO);
    close(saved_stderr);

    lseek(cap_fd, 0, SEEK_SET);
    r = read(cap_fd, captured, sizeof(captured) - 1);
    close(cap_fd);

    if (r < 0)
        r = 0;

    captured[r] = 0;
    return (size_t) r;
}

static size_t count_of(const char *hay, const char *needle) {
    size_t n = 0;
    const char *p = hay;

    while ((p = strstr(p, needle)) != NULL) {
        n++;
        p += strlen(needle);
    }

    return n;
}

/* Only printable ASCII and newlines, the hostile text escaped, on expect lines */
static void check_output(const char *what, size_t len, size_t expect) {
    size_t i;
    int clean = 1;

    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char) captured[i];
        if (c != '\n' && (c < 0x20 || c >= 0x7F))
            clean = 0;
    }

    if (!clean || count_of(captured, HOSTILE_ESC) != expect) {
        fprintf(stderr, "case %s: %zu bytes, %zu escaped copies, wanted %zu:\n", what, len,
                count_of(captured, HOSTILE_ESC), expect);
        for (i = 0; i < len; i++) {
            unsigned char c = (unsigned char) captured[i];
            if (c == '\n' || (c >= 0x20 && c < 0x7F))
                fputc(c, stderr);
            else
                fprintf(stderr, "<%02x>", c);
        }
        fputc('\n', stderr);
    }

    CHECK(clean);
    CHECK(count_of(captured, HOSTILE_ESC) == expect);
}

static int cb_ret = 0;
static const char *cb_msg = HOSTILE;

static int list_cb(kis_capture_handler_t *caph, uint32_t seqno, char *msg,
        cf_params_list_interface_t ***interfaces) {
    (void) caph;
    (void) seqno;

    snprintf(msg, STATUS_MAX, "%s", HOSTILE);
    *interfaces = NULL;

    return cb_ret;
}

static int probe_cb(kis_capture_handler_t *caph, uint32_t seqno, char *definition, char *msg,
        char **uuid, cf_params_interface_t **ret_interface, cf_params_spectrum_t **ret_spectrum) {
    (void) caph;
    (void) seqno;
    (void) definition;
    (void) uuid;
    (void) ret_interface;
    (void) ret_spectrum;

    snprintf(msg, STATUS_MAX, "%s", HOSTILE);

    return cb_ret;
}

static int open_cb(kis_capture_handler_t *caph, uint32_t seqno, char *definition, char *msg,
        uint32_t *dlt, char **uuid, cf_params_interface_t **ret_interface,
        cf_params_spectrum_t **ret_spectrum) {
    (void) caph;
    (void) seqno;
    (void) definition;
    (void) ret_interface;
    (void) ret_spectrum;

    snprintf(msg, STATUS_MAX, "%s", HOSTILE);
    *dlt = 0;
    *uuid = strdup("5FE308BD-0000-0000-0000-000000000002");

    return cb_ret;
}

/* Set once the capture thread is running, so the handler isn't freed under its start */
static int in_capture = 0;

static void capture_cb(kis_capture_handler_t *caph) {
    int stop = 0;

    __atomic_store_n(&in_capture, 1, __ATOMIC_RELEASE);

    while (!stop) {
        usleep(5000);

        pthread_mutex_lock(&caph->handler_lock);
        stop = caph->spindown || caph->shutdown;
        pthread_mutex_unlock(&caph->handler_lock);
    }
}

static void *translate_cb(kis_capture_handler_t *caph, const char *chanstr) {
    (void) caph;
    return strdup(chanstr);
}

static void chanfree_cb(void *privchan) {
    free(privchan);
}

static int control_cb(kis_capture_handler_t *caph, uint32_t seqno, void *privchan, char *msg) {
    (void) caph;
    (void) seqno;
    (void) privchan;

    snprintf(msg, STATUS_MAX, "%s", cb_msg);

    return cb_ret;
}

static int send_frame(kis_capture_handler_t *caph, unsigned int type, uint32_t seqno,
        const char *body, size_t len) {
    static uint8_t buf[sizeof(kismet_external_frame_v3_t) + 1024];
    kismet_external_frame_v3_t *f = (kismet_external_frame_v3_t *) buf;

    if (len > 1024)
        return -1;

    memset(buf, 0, sizeof(kismet_external_frame_v3_t));
    f->signature = htonl(KIS_EXTERNAL_PROTO_SIG);
    f->v3_sentinel = htons(KIS_EXTERNAL_V3_SIG);
    f->v3_version = htons(3);
    f->length = htonl((uint32_t) len);
    f->pkt_type = htons(type);
    f->seqno = htonl(seqno);
    if (len > 0)
        memcpy(buf + sizeof(kismet_external_frame_v3_t), body, len);

    return cf_handle_rx_content(caph, buf, sizeof(kismet_external_frame_v3_t) + len);
}

static int send_str_req(kis_capture_handler_t *caph, unsigned int type, unsigned int field,
        const char *value) {
    char body[256];
    mpack_writer_t w;

    mpack_writer_init(&w, body, sizeof(body));
    mpack_build_map(&w);
    mpack_write_uint(&w, field);
    mpack_write_cstr(&w, value);
    mpack_complete_map(&w);

    return send_frame(caph, type, 1, body, mpack_writer_buffer_used(&w));
}

static kis_capture_handler_t *new_handler(int with_ring) {
    kis_capture_handler_t *h = cf_handler_init("verboseescape");

    CHECK(h != NULL);
    if (h == NULL)
        exit(1);

    h->use_ipc = 1;
    cf_set_verbose(h, 1);

    if (with_ring && h->out_ringbuf == NULL)
        h->out_ringbuf = kis_simple_ringbuf_create(CAP_FRAMEWORK_RINGBUF_OUT_SZ);
    if (with_ring)
        CHECK(h->out_ringbuf != NULL);

    return h;
}

static void free_handler(kis_capture_handler_t *h) {
    cf_handler_shutdown(h);
    cf_handler_free(h);
    free(h);
}

static void list_case(int ret) {
    kis_capture_handler_t *h = new_handler(1);
    size_t len;

    cf_handler_set_listdevices_cb(h, list_cb);
    cb_ret = ret;

    capture_begin();
    send_frame(h, KIS_EXTERNAL_V3_KDS_LISTREQ, 1, NULL, 0);
    len = capture_end();

    /* Printed once, not by both the handler and the report */
    check_output(ret < 0 ? "listreq fail" : "listreq", len, 1);
    CHECK(strstr(captured, ret < 0 ? "ERROR: " : "INFO: ") != NULL);

    free_handler(h);
}

static void probe_case(int ret) {
    kis_capture_handler_t *h = new_handler(1);
    size_t len;

    cf_handler_set_probe_cb(h, probe_cb);
    cb_ret = ret;

    capture_begin();
    send_str_req(h, KIS_EXTERNAL_V3_KDS_PROBEREQ, KIS_EXTERNAL_V3_KDS_PROBEREQ_FIELD_DEFINITION,
            "test0");
    len = capture_end();

    check_output(ret <= 0 ? "probereq fail" : "probereq", len, 1);

    free_handler(h);
}

static void open_case(int ret) {
    kis_capture_handler_t *h = new_handler(1);
    size_t len;

    cf_handler_set_open_cb(h, open_cb);
    cf_handler_set_capture_cb(h, capture_cb);
    cb_ret = ret;

    capture_begin();
    send_str_req(h, KIS_EXTERNAL_V3_KDS_OPENREQ, KIS_EXTERNAL_V3_KDS_OPENREQ_FIELD_DEFINITION,
            "test0");
    len = capture_end();

    check_output(ret < 0 ? "openreq fail" : "openreq", len, 1);

    if (ret >= 0) {
        int i;

        for (i = 0; i < 400 && !__atomic_load_n(&in_capture, __ATOMIC_ACQUIRE); i++)
            usleep(5000);
        CHECK(__atomic_load_n(&in_capture, __ATOMIC_ACQUIRE));
    }

    free_handler(h);
}

static void config_case(int ret) {
    kis_capture_handler_t *h = new_handler(1);
    size_t len;

    cf_handler_set_chantranslate_cb(h, translate_cb);
    cf_handler_set_chancontrol_cb(h, control_cb);
    cf_handler_set_chanfree_cb(h, chanfree_cb);
    cb_ret = ret;

    capture_begin();
    send_str_req(h, KIS_EXTERNAL_V3_KDS_CONFIGREQ, KIS_EXTERNAL_V3_KDS_CONFIGREQ_FIELD_CHANNEL, "6");
    len = capture_end();

    check_output(ret < 0 ? "configreq fail" : "configreq", len, 1);

    free_handler(h);
}

/* Messages riding on data and json records, at every level */
static void data_case(void) {
    static const unsigned int types[] = {
        KIS_EXTERNAL_V3_MSG_DEBUG, KIS_EXTERNAL_V3_MSG_INFO, KIS_EXTERNAL_V3_MSG_ERROR,
        KIS_EXTERNAL_V3_MSG_ALERT, KIS_EXTERNAL_V3_MSG_FATAL,
    };
    kis_capture_handler_t *h = new_handler(1);
    uint8_t pkt[4] = { 0 };
    struct timeval ts;
    size_t i, len;

    gettimeofday(&ts, NULL);

    capture_begin();
    for (i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
        cf_send_data(h, HOSTILE, types[i], NULL, NULL, ts, 0, sizeof(pkt), sizeof(pkt), pkt);
        cf_send_data_multi(h, HOSTILE, types[i], NULL, NULL, ts, 0, sizeof(pkt), pkt,
                sizeof(pkt), sizeof(pkt), pkt, sizeof(pkt), pkt);
        cf_send_json(h, HOSTILE, types[i], NULL, NULL, ts, "test", "{}");
    }
    len = capture_end();

    check_output("data", len, 15);

    free_handler(h);
}

/* A channel set or record with no message prints nothing, not a bare "INFO: " */
static void empty_case(void) {
    kis_capture_handler_t *h = new_handler(1);
    uint8_t pkt[4] = { 0 };
    struct timeval ts;
    size_t len;

    cf_handler_set_chantranslate_cb(h, translate_cb);
    cf_handler_set_chancontrol_cb(h, control_cb);
    cf_handler_set_chanfree_cb(h, chanfree_cb);
    cb_ret = 1;
    cb_msg = "";

    gettimeofday(&ts, NULL);

    capture_begin();
    send_str_req(h, KIS_EXTERNAL_V3_KDS_CONFIGREQ, KIS_EXTERNAL_V3_KDS_CONFIGREQ_FIELD_CHANNEL, "6");
    cf_send_data(h, "", KIS_EXTERNAL_V3_MSG_INFO, NULL, NULL, ts, 0, sizeof(pkt), sizeof(pkt), pkt);
    cf_send_data_multi(h, "", KIS_EXTERNAL_V3_MSG_INFO, NULL, NULL, ts, 0, sizeof(pkt), pkt,
            sizeof(pkt), sizeof(pkt), pkt, sizeof(pkt), pkt);
    cf_send_json(h, "", KIS_EXTERNAL_V3_MSG_INFO, NULL, NULL, ts, "test", "{}");
    len = capture_end();

    if (len != 0)
        fprintf(stderr, "case empty: %zu bytes: %s\n", len, captured);
    CHECK(len == 0);

    cb_msg = HOSTILE;
    free_handler(h);
}

/* A remote probes its source before connecting; no connection is made */
static void remote_probe_case(void) {
    kis_capture_handler_t *h = new_handler(0);
    size_t len;
    int r;

    cf_handler_set_probe_cb(h, probe_cb);
    h->remote_host = strdup("192.0.2.1");
    h->remote_port = 3501;
    h->cli_sourcedef = strdup("test0");
    cb_ret = 0;

    capture_begin();
    r = cf_handler_tcp_remote_connect(h);
    len = capture_end();

    CHECK(r < 0);
    check_output("tcp remote probe", len, 1);

    free_handler(h);

#ifdef HAVE_LIBWEBSOCKETS
    h = new_handler(0);
    cf_handler_set_probe_cb(h, probe_cb);
    h->remote_host = strdup("192.0.2.1");
    h->remote_port = 3501;
    h->cli_sourcedef = strdup("test0");

    capture_begin();
    ws_connect_attempt(h);
    len = capture_end();

    CHECK(h->spindown);
    check_output("ws remote probe", len, 1);

    free_handler(h);
#endif
}

int main(void) {
    list_case(0);
    list_case(-1);
    probe_case(1);
    probe_case(0);
    open_case(1);
    open_case(-1);
    config_case(1);
    config_case(-1);
    data_case();
    empty_case();
    remote_probe_case();

    if (failures) {
        fprintf(stderr, "verbose_escape_test: %d failure(s)\n", failures);
        return 1;
    }

    fprintf(stderr, "verbose_escape_test: all passed\n");
    return 0;
}
