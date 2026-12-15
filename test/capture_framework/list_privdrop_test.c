/* --list runs with the privileges a server-launched helper lists with.
 *
 *   tools/unit.sh <tree> test/capture_framework/list_privdrop_test.c --set framework \
 *       --libs "-llzma -lcap" --flavor asan
 *
 * Each case forks a helper which does what every helper's main does: init, set
 * the list callback, parse the options, then jail and drop its privileges (marked
 * here, and done for real with cf_drop_caps_keep when run as root), the remote
 * capture call, and the loop.  The list callback has to run after the drop, once,
 * with --list taking over from IPC and remote options given with it, and the
 * output and exit code stay as before.  A warning raised while jailing or
 * dropping for a --list run is shown on stderr instead of being lost.  Device
 * text and messages reach the terminal escaped, with no control bytes.
 *
 * The retired --autodetect is an argument error, with or without --list, and
 * option parsing frees what it allocated on every exit (the parse-only cases
 * free the handler and exit normally, so LeakSanitizer checks them).
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "capture_framework.h"

#ifdef HAVE_CAPABILITY
#include <sys/capability.h>
#endif

static int failures = 0;

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

/* Set by the fake helper once it has done its jail and cap drop */
static int dropped = 0;

/* Where the list callback reports */
static int report_fd = -1;

/* Effective capability mask of this process, from /proc/self/status; 0 if unknown */
static unsigned long long cap_eff(void) {
    FILE *f = fopen("/proc/self/status", "r");
    char line[256];
    unsigned long long v = 0;

    if (f == NULL)
        return 0;

    while (fgets(line, sizeof(line), f) != NULL) {
        if (sscanf(line, "CapEff: %llx", &v) == 1)
            break;
    }

    fclose(f);
    return v;
}

static int list_cb(kis_capture_handler_t *caph, uint32_t seqno, char *msg,
        cf_params_list_interface_t ***interfaces) {
    char rep[128];
    int n;

    (void) caph;
    (void) seqno;
    (void) msg;

    n = snprintf(rep, sizeof(rep), "listed dropped=%d capeff=%llx\n", dropped, cap_eff());
    if (write(report_fd, rep, (size_t) n) != n)
        _exit(97);

    *interfaces = (cf_params_list_interface_t **) malloc(sizeof(cf_params_list_interface_t *));
    /* Zeroed: fields the test doesn't set (hw_id) are read as unset */
    (*interfaces)[0] = (cf_params_list_interface_t *) calloc(1, sizeof(cf_params_list_interface_t));
    (*interfaces)[0]->interface = strdup("test0");
    (*interfaces)[0]->flags = strdup("opt=1");
    (*interfaces)[0]->hardware = strdup("Test Radio");

    return 1;
}

static int list_none_cb(kis_capture_handler_t *caph, uint32_t seqno, char *msg,
        cf_params_list_interface_t ***interfaces) {
    (void) caph;
    (void) seqno;
    (void) msg;
    (void) interfaces;

    return 0;
}

/* Device text carrying terminal escapes, C1 controls, bidi overrides and bad UTF-8.
 * Literals are split where a hex escape would swallow the next character. */
#define HOSTILE_IFACE "evil\x1b]0;pwn\x07"
#define HOSTILE_FLAGS "a=\xc2\x9b" "31m"
#define HOSTILE_HW "caf\xc3\xa9 \xe2\x80\xae" "rtl\x7f\x9b\xc0\x80\\ \r\t"
#define HOSTILE_MSG "list msg\x1b[2J"
#define HOSTILE_LONG_LEN 600

static int list_hostile_cb(kis_capture_handler_t *caph, uint32_t seqno, char *msg,
        cf_params_list_interface_t ***interfaces) {
    char *longhw;

    (void) caph;
    (void) seqno;

    snprintf(msg, STATUS_MAX, "%s", HOSTILE_MSG);

    if ((longhw = (char *) malloc(HOSTILE_LONG_LEN + 1)) == NULL)
        _exit(97);
    memset(longhw, 'A', HOSTILE_LONG_LEN);
    longhw[HOSTILE_LONG_LEN] = 0;

    *interfaces = (cf_params_list_interface_t **) malloc(sizeof(cf_params_list_interface_t *) * 2);
    (*interfaces)[0] = (cf_params_list_interface_t *) calloc(1, sizeof(cf_params_list_interface_t));
    (*interfaces)[0]->interface = strdup(HOSTILE_IFACE);
    (*interfaces)[0]->flags = strdup(HOSTILE_FLAGS);
    (*interfaces)[0]->hardware = strdup(HOSTILE_HW);
    (*interfaces)[1] = (cf_params_list_interface_t *) calloc(1, sizeof(cf_params_list_interface_t));
    (*interfaces)[1]->interface = strdup("long0");
    (*interfaces)[1]->flags = NULL;
    (*interfaces)[1]->hardware = longhw;

    return 2;
}

enum list_cb_kind { LIST_CB_ONE, LIST_CB_NONE, LIST_CB_UNSET, LIST_CB_HOSTILE };

/* Sent as an ALERT message after the warning, if set */
static const char *alert_msg = NULL;

/* Stop after option parsing: free the handler and exit() so leaks are checked */
static int parse_only = 0;

/* The fake helper's main; never returns */
static void fake_helper(int argc, char *argv[], enum list_cb_kind kind, const char *warn) {
    kis_capture_handler_t *caph;
    int r;

    /* Guards against a helper that hangs (the old --autodetect waited for an
     * announcement forever) */
    alarm(10);

    if ((caph = cf_handler_init("listtest")) == NULL)
        _exit(96);

    if (kind == LIST_CB_ONE)
        cf_handler_set_listdevices_cb(caph, list_cb);
    else if (kind == LIST_CB_NONE)
        cf_handler_set_listdevices_cb(caph, list_none_cb);
    else if (kind == LIST_CB_HOSTILE) {
        cf_handler_set_listdevices_cb(caph, list_hostile_cb);
        cf_set_verbose(caph, 1);
    }

    r = cf_handler_parse_opts(caph, argc, argv);

    if (parse_only) {
        cf_handler_free(caph);
        exit(r < 0 ? 95 : r);
    }

    if (r == 0)
        _exit(0);
    if (r < 0)
        _exit(95);

    /* As cf_jail_filesystem and the cap drop would */
    if (warn != NULL)
        cf_send_warning(caph, warn);
    if (alert_msg != NULL)
        cf_send_message(caph, alert_msg, MSGFLAG_ALERT);

#ifdef HAVE_CAPABILITY
    if (geteuid() == 0) {
        const int keep[1] = { CAP_NET_RAW };
        if (cf_drop_caps_keep(caph, keep, 1) < 0)
            _exit(94);
    }
#endif

    dropped = 1;

    cf_handler_remote_capture(caph);
    cf_handler_loop(caph);

    /* --list never gets here */
    cf_handler_shutdown(caph);
    cf_handler_free(caph);
    _exit(93);
}

static size_t drain(int fd, char *buf, size_t bufsz) {
    size_t len = 0;
    ssize_t r;

    while (len + 1 < bufsz) {
        r = read(fd, buf + len, bufsz - 1 - len);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            break;
        len += (size_t) r;
    }

    buf[len] = 0;
    return len;
}

static int count_str(const char *hay, const char *needle) {
    int n = 0;
    const char *p = hay;

    while ((p = strstr(p, needle)) != NULL) {
        n++;
        p += strlen(needle);
    }

    return n;
}

/* 1 if s is well-formed UTF-8 with no control characters other than newline:
 * no C0, DEL, C1 or bidi controls */
static int term_safe(const char *s) {
    const unsigned char *p = (const unsigned char *) s;
    unsigned int cp, len, i;

    while (*p) {
        if (*p == '\n' || (*p >= 0x20 && *p < 0x7f)) {
            p++;
            continue;
        }

        if (*p >= 0xc2 && *p <= 0xdf) {
            len = 2;
            cp = *p & 0x1f;
        } else if (*p >= 0xe0 && *p <= 0xef) {
            len = 3;
            cp = *p & 0x0f;
        } else if (*p >= 0xf0 && *p <= 0xf4) {
            len = 4;
            cp = *p & 0x07;
        } else {
            return 0;
        }

        for (i = 1; i < len; i++) {
            if ((p[i] & 0xc0) != 0x80)
                return 0;
            cp = (cp << 6) | (p[i] & 0x3f);
        }

        if ((len == 3 && cp < 0x800) || (len == 4 && cp < 0x10000) || cp > 0x10ffff ||
                (cp >= 0xd800 && cp <= 0xdfff) || cp <= 0x9f || cp == 0x061c || cp == 0x200e || cp == 0x200f ||
                (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069))
            return 0;

        p += len;
    }

    return 1;
}

struct run_result {
    int status;
    char report[512];
    char err[4096];
};

/* Runs the fake helper with argv (NULL terminated); 0, or -1 if it had to be killed */
static int run_helper(char *const *args, enum list_cb_kind kind, const char *warn,
        struct run_result *res) {
    int rep[2], errp[2];
    char *argv[16];
    int argc = 0;
    pid_t pid;
    int i, w;

    memset(res, 0, sizeof(*res));

    argv[argc++] = (char *) "kismet_cap_listtest";
    for (i = 0; args[i] != NULL && argc < 15; i++)
        argv[argc++] = args[i];
    argv[argc] = NULL;

    if (pipe(rep) < 0 || pipe(errp) < 0)
        return -1;

    fflush(stdout);
    fflush(stderr);

    pid = fork();
    if (pid < 0)
        return -1;

    if (pid == 0) {
        close(rep[0]);
        close(errp[0]);
        report_fd = rep[1];
        dup2(errp[1], STDERR_FILENO);
        dup2(errp[1], STDOUT_FILENO);
        close(errp[1]);
        fake_helper(argc, argv, kind, warn);
        _exit(92);
    }

    close(rep[1]);
    close(errp[1]);

    /* Output is a few lines, well under a pipe's buffer, so it can wait */
    for (i = 0; i < 1500; i++) {
        struct timespec ts = { 0, 10 * 1000 * 1000 };

        w = waitpid(pid, &res->status, WNOHANG);
        if (w == pid)
            break;
        nanosleep(&ts, NULL);
    }

    if (i == 1500) {
        kill(pid, SIGKILL);
        waitpid(pid, &res->status, 0);
        close(rep[0]);
        close(errp[0]);
        return -1;
    }

    drain(rep[0], res->report, sizeof(res->report));
    drain(errp[0], res->err, sizeof(res->err));
    close(rep[0]);
    close(errp[0]);

    return 0;
}

static int exited_with(const struct run_result *res, int code) {
    return WIFEXITED(res->status) && WEXITSTATUS(res->status) == code;
}

static const char *expect_out =
    "listtest supported data sources:\n"
    "    test0:opt=1 (Test Radio)\n";

/* --autodetect is refused at once, pointing at --connect; nothing listed or connected */
static void check_autodetect_removed(const char *name, char *const *args) {
    struct run_result res;

    fprintf(stderr, "case %s\n", name);

    parse_only = 1;
    CHECK(run_helper(args, LIST_CB_ONE, NULL, &res) == 0);
    parse_only = 0;
    CHECK(exited_with(&res, 95));
    CHECK(res.report[0] == 0);
    CHECK(strstr(res.err, "FATAL: --autodetect is no longer supported") != NULL);
    CHECK(strstr(res.err, "--connect host:port") != NULL);
    CHECK(strstr(res.err, "supported data sources") == NULL);
    CHECK(strstr(res.err, "pwn") == NULL);
    CHECK(term_safe(res.err));

    if (failures)
        fprintf(stderr, "  status %d report [%s] output [%s]\n", res.status, res.report, res.err);
}

/* Option parsing alone, freeing the handler: the exit code and no leaks under ASan */
static void check_parse_exit(const char *name, char *const *args, int code) {
    struct run_result res;

    fprintf(stderr, "case %s\n", name);

    parse_only = 1;
    CHECK(run_helper(args, LIST_CB_ONE, NULL, &res) == 0);
    parse_only = 0;
    CHECK(exited_with(&res, code));
    CHECK(strstr(res.err, "LeakSanitizer") == NULL);

    if (failures)
        fprintf(stderr, "  status %d output [%s]\n", res.status, res.err);
}

/* Listed once, after the drop, with the usual output and exit code */
static void check_listed(const char *name, char *const *args) {
    struct run_result res;
    char want[64];

    fprintf(stderr, "case %s\n", name);

    CHECK(run_helper(args, LIST_CB_ONE, NULL, &res) == 0);
    CHECK(exited_with(&res, KIS_EXTERNAL_RETCODE_ARGUMENTS));
    CHECK(count_str(res.report, "listed ") == 1);
    CHECK(strstr(res.report, "dropped=1 ") != NULL);
    CHECK(strstr(res.err, expect_out) != NULL);

#ifdef HAVE_CAPABILITY
    /* As root the drop is real: only CAP_NET_RAW is left when the callback runs */
    if (geteuid() == 0) {
        snprintf(want, sizeof(want), "capeff=%llx\n", 1ULL << CAP_NET_RAW);
        CHECK(strstr(res.report, want) != NULL);
    }
#else
    (void) want;
#endif

    if (failures)
        fprintf(stderr, "  status %d report [%s] output [%s]\n", res.status, res.report, res.err);
}

int main(void) {
    struct run_result res;

    signal(SIGPIPE, SIG_IGN);

    fprintf(stderr, "running as uid %u euid %u, CapEff %llx\n", getuid(), geteuid(), cap_eff());

    {
        char *a[] = { (char *) "--list", NULL };
        check_listed("list", a);
    }

    /* A launch's IPC descriptors with --list: list, don't serve the pipe */
    {
        char *a[] = { (char *) "--in-fd=0", (char *) "--out-fd=1", (char *) "--list", NULL };
        check_listed("list-ipc", a);
    }

    /* A remote with --list: list, connect nowhere */
    {
        char *a[] = { (char *) "--list", (char *) "--connect", (char *) "127.0.0.1:1",
            (char *) "--source", (char *) "test0", (char *) "--tcp", NULL };
        check_listed("list-remote-tcp", a);
    }

    {
        char *a[] = { (char *) "--list", (char *) "--connect", (char *) "127.0.0.1:1",
            (char *) "--source", (char *) "test0", (char *) "--tcp", (char *) "--daemonize", NULL };
        check_listed("list-remote-daemon", a);
    }

    /* Servers no longer announce themselves; --autodetect is an argument error */
    {
        char *a[] = { (char *) "--autodetect", NULL };
        check_autodetect_removed("autodetect-removed", a);
    }

    /* The argument is ignored, never echoed */
    {
        char *a[] = { (char *) "--autodetect=\x1b]0;pwn\x07-uuid", NULL };
        check_autodetect_removed("autodetect-removed-arg", a);
    }

    /* getopt prefix of --autodetect */
    {
        char *a[] = { (char *) "--auto", NULL };
        check_autodetect_removed("autodetect-removed-prefix", a);
    }

    {
        char *a[] = { (char *) "--list", (char *) "--autodetect", NULL };
        check_autodetect_removed("autodetect-removed-list", a);
    }

    /* Allocations made before the retired option are freed */
    {
        char *a[] = { (char *) "--connect", (char *) "127.0.0.1:1", (char *) "--source", (char *) "test0",
            (char *) "--tcp", (char *) "--fixed-gps", (char *) "1,2", (char *) "--autodetect", NULL };
        check_autodetect_removed("autodetect-removed-remote", a);
    }

    /* A remote command line is unaffected: it parses as remote and fails only at the connect */
    {
        char *a[] = { (char *) "--connect", (char *) "127.0.0.1:1", (char *) "--source", (char *) "test0",
            (char *) "--tcp", (char *) "--disable-retry", NULL };

        fprintf(stderr, "case remote-tcp-unaffected\n");
        CHECK(run_helper(a, LIST_CB_ONE, NULL, &res) == 0);
        CHECK(exited_with(&res, KIS_EXTERNAL_RETCODE_TCP));
        CHECK(res.report[0] == 0);
        CHECK(strstr(res.err, "no longer supported") == NULL);
        if (failures)
            fprintf(stderr, "  status %d output [%s]\n", res.status, res.err);
    }

    {
        char *a[] = { (char *) "--connect", (char *) "127.0.0.1:1", (char *) "--source", (char *) "test0",
            (char *) "--tcp", NULL };
        check_parse_exit("parse-remote-tcp", a, 2);
    }

    /* Early exits from option parsing free what was parsed before them */
    {
        char *a[] = { (char *) "--fixed-gps", (char *) "1,2", (char *) "--version", NULL };
        check_parse_exit("parse-version-frees", a, 0);
    }

    {
        char *a[] = { (char *) "--connect", (char *) "127.0.0.1:1", (char *) "--tcp",
            (char *) "--fixed-gps", (char *) "1,2", NULL };
        check_parse_exit("parse-no-source", a, 95);
    }

#ifdef HAVE_LIBWEBSOCKETS
    /* Login options parsed before the missing --source */
    {
        char *a[] = { (char *) "--connect", (char *) "127.0.0.1:1", (char *) "--tcp",
            (char *) "--user", (char *) "u", (char *) "--password", (char *) "p", NULL };
        check_parse_exit("parse-no-source-login", a, 95);
    }
#else
    /* --ssl-certificate without websockets support */
    {
        char *a[] = { (char *) "--fixed-gps", (char *) "1,2", (char *) "--ssl-certificate",
            (char *) "/nonexistent/ca.pem", NULL };
        check_parse_exit("parse-ssl-cert-no-ws", a, 95);
    }
#endif

    /* Nothing to list: same message and exit code */
    {
        char *a[] = { (char *) "--list", NULL };

        fprintf(stderr, "case list-none\n");
        CHECK(run_helper(a, LIST_CB_NONE, NULL, &res) == 0);
        CHECK(exited_with(&res, KIS_EXTERNAL_RETCODE_ARGUMENTS));
        CHECK(strstr(res.err, "listtest - No supported data sources found...\n") != NULL);
    }

    /* A helper with no list callback */
    {
        char *a[] = { (char *) "--list", NULL };

        fprintf(stderr, "case list-unsupported\n");
        CHECK(run_helper(a, LIST_CB_UNSET, NULL, &res) == 0);
        CHECK(exited_with(&res, KIS_EXTERNAL_RETCODE_ARGUMENTS));
        CHECK(strstr(res.err, "listtest does not support listing available devices, sorry!\n") != NULL);
    }

    /* A jail or drop warning during a --list run reaches the user */
    {
        char *a[] = { (char *) "--list", NULL };

        fprintf(stderr, "case list-warning\n");
        CHECK(run_helper(a, LIST_CB_ONE, "jail warning for the test", &res) == 0);
        CHECK(exited_with(&res, KIS_EXTERNAL_RETCODE_ARGUMENTS));
        CHECK(strstr(res.err, "jail warning for the test\n") != NULL);
        CHECK(strstr(res.err, "unknown connection type") == NULL);
        CHECK(strstr(res.err, expect_out) != NULL);
    }

    /* Hostile device text and messages are escaped for the terminal */
    {
        char *a[] = { (char *) "--list", NULL };
        char want[HOSTILE_LONG_LEN + 32];

        fprintf(stderr, "case list-hostile\n");
        alert_msg = "alert text";
        CHECK(run_helper(a, LIST_CB_HOSTILE, "jail warn\x1b[31m", &res) == 0);
        alert_msg = NULL;
        CHECK(exited_with(&res, KIS_EXTERNAL_RETCODE_ARGUMENTS));
        CHECK(term_safe(res.err));
        CHECK(strstr(res.err, "ERROR: jail warn\\x1b[31m\n") != NULL);
        CHECK(strstr(res.err, "ERROR: alert text\n") != NULL);
        CHECK(strstr(res.err, "INFO: list msg\\x1b[2J\n") != NULL);
        CHECK(strstr(res.err, "    evil\\x1b]0;pwn\\x07:a=\\xc2\\x9b31m "
                    "(caf\xc3\xa9 \\xe2\\x80\\xaertl\\x7f\\x9b\\xc0\\x80\\\\ \\x0d\\x09)\n") != NULL);

        /* Long text is cut, and says so */
        memset(want, 0, sizeof(want));
        memcpy(want, "    long0 (", 11);
        memset(want + 11, 'A', 512);
        memcpy(want + 11 + 512, "...)\n", 5);
        CHECK(strstr(res.err, want) != NULL);

        if (failures) {
            const unsigned char *p;

            fprintf(stderr, "  status %d output [", res.status);
            for (p = (const unsigned char *) res.err; *p; p++) {
                if (*p == '\n' || (*p >= 0x20 && *p < 0x7f))
                    fputc(*p, stderr);
                else
                    fprintf(stderr, "<%02x>", *p);
            }
            fprintf(stderr, "]\n");
        }
    }

    /* Without --list nothing is listed: IPC mode still needs both descriptors */
    {
        char *a[] = { (char *) "--in-fd=0", NULL };

        fprintf(stderr, "case no-list\n");
        CHECK(run_helper(a, LIST_CB_ONE, NULL, &res) == 0);
        CHECK(exited_with(&res, 95));
        CHECK(res.report[0] == 0);
    }

    if (failures) {
        fprintf(stderr, "list_privdrop_test: %d failures\n", failures);
        return 1;
    }

    fprintf(stderr, "list_privdrop_test: all passed\n");
    return 0;
}
