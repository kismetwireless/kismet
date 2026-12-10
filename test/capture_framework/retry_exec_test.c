/* A remote retry monitor drops its privileges and starts each later capture process
 * by running its own executable again, when a fresh start gets back exactly what the
 * monitor holds.  This checks the parts of that which run without root:
 *
 *   caps       the security.capability parser, every revision and malformed records
 *   decide     whether a fresh start restores the monitor's privileges, for set-user-id,
 *              root, file-capability and unprivileged starts and every fallback reason
 *   pidarg     the --retry-child value parser
 *   opts       cf_handler_parse_opts with --retry-child: only the real parent, only once,
 *              only for a remote connection; it turns the monitor off and arms the
 *              parent-death signal
 *   argv       the exec argv: the original, unreordered, with the option after argv[0]
 *              (or, under no_new_privs, the fallback)
 *   signals    a fresh capture process gets the signal state the helper started with
 *   drop       run as root (lab host): the monitor ends uid 0 with no capabilities;
 *              run set-user-id root: the monitor ends the real user, unable to get back
 *
 *   tools/unit.sh <tree> test/capture_framework/retry_exec_test.c \
 *       --src simple_ringbuf_c.c mpack/mpack.c version.c firmware_file.c \
 *       --libs "-llzma -lcap" [-- case]
 *
 * With --flavor fuzz (KIS_UNIT_FUZZ) the same file is a libFuzzer harness for the
 * xattr parser.
 *
 * Includes capture_framework.c to reach its static functions, so it links the rest of
 * the framework set without it.
 */

#define _GNU_SOURCE 1
#include <sys/types.h>

#include "capture_framework.c"

#ifdef SYS_LINUX

static int failures = 0;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

#define CAP_BIT(c)      (1ULL << (c))
#define TEST_NET_ADMIN  12
#define TEST_NET_RAW    13
#define TEST_ALL_CAPS   ((1ULL << 41) - 1)

static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t) v;
    p[1] = (uint8_t) (v >> 8);
    p[2] = (uint8_t) (v >> 16);
    p[3] = (uint8_t) (v >> 24);
}

static void test_caps(void) {
    uint8_t b[32];
    cf_file_caps_t fc;
    size_t len;

    /* Revision 2, effective, NET_ADMIN and NET_RAW, a high permitted and inheritable bit */
    memset(b, 0, sizeof(b));
    put_le32(b, CF_VFS_CAP_REVISION_2 | CF_VFS_CAP_FLAGS_EFFECTIVE);
    put_le32(b + 4, (uint32_t) (CAP_BIT(TEST_NET_ADMIN) | CAP_BIT(TEST_NET_RAW)));
    put_le32(b + 12, 0x1);
    put_le32(b + 16, 0x2);
    CHECK(cf_parse_file_caps(b, 20, &fc) == 1);
    CHECK(fc.effective == 1);
    CHECK(fc.permitted == (CAP_BIT(TEST_NET_ADMIN) | CAP_BIT(TEST_NET_RAW) | (1ULL << 32)));
    CHECK(fc.inheritable == (2ULL << 32));
    CHECK(fc.rootid == 0);

    /* Exact lengths only */
    for (len = 0; len <= sizeof(b); len++)
        CHECK(cf_parse_file_caps(b, len, &fc) == (len == 20 ? 1 : -1));

    /* Revision 1: one word each */
    put_le32(b, CF_VFS_CAP_REVISION_1);
    put_le32(b + 4, 0x3000);
    put_le32(b + 8, 0x4);
    CHECK(cf_parse_file_caps(b, 12, &fc) == 1);
    CHECK(fc.effective == 0 && fc.permitted == 0x3000 && fc.inheritable == 0x4);
    CHECK(cf_parse_file_caps(b, 20, &fc) == -1);

    /* Revision 3 carries the namespace root */
    memset(b, 0, sizeof(b));
    put_le32(b, CF_VFS_CAP_REVISION_3);
    put_le32(b + 4, 0x2000);
    put_le32(b + 20, 1000);
    CHECK(cf_parse_file_caps(b, 24, &fc) == 1);
    CHECK(fc.permitted == 0x2000 && fc.rootid == 1000);
    CHECK(cf_parse_file_caps(b, 20, &fc) == -1);

    /* Unknown revision, unknown flags, nothing */
    put_le32(b, 0x04000000U);
    CHECK(cf_parse_file_caps(b, 24, &fc) == -1);
    put_le32(b, CF_VFS_CAP_REVISION_2 | 0x2);
    CHECK(cf_parse_file_caps(b, 20, &fc) == -1);
    put_le32(b, 0);
    CHECK(cf_parse_file_caps(b, 20, &fc) == -1);
    CHECK(cf_parse_file_caps(NULL, 20, &fc) == -1);
}

/* A user's process with nothing, running a 0755 root-owned file */
static cf_retry_privs_t base_privs(void) {
    cf_retry_privs_t p;

    memset(&p, 0, sizeof(p));
    p.ambient_known = 1;
    p.caps_known = 1;
    p.bounding = TEST_ALL_CAPS;
    p.ruid = p.euid = p.suid = 1000;
    p.rgid = p.egid = p.sgid = 1000;
    p.exe_known = 1;
    p.exe_mode = S_IFREG | 0755;
    p.exe_uid = 0;
    p.exe_gid = 0;
    p.init_userns = 1;
    p.threads = 1;
    p.exe_is_image = 1;
    p.pid = 4242;

    return p;
}

static cf_retry_privs_t setuid_privs(void) {
    cf_retry_privs_t p = base_privs();

    p.exe_mode = S_IFREG | S_ISUID | 0750;
    p.exe_gid = 990;
    p.in_exe_group = 1;
    p.euid = p.suid = 0;
    p.permitted = p.bounding;

    return p;
}

static cf_retry_privs_t root_privs(void) {
    cf_retry_privs_t p = base_privs();

    p.ruid = p.euid = p.suid = 0;
    p.rgid = p.egid = p.sgid = 0;
    p.permitted = p.bounding;

    return p;
}

static cf_retry_privs_t fcaps_privs(void) {
    cf_retry_privs_t p = base_privs();

    p.fcaps = 1;
    p.file_caps.effective = 1;
    p.file_caps.permitted = CAP_BIT(TEST_NET_ADMIN) | CAP_BIT(TEST_NET_RAW);
    p.permitted = p.file_caps.permitted;

    return p;
}

static int decide(const cf_retry_privs_t *p) {
    const char *why = NULL;
    int r = cf_retry_exec_restores(p, &why);

    /* A fallback always says why */
    CHECK(r == 1 ? why == NULL : (why != NULL && why[0] != 0));
    return r;
}

static void test_decide(void) {
    cf_retry_privs_t p;

    /* Starts a fresh start gives back */
    p = base_privs();
    CHECK(decide(&p) == 1);
    p = setuid_privs();
    CHECK(decide(&p) == 1);
    p = root_privs();
    CHECK(decide(&p) == 1);
    p = root_privs();
    p.bounding = p.permitted = CAP_BIT(TEST_NET_RAW) | CAP_BIT(TEST_NET_ADMIN) | CAP_BIT(21);
    CHECK(decide(&p) == 1);
    p = root_privs();
    p.exe_mode = S_IFREG | 0700;
    CHECK(decide(&p) == 1);
    p = fcaps_privs();
    CHECK(decide(&p) == 1);
    p = fcaps_privs();
    p.bounding &= ~CAP_BIT(TEST_NET_ADMIN);
    p.permitted = CAP_BIT(TEST_NET_RAW);
    CHECK(decide(&p) == 1);
    p = fcaps_privs();
    p.file_caps.effective = 0;
    CHECK(decide(&p) == 1);

    /* Set-user-id root with file capabilities gets the file's, not root's */
    p = setuid_privs();
    p.fcaps = 1;
    p.file_caps.permitted = CAP_BIT(TEST_NET_RAW);
    p.permitted = CAP_BIT(TEST_NET_RAW);
    CHECK(decide(&p) == 1);
    p.permitted = p.bounding;
    CHECK(decide(&p) == 0);

    /* Set-group-id */
    p = base_privs();
    p.exe_mode = S_IFREG | S_ISGID | 0755;
    p.exe_gid = 990;
    p.egid = p.sgid = 990;
    CHECK(decide(&p) == 1);
    p.exe_mode = S_IFREG | 0755;
    CHECK(decide(&p) == 0);

    /* S_ISGID without group execute is mandatory locking: the group stays the user's */
    p = base_privs();
    p.exe_mode = S_IFREG | S_ISGID | 0745;
    p.exe_gid = 990;
    CHECK(decide(&p) == 1);
    p.egid = p.sgid = 990;
    CHECK(decide(&p) == 0);

    /* A monitor that is pid 1 (a container's entrypoint) can't be named as a parent */
    p = root_privs();
    p.pid = 1;
    CHECK(decide(&p) == 0);
    p.pid = 0;
    CHECK(decide(&p) == 0);
    p.pid = 2;
    CHECK(decide(&p) == 1);

    /* Started through ld.so or valgrind: /proc/self/exe would run the loader */
    p = setuid_privs();
    p.exe_is_image = 0;
    CHECK(decide(&p) == 0);
    p = root_privs();
    p.exe_is_image = 0;
    CHECK(decide(&p) == 0);

    /* Another thread (libusb's) would keep its capabilities through the drop */
    p = root_privs();
    p.threads = 2;
    CHECK(decide(&p) == 0);
    p.threads = 0;
    CHECK(decide(&p) == 0);
    p = setuid_privs();
    p.threads = 3;
    CHECK(decide(&p) == 0);

    /* File capabilities don't apply on a nosuid mount */
    p = fcaps_privs();
    p.exe_nosuid = 1;
    CHECK(decide(&p) == 0);
    p.permitted = 0;
    CHECK(decide(&p) == 1);
    p.fcaps = -1;
    CHECK(decide(&p) == 1);

    /* The kernel or the run environment won't give it back */
    p = setuid_privs();
    p.nnp = 1;
    CHECK(decide(&p) == 0);
    p.nnp = -1;
    CHECK(decide(&p) == 0);
    p = root_privs();
    p.securebits = 0x1;
    CHECK(decide(&p) == 0);
    p.securebits = 0x10;
    CHECK(decide(&p) == 0);
    p.securebits = -1;
    CHECK(decide(&p) == 0);
    p = base_privs();
    p.ambient = p.permitted = CAP_BIT(TEST_NET_RAW);
    CHECK(decide(&p) == 0);
    p = base_privs();
    p.ambient_known = 0;
    CHECK(decide(&p) == 0);
    p = root_privs();
    p.caps_known = 0;
    CHECK(decide(&p) == 0);
    p = setuid_privs();
    p.exe_known = 0;
    CHECK(decide(&p) == 0);
    p = base_privs();
    p.exe_noexec = 1;
    CHECK(decide(&p) == 0);

    /* nosuid: the bit wouldn't apply, and the monitor isn't what a fresh start gets */
    p = setuid_privs();
    p.exe_nosuid = 1;
    CHECK(decide(&p) == 0);

    /* The helper already changed its ids or capabilities before the monitor (wired
     * drops CAP_NET_ADMIN first) */
    p = root_privs();
    p.permitted &= ~CAP_BIT(TEST_NET_ADMIN);
    CHECK(decide(&p) == 0);
    p = fcaps_privs();
    p.permitted = CAP_BIT(TEST_NET_RAW);
    CHECK(decide(&p) == 0);
    p = setuid_privs();
    p.euid = 1000;
    CHECK(decide(&p) == 0);
    p = setuid_privs();
    p.suid = 1000;
    CHECK(decide(&p) == 0);
    p = base_privs();
    p.permitted = CAP_BIT(TEST_NET_RAW);
    CHECK(decide(&p) == 0);
    p = root_privs();
    p.permitted = p.bounding | CAP_BIT(45);
    CHECK(decide(&p) == 0);

    /* Root through a set-user-id file of another user: the real ids are root's */
    p = base_privs();
    p.ruid = 0;
    p.exe_uid = 1001;
    p.exe_mode = S_IFREG | S_ISUID | 0755;
    p.euid = p.suid = 1001;
    CHECK(decide(&p) == 0);

    /* Without capabilities nobody passes the mode bits */
    p = setuid_privs();
    p.in_exe_group = 0;
    CHECK(decide(&p) == 0);
    p = root_privs();
    p.exe_uid = 1000;
    p.exe_mode = S_IFREG | 0700;
    CHECK(decide(&p) == 0);

    /* File capabilities that may not apply here */
    p = fcaps_privs();
    p.fcaps = -1;
    CHECK(decide(&p) == 0);
    p = fcaps_privs();
    p.init_userns = 0;
    CHECK(decide(&p) == 0);
    p = fcaps_privs();
    p.file_caps.rootid = 1000;
    CHECK(decide(&p) == 0);

    /* Root's start ignores namespaced file caps either way */
    p = root_privs();
    p.fcaps = 1;
    p.file_caps.rootid = 1000;
    p.init_userns = 0;
    CHECK(decide(&p) == 1);
}

/* Whether there's anything a drop gives up; nothing means the monitor forks */
static void test_held(void) {
    cf_retry_privs_t p;

    p = base_privs();
    CHECK(cf_retry_privs_held(&p) == 0);
    p = setuid_privs();
    CHECK(cf_retry_privs_held(&p) == 1);
    p = root_privs();
    CHECK(cf_retry_privs_held(&p) == 1);
    p.permitted = 0;
    CHECK(cf_retry_privs_held(&p) == 1);
    p = fcaps_privs();
    CHECK(cf_retry_privs_held(&p) == 1);
    p = base_privs();
    p.caps_known = 0;
    CHECK(cf_retry_privs_held(&p) == 1);
    p = base_privs();
    p.suid = 0;
    CHECK(cf_retry_privs_held(&p) == 1);
    p = base_privs();
    p.egid = p.sgid = 990;
    CHECK(cf_retry_privs_held(&p) == 1);
    p = base_privs();
    p.sgid = 990;
    CHECK(cf_retry_privs_held(&p) == 1);
}

static void test_maps(void) {
    unsigned long ino = 0;

    CHECK(cf_maps_line_inode("55d0c0000000-55d0c0010000 r-xp 00001000 fd:01 1234567 "
                "/usr/bin/x\n", 0x55d0c0000800UL, &ino) == 1 && ino == 1234567);
    CHECK(cf_maps_line_inode("55d0c0000000-55d0c0010000 r-xp 00001000 fd:01 1234567 "
                "/usr/bin/x\n", 0x55d0c0010000UL, &ino) == 0);
    CHECK(cf_maps_line_inode("55d0c0000000-55d0c0010000 r-xp 00001000 fd:01 1234567 "
                "/usr/bin/x\n", 0x55d0bfffffffUL, &ino) == 0);
    CHECK(cf_maps_line_inode("7ffd000-7ffe000 rw-p 00000000 00:00 0 [stack]\n", 0x7ffd100,
                &ino) == 1 && ino == 0);
    CHECK(cf_maps_line_inode("2000-1000 r-xp 0 fd:01 5 /x\n", 0x1500, &ino) == -1);
    CHECK(cf_maps_line_inode("garbage\n", 0x1500, &ino) == -1);
    CHECK(cf_maps_line_inode("", 0x1500, &ino) == -1);
    CHECK(cf_maps_line_inode("1000-2000 r-xp 0 fd:01\n", 0x1500, &ino) == -1);
}

static void test_pidarg(void) {
    static const char *bad[] = {
        "", "0", "1", "01", "-5", "+5", "12a", " 12", "12 ", "0x10", "2147483648",
        "99999999999", "4294967298", "1e3"
    };
    pid_t pid = 0;
    size_t i;

    CHECK(cf_parse_retry_child("2", &pid) == 0 && pid == 2);
    CHECK(cf_parse_retry_child("4194304", &pid) == 0 && pid == 4194304);
    CHECK(cf_parse_retry_child("2147483647", &pid) == 0 && pid == 2147483647);

    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        pid = 77;
        CHECK(cf_parse_retry_child(bad[i], &pid) == -1 && pid == 77);
    }

    CHECK(cf_parse_retry_child(NULL, &pid) == -1);
}

/* Child exit codes for run_opts */
#define OPTS_FAIL       1
#define OPTS_OTHER      2
#define OPTS_REMOTE     10
#define OPTS_RETRY      1
#define OPTS_DAEMON     2
#define OPTS_DEATHSIG   4

/* cf_handler_parse_opts in a child; '@' in an argument is replaced by the child's
 * parent's pid, '!' by its own */
static int run_opts(const char *const *args) {
    pid_t pid = fork();
    int status;

    if (pid == 0) {
        kis_capture_handler_t *caph;
        char *argv[16], buf[16][64];
        int argc = 0, r, code, ds = 0;

        for (; args[argc] != NULL && argc < 15; argc++) {
            const char *a = args[argc];
            const char *at = strpbrk(a, "@!");

            if (at == NULL) {
                snprintf(buf[argc], sizeof(buf[argc]), "%s", a);
            } else {
                snprintf(buf[argc], sizeof(buf[argc]), "%.*s%ld%s", (int) (at - a), a,
                        (long) (*at == '@' ? getppid() : getpid()), at + 1);
            }
            argv[argc] = buf[argc];
        }
        argv[argc] = NULL;

        caph = cf_handler_init("retryexec");
        if (caph == NULL)
            _exit(100);

        r = cf_handler_parse_opts(caph, argc, argv);
        if (r < 0)
            _exit(OPTS_FAIL);
        if (r != 2)
            _exit(OPTS_OTHER);

        code = OPTS_REMOTE;
        if (caph->remote_retry)
            code += OPTS_RETRY;
        if (caph->daemonize)
            code += OPTS_DAEMON;
        if (prctl(PR_GET_PDEATHSIG, &ds) == 0 && ds == SIGTERM)
            code += OPTS_DEATHSIG;

        /* Only a retry monitor keeps the argv */
        if ((cf_retry_argv != NULL) != (caph->remote_retry != 0))
            _exit(101);

        _exit(code);
    }

    if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
        return -1;

    return WEXITSTATUS(status);
}

static void test_opts(void) {
    static const char *const remote[] = { "h", "--connect", "127.0.0.1:1", "--source", "t:name=a",
        "--tcp", NULL };
    static const char *const child[] = { "h", "--connect", "127.0.0.1:1", "--source", "t:name=a",
        "--tcp", "--retry-child=@", NULL };
    static const char *const child_first[] = { "h", "--retry-child=@", "--connect", "127.0.0.1:1",
        "--source", "t:name=a", "--tcp", "--daemonize", NULL };
    static const char *const self[] = { "h", "--retry-child=!", "--connect", "127.0.0.1:1",
        "--source", "t:name=a", "--tcp", NULL };
    static const char *const one[] = { "h", "--retry-child=1", "--connect", "127.0.0.1:1",
        "--source", "t:name=a", "--tcp", NULL };
    static const char *const junk[] = { "h", "--retry-child=@x", "--connect", "127.0.0.1:1",
        "--source", "t:name=a", "--tcp", NULL };
    static const char *const twice[] = { "h", "--retry-child=@", "--retry-child=@", "--connect",
        "127.0.0.1:1", "--source", "t:name=a", "--tcp", NULL };
    static const char *const local[] = { "h", "--retry-child=@", "--in-fd", "3", "--out-fd", "4",
        NULL };
    static const char *const list[] = { "h", "--retry-child=@", "--list", NULL };
    static const char *const nowhere[] = { "h", "--retry-child=@", "--source", "t:name=a", NULL };
    static const char *const disabled[] = { "h", "--connect", "127.0.0.1:1", "--source", "t:name=a",
        "--tcp", "--disable-retry", NULL };

    CHECK(run_opts(remote) == OPTS_REMOTE + OPTS_RETRY);
    CHECK(run_opts(disabled) == OPTS_REMOTE);

    /* The capture process: no monitor, no daemon fork, dies with its parent */
    CHECK(run_opts(child) == OPTS_REMOTE + OPTS_DEATHSIG);
    CHECK(run_opts(child_first) == OPTS_REMOTE + OPTS_DEATHSIG);

    /* Anything else ends the process */
    CHECK(run_opts(self) == OPTS_FAIL);
    CHECK(run_opts(one) == OPTS_FAIL);
    CHECK(run_opts(junk) == OPTS_FAIL);
    CHECK(run_opts(twice) == OPTS_FAIL);
    CHECK(run_opts(local) == OPTS_FAIL);
    CHECK(run_opts(list) == OPTS_FAIL);
    CHECK(run_opts(nowhere) == OPTS_FAIL);
}

/* A "--" taken as an option's value and a real "--" both stay where they were */
static void test_argv(void) {
    pid_t pid = fork();
    int status;

    if (pid == 0) {
        char *argv[] = { "prog", "--connect", "127.0.0.1:1", "tail", "--source", "t:name=a",
            "--tcp", "--gps-name", "--", "--", "--x", NULL };
        static const char *want[] = { "prog", NULL, "--connect", "127.0.0.1:1", "tail", "--source",
            "t:name=a", "--tcp", "--gps-name", "--", "--", "--x" };
        int argc = 11, i, bad = 0, nnp;
        char opt[32];
        cf_retry_privs_t p;
        kis_capture_handler_t *caph = cf_handler_init("retryexec");

        if (caph == NULL || cf_handler_parse_opts(caph, argc, argv) != 2)
            _exit(100);

        /* getopt_long reordered argv; the kept copy is the original */
        if (cf_retry_argc != argc)
            _exit(101);
        for (i = 0; i < argc; i++)
            if (strcmp(cf_retry_argv[i], i == 0 ? "prog" : want[i + 1]) != 0)
                _exit(102);

        nnp = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
        cf_retry_privs_read(&p);

        if (cf_monitor_reexec_prepare() == 0) {
#ifndef CF_MONITOR_REEXEC_UNPRIVILEGED
            /* A run with nothing to drop forks */
            if (!cf_retry_privs_held(&p)) {
                fprintf(stderr, "argv: fork, nothing to drop\n");
                _exit(0);
            }
#endif
            /* Only where a fresh start couldn't restore anything; sbox runs with
             * no_new_privs, and TSan with a thread of its own */
            fprintf(stderr, "argv: fallback (no_new_privs=%d, threads=%d)\n", nnp,
                    cf_count_threads());
            _exit(nnp == 1 || cf_count_threads() != 1 ? 0 : 103);
        }

#ifndef CF_MONITOR_REEXEC_UNPRIVILEGED
        if (!cf_retry_privs_held(&p))
            _exit(105);
#endif

        snprintf(opt, sizeof(opt), "--retry-child=%ld", (long) getpid());
        for (i = 0; i < argc + 1; i++) {
            const char *w = i == 1 ? opt : want[i];
            if (cf_retry_exec_argv[i] == NULL || strcmp(cf_retry_exec_argv[i], w) != 0)
                bad++;
        }
        if (cf_retry_exec_argv[argc + 1] != NULL)
            bad++;

        fprintf(stderr, "argv: exec argv %s\n", bad ? "wrong" : "right");
        _exit(bad ? 104 : 0);
    }

    CHECK(pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
            WEXITSTATUS(status) == 0);
}

static void noop_handler(int sig) {
    (void) sig;
}

static void test_signals(void) {
    pid_t pid = fork();
    int status;

    if (pid == 0) {
        struct sigaction sa;
        sigset_t m, cur;
        int bad = 0;

        /* What the helper starts with: SIGHUP ignored (nohup), SIGUSR2 blocked */
        signal(SIGHUP, SIG_IGN);
        signal(SIGUSR1, SIG_DFL);
        sigemptyset(&m);
        sigaddset(&m, SIGUSR2);
        sigprocmask(SIG_SETMASK, &m, NULL);

        cf_initial_sigs_saved = 0;
        cf_save_initial_signals();

        /* What the helper and monitor did since */
        signal(SIGHUP, noop_handler);
        signal(SIGUSR1, SIG_IGN);
        signal(SIGTERM, noop_handler);
        sigfillset(&m);
        sigprocmask(SIG_SETMASK, &m, NULL);

        cf_restore_initial_signals();

        sigaction(SIGHUP, NULL, &sa);
        bad += sa.sa_handler != SIG_IGN;
        sigaction(SIGUSR1, NULL, &sa);
        bad += sa.sa_handler != SIG_DFL;
        sigaction(SIGTERM, NULL, &sa);
        bad += sa.sa_handler != SIG_DFL;
        sigprocmask(SIG_BLOCK, NULL, &cur);
        bad += sigismember(&cur, SIGUSR2) != 1;
        bad += sigismember(&cur, SIGTERM) != 0;
        bad += sigismember(&cur, SIGCHLD) != 0;

        _exit(bad);
    }

    CHECK(pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
            WEXITSTATUS(status) == 0);
}

/* This process, as the monitor would see it */
static void test_live(void) {
    cf_retry_privs_t p;
    const char *why = NULL;
    int r;

    cf_retry_privs_read(&p);

    CHECK(p.exe_known == 1);
    /* More under TSan, whose runtime runs a thread */
    CHECK(p.threads >= 1);
    CHECK(p.nnp == prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0));
    CHECK(p.caps_known == 1);
    CHECK(p.ruid == getuid() && p.euid == geteuid());
    CHECK(p.pid == getpid());
    /* Run directly, not through ld.so or valgrind */
    CHECK(p.exe_is_image == 1);

    r = cf_retry_exec_restores(&p, &why);
    fprintf(stderr, "live: uid %u euid %u nnp %d securebits %d permitted %llx bounding %llx "
            "fcaps %d -> %s%s\n", (unsigned int) p.ruid, (unsigned int) p.euid, p.nnp,
            p.securebits, (unsigned long long) p.permitted, (unsigned long long) p.bounding,
            p.fcaps, r ? "exec" : "fork: ", r ? "" : why);

    /* An unprivileged run without no_new_privs starts fresh */
    if (p.nnp == 0 && p.securebits == 0 && p.euid != 0 && p.ruid == p.euid && p.permitted == 0 &&
            p.ambient == 0 && p.fcaps == 0 && p.threads == 1)
        CHECK(r == 1);
    if (p.threads != 1)
        CHECK(r == 0);
    if (p.nnp == 1)
        CHECK(r == 0);
}

/* Root or set-user-id root only (a lab host): what the monitor holds after its drop */
static void test_drop(void) {
    pid_t pid;
    int status, fd;
    uid_t ruid = getuid();
    char path[256];
    const char *tmp = getenv("TMPDIR");

    if (geteuid() != 0) {
        fprintf(stderr, "drop: not run (needs root or a set-user-id root test binary)\n");
        return;
    }

    /* Root-owned and mode 0: only CAP_DAC_OVERRIDE opens it */
    snprintf(path, sizeof(path), "%s/retry_exec_XXXXXX", tmp != NULL ? tmp : "/tmp");
    fd = mkstemp(path);
    if (fd < 0 || fchmod(fd, 0) < 0) {
        CHECK(!"scratch file");
        return;
    }
    close(fd);

    pid = fork();
    if (pid == 0) {
        uint64_t eff = 0, prm = 0, inh = 0;
        uid_t r, e, s;
        int bad = 0;

        cf_monitor_drop_privileges();

        bad += cf_caps_get(&eff, &prm, &inh) != 0 || (eff | prm | inh) != 0;
        bad += getresuid(&r, &e, &s) != 0 || r != ruid || e != ruid || s != ruid;
        fd = open(path, O_RDONLY | O_CLOEXEC);
        bad += fd >= 0;
        if (fd >= 0)
            close(fd);
        /* Set-user-id: no way back to root */
        if (ruid != 0)
            bad += setuid(0) == 0 || seteuid(0) == 0;
        /* No ptrace of what root left behind, by the user or by a lesser root */
        bad += prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 0;

        fprintf(stderr, "drop: uid %u -> %u/%u/%u, caps %llx/%llx/%llx\n", (unsigned int) ruid,
                (unsigned int) r, (unsigned int) e, (unsigned int) s, (unsigned long long) eff,
                (unsigned long long) prm, (unsigned long long) inh);
        _exit(bad);
    }

    CHECK(pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
            WEXITSTATUS(status) == 0);
    unlink(path);
}

/* Any run: the drop leaves the monitor non-dumpable even with no ids to change */
static void test_dumpable(void) {
    pid_t pid = fork();
    int status;

    if (pid == 0) {
        if (prctl(PR_SET_DUMPABLE, 1, 0, 0, 0) < 0 || prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 1)
            _exit(100);

        cf_monitor_drop_privileges();

        _exit(prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 0);
    }

    CHECK(pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
            WEXITSTATUS(status) == 0);
}

/* A child gone with that exit, left unreaped so the monitor's wait finds it at once */
static pid_t exited_child(int code) {
    siginfo_t si;
    pid_t pid = fork();

    if (pid == 0) {
        if (code < 0)
            raise(SIGKILL);
        _exit(code);
    }

    if (pid > 0 && waitid(P_PID, (id_t) pid, &si, WEXITED | WNOWAIT) < 0)
        return -1;

    return pid;
}

/* The monitor's failed-start streak needs the wait's exit code */
static void test_wait_code(void) {
    pid_t pid;

    pid = exited_child(CF_REEXEC_FAILED);
    CHECK(pid > 0 && cf_monitor_wait_child(pid) == CF_REEXEC_FAILED);
    pid = exited_child(255);
    CHECK(pid > 0 && cf_monitor_wait_child(pid) == 255);
    pid = exited_child(0);
    CHECK(pid > 0 && cf_monitor_wait_child(pid) == 0);
    pid = exited_child(-1);
    CHECK(pid > 0 && cf_monitor_wait_child(pid) == -1);
}

#ifdef KIS_UNIT_FUZZ
/* The xattr parser: only exact records parse, and nothing is read past len */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    cf_file_caps_t fc;
    uint8_t *copy = (uint8_t *) malloc(size > 0 ? size : 1);

    if (copy == NULL)
        return 0;
    if (size > 0)
        memcpy(copy, data, size);

    if (cf_parse_file_caps(copy, size, &fc) == 1) {
        if (size != CF_VFS_CAP_LEN_1 && size != CF_VFS_CAP_LEN_2 && size != CF_VFS_CAP_LEN_3)
            abort();
        if (size != CF_VFS_CAP_LEN_3 && fc.rootid != 0)
            abort();
        if (size == CF_VFS_CAP_LEN_1 && ((fc.permitted | fc.inheritable) >> 32) != 0)
            abort();
    } else if (fc.permitted != 0 || fc.inheritable != 0 || fc.effective != 0 || fc.rootid != 0) {
        abort();
    }

    free(copy);
    return 0;
}
#else
int main(int argc, char **argv) {
    static const struct {
        const char *name;
        void (*fn)(void);
    } cases[] = {
        { "caps", test_caps }, { "decide", test_decide }, { "pidarg", test_pidarg },
        { "opts", test_opts }, { "argv", test_argv }, { "signals", test_signals },
        { "live", test_live }, { "drop", test_drop }, { "held", test_held },
        { "maps", test_maps }, { "dumpable", test_dumpable }, { "waitcode", test_wait_code },
    };
    size_t i;
    int ran = 0;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        int before = failures;

        if (argc > 1 && strcmp(argv[1], cases[i].name) != 0)
            continue;

        cases[i].fn();
        ran++;
        fprintf(stderr, "case %s: %s\n", cases[i].name, failures == before ? "ok" : "FAILED");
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
#endif

#else

int main(void) {
    fprintf(stderr, "retry exec test needs Linux; not run\n");
    return 0;
}

#endif
