/* cf_open_device, which the serial capture helpers use to open device= paths.
 *
 * Only a character device of the kind asked for is opened: block devices, files, FIFOs,
 * sockets and directories are refused before anything is opened, and a serial port must be
 * a tty.  The descriptor is close-on-exec and blocking unless asked otherwise.  sysfs is
 * read from a fake root to check the tty and hardware tests.
 *
 * Run as a normal user it checks the unprivileged rules.  Run from a setgid copy (chgrp to
 * a group the user is in, chmod 2710) it checks the privileged ones: one message for every
 * refusal, ptys the user owns still open, consoles and virtual terminals don't, and
 * cf_drop_to_real_ids after the open keeps the descriptor working.
 *
 *   F="--src device_open.c --set framework --libs -llzma -lwebsockets -lutil"
 *   tools/unit.sh <tree> test/device_open/device_open_test.c $F --flavor normal|asan|ubsan
 */

#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pty.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/un.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include "../../config.h"
#include "../../capture_framework.h"
#include "../../device_open.h"

static int checks = 0;
static int failures = 0;

#define CHECK(cond, ...) do { \
    checks++; \
    if (!(cond)) { \
        failures++; \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fputc('\n', stderr); \
    } \
} while (0)

static char errstr[1024];

static cf_device_facts_t facts(mode_t mode, cf_device_subsys_t subsys, bool hardware,
        bool user_access, bool privileged) {
    cf_device_facts_t f;

    memset(&f, 0, sizeof(f));
    f.mode = mode;
    f.subsys = subsys;
    f.hardware = hardware;
    f.user_access = user_access;
    f.privileged = privileged;
    return f;
}

static void test_policy(void) {
    static const mode_t not_char[] = { S_IFBLK, S_IFREG, S_IFIFO, S_IFSOCK, S_IFDIR, S_IFLNK };
    static const cf_device_kind_t kinds[] = { CF_DEVICE_CHAR, CF_DEVICE_TTY };
    cf_device_facts_t f;
    size_t i, k;

    /* Never anything but a character device, whatever else is true */
    for (i = 0; i < sizeof(not_char) / sizeof(not_char[0]); i++) {
        for (k = 0; k < 2; k++) {
            f = facts(not_char[i] | 0666, CF_DEVICE_SUBSYS_MATCH, true, true, false);
            CHECK(cf_device_refusal(&f, kinds[k]) != NULL, "mode %o kind %d opened unprivileged",
                    (unsigned int) not_char[i], kinds[k]);
            f.privileged = true;
            CHECK(cf_device_refusal(&f, kinds[k]) != NULL, "mode %o kind %d opened privileged",
                    (unsigned int) not_char[i], kinds[k]);
        }
    }

    f = facts(S_IFBLK | 0660, CF_DEVICE_SUBSYS_UNKNOWN, false, false, true);
    CHECK(strcmp(cf_device_refusal(&f, CF_DEVICE_TTY), "is a block device") == 0, "block reason");
    f.mode = S_IFREG | 0644;
    CHECK(strcmp(cf_device_refusal(&f, CF_DEVICE_TTY), "is a file") == 0, "file reason");
    f.mode = S_IFIFO | 0644;
    CHECK(strcmp(cf_device_refusal(&f, CF_DEVICE_TTY), "is a FIFO") == 0, "fifo reason");

    /* Unprivileged: any char device for CHAR; for TTY anything sysfs doesn't call another
     * subsystem (a pty has no sysfs entry; the open checks it is a tty) */
    f = facts(S_IFCHR | 0600, CF_DEVICE_SUBSYS_UNKNOWN, false, false, false);
    CHECK(cf_device_refusal(&f, CF_DEVICE_CHAR) == NULL, "unprivileged char refused");
    CHECK(cf_device_refusal(&f, CF_DEVICE_TTY) == NULL, "unprivileged unknown tty refused");
    f.subsys = CF_DEVICE_SUBSYS_OTHER;
    CHECK(cf_device_refusal(&f, CF_DEVICE_TTY) != NULL, "unprivileged non-tty opened as tty");
    CHECK(cf_device_refusal(&f, CF_DEVICE_CHAR) == NULL, "unprivileged other-subsystem char refused");
    f.subsys = CF_DEVICE_SUBSYS_MATCH;
    CHECK(cf_device_refusal(&f, CF_DEVICE_TTY) == NULL, "unprivileged tty refused");

    /* Privileged, the user could open it anyway: as unprivileged */
    f = facts(S_IFCHR | 0600, CF_DEVICE_SUBSYS_UNKNOWN, false, true, true);
    CHECK(cf_device_refusal(&f, CF_DEVICE_CHAR) == NULL, "privileged user-accessible char refused");
    CHECK(cf_device_refusal(&f, CF_DEVICE_TTY) == NULL, "privileged user-accessible pty refused");
    f.subsys = CF_DEVICE_SUBSYS_OTHER;
    CHECK(cf_device_refusal(&f, CF_DEVICE_TTY) != NULL, "privileged user-accessible non-tty as tty");

    /* Privileged, lending access: only a tty with hardware behind it */
    f = facts(S_IFCHR | 0660, CF_DEVICE_SUBSYS_MATCH, true, false, true);
    CHECK(cf_device_refusal(&f, CF_DEVICE_TTY) == NULL, "privileged hardware tty refused");
    CHECK(cf_device_refusal(&f, CF_DEVICE_CHAR) != NULL, "privileged char lent");
    f.hardware = false;
    CHECK(cf_device_refusal(&f, CF_DEVICE_TTY) != NULL, "privileged console/vt opened");
    f = facts(S_IFCHR | 0660, CF_DEVICE_SUBSYS_UNKNOWN, true, false, true);
    CHECK(cf_device_refusal(&f, CF_DEVICE_TTY) != NULL, "privileged unknown subsystem opened");
    f.subsys = CF_DEVICE_SUBSYS_OTHER;
    CHECK(cf_device_refusal(&f, CF_DEVICE_TTY) != NULL, "privileged watchdog-like opened");
}

static void test_user_access(void) {
    struct stat st;
    gid_t groups[2] = { 20, 30 };

    memset(&st, 0, sizeof(st));
    st.st_uid = 0;
    st.st_gid = 20;
    st.st_mode = S_IFCHR | 0660;

    /* root:dialout 0660: a dialout member only */
    CHECK(!cf_device_user_access(&st, O_RDWR, 1000, 1000, NULL, 0), "other got 0660");
    CHECK(cf_device_user_access(&st, O_RDWR, 1000, 1000, groups, 2), "supplementary group denied");
    CHECK(cf_device_user_access(&st, O_RDWR, 1000, 20, NULL, 0), "primary group denied");
    CHECK(cf_device_user_access(&st, O_RDWR, 0, 0, NULL, 0), "root denied");

    /* Read and write each need their bit */
    st.st_mode = S_IFCHR | 0640;
    CHECK(cf_device_user_access(&st, O_RDONLY, 1000, 20, NULL, 0), "group read denied");
    CHECK(!cf_device_user_access(&st, O_RDWR, 1000, 20, NULL, 0), "group rw from 0640");
    CHECK(!cf_device_user_access(&st, O_WRONLY, 1000, 20, NULL, 0), "group write from 0640");
    st.st_mode = S_IFCHR | 0620;
    CHECK(cf_device_user_access(&st, O_WRONLY, 1000, 20, NULL, 0), "group write denied");
    CHECK(!cf_device_user_access(&st, O_RDONLY, 1000, 20, NULL, 0), "group read from 0620");

    /* The owner class decides alone: an owner without bits isn't let in by the group */
    st.st_uid = 1000;
    st.st_mode = S_IFCHR | 0066;
    CHECK(!cf_device_user_access(&st, O_RDWR, 1000, 20, NULL, 0), "owner let in by group bits");
    st.st_mode = S_IFCHR | 0600;
    CHECK(cf_device_user_access(&st, O_RDWR, 1000, 1000, NULL, 0), "owner denied");

    /* Other */
    st.st_uid = 0;
    st.st_gid = 0;
    st.st_mode = S_IFCHR | 0666;
    CHECK(cf_device_user_access(&st, O_RDWR, 1000, 1000, NULL, 0), "0666 denied");
    st.st_mode = S_IFCHR | 0660;
    CHECK(!cf_device_user_access(&st, O_RDWR, 1000, 1000, groups, 2), "other let in");
}

static bool has_str(const char *s, const char *sub) {
    return strstr(s, sub) != NULL;
}

static void check_fd_modes(int fd, bool nonblock, const char *what) {
    int fl = fcntl(fd, F_GETFL), fdfl = fcntl(fd, F_GETFD);

    CHECK(fl >= 0 && ((fl & O_NONBLOCK) != 0) == nonblock, "%s: O_NONBLOCK %s", what,
            nonblock ? "dropped" : "left set");
    CHECK(fdfl >= 0 && (fdfl & FD_CLOEXEC), "%s: not close-on-exec", what);
}

static void expect_refused(const char *path, cf_device_kind_t kind, int want_errno,
        const char *want_msg) {
    int fd;

    errno = 0;
    fd = cf_open_device(path, O_RDWR, kind, errstr, sizeof(errstr));
    CHECK(fd < 0, "%s kind %d opened", path, kind);
    if (fd >= 0)
        close(fd);
    CHECK(want_errno == 0 || errno == want_errno, "%s kind %d errno %d, want %d", path, kind,
            errno, want_errno);
    CHECK(want_msg == NULL || has_str(errstr, want_msg), "%s kind %d message '%s', want '%s'",
            path, kind, errstr, want_msg);
}

/* The first block device in /dev, if any */
static bool find_block_device(char *out, size_t outsz) {
    DIR *d = opendir("/dev");
    struct dirent *e;
    struct stat st;
    bool found = false;

    if (d == NULL)
        return false;

    while (!found && (e = readdir(d)) != NULL) {
        snprintf(out, outsz, "/dev/%s", e->d_name);
        found = lstat(out, &st) == 0 && S_ISBLK(st.st_mode);
    }

    closedir(d);
    return found;
}

static int make_pty(int *master, char *name) {
    int slave;

    if (openpty(master, &slave, name, NULL, NULL) < 0)
        return -1;

    /* Only the master is kept; the slave is what cf_open_device opens */
    close(slave);
    return 0;
}

/* Writes through the opened slave and reads it back on the master */
static bool pty_passes(int master, int fd) {
    struct termios t;
    char buf[8];
    ssize_t n;

    if (tcgetattr(fd, &t) < 0)
        return false;
    cfmakeraw(&t);
    if (tcsetattr(fd, TCSANOW, &t) < 0)
        return false;

    if (write(fd, "kis", 3) != 3)
        return false;

    n = read(master, buf, sizeof(buf));
    return n == 3 && memcmp(buf, "kis", 3) == 0;
}

static void test_unprivileged(const char *tmp) {
    char path[PATH_MAX], pty[PATH_MAX], blk[PATH_MAX], buf[16];
    struct sockaddr_un sun;
    struct stat st;
    int fd, master, s;
    time_t start;

    /* /dev/null: a char device, not a tty */
    fd = cf_open_device("/dev/null", O_RDWR, CF_DEVICE_CHAR, errstr, sizeof(errstr));
    CHECK(fd >= 0, "/dev/null char: %s", errstr);
    if (fd >= 0) {
        check_fd_modes(fd, false, "/dev/null");
        close(fd);
    }

    fd = cf_open_device("/dev/null", O_RDWR | O_NONBLOCK, CF_DEVICE_CHAR, errstr, sizeof(errstr));
    CHECK(fd >= 0, "/dev/null nonblock: %s", errstr);
    if (fd >= 0) {
        check_fd_modes(fd, true, "/dev/null nonblock");
        close(fd);
    }

    fd = cf_open_device("/dev/null", O_RDONLY, CF_DEVICE_CHAR, errstr, sizeof(errstr));
    CHECK(fd >= 0 && (fcntl(fd, F_GETFL) & O_ACCMODE) == O_RDONLY, "/dev/null rdonly: %s", errstr);
    if (fd >= 0)
        close(fd);

    fd = cf_open_device("/dev/null", O_WRONLY, CF_DEVICE_CHAR, errstr, sizeof(errstr));
    CHECK(fd >= 0 && (fcntl(fd, F_GETFL) & O_ACCMODE) == O_WRONLY, "/dev/null wronly: %s", errstr);
    if (fd >= 0)
        close(fd);

    /* As a serial port: sysfs calls it mem, or without sysfs the open finds no tty */
    expect_refused("/dev/null", CF_DEVICE_TTY, 0, "/dev/null is another kind of device, not a serial port");
    CHECK(errno == ENODEV || errno == ENOTTY, "/dev/null tty errno %d", errno);

    /* A pty, and a link to it */
    if (make_pty(&master, pty) < 0) {
        CHECK(0, "openpty: %s", strerror(errno));
        return;
    }

    fd = cf_open_device(pty, O_RDWR, CF_DEVICE_TTY, errstr, sizeof(errstr));
    CHECK(fd >= 0, "pty %s: %s", pty, errstr);
    if (fd >= 0) {
        check_fd_modes(fd, false, "pty");
        CHECK(pty_passes(master, fd), "pty doesn't pass data");
        close(fd);
    }

    snprintf(path, sizeof(path), "%s/link", tmp);
    CHECK(symlink(pty, path) == 0, "symlink: %s", strerror(errno));
    fd = cf_open_device(path, O_RDWR, CF_DEVICE_TTY, errstr, sizeof(errstr));
    CHECK(fd >= 0, "link to pty: %s", errstr);
    if (fd >= 0)
        close(fd);
    unlink(path);

    /* A file is refused and left as it was */
    snprintf(path, sizeof(path), "%s/file", tmp);
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    CHECK(fd >= 0 && write(fd, "orig", 4) == 4, "make file");
    if (fd >= 0)
        close(fd);
    expect_refused(path, CF_DEVICE_TTY, ENODEV, "is a file, not a serial port");
    expect_refused(path, CF_DEVICE_CHAR, ENODEV, "is a file, not a character device");
    fd = open(path, O_RDONLY);
    CHECK(fd >= 0 && read(fd, buf, sizeof(buf)) == 4 && memcmp(buf, "orig", 4) == 0,
            "file changed");
    if (fd >= 0)
        close(fd);
    unlink(path);

    /* A FIFO with no writer is refused at once, not waited on */
    snprintf(path, sizeof(path), "%s/fifo", tmp);
    CHECK(mkfifo(path, 0600) == 0, "mkfifo: %s", strerror(errno));
    start = time(NULL);
    expect_refused(path, CF_DEVICE_TTY, ENODEV, "is a FIFO");
    expect_refused(path, CF_DEVICE_CHAR, ENODEV, "is a FIFO");
    CHECK(time(NULL) - start < 2, "FIFO refusal took %ld s", (long) (time(NULL) - start));
    unlink(path);

    /* A socket */
    snprintf(path, sizeof(path), "%s/sock", tmp);
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    if (strlen(path) < sizeof(sun.sun_path)) {
        memcpy(sun.sun_path, path, strlen(path) + 1);
        s = socket(AF_UNIX, SOCK_STREAM, 0);
        CHECK(s >= 0 && bind(s, (struct sockaddr *) &sun, sizeof(sun)) == 0, "bind: %s",
                strerror(errno));
        expect_refused(path, CF_DEVICE_TTY, ENODEV, "is a socket");
        if (s >= 0)
            close(s);
        unlink(path);
    } else {
        printf("SKIP socket: %s too long\n", path);
    }

    expect_refused(tmp, CF_DEVICE_TTY, ENODEV, "is a directory");

    /* A block device: refused from the node alone, so it needn't be readable */
    if (find_block_device(blk, sizeof(blk))) {
        expect_refused(blk, CF_DEVICE_TTY, ENODEV, "is a block device, not a serial port");
        expect_refused(blk, CF_DEVICE_CHAR, ENODEV, "is a block device");
    } else {
        printf("SKIP block device: none in /dev (the policy test covers it)\n");
    }

    snprintf(path, sizeof(path), "%s/missing", tmp);
    expect_refused(path, CF_DEVICE_TTY, ENOENT, strerror(ENOENT));

    /* Requests the function doesn't take */
    expect_refused("", CF_DEVICE_TTY, EINVAL, "invalid");
    fd = cf_open_device(NULL, O_RDWR, CF_DEVICE_TTY, errstr, sizeof(errstr));
    CHECK(fd < 0 && errno == EINVAL, "NULL path");
    fd = cf_open_device("/dev/null", O_RDWR | O_CREAT, CF_DEVICE_CHAR, errstr, sizeof(errstr));
    CHECK(fd < 0 && errno == EINVAL, "O_CREAT taken");
    fd = cf_open_device("/dev/null", O_RDWR | O_TRUNC, CF_DEVICE_CHAR, errstr, sizeof(errstr));
    CHECK(fd < 0 && errno == EINVAL, "O_TRUNC taken");
    fd = cf_open_device("/dev/null", O_ACCMODE, CF_DEVICE_CHAR, errstr, sizeof(errstr));
    CHECK(fd < 0 && errno == EINVAL, "O_ACCMODE taken");
    fd = cf_open_device("/dev/null", O_RDWR, (cf_device_kind_t) 7, errstr, sizeof(errstr));
    CHECK(fd < 0 && errno == EINVAL, "kind 7 taken");

    /* sysfs, from a fake root: what it says about the pty's node decides */
    if (stat(pty, &st) == 0) {
        char dir[PATH_MAX], link[PATH_MAX + 16];

        snprintf(dir, sizeof(dir), "%s/sys", tmp);
        mkdir(dir, 0700);
        snprintf(dir, sizeof(dir), "%s/sys/dev", tmp);
        mkdir(dir, 0700);
        snprintf(dir, sizeof(dir), "%s/sys/dev/char", tmp);
        mkdir(dir, 0700);
        snprintf(dir, sizeof(dir), "%s/sys/dev/char/%u:%u", tmp, major(st.st_rdev),
                minor(st.st_rdev));
        CHECK(mkdir(dir, 0700) == 0, "mkdir %s: %s", dir, strerror(errno));
        snprintf(link, sizeof(link), "%s/subsystem", dir);
        CHECK(symlink("../../../../class/mem", link) == 0, "symlink subsystem");

        /* The fake root has no /proc either, so the opens below take the by-path fallback */
        cf_device_set_test_root(tmp);
        expect_refused(pty, CF_DEVICE_TTY, ENODEV, "is another kind of device, not a serial port");

        fd = cf_open_device(pty, O_RDWR, CF_DEVICE_CHAR, errstr, sizeof(errstr));
        CHECK(fd >= 0, "pty as char with mem sysfs: %s", errstr);
        if (fd >= 0)
            close(fd);

        unlink(link);
        CHECK(symlink("../../../../class/tty", link) == 0, "symlink subsystem");
        fd = cf_open_device(pty, O_RDWR, CF_DEVICE_TTY, errstr, sizeof(errstr));
        CHECK(fd >= 0, "pty with tty sysfs: %s", errstr);
        if (fd >= 0)
            close(fd);

        cf_device_set_test_root(NULL);
        unlink(link);
        rmdir(dir);
        snprintf(dir, sizeof(dir), "%s/sys/dev/char", tmp);
        rmdir(dir);
        snprintf(dir, sizeof(dir), "%s/sys/dev", tmp);
        rmdir(dir);
        snprintf(dir, sizeof(dir), "%s/sys", tmp);
        rmdir(dir);
    }

    close(master);
}

/* The real-user access check, by the kernel and by the permission bits */
static void test_fd_access(const char *tmp) {
    static const char *paths[] = { "/dev/null", "/dev/tty1", "/dev/console" };
    char path[PATH_MAX], pty[PATH_MAX];
    struct stat st;
    size_t i;
    int pfd, master, bits;

    pfd = open("/dev/null", O_PATH | O_CLOEXEC);
    printf("faccessat AT_EMPTY_PATH: %s\n", pfd >= 0 && faccessat(pfd, "", R_OK, AT_EMPTY_PATH) == 0 ?
            "supported" : strerror(errno));
    if (pfd >= 0)
        close(pfd);

    /* Both ways agree where no ACL is set, which here is everywhere */
    for (i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        if ((pfd = open(paths[i], O_PATH | O_CLOEXEC)) < 0 || fstat(pfd, &st) < 0) {
            if (pfd >= 0)
                close(pfd);
            continue;
        }

        cf_device_set_access_bits_only(true);
        bits = cf_device_fd_user_access(pfd, &st, O_RDWR);
        cf_device_set_access_bits_only(false);
        CHECK(cf_device_fd_user_access(pfd, &st, O_RDWR) == bits, "%s: kernel and bits differ", paths[i]);
        CHECK(cf_device_fd_user_access(pfd, &st, O_RDWR) == (access(paths[i], R_OK | W_OK) == 0),
                "%s: differs from access()", paths[i]);
        CHECK(cf_device_fd_user_access(-1, &st, O_RDWR) == bits, "%s: no descriptor", paths[i]);
        close(pfd);
    }

    /* The user's own pty with no permission bits: no access either way */
    if (make_pty(&master, pty) == 0) {
        if (chmod(pty, 0) == 0 && (pfd = open(pty, O_PATH | O_CLOEXEC)) >= 0) {
            if (fstat(pfd, &st) == 0 && getuid() != 0) {
                CHECK(!cf_device_fd_user_access(pfd, &st, O_RDWR), "mode 0 pty: kernel allowed");
                CHECK(!cf_device_fd_user_access(pfd, &st, O_RDONLY), "mode 0 pty: kernel allowed read");
                cf_device_set_access_bits_only(true);
                CHECK(!cf_device_fd_user_access(pfd, &st, O_RDWR), "mode 0 pty: bits allowed");
                cf_device_set_access_bits_only(false);
            }
            close(pfd);
        }
        close(master);
    }

    /* A file of the user's, read-only to them */
    snprintf(path, sizeof(path), "%s/ro", tmp);
    pfd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0400);
    if (pfd >= 0)
        close(pfd);
    if ((pfd = open(path, O_PATH | O_CLOEXEC)) >= 0 && fstat(pfd, &st) == 0) {
        CHECK(cf_device_fd_user_access(pfd, &st, O_RDONLY), "0400 file: read refused");
        CHECK(getuid() == 0 || !cf_device_fd_user_access(pfd, &st, O_RDWR), "0400 file: write allowed");
        CHECK(getuid() == 0 || !cf_device_fd_user_access(pfd, &st, O_WRONLY), "0400 file: wronly allowed");
    }
    if (pfd >= 0)
        close(pfd);
    unlink(path);
}

/* Opening with the ids switched to the real ones; a plain open when they're the same */
static void test_open_as_user(const char *tmp) {
    char path[PATH_MAX];
    uid_t euid = geteuid();
    gid_t egid = getegid();
    bool swap_failed = true;
    int fd;

    fd = cf_device_open_as_user("/dev/null", O_RDWR | O_CLOEXEC, &swap_failed);
    CHECK(fd >= 0 && !swap_failed, "open_as_user /dev/null: fd %d swap_failed %d", fd, swap_failed);
    CHECK(geteuid() == euid && getegid() == egid, "ids not restored after an open");
    if (fd >= 0)
        close(fd);

    snprintf(path, sizeof(path), "%s/missing", tmp);
    swap_failed = true;
    errno = 0;
    fd = cf_device_open_as_user(path, O_RDONLY | O_CLOEXEC, &swap_failed);
    CHECK(fd < 0 && errno == ENOENT && !swap_failed, "open_as_user missing: fd %d errno %d swap %d",
            fd, errno, swap_failed);
    CHECK(geteuid() == euid && getegid() == egid, "ids not restored after a failed open");

    /* The ids in force at the open show in the owner of a file it creates; from a setgid
     * copy the group is the real one, not the setgid group */
    snprintf(path, sizeof(path), "%s/created", tmp);
    fd = cf_device_open_as_user(path, O_WRONLY | O_CREAT | O_CLOEXEC | O_EXCL, &swap_failed);
    CHECK(fd >= 0, "open_as_user create: %s", strerror(errno));
    if (fd >= 0) {
        struct stat st;

        CHECK(fstat(fd, &st) == 0 && st.st_uid == getuid() && st.st_gid == getgid(),
                "created as %u:%u, not the real %u:%u", (unsigned int) st.st_uid,
                (unsigned int) st.st_gid, (unsigned int) getuid(), (unsigned int) getgid());
        close(fd);
    }
    unlink(path);
    CHECK(geteuid() == euid && getegid() == egid, "ids not restored after a create");
}

/* The message after the path, which a privileged refusal keeps the same */
static const char *after_path(const char *msg, const char *path) {
    size_t n = strlen(path);
    return strncmp(msg, path, n) == 0 ? msg + n : msg;
}

static void expect_uniform(const char *path, cf_device_kind_t kind, const char *uniform) {
    expect_refused(path, kind, EPERM, "this setuid helper may open");
    CHECK(strcmp(after_path(errstr, path), uniform) == 0, "%s: '%s' differs from '%s'", path,
            after_path(errstr, path), uniform);
}

static void test_privileged(const char *tmp) {
    char path[PATH_MAX], pty[PATH_MAX], uniform[1024];
    int fd, master, r;

    CHECK(cf_device_privileged(), "not privileged");

    if (make_pty(&master, pty) < 0) {
        CHECK(0, "openpty: %s", strerror(errno));
        return;
    }

    /* The uniform refusal, from a path that doesn't exist */
    snprintf(path, sizeof(path), "%s/missing", tmp);
    expect_refused(path, CF_DEVICE_TTY, EPERM, "this setuid helper may open");
    snprintf(uniform, sizeof(uniform), "%s", after_path(errstr, path));

    snprintf(path, sizeof(path), "%s/file", tmp);
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0)
        close(fd);
    expect_uniform(path, CF_DEVICE_TTY, uniform);
    unlink(path);

    snprintf(path, sizeof(path), "%s/fifo", tmp);
    if (mkfifo(path, 0600) == 0) {
        expect_uniform(path, CF_DEVICE_TTY, uniform);
        unlink(path);
    }

    expect_uniform(tmp, CF_DEVICE_TTY, uniform);
    expect_uniform("/dev/null", CF_DEVICE_TTY, uniform);

    /* Terminals with no hardware the user can't open: never lent */
    if (access("/dev/tty1", R_OK | W_OK) != 0 && access("/dev/tty1", F_OK) == 0)
        expect_uniform("/dev/tty1", CF_DEVICE_TTY, uniform);
    if (access("/dev/console", R_OK | W_OK) != 0 && access("/dev/console", F_OK) == 0)
        expect_uniform("/dev/console", CF_DEVICE_TTY, uniform);

    /* A UART the user can't open passes the checks; the kernel then decides, and a
     * setgid copy has no access to give */
    if (access("/dev/ttyS0", F_OK) == 0 && access("/dev/ttyS0", R_OK | W_OK) != 0) {
        fd = cf_open_device("/dev/ttyS0", O_RDWR, CF_DEVICE_TTY, errstr, sizeof(errstr));
        CHECK(fd < 0 && errno == EACCES && !has_str(errstr, "this setuid helper may open"),
                "/dev/ttyS0: fd %d errno %d '%s'", fd, errno, errstr);
        if (fd >= 0)
            close(fd);
    }

    /* What the user can open still opens */
    fd = cf_open_device("/dev/null", O_RDWR, CF_DEVICE_CHAR, errstr, sizeof(errstr));
    CHECK(fd >= 0, "privileged /dev/null char: %s", errstr);
    if (fd >= 0)
        close(fd);

    /* No /proc (the test root has none): no by-path fallback, and it says why */
    cf_device_set_test_root(tmp);
    expect_refused(pty, CF_DEVICE_TTY, ENOENT, "can't be opened safely by this setuid helper "
            "without /proc mounted");
    cf_device_set_test_root(NULL);

    fd = cf_open_device(pty, O_RDWR, CF_DEVICE_TTY, errstr, sizeof(errstr));
    CHECK(fd >= 0, "privileged own pty: %s", errstr);

    /* Then the helpers' drop: the descriptor outlives the privilege */
    if (fd >= 0) {
        r = cf_drop_to_real_ids();
        CHECK(r == 1, "cf_drop_to_real_ids returned %d", r);
        CHECK(getegid() == getgid() && geteuid() == getuid(), "ids not dropped");
        CHECK(pty_passes(master, fd), "pty doesn't pass data after the drop");
        close(fd);
    }

    close(master);
}

int main(int argc, char *argv[]) {
    char tmp[] = "/tmp/device_open_test.XXXXXX";
    bool privileged = cf_device_privileged();

    (void) argc;
    (void) argv;

    /* A blocked open would hang here; fail instead */
    alarm(30);

    if (mkdtemp(tmp) == NULL) {
        fprintf(stderr, "FAIL mkdtemp: %s\n", strerror(errno));
        return 1;
    }

    test_policy();
    test_user_access();
    test_fd_access(tmp);
    test_open_as_user(tmp);

    if (privileged)
        test_privileged(tmp);
    else
        test_unprivileged(tmp);

    rmdir(tmp);

    printf("device_open_test (%s): %d checks, %d failures\n",
            privileged ? "privileged" : "unprivileged", checks, failures);
    return failures == 0 ? 0 : 1;
}
