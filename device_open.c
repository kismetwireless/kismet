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
*/

/* O_PATH */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "config.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>

#ifdef SYS_LINUX
#include <sys/auxv.h>
#include <sys/sysmacros.h>
#endif

#include "device_open.h"

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

/* More supplementary groups than this and only the primary group is checked, which can
 * only deny */
#define CF_DEVICE_MAX_GROUPS    65536

/* Tests only */
static char cf_device_test_root[PATH_MAX] = "";
static bool cf_device_bits_only = false;

void cf_device_set_test_root(const char *root) {
    snprintf(cf_device_test_root, sizeof(cf_device_test_root), "%s", root != NULL ? root : "");
}

void cf_device_set_access_bits_only(bool bits_only) {
    cf_device_bits_only = bits_only;
}

bool cf_device_privileged(void) {
    bool secure = false;

    /* Set at exec for setuid, setgid and file capabilities, and kept after an id drop */
#if defined(SYS_LINUX) && defined(AT_SECURE)
    secure = getauxval(AT_SECURE) != 0;
#endif

    return secure || getuid() != geteuid() || getgid() != getegid();
}

bool cf_device_user_access(const struct stat *st, int accmode, uid_t uid, gid_t gid,
        const gid_t *groups, size_t n_groups) {
    unsigned int shift = 0;
    mode_t perm;
    size_t i;

    if (uid == 0)
        return true;

    /* Only the first class that matches counts, as the kernel does */
    if (st->st_uid == uid) {
        shift = 6;
    } else if (st->st_gid == gid) {
        shift = 3;
    } else {
        for (i = 0; i < n_groups; i++) {
            if (groups[i] == st->st_gid) {
                shift = 3;
                break;
            }
        }
    }

    perm = (st->st_mode >> shift) & 07;

    if (accmode != O_WRONLY && !(perm & 04))
        return false;

    if (accmode != O_RDONLY && !(perm & 02))
        return false;

    return true;
}

static bool cf_device_bits_user_access(const struct stat *st, int accmode) {
    gid_t *groups = NULL;
    int n = getgroups(0, NULL);
    bool r;

    if (n > 0 && n <= CF_DEVICE_MAX_GROUPS && (groups = malloc(sizeof(gid_t) * (size_t) n)) != NULL)
        n = getgroups(n, groups);

    if (groups == NULL || n < 0)
        n = 0;

    r = cf_device_user_access(st, accmode, getuid(), getgid(), groups, (size_t) n);

    free(groups);
    return r;
}

bool cf_device_fd_user_access(int pfd, const struct stat *st, int accmode) {
#if defined(SYS_LINUX) && defined(AT_EMPTY_PATH)
    int mode = (accmode != O_WRONLY ? R_OK : 0) | (accmode != O_RDONLY ? W_OK : 0);

    /* faccessat2 checks the node the descriptor names with the real ids, ACLs included;
     * kernels before 5.8 and older C libraries refuse AT_EMPTY_PATH */
    if (pfd >= 0 && !cf_device_bits_only) {
        if (faccessat(pfd, "", mode, AT_EMPTY_PATH) == 0)
            return true;

        if (errno != ENOSYS && errno != EINVAL)
            return false;
    }
#else
    (void) pfd;
#endif

    return cf_device_bits_user_access(st, accmode);
}

int cf_device_open_as_user(const char *path, int flags, bool *swap_failed) {
    uid_t euid = geteuid(), ruid = getuid();
    gid_t egid = getegid(), rgid = getgid();
    int fd = -1, e = EPERM;

    *swap_failed = true;

    /* The group first, while the effective uid may still change it */
    if (egid != rgid && setegid(rgid) < 0)
        return -1;

    if (euid != ruid && seteuid(ruid) < 0) {
        e = errno;
        /* Failing to restore leaves the lower id, which is safe */
        if (egid != rgid && setegid(egid) < 0)
            e = errno;
        errno = e;
        return -1;
    }

    if (geteuid() == ruid && getegid() == rgid) {
        *swap_failed = false;
        fd = open(path, flags, 0600);
        e = errno;
    }

    /* Back to the saved ids; a helper that can't get them back fails the open */
    if ((euid != ruid && seteuid(euid) < 0) || (egid != rgid && setegid(egid) < 0) ||
            geteuid() != euid || getegid() != egid) {
        e = errno;
        if (fd >= 0)
            close(fd);
        *swap_failed = true;
        errno = e;
        return -1;
    }

    if (fd < 0)
        errno = e;

    return fd;
}

#ifdef SYS_LINUX
/* A tty's sysfs node names the tty subsystem; one with hardware behind it (a USB serial
 * adapter, a UART) has a device link, which consoles, virtual terminals and ptys don't */
static cf_device_subsys_t cf_device_sysfs_tty(dev_t rdev, bool *hardware) {
    char path[PATH_MAX], target[PATH_MAX];
    const char *name;
    struct stat st;
    ssize_t n;
    int r;

    *hardware = false;

    r = snprintf(path, sizeof(path), "%s/sys/dev/char/%u:%u/subsystem", cf_device_test_root,
            major(rdev), minor(rdev));
    if (r < 0 || (size_t) r >= sizeof(path))
        return CF_DEVICE_SUBSYS_UNKNOWN;

    if ((n = readlink(path, target, sizeof(target) - 1)) <= 0)
        return CF_DEVICE_SUBSYS_UNKNOWN;
    target[n] = '\0';

    name = strrchr(target, '/');
    name = name != NULL ? name + 1 : target;

    if (strcmp(name, "tty") != 0)
        return CF_DEVICE_SUBSYS_OTHER;

    r = snprintf(path, sizeof(path), "%s/sys/dev/char/%u:%u/device", cf_device_test_root,
            major(rdev), minor(rdev));
    *hardware = r > 0 && (size_t) r < sizeof(path) && lstat(path, &st) == 0;

    return CF_DEVICE_SUBSYS_MATCH;
}
#endif

const char *cf_device_refusal(const cf_device_facts_t *facts, cf_device_kind_t kind) {
    if (!S_ISCHR(facts->mode)) {
        if (S_ISBLK(facts->mode))
            return "is a block device";
        if (S_ISREG(facts->mode))
            return "is a file";
        if (S_ISFIFO(facts->mode))
            return "is a FIFO";
        if (S_ISSOCK(facts->mode))
            return "is a socket";
        if (S_ISDIR(facts->mode))
            return "is a directory";
        return "is not a device";
    }

    if (kind == CF_DEVICE_TTY && facts->subsys == CF_DEVICE_SUBSYS_OTHER)
        return "is another kind of device";

    if (!facts->privileged || facts->user_access)
        return NULL;

    /* Lending the helper's privilege: only to a serial port with hardware behind it */
    if (kind == CF_DEVICE_TTY && facts->subsys == CF_DEVICE_SUBSYS_MATCH && facts->hardware)
        return NULL;

    return "is not a device this setuid helper may open for the user running it";
}

static const char *cf_device_kind_name(cf_device_kind_t kind) {
    return kind == CF_DEVICE_TTY ? "serial port" : "character device";
}

/* One reason for every refusal of a privileged open, so a definition can't probe paths
 * the user can't see */
static int cf_device_refuse(const char *path, cf_device_kind_t kind, bool privileged,
        const char *why, int err, char *errstr, size_t errsz) {
    if (privileged)
        snprintf(errstr, errsz, "%s is not a %s this setuid helper may open; it opens only "
                "serial ports with hardware behind them, or devices the user running it can "
                "open", path, cf_device_kind_name(kind));
    else
        snprintf(errstr, errsz, "%s %s, not a %s", path, why, cf_device_kind_name(kind));

    errno = privileged ? EPERM : err;
    return -1;
}

int cf_open_device(const char *path, int flags, cf_device_kind_t kind, char *errstr,
        size_t errsz) {
    cf_device_facts_t facts;
    struct stat st, ost;
    struct termios tio;
    const char *why;
    int accmode = flags & O_ACCMODE;
    int open_flags, fd, fl, e;
#if defined(SYS_LINUX) && defined(O_PATH)
    char procpath[PATH_MAX + 32];
    int pfd;
#endif

    if (path == NULL || path[0] == '\0' || (flags & ~(O_ACCMODE | O_NONBLOCK)) != 0 ||
            (accmode != O_RDONLY && accmode != O_WRONLY && accmode != O_RDWR) ||
            (kind != CF_DEVICE_CHAR && kind != CF_DEVICE_TTY)) {
        snprintf(errstr, errsz, "invalid device open request");
        errno = EINVAL;
        return -1;
    }

    memset(&facts, 0, sizeof(facts));
    facts.privileged = cf_device_privileged();

    /* Non-blocking, so a tty waiting for carrier can't hang the open */
    open_flags = accmode | O_NOCTTY | O_CLOEXEC | O_NONBLOCK;

#if defined(SYS_LINUX) && defined(O_PATH)
    /* An O_PATH descriptor names the node without opening it, so nothing on the device
     * runs until the checks pass, and the open below reaches the same node */
    if ((pfd = open(path, O_PATH | O_CLOEXEC)) < 0 || fstat(pfd, &st) < 0) {
        e = errno;
        if (pfd >= 0)
            close(pfd);

        if (facts.privileged)
            return cf_device_refuse(path, kind, true, NULL, e, errstr, errsz);

        snprintf(errstr, errsz, "%s: %s", path, strerror(e));
        errno = e;
        return -1;
    }
#else
    if (stat(path, &st) < 0) {
        e = errno;

        if (facts.privileged)
            return cf_device_refuse(path, kind, true, NULL, e, errstr, errsz);

        snprintf(errstr, errsz, "%s: %s", path, strerror(e));
        errno = e;
        return -1;
    }
#endif

    facts.mode = st.st_mode;

    if (S_ISCHR(st.st_mode)) {
#if defined(SYS_LINUX) && defined(O_PATH)
        facts.user_access = cf_device_fd_user_access(pfd, &st, accmode);
#else
        facts.user_access = cf_device_fd_user_access(-1, &st, accmode);
#endif

#ifdef SYS_LINUX
        if (kind == CF_DEVICE_TTY)
            facts.subsys = cf_device_sysfs_tty(st.st_rdev, &facts.hardware);
#endif
    }

    if ((why = cf_device_refusal(&facts, kind)) != NULL) {
#if defined(SYS_LINUX) && defined(O_PATH)
        close(pfd);
#endif
        return cf_device_refuse(path, kind, facts.privileged, why, ENODEV, errstr, errsz);
    }

#if defined(SYS_LINUX) && defined(O_PATH)
    snprintf(procpath, sizeof(procpath), "%s/proc/self/fd/%d", cf_device_test_root, pfd);
    fd = open(procpath, open_flags);
    e = errno;

    /* Without /proc only an unprivileged helper opens by the path again; what it reaches
     * is still checked below */
    if (fd < 0 && e == ENOENT) {
        if (facts.privileged) {
            close(pfd);
            snprintf(errstr, errsz, "%s can't be opened safely by this setuid helper without "
                    "/proc mounted", path);
            errno = ENOENT;
            return -1;
        }

        fd = open(path, open_flags);
        e = errno;
    }

    close(pfd);
#else
    if (facts.privileged) {
        bool swap_failed;

        /* No O_PATH: the path could change after the checks, so a privileged helper opens
         * it as the user, which is all the checks allowed anyway */
        fd = cf_device_open_as_user(path, open_flags, &swap_failed);
        e = errno;

        if (fd < 0 && swap_failed) {
            snprintf(errstr, errsz, "%s: could not switch to the user's ids to open it: %s",
                    path, strerror(e));
            errno = e;
            return -1;
        }
    } else {
        fd = open(path, open_flags);
        e = errno;
    }
#endif

    if (fd < 0) {
        snprintf(errstr, errsz, "%s: %s", path, strerror(e));
        errno = e;
        return -1;
    }

    if (fstat(fd, &ost) < 0 || !S_ISCHR(ost.st_mode) || ost.st_dev != st.st_dev ||
            ost.st_ino != st.st_ino || ost.st_rdev != st.st_rdev) {
        close(fd);
        snprintf(errstr, errsz, "%s changed while it was being opened", path);
        errno = EAGAIN;
        return -1;
    }

    if (kind == CF_DEVICE_TTY && tcgetattr(fd, &tio) < 0) {
        close(fd);
        return cf_device_refuse(path, kind, facts.privileged, "is another kind of device", ENOTTY,
                errstr, errsz);
    }

    if (!(flags & O_NONBLOCK) &&
            ((fl = fcntl(fd, F_GETFL)) < 0 || fcntl(fd, F_SETFL, fl & ~O_NONBLOCK) < 0)) {
        e = errno;
        close(fd);
        snprintf(errstr, errsz, "%s: could not set blocking mode: %s", path, strerror(e));
        errno = e;
        return -1;
    }

    return fd;
}
