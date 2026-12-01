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

#ifndef __DEVICE_OPEN_H__
#define __DEVICE_OPEN_H__

#include <stdbool.h>
#include <stddef.h>
#include <sys/stat.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* What a capture helper expects to find at a device path from a source definition */
typedef enum {
    /* Any character device.  A privileged helper opens only one the user could open. */
    CF_DEVICE_CHAR = 0,

    /* A serial port.  A privileged helper also opens one the user can't, when on Linux sysfs
     * shows a tty with hardware behind it; never a console, virtual terminal or pty. */
    CF_DEVICE_TTY = 1,
} cf_device_kind_t;

/* Opens a device named by a source definition, for helpers which may run setuid or setgid.
 * Only a character device of the given kind is opened: never a block device, file, FIFO or
 * socket, and on Linux the node is checked before it is opened, so a device that acts on
 * open (a watchdog, a tape) isn't touched.  The path is resolved once; what was checked is
 * what is opened.
 *
 * flags is O_RDONLY, O_WRONLY or O_RDWR, optionally with O_NONBLOCK; the descriptor is
 * opened O_NOCTTY and O_CLOEXEC, and blocking unless O_NONBLOCK was asked for.
 *
 * Returns the descriptor, or -1 with errno set and the reason in errstr.  A privileged
 * helper gets one reason for every refusal, so a definition can't learn which paths exist. */
int cf_open_device(const char *path, int flags, cf_device_kind_t kind, char *errstr,
        size_t errsz);

/* Whether the process holds privilege the user who started it doesn't: setuid, setgid, or
 * on Linux file capabilities.  It stays true after the process drops to its real ids. */
bool cf_device_privileged(void);

/* What cf_open_device found out before opening */
typedef enum {
    CF_DEVICE_SUBSYS_UNKNOWN = 0,   /* no sysfs entry, or no sysfs */
    CF_DEVICE_SUBSYS_MATCH = 1,     /* the subsystem the kind expects */
    CF_DEVICE_SUBSYS_OTHER = 2,
} cf_device_subsys_t;

typedef struct {
    mode_t mode;
    cf_device_subsys_t subsys;
    bool hardware;      /* sysfs shows a device behind the node */
    bool user_access;   /* the real user may open it with the access asked for */
    bool privileged;
} cf_device_facts_t;

/* The decision: NULL to open, or why not */
const char *cf_device_refusal(const cf_device_facts_t *facts, cf_device_kind_t kind);

/* Whether the permission bits let a user with these ids open a node with the access mode
 * (O_RDONLY, O_WRONLY or O_RDWR).  ACLs aren't read, and with an ACL set the group bits
 * are its mask, so the answer can be wrong either way; it is only the fallback for
 * cf_device_fd_user_access. */
bool cf_device_user_access(const struct stat *st, int accmode, uid_t uid, gid_t gid,
        const gid_t *groups, size_t n_groups);

/* Whether the real user may open the node with the access mode.  On Linux the kernel
 * decides for the O_PATH descriptor pfd, ACLs included; where it can't (pfd < 0, other
 * systems, kernels before 5.8) the permission bits of st do. */
bool cf_device_fd_user_access(int pfd, const struct stat *st, int accmode);

/* Opens path with the effective ids switched to the real ones, and switches back.  Used
 * where there's no O_PATH, so a privileged helper opens only what the user could.  Returns
 * the descriptor, or -1 with errno set; swap_failed says an id change failed, and then
 * nothing was opened.  A file created with O_CREAT gets mode 0600. */
int cf_device_open_as_user(const char *path, int flags, bool *swap_failed);

/* Tests only: read sysfs and /proc under root instead of / */
void cf_device_set_test_root(const char *root);

/* Tests only: decide access from the permission bits, as on systems without faccessat2 */
void cf_device_set_access_bits_only(bool bits_only);

#ifdef __cplusplus
}
#endif

#endif
