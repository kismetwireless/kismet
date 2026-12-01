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

#ifndef __FIRMWARE_FILE_H__
#define __FIRMWARE_FILE_H__

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Whether the process holds privilege the user who started it doesn't: setuid, setgid, or on
 * Linux file capabilities.  It stays true after the process drops to its real ids.  Callers
 * then must not search a firmware directory the user names, and fw_file_read reads only
 * files that only root can change. */
bool fw_file_privileged(void);

/* fw_file_privileged's decision, from the real and effective ids and the AT_SECURE flag */
bool fw_file_ids_privileged(uid_t ruid, uid_t euid, gid_t rgid, gid_t egid, bool secure);

/* Whether a file may be read while privileged: a regular file owned by root that no other
 * user can write (group write only for group root) */
bool fw_file_stat_trusted(const struct stat *st);

/* The last firmware file fw_file_read refused as untrusted, or NULL */
const char *fw_file_last_refused(void);

/* Many distributions install linux-firmware compressed.  In each firmware directory, a file
 * is looked for as named, then with .zst, then with .xz, for the compressions this build
 * supports, before moving to the next directory, so earlier directories always take
 * precedence. */
#define FW_FILE_MAX_SUFFIXES 3
size_t fw_file_suffixes(const char *suffixes[FW_FILE_MAX_SUFFIXES]);

/* Reads a firmware file, decompressing it if the name ends in .zst or .xz.  The file and
 * the decompressed firmware may each be at most max_len bytes.  Returns 0, or a negative
 * errno: -ENOENT if the file doesn't exist, -EFBIG if it is too large, -EINVAL if it is
 * empty, corrupt or not a regular file, -EACCES if the process is privileged and the file
 * isn't trusted, -ENOTSUP if this build can't decompress it.  Free the data with free(). */
int fw_file_read(const char *path, size_t max_len, uint8_t **data, size_t *len);

#ifdef __cplusplus
}
#endif

#endif
