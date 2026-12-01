/* Firmware reads, and the drop to the real ids, in a setuid or setgid capture helper.
 *
 *   tools/unit.sh <tree> test/firmware_file/fw_privilege_test.c --set framework \
 *       --libs "-llzma -lzstd -lcap -ldl" [--flavor asan|ubsan] [-- privileged]
 *
 * As unit.sh runs it, unprivileged: the privilege decisions; a FIFO named like a firmware
 * file is refused without hanging the open; the user's own file, and a link to it, are read;
 * there are no ids to drop.
 *
 * "privileged": the binary runs setgid to another of the user's groups (chgrp, then chmod
 * 2700, on a filesystem mounted without nosuid), which makes the process privileged as a
 * setuid helper is.  The user's own file and a link to it are refused, a root-owned system
 * file is read, and cf_drop_to_real_ids drops the group for good.
 *
 * -DFW_TEST_BASE builds only the fw_file_read checks, for a tree without the new calls.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "config.h"
#include "firmware_file.h"

#ifndef FW_TEST_BASE
#include "capture_framework.h"
#endif

#define FW_TEST_MAX (1024 * 1024)
#define FW_TEST_CONTENT "FIRMWARE"

static int failures;

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        failures++; \
    } \
} while (0)

static void on_alarm(int sig) {
    static const char msg[] = "FAIL: fw_file_read hung opening a FIFO\n";
    (void) sig;
    if (write(STDERR_FILENO, msg, sizeof(msg) - 1) < 0)
        _exit(2);
    _exit(1);
}

static int read_status(const char *path, size_t *len) {
    uint8_t *data = NULL;
    int r = fw_file_read(path, FW_TEST_MAX, &data, len);

    free(data);
    return r;
}

#ifndef FW_TEST_BASE
static void test_decisions(bool privileged) {
    struct stat st;

    CHECK(!fw_file_ids_privileged(1000, 1000, 1000, 1000, false), "plain user is privileged");
    CHECK(!fw_file_ids_privileged(0, 0, 0, 0, false), "root run as root is privileged");
    CHECK(fw_file_ids_privileged(1000, 0, 1000, 1000, false), "setuid root not privileged");
    CHECK(fw_file_ids_privileged(1000, 1000, 1000, 27, false), "setgid not privileged");
    CHECK(fw_file_ids_privileged(1000, 1000, 1000, 1000, true), "AT_SECURE not privileged");
    CHECK(fw_file_ids_privileged(0, 1000, 0, 0, false), "euid below ruid not privileged");

    CHECK(fw_file_privileged() == privileged, "fw_file_privileged() is %d, expected %d",
            fw_file_privileged(), privileged);

    memset(&st, 0, sizeof(st));
    st.st_mode = S_IFREG | 0644;
    CHECK(fw_file_stat_trusted(&st), "root 0644 file untrusted");

    st.st_mode = S_IFREG | 0664;
    CHECK(fw_file_stat_trusted(&st), "root:root 0664 file untrusted");

    st.st_gid = 1000;
    CHECK(!fw_file_stat_trusted(&st), "group-writable root:1000 file trusted");

    st.st_gid = 0;
    st.st_mode = S_IFREG | 0646;
    CHECK(!fw_file_stat_trusted(&st), "world-writable file trusted");

    st.st_mode = S_IFREG | 0644;
    st.st_uid = 1000;
    CHECK(!fw_file_stat_trusted(&st), "user-owned file trusted");

    st.st_uid = 0;
    st.st_mode = S_IFIFO | 0644;
    CHECK(!fw_file_stat_trusted(&st), "root FIFO trusted");

    st.st_mode = S_IFDIR | 0755;
    CHECK(!fw_file_stat_trusted(&st), "root directory trusted");
}

static void test_drop(bool privileged, const char *own_file) {
    gid_t egid = getegid();
    size_t len = 0;
    int r = cf_drop_to_real_ids();

    if (!privileged) {
        CHECK(r == 0, "cf_drop_to_real_ids() unprivileged returned %d", r);
        return;
    }

    CHECK(r == 1, "cf_drop_to_real_ids() returned %d", r);
    CHECK(getegid() == getgid(), "egid %d still differs from gid %d", (int) getegid(), (int) getgid());
    CHECK(geteuid() == getuid(), "euid %d differs from uid %d", (int) geteuid(), (int) getuid());
    CHECK(setegid(egid) < 0 && errno == EPERM, "the dropped group %d came back", (int) egid);

    /* Still privileged for firmware after the drop: AT_SECURE outlives it */
#ifdef SYS_LINUX
    CHECK(fw_file_privileged(), "no longer privileged after the drop");
    r = read_status(own_file, &len);
    CHECK(r == -EACCES, "user file after the drop: %d, expected -EACCES", r);
#else
    (void) own_file;
    (void) len;
#endif

    CHECK(cf_drop_to_real_ids() == 0, "second drop found ids to drop");
}
#endif

static const char *root_system_file(void) {
    static const char *candidates[] = { "/etc/os-release", "/etc/passwd", NULL };
    struct stat st;

    for (size_t i = 0; candidates[i] != NULL; i++)
        if (stat(candidates[i], &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 0 &&
                !(st.st_mode & (S_IWGRP | S_IWOTH)))
            return candidates[i];

    return NULL;
}

int main(int argc, char *argv[]) {
    const bool privileged = argc > 1 && strcmp(argv[1], "privileged") == 0;
    const bool setid = getuid() != geteuid() || getgid() != getegid();
    const char *tmp = getenv("TMPDIR");
    char dir[256], fw[PATH_MAX], link_path[PATH_MAX], fifo[PATH_MAX];
    const char *sys;
    size_t len = 0;
    FILE *f;
    int r;

    if (privileged != setid) {
        fprintf(stderr, "FAIL: run %s, but the process is %s\n",
                privileged ? "privileged" : "unprivileged", setid ? "setuid/setgid" : "not setuid/setgid");
        return 1;
    }

    /* glibc drops TMPDIR from a setgid process's environment */
    if (tmp == NULL || tmp[0] != '/')
        tmp = "/tmp";

    snprintf(dir, sizeof(dir), "%s/fwprivXXXXXX", tmp);
    if (mkdtemp(dir) == NULL) {
        fprintf(stderr, "FAIL: mkdtemp %s: %s\n", dir, strerror(errno));
        return 1;
    }

    snprintf(fw, sizeof(fw), "%s/fw.bin", dir);
    snprintf(link_path, sizeof(link_path), "%s/link.bin", dir);
    snprintf(fifo, sizeof(fifo), "%s/fifo.bin", dir);

    if ((f = fopen(fw, "w")) == NULL || fputs(FW_TEST_CONTENT, f) < 0 || fclose(f) != 0 ||
            chmod(fw, 0644) < 0 || symlink("fw.bin", link_path) < 0 || mkfifo(fifo, 0644) < 0) {
        fprintf(stderr, "FAIL: test files in %s: %s\n", dir, strerror(errno));
        return 1;
    }

#ifndef FW_TEST_BASE
    test_decisions(privileged);
#endif

    if (privileged) {
        r = read_status(fw, &len);
        CHECK(r == -EACCES, "user file: %d, expected -EACCES", r);
        r = read_status(link_path, &len);
        CHECK(r == -EACCES, "link to user file: %d, expected -EACCES", r);
#ifndef FW_TEST_BASE
        CHECK(fw_file_last_refused() != NULL && strcmp(fw_file_last_refused(), link_path) == 0,
                "last refused: %s, expected %s", fw_file_last_refused() ? fw_file_last_refused() : "(null)",
                link_path);
#endif

        if ((sys = root_system_file()) != NULL) {
            r = read_status(sys, &len);
            CHECK(r == 0 && len > 0, "root file %s: %d, expected 0", sys, r);
        } else {
            fprintf(stderr, "note: no root-owned system file to read\n");
        }
    } else {
        r = read_status(fw, &len);
        CHECK(r == 0 && len == strlen(FW_TEST_CONTENT), "user file: %d len %zu", r, len);
        r = read_status(link_path, &len);
        CHECK(r == 0 && len == strlen(FW_TEST_CONTENT), "link to user file: %d len %zu", r, len);
    }

    signal(SIGALRM, on_alarm);
    alarm(5);
    r = read_status(fifo, &len);
    alarm(0);
    CHECK(r == -EINVAL, "FIFO: %d, expected -EINVAL", r);

#ifndef FW_TEST_BASE
    test_drop(privileged, fw);
#endif

    unlink(fifo);
    unlink(link_path);
    unlink(fw);
    rmdir(dir);

    if (failures) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }

    printf("fw_privilege_test %s: ok\n", privileged ? "privileged" : "unprivileged");
    return 0;
}
