/* Tests for the reasons a local helper's end gives (kis_ipc_exit_text and
 * kis_ipc_bare_close_reason in kis_ipc_child.h), from the wait statuses of real children.
 *
 *   make test/ipc_child/exit_text_test && test/ipc_child/exit_text_test
 */

#include "config.h"

#include <cstdio>
#include <signal.h>
#include <string>
#include <sys/wait.h>
#include <unistd.h>

#include "kis_ipc_child.h"

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

// The wait status of a child that exits with code, or dies of sig when sig != 0
static int child_status(int code, int sig) {
    const pid_t pid = fork();

    if (pid == 0) {
        if (sig != 0) {
            signal(sig, SIG_DFL);
            kill(getpid(), sig);
            pause();
        }
        _exit(code);
    }

    int status = 0;
    if (pid < 0 || waitpid(pid, &status, 0) != pid) {
        fprintf(stderr, "could not run a child\n");
        failures++;
    }

    return status;
}

static bool starts_with(const std::string& s, const std::string& p) {
    return s.compare(0, p.size(), p) == 0;
}

static void test_exit_text() {
    CHECK(kis_ipc_exit_text(child_status(0, 0)) == "Process exited with status 0");
    CHECK(kis_ipc_exit_text(child_status(3, 0)) == "Process exited with status 3");
    CHECK(kis_ipc_exit_text(child_status(255, 0)) == "Process exited with status 255");

    const auto killed = kis_ipc_exit_text(child_status(0, SIGKILL));
    CHECK(starts_with(killed, "Process killed by signal 9"));
    CHECK(kis_ipc_bare_close_reason(killed));

    const auto termed = kis_ipc_exit_text(child_status(0, SIGTERM));
    CHECK(starts_with(termed, "Process killed by signal 15"));
    CHECK(kis_ipc_bare_close_reason(termed));

    const auto usr1 = kis_ipc_exit_text(child_status(0, SIGUSR1));
    CHECK(starts_with(usr1, "Process killed by signal " + std::to_string(SIGUSR1)));
    CHECK(kis_ipc_bare_close_reason(usr1));

    // Neither exited nor signalled (a stopped status: 0x7f low byte)
    const auto other = kis_ipc_exit_text(0x137f);
    CHECK(other == "Process ended (wait status 0x137f)");
    CHECK(kis_ipc_bare_close_reason(other));
}

static void test_bare_reason() {
    CHECK(kis_ipc_bare_close_reason("IPC connection closed"));
    CHECK(kis_ipc_bare_close_reason("IPC connection aborted"));
    CHECK(kis_ipc_bare_close_reason("IPC connection error: Bad file descriptor"));
    CHECK(kis_ipc_bare_close_reason("Process exited with status 0"));
    CHECK(kis_ipc_bare_close_reason("Process exited with status 3"));
    CHECK(kis_ipc_bare_close_reason("Process killed by signal 9 (Killed)"));
    CHECK(kis_ipc_bare_close_reason("Process killed by signal 9"));

    // A capture tool's text in front of the transport is not bare
    CHECK(!kis_ipc_bare_close_reason("decoder exited (IPC connection closed)"));
    CHECK(!kis_ipc_bare_close_reason("decoder exited (Process exited with status 3)"));
    CHECK(!kis_ipc_bare_close_reason(""));
    CHECK(!kis_ipc_bare_close_reason("IPC connection closed "));
    CHECK(!kis_ipc_bare_close_reason("Process exited with status "));
    CHECK(!kis_ipc_bare_close_reason("Process exited with status 3 extra"));
    CHECK(!kis_ipc_bare_close_reason("Process exited with status 3 (IPC connection closed)"));
    CHECK(!kis_ipc_bare_close_reason("Process exited with status -1"));
    CHECK(!kis_ipc_bare_close_reason("Process killed by signal x (Killed)"));
    CHECK(!kis_ipc_bare_close_reason("Process killed by signal 9 (Killed) (IPC connection closed)"));
    CHECK(!kis_ipc_bare_close_reason("Process killed by signal 9 ()"));
    CHECK(!kis_ipc_bare_close_reason("Process killed by signal 9 Killed"));
    CHECK(!kis_ipc_bare_close_reason("Process ended (wait status 0x)"));
    CHECK(!kis_ipc_bare_close_reason("Process ended (wait status 0x7g)"));
    CHECK(!kis_ipc_bare_close_reason("did not get a ping response from the capture"));
}

int main() {
    test_exit_text();
    test_bare_reason();

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    printf("ipc exit text tests passed\n");
    return 0;
}
