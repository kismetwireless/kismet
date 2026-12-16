/* Tests for the server's SIGCHLD disposition (kis_ipc_install_sigchld_handler in
 * kis_ipc_child.h): SIG_DFL and an inherited SIG_IGN get the no-op handler, so a blocked SIGCHLD
 * reaches sigwait and waitpid still gets the exit status; a handler set by someone else is kept.
 * Then the reap pattern the server uses: SIGCHLD blocked, a thread in sigwait reaping on each
 * signal, a child's exit reaped within a few ms.
 *
 *   make test/ipc_child/sigchld_test && test/ipc_child/sigchld_test
 */

#include "config.h"

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <thread>

#include "kis_ipc_child.h"

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

static void set_disposition(void (*h)(int), int flags) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = h;
    sa.sa_flags = flags;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGCHLD, &sa, nullptr);
}

static struct sigaction current() {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sigaction(SIGCHLD, nullptr, &sa);
    return sa;
}

static bool is_installed(const struct sigaction& sa) {
    return !(sa.sa_flags & SA_SIGINFO) && sa.sa_handler != SIG_DFL && sa.sa_handler != SIG_IGN &&
        (sa.sa_flags & SA_RESTART) && (sa.sa_flags & SA_NOCLDSTOP);
}

static void test_from_default() {
    set_disposition(SIG_DFL, 0);

    CHECK(kis_ipc_install_sigchld_handler());
    CHECK(is_installed(current()));

    // Installed already: kept, not replaced
    CHECK(!kis_ipc_install_sigchld_handler());
    CHECK(is_installed(current()));
}

static void test_from_ignored() {
    set_disposition(SIG_IGN, 0);

    CHECK(kis_ipc_install_sigchld_handler());
    CHECK(is_installed(current()));

    // With SIG_IGN the kernel reaps the child itself and waitpid fails with ECHILD
    const pid_t pid = fork();
    if (pid == 0)
        _exit(7);
    CHECK(pid > 0);

    int status = 0;
    pid_t r;
    do {
        r = waitpid(pid, &status, 0);
    } while (r < 0 && errno == EINTR);

    CHECK(r == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 7);
}

static std::atomic<int> custom_calls{0};
static void custom_handler(int) {
    custom_calls++;
}

static void test_custom_kept() {
    set_disposition(custom_handler, 0);

    CHECK(!kis_ipc_install_sigchld_handler());
    CHECK(current().sa_handler == custom_handler);
}

// The server's pattern: the signal blocked everywhere, one thread taking it with sigwait
static void test_sigwait_reap() {
    set_disposition(SIG_DFL, 0);
    CHECK(kis_ipc_install_sigchld_handler());

    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGCHLD);
    sigaddset(&mask, SIGUSR1);
    pthread_sigmask(SIG_BLOCK, &mask, nullptr);

    constexpr int runs = 20;
    std::atomic<pid_t> want{0};
    std::atomic<int> reaped{0};
    std::atomic<int64_t> reaped_at_us{0};
    std::atomic<bool> stop{false};

    auto now_us = []() -> int64_t {
        return std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::steady_clock::now().time_since_epoch()).count();
    };

    std::thread sigthread([&]() {
        while (!stop) {
            int sig = 0;
            if (sigwait(&mask, &sig) != 0)
                continue;
            if (sig != SIGCHLD)
                continue;

            int status;
            pid_t p;
            while ((p = waitpid(-1, &status, WNOHANG)) > 0) {
                if (p == want) {
                    reaped_at_us = now_us();
                    reaped++;
                }
            }
        }
    });

    int64_t worst_us = 0;
    int on_time = 0;

    for (int i = 0; i < runs; i++) {
        const int before = reaped;

        // The child exits when told, after want holds its PID
        int go[2];
        CHECK(pipe(go) == 0);

        const pid_t pid = fork();
        if (pid == 0) {
            char c;
            close(go[1]);
            (void) !read(go[0], &c, 1);
            _exit(0);
        }
        CHECK(pid > 0);
        close(go[0]);
        want = pid;

        const auto start = now_us();
        close(go[1]);

        const auto deadline = start + 1000000;
        while (reaped == before && now_us() < deadline)
            std::this_thread::sleep_for(std::chrono::microseconds(200));

        CHECK(reaped == before + 1);
        const auto took = reaped_at_us - start;
        if (took > worst_us)
            worst_us = took;
        if (took < 20000)
            on_time++;
    }

    stop = true;
    pthread_kill(sigthread.native_handle(), SIGUSR1);
    sigthread.join();

    printf("sigwait reap: %d/%d within 20 ms, worst %lld us\n", on_time, runs, (long long) worst_us);
    CHECK(on_time == runs);
}

int main() {
    test_from_default();
    test_from_ignored();
    test_custom_kept();
    test_sigwait_reap();

    if (failures) {
        fprintf(stderr, "sigchld_test: %d failure(s)\n", failures);
        return 1;
    }

    printf("sigchld_test: ok\n");
    return 0;
}
