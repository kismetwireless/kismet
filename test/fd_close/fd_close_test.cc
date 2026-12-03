/* Tests for close_fds_except (kis_fd_close.h): in a forked child, open descriptors at known
 * numbers, close all but a keep list, and report which survived over stdout.
 *
 *   make test/fd_close/fd_close_test && test/fd_close/fd_close_test
 */

#include "config.h"

#include <climits>
#include <cstdio>
#include <cstring>
#include <set>
#include <string>
#include <vector>

#include <fcntl.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#include "kis_fd_close.h"

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

static int high_fd = 0;

static std::vector<int> probe_fds() {
    std::vector<int> fds;
    for (int fd = 3; fd <= 12; fd++)
        fds.push_back(fd);
    for (int fd : {20, 21, 50, 200})
        fds.push_back(fd);
    if (high_fd > 200)
        fds.push_back(high_fd);
    return fds;
}

struct result {
    bool ran = false;
    bool ret = false;
    std::set<int> open;
};

// Child: every probe fd open (stdio kept as the parent left it, stdout the report pipe), then
// close_fds_except(keep, n), then one line: the return value and the probe fds still open
static result run(const int *keep, size_t n) {
    result res;

    int rp[2];
    if (pipe(rp) < 0)
        return res;

    pid_t pid = fork();
    if (pid < 0) {
        close(rp[0]);
        close(rp[1]);
        return res;
    }

    if (pid == 0) {
        if (dup2(rp[1], STDOUT_FILENO) < 0)
            _exit(2);

        int src = open("/dev/null", O_RDONLY);
        if (src < 0)
            _exit(2);
        for (int fd : probe_fds()) {
            if (fd != src && dup2(src, fd) < 0)
                _exit(2);
        }

        bool ret = close_fds_except(keep, n);

        std::string line = ret ? "1" : "0";
        for (int fd : probe_fds()) {
            if (fcntl(fd, F_GETFD) != -1) {
                line += ' ';
                line += std::to_string(fd);
            }
        }
        if (fcntl(STDERR_FILENO, F_GETFD) == -1)
            line += " stderr-closed";
        line += "\n";

        if (write(STDOUT_FILENO, line.data(), line.size()) != static_cast<ssize_t>(line.size()))
            _exit(2);
        _exit(0);
    }

    close(rp[1]);

    std::string out;
    char buf[512];
    ssize_t r;
    while ((r = read(rp[0], buf, sizeof(buf))) > 0)
        out.append(buf, static_cast<size_t>(r));
    close(rp[0]);

    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
        return res;

    if (out.empty() || out.back() != '\n' || out.find("stderr-closed") != std::string::npos)
        return res;

    res.ran = true;
    res.ret = out[0] == '1';
    for (size_t pos = 1; pos < out.size(); ) {
        char *end = nullptr;
        long v = strtol(out.c_str() + pos, &end, 10);
        if (end == out.c_str() + pos)
            break;
        res.open.insert(static_cast<int>(v));
        pos = static_cast<size_t>(end - out.c_str());
    }

    return res;
}

static void expect(const std::vector<int>& keep, const std::set<int>& want_open, bool want_ret = true) {
    auto r = run(keep.empty() ? nullptr : keep.data(), keep.size());
    CHECK(r.ran);
    CHECK(r.ret == want_ret);
    CHECK(r.open == want_open);
    if (r.open != want_open) {
        fprintf(stderr, "  keep:");
        for (int k : keep)
            fprintf(stderr, " %d", k);
        fprintf(stderr, "\n  open:");
        for (int o : r.open)
            fprintf(stderr, " %d", o);
        fprintf(stderr, "\n");
    }
}

int main() {
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY && rl.rlim_cur > 201)
        high_fd = static_cast<int>(rl.rlim_cur > 4096 ? 4095 : rl.rlim_cur - 1);

    std::set<int> all;
    for (int fd : probe_fds())
        all.insert(fd);

    // Nothing kept
    expect({}, {});

    // Adjacent, unsorted, duplicated, beyond a gap, the first and last probes
    expect({5, 6}, {5, 6});
    expect({20, 7, 11}, {7, 11, 20});
    expect({9, 9, 9}, {9});
    expect({4, 200}, {4, 200});
    expect({3, 12}, {3, 12});
    expect({50, 21, 20, 3}, {3, 20, 21, 50});
    if (high_fd)
        expect({high_fd, 10}, {10, high_fd});

    // stdio and negative values are ignored, stdio stays open (checked in the child)
    expect({0, 1, 2, -1, 8}, {8});
    expect({-5}, {});

    // The most that can be kept, and one too many: nothing is closed then
    expect({3, 4, 5, 6, 7, 8, 9, 10}, {3, 4, 5, 6, 7, 8, 9, 10});
    expect({3, 4, 5, 6, 7, 8, 9, 10, 11}, all, false);

    // A keep list of INT_MAX closes all below it without running past it
    expect({INT_MAX}, {});
    expect({INT_MAX, 7}, {7});

    // No list with a count is refused
    auto r = run(nullptr, 1);
    CHECK(r.ran && !r.ret && r.open == all);

    if (failures) {
        fprintf(stderr, "fd_close_test: %d failure(s)\n", failures);
        return 1;
    }

    printf("fd_close_test: ok\n");
    return 0;
}
