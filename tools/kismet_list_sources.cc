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

/*
 * kismet_list_sources: what the web UI's Data Sources window lists as available interfaces,
 * without a server.  Every installed capture tool that can list is started the way the server
 * starts it, asked over the capture protocol, and stopped; the answers are printed for people
 * or as the /datasource/list_interfaces JSON.
 *
 * Single-threaded: one poll() loop over every tool's pipes and a self-pipe for signals.
 */

#include "config.h"

#include <algorithm>
#include <cerrno>
#include <climits>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#include <fcntl.h>
#include <getopt.h>
#include <poll.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef __linux__
#include <sys/prctl.h>
#endif

#if defined(__linux__) || defined(__FreeBSD__)
extern char **environ;
#endif

#include "datasource_catalog.h"
#include "fmt.h"
#include "kis_external_packet.h"
#include "kis_external_text.h"
#include "kis_fd_close.h"
#include "list_sources_frame.h"
#include "list_sources_output.h"
#include "list_sources_run.h"
#include "version.h"

namespace ls = list_sources;

namespace {
    constexpr const char *prog = "kismet_list_sources";

    constexpr int exit_usage = 1;
    constexpr int exit_interrupted = 130;

    constexpr unsigned int default_timeout_s = 10;
    constexpr unsigned int max_timeout_s = 300;
    constexpr int64_t poll_cap_ms = 100;
    // A leader SIGKILLed but not yet reapable (stuck in the kernel) is left behind after this
    constexpr int64_t reap_abandon_ms = 1000;
    constexpr size_t read_chunk = 4096;
    constexpr size_t read_rounds = 16;

    volatile sig_atomic_t signal_seen = 0;
    int signal_pipe_w = -1;

    // Only async-signal-safe calls; a full pipe drops the byte, one pending is enough
    void signal_handler(int sig) {
        const int saved = errno;
        signal_seen = sig;
        const char c = 0;
        if (signal_pipe_w >= 0)
            (void) !write(signal_pipe_w, &c, 1);
        errno = saved;
    }

    constexpr int handled_signals[] = { SIGINT, SIGTERM, SIGHUP };

    int64_t mono_ms() {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return static_cast<int64_t>(ts.tv_sec) * 1000 + ts.tv_nsec / 1000000;
    }

    bool set_cloexec(int fd) {
        int f = fcntl(fd, F_GETFD);
        return f >= 0 && fcntl(fd, F_SETFD, f | FD_CLOEXEC) == 0;
    }

    bool set_nonblock(int fd) {
        int f = fcntl(fd, F_GETFL);
        return f >= 0 && fcntl(fd, F_SETFL, f | O_NONBLOCK) == 0;
    }

    // Both ends close-on-exec; no pipe2 on macOS, and nothing else runs between the calls
    bool make_pipe(int p[2]) {
        if (pipe(p) < 0)
            return false;
        if (!set_cloexec(p[0]) || !set_cloexec(p[1])) {
            close(p[0]);
            close(p[1]);
            return false;
        }
        return true;
    }

    void close_fd(int& fd) {
        if (fd >= 0)
            close(fd);
        fd = -1;
    }

    // Pipes made later must not land on stdin, stdout or stderr
    bool stdio_open() {
        for (int fd = 0; fd <= 2; fd++) {
            if (fcntl(fd, F_GETFD) >= 0)
                continue;
            if (errno != EBADF)
                return false;
            int n = open("/dev/null", O_RDWR);
            if (n != fd) {
                if (n >= 0)
                    close(n);
                return false;
            }
        }
        return true;
    }

    struct options {
        std::vector<std::string> helper_paths;
        unsigned int timeout_s = default_timeout_s;
        std::vector<std::string> types;
        std::vector<std::string> exclude_types;
        std::vector<std::string> exclude_ifaces;
        bool json = false;
        bool verbose = false;
    };

    void usage(FILE *f) {
        fmt::print(f,
"Usage: {} [options]\n"
"\n"
"Lists the interfaces the Kismet capture tools installed here can open, as the web UI's\n"
"Data Sources window does, without a running server.  Every capture tool that can list is\n"
"started as the server starts it, as the user running this tool, and asked over the capture\n"
"protocol; they run at once, within one timeout.\n"
"\n"
"  --helper-path DIR          Where the capture tools are (repeatable, searched in order;\n"
"                             default {}, as the server's kismet.helpers.path)\n"
"  --timeout S                Seconds to wait for the answers, 1-{} (default {})\n"
"  --type TYPE                Only this source type (repeatable)\n"
"  --exclude-type TYPE        Skip this source type (repeatable), like\n"
"                             kismet.sources.mask_type\n"
"  --exclude-interface IFACE  Leave out this interface (repeatable), like\n"
"                             kismet.sources.mask_interface\n"
"  --json                     Print the /datasource/list_interfaces JSON array on stdout;\n"
"                             status goes to stderr\n"
"  -v, --verbose              Show every capture tool's status, its messages and output\n"
"  --version                  Print the version\n"
"  -h, --help                 This help\n"
"\n"
"Each interface is shown with the source line to give Kismet (-c, or kismet.source= in\n"
"kismet_site.conf).  Listing is not passive for every type: cellular tools open their serial\n"
"ports and send AT commands, as opening the Data Sources window does.\n"
"\n"
"Only the source types built into Kismet are listed, not plugin types.  Capture tools that\n"
"speak only the old v2 (protobuf) protocol are reported as legacy_v2.  Tools from a build tree\n"
"have no file capabilities and may see fewer devices than installed ones.  Run as root, tools\n"
"whose file or any directory above it is not owned by root, or is writable by others, are\n"
"skipped.  For a remote capture sensor, run this on the sensor.  A running server's own list\n"
"is /datasource/list_interfaces.json.\n"
"\n"
"Exit: 0 when every tool answered (any number of interfaces), 2 when one or more failed or\n"
"timed out, 1 for a usage or setup error, 130 when interrupted.\n",
            prog, BIN_LOC, max_timeout_s, default_timeout_s);
    }

    [[noreturn]] void usage_error(const std::string& msg) {
        fmt::print(stderr, "{}: {}\nTry '{} --help'.\n", prog, msg, prog);
        exit(exit_usage);
    }

    const datasource_catalog_entry *catalog_find(std::string_view type) {
        for (const auto& e : datasource_catalog)
            if (e.type == type)
                return &e;
        return nullptr;
    }

    std::string catalog_type(const char *arg, std::string_view opt) {
        // Only catalogued names, so nothing from the command line becomes part of a path
        auto e = catalog_find(arg);
        if (e == nullptr)
            usage_error(fmt::format("{}: unknown source type '{}'", opt, ls::display_text(arg)));
        return std::string(e->type);
    }

    options parse_options(int argc, char *argv[]) {
        enum : int { opt_helper_path = 1000, opt_timeout, opt_type, opt_exclude_type, opt_exclude_iface,
            opt_json, opt_version };

        static const struct option longopts[] = {
            { "helper-path", required_argument, nullptr, opt_helper_path },
            { "timeout", required_argument, nullptr, opt_timeout },
            { "type", required_argument, nullptr, opt_type },
            { "exclude-type", required_argument, nullptr, opt_exclude_type },
            { "exclude-interface", required_argument, nullptr, opt_exclude_iface },
            { "json", no_argument, nullptr, opt_json },
            { "verbose", no_argument, nullptr, 'v' },
            { "version", no_argument, nullptr, opt_version },
            { "help", no_argument, nullptr, 'h' },
            { nullptr, 0, nullptr, 0 },
        };

        options o;
        int c;

        // "+": stop at the first non-option whatever POSIXLY_CORRECT says
        while ((c = getopt_long(argc, argv, "+vh", longopts, nullptr)) != -1) {
            switch (c) {
                case opt_helper_path:
                    if (optarg[0] == 0 || strlen(optarg) >= PATH_MAX)
                        usage_error("--helper-path needs a directory");
                    o.helper_paths.emplace_back(optarg);
                    break;
                case opt_timeout: {
                    char *end = nullptr;
                    errno = 0;
                    const unsigned long t = strtoul(optarg, &end, 10);
                    if (optarg[0] < '0' || optarg[0] > '9' || *end != 0 || errno != 0 || t < 1 || t > max_timeout_s)
                        usage_error(fmt::format("--timeout must be 1 to {} seconds", max_timeout_s));
                    o.timeout_s = static_cast<unsigned int>(t);
                    break;
                }
                case opt_type:
                    o.types.push_back(catalog_type(optarg, "--type"));
                    break;
                case opt_exclude_type:
                    o.exclude_types.push_back(catalog_type(optarg, "--exclude-type"));
                    break;
                case opt_exclude_iface:
                    // Empty would match every interface without a capture interface
                    if (optarg[0] == 0 || strlen(optarg) > kis_external_text::capture_text_max_len)
                        usage_error("--exclude-interface needs a name of at most 1024 bytes");
                    o.exclude_ifaces.emplace_back(optarg);
                    break;
                case opt_json:
                    o.json = true;
                    break;
                case 'v':
                    o.verbose = true;
                    break;
                case opt_version:
                    fmt::print("{} Kismet {}.{}.{}-{}\n", prog, VERSION_MAJOR, VERSION_MINOR, VERSION_TINY,
                            VERSION_GIT_COMMIT);
                    exit(0);
                case 'h':
                    usage(stdout);
                    exit(0);
                default:
                    fmt::print(stderr, "Try '{} --help'.\n", prog);
                    exit(exit_usage);
            }
        }

        if (optind < argc)
            usage_error(fmt::format("unexpected argument '{}'", ls::display_text(argv[optind])));

        for (const auto& t : o.types) {
            if (!catalog_find(t)->list_capable)
                usage_error(fmt::format("--type: {} sources can't list interfaces on this system", t));
        }

        if (o.helper_paths.empty())
            o.helper_paths.emplace_back(BIN_LOC);

        return o;
    }

    // Where a capture tool will be run from
    struct resolved_helper {
        ls::outcome result = ls::outcome::pending;
        std::string reason;
        std::string path;
        // Opened for fexecve on a root run, close-on-exec
        int exec_fd = -1;
    };

    // lstat of a resolved path and every directory above it, checked for a root run; the reason
    // when it isn't safe, empty when it is
    std::string root_path_problem(const std::string& resolved, bool is_dir) {
        std::vector<ls::path_component> comps;
        for (const auto& p : ls::path_components(resolved)) {
            struct stat st;
            if (lstat(p.c_str(), &st) < 0)
                return fmt::format("{}: {}", p, strerror(errno));
            comps.push_back({p, st.st_uid, st.st_mode});
        }

        auto v = ls::check_root_path(comps, is_dir);
        if (!v.ok)
            return fmt::format("not run as root: {} {}", v.path, v.why);
        return {};
    }

    // Root runs: the directory the tool was found in (whoever controls it picks what a symlink
    // there runs), the resolved file and every directory above both, checked with lstat, then
    // the file opened and matched to what was checked, so a swap after the check isn't run
    resolved_helper check_root_helper(resolved_helper r, const std::string& found_dir) {
        auto why = root_path_problem(found_dir, true);
        if (why.empty())
            why = root_path_problem(r.path, false);
        if (!why.empty()) {
            r.result = ls::outcome::unsafe_path;
            r.reason = std::move(why);
            return r;
        }

        struct stat checked;
        if (lstat(r.path.c_str(), &checked) < 0) {
            r.result = ls::outcome::unsafe_path;
            r.reason = fmt::format("{}: {}", r.path, strerror(errno));
            return r;
        }

        int fd = open(r.path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        struct stat opened;
        if (fd < 0 || fstat(fd, &opened) < 0 || !S_ISREG(opened.st_mode) ||
                opened.st_dev != checked.st_dev || opened.st_ino != checked.st_ino ||
                opened.st_uid != 0 || (opened.st_mode & (S_IWGRP | S_IWOTH))) {
            if (fd >= 0)
                close(fd);
            r.result = ls::outcome::unsafe_path;
            r.reason = fmt::format("not run as root: {} changed while it was checked", r.path);
            return r;
        }

        r.exec_fd = fd;
        return r;
    }

    // As the server's run_ipc: the first regular file with an owner execute bit in the helper
    // paths, in order; directories are skipped
    resolved_helper resolve_helper(const options& o, std::string_view binary, bool as_root) {
        resolved_helper r;

        for (const auto& dir : o.helper_paths) {
            const auto candidate = fmt::format("{}/{}", dir, binary);
            struct stat st;

            if (stat(candidate.c_str(), &st) < 0 || S_ISDIR(st.st_mode) || !(st.st_mode & S_IXUSR))
                continue;

            char resolved[PATH_MAX];
            if (realpath(candidate.c_str(), resolved) == nullptr)
                continue;

            r.path = resolved;
            if (!as_root)
                return r;

            if (realpath(dir.c_str(), resolved) == nullptr) {
                r.result = ls::outcome::unsafe_path;
                r.reason = fmt::format("{}: {}", ls::display_text(dir), strerror(errno));
                return r;
            }
            return check_root_helper(std::move(r), resolved);
        }

        r.result = ls::outcome::not_installed;
        return r;
    }

    struct helper_proc {
        ls::helper_run run;
        pid_t pid = -1;
        int ipc_w = -1;         // our end of the helper's --in-fd
        int ipc_r = -1;         // our end of its --out-fd
        int cap_r = -1;         // its stdout and stderr
        int status_r = -1;      // errno if exec failed; EOF once it exec'd
        std::string ipc_buf;
        size_t ipc_total = 0;
        uint32_t ping_seqno = ls::listreq_seqno;
        bool reaped = false;
        int64_t reap_by_ms = 0;

        helper_proc(ls::helper_result r, int64_t now, int64_t deadline) :
            run{std::move(r), now, deadline} { }

        bool finished() const { return run.state() == ls::run_state::done && (reaped || pid < 0); }
    };

    // fork and exec one capture tool as the server does: argv built first, its own process
    // group, stdin from /dev/null, stdout and stderr to a pipe, every other fd closed
    bool spawn_helper(helper_proc& h, const resolved_helper& rh, int devnull, std::string& err) {
        int in[2], out[2], cap[2], st[2];

        if (!make_pipe(in)) {
            err = fmt::format("could not create a pipe: {}", strerror(errno));
            return false;
        }
        if (!make_pipe(out)) {
            err = fmt::format("could not create a pipe: {}", strerror(errno));
            close(in[0]); close(in[1]);
            return false;
        }
        if (!make_pipe(cap)) {
            err = fmt::format("could not create a pipe: {}", strerror(errno));
            close(in[0]); close(in[1]); close(out[0]); close(out[1]);
            return false;
        }
        if (!make_pipe(st)) {
            err = fmt::format("could not create a pipe: {}", strerror(errno));
            close(in[0]); close(in[1]); close(out[0]); close(out[1]); close(cap[0]); close(cap[1]);
            return false;
        }

        std::string arg_in = fmt::format("--in-fd={}", in[0]);
        std::string arg_out = fmt::format("--out-fd={}", out[1]);
        std::string arg0 = rh.path;
        char *argv[] = { &arg0[0], &arg_in[0], &arg_out[0], nullptr };

        // No handler may run in the child before its dispositions are reset
        sigset_t block, saved;
        sigemptyset(&block);
        for (int s : handled_signals)
            sigaddset(&block, s);
        sigprocmask(SIG_BLOCK, &block, &saved);

        const pid_t parent = getpid();
        const pid_t pid = fork();

        if (pid == 0) {
            setpgid(0, 0);

#ifdef __linux__
            // Cleared by the kernel for setuid helpers; pipe EOF is what really ends them
            prctl(PR_SET_PDEATHSIG, SIGKILL);
            if (getppid() != parent)
                _exit(127);
#else
            (void) parent;
#endif

            // Server parity: helpers start with default dispositions, SIGPIPE included (an
            // ignored signal stays ignored across exec), and nothing blocked
            for (int s : handled_signals)
                signal(s, SIG_DFL);
            signal(SIGPIPE, SIG_DFL);
            sigset_t none;
            sigemptyset(&none);
            sigprocmask(SIG_SETMASK, &none, nullptr);

            int e = 0;
            if (dup2(devnull, 0) < 0 || dup2(cap[1], 1) < 0 || dup2(cap[1], 2) < 0 ||
                    fcntl(in[0], F_SETFD, 0) < 0 || fcntl(out[1], F_SETFD, 0) < 0)
                e = errno;

            const int keep[] = { in[0], out[1], st[1], rh.exec_fd };
            if (e == 0 && !close_fds_except(keep, std::size(keep)))
                e = EMFILE;

            if (e == 0) {
#if defined(__linux__) || defined(__FreeBSD__)
                if (rh.exec_fd >= 0) {
                    fexecve(rh.exec_fd, argv, environ);
                    // A script can't be run from a close-on-exec fd; the path was checked too
                    if (errno != ENOENT) {
                        e = errno;
                        (void) !write(st[1], &e, sizeof(e));
                        _exit(127);
                    }
                }
#endif
                execv(argv[0], argv);
                e = errno;
            }

            (void) !write(st[1], &e, sizeof(e));
            _exit(127);
        }

        const int fork_errno = errno;
        sigprocmask(SIG_SETMASK, &saved, nullptr);

        close(in[0]);
        close(out[1]);
        close(cap[1]);
        close(st[1]);

        if (pid < 0) {
            close(in[1]); close(out[0]); close(cap[0]); close(st[0]);
            err = fmt::format("could not start it: {}", strerror(fork_errno));
            return false;
        }

        // Either side may win the race; EACCES means the child already exec'd after its own
        // setpgid, ESRCH that it already exited
        if (setpgid(pid, pid) < 0 && errno != EACCES && errno != ESRCH)
            fmt::print(stderr, "{}: could not put {} in its own process group: {}\n", prog, h.run.result().type,
                    strerror(errno));

        h.pid = pid;
        h.ipc_w = in[1];
        h.ipc_r = out[0];
        h.cap_r = cap[0];
        h.status_r = st[0];

        set_nonblock(h.ipc_w);
        set_nonblock(h.ipc_r);
        set_nonblock(h.cap_r);
        set_nonblock(h.status_r);

        return true;
    }

    // A whole frame or nothing: frames are under PIPE_BUF, so a write is atomic
    template<size_t N>
    bool send_frame(helper_proc& h, const std::array<uint8_t, N>& f) {
        static_assert(N <= PIPE_BUF);
        if (h.ipc_w < 0) {
            errno = EBADF;
            return false;
        }
        ssize_t w;
        do {
            w = write(h.ipc_w, f.data(), f.size());
        } while (w < 0 && errno == EINTR);
        return w == static_cast<ssize_t>(f.size());
    }

    void signal_group(const helper_proc& h, int sig) {
        if (h.pid <= 0)
            return;
        // The leader is not reaped yet, so -pid can only be its own group
        if (kill(-h.pid, sig) < 0 && errno != ESRCH && errno != EPERM)
            fmt::print(stderr, "{}: could not signal {}: {}\n", prog, h.run.result().type, strerror(errno));
        // In case the group was never made
        kill(h.pid, sig);
    }

    void close_all(helper_proc& h) {
        close_fd(h.ipc_w);
        close_fd(h.ipc_r);
        close_fd(h.cap_r);
        close_fd(h.status_r);
    }

    void try_reap(helper_proc& h, int64_t now) {
        if (h.reaped || h.pid <= 0)
            return;

        int status;
        pid_t r;
        do {
            r = waitpid(h.pid, &status, WNOHANG);
        } while (r < 0 && errno == EINTR);

        if (r == h.pid || (r < 0 && errno == ECHILD)) {
            h.reaped = true;
            close_all(h);
            return;
        }

        // Stuck in the kernel past SIGKILL (a hung device); not worth hanging the tool for
        if (now >= h.reap_by_ms) {
            fmt::print(stderr, "{}: {} (pid {}) did not end after SIGKILL; leaving it\n", prog,
                    h.run.result().type, h.pid);
            h.reaped = true;
            close_all(h);
        }
    }

    void apply(helper_proc& h, ls::actions acts, int64_t now) {
        // Actions can lead to more (a failed write ends the helper); the queue is bounded by
        // the state machine reaching done
        for (size_t i = 0; i < acts.size(); i++) {
            const auto a = acts[i];
            ls::actions more;
            bool sent = true;

            switch (a.kind) {
                case ls::action_kind::send_listreq:
                    sent = send_frame(h, ls::v3_command(KIS_EXTERNAL_V3_KDS_LISTREQ, ls::listreq_seqno));
                    break;
                case ls::action_kind::send_ping:
                    if (++h.ping_seqno == 0)
                        h.ping_seqno = ls::listreq_seqno + 1;
                    sent = send_frame(h, ls::v3_command(KIS_EXTERNAL_V3_CMD_PING, h.ping_seqno));
                    break;
                case ls::action_kind::send_pong:
                    sent = send_frame(h, ls::v3_command(KIS_EXTERNAL_V3_CMD_PONG, a.seqno));
                    break;
                case ls::action_kind::close_ipc:
                    close_fd(h.ipc_w);
                    close_fd(h.ipc_r);
                    h.ipc_buf.clear();
                    break;
                case ls::action_kind::signal_term:
                    signal_group(h, SIGTERM);
                    break;
                case ls::action_kind::kill_group:
                    signal_group(h, SIGKILL);
                    break;
                case ls::action_kind::reap:
                    h.reap_by_ms = now + reap_abandon_ms;
                    try_reap(h, now);
                    break;
            }

            if (!sent) {
                if (errno == EPIPE)
                    more = h.run.on_ipc_eof(now);
                else
                    more = h.run.on_ipc_error(ls::outcome::protocol_error,
                            fmt::format("could not send to it: {}", strerror(errno)), now);
            }

            acts.insert(acts.end(), more.begin(), more.end());
        }
    }

    void process_frames(helper_proc& h, int64_t now) {
        size_t used = 0;

        while (h.ipc_r >= 0) {
            std::string_view rest(h.ipc_buf);
            rest.remove_prefix(used);

            auto f = ls::split_frame(rest);
            if (f.status == ls::split_status::need_more)
                break;

            if (f.status == ls::split_status::error) {
                apply(h, h.run.on_ipc_error(ls::outcome::protocol_error, f.error, now), now);
                return;
            }

            used += f.frame_len;
            apply(h, h.run.on_frame(f, now), now);
        }

        if (h.ipc_r >= 0)
            h.ipc_buf.erase(0, used);
    }

    // Reads what is there without blocking, at most read_rounds chunks per poll pass so a tool
    // writing without pause can't hold the loop past the deadline; false at EOF or a read error
    template<typename F>
    bool read_some(int fd, F&& take) {
        char buf[read_chunk];
        for (size_t round = 0; round < read_rounds; round++) {
            ssize_t n = read(fd, buf, sizeof(buf));
            if (n > 0) {
                if (!take(std::string_view(buf, static_cast<size_t>(n))))
                    return true;
                continue;
            }
            if (n < 0 && errno == EINTR)
                continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
                return true;
            return false;
        }
        return true;
    }

    void read_status(helper_proc& h, int64_t now) {
        if (h.status_r < 0)
            return;

        std::string got;
        const bool open = read_some(h.status_r, [&got](std::string_view d) {
            if (got.size() < sizeof(int))
                got.append(d.substr(0, sizeof(int) - got.size()));
            return true;
        });

        if (got.size() == sizeof(int)) {
            int e;
            memcpy(&e, got.data(), sizeof(e));
            apply(h, h.run.on_exec_failed(e, now), now);
        }

        if (!open || !got.empty())
            close_fd(h.status_r);
    }

    void read_capture(helper_proc& h) {
        if (h.cap_r < 0)
            return;
        if (!read_some(h.cap_r, [&h](std::string_view d) { h.run.add_stderr(d); return true; }))
            close_fd(h.cap_r);
    }

    void read_ipc(helper_proc& h, int64_t now) {
        if (h.ipc_r < 0)
            return;

        bool overflow = false;
        const bool open = read_some(h.ipc_r, [&h, &overflow](std::string_view d) {
            if (h.ipc_total + d.size() > ls::max_ipc_bytes) {
                overflow = true;
                return false;
            }
            h.ipc_total += d.size();
            h.ipc_buf.append(d);
            return true;
        });

        process_frames(h, now);

        if (overflow) {
            apply(h, h.run.on_ipc_error(ls::outcome::protocol_error,
                        fmt::format("sent more than {} bytes", ls::max_ipc_bytes), now), now);
            return;
        }

        if (!open && h.ipc_r >= 0) {
            close_fd(h.ipc_r);
            apply(h, h.run.on_ipc_eof(now), now);
        }
    }

    // The leader exited: whatever it wrote first is read before the exit counts
    void check_leader(helper_proc& h, int64_t now) {
        if (h.pid <= 0 || h.reaped || h.run.leader_exited())
            return;

        siginfo_t si;
        memset(&si, 0, sizeof(si));
        if (waitid(P_PID, static_cast<id_t>(h.pid), &si, WEXITED | WNOHANG | WNOWAIT) < 0 || si.si_pid != h.pid)
            return;

        read_status(h, now);
        read_ipc(h, now);
        read_capture(h);

        const bool by_signal = si.si_code == CLD_KILLED || si.si_code == CLD_DUMPED;
        apply(h, h.run.on_leader_exit(by_signal, si.si_status, now), now);
    }

    ls::helper_result base_result(const datasource_catalog_entry& e) {
        ls::helper_result r;
        r.type = std::string(e.type);
        r.binary = std::string(e.binary);
        r.description = std::string(e.description);
        return r;
    }

    bool type_listed(const std::vector<std::string>& v, std::string_view t) {
        return std::find(v.begin(), v.end(), t) != v.end();
    }

    void drain_signal_pipe(int fd, unsigned int& count) {
        char buf[16];
        ssize_t n;
        while ((n = read(fd, buf, sizeof(buf))) > 0 || (n < 0 && errno == EINTR))
            if (n > 0)
                count += static_cast<unsigned int>(n);
    }
}

int main(int argc, char *argv[]) {
    if (!ls::privileges_ok(getuid(), geteuid(), getgid(), getegid())) {
        fmt::print(stderr, "{}: refusing to run setuid or setgid; it needs no privileges, and capture "
                "tools get theirs from their own install\n", prog);
        return exit_usage;
    }

    if (!stdio_open()) {
        fmt::print(stderr, "{}: could not open /dev/null\n", prog);
        return exit_usage;
    }

    const auto opts = parse_options(argc, argv);
    const bool as_root = geteuid() == 0;

    int sigp[2];
    if (!make_pipe(sigp) || !set_nonblock(sigp[0]) || !set_nonblock(sigp[1])) {
        fmt::print(stderr, "{}: could not create a pipe: {}\n", prog, strerror(errno));
        return exit_usage;
    }
    signal_pipe_w = sigp[1];

    // No SA_RESTART: a signal interrupts poll and the loop sees it at once
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = signal_handler;
    sigemptyset(&sa.sa_mask);
    for (int s : handled_signals)
        sigaction(s, &sa, nullptr);
    signal(SIGPIPE, SIG_IGN);

    const int devnull = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (devnull < 0) {
        fmt::print(stderr, "{}: could not open /dev/null: {}\n", prog, strerror(errno));
        return exit_usage;
    }

    const int64_t start = mono_ms();
    const int64_t deadline = start + static_cast<int64_t>(opts.timeout_s) * 1000;

    std::vector<helper_proc> procs;
    procs.reserve(datasource_catalog.size());

    for (const auto& e : datasource_catalog) {
        if (!e.list_capable)
            continue;
        if (!opts.types.empty() && !type_listed(opts.types, e.type))
            continue;

        procs.emplace_back(base_result(e), start, deadline);
        auto& h = procs.back();

        if (type_listed(opts.exclude_types, e.type)) {
            h.run.result().result = ls::outcome::excluded;
            continue;
        }

        auto rh = resolve_helper(opts, e.binary, as_root);
        if (rh.result != ls::outcome::pending) {
            h.run.result().result = rh.result;
            h.run.result().reason = rh.reason;
            continue;
        }

        std::string err;
        if (!spawn_helper(h, rh, devnull, err)) {
            h.run.result().result = ls::outcome::exec_failed;
            h.run.result().reason = err;
        } else {
            if (!send_frame(h, ls::v2_probe_ping()))
                apply(h, errno == EPIPE ? h.run.on_ipc_eof(mono_ms()) :
                        h.run.on_ipc_error(ls::outcome::protocol_error,
                            fmt::format("could not send to it: {}", strerror(errno)), mono_ms()), mono_ms());
        }

        if (rh.exec_fd >= 0)
            close(rh.exec_fd);
    }

    close(devnull);

    unsigned int n_signals = 0;
    unsigned int n_handled = 0;
    std::vector<struct pollfd> pfds;
    std::vector<std::pair<size_t, int>> owners;

    auto running = [&procs]() {
        for (const auto& h : procs)
            if (h.pid > 0 && !h.finished())
                return true;
        return false;
    };

    while (running()) {
        int64_t now = mono_ms();

        int64_t wake = now + poll_cap_ms;
        for (const auto& h : procs) {
            if (h.pid <= 0 || h.finished())
                continue;
            wake = std::min(wake, h.run.next_wakeup_ms());
            if (h.run.state() == ls::run_state::done)
                wake = std::min(wake, now + 10);
        }

        pfds.clear();
        pfds.push_back({sigp[0], POLLIN, 0});
        for (const auto& h : procs) {
            if (h.pid <= 0 || h.finished())
                continue;
            // POLLIN, not only POLLHUP: macOS doesn't report a closed peer otherwise
            for (int fd : { h.status_r, h.ipc_r, h.cap_r })
                if (fd >= 0)
                    pfds.push_back({fd, POLLIN, 0});
        }

        const int timeout = static_cast<int>(std::clamp<int64_t>(wake - now, 0, poll_cap_ms));
        if (poll(pfds.data(), pfds.size(), timeout) < 0 && errno != EINTR) {
            fmt::print(stderr, "{}: poll failed: {}\n", prog, strerror(errno));
            n_signals += 2;
        }

        drain_signal_pipe(sigp[0], n_signals);
        if (signal_seen != 0 && n_signals == 0)
            n_signals = 1;

        now = mono_ms();

        while (n_handled < n_signals && n_handled < 2) {
            n_handled++;
            for (auto& h : procs)
                if (h.pid > 0)
                    apply(h, h.run.on_interrupt(now), now);
        }

        for (auto& h : procs) {
            if (h.pid <= 0 || h.finished())
                continue;

            read_status(h, now);
            read_ipc(h, now);
            read_capture(h);
            check_leader(h, now);
            apply(h, h.run.on_tick(now), now);

            if (h.run.state() == ls::run_state::done && !h.reaped)
                try_reap(h, now);
        }
    }

    close(sigp[0]);
    signal_pipe_w = -1;
    close(sigp[1]);

    if (n_handled > 0) {
        fmt::print(stderr, "{}: interrupted\n", prog);
        return exit_interrupted;
    }

    std::vector<ls::helper_result> results;
    results.reserve(procs.size());
    for (auto& h : procs) {
        auto r = std::move(h.run.result());
        ls::drop_excluded_interfaces(r, opts.exclude_ifaces);
        results.push_back(std::move(r));
    }

    std::string out;
    if (opts.json) {
        const auto status = ls::render_status(results, opts.verbose);
        if (!status.empty())
            fputs(status.c_str(), stderr);
        out = ls::render_json(results);
    } else {
        out = ls::render_human(results, opts.verbose);
    }

    if (fwrite(out.data(), 1, out.size(), stdout) != out.size() || fflush(stdout) != 0) {
        fmt::print(stderr, "{}: could not write the output: {}\n", prog, strerror(errno));
        return exit_usage;
    }

    return ls::run_exit_code(results);
}
