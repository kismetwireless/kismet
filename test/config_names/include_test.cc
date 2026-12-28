/* Include loops and include depth in config_file: a file that includes itself, directly, through
 * other files, through a symlink, through opt_include or from an override file is refused instead
 * of recursing; a chain deeper than max_include_depth is refused; the same file included twice
 * side by side still loads twice.  Each case runs in a child with a time and fd limit, so a loop
 * fails the case instead of hanging or crashing the test.
 *
 *   make test/config_names/include_test && test/config_names/include_test
 */

#include "config.h"

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <functional>
#include <string>
#include <vector>
#include <dirent.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "configfile.h"
#include "entrytracker.h"
#include "eventbus.h"
#include "globalregistry.h"
#include "kis_net_beast_httpd.h"
#include "messagebus.h"
#include "timetracker.h"

// The web server isn't linked; the entry tracker and event bus only register their routes
// with it once it starts, which it never does here
const std::string kis_net_beast_httpd::RO_ROLE{"readonly"};

void kis_net_beast_httpd::register_route(const std::string&, const std::list<std::string>&,
        const std::string&, const std::list<std::string>&, std::shared_ptr<kis_net_web_endpoint>,
        kis_net_route_effect) {
    abort();
}

void kis_net_beast_httpd::register_websocket_route(const std::string&, const std::string&,
        const std::list<std::string>&, std::shared_ptr<kis_net_web_endpoint>) {
    abort();
}

void kis_net_web_function_endpoint::handle_request(std::shared_ptr<kis_net_beast_httpd_connection>) { abort(); }
void kis_net_web_websocket_endpoint::handle_request(std::shared_ptr<kis_net_beast_httpd_connection>) { abort(); }
void kis_net_web_websocket_endpoint::close() { abort(); }
void kis_net_web_websocket_endpoint::close_impl() { abort(); }
void kis_net_web_websocket_endpoint::start_read(std::shared_ptr<kis_net_web_websocket_endpoint>) { abort(); }
void kis_net_web_websocket_endpoint::on_write(const std::string&) { abort(); }

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

// A loop on a build without the guard recurses until fopen runs out of fds or the stack runs
// out; the fd limit keeps that short and the alarm catches anything that still hangs
constexpr unsigned int case_timeout_s = 30;
constexpr rlim_t case_fd_limit = 128;

static std::string tmpdir;

static std::string path_of(const std::string& name) {
    return tmpdir + "/" + name;
}

static std::string write_conf(const std::string& name, const std::string& text) {
    const auto p = path_of(name);
    std::ofstream f(p);
    f << text;
    return p;
}

static size_t count_of(config_file& cf, const std::string& key) {
    return cf.fetch_opt_vec(key).size();
}

// Run one case in a child; it fails if the child's checks fail, it dies, or it runs too long
static void run_case(const char *name, const std::function<void ()>& fn) {
    fflush(stdout);
    fflush(stderr);

    const pid_t pid = fork();

    if (pid < 0) {
        perror("fork");
        failures++;
        return;
    }

    if (pid == 0) {
        struct rlimit rl;
        if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && (rl.rlim_cur == RLIM_INFINITY || rl.rlim_cur > case_fd_limit)) {
            rl.rlim_cur = case_fd_limit;
            setrlimit(RLIMIT_NOFILE, &rl);
        }

        alarm(case_timeout_s);
        failures = 0;
        fn();
        fflush(stderr);
        _exit(failures ? 1 : 0);
    }

    int status = 0;

    if (waitpid(pid, &status, 0) != pid) {
        perror("waitpid");
        failures++;
        return;
    }

    if (WIFSIGNALED(status)) {
        fprintf(stderr, "%s: child killed by signal %d%s\n", name, WTERMSIG(status),
                WTERMSIG(status) == SIGALRM ? " (timed out)" : "");
        failures++;
    } else if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "%s: failed\n", name);
        failures++;
    }
}

static void test_self_include() {
    for (const auto& directive : {"include", "opt_include", "config.include", "config.opt_include"}) {
        run_case(directive, [directive]() {
            const auto self = path_of(std::string{"self-"} + directive + ".conf");
            write_conf(std::string{"self-"} + directive + ".conf",
                    "marker=1\n" + std::string{directive} + "=" + self + "\nafter=1\n");

            config_file cf;
            CHECK(cf.parse_config(self) < 0);
            CHECK(count_of(cf, "marker") == 1);
            CHECK(count_of(cf, "after") == 0);
        });
    }
}

// opt_include through a glob that matches the including file
static void test_glob_self() {
    run_case("glob self", []() {
        const auto top = write_conf("glob-a.conf", "marker=1\nopt_include=" + path_of("glob-*.conf") + "\n");

        config_file cf;
        CHECK(cf.parse_config(top) < 0);
        CHECK(count_of(cf, "marker") == 1);
    });
}

static void test_cycle() {
    run_case("two-file cycle", []() {
        const auto a = path_of("cycle-a.conf");
        const auto b = path_of("cycle-b.conf");
        write_conf("cycle-a.conf", "a=1\ninclude=" + b + "\n");
        write_conf("cycle-b.conf", "b=1\nopt_include=" + a + "\n");

        config_file cf;
        CHECK(cf.parse_config(a) < 0);
        CHECK(count_of(cf, "a") == 1);
        CHECK(count_of(cf, "b") == 1);
    });

    run_case("three-file cycle from an outside file", []() {
        const auto x = path_of("ring-x.conf");
        const auto y = path_of("ring-y.conf");
        const auto z = path_of("ring-z.conf");
        write_conf("ring-x.conf", "x=1\ninclude=" + y + "\n");
        write_conf("ring-y.conf", "y=1\ninclude=" + z + "\n");
        write_conf("ring-z.conf", "z=1\ninclude=" + x + "\n");
        const auto top = write_conf("ring-top.conf", "top=1\ninclude=" + x + "\n");

        config_file cf;
        CHECK(cf.parse_config(top) < 0);
        CHECK(count_of(cf, "top") == 1);
        CHECK(count_of(cf, "x") == 1);
        CHECK(count_of(cf, "y") == 1);
        CHECK(count_of(cf, "z") == 1);
    });
}

// A symlink and a ./ spelling of the same file are the same file
static void test_other_names() {
    run_case("symlink", []() {
        const auto real = path_of("link-real.conf");
        const auto link = path_of("link-alias.conf");
        write_conf("link-real.conf", "marker=1\ninclude=" + link + "\n");
        CHECK(symlink(real.c_str(), link.c_str()) == 0);

        config_file cf;
        CHECK(cf.parse_config(real) < 0);
        CHECK(count_of(cf, "marker") == 1);
    });

    run_case("dot path", []() {
        const auto p = write_conf("dot.conf", "marker=1\ninclude=" + tmpdir + "/./dot.conf\n");

        config_file cf;
        CHECK(cf.parse_config(p) < 0);
        CHECK(count_of(cf, "marker") == 1);
    });
}

// A chain of n files, each including the next; returns the first
static std::string make_chain(const std::string& prefix, size_t n) {
    std::string first;

    for (size_t i = 0; i < n; i++) {
        auto text = "level" + std::to_string(i) + "=1\n";
        if (i + 1 < n)
            text += "include=" + path_of(prefix + std::to_string(i + 1) + ".conf") + "\n";
        const auto p = write_conf(prefix + std::to_string(i) + ".conf", text);
        if (i == 0)
            first = p;
    }

    return first;
}

static void test_depth() {
    run_case("depth at the limit", []() {
        const auto top = make_chain("deep-ok-", config_file::max_include_depth);

        config_file cf;
        CHECK(cf.parse_config(top) > 0);
        for (size_t i = 0; i < config_file::max_include_depth; i++)
            CHECK(count_of(cf, "level" + std::to_string(i)) == 1);
    });

    run_case("depth past the limit", []() {
        const auto top = make_chain("deep-over-", config_file::max_include_depth + 1);

        config_file cf;
        CHECK(cf.parse_config(top) < 0);
        for (size_t i = 0; i < config_file::max_include_depth; i++)
            CHECK(count_of(cf, "level" + std::to_string(i)) == 1);
        CHECK(count_of(cf, "level" + std::to_string(config_file::max_include_depth)) == 0);
    });
}

// Including a file twice side by side, or two files that share an include, loads it each time
static void test_repeats() {
    run_case("same file twice", []() {
        const auto inc = write_conf("twice-inc.conf", "marker+=1\n");
        const auto top = write_conf("twice-top.conf",
                "include=" + inc + "\nopt_include=" + inc + "\ninclude=" + inc + "\nafter=1\n");

        config_file cf;
        CHECK(cf.parse_config(top) > 0);
        CHECK(count_of(cf, "marker") == 3);
        CHECK(count_of(cf, "after") == 1);
    });

    run_case("diamond", []() {
        const auto c = write_conf("diamond-c.conf", "c+=1\n");
        const auto a = write_conf("diamond-a.conf", "include=" + c + "\n");
        const auto b = write_conf("diamond-b.conf", "include=" + c + "\n");
        const auto top = write_conf("diamond-top.conf", "include=" + a + "\ninclude=" + b + "\n");

        config_file cf;
        CHECK(cf.parse_config(top) > 0);
        CHECK(count_of(cf, "c") == 2);
    });

    // A refused loop leaves nothing behind: the same object parses a deep chain afterwards
    run_case("after a loop", []() {
        const auto self = path_of("again-self.conf");
        write_conf("again-self.conf", "include=" + self + "\n");
        const auto top = make_chain("again-chain-", config_file::max_include_depth);

        config_file cf;
        CHECK(cf.parse_config(self) < 0);
        CHECK(cf.parse_config(top) > 0);
        CHECK(count_of(cf, "level" + std::to_string(config_file::max_include_depth - 1)) == 1);
    });
}

// Override files start their own chain; one that includes itself is refused
static void test_overrides() {
    run_case("override includes itself", []() {
        const auto over = path_of("over-self.conf");
        write_conf("over-self.conf", "marker=over\ninclude=" + over + "\n");
        const auto top = write_conf("over-top.conf", "marker=base\nopt_override=" + over + "\n");

        config_file cf;
        CHECK(cf.parse_config(top) < 0);
        CHECK(cf.fetch_opt("marker") == "base");
    });

    run_case("override includes the base file", []() {
        const auto top = path_of("over-base-top.conf");
        const auto over = write_conf("over-base-over.conf", "marker=over\ninclude=" + top + "\n");
        write_conf("over-base-top.conf", "marker=base\nopt_override=" + over + "\n");

        // The base file is closed by the time overrides load, so it reads once more inside the
        // override and queues the override again, which the loaded-override list skips
        config_file cf;
        CHECK(cf.parse_config(top) > 0);
    });
}

int main() {
    Globalreg::globalreg = new global_registry;

    // Config errors are reported through the message bus
    auto entrytracker = entry_tracker::create_entrytracker();
    auto timetracker = time_tracker::create_timetracker();
    auto eventbus = event_bus::create_eventbus();
    Globalreg::globalreg->messagebus = message_bus::create_messagebus();

    const char *td = getenv("TMPDIR");
    std::string tmpl = std::string{td != nullptr && *td != '\0' ? td : "/tmp"} + "/kis_config_include_XXXXXX";
    if (mkdtemp(tmpl.data()) == nullptr) {
        perror("mkdtemp");
        return 1;
    }
    tmpdir = tmpl;

    test_self_include();
    test_glob_self();
    test_cycle();
    test_other_names();
    test_depth();
    test_repeats();
    test_overrides();

    if (failures) {
        fprintf(stderr, "%d case(s) failed; files left in %s\n", failures, tmpdir.c_str());
        return 1;
    }

    // Only the files this test made are in its own directory
    if (auto d = opendir(tmpdir.c_str())) {
        while (auto e = readdir(d)) {
            std::string n = e->d_name;
            if (n != "." && n != "..")
                unlink(path_of(n).c_str());
        }
        closedir(d);
    }
    rmdir(tmpdir.c_str());

    printf("config_names include loops: all tests passed\n");
    return 0;
}
