/* Tests for the kismet_list_sources per-tool state machine and its privilege and path checks
 * (tools/list_sources_run.h), without processes: events in, actions out.
 *
 *   make test/list_sources/run_test && test/list_sources/run_test
 */

#include "config.h"

#include <cerrno>
#include <cstdio>
#include <string>
#include <vector>

#include <sys/stat.h>

#include "kis_external_packet.h"
#include "../../tools/list_sources_run.h"

#include "../external_listreport/mp_build.h"

static int failures = 0;

// Variadic: braced lists in a check carry commas
#define CHECK(...) do { \
    if (!(__VA_ARGS__)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #__VA_ARGS__); \
        failures++; \
    } \
} while (0)

using namespace list_sources;
using ak = action_kind;

constexpr int64_t t0 = 1000;
constexpr int64_t deadline = t0 + 10000;

static helper_run make_run(int64_t in_deadline = deadline) {
    helper_result r;
    r.type = "fake";
    return helper_run(std::move(r), t0, in_deadline);
}

static std::vector<ak> kinds(const actions& a) {
    std::vector<ak> r;
    for (const auto& x : a)
        r.push_back(x.kind);
    return r;
}

// Frames as the splitter returns them; content must outlive the result
static split_result frame(uint16_t cmd, uint16_t code, uint32_t seqno, const std::string& content) {
    split_result f;
    f.status = split_status::frame;
    f.version = frame_version::v3;
    f.cmd = cmd;
    f.code = code;
    f.seqno = seqno;
    f.content = content;
    f.frame_len = v3_header_len + content.size();
    return f;
}

static std::string report(uint32_t seqno, const std::vector<std::string>& ifaces) {
    std::string r = mp::map(3) + mp::uint(KIS_EXTERNAL_V3_KDS_LISTREPORT_FIELD_SEQNO) + mp::uint(seqno);
    r += mp::uint(KIS_EXTERNAL_V3_KDS_LISTREPORT_FIELD_VERSION) + mp::str("fake-1");
    r += mp::uint(KIS_EXTERNAL_V3_KDS_LISTREPORT_FIELD_IFLIST) + mp::arr(ifaces.size());
    for (const auto& i : ifaces)
        r += mp::map(1) + mp::uint(KIS_EXTERNAL_V3_KDS_SUB_INTERFACE_FIELD_IFACE) + mp::str(i);
    return r;
}

static const std::string empty_map = mp::map(0);

// PONG -> LISTREQ -> report -> close, wait, exit -> kill, reap; the kill always before the reap
static void test_happy_path() {
    auto h = make_run();
    CHECK(h.state() == run_state::starting);

    CHECK(kinds(h.on_frame(frame(KIS_EXTERNAL_V3_CMD_PONG, 0, 0, empty_map), t0 + 10)) ==
            std::vector<ak>{ak::send_listreq});
    CHECK(h.state() == run_state::listing);

    // A second PONG (answer to a ping) changes nothing
    CHECK(h.on_frame(frame(KIS_EXTERNAL_V3_CMD_PONG, 0, 0, empty_map), t0 + 11).empty());

    const auto rep = report(listreq_seqno, {"fake0", "fake1"});
    CHECK(kinds(h.on_frame(frame(KIS_EXTERNAL_V3_KDS_LISTREPORT, 0, listreq_seqno, rep), t0 + 20)) ==
            std::vector<ak>{ak::close_ipc});
    CHECK(h.result().result == outcome::ok);
    CHECK(h.result().ifaces.size() == 2);
    CHECK(h.result().version == "fake-1");
    CHECK(h.state() == run_state::stop_wait_exit);

    // Frames after the outcome are ignored
    CHECK(h.on_frame(frame(KIS_EXTERNAL_V3_CMD_ERROR, 0, 0, empty_map), t0 + 21).empty());
    CHECK(h.result().result == outcome::ok);

    CHECK(kinds(h.on_leader_exit(false, 0, t0 + 30)) == std::vector<ak>{ak::kill_group, ak::reap});
    CHECK(h.state() == run_state::done);
    CHECK(h.result().result == outcome::ok);

    // Done is terminal
    CHECK(h.on_leader_exit(false, 0, t0 + 40).empty());
    CHECK(h.on_tick(deadline + 99999).empty());
    CHECK(h.on_interrupt(t0 + 50).empty());
}

// A helper that answers and then won't exit: SIGTERM after 1 s, SIGKILL and reap after 1 s more
static void test_stop_escalation() {
    auto h = make_run();
    h.on_frame(frame(KIS_EXTERNAL_V3_CMD_PONG, 0, 0, empty_map), t0);
    const auto rep = report(listreq_seqno, {});
    h.on_frame(frame(KIS_EXTERNAL_V3_KDS_LISTREPORT, 0, listreq_seqno, rep), t0 + 100);
    CHECK(h.result().result == outcome::ok && h.result().ifaces.empty());

    CHECK(h.on_tick(t0 + 100 + stop_exit_wait_ms - 1).empty());
    CHECK(kinds(h.on_tick(t0 + 100 + stop_exit_wait_ms)) == std::vector<ak>{ak::signal_term});
    CHECK(h.state() == run_state::stop_wait_term);
    CHECK(h.on_tick(t0 + 100 + stop_exit_wait_ms + stop_term_wait_ms - 1).empty());
    CHECK(kinds(h.on_tick(t0 + 100 + stop_exit_wait_ms + stop_term_wait_ms)) ==
            std::vector<ak>{ak::kill_group, ak::reap});
    CHECK(h.state() == run_state::done);
}

// No PONG by the deadline: timeout, then the stop sequence ends within the exit grace
static void test_timeout_no_pong() {
    auto h = make_run();
    CHECK(h.on_tick(deadline - 1).empty());
    CHECK(h.next_wakeup_ms() == deadline);
    CHECK(kinds(h.on_tick(deadline)) == std::vector<ak>{ak::close_ipc});
    CHECK(h.result().result == outcome::timeout);
    CHECK(h.result().reason == "did not answer within 10 s");

    CHECK(kinds(h.on_tick(deadline + stop_exit_wait_ms)) == std::vector<ak>{ak::signal_term});
    CHECK(kinds(h.on_tick(deadline + exit_grace_ms)) == std::vector<ak>{ak::kill_group, ak::reap});
}

// A PONG after the deadline is too late; a report after it too
static void test_late_pong() {
    auto h = make_run();
    h.on_tick(deadline);
    CHECK(h.on_frame(frame(KIS_EXTERNAL_V3_CMD_PONG, 0, 0, empty_map), deadline + 1).empty());
    CHECK(h.result().result == outcome::timeout);

    auto h2 = make_run();
    h2.on_frame(frame(KIS_EXTERNAL_V3_CMD_PONG, 0, 0, empty_map), t0);
    h2.on_tick(deadline);
    const auto rep = report(listreq_seqno, {"fake0"});
    CHECK(h2.on_frame(frame(KIS_EXTERNAL_V3_KDS_LISTREPORT, 0, listreq_seqno, rep), deadline + 1).empty());
    CHECK(h2.result().result == outcome::timeout && h2.result().ifaces.empty());
}

static void test_wrong_seqno_and_unsolicited() {
    auto h = make_run();
    const auto rep = report(listreq_seqno, {"fake0"});
    // A report before our LISTREQ is not an answer
    CHECK(h.on_frame(frame(KIS_EXTERNAL_V3_KDS_LISTREPORT, 0, listreq_seqno, rep), t0).empty());
    CHECK(h.state() == run_state::starting);

    h.on_frame(frame(KIS_EXTERNAL_V3_CMD_PONG, 0, 0, empty_map), t0);
    const auto other = report(99, {"fake0"});
    CHECK(h.on_frame(frame(KIS_EXTERNAL_V3_KDS_LISTREPORT, 0, 99, other), t0 + 1).empty());
    CHECK(h.state() == run_state::listing);
    CHECK(h.result().result == outcome::pending);
}

static void test_report_failures() {
    {
        auto h = make_run();
        h.on_frame(frame(KIS_EXTERNAL_V3_CMD_PONG, 0, 0, empty_map), t0);
        std::string fail = mp::map(2) + mp::uint(KIS_EXTERNAL_V3_KDS_LISTREPORT_FIELD_SEQNO) + mp::uint(1) +
            mp::uint(KIS_EXTERNAL_V3_KDS_LISTREPORT_FIELD_MSG) + mp::str("no \x1b[31mdevice");
        h.on_frame(frame(KIS_EXTERNAL_V3_KDS_LISTREPORT, 1, 1, fail), t0 + 1);
        CHECK(h.result().result == outcome::helper_error);
        CHECK(h.result().reason.find('\x1b') == std::string::npos);
    }
    {
        auto h = make_run();
        h.on_frame(frame(KIS_EXTERNAL_V3_CMD_PONG, 0, 0, empty_map), t0);
        h.on_frame(frame(KIS_EXTERNAL_V3_KDS_LISTREPORT, 0, 1, "\xc1"), t0 + 1);
        CHECK(h.result().result == outcome::protocol_error);
    }
    {
        // Malformed after a good entry: the entry is kept, the tool is reported
        auto h = make_run();
        h.on_frame(frame(KIS_EXTERNAL_V3_CMD_PONG, 0, 0, empty_map), t0);
        std::string bad = mp::map(2) + mp::uint(KIS_EXTERNAL_V3_KDS_LISTREPORT_FIELD_SEQNO) + mp::uint(1) +
            mp::uint(KIS_EXTERNAL_V3_KDS_LISTREPORT_FIELD_IFLIST) + mp::arr(2) +
            mp::map(1) + mp::uint(KIS_EXTERNAL_V3_KDS_SUB_INTERFACE_FIELD_IFACE) + mp::str("good0") +
            mp::map(1) + mp::uint(KIS_EXTERNAL_V3_KDS_SUB_INTERFACE_FIELD_IFACE) + mp::uint(5);
        h.on_frame(frame(KIS_EXTERNAL_V3_KDS_LISTREPORT, 0, 1, bad), t0 + 1);
        CHECK(h.result().result == outcome::protocol_error);
        CHECK(h.result().ifaces.size() == 1 && h.result().ifaces[0].iface == "good0");
    }
    {
        auto h = make_run();
        std::string err = mp::map(1) + mp::uint(KIS_EXTERNAL_V3_ERROR_FIELD_STRING) + mp::str("broken");
        CHECK(kinds(h.on_frame(frame(KIS_EXTERNAL_V3_CMD_ERROR, 0, 0, err), t0)) == std::vector<ak>{ak::close_ipc});
        CHECK(h.result().result == outcome::helper_error && h.result().reason == "broken");
    }
    {
        auto h = make_run();
        std::string sd = mp::map(1) + mp::uint(KIS_EXTERNAL_V3_SHUTDOWN_FIELD_REASON) + mp::str("bye");
        h.on_frame(frame(KIS_EXTERNAL_V3_CMD_SHUTDOWN, 0, 0, sd), t0);
        CHECK(h.result().result == outcome::helper_error && h.result().reason == "shut down: bye");
    }
    {
        auto h = make_run();
        h.on_frame(frame(KIS_EXTERNAL_V3_CMD_MESSAGE, 0, 0, mp::str("not a map")), t0);
        CHECK(h.result().result == outcome::protocol_error);
    }
}

static void test_ping_pong() {
    // --timeout above 10: the framework's 15 s ping timeout needs our pings
    auto h = make_run(t0 + 60000);
    auto a = h.on_frame(frame(KIS_EXTERNAL_V3_CMD_PING, 0, 77, empty_map), t0);
    CHECK(a.size() == 1 && a[0].kind == ak::send_pong && a[0].seqno == 77);

    // Pings start only once the tool is known to speak v3, every 5 s
    CHECK(h.on_tick(t0 + ping_interval_ms).empty());
    h.on_frame(frame(KIS_EXTERNAL_V3_CMD_PONG, 0, 0, empty_map), t0);
    CHECK(kinds(h.on_tick(t0 + ping_interval_ms)) == std::vector<ak>{ak::send_ping});
    CHECK(h.on_tick(t0 + ping_interval_ms + 1).empty());
    CHECK(kinds(h.on_tick(t0 + 2 * ping_interval_ms)) == std::vector<ak>{ak::send_ping});
}

static void test_message_cap() {
    auto h = make_run();
    for (int i = 0; i < 100; i++) {
        std::string m = mp::map(2) + mp::uint(1) + mp::uint(2) + mp::uint(KIS_EXTERNAL_V3_MESSAGE_FIELD_STRING) +
            mp::str("m\x07" + std::to_string(i));
        h.on_frame(frame(KIS_EXTERNAL_V3_CMD_MESSAGE, 0, 0, m), t0);
    }
    CHECK(h.result().messages.size() == max_messages);
    CHECK(h.result().n_messages_dropped == 100 - max_messages);
    CHECK(h.result().messages[0].find('\x07') == std::string::npos);
    CHECK(h.state() == run_state::starting);

    h.add_stderr(std::string(max_stderr_bytes - 10, 'e'));
    h.add_stderr(std::string(100, 'f'));
    CHECK(h.result().stderr_text.size() == max_stderr_bytes);
    CHECK(h.result().n_stderr_dropped == 90);
}

static void test_v2() {
    auto h = make_run();
    split_result f;
    f.status = split_status::frame;
    f.version = frame_version::v2;
    h.on_frame(f, t0);
    CHECK(h.result().result == outcome::legacy_v2);
    CHECK(!outcome_is_failure(outcome::ok));
    CHECK(outcome_is_failure(outcome::legacy_v2));
}

// EOF waits briefly for the exit status; a dead leader is killed and reaped at once
static void test_eof_and_exit() {
    {
        auto h = make_run();
        CHECK(h.on_ipc_eof(t0).empty());
        CHECK(h.next_wakeup_ms() == t0 + eof_exit_wait_ms);
        CHECK(kinds(h.on_leader_exit(true, 11, t0 + 5)) == std::vector<ak>{ak::close_ipc, ak::kill_group, ak::reap});
        CHECK(h.result().result == outcome::exited);
        CHECK(h.result().reason == "ended by signal 11 before answering");
    }
    {
        auto h = make_run();
        h.on_ipc_eof(t0);
        CHECK(h.on_tick(t0 + eof_exit_wait_ms - 1).empty());
        CHECK(kinds(h.on_tick(t0 + eof_exit_wait_ms)) == std::vector<ak>{ak::close_ipc});
        CHECK(h.result().result == outcome::exited);
        CHECK(h.result().reason == "closed its connection before answering");
    }
    {
        // Leader gone while its group may live on (a grandchild): still killed before the reap
        auto h = make_run();
        h.on_leader_exit(false, 3, t0);
        CHECK(h.result().reason == "exited with status 3 before answering");
        CHECK(h.state() == run_state::done);
    }
    {
        // Exits while stopping: kill and reap, outcome unchanged
        auto h = make_run();
        h.on_tick(deadline);
        CHECK(kinds(h.on_leader_exit(false, 0, deadline + 5)) == std::vector<ak>{ak::kill_group, ak::reap});
        CHECK(h.result().result == outcome::timeout);
    }
}

static void test_exec_failed() {
    auto h = make_run();
    h.on_exec_failed(EACCES, t0);
    CHECK(h.result().result == outcome::not_executable);
    CHECK(h.result().reason.find("kismet group") != std::string::npos);

    auto h2 = make_run();
    h2.on_exec_failed(ENOENT, t0);
    CHECK(h2.result().result == outcome::exec_failed);

    auto h3 = make_run();
    h3.on_exec_failed(ENOEXEC, t0);
    CHECK(h3.result().result == outcome::not_executable);
}

static void test_interrupt() {
    {
        auto h = make_run();
        CHECK(kinds(h.on_interrupt(t0)) == std::vector<ak>{ak::close_ipc, ak::signal_term});
        CHECK(h.state() == run_state::stop_wait_term);
        // A second signal kills now
        CHECK(kinds(h.on_interrupt(t0 + 1)) == std::vector<ak>{ak::kill_group, ak::reap});
        CHECK(h.on_interrupt(t0 + 2).empty());
    }
    {
        auto h = make_run();
        h.on_interrupt(t0);
        CHECK(kinds(h.on_tick(t0 + stop_term_wait_ms)) == std::vector<ak>{ak::kill_group, ak::reap});
    }
    {
        // Already waiting for the exit: SIGTERM at once
        auto h = make_run();
        h.on_ipc_error(outcome::protocol_error, "x", t0);
        CHECK(kinds(h.on_interrupt(t0 + 1)) == std::vector<ak>{ak::signal_term});
        CHECK(h.result().result == outcome::protocol_error);
    }
    {
        // Stopping already ignores a second error
        auto h = make_run();
        h.on_ipc_error(outcome::protocol_error, "first", t0);
        CHECK(h.on_ipc_error(outcome::exited, "second", t0).empty());
        CHECK(h.result().reason == "first");
    }
}

static void test_exit_code() {
    std::vector<helper_result> rs(3);
    rs[0].result = outcome::ok;
    rs[1].result = outcome::not_installed;
    rs[2].result = outcome::excluded;
    CHECK(run_exit_code(rs) == 0);
    rs[1].result = outcome::timeout;
    CHECK(run_exit_code(rs) == 2);
    CHECK(run_exit_code({}) == 0);
}

static void test_privileges() {
    CHECK(privileges_ok(1000, 1000, 1000, 1000));
    CHECK(privileges_ok(0, 0, 0, 0));
    CHECK(!privileges_ok(1000, 0, 1000, 1000));
    CHECK(!privileges_ok(1000, 1000, 1000, 0));
}

static path_component pc(const char *p, uid_t uid, mode_t mode) {
    return path_component{p, uid, mode};
}

static void test_root_path() {
    const mode_t file = S_IFREG | 0755, dir = S_IFDIR | 0755;
    std::vector<path_component> clean = {
        pc("/usr/bin/kismet_cap_x", 0, file), pc("/usr/bin", 0, dir), pc("/usr", 0, dir), pc("/", 0, dir) };
    CHECK(check_root_path(clean).ok);

    auto user_file = clean;
    user_file[0].uid = 1000;
    auto v = check_root_path(user_file);
    CHECK(!v.ok && v.path == "/usr/bin/kismet_cap_x" && v.why == "is not owned by root");

    auto group_dir = clean;
    group_dir[2].mode = S_IFDIR | 0775;
    v = check_root_path(group_dir);
    CHECK(!v.ok && v.path == "/usr" && v.why == "is writable by its group");

    // A sticky world-writable directory (/tmp) is refused too
    std::vector<path_component> tmp = { pc("/tmp/kismet_cap_x", 0, file), pc("/tmp", 0, S_IFDIR | 01777), pc("/", 0, dir) };
    v = check_root_path(tmp);
    CHECK(!v.ok && v.path == "/tmp" && v.why == "is writable by everyone");

    // A component that turned into a symlink after realpath
    auto link = clean;
    link[1].mode = S_IFLNK | 0777;
    v = check_root_path(link);
    CHECK(!v.ok && v.path == "/usr/bin" && v.why == "is a symbolic link");

    auto notreg = clean;
    notreg[0].mode = S_IFDIR | 0755;
    CHECK(!check_root_path(notreg).ok);

    // The directory a tool was found in: a user's directory picks what a symlink there runs
    std::vector<path_component> dir_clean(clean.begin() + 1, clean.end());
    CHECK(check_root_path(dir_clean, true).ok);
    CHECK(!check_root_path(dir_clean).ok);
    std::vector<path_component> home = { pc("/home/u/x", 1000, dir), pc("/home/u", 1000, dir), pc("/home", 0, dir), pc("/", 0, dir) };
    v = check_root_path(home, true);
    CHECK(!v.ok && v.path == "/home/u/x" && v.why == "is not owned by root");
    CHECK(!check_root_path({ pc("/usr/bin/x", 0, file), pc("/usr/bin", 0, dir), pc("/", 0, dir) }, true).ok);

    CHECK(!check_root_path({}).ok);

    auto group_file = clean;
    group_file[0].mode = S_IFREG | 0775;
    CHECK(!check_root_path(group_file).ok);

    // setuid root, group kismet, 4750: fine
    auto suid = clean;
    suid[0].mode = S_IFREG | 04750;
    CHECK(check_root_path(suid).ok);
}

static void test_path_components() {
    CHECK((path_components("/usr/local/bin/kismet_cap_x") == std::vector<std::string>{
                "/usr/local/bin/kismet_cap_x", "/usr/local/bin", "/usr/local", "/usr", "/"}));
    CHECK((path_components("/x") == std::vector<std::string>{"/x", "/"}));
    CHECK((path_components("/") == std::vector<std::string>{"/"}));
    CHECK((path_components("/a//b/") == std::vector<std::string>{"/a//b", "/a", "/"}));
    CHECK(path_components("relative/x").empty());
    CHECK(path_components("").empty());
}

int main() {
    test_happy_path();
    test_stop_escalation();
    test_timeout_no_pong();
    test_late_pong();
    test_wrong_seqno_and_unsolicited();
    test_report_failures();
    test_ping_pong();
    test_message_cap();
    test_v2();
    test_eof_and_exit();
    test_exec_failed();
    test_interrupt();
    test_exit_code();
    test_privileges();
    test_root_path();
    test_path_components();

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    printf("list_sources run tests passed\n");
    return 0;
}
