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

#ifndef __LIST_SOURCES_RUN_H__
#define __LIST_SOURCES_RUN_H__

#include "config.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <sys/types.h>

#include "kis_external_listreport.h"
#include "list_sources_frame.h"

// The decisions kismet_list_sources makes about one capture tool, as pure functions: the
// protocol exchange and the stop sequence as a state machine fed events with a monotonic time,
// returning what to do; and the privilege and path checks.  main() does the system calls.
namespace list_sources {
    // How one capture tool's listing ended
    enum class outcome : uint8_t {
        pending,
        ok,                 // answered; ifaces may be empty
        not_installed,      // no executable file of that name in any helper path
        not_executable,     // exec refused (permissions, not a program)
        exec_failed,        // exec failed otherwise
        timeout,
        exited,             // ended before answering
        helper_error,       // answered with a failure
        protocol_error,
        legacy_v2,
        unsafe_path,        // root run, path not root-owned or writable by others
        excluded,
    };

    // Whether an outcome makes the run exit 2
    bool outcome_is_failure(outcome o);

    // Short name, the JSON and verbose status vocabulary
    std::string_view outcome_name(outcome o);

    struct helper_result {
        std::string type;
        std::string binary;
        std::string description;
        outcome result = outcome::pending;
        // Why it failed, cleaned for display
        std::string reason;
        std::string version;
        std::vector<kis_listreport_iface> ifaces;
        size_t n_refused = 0;
        // Helper messages, cleaned, at most max_messages
        std::vector<std::string> messages;
        size_t n_messages_dropped = 0;
        // What the helper wrote to stdout and stderr, at most max_stderr_bytes, raw
        std::string stderr_text;
        size_t n_stderr_dropped = 0;
    };

    constexpr size_t max_messages = 8;
    constexpr size_t max_stderr_bytes = 4096;
    // IPC bytes accepted from one helper over the run; a list report is one frame
    constexpr size_t max_ipc_bytes = 65536;

    constexpr uint32_t listreq_seqno = 1;
    // The framework stops a helper 15 s after the last server ping
    constexpr int64_t ping_interval_ms = 5000;
    // Stop sequence: wait for the leader after closing its pipes, then after SIGTERM
    constexpr int64_t stop_exit_wait_ms = 1000;
    constexpr int64_t stop_term_wait_ms = 1000;
    // Past the overall deadline, every helper is killed and reaped by this much later
    constexpr int64_t exit_grace_ms = stop_exit_wait_ms + stop_term_wait_ms;
    // After EOF from a helper, how long its exit is waited for to report its status
    constexpr int64_t eof_exit_wait_ms = 200;

    enum class action_kind : uint8_t {
        send_listreq,
        send_ping,
        send_pong,          // seqno: the ping's
        close_ipc,          // close both pipe ends to the helper
        signal_term,        // SIGTERM to the process group
        kill_group,         // SIGKILL to the process group; always before reap
        reap,               // waitpid the leader
    };

    struct action {
        action_kind kind;
        uint32_t seqno = 0;
    };

    using actions = std::vector<action>;

    enum class run_state : uint8_t {
        starting,           // probe PING sent, waiting for the PONG
        listing,            // LISTREQ sent, waiting for the report
        stop_wait_exit,     // pipes closed, waiting for the leader to exit
        stop_wait_term,     // SIGTERM sent, waiting for the leader to exit
        done,               // killed and reaped
    };

    // One capture tool's listing after it was started.  Every event returns the actions to take
    // in order; once stopping, frames are ignored and the outcome doesn't change.
    class helper_run {
    public:
        helper_run(helper_result in_result, int64_t now_ms, int64_t deadline_ms);

        actions on_frame(const split_result& frame, int64_t now_ms);
        // The IPC pipe broke: a frame error, too much data, a failed write; why is the reason
        actions on_ipc_error(outcome o, std::string_view why, int64_t now_ms);
        // EOF from the helper: it is waited for briefly, so its exit status can be the reason
        actions on_ipc_eof(int64_t now_ms);
        actions on_exec_failed(int err, int64_t now_ms);
        // The leader exited (not reaped): status as from waitid, exited or by a signal
        actions on_leader_exit(bool by_signal, int status, int64_t now_ms);
        actions on_tick(int64_t now_ms);
        // A signal to the tool: stop now, SIGTERM at once; a second one kills
        actions on_interrupt(int64_t now_ms);

        void add_stderr(std::string_view data);

        run_state state() const { return state_; }
        bool stopping() const { return state_ != run_state::starting && state_ != run_state::listing; }
        bool leader_exited() const { return leader_exited_; }
        const helper_result& result() const { return result_; }
        helper_result& result() { return result_; }

        // The next time on_tick has work, for the poll timeout
        int64_t next_wakeup_ms() const;

    private:
        actions finish(outcome o, std::string reason, int64_t now_ms);
        actions kill_and_reap();
        void add_message(std::string text);

        helper_result result_;
        run_state state_ = run_state::starting;
        int64_t start_ms_;
        int64_t deadline_ms_;
        int64_t exit_deadline_ms_;
        int64_t next_ping_ms_;
        int64_t stop_phase_end_ms_ = 0;
        // Set by EOF while starting or listing
        int64_t eof_deadline_ms_ = 0;
        bool ipc_eof_ = false;
        bool leader_exited_ = false;
        bool interrupted_ = false;
    };

    // Exit code for a finished run (not interrupted): 0, or 2 if any helper failed
    int run_exit_code(const std::vector<helper_result>& results);

    // The tool runs with the invoking user's ids only: installed setuid or setgid, it refuses
    bool privileges_ok(uid_t uid, uid_t euid, gid_t gid, gid_t egid);

    // One path component as lstat saw it, from the file up to "/"
    struct path_component {
        std::string path;
        uid_t uid = 0;
        mode_t mode = 0;
    };

    struct path_verdict {
        bool ok = false;
        // The offending component and why, when not ok
        std::string path;
        std::string why;
    };

    // For root runs: every component must be a real directory (or the regular file itself),
    // owned by root and writable by neither group nor others; a sticky world-writable directory
    // is refused too.  components[0] is the file, or with is_dir a directory itself.
    path_verdict check_root_path(const std::vector<path_component>& components, bool is_dir = false);

    // The components of an absolute, resolved path from the file up to "/"
    std::vector<std::string> path_components(std::string_view resolved);
}

#endif
