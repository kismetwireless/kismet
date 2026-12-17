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

#ifndef __KIS_IPC_CHILD_H__
#define __KIS_IPC_CHILD_H__

#include "config.h"

#include <sys/types.h>

#include <functional>
#include <optional>
#include <stdint.h>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

// The helper processes the server launches and how their ends are reported.  No server
// dependencies, so it can be tested on its own.

// The reason for a wait() status: "Process exited with status N", "Process killed by signal N
// (name)", else "Process ended (wait status 0xN)".  strsignal isn't thread safe everywhere:
// callers serialize (the IPC tracker calls it under its mutex).
std::string kis_ipc_exit_text(int wait_status);

// A close reason naming only the transport or the exit, with no capture tool text: what
// kis_ipc_exit_text makes, "IPC connection closed", "IPC connection aborted" or
// "IPC connection error: ..."
bool kis_ipc_bare_close_reason(std::string_view reason);

// Gives SIGCHLD a no-op handler (SA_RESTART | SA_NOCLDSTOP) when it is SIG_DFL or SIG_IGN, so a
// blocked SIGCHLD reaches sigwait (macOS discards a SIG_DFL SIGCHLD even while blocked) and an
// inherited SIG_IGN doesn't reap the helpers behind waitpid's back.  A handler someone else set
// is kept.  True if it installed the handler.  exec resets it to SIG_DFL in the helpers.
bool kis_ipc_install_sigchld_handler();

// One launch of a helper: its PID and the table's generation for that launch.  An owner holds
// this, not the bare PID, so once its child is reaped and the PID is reused by a newer child,
// the old owner's calls match nothing.  Generation 0 never matches.
struct kis_ipc_child_id {
    pid_t pid{-1};
    uint64_t gen{0};
};

// The server's helper processes, from fork until reaped: a PID in the table and not reaped is
// a child or a zombie, so its PID can't have been reused and is safe to signal.  Not thread
// safe; the IPC tracker holds its mutex around every call, and around waitpid.
//
// Calls from a child's owner take its kis_ipc_child_id; the reaper's calls take the PID
// waitpid returned, which is always the current child's.
//
// A closed helper is terminating: its pipes are closed (the capture framework's clean exit), it
// gets SIGTERM term_lead_ms before its kill deadline, for helpers that ignore the closed pipes,
// then SIGKILL at it.  Times are a steady clock in ms; one that goes backwards counts as no
// time passed.
class kis_ipc_child_table {
public:
    using handler_t = std::function<void (const std::string&)>;

    // Which handler a reaped child's entry hands back
    enum class pick : uint8_t {
        exit_handler,
        close_handler,
    };

    // SIGTERM this long before SIGKILL; a grace shorter than this sends SIGTERM at once
    static constexpr int64_t term_lead_ms = 500;
    // Longer graces are cut to this, so no deadline can overflow
    static constexpr int64_t max_grace_ms = 3600 * 1000;

    struct due_signal {
        pid_t pid{0};
        int sig{0};
        std::string label;
    };

    // A forked child, labelled for the log (its binary), and the id its owner uses.  A stale
    // entry for a reaped PID (its text kept for a set_handlers that never came) is replaced;
    // nullopt if a live entry has the PID
    std::optional<kis_ipc_child_id> add(pid_t pid, std::string label = {});

    // Start terminating a live child: detached as by detach, SIGKILL due grace_ms from now and
    // SIGTERM term_lead_ms before that.  True only for the first call on a live child; a later
    // call never moves its deadlines; a reaped child's kept text is dropped.  Sends nothing itself
    bool terminate(const kis_ipc_child_id& id, int64_t grace_ms, int64_t now_ms);

    // terminate every live child not terminating yet; how many it started
    size_t terminate_all(int64_t grace_ms, int64_t now_ms);

    // The signals due now, each SIGTERM and SIGKILL handed out once per child (a child whose
    // kill deadline passed first gets only SIGKILL); only live children, never a reaped PID
    std::vector<due_signal> due_signals(int64_t now_ms);

    // No more signals for a terminating child we may not signal (EPERM); it still counts as
    // terminating until reaped.  No effect on other children
    void give_up(pid_t pid);

    // The earliest deadline with a signal still to send
    std::optional<int64_t> next_deadline() const;

    // The latest kill deadline of a terminating child not reaped yet
    std::optional<int64_t> last_kill_at() const;

    // The kill deadline of id while it is live and terminating
    std::optional<int64_t> kill_deadline(const kis_ipc_child_id& id) const;

    size_t terminating_count() const;

    // The handlers for id.  If it was reaped already its exit text is returned and the entry
    // removed; nullopt otherwise (also for an id not in the table)
    std::optional<std::string> set_handlers(const kis_ipc_child_id& id, handler_t close_h, handler_t exit_h);

    // pid was reaped with text: the picked handler and the text to call it with, entry
    // removed.  nullopt for a PID not in the table, a detached one (removed) and one with no
    // handlers yet (the text is kept for set_handlers)
    std::optional<std::pair<handler_t, std::string>> reaped(pid_t pid, std::string text, pick which);

    // No handler is called for id any more; the entry stays until it is reaped
    void detach(const kis_ipc_child_id& id);

    // Forget id (reaped by its owner directly, or by someone else)
    void remove(const kis_ipc_child_id& id);

    // In the table and not reaped
    bool live(const kis_ipc_child_id& id) const;

    // The close handlers of the live, attached children
    std::vector<handler_t> close_handlers() const;
    std::vector<pid_t> live_pids() const;

    size_t live_count() const;
    size_t size() const { return children.size(); }

private:
    struct entry {
        uint64_t gen{0};
        handler_t close_h;
        handler_t exit_h;
        bool attached{false};
        bool detached{false};
        // Reaped before its handlers were set
        std::optional<std::string> exit_text;

        std::string label;
        // Set together by terminate
        std::optional<int64_t> term_at;
        std::optional<int64_t> kill_at;
        bool term_sent{false};
        bool killed{false};
    };

    int64_t clock(int64_t now_ms);
    void start_terminate(entry& e, int64_t grace_ms, int64_t now);

    // The entry for exactly this launch of id.pid
    std::unordered_map<pid_t, entry>::iterator find(const kis_ipc_child_id& id);
    std::unordered_map<pid_t, entry>::const_iterator find(const kis_ipc_child_id& id) const;

    std::unordered_map<pid_t, entry> children;
    int64_t last_now{0};
    // 64 bits never wrap at any launch rate
    uint64_t next_gen{1};
};

// Waits for closed helpers to be gone, so a source doesn't start a new helper while the old one
// may still hold the device.  A waiter is due once its child is no longer live in the table, or
// margin_ms past the child's kill deadline (a child stuck in the kernel, or one we may not
// signal); while the child isn't terminating yet, fallback_ms after the wait began.  Due waiters
// are handed back once and dropped.  Not thread safe; the IPC tracker holds its mutex around
// every call.  Times are a steady clock in ms; one that goes backwards counts as no time passed.
class kis_ipc_exit_waiters {
public:
    using handler_t = std::function<void ()>;

    // Waits are short (a kill deadline away), so more than this many at once is a runaway caller
    static constexpr size_t max_waiters = 1024;

    // Wait for id: false (cb not kept) if it isn't live in table, so there is nothing to wait
    // for, or too many waits are pending
    bool add(const kis_ipc_child_table& table, const kis_ipc_child_id& id, handler_t cb,
            int64_t margin_ms, int64_t fallback_ms, int64_t now_ms);

    // The handlers due now, removed
    std::vector<handler_t> due(const kis_ipc_child_table& table, int64_t now_ms);

    // The earliest deadline of a pending wait
    std::optional<int64_t> next_deadline(const kis_ipc_child_table& table) const;

    size_t size() const { return waiters.size(); }

private:
    struct waiter {
        kis_ipc_child_id id;
        handler_t cb;
        int64_t margin_ms{0};
        int64_t fallback_at{0};
    };

    int64_t clock(int64_t now_ms);
    static int64_t deadline(const kis_ipc_child_table& table, const waiter& w);

    std::vector<waiter> waiters;
    int64_t last_now{0};
};

// How one local helper's end is reported, on its connection's strand: its exit status when it
// can be had, after its pipe closed, and its pipe within a deadline after it exited.  Pure
// decisions; the io runs the timers and the close.  Times are a steady clock in ms; one that
// goes backwards counts as no time passed.
class kis_ipc_exit_state {
public:
    // After the pipe closes, how often and how long to look for the exit status
    static constexpr int64_t poll_ms = 20;
    static constexpr unsigned int polls = 10;

    // After the exit, close when nothing was read for idle_ms (and reading isn't held back by
    // the packet backlog), or at max_ms (the ping timeout) regardless
    static constexpr int64_t tick_ms = 1000;
    static constexpr int64_t idle_ms = 5000;
    static constexpr int64_t max_ms = 15000;

    enum class what : uint8_t {
        none,
        arm,
        close,
    };

    struct action {
        what act{what::none};
        // arm: wait this long, then tick
        int64_t ms{0};
        // close: the transport reason
        std::string transport;
    };

    // The stream ended with transport; reaped is the exit text if the child was reaped right then
    action stream_end(const std::string& transport, std::optional<std::string> reaped, int64_t now_ms);

    // The reaper reported the exit with text; progress is the bytes read so far
    action exited(const std::string& text, uint64_t progress, int64_t now_ms);

    // A timer armed by an earlier action expired.  reaped: as for stream_end, looked up while
    // the stream end is waiting for it
    action tick(uint64_t progress, bool backlog_paused, std::optional<std::string> reaped, int64_t now_ms);

    // The stream ended and the close is waiting for the exit status
    bool stream_end_pending() const { return eof_transport.has_value() && !done; }
    bool closed() const { return done; }

private:
    action close_with(const std::string& transport);
    int64_t clock(int64_t now_ms);

    bool done{false};
    int64_t last_now{0};

    std::optional<std::string> eof_transport;
    unsigned int polls_left{0};

    std::optional<std::string> exit_text;
    int64_t exit_at{0};
    uint64_t last_progress{0};
    int64_t last_progress_at{0};
};

#endif
