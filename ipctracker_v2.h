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

#ifndef __IPCTRACKER_V2_H__
#define __IPCTRACKER_V2_H__ 

#include "config.h"

#include <sys/types.h>
#include <unistd.h>

#include <atomic>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "globalregistry.h"
#include "kis_ipc_child.h"
#include "kis_mutex.h"

// The helper processes Kismet launched, reaped when SIGCHLD arrives and once a second regardless.
// A helper's error_func gets its exit text and close_func a shutdown; both are called with no
// lock held and must not block.
class kis_ipc_record {
public:
    using error_func_t = std::function<void (const std::string& errmsg)>;
    using close_func_t = std::function<void (const std::string& reason)>;

    kis_ipc_record() :
        pid{-1},
        close_func{nullptr},
        error_func{nullptr} { }

    kis_ipc_record(const kis_ipc_child_id& id, close_func_t closecb, error_func_t errorcb) :
        pid{id.pid},
        gen{id.gen},
        close_func{closecb},
        error_func{errorcb} { }

    kis_ipc_child_id id() const { return kis_ipc_child_id{pid, gen}; }

    pid_t pid;
    // The tracker's generation for this launch of pid; 0 until it is tracked
    uint64_t gen{0};
    close_func_t close_func;
    error_func_t error_func;
};

class ipc_tracker_v2 : public lifetime_global {
public:
    static std::string global_name() { return "IPCTRACKER"; }

    static std::shared_ptr<ipc_tracker_v2> create_ipctracker() {
        std::shared_ptr<ipc_tracker_v2> mon(new ipc_tracker_v2());
        mon->self_weak = mon;
        Globalreg::globalreg->register_lifetime_global(mon);
        Globalreg::globalreg->insert_global(global_name(), mon);
        return mon;
    }

private:
    ipc_tracker_v2();

public:
    virtual ~ipc_tracker_v2();

    // How long a closed helper has to exit before SIGKILL; it gets SIGTERM
    // kis_ipc_child_table::term_lead_ms before that.  Covers the capture framework's own exit
    // budget (1 s) after its pipes close
    static constexpr unsigned int terminate_grace_ms = 2000;

    // Run do_fork (which forks; the child execs or _exits) under the tracker lock and track the
    // PID it returns, so the reaper can't reap the child before it is tracked; label names it
    // in the log.  The id is what every later call for this child takes: once the child is
    // reaped it matches nothing, even if its PID is reused.  A failed fork's id has its
    // negative PID; a child the table could not track has generation 0
    kis_ipc_child_id spawn(const std::function<pid_t ()>& do_fork, const std::string& label = {});

    // The handlers for a spawned child; its exit text if it already exited (then the handlers
    // are not kept and the caller reports the exit)
    std::optional<std::string> set_handlers(const kis_ipc_child_id& id, kis_ipc_record::close_func_t close_func,
            kis_ipc_record::error_func_t error_func);

    // A spawned child is reaped now if it has exited: its exit text; no handler is called
    std::optional<std::string> reap_now(const kis_ipc_child_id& id);

    // No more handlers for the child; it is still reaped (and signalled only while live)
    void detach(const kis_ipc_child_id& id);

    // Signal the child only if it is still ours and not reaped, so a reused PID never is
    bool signal_live(const kis_ipc_child_id& id, int sig);

    // An already forked process; prefer spawn.  Its id, generation 0 if it was not added
    kis_ipc_child_id register_ipc(const kis_ipc_record& ipc);
    void remove_ipc(const kis_ipc_child_id& id);

    void soft_kill_all();
    void hard_kill_all();

    void shutdown_all(int in_soft_delay, int in_max_delay);

    // From the signal thread on SIGCHLD: queues one reap pass on the io context however many
    // signals arrive before it runs; never blocks
    void notify_sigchld();

    // A closed helper, its pipes closed by the caller: detached, then SIGTERM and SIGKILL at its
    // deadlines unless it is reaped first.  A second call changes nothing.  Takes only the
    // tracker lock and calls nothing back, so it is safe under a connection's lock
    void terminate(const kis_ipc_child_id& id, unsigned int grace_ms = terminate_grace_ms);

    // terminate every live helper not terminating yet: at exit, for closes still queued on their
    // strands and for probe or list helpers in flight
    void terminate_all(unsigned int grace_ms = terminate_grace_ms);

    // A waiter for a closed helper still gets this long past its kill deadline before it is
    // treated as gone (one stuck in the kernel, or one we may not signal)
    static constexpr unsigned int exit_wait_margin_ms = 500;

    // Call cb once the child is gone: reaped, or exit_wait_margin_ms past its kill deadline
    // (terminate_grace_ms plus the margin from now while it isn't terminating yet).  cb is posted
    // to the io context, never called from here or under a lock; it doesn't run if the io has
    // stopped.  False if the child isn't live (nothing to wait for) or too many waits are pending;
    // cb is not kept then
    bool when_gone(const kis_ipc_child_id& id, std::function<void ()> cb);

    // At exit, with the io running or stopped: reap and send the due signals until no helper is
    // terminating, or margin_ms past the last kill deadline (a child stuck in the kernel)
    void finish_terminating(unsigned int margin_ms);

protected:
    void kill_all(int sig);

    struct pass_result {
        std::vector<std::pair<kis_ipc_child_table::handler_t, std::string>> exits;
        // A due signal and kill()'s errno, 0 when it was sent
        std::vector<std::pair<kis_ipc_child_table::due_signal, int>> signalled;
    };

    // One pass: reap every exited child, send the due signals, re-arm the deadline timer;
    // handlers and log lines after unlocking.  fired: the deadline the timer was armed for
    void service(std::optional<int64_t> fired = std::nullopt);

    // service for io and timer handlers: exceptions are logged, never thrown into io.run()
    void service_from_io(std::optional<int64_t> fired = std::nullopt);

    // Under mutex
    void reap_locked(pass_result& r);
    void signal_due_locked(pass_result& r, int64_t now);
    void arm_deadline_locked();
    // Posts the exit waiters that are due
    void post_gone_locked(int64_t now);

    static void report(const pass_result& r);
    static int64_t now_ms();

    // Guards children and every waitpid, so a PID in children is never reused
    kis_mutex mutex;

    kis_ipc_child_table children;
    kis_ipc_exit_waiters exit_waiters;

    // Set once by create_ipctracker before the tracker is published
    std::weak_ptr<ipc_tracker_v2> self_weak;

    // A SIGCHLD pass is queued; every pass clears it before it reaps, so an exit during a pass
    // queues another and a queued pass that never runs can't hold it
    std::atomic<bool> reap_posted{false};

    // The next terminating helper's or exit waiter's deadline; touched only under mutex
    boost::asio::steady_timer deadline_timer{Globalreg::globalreg->io};
    std::optional<int64_t> deadline_armed;

    int dead_reaper_event_id;
    int dead_ipc_reaper_event();
};



#endif /* ifndef IPCTRACKER_V2_H */
