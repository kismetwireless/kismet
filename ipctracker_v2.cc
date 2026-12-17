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

#include "ipctracker_v2.h"

#include <errno.h>
#include <signal.h>
#include <string.h>
#include <sys/wait.h>

#include <chrono>
#include <thread>
#include <vector>

#include "messagebus.h"
#include "timetracker.h"

ipc_tracker_v2::ipc_tracker_v2() :
    lifetime_global{} {
    mutex.set_name("ipc_tracker_v2");

    auto timetracker = Globalreg::fetch_mandatory_global_as<time_tracker>();

    dead_reaper_event_id = 
        timetracker->register_timer(std::chrono::seconds(1), true, 
                [this](int) -> int {
                    dead_ipc_reaper_event();
                    return 1;
                });
}

ipc_tracker_v2::~ipc_tracker_v2() {
    auto timetracker =
        Globalreg::fetch_global_as<time_tracker>();

    if (timetracker != nullptr) {
        timetracker->remove_timer(dead_reaper_event_id);
    }

    // A lock timeout or the timer cancel can throw; never out of a destructor
    try {
        kis_lock_guard<kis_mutex> lk(mutex, "~ipc_tracker_v2");
        deadline_timer.cancel();
    } catch (...) { }
}

int64_t ipc_tracker_v2::now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
}

kis_ipc_child_id ipc_tracker_v2::spawn(const std::function<pid_t ()>& do_fork, const std::string& label) {
    kis_ipc_child_id id;
    bool added = true;

    {
        kis_lock_guard<kis_mutex> lk(mutex, "ipc_tracker_v2 spawn");

        id.pid = do_fork();

        if (id.pid > 0) {
            const auto r = children.add(id.pid, label);
            added = r.has_value();
            if (added)
                id = *r;
        }
    }

    if (!added)
        _MSG_ERROR("Launched IPC PID {}, but it is already tracked.", id.pid);

    return id;
}

std::optional<std::string> ipc_tracker_v2::set_handlers(const kis_ipc_child_id& id,
        kis_ipc_record::close_func_t close_func, kis_ipc_record::error_func_t error_func) {
    kis_lock_guard<kis_mutex> lk(mutex, "ipc_tracker_v2 set_handlers");
    return children.set_handlers(id, std::move(close_func), std::move(error_func));
}

std::optional<std::string> ipc_tracker_v2::reap_now(const kis_ipc_child_id& id) {
    kis_lock_guard<kis_mutex> lk(mutex, "ipc_tracker_v2 reap_now");

    if (!children.live(id))
        return std::nullopt;

    int pid_status;
    const auto r = waitpid(id.pid, &pid_status, WNOHANG);

    std::optional<std::string> text;

    if (r == id.pid) {
        children.remove(id);
        text = kis_ipc_exit_text(pid_status);
    } else if (r < 0 && errno == ECHILD) {
        // Reaped without us; nothing left to signal or report
        children.remove(id);
    }

    if (!children.live(id)) {
        post_gone_locked(now_ms());
        arm_deadline_locked();
    }

    return text;
}

void ipc_tracker_v2::detach(const kis_ipc_child_id& id) {
    kis_lock_guard<kis_mutex> lk(mutex, "ipc_tracker_v2 detach");
    children.detach(id);
}

bool ipc_tracker_v2::when_gone(const kis_ipc_child_id& id, std::function<void ()> cb) {
    if (id.pid <= 0)
        return false;

    kis_lock_guard<kis_mutex> lk(mutex, "ipc_tracker_v2 when_gone");

    if (!exit_waiters.add(children, id, std::move(cb), exit_wait_margin_ms,
                static_cast<int64_t>(terminate_grace_ms) + exit_wait_margin_ms, now_ms()))
        return false;

    arm_deadline_locked();
    return true;
}

// Posted, so a waiter never runs under this lock or a caller's
void ipc_tracker_v2::post_gone_locked(int64_t now) {
    for (auto& cb : exit_waiters.due(children, now))
        boost::asio::post(Globalreg::globalreg->io, std::move(cb));
}

bool ipc_tracker_v2::signal_live(const kis_ipc_child_id& id, int sig) {
    kis_lock_guard<kis_mutex> lk(mutex, "ipc_tracker_v2 signal_live");

    if (id.pid <= 0 || !children.live(id))
        return false;

    return kill(id.pid, sig) == 0;
}

kis_ipc_child_id ipc_tracker_v2::register_ipc(const kis_ipc_record& ipc) {
    std::optional<std::string> exited;
    std::optional<kis_ipc_child_id> id;

    {
        kis_lock_guard<kis_mutex> lk(mutex, "ipc_tracker_v2 register_ipc");

        id = children.add(ipc.pid);
        if (id.has_value())
            exited = children.set_handlers(*id, ipc.close_func, ipc.error_func);
    }

    if (!id.has_value()) {
        _MSG_ERROR("Attempted to register IPC PID {}, but it already exists.", ipc.pid);
        return kis_ipc_child_id{ipc.pid, 0};
    }

    if (exited.has_value() && ipc.error_func != nullptr)
        ipc.error_func(*exited);

    return *id;
}

void ipc_tracker_v2::remove_ipc(const kis_ipc_child_id& id) {
    detach(id);
}

void ipc_tracker_v2::kill_all(int sig) {
    std::vector<kis_ipc_child_table::handler_t> close_cbs;

    {
        kis_lock_guard<kis_mutex> lk(mutex, "ipc_tracker_v2 kill_all");

        close_cbs = children.close_handlers();

        for (const auto p : children.live_pids())
            kill(p, sig);
    }

    for (const auto& cb : close_cbs)
        cb("Shutting down all IPC connections");
}

void ipc_tracker_v2::soft_kill_all() {
    kill_all(SIGTERM);
}

void ipc_tracker_v2::hard_kill_all() {
    kill_all(SIGKILL);
}

void ipc_tracker_v2::shutdown_all(int in_soft_delay, int in_max_delay) {
    // Remove the dead reaper task
    auto timetracker = Globalreg::fetch_global_as<time_tracker>();

    _MSG_DEBUG("tracker v2 shutdown_all");

    if (timetracker != nullptr)
        timetracker->remove_timer(dead_reaper_event_id);

    const auto start = std::chrono::steady_clock::now();
    bool hardkilled = false;

    while (true) {
        std::vector<std::pair<kis_ipc_child_table::handler_t, std::string>> closed;
        size_t live;

        {
            kis_lock_guard<kis_mutex> lk(mutex, "ipc_tracker_v2 shutdown_all");

            int pid_status;
            pid_t caught_pid;

            while ((caught_pid = waitpid(-1, &pid_status, WNOHANG)) > 0) {
                auto c = children.reaped(caught_pid, kis_ipc_exit_text(pid_status),
                        kis_ipc_child_table::pick::close_handler);
                if (c.has_value())
                    closed.push_back(std::move(*c));
            }

            post_gone_locked(now_ms());
            live = children.live_count();
        }

        for (const auto& c : closed)
            c.first("Shutting down all IPC...");

        if (live == 0)
            break;

        const auto elapsed = std::chrono::steady_clock::now() - start;

        if (elapsed > std::chrono::seconds(in_soft_delay) && !hardkilled) {
            hard_kill_all();
            hardkilled = true;
        }

        if (elapsed > std::chrono::seconds(in_max_delay))
            break;

        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

void ipc_tracker_v2::notify_sigchld() {
    if (reap_posted.exchange(true))
        return;

    boost::asio::post(Globalreg::globalreg->io, [weak = self_weak]() {
        if (auto self = weak.lock())
            self->service_from_io();
    });
}

// A throw (a lock timeout) must not leave io.run()
void ipc_tracker_v2::service_from_io(std::optional<int64_t> fired) {
    try {
        service(fired);
    } catch (const std::exception& e) {
        try {
            _MSG_ERROR("IPC helper reaping failed: {}", e.what());
        } catch (...) { }
    } catch (...) { }
}

// Also the safety net for a SIGCHLD taken by a thread that unblocked it
int ipc_tracker_v2::dead_ipc_reaper_event() {
    service_from_io();
    return 1;
}

void ipc_tracker_v2::service(std::optional<int64_t> fired) {
    pass_result r;

    {
        kis_lock_guard<kis_mutex> lk(mutex, "ipc_tracker_v2 service");

        if (fired.has_value() && deadline_armed == fired)
            deadline_armed.reset();

        const auto now = now_ms();
        reap_locked(r);
        signal_due_locked(r, now);
        post_gone_locked(now);
        arm_deadline_locked();
    }

    report(r);
}

void ipc_tracker_v2::reap_locked(pass_result& r) {
    int pid_status;
    pid_t caught_pid;

    // Any pass serves a queued SIGCHLD, so a post that never runs (io stopped) can't block
    // later ones; cleared before waitpid, so an exit during the pass queues another
    reap_posted = false;

    while ((caught_pid = waitpid(-1, &pid_status, WNOHANG)) > 0) {
        auto e = children.reaped(caught_pid, kis_ipc_exit_text(pid_status),
                kis_ipc_child_table::pick::exit_handler);
        if (e.has_value())
            r.exits.push_back(std::move(*e));
    }
}

// Only live table entries are due, and waitpid runs under the same lock, so the PID is ours
void ipc_tracker_v2::signal_due_locked(pass_result& r, int64_t now) {
    for (auto& s : children.due_signals(now)) {
        const int err = kill(s.pid, s.sig) == 0 ? 0 : errno;

        // A helper running as another user (setuid, real uid changed) can't be signalled at
        // all; its closed pipes are its only exit path, so stop trying
        if (err == EPERM)
            children.give_up(s.pid);

        r.signalled.emplace_back(std::move(s), err);
    }
}

void ipc_tracker_v2::arm_deadline_locked() {
    auto next = children.next_deadline();

    if (const auto w = exit_waiters.next_deadline(children); w.has_value() && (!next.has_value() || *w < *next))
        next = w;

    if (next == deadline_armed)
        return;

    deadline_armed = next;

    if (!next.has_value()) {
        deadline_timer.cancel();
        return;
    }

    // Replacing the expiry cancels the earlier wait, whose handler sees operation_aborted
    deadline_timer.expires_at(std::chrono::steady_clock::time_point(std::chrono::milliseconds(*next)));
    deadline_timer.async_wait([weak = self_weak, at = *next](const boost::system::error_code& ec) {
        if (ec)
            return;

        if (auto self = weak.lock())
            self->service_from_io(at);
    });
}

void ipc_tracker_v2::report(const pass_result& r) {
    // The handlers post to the helper's connection; they never wait on it
    for (const auto& e : r.exits)
        e.first(e.second);

    for (const auto& [s, err] : r.signalled) {
        const std::string name = s.label.empty() ? "IPC helper" : s.label;
        const char *signame = s.sig == SIGKILL ? "SIGKILL" : "SIGTERM";

        if (err == EPERM)
            _MSG_DEBUG("{} (PID {}) is still running after it was closed and is not ours to signal; "
                    "leaving it to exit on its closed pipes.", name, s.pid);
        else if (err != 0)
            _MSG_ERROR("Could not send {} to {} (PID {}) after it was closed: {}", signame, name, s.pid,
                    kis_strerror_r(err));
        else if (s.sig == SIGKILL)
            _MSG_INFO("{} (PID {}) did not exit after it was closed; killed it.", name, s.pid);
        else
            _MSG_DEBUG("{} (PID {}) is still running after it was closed; sent SIGTERM.", name, s.pid);
    }
}

void ipc_tracker_v2::terminate(const kis_ipc_child_id& id, unsigned int grace_ms) {
    if (id.pid <= 0)
        return;

    kis_lock_guard<kis_mutex> lk(mutex, "ipc_tracker_v2 terminate");

    // Its exit waiters' deadlines move to its kill deadline
    children.terminate(id, grace_ms, now_ms());
    arm_deadline_locked();
}

void ipc_tracker_v2::terminate_all(unsigned int grace_ms) {
    kis_lock_guard<kis_mutex> lk(mutex, "ipc_tracker_v2 terminate_all");

    children.terminate_all(grace_ms, now_ms());
    arm_deadline_locked();
}

void ipc_tracker_v2::finish_terminating(unsigned int margin_ms) {
    constexpr auto poll = std::chrono::milliseconds(10);

    while (true) {
        pass_result r;
        bool done;

        {
            kis_lock_guard<kis_mutex> lk(mutex, "ipc_tracker_v2 finish_terminating");

            const auto now = now_ms();
            reap_locked(r);
            signal_due_locked(r, now);
            post_gone_locked(now);

            const auto last = children.last_kill_at();
            done = !last.has_value() || now > *last + static_cast<int64_t>(margin_ms);
        }

        report(r);

        if (done)
            return;

        std::this_thread::sleep_for(poll);
    }
}
