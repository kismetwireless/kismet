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
}

pid_t ipc_tracker_v2::spawn(const std::function<pid_t ()>& do_fork) {
    pid_t pid;
    bool added = true;

    {
        kis_lock_guard<kis_mutex> lk(mutex, "ipc_tracker_v2 spawn");

        pid = do_fork();

        if (pid > 0)
            added = children.add(pid);
    }

    if (!added)
        _MSG_ERROR("Launched IPC PID {}, but it is already tracked.", pid);

    return pid;
}

std::optional<std::string> ipc_tracker_v2::set_handlers(pid_t pid, kis_ipc_record::close_func_t close_func,
        kis_ipc_record::error_func_t error_func) {
    kis_lock_guard<kis_mutex> lk(mutex, "ipc_tracker_v2 set_handlers");
    return children.set_handlers(pid, std::move(close_func), std::move(error_func));
}

std::optional<std::string> ipc_tracker_v2::reap_now(pid_t pid) {
    kis_lock_guard<kis_mutex> lk(mutex, "ipc_tracker_v2 reap_now");

    if (!children.live(pid))
        return std::nullopt;

    int pid_status;
    const auto r = waitpid(pid, &pid_status, WNOHANG);

    if (r == pid) {
        children.remove(pid);
        return kis_ipc_exit_text(pid_status);
    }

    // Reaped without us; nothing left to signal or report
    if (r < 0 && errno == ECHILD)
        children.remove(pid);

    return std::nullopt;
}

void ipc_tracker_v2::detach(pid_t pid) {
    kis_lock_guard<kis_mutex> lk(mutex, "ipc_tracker_v2 detach");
    children.detach(pid);
}

bool ipc_tracker_v2::signal_live(pid_t pid, int sig) {
    kis_lock_guard<kis_mutex> lk(mutex, "ipc_tracker_v2 signal_live");

    if (pid <= 0 || !children.live(pid))
        return false;

    return kill(pid, sig) == 0;
}

void ipc_tracker_v2::register_ipc(const kis_ipc_record& ipc) {
    std::optional<std::string> exited;
    bool added;

    {
        kis_lock_guard<kis_mutex> lk(mutex, "ipc_tracker_v2 register_ipc");

        added = children.add(ipc.pid);
        if (added)
            exited = children.set_handlers(ipc.pid, ipc.close_func, ipc.error_func);
    }

    if (!added) {
        _MSG_ERROR("Attempted to register IPC PID {}, but it already exists.", ipc.pid);
        return;
    }

    if (exited.has_value() && ipc.error_func != nullptr)
        ipc.error_func(*exited);
}

void ipc_tracker_v2::remove_ipc(pid_t pid) {
    detach(pid);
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
void ipc_tracker_v2::service_from_io() {
    try {
        service();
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

void ipc_tracker_v2::service() {
    std::vector<std::pair<kis_ipc_child_table::handler_t, std::string>> exits;

    {
        kis_lock_guard<kis_mutex> lk(mutex, "ipc_tracker_v2 service");

        int pid_status;
        pid_t caught_pid;

        // Any pass serves a queued SIGCHLD, so a post that never runs (io stopped) can't block
        // later ones; cleared before waitpid, so an exit during the pass queues another
        reap_posted = false;

        while ((caught_pid = waitpid(-1, &pid_status, WNOHANG)) > 0) {
            auto e = children.reaped(caught_pid, kis_ipc_exit_text(pid_status),
                    kis_ipc_child_table::pick::exit_handler);
            if (e.has_value())
                exits.push_back(std::move(*e));
        }
    }

    // The handlers post to the helper's connection; they never wait on it
    for (const auto& e : exits)
        e.first(e.second);
}
