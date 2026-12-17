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

#include "config.h"

#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>

#include <algorithm>

#include "kis_ipc_child.h"

namespace {
    void sigchld_noop(int) { }

    constexpr std::string_view exited_prefix = "Process exited with status ";
    constexpr std::string_view signal_prefix = "Process killed by signal ";
    constexpr std::string_view ended_prefix = "Process ended (wait status 0x";
    constexpr std::string_view conn_error_prefix = "IPC connection error: ";

    // At least one digit, all of view up to its end or to the first non-digit; returns the rest
    std::optional<std::string_view> skip_digits(std::string_view v, bool hex) {
        size_t n = 0;
        while (n < v.size() && ((v[n] >= '0' && v[n] <= '9') ||
                    (hex && ((v[n] >= 'a' && v[n] <= 'f') || (v[n] >= 'A' && v[n] <= 'F')))))
            n++;

        if (n == 0)
            return std::nullopt;

        return v.substr(n);
    }
}

std::string kis_ipc_exit_text(int wait_status) {
    if (WIFEXITED(wait_status))
        return std::string(exited_prefix) + std::to_string(WEXITSTATUS(wait_status));

    if (WIFSIGNALED(wait_status)) {
        const int sig = WTERMSIG(wait_status);
        const char *name = strsignal(sig);
        std::string r = std::string(signal_prefix) + std::to_string(sig);
        if (name != nullptr && name[0] != 0 && strchr(name, '(') == nullptr && strchr(name, ')') == nullptr)
            r += std::string(" (") + name + ")";
        return r;
    }

    char hex[16];
    snprintf(hex, sizeof(hex), "%x", static_cast<unsigned int>(wait_status));
    return std::string(ended_prefix) + hex + ")";
}

bool kis_ipc_bare_close_reason(std::string_view reason) {
    if (reason == "IPC connection closed" || reason == "IPC connection aborted")
        return true;

    if (reason.substr(0, conn_error_prefix.size()) == conn_error_prefix)
        return true;

    if (reason.substr(0, exited_prefix.size()) == exited_prefix) {
        const auto rest = skip_digits(reason.substr(exited_prefix.size()), false);
        return rest.has_value() && rest->empty();
    }

    if (reason.substr(0, ended_prefix.size()) == ended_prefix) {
        const auto rest = skip_digits(reason.substr(ended_prefix.size()), true);
        return rest.has_value() && *rest == ")";
    }

    if (reason.substr(0, signal_prefix.size()) == signal_prefix) {
        const auto rest = skip_digits(reason.substr(signal_prefix.size()), false);
        if (!rest.has_value())
            return false;
        if (rest->empty())
            return true;

        // " (name)", the name holding no parentheses
        if (rest->size() < 4 || rest->substr(0, 2) != " (" || rest->back() != ')')
            return false;

        const auto name = rest->substr(2, rest->size() - 3);
        return name.find_first_of("()") == std::string_view::npos;
    }

    return false;
}

bool kis_ipc_install_sigchld_handler() {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));

    if (sigaction(SIGCHLD, nullptr, &sa) != 0)
        return false;

    if ((sa.sa_flags & SA_SIGINFO) || (sa.sa_handler != SIG_DFL && sa.sa_handler != SIG_IGN))
        return false;

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sigchld_noop;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART | SA_NOCLDSTOP;

    return sigaction(SIGCHLD, &sa, nullptr) == 0;
}

std::optional<kis_ipc_child_id> kis_ipc_child_table::add(pid_t pid, std::string label) {
    auto it = children.find(pid);

    if (it != children.end()) {
        if (!it->second.exit_text.has_value())
            return std::nullopt;

        children.erase(it);
    }

    entry e;
    e.gen = next_gen++;
    e.label = std::move(label);
    const kis_ipc_child_id id{pid, e.gen};
    children.emplace(pid, std::move(e));
    return id;
}

std::unordered_map<pid_t, kis_ipc_child_table::entry>::iterator
kis_ipc_child_table::find(const kis_ipc_child_id& id) {
    auto it = children.find(id.pid);

    if (it == children.end() || id.gen == 0 || it->second.gen != id.gen)
        return children.end();

    return it;
}

std::unordered_map<pid_t, kis_ipc_child_table::entry>::const_iterator
kis_ipc_child_table::find(const kis_ipc_child_id& id) const {
    auto it = children.find(id.pid);

    if (it == children.end() || id.gen == 0 || it->second.gen != id.gen)
        return children.end();

    return it;
}

int64_t kis_ipc_child_table::clock(int64_t now_ms) {
    if (now_ms > last_now)
        last_now = now_ms;
    return last_now;
}

void kis_ipc_child_table::start_terminate(entry& e, int64_t grace_ms, int64_t now) {
    const int64_t grace = std::clamp<int64_t>(grace_ms, 0, max_grace_ms);

    e.detached = true;
    e.attached = false;
    e.close_h = nullptr;
    e.exit_h = nullptr;

    e.kill_at = now + grace;
    e.term_at = now + std::max<int64_t>(grace - term_lead_ms, 0);
}

bool kis_ipc_child_table::terminate(const kis_ipc_child_id& id, int64_t grace_ms, int64_t now_ms) {
    const auto now = clock(now_ms);
    auto it = find(id);

    if (it == children.end() || it->second.kill_at.has_value())
        return false;

    // Reaped already and nobody will claim the text, as detach
    if (it->second.exit_text.has_value()) {
        children.erase(it);
        return false;
    }

    start_terminate(it->second, grace_ms, now);
    return true;
}

size_t kis_ipc_child_table::terminate_all(int64_t grace_ms, int64_t now_ms) {
    const auto now = clock(now_ms);
    size_t n = 0;

    for (auto& c : children) {
        if (c.second.exit_text.has_value() || c.second.kill_at.has_value())
            continue;

        start_terminate(c.second, grace_ms, now);
        n++;
    }

    return n;
}

std::vector<kis_ipc_child_table::due_signal> kis_ipc_child_table::due_signals(int64_t now_ms) {
    const auto now = clock(now_ms);
    std::vector<due_signal> r;

    for (auto& c : children) {
        auto& e = c.second;

        if (e.exit_text.has_value() || !e.kill_at.has_value() || e.killed)
            continue;

        if (now >= *e.kill_at) {
            e.killed = true;
            e.term_sent = true;
            r.push_back(due_signal{c.first, SIGKILL, e.label});
        } else if (!e.term_sent && now >= *e.term_at) {
            e.term_sent = true;
            r.push_back(due_signal{c.first, SIGTERM, e.label});
        }
    }

    return r;
}

void kis_ipc_child_table::give_up(pid_t pid) {
    auto it = children.find(pid);

    if (it == children.end() || !it->second.kill_at.has_value())
        return;

    it->second.term_sent = true;
    it->second.killed = true;
}

std::optional<int64_t> kis_ipc_child_table::next_deadline() const {
    std::optional<int64_t> r;

    for (const auto& c : children) {
        const auto& e = c.second;

        if (e.exit_text.has_value() || !e.kill_at.has_value() || e.killed)
            continue;

        const int64_t d = e.term_sent ? *e.kill_at : *e.term_at;
        if (!r.has_value() || d < *r)
            r = d;
    }

    return r;
}

std::optional<int64_t> kis_ipc_child_table::last_kill_at() const {
    std::optional<int64_t> r;

    for (const auto& c : children) {
        const auto& e = c.second;

        if (e.exit_text.has_value() || !e.kill_at.has_value())
            continue;

        if (!r.has_value() || *e.kill_at > *r)
            r = e.kill_at;
    }

    return r;
}

std::optional<int64_t> kis_ipc_child_table::kill_deadline(const kis_ipc_child_id& id) const {
    auto it = find(id);

    if (it == children.end() || it->second.exit_text.has_value())
        return std::nullopt;

    return it->second.kill_at;
}

size_t kis_ipc_child_table::terminating_count() const {
    size_t n = 0;

    for (const auto& c : children) {
        if (!c.second.exit_text.has_value() && c.second.kill_at.has_value())
            n++;
    }

    return n;
}

std::optional<std::string> kis_ipc_child_table::set_handlers(const kis_ipc_child_id& id, handler_t close_h,
        handler_t exit_h) {
    auto it = find(id);

    if (it == children.end() || it->second.detached)
        return std::nullopt;

    if (it->second.exit_text.has_value()) {
        auto text = std::move(*it->second.exit_text);
        children.erase(it);
        return text;
    }

    it->second.close_h = std::move(close_h);
    it->second.exit_h = std::move(exit_h);
    it->second.attached = true;

    return std::nullopt;
}

std::optional<std::pair<kis_ipc_child_table::handler_t, std::string>>
kis_ipc_child_table::reaped(pid_t pid, std::string text, pick which) {
    auto it = children.find(pid);

    if (it == children.end())
        return std::nullopt;

    if (it->second.detached) {
        children.erase(it);
        return std::nullopt;
    }

    if (!it->second.attached) {
        it->second.exit_text = std::move(text);
        return std::nullopt;
    }

    auto h = which == pick::close_handler ? std::move(it->second.close_h) : std::move(it->second.exit_h);
    children.erase(it);

    if (h == nullptr)
        return std::nullopt;

    return std::make_pair(std::move(h), std::move(text));
}

void kis_ipc_child_table::detach(const kis_ipc_child_id& id) {
    auto it = find(id);

    if (it == children.end())
        return;

    // Reaped already and nobody will claim the text
    if (it->second.exit_text.has_value()) {
        children.erase(it);
        return;
    }

    it->second.detached = true;
    it->second.attached = false;
    it->second.close_h = nullptr;
    it->second.exit_h = nullptr;
}

void kis_ipc_child_table::remove(const kis_ipc_child_id& id) {
    auto it = find(id);

    if (it != children.end())
        children.erase(it);
}

bool kis_ipc_child_table::live(const kis_ipc_child_id& id) const {
    auto it = find(id);
    return it != children.end() && !it->second.exit_text.has_value();
}

std::vector<kis_ipc_child_table::handler_t> kis_ipc_child_table::close_handlers() const {
    std::vector<handler_t> r;

    for (const auto& c : children) {
        if (c.second.attached && c.second.close_h != nullptr && !c.second.exit_text.has_value())
            r.push_back(c.second.close_h);
    }

    return r;
}

std::vector<pid_t> kis_ipc_child_table::live_pids() const {
    std::vector<pid_t> r;

    for (const auto& c : children) {
        if (!c.second.exit_text.has_value())
            r.push_back(c.first);
    }

    return r;
}

size_t kis_ipc_child_table::live_count() const {
    size_t n = 0;

    for (const auto& c : children) {
        if (!c.second.exit_text.has_value())
            n++;
    }

    return n;
}

int64_t kis_ipc_exit_waiters::clock(int64_t now_ms) {
    if (now_ms > last_now)
        last_now = now_ms;
    return last_now;
}

int64_t kis_ipc_exit_waiters::deadline(const kis_ipc_child_table& table, const waiter& w) {
    if (const auto kill = table.kill_deadline(w.id))
        return *kill + w.margin_ms;

    return w.fallback_at;
}

bool kis_ipc_exit_waiters::add(const kis_ipc_child_table& table, const kis_ipc_child_id& id, handler_t cb,
        int64_t margin_ms, int64_t fallback_ms, int64_t now_ms) {
    const auto now = clock(now_ms);

    if (cb == nullptr || !table.live(id) || waiters.size() >= max_waiters)
        return false;

    // Bounded as the table's graces are, so no deadline can overflow
    waiter w;
    w.id = id;
    w.cb = std::move(cb);
    w.margin_ms = std::clamp<int64_t>(margin_ms, 0, kis_ipc_child_table::max_grace_ms);
    w.fallback_at = now + std::clamp<int64_t>(fallback_ms, 0, kis_ipc_child_table::max_grace_ms);
    waiters.push_back(std::move(w));

    return true;
}

std::vector<kis_ipc_exit_waiters::handler_t> kis_ipc_exit_waiters::due(const kis_ipc_child_table& table,
        int64_t now_ms) {
    const auto now = clock(now_ms);
    std::vector<handler_t> r;

    for (auto it = waiters.begin(); it != waiters.end(); ) {
        if (!table.live(it->id) || now >= deadline(table, *it)) {
            r.push_back(std::move(it->cb));
            it = waiters.erase(it);
        } else {
            ++it;
        }
    }

    return r;
}

std::optional<int64_t> kis_ipc_exit_waiters::next_deadline(const kis_ipc_child_table& table) const {
    std::optional<int64_t> r;

    for (const auto& w : waiters) {
        const auto d = deadline(table, w);
        if (!r.has_value() || d < *r)
            r = d;
    }

    return r;
}

int64_t kis_ipc_exit_state::clock(int64_t now_ms) {
    if (now_ms > last_now)
        last_now = now_ms;
    return last_now;
}

kis_ipc_exit_state::action kis_ipc_exit_state::close_with(const std::string& transport) {
    done = true;
    return action{what::close, 0, transport};
}

kis_ipc_exit_state::action kis_ipc_exit_state::stream_end(const std::string& transport,
        std::optional<std::string> reaped, int64_t now_ms) {
    clock(now_ms);

    if (done || eof_transport.has_value())
        return {};

    eof_transport = transport;

    if (exit_text.has_value())
        return close_with(*exit_text);

    if (reaped.has_value())
        return close_with(*reaped);

    polls_left = polls;
    return action{what::arm, poll_ms, {}};
}

kis_ipc_exit_state::action kis_ipc_exit_state::exited(const std::string& text, uint64_t progress, int64_t now_ms) {
    const auto now = clock(now_ms);

    if (done || exit_text.has_value())
        return {};

    exit_text = text;

    if (eof_transport.has_value())
        return close_with(text);

    exit_at = now;
    last_progress = progress;
    last_progress_at = now;

    return action{what::arm, tick_ms, {}};
}

kis_ipc_exit_state::action kis_ipc_exit_state::tick(uint64_t progress, bool backlog_paused,
        std::optional<std::string> reaped, int64_t now_ms) {
    const auto now = clock(now_ms);

    if (done)
        return {};

    if (eof_transport.has_value()) {
        if (reaped.has_value())
            return close_with(*reaped);

        if (polls_left > 0)
            polls_left--;

        if (polls_left == 0)
            return close_with(*eof_transport);

        return action{what::arm, poll_ms, {}};
    }

    if (!exit_text.has_value())
        return {};

    // Reading on, or held back by the packet chain rather than idle
    if (progress != last_progress || backlog_paused) {
        last_progress = progress;
        last_progress_at = now;
    }

    if (now - exit_at >= max_ms || now - last_progress_at >= idle_ms)
        return close_with(*exit_text);

    return action{what::arm, tick_ms, {}};
}
