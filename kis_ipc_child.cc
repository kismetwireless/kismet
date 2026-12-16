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

bool kis_ipc_child_table::add(pid_t pid) {
    auto it = children.find(pid);

    if (it != children.end()) {
        if (!it->second.exit_text.has_value())
            return false;

        children.erase(it);
    }

    children.emplace(pid, entry{});
    return true;
}

std::optional<std::string> kis_ipc_child_table::set_handlers(pid_t pid, handler_t close_h, handler_t exit_h) {
    auto it = children.find(pid);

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

void kis_ipc_child_table::detach(pid_t pid) {
    auto it = children.find(pid);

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

void kis_ipc_child_table::remove(pid_t pid) {
    children.erase(pid);
}

bool kis_ipc_child_table::live(pid_t pid) const {
    auto it = children.find(pid);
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
