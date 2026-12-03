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

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstring>
#include <utility>

#include <sys/stat.h>

#include "fmt.h"
#include "kis_external_text.h"
#include "list_sources_run.h"

namespace list_sources {

bool outcome_is_failure(outcome o) {
    switch (o) {
        case outcome::ok:
        case outcome::not_installed:
        case outcome::excluded:
            return false;
        default:
            return true;
    }
}

std::string_view outcome_name(outcome o) {
    switch (o) {
        case outcome::pending: return "pending";
        case outcome::ok: return "ok";
        case outcome::not_installed: return "not_installed";
        case outcome::not_executable: return "not_executable";
        case outcome::exec_failed: return "exec_failed";
        case outcome::timeout: return "timeout";
        case outcome::exited: return "exited";
        case outcome::helper_error: return "helper_error";
        case outcome::protocol_error: return "protocol_error";
        case outcome::legacy_v2: return "legacy_v2";
        case outcome::unsafe_path: return "unsafe_path";
        case outcome::excluded: return "excluded";
    }
    return "unknown";
}

helper_run::helper_run(helper_result in_result, int64_t now_ms, int64_t deadline_ms) :
    result_{std::move(in_result)},
    start_ms_{now_ms},
    deadline_ms_{deadline_ms},
    exit_deadline_ms_{deadline_ms + exit_grace_ms},
    next_ping_ms_{now_ms + ping_interval_ms} { }

void helper_run::add_message(std::string text) {
    if (result_.messages.size() >= max_messages) {
        result_.n_messages_dropped++;
        return;
    }
    result_.messages.push_back(std::move(text));
}

void helper_run::add_stderr(std::string_view data) {
    const size_t room = max_stderr_bytes - std::min(max_stderr_bytes, result_.stderr_text.size());
    const size_t take = std::min(room, data.size());
    result_.stderr_text.append(data.substr(0, take));
    result_.n_stderr_dropped += data.size() - take;
}

actions helper_run::kill_and_reap() {
    state_ = run_state::done;
    // The leader is unreaped until reap, so its pid still names the group and the group kill
    // can't reach a reused pid; anything it left in the group dies with it
    return { {action_kind::kill_group}, {action_kind::reap} };
}

actions helper_run::finish(outcome o, std::string reason, int64_t now_ms) {
    result_.result = o;
    result_.reason = std::move(reason);

    if (leader_exited_) {
        auto a = kill_and_reap();
        a.insert(a.begin(), action{action_kind::close_ipc});
        return a;
    }

    // Closing the pipes is how the server ends a lister; give it a moment to go by itself
    state_ = run_state::stop_wait_exit;
    stop_phase_end_ms_ = std::min(now_ms + stop_exit_wait_ms, exit_deadline_ms_);
    return { {action_kind::close_ipc} };
}

actions helper_run::on_frame(const split_result& frame, int64_t now_ms) {
    using kis_external_text::clean_capture_text;

    if (stopping() || frame.status != split_status::frame)
        return {};

    if (frame.version == frame_version::v2)
        return finish(outcome::legacy_v2, "speaks the old v2 (protobuf) capture protocol, which this tool "
                "doesn't; the server may still list it", now_ms);

    switch (frame.cmd) {
        case KIS_EXTERNAL_V3_CMD_PONG:
            if (state_ != run_state::starting)
                return {};
            state_ = run_state::listing;
            return { {action_kind::send_listreq} };

        case KIS_EXTERNAL_V3_CMD_PING:
            return { {action_kind::send_pong, frame.seqno} };

        case KIS_EXTERNAL_V3_CMD_MESSAGE: {
            auto text = frame_text(frame.content, KIS_EXTERNAL_V3_MESSAGE_FIELD_STRING);
            if (!text)
                return finish(outcome::protocol_error, "sent a malformed MESSAGE", now_ms);
            add_message(text->empty() ? std::string("[no message provided by datasource]") :
                    clean_capture_text(*text));
            return {};
        }

        case KIS_EXTERNAL_V3_CMD_ERROR: {
            auto text = frame_text(frame.content, KIS_EXTERNAL_V3_ERROR_FIELD_STRING);
            return finish(outcome::helper_error, text && !text->empty() ?
                    clean_capture_text(*text) : std::string("sent an error"), now_ms);
        }

        case KIS_EXTERNAL_V3_CMD_SHUTDOWN: {
            auto text = frame_text(frame.content, KIS_EXTERNAL_V3_SHUTDOWN_FIELD_REASON);
            return finish(outcome::helper_error, text && !text->empty() ?
                    "shut down: " + clean_capture_text(*text) : std::string("shut down"), now_ms);
        }

        case KIS_EXTERNAL_V3_KDS_LISTREPORT:
            break;

        default:
            return {};
    }

    if (state_ != run_state::listing)
        return {};

    auto report = decode_listreport(frame.content, frame.code);

    switch (report.status) {
        case kis_listreport_status::unparseable:
        case kis_listreport_status::no_seqno:
            return finish(outcome::protocol_error, "sent an invalid list report", now_ms);

        case kis_listreport_status::helper_error:
            return finish(outcome::helper_error, std::move(report.msg), now_ms);

        case kis_listreport_status::malformed:
            // As the server: the entries before the bad field still answer our request
            if (report.seqno == listreq_seqno) {
                result_.ifaces = std::move(report.ifaces);
                result_.version = std::move(report.version);
                result_.n_refused = report.n_refused;
            }
            return finish(outcome::protocol_error, "sent a malformed list report", now_ms);

        case kis_listreport_status::ok:
            break;
    }

    // Not an answer to our request; the server ignores it too
    if (report.seqno != listreq_seqno)
        return {};

    result_.ifaces = std::move(report.ifaces);
    result_.version = std::move(report.version);
    result_.n_refused = report.n_refused;
    if (!report.msg.empty())
        add_message(std::move(report.msg));

    return finish(outcome::ok, "", now_ms);
}

actions helper_run::on_ipc_error(outcome o, std::string_view why, int64_t now_ms) {
    if (stopping())
        return {};
    return finish(o, std::string(why), now_ms);
}

actions helper_run::on_ipc_eof(int64_t now_ms) {
    if (stopping() || ipc_eof_)
        return {};

    ipc_eof_ = true;
    eof_deadline_ms_ = std::min(now_ms + eof_exit_wait_ms, deadline_ms_);
    return {};
}

actions helper_run::on_exec_failed(int err, int64_t now_ms) {
    if (stopping())
        return {};

    if (err == EACCES || err == EPERM || err == ENOEXEC) {
        std::string why = fmt::format("could not run it: {}", std::strerror(err));
        if (err != ENOEXEC)
            why += " (not in the kismet group?  Log out and back in after adding your user to it)";
        return finish(outcome::not_executable, std::move(why), now_ms);
    }

    return finish(outcome::exec_failed, fmt::format("could not run it: {}", std::strerror(err)), now_ms);
}

actions helper_run::on_leader_exit(bool by_signal, int status, int64_t now_ms) {
    if (leader_exited_ || state_ == run_state::done)
        return {};

    leader_exited_ = true;

    if (!stopping())
        return finish(outcome::exited, by_signal ?
                fmt::format("ended by signal {} before answering", status) :
                fmt::format("exited with status {} before answering", status), now_ms);

    return kill_and_reap();
}

actions helper_run::on_tick(int64_t now_ms) {
    switch (state_) {
        case run_state::starting:
        case run_state::listing:
            if (ipc_eof_ && now_ms >= eof_deadline_ms_)
                return finish(outcome::exited, "closed its connection before answering", now_ms);

            if (now_ms >= deadline_ms_)
                return finish(outcome::timeout, fmt::format("did not answer within {} s",
                            (deadline_ms_ - start_ms_ + 999) / 1000), now_ms);

            if (!ipc_eof_ && state_ == run_state::listing && now_ms >= next_ping_ms_) {
                next_ping_ms_ = now_ms + ping_interval_ms;
                return { {action_kind::send_ping} };
            }
            return {};

        case run_state::stop_wait_exit:
            if (now_ms < stop_phase_end_ms_)
                return {};
            if (now_ms >= exit_deadline_ms_)
                return kill_and_reap();
            state_ = run_state::stop_wait_term;
            stop_phase_end_ms_ = std::min(now_ms + stop_term_wait_ms, exit_deadline_ms_);
            return { {action_kind::signal_term} };

        case run_state::stop_wait_term:
            if (now_ms < stop_phase_end_ms_)
                return {};
            return kill_and_reap();

        case run_state::done:
            return {};
    }

    return {};
}

actions helper_run::on_interrupt(int64_t now_ms) {
    if (state_ == run_state::done)
        return {};

    if (interrupted_)
        return kill_and_reap();

    interrupted_ = true;

    actions a;

    if (!stopping()) {
        result_.reason = "interrupted";
        a.push_back({action_kind::close_ipc});
    }

    if (leader_exited_) {
        auto k = kill_and_reap();
        a.insert(a.end(), k.begin(), k.end());
        return a;
    }

    if (state_ != run_state::stop_wait_term) {
        state_ = run_state::stop_wait_term;
        stop_phase_end_ms_ = std::min(now_ms + stop_term_wait_ms, exit_deadline_ms_);
        a.push_back({action_kind::signal_term});
    }

    return a;
}

int64_t helper_run::next_wakeup_ms() const {
    switch (state_) {
        case run_state::starting:
        case run_state::listing:
            if (ipc_eof_)
                return eof_deadline_ms_;
            return state_ == run_state::listing ? std::min(deadline_ms_, next_ping_ms_) : deadline_ms_;
        case run_state::stop_wait_exit:
        case run_state::stop_wait_term:
            return stop_phase_end_ms_;
        case run_state::done:
            break;
    }
    return INT64_MAX;
}

int run_exit_code(const std::vector<helper_result>& results) {
    for (const auto& r : results)
        if (outcome_is_failure(r.result))
            return 2;
    return 0;
}

bool privileges_ok(uid_t uid, uid_t euid, gid_t gid, gid_t egid) {
    return uid == euid && gid == egid;
}

path_verdict check_root_path(const std::vector<path_component>& components, bool is_dir) {
    path_verdict v;

    if (components.empty()) {
        v.why = "no path to check";
        return v;
    }

    for (size_t i = 0; i < components.size(); i++) {
        const auto& c = components[i];
        v.path = c.path;

        if (i == 0 && !is_dir && !S_ISREG(c.mode)) {
            v.why = "is not a regular file";
            return v;
        }

        if ((i > 0 || is_dir) && !S_ISDIR(c.mode)) {
            v.why = S_ISLNK(c.mode) ? "is a symbolic link" : "is not a directory";
            return v;
        }

        if (c.uid != 0) {
            v.why = "is not owned by root";
            return v;
        }

        if (c.mode & S_IWOTH) {
            v.why = "is writable by everyone";
            return v;
        }

        if (c.mode & S_IWGRP) {
            v.why = "is writable by its group";
            return v;
        }
    }

    v.ok = true;
    v.path.clear();
    return v;
}

std::vector<std::string> path_components(std::string_view resolved) {
    std::vector<std::string> r;

    if (resolved.empty() || resolved[0] != '/')
        return r;

    // Without trailing slashes; "/" alone is the root
    while (resolved.size() > 1 && resolved.back() == '/')
        resolved.remove_suffix(1);

    while (true) {
        r.emplace_back(resolved);

        if (resolved == "/")
            break;

        auto slash = resolved.rfind('/');
        resolved = slash == 0 ? std::string_view("/") : resolved.substr(0, slash);

        while (resolved.size() > 1 && resolved.back() == '/')
            resolved.remove_suffix(1);
    }

    return r;
}

}
