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
#include <chrono>

#include "kis_external_packet.h"
#include "kis_external_policy.h"

std::string_view kis_external_v3_server_api_cmd(uint16_t command) {
    switch (command) {
        case KIS_EXTERNAL_V3_WEB_REGISTERURI:
            return "WEB_REGISTERURI";
        case KIS_EXTERNAL_V3_WEB_RESPONSE:
            return "WEB_RESPONSE";
        case KIS_EXTERNAL_V3_WEB_AUTHREQ:
            return "WEB_AUTHREQ";
        case KIS_EXTERNAL_V3_EVT_REGISTER:
            return "EVT_REGISTER";
        case KIS_EXTERNAL_V3_EVT_PUBLISH:
            return "EVT_PUBLISH";
    }

    return {};
}

bool kis_external_v2_server_api_cmd(std::string_view command) {
    return command == "HTTPREGISTERURI" || command == "HTTPRESPONSE" || command == "HTTPAUTHREQ" ||
        command == "EVENTBUSREGISTER" || command == "EVENTBUSPUBLISH";
}

bool kis_external_v3_remote_handshake_cmd(uint16_t command) {
    switch (command) {
        case KIS_EXTERNAL_V3_CMD_PING:
        case KIS_EXTERNAL_V3_CMD_PONG:
        case KIS_EXTERNAL_V3_CMD_MESSAGE:
        case KIS_EXTERNAL_V3_CMD_SHUTDOWN:
        case KIS_EXTERNAL_V3_KDS_NEWSOURCE:
            return true;
    }

    return false;
}

bool kis_external_v2_remote_handshake_cmd(std::string_view command) {
    return command == "PING" || command == "PONG" || command == "MESSAGE" ||
        command == "SHUTDOWN" || command == "KDSNEWSOURCE";
}

std::optional<uint64_t> kis_log_limiter::due_after_held(uint64_t also_held, int64_t now_s) {
    auto start = window_s_.load();

    // Whoever opens a new interval logs; one that loses the race counts against the new one
    if ((start == 0 || now_s - start >= interval_s_) && window_s_.compare_exchange_strong(start, now_s)) {
        used_.store(1);
        return held_.exchange(0) + also_held;
    }

    if (used_.fetch_add(1) < burst_)
        return held_.exchange(0) + also_held;

    held_.fetch_add(1 + also_held);
    return std::nullopt;
}

std::optional<uint64_t> kis_log_limiter::due_after_held(uint64_t also_held) {
    const int64_t now_s = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
    return due_after_held(also_held, now_s);
}

std::optional<uint64_t> kis_log_limiter::due(int64_t now_s) {
    return due_after_held(0, now_s);
}

std::optional<uint64_t> kis_log_limiter::due() {
    return due_after_held(0);
}

namespace {
    int64_t monotonic_s() {
        return std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::steady_clock::now().time_since_epoch()).count();
    }
}

bool kis_repeat_log_gate::same(std::string_view reason) const {
    const auto n = std::min(reason.size(), max_reason_len);

    return have_reason_ && reason.size() == reason_len_ && reason.compare(0, n, std::string_view{reason_.data(), n}) == 0;
}

std::optional<uint64_t> kis_repeat_log_gate::due(std::string_view reason, int64_t now_s) {
    if (open_.stayed_up(now_s))
        reset();

    if (same(reason) && now_s >= last_s_ && now_s - last_s_ < interval_s_) {
        held_++;
        return std::nullopt;
    }

    const auto n = std::min(reason.size(), max_reason_len);
    const uint64_t held = same(reason) ? held_ : 0;

    reason.copy(reason_.data(), n);
    reason_len_ = reason.size();
    have_reason_ = true;
    last_s_ = now_s;
    held_ = 0;

    return held;
}

std::optional<uint64_t> kis_repeat_log_gate::due(std::string_view reason) {
    return due(reason, monotonic_s());
}

void kis_open_window::opened() {
    opened(monotonic_s());
}

bool kis_open_window::stayed_up() {
    return stayed_up(monotonic_s());
}

void kis_repeat_log_gate::opened(int64_t now_s) {
    open_.opened(now_s);
}

void kis_repeat_log_gate::opened() {
    open_.opened(monotonic_s());
}

void kis_repeat_log_gate::reset() {
    have_reason_ = false;
    last_s_ = 0;
    held_ = 0;
    reason_len_ = 0;
}

bool kis_repeat_log_gate::idle(int64_t now_s) const {
    // Whatever the reason, or a pending open, the next one is logged with no count
    return held_ == 0 && (!have_reason_ || now_s < last_s_ || now_s - last_s_ >= interval_s_);
}

bool kis_repeat_log_registry::expired(const entry& e, int64_t now_s) const {
    if (now_s >= e.touched_s && now_s - e.touched_s >= held_expire_s)
        return true;

    for (const auto& g : e.gates)
        if (!g.idle(now_s))
            return false;

    return true;
}

kis_repeat_log_registry::entry& kis_repeat_log_registry::find_or_add(std::string_view key, int64_t now_s) {
    key = key.substr(0, std::min(key.size(), max_key_len));

    if (auto i = entries_.find(key); i != entries_.end()) {
        i->second.touched_s = now_s;
        return i->second;
    }

    std::erase_if(entries_, [this, now_s](const auto& kv) { return expired(kv.second, now_s); });

    if (entries_.size() >= max_entries_) {
        auto oldest = entries_.begin();
        for (auto i = entries_.begin(); i != entries_.end(); ++i)
            if (i->second.touched_s < oldest->second.touched_s)
                oldest = i;
        entries_.erase(oldest);
    }

    entry e;
    e.gates.fill(kis_repeat_log_gate{interval_s_, stable_s_});
    e.touched_s = now_s;

    return entries_.emplace(std::string{key}, std::move(e)).first->second;
}

std::optional<uint64_t> kis_repeat_log_registry::due(std::string_view key, kis_repeat_gate_kind kind,
        std::string_view reason, int64_t now_s) {
    const auto k = static_cast<size_t>(kind);

    if (k >= gate_kinds)
        return 0;

    return find_or_add(key, now_s).gates[k].due(reason, now_s);
}

std::optional<uint64_t> kis_repeat_log_registry::due(std::string_view key, kis_repeat_gate_kind kind,
        std::string_view reason) {
    return due(key, kind, reason, monotonic_s());
}

void kis_repeat_log_registry::opened(std::string_view key, int64_t now_s) {
    key = key.substr(0, std::min(key.size(), max_key_len));

    auto i = entries_.find(key);
    if (i == entries_.end())
        return;

    i->second.touched_s = now_s;
    for (auto& g : i->second.gates)
        g.opened(now_s);
}

void kis_repeat_log_registry::opened(std::string_view key) {
    opened(key, monotonic_s());
}

namespace {
    // "<length>:<text>", the text cut to max_len
    void append_key_part(std::string& out, std::string_view part, size_t max_len) {
        part = part.substr(0, std::min(part.size(), max_len));
        out += std::to_string(part.size());
        out += ':';
        out.append(part.data(), part.size());
    }
}

std::string kis_remote_repeat_key(std::string_view uuid, std::string_view type, std::string_view interface,
        std::string_view peer) {
    // Room for the prefixes and length digits within max_key_len
    constexpr size_t max_uuid_len = 64;
    constexpr size_t max_type_len = 48;
    constexpr size_t max_interface_len = 128;
    constexpr size_t max_peer_len = 48;

    static_assert(5 + 2 * 4 + max_uuid_len + max_peer_len <= kis_repeat_log_registry::max_key_len);
    static_assert(4 + 3 * 4 + max_type_len + max_interface_len + max_peer_len <= kis_repeat_log_registry::max_key_len);

    std::string key;

    // UUIDs can collide across hosts (serial-derived ones), so the peer address is part of
    // the key too
    if (!uuid.empty()) {
        key = "uuid:";
        append_key_part(key, uuid, max_uuid_len);
        append_key_part(key, peer, max_peer_len);
        return key;
    }

    // Without the port, keyless remotes of one type and interface behind one NAT address share
    // a gate; that only merges their repeat counts
    key = "def:";
    append_key_part(key, type, max_type_len);
    append_key_part(key, interface, max_interface_len);
    append_key_part(key, peer, max_peer_len);

    return key;
}

void kis_helper_error_slot::reset(std::string_view repeat_key) {
    std::lock_guard<std::mutex> lk(mutex_);

    repeat_key_ = repeat_key;
    have_text_ = false;
    text_.clear();
    text_ms_ = 0;
    text_logged_ = false;
    have_message_ = false;
    message_.clear();
    message_ms_ = 0;
    last_reason_.clear();
    last_reason_logged_ = false;
}

void kis_helper_error_slot::opened(int64_t now_s) {
    std::lock_guard<std::mutex> lk(mutex_);
    gate_.opened(now_s);
}

void kis_helper_error_slot::note_error_message(std::string_view text, int64_t now_ms) {
    std::lock_guard<std::mutex> lk(mutex_);

    have_message_ = true;
    message_ = text;
    message_ms_ = now_ms;
}

kis_helper_error_slot::receipt kis_helper_error_slot::receive(std::string_view text, bool in_log, int64_t now_ms) {
    std::lock_guard<std::mutex> lk(mutex_);

    if (!text.empty() && !(have_text_ && text == closing_notice)) {
        have_text_ = true;
        text_ = text;
        text_ms_ = now_ms;
        text_logged_ = in_log;
    }

    if (!in_log)
        return {};

    // Helpers that know old servers drop the ERROR send the same text as a MESSAGE first
    if (!text.empty() && have_message_ && text == message_ && in_window(message_ms_, now_ms))
        return {};

    if (!repeat_key_.empty())
        return {0, repeat_key_};

    const int64_t now_s = now_ms / 1000;
    const auto held = gate_.due(text.empty() ? no_text : text, now_s);

    if (!held)
        return {};

    return {line_limit_.due_after_held(*held, now_s), {}};
}

std::optional<uint64_t> kis_helper_error_slot::line_due(uint64_t held, int64_t now_s) {
    return line_limit_.due_after_held(held, now_s);
}

std::string kis_helper_error_slot::close_reason(std::string_view transport, int64_t now_ms) {
    std::lock_guard<std::mutex> lk(mutex_);

    if (!have_text_ || !in_window(text_ms_, now_ms)) {
        last_reason_.clear();
        last_reason_logged_ = false;
        return std::string{transport};
    }

    last_reason_ = text_ + " (";
    last_reason_.append(transport.data(), transport.size());
    last_reason_ += ')';
    last_reason_logged_ = text_logged_;

    return last_reason_;
}

bool kis_helper_error_slot::reason_logged(std::string_view reason) {
    std::lock_guard<std::mutex> lk(mutex_);
    return last_reason_logged_ && !last_reason_.empty() && reason == last_reason_;
}

std::string kis_log_suppressed_note(uint64_t suppressed) {
    if (suppressed == 0)
        return {};

    return " (" + std::to_string(suppressed) + " similar suppressed)";
}

namespace {
    constexpr bool ascii_alnum(char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
    }

    constexpr bool route_char(char c) {
        return ascii_alnum(c) || c == '/' || c == '_' || c == '.' || c == '~' || c == '-';
    }

    // RFC 7230 tchar
    constexpr bool token_char(char c) {
        if (ascii_alnum(c))
            return true;

        switch (c) {
            case '!': case '#': case '$': case '%': case '&': case '\'': case '*':
            case '+': case '-': case '.': case '^': case '_': case '`': case '|': case '~':
                return true;
        }

        return false;
    }

    constexpr char ascii_lower(char c) {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
    }

    bool iequals(std::string_view a, std::string_view b) {
        if (a.size() != b.size())
            return false;

        for (size_t i = 0; i < a.size(); i++)
            if (ascii_lower(a[i]) != ascii_lower(b[i]))
                return false;

        return true;
    }

    // Headers that set the framing or the connection; the server owns them
    constexpr std::string_view reserved_headers[] = {
        "content-length", "transfer-encoding", "connection", "keep-alive",
        "upgrade", "te", "trailer", "proxy-connection",
    };
}

std::string external_route_problem(std::string_view path) {
    if (path.size() < 2)
        return "route is empty or '/'";

    if (path.size() > kis_external_max_route_len)
        return "route is too long";

    if (path[0] != '/')
        return "route must start with '/'";

    for (size_t i = 0; i < path.size(); i++) {
        if (!route_char(path[i]))
            return "route may only contain A-Z a-z 0-9 / _ . ~ -";

        if (path[i] == '/' && i + 1 < path.size() && (path[i + 1] == '/' || path[i + 1] == '.'))
            return "route has an empty or dot-led path segment";
    }

    return {};
}

bool external_route_verb_ok(std::string_view verb) {
    return verb == "GET" || verb == "POST" || verb == "PUT" || verb == "DELETE";
}

std::string external_route_pattern(std::string_view path) {
    std::string out;
    out.reserve(path.size() + 8);

    for (const auto c : path) {
        if (c == '.')
            out += '\\';
        out += c;
    }

    return out;
}

uint64_t next_external_route_owner() {
    static std::atomic<uint64_t> next_owner{1};
    return next_owner.fetch_add(1, std::memory_order_relaxed);
}

std::string external_route_clash(uint64_t owner, std::string_view verb,
        uint64_t existing_owner, std::string_view existing_verb) {
    if (owner != existing_owner)
        return "path is already registered by another plugin";

    if (verb == existing_verb)
        return "path and method are already registered";

    return {};
}

std::string external_header_problem(std::string_view name, std::string_view value) {
    if (name.empty() || name.size() > kis_external_max_header_name_len)
        return "header name is empty or too long";

    for (const auto c : name)
        if (!token_char(c))
            return "header name has an invalid character";

    for (const auto& r : reserved_headers)
        if (iequals(name, r))
            return "header is set by the server";

    if (value.size() > kis_external_max_header_value_len)
        return "header value is too long";

    // Field content: visible characters, spaces and tabs; bytes >= 0x80 pass as obs-text
    for (const auto c : value) {
        const auto u = static_cast<unsigned char>(c);
        if ((u < 0x20 && u != '\t') || u == 0x7f)
            return "header value has a control character";
    }

    return {};
}
