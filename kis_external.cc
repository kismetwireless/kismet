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
#include <climits>
#include <memory>
#include <string>
#include <utility>
#include <vector>
#include <sys/stat.h>
#include <unistd.h>

#include <array>
#include <cstring>

#include "boost/asio/use_future.hpp"
#include "configfile.h"

#include "json_adapter.h"

#include "kis_external.h"
#include "kis_external_frame.h"
#include "kis_external_frame_text.h"
#include "kis_external_packet.h"
#include "kis_external_policy.h"
#include "kis_fd_close.h"

#include "endian_magic.h"

#include "globalregistry.h"

#include "kis_mutex.h"
#include "timetracker.h"
#include "messagebus.h"
#include "util.h"

#include "mpack/mpack.h"
#include "mpack/mpack_cpp.h"

#ifdef HAVE_PROTOBUF_CPP
#include "protobuf_cpp/kismet.pb.h"
#include "protobuf_cpp/http.pb.h"
#include "protobuf_cpp/eventbus.pb.h"
#endif

namespace {
    constexpr std::string_view oversized_command_line = "Kismet external interface got an oversized "
        "command frame.  You most likely need to upgrade the Kismet datasource binaries "
        "(kismet_cap_...) to match your Kismet server version.";

    constexpr std::string_view unknown_protocol_line = "Kismet external interface got an v2 command "
        "frame, but this Kismet server was not compiled with protobufs support.  Either upgrade the "
        "capture tool (kismet_cap_...) or install a build of the Kismet server with protobufs enabled.";
}

// The tracker kills the helper at its close deadline if it is still running then
kis_external_ipc::~kis_external_ipc() {
    close_impl();
}

std::string kis_external_ipc::remote_addresss() {
    return fmt::format("PID {}", child_.pid);
}

// On the strand, after every frame read before it was dispatched (a backlog pause leaves
// unread data in the stream with no read outstanding), so an ERROR sent before the tool
// closed its end is already kept for the close reason
void kis_external_io::handle_read_error(const boost::system::error_code& ec) {
    // This connection's error, which fails the interface only while it is still its connection
    const auto self = shared_from_this();

    if (ec.value() == boost::asio::error::operation_aborted) {
        if (!stopped_) {
            close();
            interface_->trigger_close_error_if_io(self, "IPC connection aborted");
        }

        return;
    }

    if (ec.value() == boost::asio::error::eof) {
        if (!stopped_)
            handle_stream_end("IPC connection closed");

        return;
    }

    handle_stream_end(fmt::format("IPC connection error: {}", ec.message()));
}

void kis_external_io::handle_stream_end(const std::string& transport) {
    const auto self = shared_from_this();

    close();
    stopped_ = true;
    interface_->trigger_close_error_if_io(self, transport);
}

int kis_external_io::dispatch_frames() {
    return dispatch_frames(false);
}

int kis_external_io::dispatch_frames(bool allow_pause) {
    size_t dispatched_bytes = 0;
    while (!stopped_ && rx_buf_.size() >= sizeof(kismet_external_frame_stub_t)) {
        // Errors and closes raised for this frame act only on this connection; per frame, as
        // a NEWSOURCE frame hands the connection to a datasource
        kis_external_interface::conn_scope_guard scope(interface_.get(), shared_from_this());

        const auto scan = kis_external_scan_frame(rx_buf_.data().data(), rx_buf_.size());

        switch (scan.status) {
            case kis_external_frame_status::need_more:
                return 1;
            case kis_external_frame_status::bad_signature:
                interface_->handle_frame_error(kis_external_frame_error::bad_signature, 0);
                return -1;
            case kis_external_frame_status::oversized:
                // The lines a peer got before the scanner: a frame the old reader would have
                // buffered was refused by handle_packet as a command too large
                if (static_cast<uint64_t>(scan.data_sz) + (scan.v2 ? sizeof(kismet_external_frame_v2_t) :
                            sizeof(kismet_external_frame_v3_t)) - sizeof(kismet_external_frame_stub_t) <=
                        MAX_EXTERNAL_FRAME_LEN)
                    interface_->handle_peer_error(kis_external_peer_error::oversized_command,
                            oversized_command_line, "command frame too large for buffer");
                else
                    interface_->handle_frame_error(kis_external_frame_error::oversized, scan.data_sz);
                return -1;
            case kis_external_frame_status::unknown_protocol:
            case kis_external_frame_status::too_many_frames:
                interface_->handle_peer_error(kis_external_peer_error::unknown_protocol, unknown_protocol_line,
                        "Unsupported Kismet protocol");
                return -1;
            case kis_external_frame_status::complete:
                break;
        }

        const size_t total_length = scan.length;
        const bool v2 = scan.v2;

        bool packet_report = false;
        const auto bytes = rx_buf_.data().data();
        if (!v2) {
            const auto v3_frame = static_cast<const kismet_external_frame_v3_t *>(bytes);
            packet_report = kis_ntoh16(v3_frame->pkt_type) == KIS_EXTERNAL_V3_KDS_PACKET;
        } else {
            const auto v2_frame = static_cast<const kismet_external_frame_v2_t *>(bytes);
            packet_report = std::memcmp(v2_frame->command, "KDSDATAREPORT", sizeof("KDSDATAREPORT")) == 0;
        }

        // One immutable copy per run. Only consume dispatched frames, so a
        // backlog pause leaves the unread tail in rx_buf_ for the next call.
        if (!in_buf_) {
            const size_t len = packet_report && !v2 ?
                kis_external_packet_run(bytes, rx_buf_.size(), total_length) : total_length;
            in_buf_ = Globalreg::globalreg->streambuf_pool.acquire();
            in_buf_->commit(boost::asio::buffer_copy(in_buf_->prepare(len), rx_buf_.data(), len));
            in_offset_ = 0;
        }
        rx_buf_.consume(total_length);

        if (interface_->handle_packet(in_buf_, in_offset_) < 0)
            return -1;

        in_offset_ += total_length;
        if (in_offset_ == in_buf_->size())
            in_buf_.reset();
        progress_bytes_ += total_length;

        // Asio sizes reads from the buffer's spare capacity. Grow it once
        // packet reports start; handshakes keep the original read sizing.
        if (packet_report && rx_buf_.capacity() < MAX_EXTERNAL_FRAME_LEN)
            rx_buf_.prepare(MAX_EXTERNAL_FRAME_LEN - rx_buf_.size());

        // In a burst, check for backpressure as often as with Asio's initial
        // 512-byte reads. Leave the remaining frames in order for the timer.
        dispatched_bytes += total_length;
        if (allow_pause && packet_report && dispatched_bytes >= 512 && rx_buf_.size() != 0) {
            dispatched_bytes = 0;
            if (Globalreg::globalreg->packetchain != nullptr &&
                    Globalreg::globalreg->packetchain->backlog_high())
                return 0;
        }
    }

    return 1;
}

template <class S>
void kis_external_io::read_frames(S& stream) {
    if (stopped_)
        return;

    boost::asio::async_read(stream, rx_buf_, boost::asio::transfer_at_least(1),
            boost::asio::bind_executor(strand(),
                [self = shared_from_this()](const boost::system::error_code& ec, std::size_t) {
                    if (self->stopped_)
                        return;

                    if (ec)
                        return self->handle_read_error(ec);

                    self->dispatch_read(true);
                }));
}

void kis_external_io::read_after_backlog() {
    dispatch_read(false);
}

void kis_external_io::dispatch_read(bool newly_read) {
    if (stopped_)
        return;

    const auto backlog_high = [] {
        auto chain = Globalreg::globalreg->packetchain;
        return chain != nullptr && chain->backlog_high();
    };

    // A completed read gets its first dispatch immediately, including handshake
    // replies. A timer retry must wait for capacity before draining a saved tail.
    if (newly_read || !backlog_high()) {
        const auto result = dispatch_frames(true);
        if (result < 0) {
            if (!stopped_)
                close();
            return;
        }
        if (stopped_)
            return;
        if (result > 0 && !backlog_high()) {
            backlog_paused_ = false;
            return start_read();
        }
    }

    // Leave the data in the stream; the sender slows down rather than us dropping packets
    backlog_paused_ = true;
    backlog_timer_.expires_after(std::chrono::milliseconds(2));
    backlog_timer_.async_wait(boost::asio::bind_executor(strand(),
                [self = shared_from_this()](const boost::system::error_code& ec) {
                    if (ec)
                        return;

                    self->read_after_backlog();
                }));
}

void kis_external_ipc::start_read() {
    read_frames(ipc_in_);
}

int kis_external_ipc::packet_read() {
    return dispatch_frames();
}

void kis_external_ipc::write_impl() {
    if (out_bufs_.size() == 0)
        return;

    if (stopped_ || stream_end_pending())
        return;

    auto buf = out_bufs_.front();

    boost::asio::async_write(ipc_out_, boost::asio::buffer(buf->data(), buf->size()),
            boost::asio::bind_executor(strand(),
                [self = shared_from_this()](const boost::system::error_code& ec, std::size_t) {
                if (self->out_bufs_.size())
                    self->out_bufs_.pop_front();

                if (ec) {
                    // A helper that is gone takes no input; its stream's end is the reason
                    if (self->stopped() || ec.value() == boost::asio::error::operation_aborted ||
                            self->stream_end_pending()) {
                        return;
                    }

                    self->close();

                    _MSG_ERROR("Kismet external interface got an error writing to external IPC: {}", ec.message());
                    kis_external_interface::conn_scope_guard scope(self->interface_.get(), self);
                    self->interface_->trigger_error("write failure");

                    return;
                }

                if (self->out_bufs_.size()) {
                    return self->write_impl();
                }

            }));
}

void kis_external_ipc::close() {
    if (strand().running_in_this_thread()) {
        close_impl();
    } else {
        boost::asio::post(strand(),
                [self = shared_from_base<kis_external_ipc>()]() mutable {
                self->close_impl();
                });
    }
}

void kis_external_ipc::close_impl() {
    stopped_ = true;

    exit_timer_gen_++;
    exit_timer_.cancel();

    // Still reaped later, but nothing is reported to this io any more.  Closing the pipes is
    // the helper's signal to exit and run its own shutdown; one still running later gets
    // SIGTERM, then SIGKILL, from the tracker
    if (child_.pid > 0) {
        ipctracker_->terminate(child_);
    }

    if (ipc_in_.is_open()) {
        try {
            ipc_in_.cancel();
            ipc_in_.close();
        } catch (...) { }
    }

    if (ipc_out_.is_open()) {
        try {
            ipc_out_.cancel();
            ipc_out_.close();
        } catch (...) { }
    }

    out_bufs_.clear();
}

void kis_external_ipc::notify_exit(const std::string& text) {
    if (stopped_)
        return;

    boost::asio::post(strand(),
            [self = shared_from_base<kis_external_ipc>(), text]() {
                self->helper_exited(text);
            });
}

int64_t kis_external_ipc::exit_clock_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
}

// The pipe closes a moment before the helper becomes a zombie: look for its exit status for
// a short while, and only stop reading until then; closing now would detach the record its
// exit is reported through
void kis_external_ipc::handle_stream_end(const std::string& transport) {
    if (stopped_)
        return;

    run_exit_action(exit_state_.stream_end(transport, ipctracker_->reap_now(child_), exit_clock_ms()));
}

void kis_external_ipc::helper_exited(const std::string& text) {
    if (stopped_)
        return;

    run_exit_action(exit_state_.exited(text, progress_bytes_, exit_clock_ms()));
}

void kis_external_ipc::exit_tick(uint64_t gen) {
    if (stopped_ || gen != exit_timer_gen_)
        return;

    std::optional<std::string> reaped;
    if (exit_state_.stream_end_pending())
        reaped = ipctracker_->reap_now(child_);

    run_exit_action(exit_state_.tick(progress_bytes_, backlog_paused_, std::move(reaped), exit_clock_ms()));
}

void kis_external_ipc::run_exit_action(const kis_ipc_exit_state::action& in_action) {
    switch (in_action.act) {
        case kis_ipc_exit_state::what::none:
            return;
        case kis_ipc_exit_state::what::close:
            return finish_exit(in_action.transport);
        case kis_ipc_exit_state::what::arm:
            break;
    }

    const auto gen = ++exit_timer_gen_;
    exit_timer_.expires_after(std::chrono::milliseconds(in_action.ms));
    exit_timer_.async_wait(boost::asio::bind_executor(strand(),
                [self = shared_from_base<kis_external_ipc>(), gen](const boost::system::error_code& ec) {
                    if (ec)
                        return;

                    self->exit_tick(gen);
                }));
}

void kis_external_ipc::finish_exit(const std::string& transport) {
    const auto self = shared_from_this();

    close();

    interface_->trigger_close_error_if_io(self, transport);
}

kis_external_tcp::~kis_external_tcp() {
    close_impl();
}

std::string kis_external_tcp::endpoint_address(const tcp::socket& socket) {
    // A peer that reset before we got here makes the throwing overload end the server
    boost::system::error_code ec;
    auto ep = socket.remote_endpoint(ec);
    if (ec)
        return "";
    return ep.address().to_string();
}

void kis_external_tcp::start_read() {
    read_frames(tcpsocket_);
}

int kis_external_tcp::packet_read() {
    return dispatch_frames();
}

void kis_external_tcp::close() {
    if (strand().running_in_this_thread()) {
        close_impl();
    } else {
        boost::asio::post(strand(),
                [self = shared_from_base<kis_external_tcp>()]() mutable {
                self->close_impl();
                });
    }
}

void kis_external_tcp::close_impl() {
    stopped_ = true;

    if (tcpsocket_.is_open()) {
        try {
            tcpsocket_.shutdown(boost::asio::ip::tcp::socket::shutdown_both);
            tcpsocket_.close();
        } catch (...) { }

    }

    out_bufs_.clear();
}

void kis_external_tcp::write_impl() {
    if (out_bufs_.size() == 0)
        return;

    if (stopped_)
        return;

    auto buf = out_bufs_.front();

    boost::asio::async_write(tcpsocket_, boost::asio::buffer(buf->data(), buf->size()),
            boost::asio::bind_executor(strand(),
                [self = shared_from_this()](const boost::system::error_code& ec, std::size_t) {
                if (self->out_bufs_.size())
                    self->out_bufs_.pop_front();

                if (ec) {
                    // self->interface_->handle_packet(self->in_buf_);

                    if (self->stopped() || ec.value() == boost::asio::error::operation_aborted) {
                        return;
                    }

                    self->close();

                    kis_external_interface::conn_scope_guard scope(self->interface_.get(), self);
                    self->interface_->handle_peer_error(kis_external_peer_error::write_failed,
                            fmt::format("Kismet external interface got an error writing to external TCP: {}",
                                ec.message()), "write failure");
                    return;
                }

                if (self->out_bufs_.size()) {
                    return self->write_impl();
                }

            }));
}

std::string kis_external_ws::remote_addresss() {
    if (remote_address_.empty())
        return "WS: n/a";

    return fmt::format("WS {}", remote_address_);
}

void kis_external_ws::write_impl() {
    if (out_bufs_.size() == 0)
        return;

    if (stopped_)
        return;

    auto buf = out_bufs_.front();


    write_cb_(buf->data(), buf->size(),
            [self = shared_from_this()](int ec, std::size_t) {
            boost::system::error_code errc =
            boost::system::errc::make_error_code(boost::system::errc::success);

            if (ec == 0)
                errc = boost::asio::error::make_error_code(boost::asio::stream_errc::eof);

            boost::asio::post(self->strand(),
                    boost::beast::bind_front_handler([self, errc]() {
                        if (self->out_bufs_.size())
                            self->out_bufs_.pop_front();

                        if (errc) {
                            self->close();

                            // self->interface_->handle_packet(self->in_buf_);

                            kis_external_interface::conn_scope_guard scope(self->interface_.get(), self);
                            self->interface_->handle_peer_error(kis_external_peer_error::write_failed,
                                    fmt::format("Kismet external interface got an error writing to ws callback: {}",
                                        errc.message()), "write failure");
                            return;
                        }

                        if (self->out_bufs_.size()) {
                            return self->write_impl();
                        }
                }));
        });
}

void kis_external_ws::close() {
    stopped_ = true;
    ws_->close();
    out_bufs_.clear();
}

kis_external_interface::kis_external_interface() :
    cancelled{false},
    timetracker{Globalreg::fetch_mandatory_global_as<time_tracker>()},
    ipctracker{Globalreg::fetch_mandatory_global_as<ipc_tracker_v2>()},
    seqno{0},
    last_pong{0},
    ping_timer_id{-1},
    io_{nullptr},
    protocol_version{3},
    eventbus{Globalreg::fetch_mandatory_global_as<event_bus>()},
    http_session_id{0},
    v2_probe_ack{false} {

    ext_mutex.set_name("kis_external_interface");
}

kis_external_interface::~kis_external_interface() {
    close_external();
}

bool kis_external_interface::attach_tcp_socket(tcp::socket& socket) {
    // This is only called inside other IO loops which are themselves
    // running stranded, so we should be able to directly call our
    // operations safely without waiting.

    if (ipc.pid > 0) {
        _MSG_ERROR("Tried to attach a TCP socket to an external endpoint that already has "
                "an IPC instance running.");
        return false;
    }

    cancelled = false;

    auto io = std::make_shared<kis_external_tcp>(shared_from_this(), socket);
    swap_io(io);
    io->start_read();

    return true;
}

void kis_external_interface::close_external() {
    auto io = get_io();

    if (io == nullptr || io->strand().running_in_this_thread()) {
        close_external_impl();
    } else {
        auto ft = boost::asio::post(io->strand(),
                std::packaged_task<void()>([this]() mutable {
                    close_external_impl();
                }));
        ft.wait();
    }
}

void kis_external_interface::close_external_impl() {
    close_external_io(nullptr);
}

void kis_external_interface::close_external_io(const std::shared_ptr<kis_external_io> *only_io) {
    // Internal implementation of closing the external interface, called
    // inside a strand by the close_external wrapper
    kis_unique_lock<kis_mutex> lk(ext_mutex, "kei close_external");

    if (only_io != nullptr && get_io() != *only_io)
        return;

    cancelled = true;

    // Kill any eventbus listeners
    for (const auto& ebid : eventbus_callback_map)
        eventbus->remove_listener(ebid.second);
    eventbus_callback_map.clear();

    // Kill any active http sessions
    for (auto s : http_proxy_session_map) {
        // Fail them
        s.second->connection->response_stream().cancel();
        // Unlock them and let the cleanup in the thread handle it and close down
        // the http server session
        s.second->locker->unlock();
    }

    // Drop our proxied routes so the web server can't call into a closed interface
    if (http_route_handlers.size()) {
        auto httpd = Globalreg::fetch_global_as<kis_net_beast_httpd>();

        if (httpd != nullptr) {
            for (const auto& h : http_route_handlers)
                httpd->remove_route(h);
        }

        http_route_handlers.clear();
    }

    // Under ext_mutex, which the ping timer takes; the datasource destructor waits for it
    timetracker->cancel_timer(ping_timer_id);

    auto io = swap_io(nullptr);
    if (io != nullptr)
        io->close();

    // Taken under the lock and run outside it: a remote reconnecting meanwhile installs its
    // own closure, which must be neither raced nor cleared
    auto closure = std::exchange(closure_cb, nullptr);

    if (closure != nullptr) {
        lk.unlock();
        closure();
    }
};


void kis_external_interface::trigger_error(const std::string& in_error) {
    // Raised by a frame of a connection: only that connection fails
    if (auto io = conn_scope_io()) {
        fail_connection(io, in_error);
        return;
    }

    // Don't loop if we're already stopped; one test and set, as errors can come from the
    // connection's strand and from timers at once
    if (cancelled.exchange(true))
        return;

    handle_error(in_error);

    close_external();
}

void kis_external_interface::trigger_error_if_io(const std::shared_ptr<kis_external_io>& in_io,
        const std::string& in_error) {
    fail_connection(in_io, in_error);
}

void kis_external_interface::trigger_close_error(const std::string& in_transport) {
    if (auto io = conn_scope_io()) {
        fail_connection(io, close_reason(in_transport));
        return;
    }

    if (cancelled.exchange(true))
        return;

    handle_error(close_reason(in_transport));

    close_external();
}

void kis_external_interface::trigger_close_error_if_io(const std::shared_ptr<kis_external_io>& in_io,
        const std::string& in_transport) {
    fail_connection(in_io, close_reason(in_transport));
}

void kis_external_interface::fail_connection(const std::shared_ptr<kis_external_io>& in_io,
        const std::string& in_reason) {
    {
        kis_lock_guard<kis_mutex> lk(ext_mutex, "kei fail_connection");

        if (in_io == nullptr || get_io() != in_io || cancelled.exchange(true))
            return;
    }

    handle_error(in_reason);

    close_external_if_io(in_io);
}

void kis_external_interface::close_external_if_io(const std::shared_ptr<kis_external_io>& in_io) {
    if (in_io == nullptr)
        return;

    if (in_io->strand().running_in_this_thread()) {
        close_external_io(&in_io);
        return;
    }

    // Weak: an interface gone by then closed everything in its destructor
    boost::asio::post(in_io->strand(),
            [weak = weak_from_this(), in_io]() {
                if (auto self = weak.lock())
                    self->close_external_io(&in_io);
            });
}

std::string kis_external_interface::frame_error_reason(kis_external_frame_error in_error) {
    if (in_error == kis_external_frame_error::bad_signature)
        return "invalid signature on frame";

    return "external packet too large for buffer";
}

void kis_external_interface::handle_frame_error(kis_external_frame_error in_error, size_t in_data_sz) {
    if (in_error == kis_external_frame_error::bad_signature) {
        _MSG_ERROR("Kismet external interface got command frame with invalid "
                "signature; either lost position in the external stream or "
                "an unknown protocol was used");
    } else {
        _MSG_ERROR("Kismet external interface got command frame which is "
                "too large to be processed ({}); either the frame is malformed "
                "or the connection is from a very old legacy Kismet version using "
                "a different protocol; make sure that you have updated to a "
                "current Kismet version on all systems.", in_data_sz);
    }

    trigger_error(frame_error_reason(in_error));
}

void kis_external_interface::handle_peer_error(kis_external_peer_error in_error, std::string_view in_line,
        const std::string& in_reason) {
    _MSG_ERROR("{}", in_line);
    trigger_error(in_reason);
}

bool kis_external_interface::shutdown_reason_v3(std::string_view in_content,
        std::optional<std::string>& out_reason) {
    mpack_tree_raii tree;

    out_reason.reset();

    mpack_tree_init_data(&tree, in_content.data(), in_content.length());

    if (!mpack_tree_try_parse(&tree))
        return false;

    auto reason_n = mpack_node_map_uint(mpack_tree_root(&tree), KIS_EXTERNAL_V3_SHUTDOWN_FIELD_REASON);
    auto reason_s = mpack_node_str(reason_n);
    auto reason_sz = mpack_node_data_len(reason_n);

    // As the base handler: a missing or mistyped reason is no reason
    if (mpack_tree_error(&tree) == mpack_ok && reason_s != nullptr)
        out_reason = std::string(reason_s, reason_sz);

    return true;
}

#ifdef HAVE_PROTOBUF_CPP
bool kis_external_interface::shutdown_reason_v2(std::string_view in_content,
        std::optional<std::string>& out_reason) {
    KismetExternal::ExternalShutdown s;

    out_reason.reset();

    if (!s.ParseFromArray(in_content.data(), in_content.length()))
        return false;

    out_reason = s.reason();
    return true;
}
#endif

void kis_log_limited_inject(std::string_view who, const censor::marked_string& msg,
        uint64_t suppressed, int flags) {
    const auto note = kis_log_suppressed_note(suppressed);

    if (who.empty())
        Globalreg::globalreg->messagebus->inject_message(censor::format("{}{}", msg, note), flags);
    else
        Globalreg::globalreg->messagebus->inject_message(censor::format("{} {}{}", who, msg, note), flags);
}


bool kis_external_interface::check_ipc(const std::string& in_binary) {
    struct stat fstat;

    std::vector<std::string> bin_paths =
        Globalreg::globalreg->kismet_config->fetch_opt_vec("kismet.helpers.path");

    if (bin_paths.size() == 0) {
        bin_paths.push_back("%B");
    }

    for (auto rp : bin_paths) {
        std::string fp = fmt::format("{}/{}",
                Globalreg::globalreg->kismet_config->expand_log_path(rp, "", "", 0, 1),
                in_binary);

        if (stat(fp.c_str(), &fstat) != -1) {
            if (S_ISDIR(fstat.st_mode))
                continue;

            if ((S_IXUSR & fstat.st_mode))
                return true;
        }
    }

    return false;
}

// std::atomic<int> ipc_strand_g(0);

bool kis_external_interface::run_ipc() {
    // Close using the strand & wait for it to complete, then fork and launch.

    kis_ipc_child_id child;

    cancelled = true;

    struct stat fstat;

    if (external_binary == "") {
        _MSG("Kismet external interface did not have an IPC binary to launch", MSGFLAG_ERROR);
        return false;
    }

    // Get allowed paths for binaries
    auto bin_paths =
        Globalreg::globalreg->kismet_config->fetch_opt_vec("kismet.helpers.path");

    if (bin_paths.size() == 0) {
        _MSG("No kismet.helpers.path found in kismet.conf, make sure your config "
             "files are up to date; using the default binary path where Kismet "
             "is installed.", MSGFLAG_ERROR);
        bin_paths.push_back("%B");
    }

    std::string helper_path;

    for (auto rp : bin_paths) {
        std::string fp = fmt::format("{}/{}",
                Globalreg::globalreg->kismet_config->expand_log_path(rp, "", "", 0, 1),
                external_binary);

        if (stat(fp.c_str(), &fstat) != -1) {
            if (S_ISDIR(fstat.st_mode))
                continue;

            if ((S_IXUSR & fstat.st_mode)) {
                helper_path = fp;
                break;
            }
        }
    }

    if (helper_path.length() == 0) {
        _MSG_ERROR("Kismet external interface can not find IPC binary for launch: {}",
                   external_binary);
        return false;
    }

    // See if we can execute the IPC tool
    if (!(fstat.st_mode & S_IXOTH)) {
        if (getuid() != fstat.st_uid && getuid() != 0) {
            bool group_ok = false;
            gid_t *groups;
            int ngroups;

            if (getgid() != fstat.st_gid) {
                ngroups = getgroups(0, NULL);

                if (ngroups > 0) {
                    groups = new gid_t[ngroups];
                    ngroups = getgroups(ngroups, groups);

                    for (int g = 0; g < ngroups; g++) {
                        if (groups[g] == fstat.st_gid) {
                            group_ok = true;
                            break;
                        }
                    }

                    delete[] groups;
                }

                if (!group_ok) {
                    _MSG_ERROR("IPC cannot run binary '{}', Kismet was installed "
                               "setgid and you are not in that group. If you recently added your "
                               "user to the kismet group, you will need to log out and back in to "
                               "activate it.  You can check your groups with the 'groups' command.",
                               helper_path);
                    return false;
                }
            }
        }
    }

    // 'in' to the spawned process, write to the server process,
    // [1] belongs to us, [0] to them
    int inpipepair[2];
    // 'out' from the spawned process, read to the server process,
    // [0] belongs to us, [1] to them
    int outpipepair[2];

    if (pipe(inpipepair) < 0) {
        _MSG_ERROR("IPC could not create pipe: {}", kis_strerror_r(errno));
        return false;
    }

    if (pipe(outpipepair) < 0) {
        _MSG_ERROR("IPC could not create pipe: {}", kis_strerror_r(errno));
        ::close(inpipepair[0]);
        ::close(inpipepair[1]);
        return false;
    }

    // We don't need to do signal masking because we run a dedicated signal handling thread

    // argv[0], "--in-fd" "--out-fd" ... NULL; built before the fork, since the child of a
    // threaded process can only make async-signal-safe calls
    std::vector<std::string> args;
    args.reserve(external_binary_args.size() + 3);
    args.push_back(helper_path);
    args.push_back(fmt::format("--in-fd={}", inpipepair[0]));
    args.push_back(fmt::format("--out-fd={}", outpipepair[1]));
    args.insert(args.end(), external_binary_args.begin(), external_binary_args.end());

    std::vector<char *> cmdarg;
    cmdarg.reserve(args.size() + 1);
    for (auto& a : args)
        cmdarg.push_back(&a[0]);
    cmdarg.push_back(nullptr);

    // Forked under the tracker's lock, so the child is tracked before the reaper can see it exit
    int fork_errno = 0;
    child = ipctracker->spawn([&]() -> pid_t {
        const pid_t pid = fork();

        if (pid < 0)
            fork_errno = errno;

        if (pid != 0)
            return pid;

        // We're the child process

        // Unblock all signals in the child so nothing carries over from the parent fork
        sigset_t unblock_mask;
        sigfillset(&unblock_mask);
        pthread_sigmask(SIG_UNBLOCK, &unblock_mask, nullptr);

        // The helper gets only its stdio and its own pipe ends; anything else inherited, like
        // the listen sockets or the pipes of other helpers, would outlive the server in it and
        // in anything it runs
        const int keep_fds[] = { inpipepair[0], outpipepair[1] };
        if (!close_fds_except(keep_fds, std::size(keep_fds)))
            _exit(255);

        execvp(cmdarg[0], cmdarg.data());

        _exit(255);
    }, external_binary);

    if (child.pid < 0) {
        _MSG_ERROR("IPC could not fork(): {}", kis_strerror_r(fork_errno));
        ::close(inpipepair[0]);
        ::close(inpipepair[1]);
        ::close(outpipepair[0]);
        ::close(outpipepair[1]);

        return false;
    }

    // Parent process

    // Not tracked (spawn logged why), so nothing could close or signal it later; its closed
    // pipes are its signal to exit
    if (child.gen == 0) {
        ::close(inpipepair[0]);
        ::close(inpipepair[1]);
        ::close(outpipepair[0]);
        ::close(outpipepair[1]);

        return false;
    }

    // Until its io has the child, a failed launch must not leave it running or tracked
    struct unclaimed_child {
        std::shared_ptr<ipc_tracker_v2> tracker;
        kis_ipc_child_id id;
        bool claimed{false};

        ~unclaimed_child() {
            if (claimed)
                return;
            tracker->detach(id);
            tracker->signal_live(id, SIGKILL);
        }
    } unclaimed{ipctracker, child};

    // close the remote side of the pipes from the parent, they're open in the child
    ::close(inpipepair[0]);
    ::close(outpipepair[1]);

    boost::asio::posix::stream_descriptor ipc_out(Globalreg::globalreg->io);
    boost::asio::posix::stream_descriptor ipc_in(Globalreg::globalreg->io);
    boost::system::error_code assign_ec;

    ipc_out.assign(inpipepair[1], assign_ec);
    if (assign_ec) {
        ::close(inpipepair[1]);
        ::close(outpipepair[0]);
    } else {
        ipc_in.assign(outpipepair[0], assign_ec);
        if (assign_ec)
            ::close(outpipepair[0]);
    }

    if (assign_ec) {
        _MSG_ERROR("IPC could not use the helper's pipes: {}", assign_ec.message());
        return false;
    }

    cancelled = false;

    // The record handlers belong to this connection, not the interface: a helper reaped after
    // the interface moved on to another connection must not fail that one
    ipc = kis_ipc_record(child, nullptr, nullptr);

    auto io = std::make_shared<kis_external_ipc>(shared_from_this(), ipc, ipc_in, ipc_out);
    std::weak_ptr<kis_external_ipc> weak_io = io;

    swap_io(io);

    auto exited = ipctracker->set_handlers(child,
            [weak_io, weak_self = weak_from_this()](const std::string&) {
                auto helper_io = weak_io.lock();
                auto self = weak_self.lock();
                if (helper_io != nullptr && self != nullptr)
                    self->close_external_if_io(helper_io);
            },
            [weak_io](const std::string& text) {
                if (auto helper_io = weak_io.lock())
                    helper_io->notify_exit(text);
            });
    unclaimed.claimed = true;

    io->start_read();

    // Exited before its handlers were set
    if (exited.has_value())
        io->notify_exit(*exited);

    return true;
}

int kis_external_interface::handle_packet(std::shared_ptr<boost::asio::streambuf> buffer) {
    return handle_packet(std::move(buffer), 0);
}

int kis_external_interface::handle_packet(std::shared_ptr<boost::asio::streambuf> buffer, size_t offset) {
    const kismet_external_frame_t *frame = nullptr;
    const kismet_external_frame_v2_t *frame_v2 = nullptr;
    const kismet_external_frame_v3_t *frame_v3 = nullptr;
    size_t frame_sz, data_sz;

    // See if we have enough to get a frame header
    const size_t buffamt = offset <= buffer->size() ? buffer->size() - offset : 0;

    // Only a websocket message can be short; the stream reader waits for a whole frame
    if (buffamt < sizeof(kismet_external_frame_t)) {
        handle_peer_error(kis_external_peer_error::short_frame,
                "Kismet external interface got command frame with invalid size", "short command frame");
        return result_handle_packet_error;
    }

    const auto bytes = static_cast<const uint8_t *>(buffer->data().data()) + offset;
    frame = reinterpret_cast<const kismet_external_frame_t *>(bytes);
    frame_v2 = reinterpret_cast<const kismet_external_frame_v2_t *>(bytes);
    frame_v3 = reinterpret_cast<const kismet_external_frame_v3_t *>(bytes);

    // Check the frame signature; the stream reader checked it already, websocket messages not
    if (kis_ntoh32(frame->signature) != KIS_EXTERNAL_PROTO_SIG) {
        handle_frame_error(kis_external_frame_error::bad_signature, 0);
        return result_handle_packet_error;
    }

    // Detect and process the v2 frames
    if (kis_ntoh16(frame_v2->v2_sentinel) == KIS_EXTERNAL_V2_SIG &&
            kis_ntoh16(frame_v2->frame_version) == 0x02) {

        // Protobuf v2 is being phased out, and is now optional; if the
        // server has v2 support, we can still process it (for now)

#ifdef HAVE_PROTOBUF_CPP
        data_sz = kis_ntoh32(frame_v2->data_sz);

        // Bound data_sz before adding the header so frame_sz can't wrap on 32-bit
        if (data_sz >= MAX_EXTERNAL_FRAME_LEN - sizeof(kismet_external_frame_v2)) {
            handle_peer_error(kis_external_peer_error::oversized_command, oversized_command_line,
                    "command frame too large for buffer");
            return result_handle_packet_error;
        }

        frame_sz = data_sz + sizeof(kismet_external_frame_v2);

        // If we don't have the whole buffer available, bail on this read
        if (frame_sz > buffamt) {
            return result_handle_packet_needbuf;
        }

        uint32_t seqno = kis_ntoh32(frame_v2->seqno);

        std::string_view command(frame_v2->command, 32);

        auto trim_pos = command.find('\0');
        if (trim_pos != command.npos)
            command.remove_suffix(command.size() - trim_pos);

        std::string_view content((const char *) frame_v2->data, data_sz);

        // if we've gotten this far, switch us to v2
        protocol_version = 2;

        // Any whole frame shows the helper is alive; a busy source's pongs can
        // sit behind the data it queued first
        last_pong = (time_t) Globalreg::globalreg->last_tv_sec;

        // Dispatch the received command & see if we need to purge the buffer ourselves
        try {
            dispatch_rx_packet(command, seqno, content);
        } catch (const std::exception& e) {
            handle_peer_error(kis_external_peer_error::failed_command,
                    fmt::format("Kismet external interface could not handle a {} packet: {}",
                        munge_to_printable(command.data(), command.size()), e.what()), "invalid packet");
            return result_handle_packet_error;
        }

#else
        handle_peer_error(kis_external_peer_error::unknown_protocol, unknown_protocol_line,
                "Unsupported Kismet protocol");
        return result_handle_packet_error;
#endif
    } else if (kis_ntoh16(frame_v3->v3_sentinel) == KIS_EXTERNAL_V3_SIG &&
            kis_ntoh16(frame_v3->v3_version) == 0x03) {

        // The V3 kismet protocol uses msgpack and will be the new target

        data_sz = kis_ntoh32(frame_v3->length);

        // Bound data_sz before adding the header so frame_sz can't wrap on 32-bit
        if (data_sz >= MAX_EXTERNAL_FRAME_LEN - sizeof(kismet_external_frame_v3)) {
            handle_peer_error(kis_external_peer_error::oversized_command, oversized_command_line,
                    "command frame too large for buffer");
            return result_handle_packet_error;
        }

        frame_sz = data_sz + sizeof(kismet_external_frame_v3);

        // If we don't have the whole buffer available, bail on this read
        if (frame_sz > buffamt) {
            return result_handle_packet_needbuf;
        }

        uint32_t seqno = kis_ntoh32(frame_v3->seqno);
        uint16_t command = kis_ntoh16(frame_v3->pkt_type);
        uint16_t code = kis_ntoh16(frame_v3->code);

        std::string_view content((const char *) frame_v3->data, data_sz);

        // If we've gotten this far it's a valid newer protocol, switch to v2 mode
        protocol_version = 3;

        last_pong = (time_t) Globalreg::globalreg->last_tv_sec;

        // Dispatch the received command
        try {
            dispatch_rx_packet_v3(std::move(buffer), command, code, seqno, content);
        } catch (const std::exception& e) {
            handle_peer_error(kis_external_peer_error::failed_command,
                    fmt::format("Kismet external interface could not handle a type {} packet: {}",
                        command, e.what()), "invalid packet");
            return result_handle_packet_error;
        }

        return result_handle_packet_ok;
    } else {
        // Unknown type of packet (or legacy v0 protocol which we're phasing out)
        handle_peer_error(kis_external_peer_error::unknown_protocol, unknown_protocol_line,
                "Unsupported Kismet protocol");
        return result_handle_packet_error;
    }

    return result_handle_packet_ok;

}


void kis_external_interface::start_write(const char *data, size_t len) {
    if (cancelled)
        return;

    auto io = get_io();

    if (io == nullptr) {
        throw(std::runtime_error("kis_external tried to write with no io handler"));
    }

    if (io->stopped())
        return;

    io->write(data, len);
}

std::string kis_external_interface::external_peer_name() {
    auto io = get_io();
    const auto addr = io != nullptr ? io->remote_addresss() : std::string("closed connection");

    if (external_binary.empty())
        return addr;

    return fmt::format("{} ({})", external_binary, addr);
}

bool kis_external_interface::server_api_permitted(std::string_view command) {
    // Plugins are launched over local IPC; never accept these from a network peer
    auto io = get_io();
    if (accepts_server_api() && io != nullptr && !io->is_remote())
        return true;

    kis_log_limited(server_api_refusal_log, MSGFLAG_ERROR, {}, "Refused {} from {}: only external "
            "plugins Kismet launches itself may use web routes, web logins or the eventbus.",
            command, munge_to_printable(external_peer_name()));

    return false;
}

void kis_external_interface::log_refusal(kis_log_limiter& limiter, const std::string& problem) {
    kis_log_limited(limiter, MSGFLAG_ERROR, {}, "Refused {} from {}", problem,
            munge_to_printable(external_peer_name()));
}

std::string kis_external_interface::register_proxy_route(const std::string& uri, const std::string& method,
        std::shared_ptr<kis_net_web_endpoint> handler) {
    std::string problem;

    if (http_route_handlers.size() >= kis_external_max_routes) {
        problem = fmt::format("more than {} routes", kis_external_max_routes);
    } else {
        const auto httpd = Globalreg::fetch_mandatory_global_as<kis_net_beast_httpd>();
        problem = httpd->register_external_route(uri, method, http_route_owner, handler);
    }

    if (!problem.empty())
        return fmt::format("web route '{}' ({})",
                munge_to_printable(uri.substr(0, kis_external_max_route_len)), problem);

    http_route_handlers.push_back(handler);
    return {};
}

std::string kis_external_interface::append_proxy_header(kis_external_http_session& session,
        const std::string& name, const std::string& value) {
    auto problem = external_header_problem(name, value);

    if (problem.empty() && session.header_count >= kis_external_max_headers)
        problem = fmt::format("more than {} headers", kis_external_max_headers);

    if (!problem.empty())
        return fmt::format("HTTP response header '{}' ({})",
                munge_to_printable(name.substr(0, kis_external_max_header_name_len)), problem);

    session.connection->append_header(name, value);
    session.header_count++;
    return {};
}

bool kis_external_interface::eventbus_subscription_ok(const std::string& event) {
    return eventbus_callback_map.find(event) != eventbus_callback_map.end() ||
        eventbus_callback_map.size() < kis_external_max_event_subs;
}

std::string kis_external_interface::eventbus_refusal(size_t refused, size_t requested) {
    if (refused == 0)
        return {};

    return fmt::format("{} of {} eventbus subscriptions (more than {} events)",
            refused, requested, kis_external_max_event_subs);
}

bool kis_external_interface::dispatch_rx_packet_v3(std::shared_ptr<boost::asio::streambuf> buffer, uint16_t command,
        uint16_t code, uint32_t seqno, const std::string_view& content) {
    // V3 dispatcher based on packet type numbers, carrying msgpacked payloads.

    // Implementations should directly call this for automatic dispatch before implementing
    // their own dispatch if this returns false.

    // Refused server API commands are consumed and dropped, as unknown commands are
    const auto server_api_cmd = kis_external_v3_server_api_cmd(command);
    if (!server_api_cmd.empty() && !server_api_permitted(server_api_cmd))
        return true;

    switch (command) {
        case KIS_EXTERNAL_V3_CMD_MESSAGE:
            handle_packet_message_v3(seqno, code, content);
            return true;
        case KIS_EXTERNAL_V3_CMD_PING:
            handle_packet_ping_v3(seqno, code, content);
            return true;
        case KIS_EXTERNAL_V3_CMD_PONG:
            handle_packet_pong_v3(seqno, code, content);
            return true;
        case KIS_EXTERNAL_V3_CMD_SHUTDOWN:
            handle_packet_shutdown_v3(seqno, code, content);
            return true;
        case KIS_EXTERNAL_V3_CMD_ERROR:
            handle_packet_error_v3(seqno, code, content);
            return true;
        case KIS_EXTERNAL_V3_WEB_REGISTERURI:
            handle_packet_http_register_v3(seqno, code, content);
            return true;
        case KIS_EXTERNAL_V3_WEB_RESPONSE:
            handle_packet_http_response_v3(seqno, code, content);
            return true;
        case KIS_EXTERNAL_V3_WEB_AUTHREQ:
            handle_packet_http_auth_request_v3(seqno, code, content);
            return true;
        case KIS_EXTERNAL_V3_EVT_REGISTER:
            handle_packet_eventbus_register_v3(seqno, code, content);
            return true;
        case KIS_EXTERNAL_V3_EVT_PUBLISH:
            handle_packet_eventbus_publish_v3(seqno, code, content);
            return true;
    }

    return false;
}

void kis_external_interface::handle_msg_proxy(const std::string& msg, const int msgtype) {
    _MSG(msg, msgtype);
}

static_assert(kis_external_interface::clamp_capture_msgtype(MSGFLAG_DEBUG) == MSGFLAG_DEBUG);
static_assert(kis_external_interface::clamp_capture_msgtype(MSGFLAG_INFO) == MSGFLAG_INFO);
static_assert(kis_external_interface::clamp_capture_msgtype(MSGFLAG_ERROR) == MSGFLAG_ERROR);
static_assert(kis_external_interface::clamp_capture_msgtype(MSGFLAG_ALERT) == MSGFLAG_ERROR);
static_assert(kis_external_interface::clamp_capture_msgtype(MSGFLAG_FATAL) == MSGFLAG_ERROR);
static_assert(kis_external_interface::clamp_capture_msgtype(MSGFLAG_INFO | MSGFLAG_LOCAL) == MSGFLAG_INFO);
static_assert(kis_external_interface::clamp_capture_msgtype(MSGFLAG_DEBUG | MSGFLAG_FATAL) == MSGFLAG_ERROR);
static_assert(kis_external_interface::clamp_capture_msgtype(MSGFLAG_PRINT) == MSGFLAG_NONE);
static_assert(kis_external_interface::clamp_capture_msgtype(0xFFFF) == MSGFLAG_ERROR);

void kis_external_interface::handle_packet_message_v3(uint32_t in_seqno,
        uint16_t code, const std::string_view& in_content) {

    mpack_tree_raii tree;
    mpack_node_t root;

    unsigned int msgtype;

    mpack_tree_init_data(&tree, in_content.data(), in_content.length());

    if (!mpack_tree_try_parse(&tree)) {
        handle_peer_error(kis_external_peer_error::bad_message,
                "Kismet external interface got unparseable v3 MESSAGE", "invalid v3 MESSAGE");
        return;
    }

    root = mpack_tree_root(&tree);

    msgtype = mpack_node_u16(mpack_node_map_uint(root, KIS_EXTERNAL_V3_MESSAGE_FIELD_TYPE));

    auto message_n = mpack_node_map_uint(root, KIS_EXTERNAL_V3_MESSAGE_FIELD_STRING);
    auto message_s = mpack_node_str(message_n);
    auto message_sz = mpack_node_data_len(message_n);

    if (mpack_tree_error(&tree) != mpack_ok) {
        handle_peer_error(kis_external_peer_error::bad_message,
                "Kismet external interface got malformed v3 MESSAGE", "invalid v3 MESSAGE");

        return;
    }

    auto message_str = clean_capture_text(message_s, message_sz);
    if (message_sz == 0) {
        message_str = "[no message provided by datasource]";
    }

    handle_msg_proxy(message_str, clamp_capture_msgtype(msgtype));
}

void kis_external_interface::handle_packet_error_v3(uint32_t in_seqno,
        uint16_t code, const std::string_view& in_content) {
    const auto text = kis_external_error_text_v3(in_content);

    if (!text) {
        handle_peer_error(kis_external_peer_error::bad_message,
                "Kismet external interface got malformed v3 ERROR", "invalid v3 ERROR");
        return;
    }

    handle_helper_error(*text);
}

void kis_external_interface::handle_helper_error(const std::string& in_text) {
    handle_msg_proxy(in_text.empty() ? std::string(kis_helper_error_slot::no_text) : in_text, MSGFLAG_ERROR);
}

void kis_external_interface::handle_packet_ping_v3(uint32_t in_seqno,
        uint16_t code, const std::string_view& in_content) {
    send_pong(in_seqno);
}

void kis_external_interface::handle_packet_pong_v3(uint32_t in_seqno,
        uint16_t code, const std::string_view& in_content) {
    kis_lock_guard<kis_mutex> lk(ext_mutex, "kei handle_packet_pong_v3");
    last_pong = time(0);

    if (!v2_probe_ack) {
        v2_probe_ack = true;
        handle_v2_pong_event();
    }
}

void kis_external_interface::handle_packet_shutdown_v3(uint32_t in_seqno,
        uint16_t code, const std::string_view& in_content) {
    kis_lock_guard<kis_mutex> lk(ext_mutex, "kei handle_packet_shutdown_v3");

    mpack_tree_raii tree;
    mpack_node_t root;

    mpack_tree_init_data(&tree, in_content.data(), in_content.length());

    if (!mpack_tree_try_parse(&tree)) {
        _MSG_ERROR("Kismet external interface got unparseable v3 SHUTDOWN");
        trigger_error("invalid v3 SHUTDOWN");
        return;
    }

    root = mpack_tree_root(&tree);

    auto reason_n = mpack_node_map_uint(root, KIS_EXTERNAL_V3_SHUTDOWN_FIELD_REASON);
    auto reason_s = mpack_node_str(reason_n);
    auto reason_sz = mpack_node_data_len(reason_n);

    if (mpack_tree_error(&tree) != mpack_ok) {
        _MSG_INFO("Kismet external interface shutting down: no reason");
        trigger_error("remote connection triggered shutdown: no reason");
    } else {
        auto reason = clean_capture_text(reason_s, reason_sz);
        _MSG_INFO("Kismet external interface shutting down: {}", reason);
        trigger_error(fmt::format("remote connection triggered shutdown: {}", reason));
    }
}

// Send events from the eventbus to any subscribed consumers on the external protocol
void kis_external_interface::proxy_event(std::shared_ptr<eventbus_event> evt) {
    std::stringstream ss;
    json_adapter::pack(ss, evt);

#ifdef HAVE_PROTOBUF_CPP
    if (protocol_version < 3) {
        KismetEventBus::EventbusEvent ebe;
        ebe.set_event_json(ss.str());

        // Logging here for a v2 peer subscribed to MESSAGE events fed itself
        if (protocol_version == 2)
            send_packet_v2("EVENT", 0, ebe);

        return;
    }
#endif

    if (protocol_version == 3) {
        mpack_growable_buf buf;
        mpack_writer_t writer;

        const auto json_str = ss.str();

        mpack_writer_init_growable(&writer, &buf.data, &buf.size);

        mpack_build_map(&writer);
        mpack_write_uint(&writer, KIS_EXTERNAL_V3_EVT_EVENT_FIELD_EVENT);
        mpack_write_cstr(&writer, json_str.c_str());
        mpack_complete_map(&writer);

        if (mpack_writer_destroy(&writer) != mpack_ok) {
            _MSG_ERROR("Kismet external interface failed serializing v3 event");
            trigger_error("failed to serialize v3 EVENT");
            return;
        }

        send_packet_v3(KIS_EXTERNAL_V3_EVT_EVENT, 0, 1, buf.data, buf.size);
    }

    return;
}

void kis_external_interface::handle_packet_eventbus_register_v3(uint32_t in_seqno,
        uint16_t code, const std::string_view& in_content) {
    kis_unique_lock<kis_mutex> lk(ext_mutex, "kei handle_packet_eventbus_register_v3");

    mpack_tree_raii tree;
    mpack_node_t root;

    mpack_tree_init_data(&tree, in_content.data(), in_content.length());

    if (!mpack_tree_try_parse(&tree)) {
        _MSG_ERROR("Kismet external interface got unparseable v3 EVENTREGISTER");
        trigger_error("invalid v3 EVENTREGISTER");
        return;
    }

    root = mpack_tree_root(&tree);

    mpack_node_t evtlist = mpack_node_map_uint(root, KIS_EXTERNAL_V3_EVT_EVENTREGISTER_FIELD_EVENT);
    if (mpack_tree_error(&tree) != mpack_ok) {
        _MSG_ERROR("Kismet external interface got unparseable v3 EVENTREGISTER event list");
        trigger_error("invalid v3 EVENTREGISTER");
        return;
    }

    auto events_sz = mpack_node_array_length(evtlist);
    size_t n_refused = 0;

    for (size_t szi = 0; szi < events_sz; szi++) {
        auto evt_n = mpack_node_array_at(evtlist, szi);
        auto evt_s = mpack_node_str(evt_n);
        auto evt_sz = mpack_node_data_len(evt_n);

        if (mpack_tree_error(&tree) != mpack_ok) {
            _MSG_ERROR("Kismet external interface got unparseable v3 EVENTREGISTER event list");
            trigger_error("invalid v3 EVENTREGISTER");
            return;
        }

        auto evt = std::string(evt_s, evt_sz);

        if (!eventbus_subscription_ok(evt)) {
            n_refused++;
            continue;
        }

        auto k = eventbus_callback_map.find(evt);

        if (k != eventbus_callback_map.end())
            eventbus->remove_listener(k->second);

        unsigned long eid =
            eventbus->register_listener(evt,
                    [weak = weak_from_this()](std::shared_ptr<eventbus_event> e) {
                    // A dispatch already in flight can outlive remove_listener
                    auto self = weak.lock();
                    if (self != nullptr && !self->cancelled)
                        self->proxy_event(e);
                    });

        eventbus_callback_map[evt] = eid;
    }

    const auto problem = eventbus_refusal(n_refused, events_sz);
    lk.unlock();

    if (!problem.empty())
        log_refusal(event_refusal_log, problem);
}

void kis_external_interface::handle_packet_eventbus_publish_v3(uint32_t in_seqno,
        uint16_t code, const std::string_view& in_content) {
    kis_lock_guard<kis_mutex> lk(ext_mutex, "kei handle_packet_eventbus_publish_v3");

    mpack_tree_raii tree;
    mpack_node_t root;

    mpack_tree_init_data(&tree, in_content.data(), in_content.length());

    if (!mpack_tree_try_parse(&tree)) {
        _MSG_ERROR("Kismet external interface got unparseable v3 EVENTPUBLISH");
        trigger_error("invalid v3 EVENTPUBLISH");
        return;
    }

    root = mpack_tree_root(&tree);

    auto evt_type_n = mpack_node_map_uint(root, KIS_EXTERNAL_V3_EVT_EVENTPUBLISH_FIELD_TYPE);
    auto evt_type_s = mpack_node_str(evt_type_n);
    auto evt_type_sz = mpack_node_data_len(evt_type_n);

    // Content is optional; without it the event carries an empty string
    auto evt_event_n = mpack_node_map_uint_optional(root, KIS_EXTERNAL_V3_EVT_EVENTPUBLISH_FIELD_EVENT);
    std::string evt_event;

    if (!mpack_node_is_missing(evt_event_n)) {
        auto evt_event_s = mpack_node_str(evt_event_n);
        auto evt_event_sz = mpack_node_data_len(evt_event_n);

        if (mpack_tree_error(&tree) == mpack_ok)
            evt_event = std::string(evt_event_s, evt_event_sz);
    }

    if (mpack_tree_error(&tree) != mpack_ok) {
        _MSG_ERROR("Kismet external interface got unparseable v3 EVENTPUBLISH");
        trigger_error("invalid v3 EVENTPUBLISH");

        return;
    }

    auto evt_type = std::string(evt_type_s, evt_type_sz);

    auto evt = eventbus->get_eventbus_event(evt_type);
    evt->get_event_content()->insert("kismet.eventbus.event_json",
            std::make_shared<tracker_element_string>(evt_event));
    eventbus->publish(evt);
}

void kis_external_interface::handle_packet_http_register_v3(uint32_t in_seqno,
        uint16_t code, const std::string_view& in_content) {
    kis_unique_lock<kis_mutex> lk(ext_mutex, "kei handle_packet_http_register_v3");

    mpack_tree_raii tree;
    mpack_node_t root;

    mpack_tree_init_data(&tree, in_content.data(), in_content.length());

    if (!mpack_tree_try_parse(&tree)) {
        _MSG_ERROR("Kismet external interface got unparseable v3 HTTPREGISTER");
        trigger_error("invalid v3 HTTPREGISTER");
        return;
    }

    root = mpack_tree_root(&tree);

    auto method_n = mpack_node_map_uint(root, KIS_EXTERNAL_V3_WEB_REGISTERURI_FIELD_METHOD);
    auto method_s = mpack_node_str(method_n);
    auto method_sz = mpack_node_data_len(method_n);

    auto uri_n = mpack_node_map_uint(root, KIS_EXTERNAL_V3_WEB_REGISTERURI_FIELD_URI);
    auto uri_s = mpack_node_str(uri_n);
    auto uri_sz = mpack_node_data_len(uri_n);

    if (mpack_tree_error(&tree) != mpack_ok) {
        _MSG_ERROR("Kismet external interface got unparseable v3 HTTPREGISTER");
        trigger_error("invalid v3 HTTPREGISTER");

        return;
    }

    auto uri = std::string(uri_s, uri_sz);
    auto method = std::string(method_s, method_sz);

    auto handler = std::make_shared<kis_net_web_function_endpoint>(
                [this, weak = weak_from_this()](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                // Hold the interface for the whole request; a closed one has dropped its routes
                auto self = weak.lock();
                if (self == nullptr) {
                    con->set_status(503);
                    return;
                }

                kis_unique_lock<kis_mutex> l(ext_mutex, std::defer_lock,
                        fmt::format("proxied req {}", con->uri()));
                l.lock();

                auto session = std::make_shared<kis_external_http_session>();
                session->connection = con;
                session->locker.reset(new conditional_locker<int>());
                session->locker->lock();

                auto sess_id = http_session_id++;
                http_proxy_session_map[sess_id] = session;

                auto var_remap = std::map<std::string, std::string>();
                for (const auto& v : con->http_variables())
                var_remap[v.first] = v.second;

                send_http_request_v3(sess_id, static_cast<std::string>(con->uri()),
                        fmt::format("{}", con->verb()), var_remap);

                con->set_closure_cb([session]() { session->locker->unlock(-1); });

                // Unlock the external mutex prior to blocking
                l.unlock();

                // Block until we get a response
                session->locker->block_until();

                // Reacquire the lock on the external interface
                l.lock();

                auto mi = http_proxy_session_map.find(sess_id);
                if (mi != http_proxy_session_map.end())
                    http_proxy_session_map.erase(mi);
                });

    const auto problem = register_proxy_route(uri, method, handler);
    lk.unlock();

    if (!problem.empty())
        log_refusal(route_refusal_log, problem);
}

void kis_external_interface::handle_packet_http_response_v3(uint32_t in_seqno,
        uint16_t code, const std::string_view& in_content) {
    kis_unique_lock<kis_mutex> lk(ext_mutex, "kei handle_packet_http_response_v3");

    // A refused header is dropped and the response goes on; logged once the lock is released
    std::string header_problem;

    mpack_tree_raii tree;
    mpack_node_t root;

    mpack_tree_init_data(&tree, in_content.data(), in_content.length());

    if (!mpack_tree_try_parse(&tree)) {
        _MSG_ERROR("Kismet external interface got unparseable v3 HTTPRESPONSE");
        trigger_error("invalid v3 HTTPRESPONSE");
        return;
    }

    root = mpack_tree_root(&tree);

    const auto req_id =
        mpack_node_uint(mpack_node_map_uint(root, KIS_EXTERNAL_V3_WEB_RESPONSE_FIELD_REQID));

    if (mpack_tree_error(&tree) != mpack_ok) {
        _MSG_ERROR("Kismet external interface got unparseable v3 HTTPRESPONSE");
        trigger_error("invalid v3 HTTPRESPONSE");
        return;
    }

    auto si = http_proxy_session_map.find(req_id);

    if (si == http_proxy_session_map.end()) {
        _MSG("Kismet external interface got a HTTPRESPONSE for an unknown session", MSGFLAG_ERROR);
        trigger_error("Invalid HTTPRESPONSE session");
        return;
    }

    auto session = si->second;

    // process any headers before processing data.  the caller can screw us up by returning a
    // continued stream *and* including headers here, but that's their problem.
    if (mpack_node_map_contains_uint(root, KIS_EXTERNAL_V3_WEB_RESPONSE_FIELD_HEADERS)) {
        mpack_node_t hdrmap = mpack_node_map_uint(root, KIS_EXTERNAL_V3_WEB_RESPONSE_FIELD_HEADERS);
        auto hdr_sz = mpack_node_map_count(hdrmap);

        for (size_t szi = 0; szi < hdr_sz; szi++) {
            auto key_n = mpack_node_map_key_at(hdrmap, szi);
            auto key_s = mpack_node_str(key_n);
            auto key_sz = mpack_node_data_len(key_n);

            auto hdr_n = mpack_node_map_value_at(hdrmap, szi);
            auto hdr_s = mpack_node_str(hdr_n);
            auto hdr_sz = mpack_node_data_len(hdr_n);

            if (mpack_tree_error(&tree) != mpack_ok) {
                _MSG_ERROR("Kismet external interface got unparseable v3 HTTPRESPONSE");
                trigger_error("invalid v3 HTTPRESPONSE");

                return;
            }

            auto hdr_key = std::string(key_s, key_sz);
            auto hdr_val = std::string(hdr_s, hdr_sz);

            auto problem = append_proxy_header(*session, hdr_key, hdr_val);
            if (header_problem.empty())
                header_problem = std::move(problem);
        }
    }

    // process any result code
    if (mpack_node_map_contains_uint(root, KIS_EXTERNAL_V3_WEB_RESPONSE_FIELD_RESULTCODE)) {
        auto code =
            mpack_node_u32(mpack_node_map_uint(root, KIS_EXTERNAL_V3_WEB_RESPONSE_FIELD_RESULTCODE));

        if (mpack_tree_error(&tree) != mpack_ok) {
            _MSG_ERROR("Kismet external interface got unparseable v3 HTTPRESPONSE");
            trigger_error("invalid v3 HTTPRESPONSE");
            return;
        }

        session->connection->set_status(code);
    }

    // process any data
    if (mpack_node_map_contains_uint(root, KIS_EXTERNAL_V3_WEB_RESPONSE_FIELD_CONTENT)) {
        auto content_sz =
            mpack_node_bin_size(mpack_node_map_uint(root, KIS_EXTERNAL_V3_WEB_RESPONSE_FIELD_CONTENT));
        auto content =
            mpack_node_bin_data(mpack_node_map_uint(root, KIS_EXTERNAL_V3_WEB_RESPONSE_FIELD_CONTENT));

        if (mpack_tree_error(&tree) != mpack_ok) {
            _MSG_ERROR("Kismet external interface got unparseable v3 HTTPRESPONSE");
            trigger_error("invalid v3 HTTPRESPONSE");
            return;
        }

        session->connection->response_stream().put_data(content, content_sz);
    }

    // process terminating the connection
    if (mpack_node_map_contains_uint(root, KIS_EXTERNAL_V3_WEB_RESPONSE_FIELD_CLOSE)) {
        auto close =
            mpack_node_bool(mpack_node_map_uint(root, KIS_EXTERNAL_V3_WEB_RESPONSE_FIELD_CLOSE));

        if (close) {
            session->connection->response_stream().complete();
            session->locker->unlock();
        }
    }

    lk.unlock();

    if (!header_problem.empty())
        log_refusal(header_refusal_log, header_problem);
}

void kis_external_interface::handle_packet_http_auth_request_v3(uint32_t in_seqno,
        uint16_t code, const std::string_view& in_content) {
    // Only reached by plugins Kismet launched itself (server_api_permitted)
    auto httpd = Globalreg::fetch_mandatory_global_as<kis_net_beast_httpd>();
    auto token = httpd->create_or_find_auth("external plugin", httpd->LOGON_ROLE, 0);

    send_http_auth_v3(token);
}

unsigned int kis_external_interface::send_http_request_v3(uint32_t in_http_sequence,
        const std::string& in_uri, const std::string& in_method,
        std::map<std::string, std::string> in_vardata) {

    mpack_growable_buf buf;
    mpack_writer_t writer;

    mpack_writer_init_growable(&writer, &buf.data, &buf.size);

    mpack_build_map(&writer);

    mpack_write_uint(&writer, KIS_EXTERNAL_V3_WEB_REQUEST_FIELD_REQID);
    mpack_write_u32(&writer, in_http_sequence);

    mpack_write_uint(&writer, KIS_EXTERNAL_V3_WEB_REQUEST_FIELD_URI);
    mpack_write_cstr(&writer, in_uri.c_str());

    mpack_write_uint(&writer, KIS_EXTERNAL_V3_WEB_REQUEST_FIELD_METHOD);
    mpack_write_cstr(&writer, in_method.c_str());

    if (in_vardata.size() > 0) {
        mpack_write_uint(&writer, KIS_EXTERNAL_V3_WEB_REQUEST_FIELD_VARIABLES);
        mpack_build_map(&writer);

        for (const auto& pi : in_vardata) {
            mpack_write_cstr(&writer, pi.first.c_str());
            mpack_write_cstr(&writer, pi.second.c_str());
        }

        mpack_complete_map(&writer);
    }

    mpack_complete_map(&writer);

    if (mpack_writer_destroy(&writer) != mpack_ok) {
        _MSG_ERROR("Kismet external interface failed serializing v3 HTTPREQ");
        trigger_error("failed to serialize v3 HTTPREQ");
        return -1;
    }

    send_packet_v3(KIS_EXTERNAL_V3_WEB_REQUEST, 0, 1, buf.data, buf.size);

    return 1;
}

unsigned int kis_external_interface::send_http_auth_v3(const std::string& in_cookie) {
    mpack_growable_buf buf;
    mpack_writer_t writer;

    mpack_writer_init_growable(&writer, &buf.data, &buf.size);

    mpack_build_map(&writer);

    mpack_write_uint(&writer, KIS_EXTERNAL_V3_WEB_AUTHRESP);
    mpack_write_cstr(&writer, in_cookie.c_str());

    mpack_complete_map(&writer);

    if (mpack_writer_destroy(&writer) != mpack_ok) {
        _MSG_ERROR("Kismet external interface failed serializing v3 HTTPAUTH");
        trigger_error("failed to serialize v3 HTTPAUTH");
        return -1;
    }

    send_packet_v3(KIS_EXTERNAL_V3_WEB_AUTHRESP, 0, 1, buf.data, buf.size);

    return 1;
}

unsigned int kis_external_interface::send_ping() {
#ifdef HAVE_PROTOBUF_CPP
    if (protocol_version == 2) {
        return send_packet_v2("PING", 0, KismetExternal::Ping{});
    }
#endif

    if (protocol_version == 3) {
        return send_packet_v3(KIS_EXTERNAL_V3_CMD_PING, 0, 1, "");
    }

    _MSG_ERROR("unhandled protocol version {}", protocol_version.load());

    return -1;
}

unsigned int kis_external_interface::send_v2_probe_ping() {
    // craft a v2 ping
    const ssize_t frame_sz = sizeof(kismet_external_frame_v2_t);
    std::array<char, frame_sz> frame_buf{};
    auto frame = reinterpret_cast<kismet_external_frame_v2_t *>(frame_buf.data());

    frame->signature = kis_hton32(KIS_EXTERNAL_PROTO_SIG);
    frame->data_sz = 0;
    frame->v2_sentinel = kis_hton16(KIS_EXTERNAL_V2_SIG);
    frame->frame_version = kis_hton16(2);
    strncpy(frame->command, "PING", 31);
    frame->seqno = 0;

    v2_probe_ack = false;

    start_write(frame_buf.data(), frame_sz);

    return 1;
}

unsigned int kis_external_interface::send_pong(uint32_t ping_seqno) {
#ifdef HAVE_PROTOBUF_CPP
    KismetExternal::Pong p;
    p.set_ping_seqno(ping_seqno);

    if (protocol_version == 2) {
        return send_packet_v2("PONG", 0, p);
    }
#endif

    if (protocol_version == 3) {
        return send_packet_v3(KIS_EXTERNAL_V3_CMD_PONG, ping_seqno, 1, "");
    }

    _MSG_ERROR("unhandled protocol version {}", protocol_version.load());

    return -1;
}

unsigned int kis_external_interface::send_shutdown(std::string reason) {
#ifdef HAVE_PROTOBUF_CPP
    KismetExternal::ExternalShutdown s;
    s.set_reason(reason);

    if (protocol_version == 2) {
        return send_packet_v2("SHUTDOWN", 0, s);
    }
#endif

    _MSG_ERROR("unhandled protocol version {}", protocol_version.load());

    return -1;
}



#ifdef HAVE_PROTOBUF_CPP
bool kis_external_interface::dispatch_rx_packet(const std::string_view& command,
        uint32_t seqno, const std::string_view& content) {
    // Simple dispatcher; this should be called by child implementations who
    // add their own commands

    // Refused server API commands are consumed and dropped, as unknown commands are
    if (kis_external_v2_server_api_cmd(command) && !server_api_permitted(command))
        return true;

    if (command.compare("MESSAGE") == 0) {
        handle_packet_message(seqno, content);
        return true;
    } else if (command.compare("PING") == 0) {
        handle_packet_ping(seqno, content);
        return true;
    } else if (command.compare("PONG") == 0) {
        handle_packet_pong(seqno, content);
        return true;
    } else if (command.compare("SHUTDOWN") == 0) {
        handle_packet_shutdown(seqno, content);
        return true;
    } else if (command.compare("HTTPREGISTERURI") == 0) {
        handle_packet_http_register(seqno, content);
        return true;
    } else if (command.compare("HTTPRESPONSE") == 0) {
        handle_packet_http_response(seqno, content);
        return true;
    } else if (command.compare("HTTPAUTHREQ") == 0) {
        handle_packet_http_auth_request(seqno, content);
        return true;
    } else if (command.compare("EVENTBUSREGISTER") == 0) {
        handle_packet_eventbus_register(seqno, content);
        return true;
    } else if (command.compare("EVENTBUSPUBLISH") == 0) {
        handle_packet_eventbus_publish(seqno, content);
        return true;
    }

    return false;

}

void kis_external_interface::handle_packet_message(uint32_t in_seqno,
        const std::string_view& in_content) {
    KismetExternal::MsgbusMessage m;

    if (!m.ParseFromArray(in_content.data(), in_content.size())) {
        handle_peer_error(kis_external_peer_error::bad_message,
                "Kismet external interface got an unparsable MESSAGE", "Invalid MESSAGE");
        return;
    }

    handle_msg_proxy(clean_capture_text(m.msgtext()), clamp_capture_msgtype(m.msgtype()));
}

void kis_external_interface::handle_packet_ping(uint32_t in_seqno,
        const std::string_view& in_content) {
    send_pong(in_seqno);
}

void kis_external_interface::handle_packet_pong(uint32_t in_seqno,
        const std::string_view& in_content) {
    KismetExternal::Pong p;
    if (!p.ParseFromArray(in_content.data(), in_content.size())) {
        handle_peer_error(kis_external_peer_error::bad_pong,
                "Kismet external interface got an unparsable PONG packet", "Invalid PONG");
        return;
    }

    kis_lock_guard<kis_mutex> lk(ext_mutex, "kei handle_packet_pong");

    last_pong = time(0);

    if (!v2_probe_ack) {
        v2_probe_ack = true;
        handle_v2_pong_event();
    }
}

void kis_external_interface::handle_packet_shutdown(uint32_t in_seqno,
        const std::string_view& in_content) {
    kis_lock_guard<kis_mutex> lk(ext_mutex, "kei handle_packet_shutdown");

    KismetExternal::ExternalShutdown s;
    if (!s.ParseFromArray(in_content.data(), in_content.length())) {
        _MSG("Kismet external interface got an unparsable SHUTDOWN", MSGFLAG_ERROR);
        trigger_error("invalid SHUTDOWN");
        return;
    }

    const auto reason = clean_capture_text(s.reason());
    _MSG(std::string("Kismet external interface shutting down: ") + reason, MSGFLAG_INFO);
    trigger_error(std::string("Remote connection requesting shutdown: ") + reason);
}

void kis_external_interface::handle_packet_eventbus_register(uint32_t in_seqno,
        const std::string_view& in_content) {
    kis_unique_lock<kis_mutex> lk(ext_mutex, "kei handle_packet_eventbus_register");

    KismetEventBus::EventbusRegisterListener evtlisten;

    if (!evtlisten.ParseFromArray(in_content.data(), in_content.length())) {
        _MSG_ERROR("Kismet external interface got an unparseable EVENTBUSREGISTER");
        trigger_error("Invalid EVENTBUSREGISTER");
        return;
    }

    size_t n_refused = 0;

    for (int e = 0; e < evtlisten.event_size(); e++) {
        if (!eventbus_subscription_ok(evtlisten.event(e))) {
            n_refused++;
            continue;
        }

        auto k = eventbus_callback_map.find(evtlisten.event(e));

        if (k != eventbus_callback_map.end())
            eventbus->remove_listener(k->second);

        unsigned long eid =
            eventbus->register_listener(evtlisten.event(e),
                    [weak = weak_from_this()](std::shared_ptr<eventbus_event> e) {
                    // A dispatch already in flight can outlive remove_listener
                    auto self = weak.lock();
                    if (self != nullptr && !self->cancelled)
                        self->proxy_event(e);
                    });

        eventbus_callback_map[evtlisten.event(e)] = eid;
    }

    const auto problem = eventbus_refusal(n_refused, static_cast<size_t>(evtlisten.event_size()));
    lk.unlock();

    if (!problem.empty())
        log_refusal(event_refusal_log, problem);
}

void kis_external_interface::handle_packet_eventbus_publish(uint32_t in_seqno,
        const std::string_view& in_content) {
    kis_lock_guard<kis_mutex> lk(ext_mutex, "kei handle_packet_eventbus_publish");

    KismetEventBus::EventbusPublishEvent evtpub;

    if (!evtpub.ParseFromArray(in_content.data(), in_content.length())) {
        _MSG_ERROR("Kismet external interface got unparseable EVENTBUSPUBLISH");
        trigger_error("Invalid EVENTBUSPUBLISH");
        return;
    }

    auto evt = eventbus->get_eventbus_event(evtpub.event_type());
    evt->get_event_content()->insert("kismet.eventbus.event_json",
            std::make_shared<tracker_element_string>(evtpub.event_content_json()));
    eventbus->publish(evt);
}

void kis_external_interface::handle_packet_http_register(uint32_t in_seqno,
        const std::string_view& in_content) {
    kis_unique_lock<kis_mutex> lk(ext_mutex, "kei handle_packet_http_register");

    KismetExternalHttp::HttpRegisterUri uri;

    if (!uri.ParseFromArray(in_content.data(), in_content.length())) {
        _MSG("Kismet external interface got an unparsable HTTPREGISTERURI", MSGFLAG_ERROR);
        trigger_error("Invalid HTTPREGISTERURI");
        return;
    }

    auto handler = std::make_shared<kis_net_web_function_endpoint>(
                [this, weak = weak_from_this()](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    // Hold the interface for the whole request; a closed one has dropped its routes
                    auto self = weak.lock();
                    if (self == nullptr) {
                        con->set_status(503);
                        return;
                    }

                    kis_unique_lock<kis_mutex> l(ext_mutex, std::defer_lock,
                            fmt::format("proxied req {}", con->uri()));
                    l.lock();

                    auto session = std::make_shared<kis_external_http_session>();
                    session->connection = con;
                    session->locker.reset(new conditional_locker<int>());
                    session->locker->lock();

                    auto sess_id = http_session_id++;
                    http_proxy_session_map[sess_id] = session;

                    auto var_remap = std::map<std::string, std::string>();
                    for (const auto& v : con->http_variables())
                        var_remap[v.first] = v.second;

                    send_http_request(sess_id, static_cast<std::string>(con->uri()),
                            fmt::format("{}", con->verb()), var_remap);

                    con->set_closure_cb([session]() { session->locker->unlock(-1); });

                    // Unlock the external mutex prior to blocking
                    l.unlock();

                    // Block until we get a response
                    session->locker->block_until();

                    // Reacquire the lock on the external interface
                    l.lock();

                    auto mi = http_proxy_session_map.find(sess_id);
                    if (mi != http_proxy_session_map.end())
                        http_proxy_session_map.erase(mi);
            });

    const auto problem = register_proxy_route(uri.uri(), uri.method(), handler);
    lk.unlock();

    if (!problem.empty())
        log_refusal(route_refusal_log, problem);
}

void kis_external_interface::handle_packet_http_response(uint32_t in_seqno,
        const std::string_view& in_content) {
    kis_unique_lock<kis_mutex> lk(ext_mutex, "kei handle_packet_http_response");

    // A refused header is dropped and the response goes on; logged once the lock is released
    std::string header_problem;

    KismetExternalHttp::HttpResponse resp;

    if (!resp.ParseFromArray(in_content.data(), in_content.length())) {
        _MSG("Kismet external interface got an unparsable HTTPRESPONSE", MSGFLAG_ERROR);
        trigger_error("Invalid  HTTPRESPONSE");
        return;
    }

    auto si = http_proxy_session_map.find(resp.req_id());

    if (si == http_proxy_session_map.end()) {
        _MSG("Kismet external interface got a HTTPRESPONSE for an unknown session", MSGFLAG_ERROR);
        trigger_error("Invalid HTTPRESPONSE session");
        return;
    }

    auto session = si->second;

    // First off, process any headers we're trying to add, they need to come
    // before data
    try {
        for (int hi = 0; hi < resp.header_content_size() && resp.header_content_size() > 0; hi++) {
            KismetExternalHttp::SubHttpHeader hh = resp.header_content(hi);
            auto problem = append_proxy_header(*session, hh.header(), hh.content());
            if (header_problem.empty())
                header_problem = std::move(problem);
        }
    } catch (const std::runtime_error& e) {
        _MSG_ERROR("Kismet external interface failed setting HTTPRESPONSE headers - {}", e.what());
        trigger_error("Invalid HTTPRESPONSE header block");
        return;
    }

    // Set any connection state
    try {
        if (resp.has_resultcode()) {
            session->connection->set_status(resp.resultcode());
        }
    } catch (const std::runtime_error& e) {
        _MSG_ERROR("Kismet external interface failed setting HTTPRESPONSE status code- {}", e.what());
        trigger_error("invalid HTTPRESPONSE status code");
        return;
    }

    // Copy any response data
    if (resp.has_content() && resp.content().size() > 0) {
        session->connection->response_stream().put_data(resp.content().data(), resp.content().size());
    }

    // Are we finishing the connection?
    if (resp.has_close_response() && resp.close_response()) {
        session->connection->response_stream().complete();
        session->locker->unlock();
    }

    lk.unlock();

    if (!header_problem.empty())
        log_refusal(header_refusal_log, header_problem);
}

void kis_external_interface::handle_packet_http_auth_request(uint32_t in_seqno,
        const std::string_view& in_content) {
    KismetExternalHttp::HttpAuthTokenRequest rt;

    if (!rt.ParseFromArray(in_content.data(), in_content.length())) {
        _MSG("Kismet external interface got an unparsable HTTPAUTHREQ", MSGFLAG_ERROR);
        trigger_error("Invalid HTTPAUTHREQ");
        return;
    }

    // Only reached by plugins Kismet launched itself (server_api_permitted)
    auto httpd = Globalreg::fetch_mandatory_global_as<kis_net_beast_httpd>();
    auto token = httpd->create_or_find_auth("external plugin", httpd->LOGON_ROLE, 0);

    send_http_auth(token);
}

unsigned int kis_external_interface::send_http_request(uint32_t in_http_sequence, std::string in_uri,
        std::string in_method, std::map<std::string, std::string> in_vardata) {
    KismetExternalHttp::HttpRequest r;
    r.set_req_id(in_http_sequence);
    r.set_uri(in_uri);
    r.set_method(in_method);

    for (auto pi : in_vardata) {
        KismetExternalHttp::SubHttpVariableData *pd = r.add_variable_data();
        pd->set_field(pi.first);
        pd->set_content(pi.second);
    }

    if (protocol_version == 2) {
        return send_packet_v2("HTTPREQUEST", 0, r);
    }

    _MSG_ERROR("unhandled legacy protocol version {}", protocol_version.load());

    return -1;
}

unsigned int kis_external_interface::send_http_auth(std::string in_cookie) {
    std::shared_ptr<KismetExternal::Command> c(new KismetExternal::Command());

    KismetExternalHttp::HttpAuthToken a;
    a.set_token(in_cookie);

    if (protocol_version == 2) {
        return send_packet_v2("HTTPAUTH", 0, a);
    }

    _MSG_ERROR("unhandled protocol version {}", protocol_version.load());

    return -1;
}
#endif
