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

#ifndef __KIS_EXTERNAL_H__
#define __KIS_EXTERNAL_H__

/* Kismet External Tool API
 *
 * This superclass marshals the external tool API and implements the kismet-level
 * commands and options; It should be subclassed by specific tool implementations,
 * such as data sources or plugins.
 *
 * More docs on the external tool api are in:
 * docs/dev/helper_interface.md
 *
 */

#include "config.h"

#include <condition_variable>
#include <functional>
#include <list>
#include <mutex>
#include <string_view>

#include "endian_magic.h"
#include "eventbus.h"
#include "globalregistry.h"
#include "ipctracker_v2.h"
#include "kis_external_packet.h"
#include "kis_external_policy.h"
#include "kis_external_text.h"
#include "kis_net_beast_httpd.h"
#include "messagebus.h"
#include "util.h"

#include "boost/asio.hpp"
using boost::asio::ip::tcp;

// Protobufs are now optional & will be phased out
#ifdef HAVE_PROTOBUF_CPP
#include <google/protobuf/message_lite.h>
#include <google/protobuf/io/zero_copy_stream_impl.h>

#include "protobuf_cpp/kismet.pb.h"
#include "protobuf_cpp/http.pb.h"
#include "protobuf_cpp/eventbus.pb.h"
#endif

// Namespace stub and forward class definition to make deps hopefully easier going forward
namespace KismetExternal {
    class Command;
};

struct kis_external_http_session {
    std::shared_ptr<kis_net_beast_httpd_connection> connection;
    std::shared_ptr<conditional_locker<int> > locker;
    size_t header_count = 0;
};

// Log a line a peer can cause through its limiter, with the count of lines held back since the
// last one; the text isn't formatted when the line is held back.  A non-empty who goes first,
// as in "Remote capture connection from 192.0.2.1 sent ..."
void kis_log_limited_inject(std::string_view who, const censor::marked_string& msg,
        uint64_t suppressed, int flags);

template <typename... A>
void kis_log_limited(kis_log_limiter& limiter, int flags, std::string_view who,
        fmt::format_string<censor::detail::adapt_t<A>...> f, const A&... a) {
    const auto suppressed = limiter.due();

    if (suppressed)
        kis_log_limited_inject(who, censor::format(f, a...), *suppressed, flags);
}

// Frames kis_external_io can't read; the connection is closed
enum class kis_external_frame_error : uint8_t {
    bad_signature,
    oversized,
};

// Other things a peer can send or do that close its connection
enum class kis_external_peer_error : uint8_t {
    short_frame,
    unknown_protocol,
    oversized_command,
    failed_command,
    bad_message,
    bad_pong,
    write_failed,
};

class kis_external_interface;
class kis_external_io;

// The connection whose frame (or write completion) this thread is handling for one interface.
// Errors and closes its handlers raise on that interface act only while it is still the
// interface's connection, so a remote that took the source over in the meantime keeps running.
struct kis_external_conn_scope {
    const kis_external_interface *iface = nullptr;
    std::shared_ptr<kis_external_io> io;
};

class kis_external_io : public std::enable_shared_from_this<kis_external_io> {
public:
    template <class d>
    std::shared_ptr<d> shared_from_base() {
        return std::static_pointer_cast<d>(shared_from_this());
    }

    kis_external_io(std::shared_ptr<kis_external_interface> ext) :
        stopped_{false},
        interface_{ext},
        strand_{Globalreg::globalreg->io} { }

    virtual ~kis_external_io() {
        close();
    }

    virtual void attach_interface(std::shared_ptr<kis_external_interface> ext) {
        boost::asio::post(strand(),
                [self = shared_from_this(), ext]() mutable {
            self->interface_ = ext;
        });
    }

    virtual void start_read() = 0;
    virtual int packet_read() = 0;

    virtual void write(const char *data, size_t len) {
        if (stopped_)
            return;

        auto buf = std::make_shared<std::string>(data, len);

        boost::asio::post(strand(),
                [self = shared_from_this(), buf]() mutable {

                self->out_bufs_.push_back(buf);

                if (self->out_bufs_.size() > 1) {
                    return;
                }

                self->write_impl();
                });
    }

    virtual void write_impl() = 0;

    virtual bool connected() { return false; }

    virtual std::string remote_addresss() { return ""; }

    /* Only the IPC transport, a helper Kismet launched itself, is local; every network
     * connection is remote, including loopback, which any local user can reach */
    virtual bool is_remote() { return true; }

    virtual boost::asio::io_context::strand &strand() { return strand_; }

    virtual void close() {
        stopped_ = true;
    }

    virtual void stop() {
        stopped_ = true;
    }

    virtual bool stopped() {
        return stopped_;
    }

    std::atomic<bool> stopped_{false};

    std::shared_ptr<kis_external_interface> interface_;
    boost::asio::io_context::strand strand_;

    // Strand only. A pause can split a run; reuse its immutable copy on resume.
    std::shared_ptr<boost::asio::streambuf> in_buf_;
    std::list<std::shared_ptr<std::string>> out_bufs_;

    // Bytes read from the stream and not yet split into frames; reading everything
    // available at once avoids an async read (and thread handoff) per frame
    boost::asio::streambuf rx_buf_{MAX_EXTERNAL_FRAME_LEN * 64};

    template <class S>
    void read_frames(S& stream);

    // Resume reading once the packet threads have caught up
    boost::asio::steady_timer backlog_timer_{Globalreg::globalreg->io};
    void read_after_backlog();

    // Hand each complete frame in rx_buf_ to the interface; < 0 on error
    int dispatch_frames();

    void handle_read_error(const boost::system::error_code& ec);

    // The stream ended (EOF or a read error), on the strand: fail the connection with transport
    virtual void handle_stream_end(const std::string& transport);

    // The stream ended and its close waits for more (the helper's exit status); nothing is
    // written meanwhile and a write error is not the reason.  Strand only.
    virtual bool stream_end_pending() { return false; }

    // Bytes of frames dispatched, and whether reading is held back by the packet backlog;
    // strand only
    uint64_t progress_bytes_{0};
    bool backlog_paused_{false};

private:
    size_t in_offset_ = 0;

    void dispatch_read(bool newly_read);
    // Returns 1 when another read is needed, 0 when paused, or -1 on error.
    int dispatch_frames(bool allow_pause);
};

class kis_external_ipc : public kis_external_io {
public:
    kis_external_ipc(std::shared_ptr<kis_external_interface> iface,
            const kis_ipc_record& ipc,
            boost::asio::posix::stream_descriptor &ipc_in,
            boost::asio::posix::stream_descriptor &ipc_out) :
        kis_external_io{iface},
        ipc_in_{std::move(ipc_in)},
        ipc_out_{std::move(ipc_out)},
        child_{ipc.id()},
        ipctracker_{Globalreg::fetch_mandatory_global_as<ipc_tracker_v2>()} { }

    virtual ~kis_external_ipc() override;

    virtual void start_read() override;
    virtual int packet_read() override;

    virtual bool connected() override {
        return (ipc_in_.is_open() && ipc_out_.is_open());
    }

    virtual void write_impl() override;

    virtual void close() override;

    virtual std::string remote_addresss() override;
    virtual bool is_remote() override { return false; }

    void close_impl();

    // The reaper saw this io's helper exit; posts to the strand, never waits
    void notify_exit(const std::string& text);

    virtual void handle_stream_end(const std::string& transport) override;
    virtual bool stream_end_pending() override { return exit_state_.stream_end_pending(); }

    boost::asio::posix::stream_descriptor ipc_in_, ipc_out_;

    // This io's own helper; the interface's record moves on to the next one it launches.  Once
    // the helper is reaped the id matches nothing, so a later close or exit poll never reaches
    // a newer helper that got the same PID
    const kis_ipc_child_id child_;

    std::shared_ptr<ipc_tracker_v2> ipctracker_;

private:
    // Strand only: the helper's end, reported with its exit status where it can be had
    void helper_exited(const std::string& text);
    void exit_tick(uint64_t gen);
    void run_exit_action(const kis_ipc_exit_state::action& in_action);
    void finish_exit(const std::string& transport);
    static int64_t exit_clock_ms();

    kis_ipc_exit_state exit_state_;
    boost::asio::steady_timer exit_timer_{Globalreg::globalreg->io};
    // A tick queued before a re-arm or cancel finds a newer generation and does nothing
    uint64_t exit_timer_gen_{0};
};

class kis_external_tcp : public kis_external_io {
public:
    kis_external_tcp(std::shared_ptr<kis_external_interface> iface,
            tcp::socket& socket) :
        kis_external_io{iface},
        tcpsocket_{std::move(socket)},
        remote_address_{endpoint_address(tcpsocket_)} { }

    virtual ~kis_external_tcp() override;

    virtual void start_read() override;
    virtual int packet_read() override;

    virtual bool connected() override {
        return tcpsocket_.is_open();
    }

    virtual void write_impl() override;

    virtual void close() override;
    void close_impl();

    // The peer address, or empty if it is already gone
    static std::string endpoint_address(const tcp::socket& socket);

    virtual std::string remote_addresss() override {
        return remote_address_;
    }

    tcp::socket tcpsocket_;

    // Read once from the accepted socket; asking it later races the strand closing it
    const std::string remote_address_;
};

class kis_external_ws : public kis_external_io {
public:
    using cb_func_t = std::function<int (const char *, size_t, std::function<void (int, std::size_t)>)>;

    kis_external_ws(std::shared_ptr<kis_external_interface> iface,
            std::shared_ptr<kis_net_web_websocket_endpoint> ws,
            cb_func_t write_cb) :
        kis_external_io(iface),
        ws_{ws},
        ws_strand_{ws->strand()},
        write_cb_{write_cb},
        remote_address_{ws->remote_address()} { }

    virtual boost::asio::io_context::strand &strand() override {
        return ws_strand_;
    }

    virtual void start_read() override { };
    virtual int packet_read() override { return 0; };

    virtual void write_impl() override;

    virtual bool connected() override {
        return true;
    }

    virtual void close() override;

    virtual std::string remote_addresss() override;

    std::shared_ptr<kis_net_web_websocket_endpoint> ws_;
    boost::asio::io_context::strand ws_strand_;
    cb_func_t write_cb_;

    // Read once, before the websocket runs; asking it later races the strand closing it
    const std::string remote_address_;
};

// External interface API bridge;
class kis_external_interface : public std::enable_shared_from_this<kis_external_interface> {
public:
    kis_external_interface();
    virtual ~kis_external_interface();

    std::shared_ptr<kis_external_interface> get_shared() {
        return shared_from_this();
    }

    // Launch the external binary and connect the IPC channel to our buffer
    // interface; most tools will use this unless they support network;
    // datasources are the primary exception
    virtual bool run_ipc();

    // Attach a tcp socket
    virtual bool attach_tcp_socket(tcp::socket& socket);

    // Attach an IO handler
    virtual void attach_io(std::shared_ptr<kis_external_io> io) {
        io_ = io;
        io_->start_read();
    }

    // Check to see if an IPC binary is available
    static bool check_ipc(const std::string& in_binary);

    // Set a closure callback, for instance when being driven from a websocket
    virtual void set_closure_cb(std::function<void ()> cb) {
        kis_lock_guard<kis_mutex> lk(ext_mutex, "external set_closure_cb");
        closure_cb = cb;
    }

    // Move a closure cb to a new entity and clear it
    virtual std::function<void ()> move_closure_cb() {
        kis_lock_guard<kis_mutex> lk(ext_mutex, "external move_closure_cb");
        auto ret = closure_cb;
        closure_cb = nullptr;
        return ret;
    }

    // close the external interface, opportunistically wraps in strand
    virtual void close_external();

    // get and set the protocol version; this is necessary for the datasourcetracker
    // to inherit the proper DS version from the incoming source, but generally
    // shouldn't be used by any other protocols.  We leverage the std::atomic-ness
    // of the protocol version since we know when this is called.
    int get_prototocol_version() {
        return protocol_version.load();
    }

    void set_protocol_version(int version) {
        protocol_version.store(version);
    }

    // The peer sent a frame that can't be read; log it and close the connection
    virtual void handle_frame_error(kis_external_frame_error in_error, size_t in_data_sz);
    static std::string frame_error_reason(kis_external_frame_error in_error);

    // The peer sent something else that can't be handled, or its connection failed: log
    // in_line and close with in_reason.  Not called with ext_mutex held.
    virtual void handle_peer_error(kis_external_peer_error in_error, std::string_view in_line,
            const std::string& in_reason);

    // The reason in a SHUTDOWN, as sent (nullopt when it gives none); false when it can't be parsed
    static bool shutdown_reason_v3(std::string_view in_content, std::optional<std::string>& out_reason);
#ifdef HAVE_PROTOBUF_CPP
    static bool shutdown_reason_v2(std::string_view in_content, std::optional<std::string>& out_reason);
#endif

    // We use the raw http server APIs instead of the newer endpoint handlers because we
    // potentially mess with the headers and other internals

    // Trigger an error
    virtual void trigger_error(const std::string& in_error);

    // trigger_error only while in_io is still the connection, checked under ext_mutex
    // with cancelled, so a remote that took the source over isn't failed
    void trigger_error_if_io(const std::shared_ptr<kis_external_io>& in_io,
            const std::string& in_error);

    // Close in_io only, and only while it is still the connection; not waited for
    virtual void close_external_if_io(const std::shared_ptr<kis_external_io>& in_io);

    // in_io is the connection now; another remote can take it over at any time after
    bool is_current_io(const std::shared_ptr<kis_external_io>& in_io) {
        return in_io != nullptr && get_io() == in_io;
    }

    // Marks this thread as handling in_io's frames for in_iface until it goes out of scope;
    // nests, restoring the scope it replaced
    class conn_scope_guard {
    public:
        conn_scope_guard(const kis_external_interface *in_iface, std::shared_ptr<kis_external_io> in_io) :
            saved{std::exchange(conn_scope, kis_external_conn_scope{in_iface, std::move(in_io)})} { }
        ~conn_scope_guard() {
            conn_scope = std::move(saved);
        }

        conn_scope_guard(const conn_scope_guard&) = delete;
        conn_scope_guard& operator=(const conn_scope_guard&) = delete;

    private:
        kis_external_conn_scope saved;
    };

    // The connection ended (EOF, a read error, the helper exited): trigger_error with
    // close_reason(in_transport), so an ERROR the tool sent just before it went is the reason
    void trigger_close_error(const std::string& in_transport);
    void trigger_close_error_if_io(const std::shared_ptr<kis_external_io>& in_io,
            const std::string& in_transport);

    // Capture tool and peer text rules, in kis_external_text.h
    static constexpr size_t capture_text_max_len = kis_external_text::capture_text_max_len;

    static std::string clean_capture_text(std::string_view in_text) {
        return kis_external_text::clean_capture_text(in_text);
    }

    static std::string clean_capture_text(const char *in_text, size_t in_len) {
        return kis_external_text::clean_capture_text(in_text, in_len);
    }

    // The largest channel a helper takes is lorapipe's, in a 128 byte buffer
    static constexpr size_t capture_channel_max_len = 128;

    static bool capture_id_ok(std::string_view in_id, size_t in_max_len) {
        return kis_external_text::capture_id_ok(in_id, in_max_len);
    }

    static bool capture_id_ok(const char *in_id, size_t in_len, size_t in_max_len) {
        return kis_external_text::capture_id_ok(in_id, in_len, in_max_len);
    }

    // A capture tool or remote reports debug, info or error messages; one it marks alert or
    // fatal is logged as an error, so a peer can't raise a FATAL or pose as an alert, and
    // the server-only local and print flags are dropped
    static constexpr int clamp_capture_msgtype(unsigned int in_type) {
        if (in_type & (MSGFLAG_ERROR | MSGFLAG_ALERT | MSGFLAG_FATAL))
            return MSGFLAG_ERROR;
        if (in_type & MSGFLAG_INFO)
            return MSGFLAG_INFO;
        if (in_type & MSGFLAG_DEBUG)
            return MSGFLAG_DEBUG;
        return MSGFLAG_NONE;
    }

    // Get the IO handler
    virtual std::shared_ptr<kis_external_io> move_io(std::shared_ptr<kis_external_interface> newif) {
        if (io_ == nullptr) {
            _MSG_DEBUG("IO was already null!  uhoh!");
        }
        auto io_ref = swap_io(nullptr);
        if (io_ref == nullptr)
            return nullptr;
        io_ref->attach_interface(newif);
        return io_ref;
    }

protected:
    // Internal implementation of closing
    virtual void close_external_impl();

    // With only_io, closes nothing unless that is still the connection, checked under
    // the ext_mutex hold that detaches it
    void close_external_io(const std::shared_ptr<kis_external_io> *only_io);

    // in_io failed (or its peer did): handle_error and close it, but only while it is still
    // the connection and not cancelled already.  The base releases ext_mutex before
    // handle_error; a datasource holds it through.
    virtual void fail_connection(const std::shared_ptr<kis_external_io>& in_io, const std::string& in_reason);

    // The connection this thread handles a frame of for this interface, or null
    std::shared_ptr<kis_external_io> conn_scope_io() const {
        return conn_scope.iface == this ? conn_scope.io : nullptr;
    }

    static inline thread_local kis_external_conn_scope conn_scope;

    std::function<void (void)> closure_cb;

    // Handle an error; override in child classes; called when an error causes a shutdown
    virtual void handle_error(const std::string& error) { }

    // A v3 ERROR's cleaned text, empty if it gave none.  It doesn't close anything: tools
    // also send one and keep running.  Logged as an error MESSAGE here; not called with
    // ext_mutex held.
    virtual void handle_helper_error(const std::string& in_text);

    // What a connection that ended with in_transport reports as its reason
    virtual std::string close_reason(const std::string& in_transport) { return in_transport; }

    // Web routes, web logins and the eventbus are only for external plugins Kismet launches
    // itself (external_http_plugin_harness); capture helpers, remote captures and anything
    // else never get them
    virtual bool accepts_server_api() { return false; }

    // Who is on the other end, for log lines; not under ext_mutex (datasources take data_mutex)
    virtual std::string external_peer_name();

    // Whether this peer may use a web or eventbus command; logs a refusal at most once a minute
    bool server_api_permitted(std::string_view command);

    // Refusals a peer can repeat per request or per command, one limiter per kind
    static constexpr int64_t refusal_log_interval_s = 60;
    kis_log_limiter server_api_refusal_log{refusal_log_interval_s};
    kis_log_limiter route_refusal_log{refusal_log_interval_s};
    kis_log_limiter header_refusal_log{refusal_log_interval_s};
    kis_log_limiter event_refusal_log{refusal_log_interval_s};

    // Log a refusal from the helpers below, with the peer name; ext_mutex must not be held
    void log_refusal(kis_log_limiter& limiter, const std::string& problem);

    // Metafunction to send a packet.  If Protobufs is enabled and our version is
    // <= 2, use the protobufs v2 generation, translating the v3 packet type
    // to the v2 string type.
    //
    // Otherwise, use the v3 IPC, which is what we're moving to anyhow.
    //
    // At this point, we're able phase out the v0 protocol since it hasn't been
    // used in a shipping version for years.
    template <class CT, class T>
    unsigned int send_external_packet(const CT& command, uint32_t seqno,
            bool success, const T& content) {
        if (protocol_version == 2) {
#ifdef HAVE_PROTOBUF_CPP
            return send_packet_v2(command, seqno, content);
#else
            _MSG_ERROR("Kismet was compiled without protobufs support, please update "
                    "the capture tools to a more recent version which replaces "
                    "protobufs");
            trigger_error("unhandleable protocol version");
            close_external();
            return 1;
#endif
        } else if (protocol_version == 3) {
            return send_packet_v3(command, seqno, success, content);
        } else {
            _MSG_ERROR("This build of Kismet does not handle this version of the IPC protocol ({}), "
                    "ensure that the capture tools and Kismet server are running similar "
                    "compatible versions.", protocol_version.load());
            trigger_error("unhandleable protocol version");
            close_external();
            return 1;
        }
    }

    // Generate a v3 frame header for the content and transmit, returning the sequence
    // number of the generated frame.  Packet data is copied into the tx buffer; the caller
    // can safely dispose of the content after this call.  This is not hugely optimized for
    // zero-copy, but the external protocol is extremely asymmetric and Kismet does not send
    // large amounts of content to the external binaries
    unsigned int send_packet_v3(unsigned int command, uint32_t in_seqno,
            unsigned int code, const char *content, size_t content_sz) {

        if (io_ == nullptr || io_->stopped() || cancelled) {
            _MSG_DEBUG("Attempt to send {} on closed external interface", command);
            return 0;
        }

        if (sizeof(kismet_external_frame_v3_t) + content_sz > MAX_EXTERNAL_FRAME_LEN) {
            _MSG_ERROR("Attempt to send a {} byte frame; max {}",
                    sizeof(kismet_external_frame_v3_t) + content_sz, MAX_EXTERNAL_FRAME_LEN);
            trigger_error("tx frame too large");
            close_external();
            return 0;
        }

        if (in_seqno == 0) {
            kis_lock_guard<kis_mutex> lk(ext_mutex, "kei send_packet_v3");
            if (++seqno == 0)
                seqno = 1;
            in_seqno = seqno;
        }

        char frame_buf[MAX_EXTERNAL_FRAME_LEN];
        auto frame = reinterpret_cast<kismet_external_frame_v3_t *>(frame_buf);

        frame->signature = kis_hton32(KIS_EXTERNAL_PROTO_SIG);
        frame->v3_sentinel = kis_hton16(KIS_EXTERNAL_V3_SIG);
        frame->v3_version = kis_ntoh16(3);
        frame->length = kis_hton32(content_sz);
        frame->pkt_type = kis_hton16(command);
        frame->code = kis_hton16(code);
        frame->seqno = kis_hton32(in_seqno);

        // Commands with no content (LISTREQ) pass a null pointer
        if (content_sz > 0)
            memcpy(frame->data, content, content_sz);

        start_write(frame_buf, sizeof(kismet_external_frame_v3_t) + content_sz);

        return in_seqno;
    }

    unsigned int send_packet_v3(unsigned int command, uint32_t in_seqno,
            unsigned int code, const std::string& content) {
        return send_packet_v3(command, in_seqno, code, content.data(), content.size());
    }

    // Generic msg proxy
    virtual void handle_msg_proxy(const std::string& msg, const int msgtype);

#ifdef HAVE_PROTOBUF_CPP
    // Wrap a protobuf packet in a v2 header and transmit it, returning the sequence number
    template<class T>
    unsigned int send_packet_v2(const std::string& command, uint32_t in_seqno, const T& content) {
        if (io_ == nullptr || io_->stopped() || cancelled) {
            _MSG_DEBUG("Attempt to send {} on closed external interface", command);
            return 0;
        }

        if (in_seqno == 0) {
            kis_lock_guard<kis_mutex> lk(ext_mutex, "kei send_packet_v2");
            if (++seqno == 0)
                seqno = 1;
            in_seqno = seqno;
        }

        // Get the serialized size of our message
#if GOOGLE_PROTOBUF_VERSION >= 3006001
        size_t content_sz = content.ByteSizeLong();
#else
        size_t content_sz = content.ByteSize();
#endif

        ssize_t frame_sz = sizeof(kismet_external_frame_v2_t) + content_sz;

        std::vector<char> frame_buf(frame_sz, 0);
        auto frame = reinterpret_cast<kismet_external_frame_v2_t *>(frame_buf.data());

        frame->signature = kis_hton32(KIS_EXTERNAL_PROTO_SIG);
        frame->data_sz = kis_hton32(content_sz);
        frame->v2_sentinel = kis_hton16(KIS_EXTERNAL_V2_SIG);
        frame->frame_version = kis_hton16(2);
        strncpy(frame->command, command.c_str(), 31);
        frame->seqno = kis_hton32(in_seqno);

        content.SerializeToArray(frame->data, content_sz);

        start_write(frame_buf.data(), frame_sz);

        return in_seqno;
    }

    // Central packet dispatch handler, common layer and v2+ handler
    virtual bool dispatch_rx_packet(const std::string_view& command,
            uint32_t seqno, const std::string_view& content);

    // V2 Packet handlers
    virtual void handle_packet_message(uint32_t in_seqno, const std::string_view& in_content);
    virtual void handle_packet_ping(uint32_t in_seqno, const std::string_view& in_content);
    virtual void handle_packet_pong(uint32_t in_seqno, const std::string_view& in_content);
    virtual void handle_packet_shutdown(uint32_t in_seqno, const std::string_view& in_content);

    // Eventbus
    virtual void handle_packet_eventbus_register(uint32_t in_seqno, const std::string_view& in_content);
    virtual void handle_packet_eventbus_publish(uint32_t in_seqno, const std::string_view& in_content);
#endif


    // New/modern packet dispatch for v3+
    virtual bool dispatch_rx_packet_v3(std::shared_ptr<boost::asio::streambuf> buffer, uint16_t command,
            uint16_t code, uint32_t seqno,
            const std::string_view& content);

    // V3 Packet handlers
    virtual void handle_packet_message_v3(uint32_t in_seqno, uint16_t code, const std::string_view& in_content);
    virtual void handle_packet_ping_v3(uint32_t in_seqno, uint16_t code, const std::string_view& in_content);
    virtual void handle_packet_pong_v3(uint32_t in_seqno, uint16_t code, const std::string_view& in_content);
    virtual void handle_packet_shutdown_v3(uint32_t in_seqno, uint16_t code, const std::string_view& in_content);
    // seqno and code are ignored: tools send 0 and 1 (cf_send_error)
    virtual void handle_packet_error_v3(uint32_t in_seqno, uint16_t code, const std::string_view& in_content);

    // Eventbus
    virtual void handle_packet_eventbus_register_v3(uint32_t in_seqno, uint16_t code, const std::string_view& in_content);
    virtual void handle_packet_eventbus_publish_v3(uint32_t in_seqno, uint16_t code, const std::string_view& in_content);

    unsigned int send_ping();
    unsigned int send_pong(uint32_t ping_seqno);
    unsigned int send_shutdown(std::string reason);

    std::atomic<bool> cancelled{false};

    kis_mutex ext_mutex;

    std::shared_ptr<time_tracker> timetracker;
    std::shared_ptr<ipc_tracker_v2> ipctracker;

    std::atomic<uint32_t> seqno{0};
    // Liveness: when the last whole frame of any type came from the helper, not
    // only the last PONG; a busy helper's PONG queues behind its data
    std::atomic<time_t> last_pong{0};

    int ping_timer_id;

    void start_write(const char *data, size_t len);

    // io_ may be replaced from outside the strand; off-strand code copies it through
    // get_io().  io_ptr_mutex guards only the pointer and is never held across io calls.
    std::shared_ptr<kis_external_io> io_;
    kis_mutex io_ptr_mutex;

    std::shared_ptr<kis_external_io> get_io() {
        std::lock_guard<kis_mutex> lk(io_ptr_mutex);
        return io_;
    }

    std::shared_ptr<kis_external_io> swap_io(std::shared_ptr<kis_external_io> in_io) {
        std::lock_guard<kis_mutex> lk(io_ptr_mutex);
        io_.swap(in_io);
        return in_io;
    }


    // Pipe IPC
    std::string external_binary;
    std::vector<std::string> external_binary_args;

    kis_ipc_record ipc;

    std::atomic<unsigned int> protocol_version{3};

    // Eventbus proxy code
    std::shared_ptr<event_bus> eventbus;
    std::map<std::string, unsigned long> eventbus_callback_map;

    void proxy_event(std::shared_ptr<eventbus_event>);

    // Webserver proxy code
#ifdef HAVE_PROTOBUF_CPP
    virtual void handle_packet_http_register(uint32_t in_seqno, const std::string_view& in_content);
    virtual void handle_packet_http_response(uint32_t in_seqno, const std::string_view& in_content);
    virtual void handle_packet_http_auth_request(uint32_t in_seqno, const std::string_view& in_content);

    unsigned int send_http_request(uint32_t in_http_sequence, std::string in_uri,
            std::string in_method, std::map<std::string, std::string> in_postdata);
    unsigned int send_http_auth(std::string in_session);

#endif

    virtual void handle_packet_http_register_v3(uint32_t in_seqno,
            uint16_t code, const std::string_view& in_content);
    virtual void handle_packet_http_response_v3(uint32_t in_seqno,
            uint16_t code, const std::string_view& in_content);
    virtual void handle_packet_http_auth_request_v3(uint32_t in_seqno,
            uint16_t code, const std::string_view& in_content);

    unsigned int send_http_request_v3(uint32_t in_http_sequence,
            const std::string& in_uri, const std::string& in_method,
            std::map<std::string, std::string> in_postdata);
    unsigned int send_http_auth_v3(const std::string& in_session);

    // Shared by the v2 and v3 handlers; caller holds ext_mutex.  The string ones return what
    // was refused, for log_refusal once the lock is released, or empty when it was taken
    std::string register_proxy_route(const std::string& uri, const std::string& method,
            std::shared_ptr<kis_net_web_endpoint> handler);
    std::string append_proxy_header(kis_external_http_session& session, const std::string& name,
            const std::string& value);
    bool eventbus_subscription_ok(const std::string& event);
    static std::string eventbus_refusal(size_t refused, size_t requested);

    // HTTP session identities for multi-packet responses
    uint32_t http_session_id;
    std::map<uint32_t, std::shared_ptr<kis_external_http_session> > http_proxy_session_map;
    std::vector<std::shared_ptr<kis_net_web_endpoint>> http_route_handlers;
    const uint64_t http_route_owner{next_external_route_owner()};

    // send a specially hand-crafted ping to determine if we have a legacy v2 datasource
    unsigned int send_v2_probe_ping();
    bool v2_probe_ack;
    virtual void handle_v2_pong_event() { }

public:
    static const int result_handle_packet_cancelled = -2;
    static const int result_handle_packet_error = -1;
    static const int result_handle_packet_needbuf = 1;
    static const int result_handle_packet_ok = 2;

    // returned from command dispatches
    static const int result_handle_command_returnbuf = 0;
    static const int result_handle_command_keepbuf = 1;

    std::shared_ptr<KismetExternal::Command> cached_cmd;

    // Packets keep the pooled buffer alive. Stream reads may share it across
    // consecutive packet reports, each starting at its own frame offset.
    int handle_packet(std::shared_ptr<boost::asio::streambuf> buffer);
    int handle_packet(std::shared_ptr<boost::asio::streambuf> buffer, size_t offset);
};

#endif

