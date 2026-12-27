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

#include "kis_net_beast_httpd.h"

#include <boost/asio/post.hpp>
#include <atomic>
#include <exception>
#include <future>

#include <algorithm>
#include <array>
#include <sstream>
#include <string_view>
#include <system_error>
#include <utility>

#include <sys/socket.h>

#include "globalregistry.h"

#include "kis_net_httpd_read_error.h"
#include "messagebus.h"
#include "util.h"

// Held by a connection's thread for as long as it runs
class kis_net_beast_conn_slot {
public:
    kis_net_beast_conn_slot(std::shared_ptr<kis_net_beast_httpd> httpd, const std::string& addr) :
        httpd{httpd},
        addr{addr} { }

    ~kis_net_beast_conn_slot() {
        httpd->detach_connection_fd(this);
        httpd->release_connection(addr);
    }

    void attach(int fd) {
        httpd->attach_connection_fd(this, fd);
    }

    void detach() {
        httpd->detach_connection_fd(this);
    }

    kis_net_beast_conn_slot(const kis_net_beast_conn_slot&) = delete;
    kis_net_beast_conn_slot& operator=(const kis_net_beast_conn_slot&) = delete;

private:
    std::shared_ptr<kis_net_beast_httpd> httpd;
    std::string addr;
};

std::unique_ptr<kis_net_beast_conn_slot> kis_net_beast_httpd::claim_connection(const std::string& addr) {
    // One IPv6 client usually has a whole /64 to connect from, so it counts as one address
    const auto key = login_failure_limit::addr_key(addr);

    unsigned int addr_count = 0;
    unsigned int total_count = 0;

    {
        kis_lock_guard<kis_mutex> lk(conn_mutex, "beast_httpd claim_connection");

        auto ai = conn_by_addr_.find(key);
        addr_count = ai == conn_by_addr_.end() ? 0 : ai->second;

        if ((max_connections_ == 0 || conn_count_ < max_connections_) &&
                (max_connections_per_addr_ == 0 || addr_count < max_connections_per_addr_)) {
            conn_count_++;
            conn_by_addr_[key] = addr_count + 1;

            return std::unique_ptr<kis_net_beast_conn_slot>(new kis_net_beast_conn_slot(shared_from_this(), key));
        }

        auto now = time(0);

        if (now - conn_limit_warned_ < 60)
            return nullptr;

        conn_limit_warned_ = now;
        total_count = conn_count_;
    }

    _MSG_ERROR("Refusing HTTP connections from {}: too many open connections ({} from "
            "this address, {} total; httpd.limits.connections_per_ip={}, "
            "httpd.limits.connections={})", key, addr_count, total_count,
            max_connections_per_addr_, max_connections_);

    return nullptr;
}

void kis_net_beast_httpd::attach_connection_fd(kis_net_beast_conn_slot *slot, int fd) {
    kis_lock_guard<kis_mutex> lk(conn_mutex, "beast_httpd attach_connection_fd");

    conn_fds_[slot] = fd;

    // Accepted just as the server stopped; end it straight away
    if (conns_stopping_)
        ::shutdown(fd, SHUT_RDWR);
}

void kis_net_beast_httpd::detach_connection_fd(kis_net_beast_conn_slot *slot) {
    kis_lock_guard<kis_mutex> lk(conn_mutex, "beast_httpd detach_connection_fd");
    conn_fds_.erase(slot);
}

void kis_net_beast_httpd::release_connection(const std::string& addr) {
    kis_lock_guard<kis_mutex> lk(conn_mutex, "beast_httpd release_connection");

    if (conn_count_ > 0)
        conn_count_--;

    conn_cv_.notify_all();

    auto ai = conn_by_addr_.find(addr);
    if (ai != conn_by_addr_.end()) {
        if (ai->second <= 1)
            conn_by_addr_.erase(ai);
        else
            ai->second--;
    }
}

bool kis_net_beast_httpd::claim_websocket(const std::string& addr) {
    kis_lock_guard<kis_mutex> lk(conn_mutex, "beast_httpd claim_websocket");

    auto ai = ws_by_addr_.find(addr);
    auto addr_count = ai == ws_by_addr_.end() ? 0 : ai->second;

    if ((max_websockets_ > 0 && ws_count_ >= max_websockets_) ||
            (max_websockets_per_addr_ > 0 && addr_count >= max_websockets_per_addr_)) {
        auto now = time(0);

        if (now - ws_limit_warned_ >= 60) {
            ws_limit_warned_ = now;
            _MSG_ERROR("Refusing websockets from {}: too many open ({} from this address, {} "
                    "total; httpd.limits.websockets_per_ip={}, httpd.limits.websockets={})", addr,
                    addr_count, ws_count_, max_websockets_per_addr_, max_websockets_);
        }

        return false;
    }

    ws_count_++;
    ws_by_addr_[addr] = addr_count + 1;

    return true;
}

void kis_net_beast_httpd::release_websocket(const std::string& addr) {
    kis_lock_guard<kis_mutex> lk(conn_mutex, "beast_httpd release_websocket");

    if (ws_count_ > 0)
        ws_count_--;

    auto ai = ws_by_addr_.find(addr);
    if (ai != ws_by_addr_.end()) {
        if (ai->second <= 1)
            ws_by_addr_.erase(ai);
        else
            ai->second--;
    }
}
// Request bodies on routes without their own limit
constexpr size_t default_body_limit = 100000;

constexpr std::string_view cross_site_refused_title = "403 Cross-site request refused";
constexpr std::string_view cross_site_refused_text =
    "Kismet does not accept requests that change its state from a page on another site.";
constexpr std::string_view cross_site_password_text =
    "Kismet does not accept login passwords from a page on another site.";

constexpr std::string_view body_too_large_title = "413 Request too large";
constexpr std::string_view body_too_large_text = "The request body is larger than this resource accepts.";

constexpr std::string_view header_too_large_title = "431 Request headers too large";
constexpr std::string_view header_too_large_text = "The request headers are larger than the server accepts.";

// Fixed text: never any of the request
constexpr std::string_view bad_request_title = "400 Bad request";
constexpr std::string_view bad_request_text = "The server could not read the request.";

constexpr std::string_view login_required_title = "401 Permission denied";
constexpr std::string_view login_required_text = "This resource requires a login or session token.";

static std::string beast_peer_addr(const boost::asio::ip::tcp::socket& socket) {
    boost::system::error_code ec;
    auto ep = socket.remote_endpoint(ec);

    if (ec)
        return "";

    auto addr = ep.address();

    // An IPv4 client on a dual-stack socket counts with its plain IPv4 address
    if (addr.is_v6() && addr.to_v6().is_v4_mapped())
        return boost::asio::ip::make_address_v4(boost::asio::ip::v4_mapped, addr.to_v6()).to_string();

    return addr.to_string();
}

static void beast_refuse(boost::asio::ip::tcp::socket& socket) {
    boost::system::error_code ec;
    socket.close(ec);
}

namespace {
    // Something unexpected ended a connection thread; never throws
    void log_connection_thread_error(const char *what) noexcept;
}

void kis_net_beast_httpd::start_accept() {
    if (!running)
        return;

    auto this_ref = shared_from_this();

    acceptor.async_accept(boost::asio::make_strand(Globalreg::globalreg->io),
            boost::beast::bind_front_handler(&kis_net_beast_httpd::handle_connection, shared_from_this()));
}

void kis_net_beast_httpd::handle_connection(const boost::system::error_code& ec,
        boost::asio::ip::tcp::socket socket) {

    if (!running)
        return;

    // Spin each connection into its own thread
    if (!ec) {
        auto slot = claim_connection(beast_peer_addr(socket));

        if (slot == nullptr) {
            beast_refuse(socket);
            return start_accept();
        }

        try {
            std::thread conthread([this, slot = std::move(slot),
                    tcp_socket = boost::beast::tcp_stream(std::move(socket))]() mutable {
                    thread_set_process_name("BEAST");

                    // Nothing may leave this detached thread; it would end the server
                    try {
                        slot->attach(tcp_socket.socket().native_handle());

                        boost::beast::flat_buffer read_buffer;
                        bool first_request = true;

                        while (tcp_socket.socket().is_open()) {
                            // Associate the socket
                            auto conn = std::make_shared<kis_net_beast_httpd_connection>(tcp_socket,
                                    read_buffer, shared_from_this());

                            // Run the connection
                            auto retain = conn->start(std::exchange(first_request, false));

                            if (retain == false)
                                break;

                            // An idle keep-alive socket holds only the pipelined bytes, if any
                            read_buffer.shrink_to_fit();
                        }
                    } catch (const std::exception& e) {
                        log_connection_thread_error(e.what());
                    } catch (...) {
                        log_connection_thread_error("unknown error");
                    }

                    try {
                        tcp_socket.socket().shutdown(boost::asio::ip::tcp::socket::shutdown_send);
                    } catch (...) {
                        ;
                    }

                    slot->detach();
                });

            conthread.detach();
        } catch (const std::system_error& e) {
            // Out of threads; the lambda, its socket and slot, are gone with the failed thread
            _MSG_ERROR("Unable to start a thread for a HTTP connection: {}", e.what());
        }
    }

    // Accept another connection
    return start_accept();
}

void kis_net_beast_httpd::start_ssl_accept() {
    if (!running)
        return;

    ssl_acceptor.async_accept(boost::asio::make_strand(Globalreg::globalreg->io),
            boost::beast::bind_front_handler(&kis_net_beast_httpd::handle_ssl_connection, shared_from_this()));
}

void kis_net_beast_httpd::handle_ssl_connection(const boost::system::error_code& ec,
        boost::asio::ip::tcp::socket socket) {

    if (!running)
        return;

    if (!ec) {
        auto slot = claim_connection(beast_peer_addr(socket));

        if (slot == nullptr) {
            beast_refuse(socket);
            return start_ssl_accept();
        }

        auto tls = std::make_shared<kis_net_beast_httpd_connection::tls_stream_t>(
                boost::beast::tcp_stream(std::move(socket)), *ssl_ctx);

        try {
            std::thread conthread([this, tls, ctx = ssl_ctx, slot = std::move(slot)]() mutable {
                    thread_set_process_name("BEAST-TLS");

                    // Nothing may leave this detached thread; it would end the server
                    try {
                        slot->attach(boost::beast::get_lowest_layer(*tls).socket().native_handle());

                        // The handshake runs on the socket's strand so a stalled client times out
                        auto hs_promise = std::make_shared<std::promise<boost::system::error_code>>();
                        auto hs_future = hs_promise->get_future();
                        boost::system::error_code hs_ec;

                        try {
                            boost::asio::post(tls->get_executor(), [tls, hs_promise]() {
                                try {
                                    boost::beast::get_lowest_layer(*tls).expires_after(
                                            kis_net_beast_httpd_connection::first_request_timeout);
                                    tls->async_handshake(boost::asio::ssl::stream_base::server,
                                            [hs_promise](const boost::system::error_code& ec) {
                                                hs_promise->set_value(ec);
                                            });
                                } catch (...) {
                                    hs_promise->set_exception(std::current_exception());
                                }
                            });

                            hs_ec = hs_future.get();
                        } catch (const std::exception&) {
                            hs_ec = boost::asio::error::operation_aborted;
                        }

                        // Plain HTTP to the HTTPS port, or a client that doesn't trust the certificate
                        if (hs_ec) {
                            slot->detach();

                            try {
                                boost::beast::get_lowest_layer(*tls).socket().close();
                            } catch (...) {
                                ;
                            }
                            return;
                        }

                        boost::beast::flat_buffer read_buffer;
                        bool first_request = true;

                        while (boost::beast::get_lowest_layer(*tls).socket().is_open()) {
                            auto conn = std::make_shared<kis_net_beast_httpd_connection>(*tls,
                                    read_buffer, shared_from_this());

                            if (conn->start(std::exchange(first_request, false)) == false)
                                break;

                            read_buffer.shrink_to_fit();
                        }
                    } catch (const std::exception& e) {
                        log_connection_thread_error(e.what());
                    } catch (...) {
                        log_connection_thread_error("unknown error");
                    }

                    try {
                        boost::beast::get_lowest_layer(*tls).socket().shutdown(boost::asio::ip::tcp::socket::shutdown_send);
                    } catch (...) {
                        ;
                    }

                    slot->detach();
                });

            conthread.detach();
        } catch (const std::system_error& e) {
            _MSG_ERROR("Unable to start a thread for a HTTPS connection: {}", e.what());
        }
    }

    return start_ssl_accept();
}

namespace {
    // json errors a malformed request causes: a parse error (1xx), a wrong type (302),
    // the wrong container for at/[]/value (304-306), an array index (401) or key (403)
    // that isn't there, or a number that doesn't fit (406)
    constexpr bool json_request_error(int id) {
        return (id >= 100 && id < 200) || id == 302 || (id >= 304 && id <= 306) ||
            id == 401 || id == 403 || id == 406;
    }

    static_assert(json_request_error(101) && json_request_error(302) && json_request_error(305) &&
            json_request_error(401) && json_request_error(403) && json_request_error(406));
    static_assert(!json_request_error(203) && !json_request_error(301) && !json_request_error(303) &&
            !json_request_error(307) && !json_request_error(316) && !json_request_error(402) &&
            !json_request_error(501));

    struct endpoint_error {
        std::string detail;
        bool client = false;
    };

    // At most max_len bytes of text with control bytes and invalid UTF-8 escaped; neither cut
    // splits a UTF-8 sequence
    std::string capped_printable(std::string_view text, size_t max_len) {
        auto n = std::min(text.size(), max_len);
        while (n > 0 && n < text.size() && (static_cast<unsigned char>(text[n]) & 0xC0) == 0x80)
            n--;

        auto r = munge_to_printable(text.data(), n);

        if (r.size() > max_len) {
            r.resize(max_len);

            while (!r.empty() && (static_cast<unsigned char>(r.back()) & 0x80)) {
                const bool lead = (static_cast<unsigned char>(r.back()) & 0xC0) == 0xC0;
                r.pop_back();
                if (lead)
                    break;
            }
        }

        return r;
    }

    // The status and text/plain type of an error reply, unless the response has already begun
    void set_error_reply(kis_net_beast_httpd_connection& con, unsigned int status) {
        try {
            con.set_status(status);
            con.set_mime_type("text/plain");
        } catch (const std::exception&) {
            ;
        }
    }

    // A request an endpoint refused (kis_net_web_request_error) is a 400 with its text, one
    // naming something that doesn't exist (kis_net_web_not_found_error) a 404, and one that
    // conflicts with the current state (kis_net_web_conflict_error) a 409, each with its
    // text; none of these texts echoes the request.  A value that didn't parse (string_parse_error,
    // from string_to_n on a path, query or form value) is a 400.  A malformed json request is
    // the client's error, 400; any other json error (such as 316, invalid UTF-8 on dump) is a
    // server fault, 500.  Neither sends the exception text.  Other exceptions are a 500 with
    // the start of their text, printable only.  Returns the detail of a json error for the
    // log, written once the caller holds no lock.
    endpoint_error write_endpoint_error(kis_net_beast_httpd_connection& con, std::ostream& os,
            const std::exception& e) {
        // Room for a datasource's open error, which the UI shows, not a reflected request
        constexpr size_t max_error_text = 512;

        if (dynamic_cast<const kis_net_web_request_error *>(&e) != nullptr) {
            set_error_reply(con, 400);
            os << "ERROR: " << e.what() << "\n";
            return {};
        }

        if (dynamic_cast<const kis_net_web_not_found_error *>(&e) != nullptr) {
            set_error_reply(con, 404);
            os << "ERROR: " << e.what() << "\n";
            return {};
        }

        if (dynamic_cast<const kis_net_web_conflict_error *>(&e) != nullptr) {
            set_error_reply(con, 409);
            os << "ERROR: " << e.what() << "\n";
            return {};
        }

        if (dynamic_cast<const string_parse_error *>(&e) != nullptr) {
            set_error_reply(con, 400);
            os << "ERROR: Invalid value in request\n";
            return {};
        }

        const auto je = dynamic_cast<const nlohmann::json::exception *>(&e);
        const bool bad_request = je != nullptr && json_request_error(je->id);

        set_error_reply(con, bad_request ? 400 : 500);

        if (je == nullptr) {
            // Only the start of it: the text of an exception from deeper code can carry input
            os << "ERROR: " << capped_printable(e.what(), max_error_text) << "\n";
            return {};
        }

        if (bad_request)
            os << "ERROR: Invalid or missing field in request\n";
        else
            os << "ERROR: Internal error handling request\n";

        constexpr size_t max_log_uri = 128;
        constexpr size_t max_log_what = 256;
        const auto uri = con.uri();

        return {fmt::format("{} {}: {}", bad_request ? 400 : 500,
                munge_to_printable(uri.data(), std::min(uri.size(), max_log_uri)),
                capped_printable(e.what(), max_log_what)), bad_request};
    }

    // At most one log line per interval per bucket, so a client can't flood the log; client
    // errors have their own bucket so they can't hide server faults
    struct endpoint_error_limiter {
        static constexpr int64_t interval_s = 10;
        std::atomic<int64_t> next_log{0};
        std::atomic<unsigned int> suppressed{0};

        // Whether to log now, and how many were suppressed since the last line
        bool admit(unsigned int& n_suppressed) {
            const int64_t now = std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::steady_clock::now().time_since_epoch()).count();
            auto next = next_log.load();

            if (now < next || !next_log.compare_exchange_strong(next, now + interval_s)) {
                suppressed++;
                return false;
            }

            n_suppressed = suppressed.exchange(0);
            return true;
        }
    };

    endpoint_error_limiter endpoint_client_error_limit;
    endpoint_error_limiter endpoint_server_error_limit;
    endpoint_error_limiter large_list_refused_limit;

    void log_endpoint_error(const endpoint_error& err) {
        if (err.detail.empty())
            return;

        unsigned int suppressed = 0;

        if (err.client) {
            if (!endpoint_client_error_limit.admit(suppressed))
                return;

            if (suppressed != 0)
                _MSG_INFO("(HTTP) Invalid JSON request to an endpoint: {} ({} more since the last report)",
                        err.detail, suppressed);
            else
                _MSG_INFO("(HTTP) Invalid JSON request to an endpoint: {}", err.detail);

            return;
        }

        if (!endpoint_server_error_limit.admit(suppressed))
            return;

        if (suppressed != 0)
            _MSG_ERROR("(HTTP) JSON error in an endpoint: {} ({} more since the last report)",
                    err.detail, suppressed);
        else
            _MSG_ERROR("(HTTP) JSON error in an endpoint: {}", err.detail);
    }

    endpoint_error_limiter generator_thread_error_limit;

    // Every request fails the same way while the server is out of threads, so rate limit it
    void log_generator_thread_error(const std::system_error& e) {
        unsigned int suppressed = 0;

        if (!generator_thread_error_limit.admit(suppressed))
            return;

        _MSG_ERROR("(HTTP) Unable to start a thread for a request, the server may be out of threads "
                "or memory: {} ({} more since the last report)", e.what(), suppressed);
    }

    endpoint_error_limiter connection_thread_error_limit;

    void log_connection_thread_error(const char *what) noexcept {
        try {
            unsigned int suppressed = 0;

            if (!connection_thread_error_limit.admit(suppressed))
                return;

            constexpr size_t max_log_what = 256;
            const auto what_v = std::string_view(what);
            auto what_p = munge_to_printable(what_v.data(), std::min(what_v.size(), max_log_what));

            if (what_p.size() > max_log_what)
                what_p.resize(max_log_what);

            _MSG_ERROR("(HTTP) Closed a connection after an unexpected error: {} ({} more since the "
                    "last report)", what_p, suppressed);
        } catch (...) {
            ;
        }
    }

    endpoint_error_limiter cross_site_refused_limit;
}

kis_net_beast_httpd_connection::kis_net_beast_httpd_connection(boost::beast::tcp_stream& socket,
        boost::beast::flat_buffer& read_buffer, std::shared_ptr<kis_net_beast_httpd> httpd) :
    httpd{httpd},
    stream_{socket},
    tls_{nullptr},
    buffer{read_buffer},
    login_valid_{false},
    first_response_write{false} {
        Globalreg::n_tracked_http_connections.fetch_add(1, std::memory_order_relaxed);
    }

kis_net_beast_httpd_connection::kis_net_beast_httpd_connection(tls_stream_t& socket,
        boost::beast::flat_buffer& read_buffer, std::shared_ptr<kis_net_beast_httpd> httpd) :
    httpd{httpd},
    stream_{socket.next_layer()},
    tls_{&socket},
    buffer{read_buffer},
    login_valid_{false},
    first_response_write{false} {
        Globalreg::n_tracked_http_connections.fetch_add(1, std::memory_order_relaxed);
    }

kis_net_beast_httpd_connection::~kis_net_beast_httpd_connection() {
    Globalreg::n_tracked_http_connections.fetch_sub(1, std::memory_order_relaxed);

    try {
        closure_cb.fire();
    } catch (...) {
        ;
    }
}

bool kis_net_beast_httpd_connection::claim_list_slot(size_t n_elements, concurrency_limit::slot& slot) {
    if (n_elements <= kis_net_beast_httpd::large_list_min)
        return true;

    auto& limit = httpd->large_list_limit();

    slot = limit.try_acquire();

    if (slot.held())
        return true;

    set_status(503);
    append_header("Retry-After", fmt::format("{}", kis_net_beast_httpd::large_list_retry_s));

    std::ostream os(&response_stream_);
    os << "ERROR: Too many large lists are being built at once; retry shortly, or request "
        "the list in pages\n";

    // Endpoints may hold a lock here, so the generator thread logs it once the endpoint returns
    list_refused_ = n_elements;

    return false;
}

void kis_net_beast_httpd_connection::log_list_refused() {
    if (list_refused_ == 0)
        return;

    unsigned int suppressed = 0;

    if (!large_list_refused_limit.admit(suppressed))
        return;

    constexpr size_t max_log_uri = 128;

    _MSG_INFO("(HTTP) Turned away a request for a list of {} ({}): the server is already building "
            "httpd.limits.large_lists={} large lists ({} more turned away since the last report)",
            list_refused_, munge_to_printable(uri_.data(), std::min(uri_.size(), max_log_uri)),
            httpd->large_list_limit().max(), suppressed);
}

void kis_net_beast_httpd_connection::set_status(unsigned int status) {
    if (first_response_write)
        throw std::runtime_error("tried to set status connection already in progress");

    response.result(status);
}

void kis_net_beast_httpd_connection::set_status(boost::beast::http::status status) {
    if (first_response_write)
        throw std::runtime_error("tried to set status connection already in progress");

    response.result(status);
}

void kis_net_beast_httpd_connection::set_mime_type(const std::string& type) {
    if (first_response_write)
        throw std::runtime_error("tried to set mime type of connection already in progress");

    response.set(boost::beast::http::field::content_type, type);
}

void kis_net_beast_httpd_connection::set_target_file(const std::string& fname) {
    if (first_response_write)
        throw std::runtime_error("tried to set file target on connection already in progress");

    // Filenames can come from the URI; keep only plain characters in the header
    std::string safe;
    for (auto c : fname.substr(0, 128))
        safe += (isalnum(static_cast<unsigned char>(c)) || c == '.' || c == '-' || c == '_' || c == ':') ? c : '_';

    if (safe.empty() || safe[0] == '.')
        safe = "kismet" + safe;

    response.set(boost::beast::http::field::content_disposition,
            fmt::format("attachment; filename=\"{}\"", safe));
}

void kis_net_beast_httpd_connection::clear_timeout() {
    // Called from the endpoint thread; the stream timer is only touched on its strand
    timeout_cleared_ = true;
}

void kis_net_beast_httpd_connection::append_header(const std::string& header, const std::string& value) {
    if (first_response_write)
        throw std::runtime_error("tried to set a header on a connection already in progress");

    // Proxied helpers supply these; a CR or LF would split the response
    if (header.find_first_of("\r\n\0:", 0, 4) != std::string::npos ||
            value.find_first_of("\r\n\0", 0, 3) != std::string::npos)
        throw std::runtime_error("invalid character in http header");

    response.set(header, value);
}

bool kis_net_beast_httpd_connection::check_login(
        const boost::beast::http::request<boost::beast::http::string_body>& hdr) {
    // Extract the auth cookie
    auto cookie_h = hdr.find(boost::beast::http::field::cookie);
    if (cookie_h != hdr.end()) {
        if (!httpd->decode_cookies(cookie_h->value(), cookies_))
            return false;

        auto auth_cookie_k = cookies_.find(httpd->auth_cookie());
        if (auth_cookie_k == cookies_.end())
            auth_cookie_k = cookies_.find(httpd->AUTH_COOKIE);
        if (auth_cookie_k != cookies_.end()) {
            auth_token_ = auth_cookie_k->second;
            login_source_ = login_source::cookie;
        }
    }

    // Websockets can't set headers, so a client on another origin passes its token in the
    // URI; it wins over a cookie, which may be another server's on the same host
    auto uri_cookie_k = http_variables_.find(httpd->AUTH_COOKIE);
    if (uri_cookie_k != http_variables_.end()) {
        auth_token_ = uri_cookie_k->second;
        login_source_ = login_source::uri_token;
    }

    // An API token given as a bearer token, by clients that can't rely on the cookie
    auto bearer_h = hdr.find(boost::beast::http::field::authorization);
    if (bearer_h != hdr.end() && bearer_h->value().starts_with("Bearer ")) {
        auth_token_ = static_cast<std::string>(bearer_h->value().substr(7));
        login_source_ = login_source::bearer;
    }

    auto auth_t = httpd->check_auth_token(auth_token_);
    if (auth_t != nullptr) {
        login_valid_ = true;
        login_role_ = auth_t->role();
    } else {
        login_source_ = login_source::none;

        // _MSG_INFO("(DEBUG) {} {} had auth {} but isn't valid", verb_, uri_, auth_token_);

        // Never echo an unvalidated client token back in Set-Cookie
        auth_token_.clear();

        // A Basic user:password wins over URI credentials; any other Authorization (a stale
        // Bearer token, another scheme) is as if there were none
        std::optional<kis_httpd_decode::basic_credentials> basic;
        auto auth_h = hdr.find(boost::beast::http::field::authorization);
        if (auth_h != hdr.end())
            basic = kis_httpd_decode::basic_auth(std::string_view(auth_h->value().data(), auth_h->value().size()));

        if (basic.has_value()) {
            password_kind_ = kis_net_beast_httpd::password_kind::basic;

            // Refused before it's counted, so another site can't use up the lockout
            if (check_password_site(hdr, *password_kind_) == password_site::refused) {
                cross_site_password_ = true;
                return true;
            }

            // Basic auth *always* grants us the login role and overrides a session check
            login_valid_ = httpd->check_password_login(beast_peer_addr(stream_.socket()),
                    *password_kind_, basic->user, basic->password, login_retry_after_) ==
                kis_net_beast_httpd::password_login::valid;

            if (login_valid_) {
                login_role_ = kis_net_beast_httpd::LOGON_ROLE;
                login_source_ = login_source::basic;

                // If we have a valid pw login and no, or an invalid, auth token, create one
                // auth_token_ = httpd->create_or_find_auth("web logon", httpd->LOGON_ROLE, time(0) + (60*60*24));
                auth_token_ = httpd->create_jwt_auth("web logon", httpd->LOGON_ROLE, time(0) + (60*60*24));
            }
        } else {
            auto uri_user_k = http_variables_.find("user");
            auto uri_pass_k = http_variables_.find("password");

            if (uri_user_k != http_variables_.end() && uri_pass_k != http_variables_.end()) {
                // Remote capture helpers log in on a websocket; its own lockout keeps a page's
                // <img> URI passwords from locking them out
                password_kind_ = boost::beast::websocket::is_upgrade(hdr) ?
                    kis_net_beast_httpd::password_kind::websocket : kis_net_beast_httpd::password_kind::uri;

                // An empty password too: once a login is set it's a counted failure
                const auto site = check_password_site(hdr, *password_kind_);
                if (site == password_site::refused) {
                    cross_site_password_ = true;
                    return true;
                }

                tls_helper_password_ = site == password_site::tls_helper;

                login_valid_ = httpd->check_password_login(beast_peer_addr(stream_.socket()),
                        *password_kind_, uri_user_k->second, uri_pass_k->second, login_retry_after_) ==
                    kis_net_beast_httpd::password_login::valid;

                if (login_valid_) {
                    login_role_ = kis_net_beast_httpd::LOGON_ROLE;

                    // An empty password only matches before first-run setup, so any site can send it
                    login_source_ = uri_pass_k->second.empty() ? login_source::none : login_source::uri_password;

                    // auth_token_ = httpd->create_or_find_auth("web logon", httpd->LOGON_ROLE, time(0) + (60*60*24));
                    auth_token_ = httpd->create_jwt_auth("web logon", httpd->LOGON_ROLE, time(0) + (60*60*24));
                }
            }
        }
    }

    return true;
}

bool kis_net_beast_httpd_connection::close_with_error(boost::beast::http::status status,
        unsigned int version, std::string_view title, std::string_view text, bool drain) {
    boost::beast::http::response<boost::beast::http::string_body> res{status, version};

    res.set(boost::beast::http::field::server, "Kismet");
    res.set(boost::beast::http::field::content_type, "text/html");
    res.set(boost::beast::http::field::connection, "close");
    res.body() = fmt::format("<html><head><title>{}</title></head><body><h1>{}</h1><br><p>{}</p>"
            "</body></html>\n", title, title, text);
    res.prepare_payload();

    append_cors_headers(res);

    // Closed either way, so a write error changes nothing
    write_string_response(res);

    if (drain)
        return close_and_drain();

    return do_close();
}

bool kis_net_beast_httpd_connection::close_after_read_error(const boost::beast::error_code& ec) {
    // The version is beast's default 1.1 unless the start line was parsed
    const auto version = parser_->get().version();

    switch (read_error_reply_for(ec)) {
        case read_error_reply::bad_request:
            return close_with_error(boost::beast::http::status::bad_request, version,
                    bad_request_title, bad_request_text, true);
        case read_error_reply::header_too_large:
            return close_with_error(boost::beast::http::status::request_header_fields_too_large, version,
                    header_too_large_title, header_too_large_text, true);
        case read_error_reply::body_too_large:
            return close_with_error(boost::beast::http::status::payload_too_large, version,
                    body_too_large_title, body_too_large_text, true);
        case read_error_reply::close:
            break;
    }

    return do_close();
}

bool kis_net_beast_httpd_connection::close_and_drain() {
    // Bytes left unread at the close make the kernel send a reset, which can throw away the
    // reply before a client still sending its request reads it
    constexpr size_t max_drain_bytes = 4 * 1024 * 1024;
    constexpr auto max_drain_time = std::chrono::seconds(1);

    do_close();

    std::array<char, 4096> scratch;
    const auto deadline = std::chrono::steady_clock::now() + max_drain_time;
    size_t drained = 0;

    while (drained < max_drain_bytes) {
        const auto left = deadline - std::chrono::steady_clock::now();
        if (left <= std::chrono::steady_clock::duration::zero())
            break;

        auto read_promise = std::make_shared<std::promise<std::pair<boost::beast::error_code, size_t>>>();
        auto read_future = read_promise->get_future();

        try {
            // The stream's timer ends the read by the deadline, so the wait is bounded; the
            // raw stream is read under TLS too, as nothing more is decrypted
            boost::asio::post(stream_.get_executor(), [this, read_promise, left, &scratch]() {
                try {
                    stream_.expires_after(left);
                    stream_.async_read_some(boost::asio::buffer(scratch),
                            [read_promise](boost::beast::error_code ec, std::size_t n) {
                                read_promise->set_value({ec, n});
                            });
                } catch (...) {
                    read_promise->set_exception(std::current_exception());
                }
            });

            const auto [ec, n] = read_future.get();
            if (ec)
                break;

            drained += n;
        } catch (const std::exception&) {
            break;
        }
    }

    return false;
}

bool kis_net_beast_httpd_connection::close_with_handler_error() {
    // Room for the longest text write_endpoint_error writes
    constexpr size_t max_reply_text = 1024;

    std::string text;
    char *data = nullptr;
    size_t sz = 0;

    while (text.size() < max_reply_text && (sz = response_stream_.get(&data)) > 0) {
        text.append(data, std::min(sz, max_reply_text - text.size()));
        response_stream_.consume(sz);
    }

    boost::beast::http::response<boost::beast::http::string_body> res{response.result(), request_.version()};

    res.set(boost::beast::http::field::server, "Kismet");
    res.set(boost::beast::http::field::content_type, "text/plain");
    res.set(boost::beast::http::field::connection, "close");
    res.body() = std::move(text);
    res.prepare_payload();

    append_cors_headers(res);

    // Closed either way, so a write error changes nothing
    write_string_response(res);

    return do_close();
}

namespace {
    template<class Request, class Field>
    std::optional<std::string_view> request_header(const Request& hdr, Field field) {
        auto h = hdr.find(field);
        if (h == hdr.end())
            return std::nullopt;
        return std::string_view(h->value().data(), h->value().size());
    }
}

bool kis_net_beast_httpd_connection::foreign_site(
        const boost::beast::http::request<boost::beast::http::string_body>& hdr) const {
    const auto origin = request_header(hdr, boost::beast::http::field::origin);
    const auto host = request_header(hdr, boost::beast::http::field::host);
    const auto site = kis_httpd_decode::classify_site(request_header(hdr, "Sec-Fetch-Site"), origin,
            tls_ != nullptr ? "https" : "http", host.value_or(std::string_view{}));

    if (site != kis_httpd_decode::request_site::foreign)
        return false;

    if (origin.has_value() && httpd->allow_cors() && !httpd->allowed_cors_referrer().empty() &&
            kis_httpd_decode::same_origin(*origin, httpd->allowed_cors_referrer()))
        return false;

    return true;
}

kis_net_beast_httpd_connection::password_site kis_net_beast_httpd_connection::check_password_site(
        const boost::beast::http::request<boost::beast::http::string_body>& hdr,
        kis_net_beast_httpd::password_kind kind) const {
    if (!foreign_site(hdr))
        return password_site::checked;

    // libwebsockets 4.3 helpers send an http:// Origin over TLS too, and no Sec-Fetch-Site;
    // basic auth has no such client
    if (tls_ != nullptr && kind == kis_net_beast_httpd::password_kind::websocket &&
            !request_header(hdr, "Sec-Fetch-Site").has_value()) {
        const auto origin = request_header(hdr, boost::beast::http::field::origin);
        const auto host = request_header(hdr, boost::beast::http::field::host);

        if (origin.has_value() && host.has_value() && kis_httpd_decode::helper_websocket_origin(*origin, *host))
            return password_site::tls_helper;
    }

    return password_site::refused;
}

bool kis_net_beast_httpd_connection::refuse_cross_site(
        const boost::beast::http::request<boost::beast::http::string_body>& hdr,
        kis_net_route_effect effect) {
    using boost::beast::http::verb;

    const auto method = hdr.method();
    const bool safe_method = method == verb::get || method == verb::head || method == verb::options;

    if (safe_method && effect == kis_net_route_effect::read_only && !boost::beast::websocket::is_upgrade(hdr))
        return false;

    // Another site can't send a token it doesn't have; the UI on another server uses these.
    // A URI password from another site was refused before it was checked, so a valid one here
    // is a remote capture helper's (check_password_site)
    if (login_valid_ && (login_source_ == login_source::bearer || login_source_ == login_source::uri_token ||
                login_source_ == login_source::uri_password))
        return false;

    if (!foreign_site(hdr))
        return false;

    const auto origin = request_header(hdr, boost::beast::http::field::origin);

    unsigned int suppressed = 0;

    if (cross_site_refused_limit.admit(suppressed)) {
        constexpr size_t max_log_origin = 128;
        constexpr size_t max_log_uri = 128;
        constexpr size_t max_log_method = 16;
        const auto origin_v = origin.value_or("(none)");
        const auto method_v = hdr.method_string();
        auto origin_p = munge_to_printable(origin_v.data(), std::min(origin_v.size(), max_log_origin));
        auto uri_p = munge_to_printable(uri_.data(), std::min(uri_.size(), max_log_uri));
        auto method_p = munge_to_printable(method_v.data(), std::min(method_v.size(), max_log_method));

        if (origin_p.size() > max_log_origin)
            origin_p.resize(max_log_origin);
        if (uri_p.size() > max_log_uri)
            uri_p.resize(max_log_uri);
        if (method_p.size() > max_log_method)
            method_p.resize(max_log_method);

        _MSG_INFO("(HTTP) Refused a {} request for {} from another site (origin {}) from {}; if this "
                "is a proxy or another UI, see httpd.cors.allowed_origin ({} more since the last report)",
                method_p, uri_p, origin_p,
                beast_peer_addr(stream_.socket()), suppressed);
    }

    return true;
}

bool kis_net_beast_httpd_connection::start(bool first_request) {
    // The body limit is set once the headers are read and the route and login are known
    parser_.emplace();
    parser_->body_limit(boost::none);

    // The stream and its timer must be accessed through the socket's strand.
    // The connection thread waits while the asynchronous read is in progress.
    auto read_request = [this, first_request](bool header_only) -> boost::beast::error_code {
        auto read_promise = std::make_shared<std::promise<boost::beast::error_code>>();
        auto read_future = read_promise->get_future();

        const auto timeout = header_only && first_request ? first_request_timeout : request_read_timeout;

        try {
            boost::asio::post(stream_.get_executor(), [this, read_promise, header_only, timeout]() {
                try {
                    stream_.expires_after(timeout);
                    io([&](auto& s) {
                        auto done = [read_promise](boost::beast::error_code ec, std::size_t) {
                            read_promise->set_value(ec);
                        };

                        if (header_only)
                            boost::beast::http::async_read_header(s, buffer, *parser_, done);
                        else
                            boost::beast::http::async_read(s, buffer, *parser_, done);
                    });
                } catch (...) {
                    read_promise->set_exception(std::current_exception());
                }
            });

            return read_future.get();
        } catch (const std::exception&) {
            // Also handle failures to schedule or initiate the read.
            return boost::asio::error::operation_aborted;
        }
    };

    // The headers come first, so a route can take a larger body once its login is checked
    if (const auto ec = read_request(true); ec)
        return close_after_read_error(ec);

    const auto& hdr = parser_->get();

    uri_ = hdr.target();
    verb_ = hdr.method();

    httpd->strip_uri_prefix(uri_);
    auto decoded_uri = httpd->decode_get_variables(uri_, http_variables_);

    if (!decoded_uri.has_value())
        return close_with_error(boost::beast::http::status::bad_request, hdr.version(),
                "400 Too many variables", "The request has too many query variables.");

    // Fix any double-slashes which will break the parser/splitter
    auto trimmed_uri = kis_httpd_decode::collapse_slashes(*decoded_uri);

    httpd->map_legacy_uri(trimmed_uri);

    uri_storage_ = std::move(trimmed_uri);
    uri_ = boost::beast::string_view(uri_storage_);

    // Process close headers - http 1.0 always closes unless keepalive, 1.1 never closes unless specified
    bool client_req_close = false;

    if (hdr.version() == 10)
        client_req_close = true;

    auto client_connection_h = hdr.find(boost::beast::http::field::connection);
    if (client_connection_h != hdr.end()) {
        auto connection_decode = httpd->decode_uri(client_connection_h->value(), true);

        if (hdr.version() == 10 && connection_decode == "keep-alive") {
            client_req_close = false;
            response.set(boost::beast::http::field::connection, "keep-alive");
        }

        if (connection_decode == "close") {
            client_req_close = true;
        }
    }

    bool cors_preflight = hdr.method() == boost::beast::http::verb::options && httpd->allow_cors();
    std::shared_ptr<kis_net_beast_route> route;
    size_t body_limit = default_body_limit;

    if (!cors_preflight) {
        if (!check_login(hdr))
            return close_with_error(boost::beast::http::status::bad_request, hdr.version(),
                    "400 Too many cookies", "The request has too many cookies.");

        // The password wasn't checked and gives no login; a read-only GET or HEAD goes on
        // without it, anything else is refused before the body is read.  Websockets count as
        // changing state.
        if (cross_site_password_ && password_kind_.has_value()) {
            httpd->log_cross_site_password(beast_peer_addr(stream_.socket()), *password_kind_,
                    request_header(hdr, boost::beast::http::field::origin));

            const auto method = hdr.method();
            if ((method != boost::beast::http::verb::get && method != boost::beast::http::verb::head) ||
                    boost::beast::websocket::is_upgrade(hdr))
                return close_with_error(boost::beast::http::status::forbidden, hdr.version(),
                        cross_site_refused_title, cross_site_password_text);
        }

        // A password from an address locked out for its kind wasn't checked; refuse it without
        // reading the body, before the cross-site check so an allowed helper sees the lockout
        if (login_retry_after_.count() > 0 && password_kind_.has_value()) {
            boost::beast::http::response<boost::beast::http::string_body>
                res{boost::beast::http::status::too_many_requests, hdr.version()};

            res.set(boost::beast::http::field::server, "Kismet");
            res.set(boost::beast::http::field::content_type, "text/html");
            res.set(boost::beast::http::field::connection, "close");
            res.set(boost::beast::http::field::retry_after, fmt::format("{}", login_retry_after_.count()));
            res.body() = fmt::format("<html><head><title>429 Too many login failures</title></head><body>"
                    "<h1>429 Too many login failures</h1><br><p>Too many wrong {} passwords came from this "
                    "address; try again later.</p></body></html>\n",
                    kis_net_beast_httpd::password_kind_text(*password_kind_));
            res.prepare_payload();

            append_cors_headers(res);

            // Closed either way, so a write error changes nothing
            write_string_response(res);

            return do_close();
        }

        // A remote capture helper over TLS let through check_password_site with a wrong
        // password; the cross-site refusal below would call it a 403
        if (tls_helper_password_ && !login_valid_)
            return close_with_error(boost::beast::http::status::unauthorized, hdr.version(),
                    login_required_title, login_required_text);

        // Before the body is read or any route runs, first-run setup included; GET to a route
        // that changes state is checked once the route is known
        if (refuse_cross_site(hdr, kis_net_route_effect::read_only))
            return close_with_error(boost::beast::http::status::forbidden, hdr.version(),
                    cross_site_refused_title, cross_site_refused_text);

        // Only a route's own logins get its larger body limit
        if (!boost::beast::websocket::is_upgrade(hdr)) {
            route = httpd->find_endpoint(shared_from_this());

            if (cross_site_password_ && route != nullptr && route->effect() == kis_net_route_effect::changes_state &&
                    route->match_verb(verb_))
                return close_with_error(boost::beast::http::status::forbidden, hdr.version(),
                        cross_site_refused_title, cross_site_password_text);

            if (route != nullptr && route->effect() == kis_net_route_effect::changes_state &&
                    route->match_verb(verb_) && refuse_cross_site(hdr, route->effect()))
                return close_with_error(boost::beast::http::status::forbidden, hdr.version(),
                        cross_site_refused_title, cross_site_refused_text);

            if (route != nullptr && route->body_limit() > 0 && route->match_verb(verb_) &&
                    route->match_role(login_valid_, login_role_))
                body_limit = route->body_limit();
        }
    }

    // A chunked body is checked against the limit as it's read, but a Content-Length only
    // while the headers are, so that is checked here
    parser_->body_limit(body_limit);

    auto content_len = parser_->content_length();
    if (content_len.has_value() && *content_len > body_limit)
        return close_with_error(boost::beast::http::status::payload_too_large, hdr.version(),
                body_too_large_title, body_too_large_text, true);

    if (const auto ec = read_request(false); ec)
        return close_after_read_error(ec);

    // hdr is gone after this
    request_ = boost::beast::http::request<boost::beast::http::string_body>(parser_->release());

    // Handle CORS before auth and route finding; always returns
    if (request_.method() == boost::beast::http::verb::options && httpd->allow_cors()) {
        response.result(boost::beast::http::status::ok);

        std::string uri_rewrite = "";
        append_common_headers(response, uri_rewrite);

        response.set(boost::beast::http::field::content_length, "0");

        boost::beast::http::response_serializer<boost::beast::http::buffer_body,
            boost::beast::http::fields> sr{response};

        boost::system::error_code error;
        error = write_chunked_header(sr);

        if (error)
            return do_close();

        // Send the completion record for the chunked response
        response.body().data = nullptr;
        response.body().size = 0;
        response.body().more = false;

        error = write_chunked(sr);

        if (error || client_req_close)
            return do_close();

        return true;
    }

    if (boost::beast::websocket::is_upgrade(request_)) {
        // All websockets must be authenticated, and are resolved in their own routing table
        auto route = httpd->find_websocket_endpoint(shared_from_this());

        if (route == nullptr) {
            boost::beast::http::response<boost::beast::http::string_body>
                res{boost::beast::http::status::not_found, request_.version()};

            res.set(boost::beast::http::field::server, "Kismet");
            res.set(boost::beast::http::field::content_type, "text/html");
            res.body() =
                std::string(fmt::format("<html><head><title>404 not found</title></head>"
                            "<body><h1>404 Not Found</h1><br>"
                            "<p>Could not find <code>{}</code></p></body></html>\n",
                            httpd->escape_html(static_cast<std::string>(uri_))));
            res.prepare_payload();

            append_cors_headers(res);

            boost::system::error_code error;

            error = write_string_response(res);

            return do_close();
        }

        if (!route->match_role(login_valid_, login_role_)) {
            boost::beast::http::response<boost::beast::http::string_body>
                res{boost::beast::http::status::unauthorized, request_.version()};

            res.set(boost::beast::http::field::server, "Kismet");
            res.set(boost::beast::http::field::content_type, "text/html");
            res.body() = std::string("<html><head><title>401 Permission denied</title></head><body>"
                    "<h1>401 Permission denied</h1><br><p>This resource requires a login or session "
                    "token.</p></body></html>\n");
            res.prepare_payload();

            append_cors_headers(res);

            boost::system::error_code error;

            error = write_string_response(res);

            return do_close();
        }

        const auto ws_addr = beast_peer_addr(stream_.socket());

        if (!httpd->claim_websocket(ws_addr)) {
            boost::beast::http::response<boost::beast::http::string_body>
                res{boost::beast::http::status::service_unavailable, request_.version()};

            res.set(boost::beast::http::field::server, "Kismet");
            res.set(boost::beast::http::field::content_type, "text/html");
            res.body() = std::string("<html><head><title>503 Too many websockets</title></head><body>"
                    "<h1>503 Too many websockets</h1><br><p>The server has too many open "
                    "websockets.</p></body></html>\n");
            res.prepare_payload();

            append_cors_headers(res);

            boost::system::error_code error;

            error = write_string_response(res);

            return do_close();
        }

        struct ws_slot {
            std::shared_ptr<kis_net_beast_httpd> httpd;
            std::string addr;
            ~ws_slot() { httpd->release_websocket(addr); }
        } slot{httpd, ws_addr};

        boost::beast::get_lowest_layer(stream_).expires_never();

        route->invoke(shared_from_this());

        // The handler threw before it took the stream; write_endpoint_error set the status
        if (!stream_released_ && response.result_int() >= 400)
            return close_with_handler_error();

        return do_close();
    }

    if (route != nullptr) {
        if (!route->match_verb(verb_)) {
            boost::beast::http::response<boost::beast::http::string_body>
                res{boost::beast::http::status::method_not_allowed, request_.version()};

            res.set(boost::beast::http::field::server, "Kismet");
            res.set(boost::beast::http::field::content_type, "text/html");
            res.body() = std::string("<html><head><title>405 Incorrect method</title></head><body><h1>405 Incorrect method</h1><br><p>This method is not valid for this resource.</p></body></html>\n");
            res.prepare_payload();

            append_cors_headers(res);

            boost::system::error_code error;

            error = write_string_response(res);

            if (error || client_req_close)
                return do_close();

            return true;
        }

        if (!route->match_role(login_valid_, login_role_)) {
            boost::beast::http::response<boost::beast::http::string_body>
                res{boost::beast::http::status::unauthorized, request_.version()};

            // We don't generally want to send a WWW-Authorize header because it makes browsers prompt for logins
            // which interrupts the UI, and curl handles it fine - but wget will not send the auth until it gets
            // a 401 with a WWW-Authorize then it repeats the request
            auto ua_h = request_.find(boost::beast::http::field::user_agent);
            if (ua_h != request_.end()) {
                auto ua = httpd->decode_uri(ua_h->value(), true);

                if (ua.starts_with("Wget")) {
                    res.set(boost::beast::http::field::www_authenticate, "Basic realm=Kismet");
                }
            }

            res.set(boost::beast::http::field::server, "Kismet");
            res.set(boost::beast::http::field::content_type, "text/html");
            res.body() = std::string("<html><head><title>401 Permission denied</title></head><body><h1>401 Permission denied</h1><br><p>This resource requires a login or session token.</p></body></html>\n");
            res.prepare_payload();

            append_cors_headers(res);

            boost::system::error_code error;

            error = write_string_response(res);

            if (error || client_req_close)
                return do_close();

            return true;
        }
    } else if (route == nullptr) {
        using serve_result = kis_net_beast_httpd::serve_result;

        auto served = serve_result::not_found;

        // Static files and the fallback content are GET/HEAD only; other methods 404
        if (verb_ == boost::beast::http::verb::get || verb_ == boost::beast::http::verb::head) {
            served = httpd->serve_file(shared_from_this());

            if (served == serve_result::not_found && httpd->redirect_unknown())
                served = httpd->serve_file(shared_from_this(), httpd->redirect_unknown_target());
        }

        if (served == serve_result::failed)
            return do_close();

        // If we still didn't serve content, 404
        if (served == serve_result::not_found) {
            boost::beast::http::response<boost::beast::http::string_body>
                res{boost::beast::http::status::not_found, request_.version()};

            res.set(boost::beast::http::field::server, "Kismet");
            res.set(boost::beast::http::field::content_type, "text/html");
            res.body() =
                std::string(fmt::format("<html><head><title>404 not found</title></head>"
                            "<body><h1>404 Not Found</h1><br>"
                            "<p>Could not find <code>{}</code></p></body></html>\n",
                            httpd->escape_html(static_cast<std::string>(uri_))));
            res.prepare_payload();

            append_cors_headers(res);

            boost::system::error_code error;

            error = write_string_response(res);

            if (error || client_req_close)
                return do_close();

            return true;
        }

        if (client_req_close)
            return do_close();

        return true;
    }

    append_common_headers(response, uri_);

    if (request_.method() == boost::beast::http::verb::post) {
        // Handle POST data fields
        http_post = request_.body();

        auto content_type = request_[boost::beast::http::field::content_type];

        if (kis_httpd_decode::is_media_type(content_type, "application/x-www-form-urlencoded")) {
            if (!httpd->decode_variables(http_post, http_variables_, true))
                return close_with_error(boost::beast::http::status::bad_request, request_.version(),
                        "400 Too many variables", "The request has too many form variables.");

            auto j_k = http_variables_.find("json");
            if (j_k != http_variables_.end()) {
                try {
                    std::stringstream ss(j_k->second);
                    ss >> json_;
                } catch (std::exception& e) {
                    ;
                }
            }
        } else if (kis_httpd_decode::is_media_type(content_type, "application/json")) {
            try {
                json_ = nlohmann::json::parse(http_post.data());
            } catch (std::exception& e) {
                ;
            }
        }
    }

    response.result(boost::beast::http::status::ok);
    response.set(boost::beast::http::field::transfer_encoding, "chunked");

    // Create the chunked response serializer
    boost::beast::http::response_serializer<boost::beast::http::buffer_body,
        boost::beast::http::fields> sr{response};


    // Spawn the generator thread
    auto generator_launched = std::promise<void>();
    auto generator_ft = generator_launched.get_future();

    // Nothing may leave this detached thread; it would end the server
    auto generator = [this, route, generator_launched = std::move(generator_launched),
            self = shared_from_this()]() mutable {
        thread_set_process_name("BEAST-WAIT");

        generator_launched.set_value();

        try {
            route->invoke(self);
        } catch (const std::exception& e) {
            try {
                std::ostream os(&response_stream_);
                log_endpoint_error(write_endpoint_error(*this, os, e));
            } catch (...) {
                ;
            }
        } catch (...) {
            try {
                set_status(500);
                set_mime_type("text/plain");
            } catch (...) {
                ;
            }

            std::ostream os(&response_stream_);
            os << "ERROR: unknown error";
        }

        try {
            log_list_refused();
        } catch (...) {
            ;
        }

        try {
            response_stream_.complete();
        } catch (...) {
            ;
        }
    };

    try {
        std::thread tr(std::move(generator));
        tr.detach();
    } catch (const std::system_error& e) {
        log_generator_thread_error(e);

        return close_with_error(boost::beast::http::status::service_unavailable, request_.version(),
                "503 Server busy", "The server could not start this request; try again shortly.");
    }

    generator_ft.wait();

    boost::system::error_code error;
    while (future_chainbuf_pending(response_stream_)) {
        auto sz = response_stream_.size();

        if (sz) {
            // Write the headers once we have body content
            if (!first_response_write) {
                error = write_chunked_header(sr);

                if (error) {
                    // _MSG_ERROR("(DEBUG) {} {} - Error writing headers - {}", verb_, uri_, error.message());
                    return do_close();
                }
            }

            // we no longer accept header modifiers
            first_response_write = true;

            char *body_data;
            auto chunk_sz = response_stream_.get(&body_data);

            response.body().data = (void *) body_data;
            response.body().size = chunk_sz;
            response.body().more = true;

            error = write_chunked(sr);

            response_stream_.consume(chunk_sz);

            // _MSG_INFO("(DEBUG) {} {} - Consumed {}/{} running {}", verb_, uri_, sz, response_stream_.size(), response_stream_.running());

            if (error == boost::beast::http::error::need_buffer) {
                // Beast returns 'need_buffer' when it's completed writing a buffer, configure
                // as a non-error
                error = {};
            } else if (error) {
                // _MSG_INFO("(DEBUG) {} {} - chunk write error {}", verb_, uri_, error.message());
                response_stream_.cancel();
                return do_close();
            }
        }

        // If the buffer has any pending data, regardless of error or completeness,
        // this will instantly return, otherwise it will stall waiting for it to be
        // populated.  A large response can take seconds to build before its first byte,
        // and with nothing to write a client that gave up is never noticed, so look for it
        // while waiting; the generator sees the cancel and stops.  Leaving it because the
        // generator completed goes back to the check above, which drains what it left.
        while (response_stream_.wait_for(peer_check_interval) == 0 && response_stream_.running()) {
            if (socket_peer_closed(stream_.socket().native_handle())) {
                response_stream_.cancel();
                return do_close();
            }
        }
    }

    // _MSG_INFO("(DEBUG) {} {} - Out of buffer poll loop, remaining {}, running {}", verb_, uri_, response_stream_.size(), response_stream_.running());

    // Send the completion record for the chunked response
    response.body().data = nullptr;
    response.body().size = 0;
    response.body().more = false;

    error = write_chunked(sr);

    if (error) {
        // _MSG_INFO("(DEBUG) {} {} - Error writing conclusion of stream: {}", verb_, uri_, error.message());
        return do_close();
    }

    if (client_req_close)
        return do_close();

    return true;
}

bool kis_net_beast_httpd_connection::do_close() {
    closure_cb.fire();

    try {
        stream_.socket().shutdown(boost::asio::ip::tcp::socket::shutdown_send);
    } catch (const std::exception& e) {
        ;
    }

    return false;
}
void kis_net_web_tracked_endpoint::handle_request(std::shared_ptr<kis_net_beast_httpd_connection> con) {
    kis_unique_lock<kis_mutex> lk(mutex, std::defer_lock, "tracked endpoint");

    if (use_mutex)
        lk.lock();

    // Requests queue on the endpoint mutex; one whose client left while it waited is done
    if (con->cancelled())
        return;

    std::ostream os(&con->response_stream());
    endpoint_error error_detail;
    concurrency_limit::slot list_slot;

    try {
        auto output_content = std::shared_ptr<tracker_element>();
        auto rename_map = Globalreg::new_from_pool<tracker_element_serializer::rename_map>();

        if (content == nullptr && generator == nullptr) {
            con->set_status(500);
            os << "Invalid request:  No backing content or generator\n";
            return;
        }

        if (generator != nullptr)
            output_content = generator(con);
        else
            output_content = content;

        if (pre_func)
            pre_func(output_content);

        std::shared_ptr<tracker_element> summary;

        if (output_content != nullptr && output_content->get_type() == tracker_type::tracker_vector) {
            // Summarized one element at a time, as summarize_with_json would, so a list whose
            // client has gone away stops early
            auto in_vec = std::static_pointer_cast<tracker_element_vector>(output_content);

            if (!con->claim_list_slot(in_vec->size(), list_slot))
                return;

            const auto summary_vec = con->summary_fields();
            auto out_vec = Globalreg::new_from_pool<tracker_element_vector>();
            out_vec->reserve(in_vec->size());

            for (const auto& i : *in_vec) {
                if (con->cancelled())
                    return;

                out_vec->push_back(summarize_tracker_element(i, summary_vec, rename_map));
            }

            summary = out_vec;
        } else {
            summary = con->summarize_with_json(output_content, rename_map);
        }

        // A cancelled stream throws out of the serializer instead of writing the rest
        os.exceptions(std::ios::badbit);

        Globalreg::globalreg->entrytracker->serialize(static_cast<std::string>(con->uri()), os,
                summary, rename_map);

        os.flush();

        if (post_func)
            post_func(output_content);

    } catch (const future_chainbuf::cancelled_error&) {
        // The client went away part way through; there's no one to tell
        ;
    } catch (const std::exception& e) {
        error_detail = write_endpoint_error(*con, os, e);
    }

    if (use_mutex)
        lk.unlock();

    log_endpoint_error(error_detail);
}

void kis_net_web_function_endpoint::handle_request(std::shared_ptr<kis_net_beast_httpd_connection> con) {
    kis_unique_lock<kis_mutex> lk(mutex, std::defer_lock, "function endpoint");
    endpoint_error error_detail;

    if (use_mutex)
        lk.lock();

    try {
        if (pre_func != nullptr)
            pre_func();

        function(con);

        if (post_func != nullptr)
            post_func();
    } catch (const future_chainbuf::cancelled_error&) {
        // The client went away part way through; there's no one to tell
        ;
    } catch (const std::exception& e) {
        std::ostream os(&con->response_stream());
        error_detail = write_endpoint_error(*con, os, e);
    }

    if (use_mutex)
        lk.unlock();

    log_endpoint_error(error_detail);
}

namespace {
    // Reformat compact JSON from the v2 serializer without re-parsing it, so string contents
    // (which may not be valid UTF-8) pass through unchanged
    void json_v2_pretty(const std::string& in, std::ostream& os) {
        int depth = 0;
        bool in_str = false;
        bool esc = false;

        auto newline = [&os](int d) {
            os << '\n';
            for (int i = 0; i < d; i++)
                os << "    ";
        };

        for (size_t i = 0; i < in.size(); i++) {
            const char c = in[i];

            if (in_str) {
                os << c;

                if (esc)
                    esc = false;
                else if (c == '\\')
                    esc = true;
                else if (c == '"')
                    in_str = false;

                continue;
            }

            switch (c) {
                case '"':
                    in_str = true;
                    os << c;
                    break;
                case '{':
                case '[':
                    os << c;
                    if (i + 1 < in.size() && (in[i + 1] == '}' || in[i + 1] == ']')) {
                        os << in[++i];
                        break;
                    }
                    newline(++depth);
                    break;
                case '}':
                case ']':
                    depth = std::max(depth - 1, 0);
                    newline(depth);
                    os << c;
                    break;
                case ',':
                    os << c;
                    newline(depth);
                    break;
                case ':':
                    os << ": ";
                    break;
                case ' ':
                case '\t':
                case '\r':
                case '\n':
                    break;
                default:
                    os << c;
            }
        }

        os << '\n';
    }

    // Write each member of a top level array as its own line, or the whole object as one line
    void json_v2_lines(const std::string& in, std::ostream& os) {
        const auto b = in.find_first_not_of(" \t\r\n");

        if (b == std::string::npos)
            return;

        if (in[b] != '[') {
            os << in << '\n';
            return;
        }

        auto emit = [&in, &os](size_t start, size_t end) {
            const auto s = in.find_first_not_of(" \t\r\n", start);
            const auto e = in.find_last_not_of(" \t\r\n", end - 1);

            if (s == std::string::npos || e == std::string::npos || s >= end || e < s)
                return;

            os.write(in.data() + s, e - s + 1);
            os << '\n';
        };

        int depth = 0;
        bool in_str = false;
        bool esc = false;
        size_t start = b + 1;

        for (size_t i = b + 1; i < in.size(); i++) {
            const char c = in[i];

            if (in_str) {
                if (esc)
                    esc = false;
                else if (c == '\\')
                    esc = true;
                else if (c == '"')
                    in_str = false;

                continue;
            }

            if (c == '"') {
                in_str = true;
            } else if (c == '{' || c == '[') {
                depth++;
            } else if (c == '}' || c == ']') {
                if (depth == 0) {
                    emit(start, i);
                    return;
                }
                depth--;
            } else if (c == ',' && depth == 0) {
                emit(start, i);
                start = i + 1;
            }
        }
    }
}

void kis_net_web_jsonable_endpoint::handle_request(std::shared_ptr<kis_net_beast_httpd_connection> con) {
    kis_unique_lock<kis_mutex> lk(mutex, std::defer_lock, __func__);

    if (use_mutex)
        lk.lock();

    std::ostream os(&con->response_stream());
    endpoint_error error_detail;

    try {
        if (content == nullptr) {
            con->set_status(500);
            os << "Invalid request:  No backing content or generator\n";
            return;
        }

        const auto ft_k = con->uri_params().find("FILETYPE");
        const auto ext = ft_k != con->uri_params().end() ? str_lower(ft_k->second) : std::string{"json"};

        const bool compact = ext == "json" || ext == "cmd" || ext == "jcmd";

        if (!compact && ext != "prettyjson" && ext != "ekjson" && ext != "itjson") {
            con->set_status(400);
            os << "Invalid request:  Unsupported output format\n";
            return;
        }

        if (pre_func)
            pre_func(content);

        json_adapter_v2::raw_field_list fields;
        con->extract_field_summary_v2(fields);

        if (compact) {
            json_adapter_v2::serialize(os, content, ext, fields);
        } else {
            std::stringstream ss;

            if (ext == "ekjson") {
                // ELK style, no dots in field names
                json_adapter_v2::serialize(ss, content, ext, fields,
                        [](const std::string& n) {
                            return fmt::format("\"{}\"",
                                    json_adapter_v2::sanitize_string(multi_replace_all(n, ".", "_")));
                        });
            } else {
                json_adapter_v2::serialize(ss, content, ext, fields);
            }

            if (ext == "prettyjson")
                json_v2_pretty(ss.str(), os);
            else
                json_v2_lines(ss.str(), os);
        }

        os.flush();

        if (post_func)
            post_func(content);

    } catch (const std::exception& e) {
        error_detail = write_endpoint_error(*con, os, e);
    }

    if (use_mutex)
        lk.unlock();

    log_endpoint_error(error_detail);
}
