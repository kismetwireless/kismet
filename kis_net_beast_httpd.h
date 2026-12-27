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

#ifndef __KIS_NET_BEAST_HTTPD_H__
#define __KIS_NET_BEAST_HTTPD_H__

#include "config.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <future>
#include <list>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>

#include "boost/asio.hpp"
#include "boost/asio/ssl.hpp"
#include "boost/beast.hpp"
#include "boost/beast/ssl.hpp"
#include "boost/optional.hpp"

#include "jwt-cpp/jwt.h"

#include "jwt-cpp/traits/kazuho-picojson/traits.h"
#include "nlohmann/json.hpp"

#include "concurrency_limit.h"
#include "entrytracker.h"
#include "future_chainbuf.h"
#include "globalregistry.h"
#include "kis_mutex.h"
#include "kis_net_httpd_decode.h"
#include "kis_net_httpd_route.h"
#include "kis_net_login_limit.h"
#include "json_adapter_v2.h"
#include "trackedelement.h"

#include "fmt_asio.h"

template <>struct fmt::formatter<boost::beast::http::verb> : fmt::ostream_formatter {};
template <>struct fmt::formatter<boost::beast::string_view> : fmt::ostream_formatter {};

class kis_net_beast_httpd_connection;
class kis_net_beast_conn_slot;
class kis_net_beast_route;
class kis_net_beast_auth;
class kis_net_web_endpoint;
class kis_net_web_websocket_endpoint;

// A route whose handler changes server state is refused to a cross-site request with the
// browser's cookie or basic auth for every method, GET included; other routes only for
// methods other than GET, HEAD and OPTIONS
enum class kis_net_route_effect : uint8_t { read_only, changes_state };

class kis_net_beast_httpd : public lifetime_global, public deferred_startup,
    public std::enable_shared_from_this<kis_net_beast_httpd> {
public:
    static std::string global_name() { return "BEAST_HTTPD_SERVER"; }
    static std::shared_ptr<kis_net_beast_httpd> create_httpd();

    using http_var_map_t = std::unordered_map<std::string, std::string>;
    using http_cookie_map_t = std::unordered_map<std::string, std::string>;

    virtual void trigger_deferred_startup() override;

    const static std::string LOGON_ROLE;
    const static std::string ANY_ROLE;
    const static std::string RO_ROLE;
    const static std::string AUTH_COOKIE;

    // The session cookie, named for the port so servers on one host each keep their own.
    // A plain AUTH_COOKIE cookie is still accepted, and is the token's name in a URI.
    const std::string& auth_cookie() const { return auth_cookie_name; }

private:
    kis_net_beast_httpd(boost::asio::ip::tcp::endpoint& endpoint);

public:
    virtual ~kis_net_beast_httpd();

    int start_httpd();
    int stop_httpd();

    bool httpd_running() { return running; }
    unsigned int fetch_port() { return port; }
    bool fetch_using_ssl() { return use_ssl; }

    // The optional HTTPS listener, alongside the plain one
    bool ssl_enabled() const { return ssl_ctx != nullptr; }
    unsigned int fetch_ssl_port() const { return ssl_endpoint.port(); }

    static std::string decode_uri(boost::beast::string_view in, bool query);
    // Split raw (still encoded) variables and decode each; query maps '+' to space.  False
    // when the map would hold more than kis_httpd_decode::max_variables.
    [[nodiscard]] static bool decode_variables(const boost::beast::string_view raw,
            http_var_map_t& var_map, bool query);
    // The path, with the query's variables added to var_map; nothing when there are too many
    static std::optional<std::string> decode_get_variables(const boost::beast::string_view uri,
            http_var_map_t& var_map);
    // False when the header has more than kis_httpd_decode::max_cookies cookies
    [[nodiscard]] static bool decode_cookies(const boost::beast::string_view raw,
            http_cookie_map_t& cookie_map);
    static std::string escape_html(const boost::beast::string_view& html);

    // Register mime types.  These functions are NOT THREAD SAFE and must not be called
    // currently or while the webserver is serving content.
    void register_mime_type(const std::string& extension, const std::string& type);
    void remove_mime_type(const std::string& extension);
    std::string resolve_mime_type(const std::string& extension);
    std::string resolve_mime_type(const boost::beast::string_view& extension);

    // The majority of routing requires authentication.  Any route that operates outside of
    // authentication must *explicitly* register as unauthenticated.
    // A route that takes GET and changes state passes kis_net_route_effect::changes_state
    void register_route(const std::string& route, const std::list<std::string>& verbs,
            const std::string& role, std::shared_ptr<kis_net_web_endpoint> handler,
            kis_net_route_effect effect = kis_net_route_effect::read_only);
    void register_route(const std::string& route, const std::list<std::string>& verbs,
            const std::list<std::string>& roles, std::shared_ptr<kis_net_web_endpoint> handler,
            kis_net_route_effect effect = kis_net_route_effect::read_only);
    void register_route(const std::string& route, const std::list<std::string>& verbs,
            const std::string& role, const std::list<std::string>& extensions,
            std::shared_ptr<kis_net_web_endpoint> handler,
            kis_net_route_effect effect = kis_net_route_effect::read_only);
    void register_route(const std::string& route, const std::list<std::string>& verbs,
            const std::list<std::string>& role, const std::list<std::string>& extensions,
            std::shared_ptr<kis_net_web_endpoint> handler,
            kis_net_route_effect effect = kis_net_route_effect::read_only);
    // Let a registered handler's routes take request bodies up to limit bytes, after their
    // login is checked; other routes keep the default
    void set_route_body_limit(const std::shared_ptr<kis_net_web_endpoint>& handler, size_t limit);
    void remove_route(const std::string& route);
    // Remove every route served by this handler, without touching another
    // owner's route on the same path
    void remove_route(const std::shared_ptr<kis_net_web_endpoint>& handler);

    // A route for an external plugin helper: a literal path (external_route_problem), with a
    // login.  It is only used when no built-in route and no static file match the request, so
    // it can't shadow the server's own content.  A path belongs to the first owner to register
    // it (external_route_clash).  Returns why it was refused, or empty
    std::string register_external_route(const std::string& path, const std::string& verb,
            uint64_t owner, std::shared_ptr<kis_net_web_endpoint> handler);

    // These routes do NOT require authentication; this is of course very dangerous and should
    // be limited to those endpoints used for logging in, etc
    void register_unauth_route(const std::string& route, const std::list<std::string>& verbs,
            std::shared_ptr<kis_net_web_endpoint> handler);
    void register_unauth_route(const std::string& route, const std::list<std::string>& verbs,
            const std::list<std::string>& extensions,
            std::shared_ptr<kis_net_web_endpoint> handler);

    // Websocket handlers are their own special things.  All websockets must be authenticated.
    void register_websocket_route(const std::string& route, const std::string& role,
            const std::list<std::string>& extensions, std::shared_ptr<kis_net_web_endpoint> handler);
    void register_websocket_route(const std::string& route, const std::list<std::string>& roles,
            const std::list<std::string>& extensions, std::shared_ptr<kis_net_web_endpoint> handler);


    // Create an auth entry & return it; if the auth exists in the system already, throw a runtime exception
    std::string create_auth(const std::string& name, const std::string& role, time_t expiry);

    // Create or find an auth entity; if an API key exists for this name, return the existing token;
    // (legacy auth model code with a per-login-role token)
    std::string create_or_find_auth(const std::string& name, const std::string& role, time_t expiry);

    // Create a JWT token
    std::string create_jwt_auth(const std::string& name, const std::string& role, time_t expiry);


    // Remove an auth entry based on token
    bool remove_auth(const std::string& token);
    void load_auth();
    void store_auth();

    std::shared_ptr<kis_net_beast_auth> check_auth_token(const boost::beast::string_view& token);
    std::shared_ptr<kis_net_beast_auth> check_jwt_token(const boost::beast::string_view& token);

    // Where a web login password came from.  Each kind has its own per-address lockout: on
    // plain HTTP a page's <img> or navigation sends a URI password with no Origin or
    // Sec-Fetch-Site, so it can't be told from curl, and must not lock out the UI's Basic login.
    enum class password_kind : uint8_t { basic, uri };
    static std::string_view password_kind_text(password_kind kind);

    // A web login password from a client address, with failures limited per address and kind
    // (httpd.login.max_failures).  While the address is locked out for that kind the password
    // isn't checked at all, and retry_after is set to the time left.
    enum class password_login : uint8_t { valid, invalid, locked_out };
    password_login check_password_login(const std::string& addr, password_kind kind,
            const std::string& username, const std::string& password, std::chrono::seconds& retry_after);

    // Logs, rate limited per address, a password left unchecked because another site sent it;
    // origin is the Origin header, if any.  Never the username or password.
    void log_cross_site_password(const std::string& addr, password_kind kind,
            std::optional<std::string_view> origin);

    // Why a web login username or password can't be stored and read back unchanged, or
    // empty when it can
    static constexpr size_t admin_login_max = 256;
    static std::string admin_login_problem(const std::string& value);


    // Map a content directory into the virtual paths
    void register_static_dir(const std::string& prefix, const std::string& path);

    // The newest modification time, count, and size of the files in the static
    // directories, so the web UI can tell when they change without a new build
    std::string static_content_stamp();


    // Find an endpoint in the route table
    std::shared_ptr<kis_net_beast_route> find_endpoint(std::shared_ptr<kis_net_beast_httpd_connection> con);
    // Find a websocket endpoint in the route table
    std::shared_ptr<kis_net_beast_route> find_websocket_endpoint(std::shared_ptr<kis_net_beast_httpd_connection> con);

    // Open websockets have their own caps, in all and per client address, inside the
    // connection caps, so long-lived sockets can't take every connection; false when over
    bool claim_websocket(const std::string& addr);
    void release_websocket(const std::string& addr);

    // Bytes a websocket may have waiting to send before it's closed as too slow; 0 is no limit
    size_t websocket_max_queue() const { return ws_max_queue_; }

    // A response summarizing more than large_list_min elements (a full device list) holds
    // memory about the size of its output until it's sent, so only so many are built at
    // once; the rest are sent a 503 asking them to retry.  Pages of a list stay under it.
    static constexpr size_t large_list_min = 1000;
    static constexpr unsigned int default_max_large_lists = 4;
    static constexpr unsigned int large_list_retry_s = 2;

    concurrency_limit& large_list_limit() { return large_lists_; }

    // Websockets told when an API key is revoked, so ones using it close at once
    void watch_websocket_auth(const std::shared_ptr<kis_net_web_websocket_endpoint>& ws);

    const bool& allow_cors() { return allow_cors_; }
    const std::string& allowed_cors_referrer() { return allowed_cors_referrer_; }

    // failed: the response was cut short (a write error, or the file read failing mid-body),
    // so the connection must be closed
    enum class serve_result : uint8_t { not_found, served, failed };

    [[nodiscard]] serve_result serve_file(std::shared_ptr<kis_net_beast_httpd_connection> con);
    [[nodiscard]] serve_result serve_file(std::shared_ptr<kis_net_beast_httpd_connection> con,
            std::string filepath);

    void strip_uri_prefix(boost::beast::string_view& uri_view);

    // The legacy web UI is served from legacy/ and asks for the API, its plugins,
    // and dynamic.js relative to its page; send anything there that isn't one of
    // its own files to the root
    void map_legacy_uri(std::string& uri);

    const bool& redirect_unknown() const {
        return redirect_unknown_;
    }

    const std::string& redirect_unknown_target() const {
        return redirect_unknown_target_;
    }

protected:
    std::atomic<bool> running{false};
    unsigned int port;
    std::string auth_cookie_name;

    bool allow_auth_creation;
    bool allow_auth_view;

    std::unordered_map<std::string, std::string> mime_map;

    kis_mutex route_mutex;
    std::vector<std::shared_ptr<kis_net_beast_route>> route_vec;
    std::vector<std::shared_ptr<kis_net_beast_route>> websocket_route_vec;
    struct external_route {
        uint64_t owner = 0;
        std::string path;
        std::string verb;
        std::shared_ptr<kis_net_beast_route> route;
    };
    std::vector<external_route> external_route_vec;

    kis_mutex auth_mutex;
    std::vector<std::shared_ptr<kis_net_beast_auth>> auth_vec;

    class static_content_dir {
    public:
        static_content_dir(const std::string& prefix, const std::string& path) :
            prefix{prefix},
            path{path} { }

        std::string prefix;
        std::string path;
    };

    // Plugins add static dirs while requests are served; readers walk a snapshot taken under
    // static_dir_mutex, which is never held across file access or another lock
    using static_dir_list = std::vector<static_content_dir>;
    kis_mutex static_dir_mutex;
    std::shared_ptr<const static_dir_list> static_dir_vec = std::make_shared<const static_dir_list>();
    std::shared_ptr<const static_dir_list> static_dirs();

    // A request path as a file request (index.html for a directory), and the regular file a
    // static dir serves for it, never outside the dir
    static std::string static_file_uri(std::string uri);
    static std::optional<std::string> static_dir_file(const static_content_dir& sd, const std::string& uri);
    bool static_file_exists(const std::string& uri);

    // Directory of the legacy web UI's files, or empty
    std::string legacy_ui_dir;


    boost::asio::ip::tcp::endpoint endpoint;
    boost::asio::ip::tcp::acceptor acceptor;

    // Open connections, in all and per client address; each holds a thread and a socket
    // until it closes, so they're capped at accept
    unsigned int max_connections_;
    unsigned int max_connections_per_addr_;
    kis_mutex conn_mutex;
    unsigned int conn_count_;
    std::unordered_map<std::string, unsigned int> conn_by_addr_;
    time_t conn_limit_warned_;

    unsigned int max_websockets_;
    unsigned int max_websockets_per_addr_;
    unsigned int ws_count_;
    std::unordered_map<std::string, unsigned int> ws_by_addr_;
    time_t ws_limit_warned_;
    size_t ws_max_queue_;

    // Large lists being built at once (httpd.limits.large_lists)
    concurrency_limit large_lists_{default_max_large_lists};

    kis_mutex ws_auth_mutex;
    std::vector<std::weak_ptr<kis_net_web_websocket_endpoint>> ws_auth_watch_;

    // Sockets of running connections, so stopping can wake them and wait for them to finish
    // before the globals their handlers use are torn down
    std::unordered_map<kis_net_beast_conn_slot *, int> conn_fds_;
    std::condition_variable_any conn_cv_;
    bool conns_stopping_;

    friend class kis_net_beast_conn_slot;

    // Removed before the socket closes, so stopping never touches a reused fd
    void attach_connection_fd(kis_net_beast_conn_slot *slot, int fd);
    void detach_connection_fd(kis_net_beast_conn_slot *slot);

    // A slot for a new connection from addr, or nullptr when over a limit
    std::unique_ptr<kis_net_beast_conn_slot> claim_connection(const std::string& addr);
    void release_connection(const std::string& addr);


    void start_accept();
    void handle_connection(const boost::system::error_code& ec, boost::asio::ip::tcp::socket socket);

    std::shared_ptr<boost::asio::ssl::context> ssl_ctx;
    boost::asio::ip::tcp::endpoint ssl_endpoint;
    boost::asio::ip::tcp::acceptor ssl_acceptor;
    // Set when Kismet made the certificate, for clients to install its CA
    std::string ssl_ca_pem;
    std::string ssl_ca_fingerprint;

    // Behind an HTTPS proxy, and the address clients reach Kismet at, for the install page
    bool https_proxy_;
    std::string public_url_;

    // Map background defaults for the web UI; a browser's own settings win
    std::string map_tile_url_;
    std::string map_tile_attribution_;
    std::string map_tiles_;

    void configure_ssl();
    void start_ssl_accept();
    void handle_ssl_connection(const boost::system::error_code& ec, boost::asio::ip::tcp::socket socket);

    bool use_ssl;
    bool serve_files;

    std::string allowed_prefix;

    bool allow_cors_;
    std::string allowed_cors_referrer_;

    bool redirect_unknown_;
    std::string redirect_unknown_target_;

    // Yes, these are stored in ram.  yes, I'm ok with this.
    kis_mutex admin_login_mutex;
    std::string admin_username, admin_password;
    bool global_login_config;

    // Failed passwords per client address and kind.  Lock order: login_limit_mutex, then
    // admin_login_mutex; held across the check so parallel guesses from one address can't
    // all slip in before its lockout starts.  Never held across I/O, logging or alerts.
    kis_mutex login_limit_mutex;
    login_failure_limit basic_login_limit_;
    login_failure_limit uri_login_limit_;
    login_failure_limit& login_limit(password_kind kind) {
        return kind == password_kind::basic ? basic_login_limit_ : uri_login_limit_;
    }
    // Lockouts logged in the current minute, and those over the cap not logged
    static constexpr unsigned int login_lockout_logs_per_min = 10;
    std::chrono::steady_clock::time_point login_lockout_log_minute_{};
    unsigned int login_lockout_logged_{0};
    unsigned int login_lockout_unlogged_{0};
    int login_lockout_alert_ref_{-1};

    // A leaf lock, never held with login_limit_mutex or admin_login_mutex
    kis_mutex login_refusal_mutex;
    login_refusal_log login_refusal_log_;

    // The admin login check; admin_login_mutex must be held
    bool compare_admin_login(const std::string& username, const std::string& password);

    // Encryption token for JWT
    std::string jwt_auth_key;
    std::string jwt_auth_issuer;

    // Saves the login, and uses it only once it's saved; false if it couldn't be
    bool set_admin_login(const std::string& username, const std::string& password);

    // Internal non-locked implementation of auth creation
    std::string create_auth_impl(const std::string& name, const std::string& role, time_t expiry);

};



// Central entity which tracks everything about a connection, parsed variables, generator thread, etc.
class kis_net_beast_httpd_connection : public std::enable_shared_from_this<kis_net_beast_httpd_connection> {
public:
    friend class kis_net_beast_httpd;

    using tls_stream_t = boost::asio::ssl::stream<boost::beast::tcp_stream>;

    // The read buffer belongs to the socket, so a pipelined request read with the one before
    // it is still there for the next connection on that socket
    kis_net_beast_httpd_connection(boost::beast::tcp_stream& stream,
            boost::beast::flat_buffer& read_buffer, std::shared_ptr<kis_net_beast_httpd> httpd);
    kis_net_beast_httpd_connection(tls_stream_t& stream,
            boost::beast::flat_buffer& read_buffer, std::shared_ptr<kis_net_beast_httpd> httpd);
    virtual ~kis_net_beast_httpd_connection();

    using uri_param_t = std::unordered_map<std::string, std::string>;

    // Reads and answers one request; first_request is the first on its socket
    bool start(bool first_request);

    // A new connection's TLS handshake and first request headers must arrive in this, so an
    // idle or slow client can't hold a connection slot for long
    static constexpr std::chrono::seconds first_request_timeout{10};
    // Reading later request headers, and every request body
    static constexpr std::chrono::seconds request_read_timeout{30};

    boost::beast::http::request<boost::beast::http::string_body>& request() { return request_; }
    boost::beast::http::verb& verb() { return verb_; }

    // Return remote stream address, or empty if the peer is already gone
    std::string remote_address() const {
        boost::system::error_code ec;
        auto ep = stream_.socket().remote_endpoint(ec);
        if (ec)
            return "";
        return ep.address().to_string();
    }

    // Raw tcp stream, under any TLS layer; write responses with write_timeout
    boost::beast::tcp_stream& stream() { return stream_; }

    // TLS stream, or null on a plain connection
    tls_stream_t *tls() { return tls_; }

    // Relinquish raw stream entirely
    boost::beast::tcp_stream release_stream() { return std::move(stream_); }
    tls_stream_t release_tls_stream() { return std::move(*tls_); }

    // Run f on the stream the connection talks over, TLS or plain
    template<class F>
    auto io(F&& f) {
        if (tls_ != nullptr)
            return f(*tls_);
        return f(stream_);
    }

    // Stream suitable for std::ostream
    future_chainbuf& response_stream() { return response_stream_; }

    // The client went away before the response was sent; generators building something
    // large check this and stop
    bool cancelled() const { return response_stream_.cancelled(); }

    // A response of more than large_list_min elements holds one of the server's large list
    // slots while it's built.  False when they're all taken, with a 503 and Retry-After
    // already written, and the caller sends nothing more.  Call before writing any output.
    [[nodiscard]] bool claim_list_slot(size_t n_elements, concurrency_limit::slot& slot);

    // Login validity
    bool login_valid() const { return login_valid_; }
    const std::string& login_role() const { return login_role_; }
    // The session or API token the login used; a password login is issued one
    const std::string& auth_token() const { return auth_token_; }

    // These may be set by the endpoint handler prior to the first writing of data; once the
    // first block of the response has been sent, it is too late to include these and they will
    // raise a runtime error exception
    void set_status(unsigned int response);
    void set_status(boost::beast::http::status status);
    void set_mime_type(const std::string& type);
    void set_target_file(const std::string& type);
    void clear_timeout();
    void append_header(const std::string& header, const std::string& value);

    const boost::beast::http::verb& verb() const { return verb_; }
    const boost::beast::string_view& uri() const { return uri_; }

    // These can't be const for [] to work
    uri_param_t& uri_params() { return uri_params_; }
    kis_net_beast_httpd::http_var_map_t& http_variables() { return http_variables_; }
    kis_net_beast_httpd::http_cookie_map_t& cookies() { return cookies_; }
    nlohmann::json& json() { return json_; }

    // Optional closure callback to signal to an async operation that there's a problem (for example
    // long-running packet streams).  Runs once, when the connection closes; set on a connection
    // that has already closed, or whose client has gone away, it runs at once.
    void set_closure_cb(std::function<void ()> cb) {
        closure_cb.set(std::move(cb), cancelled());
    }

    static std::string escape_html(const boost::beast::string_view& html) {
        return kis_net_beast_httpd::escape_html(html);
    }

    // Synchronous beast writes ignore the stream timeout, so a client that stops reading
    // holds the connection thread forever.  These match http::write and http::write_header,
    // but each write_some runs on the stream's strand and fails after write_timeout_sec
    // without progress.  Only call them from the connection thread.
    template<bool isRequest, class Body, class Fields>
    boost::beast::error_code write_timeout(boost::beast::http::serializer<isRequest, Body, Fields>& sr) {
        boost::beast::error_code ec;

        sr.split(false);

        do {
            ec = timed_write_some(sr);
        } while (!ec && !sr.is_done());

        return ec;
    }

    template<bool isRequest, class Body, class Fields>
    boost::beast::error_code write_timeout(boost::beast::http::message<isRequest, Body, Fields>& msg) {
        boost::beast::http::serializer<isRequest, Body, Fields> sr{msg};
        return write_timeout(sr);
    }

    template<bool isRequest, class Body, class Fields>
    boost::beast::error_code write_header_timeout(boost::beast::http::serializer<isRequest, Body, Fields>& sr) {
        boost::beast::error_code ec;

        sr.split(true);

        while (!ec && !sr.is_header_done())
            ec = timed_write_some(sr);

        return ec;
    }

protected:
    static constexpr unsigned int write_timeout_sec = 30;

    // start()'s writes, built in kis_net_beast_httpd_write.cc so the plain and TLS write
    // paths compile apart from the rest of the connection
    using string_response_t = boost::beast::http::response<boost::beast::http::string_body>;
    using chunked_serializer_t =
        boost::beast::http::response_serializer<boost::beast::http::buffer_body, boost::beast::http::fields>;
    boost::beast::error_code write_string_response(string_response_t& res);
    boost::beast::error_code write_chunked(chunked_serializer_t& sr);
    boost::beast::error_code write_chunked_header(chunked_serializer_t& sr);

    // How often a connection waiting on its generator checks that the client is still there
    static constexpr std::chrono::milliseconds peer_check_interval{100};

    // Size of the list claim_list_slot turned away, logged by log_list_refused once the
    // endpoint has returned; only touched by the generator thread
    size_t list_refused_{0};
    void log_list_refused();

    // Set by clear_timeout() from the endpoint thread for long-running streams
    std::atomic<bool> timeout_cleared_{false};

    template<bool isRequest, class Body, class Fields>
    boost::beast::error_code timed_write_some(boost::beast::http::serializer<isRequest, Body, Fields>& sr) {
        auto promise = std::make_shared<std::promise<boost::beast::error_code>>();
        auto future = promise->get_future();

        try {
            // Named and moved into post(): gcc 15 flags the inline closure's shared_ptr copy as
            // maybe-uninitialized (false positive)
            auto handler = [this, &sr, promise]() {
                try {
                    if (timeout_cleared_)
                        stream_.expires_never();
                    else
                        stream_.expires_after(std::chrono::seconds(write_timeout_sec));
                    io([&](auto& s) {
                        boost::beast::http::async_write_some(s, sr,
                                [promise](boost::beast::error_code ec, std::size_t) {
                                    promise->set_value(ec);
                                });
                    });
                } catch (...) {
                    promise->set_exception(std::current_exception());
                }
            };
            boost::asio::post(stream_.get_executor(), std::move(handler));

            return future.get();
        } catch (const std::exception&) {
            return boost::asio::error::operation_aborted;
        }
    }

    std::shared_ptr<kis_net_beast_httpd> httpd;

    // Set by the generator thread, run by the connection thread's close or the destructor
    closure_once closure_cb;

    boost::beast::tcp_stream& stream_;
    tls_stream_t *tls_;
    boost::beast::flat_buffer& buffer;

    boost::optional<boost::beast::http::request_parser<boost::beast::http::string_body>> parser_;
    boost::beast::http::request<boost::beast::http::string_body> request_;

    boost::beast::http::response<boost::beast::http::buffer_body> response;
    future_chainbuf response_stream_;

    // Request type
    boost::beast::http::verb verb_;

    // Login data
    bool login_valid_;
    std::string login_role_;
    // Set when a password came from a client address that's locked out for its kind
    std::chrono::seconds login_retry_after_{0};
    // The kind of the password checked or refused, if the request had one
    std::optional<kis_net_beast_httpd::password_kind> password_kind_;
    // Set when the password was left unchecked because another site sent it
    bool cross_site_password_{false};

    // A browser attaches the cookie and cached basic auth to requests from any site; the
    // others only a client that holds the credential can send
    enum class login_source : uint8_t { none, cookie, uri_token, bearer, basic, uri_password };
    login_source login_source_{login_source::none};

    kis_net_beast_httpd::http_var_map_t http_variables_;
    nlohmann::json json_;
    kis_net_beast_httpd::http_cookie_map_t cookies_;
    std::string auth_token_;
    // The decoded request path; uri_ views it once set, and the generator thread can still
    // read it after start() returns
    std::string uri_storage_;
    boost::beast::string_view uri_;
    uri_param_t uri_params_;

    boost::beast::string_view http_post;

    std::atomic<bool> first_response_write{false};

    bool do_close();

    // Sends a short html error page and closes; returns do_close()
    bool close_with_error(boost::beast::http::status status, unsigned int version,
            std::string_view title, std::string_view text);

    // Login from the cookie, token, basic auth, or URI credentials in the request headers;
    // false, with no login checked, when the Cookie header has too many cookies.  A basic
    // auth or URI password from another site isn't checked; cross_site_password_ is set instead.
    [[nodiscard]] bool check_login(const boost::beast::http::request<boost::beast::http::string_body>& hdr);

    // Whether a browser says the request came from another site (or the same host on another
    // port), and that site isn't httpd.cors.allowed_origin
    [[nodiscard]] bool foreign_site(const boost::beast::http::request<boost::beast::http::string_body>& hdr) const;

    // Whether a password of kind is left unchecked because another site sent it: any
    // foreign_site request but a remote capture helper's websocket over TLS with a URI
    // password (helper_websocket_origin, and no Sec-Fetch-Site).  start() then refuses the
    // request, or for a read-only GET or HEAD goes on without a login.
    [[nodiscard]] bool refuse_cross_site_password(
            const boost::beast::http::request<boost::beast::http::string_body>& hdr,
            kis_net_beast_httpd::password_kind kind) const;

    // Whether to refuse a request a page on another site could have made with the browser's
    // cookie or basic auth: any method but GET, HEAD and OPTIONS (any method at all for a
    // route that changes state), and websockets, from foreign_site, unless the login came from
    // a token in the request itself or a remote capture helper's URI password.  Logs the
    // refusal.  Needs check_login first.
    [[nodiscard]] bool refuse_cross_site(const boost::beast::http::request<boost::beast::http::string_body>& hdr,
            kis_net_route_effect effect);

    // CORS headers, also on errors, so a client on another origin can read a 401
    template<class Response>
    void append_cors_headers(Response& r) {
        if (httpd->allow_cors()) {
            if (httpd->allowed_cors_referrer().length()) {
                r.set(boost::beast::http::field::access_control_allow_origin, httpd->allowed_cors_referrer());
            } else {
                auto origin = request_.find(boost::beast::http::field::origin);

                if (origin != request_.end())
                    r.set(boost::beast::http::field::access_control_allow_origin, origin->value());
                else
                    r.set(boost::beast::http::field::access_control_allow_origin, "*");
            }

            r.set(boost::beast::http::field::access_control_allow_credentials, "true");
            r.set(boost::beast::http::field::vary, "Origin");
            r.set(boost::beast::http::field::access_control_max_age, "86400");
            r.set(boost::beast::http::field::access_control_allow_methods, "POST, GET, OPTIONS, UPGRADE");
            r.set(boost::beast::http::field::access_control_allow_headers, "Content-Type, Authorization");
        }
    }

    template<class Response>
    void append_common_headers(Response& r, boost::beast::string_view uri) {
        // Append the common headers
        r.set(boost::beast::http::field::server, "Kismet");
        r.version(request_.version());
        r.keep_alive(request_.keep_alive());

        r.set(boost::beast::http::field::content_type, httpd->resolve_mime_type(uri));

        // Last modified is always "now"
        char lastmod[31];
        struct tm tmstruct;
        time_t now;
        time(&now);
        gmtime_r(&now, &tmstruct);
        strftime(lastmod, 31, "%a, %d %b %Y %H:%M:%S %Z", &tmstruct);
        r.set(boost::beast::http::field::last_modified, lastmod);

        // Defer adding mime type until the first block
        // Defer adding disposition until the first block

        // Append the session headers; Strict keeps browsers from sending it with requests
        // other sites make
        if (auth_token_.length()) {
            r.set(boost::beast::http::field::set_cookie,
                    fmt::format("{}={}; Path=/; HttpOnly; SameSite=Strict", httpd->auth_cookie(), auth_token_));
        }

        // Turn off caching
        r.set(boost::beast::http::field::cache_control, "no-cache");
        r.set(boost::beast::http::field::pragma, "no-cache");
        r.set(boost::beast::http::field::expires, "Sat, 01 Jan 2000 00:00:00 GMT");

        append_cors_headers(r);
    }

public:
    // Summarize based on a summarization dictionary, if one is present.
    // MAY THROW EXCEPTIONS if summarization is malformed.
    // Calls the standard, nested/vectorization summarization if passed a vector, single summarization
    // if passed a map/trackedcomponent object.
    // Modifies the rename_map field, which must be provided by the caller.
    // Returns a summarized vector (if passed a vector) or summarized device (if passed
    // a summarized device)
    template<typename T>
    std::shared_ptr<tracker_element> summarize_with_json(std::shared_ptr<T> in_data,
            std::shared_ptr<tracker_element_serializer::rename_map> rename_map) {
        return summarize_tracker_element(in_data, summary_fields(), rename_map);
    }

    // The summarization dictionary from the request's "fields"; may throw if it's malformed
    std::vector<SharedElementSummary> summary_fields() {
        auto summary_vec = std::vector<SharedElementSummary>{};

        auto fields = json_["fields"];

        if (!fields.is_null() && fields.is_array()) {
            for (const auto& i : fields) {
                if (i.is_string()) {
                    summary_vec.push_back(std::make_shared<tracker_element_summary>(i.get<std::string>()));
                } else if (i.is_array()) {
                    if (i.size() != 2)
                        throw std::runtime_error("Invalid field mapping, expected [field, name]");
                    summary_vec.push_back(std::make_shared<tracker_element_summary>(i[0].get<std::string>(), i[1].get<std::string>()));
                    // _MSG_DEBUG("Assigning summary vec {} {}", i[0].get<std::string>(), i[1].get<std::string>());
                } else {
                    throw std::runtime_error("Invalid field mapping, expected field or [field,rename]");
                }
            }

        }

        return summary_vec;
    }

    // Convert JSON summarization to the new basic string/string pairing used in the v2 json model.
    // May throw exceptions if malformed.
    void extract_field_summary_v2(json_adapter_v2::raw_field_list& summary) {
        const auto fields = json_["fields"];

        if (!fields.is_null() && fields.is_array()) {
            for (const auto& i : fields) {
                if (i.is_string()) {
                    summary.push_back(std::make_pair(i.get<std::string>(), ""));
                } else if (i.is_array() && i.size() == 2) {
                    summary.push_back(std::make_pair(i[0].get<std::string>(), i[1].get<std::string>()));
                } else {
                    throw std::runtime_error("invalid vield mapping, expected field or [field, name]");
                }
            }
        }
    }
};


class kis_net_web_endpoint {
public:
    kis_net_web_endpoint() { }
    virtual ~kis_net_web_endpoint() { }

    virtual void handle_request(std::shared_ptr<kis_net_beast_httpd_connection>) { }
};

class kis_net_web_function_endpoint : public kis_net_web_endpoint {
public:
    using function_t = std::function<void (std::shared_ptr<kis_net_beast_httpd_connection>)>;
    using wrapper_func_t = std::function<void ()>;

    kis_net_web_function_endpoint(function_t function, wrapper_func_t pre_func = nullptr,
            wrapper_func_t post_func = nullptr) :
        kis_net_web_endpoint{},
        function{function},
        mutex{dfl_mutex},
        use_mutex{false},
        pre_func{pre_func},
        post_func{post_func} { }

    kis_net_web_function_endpoint(function_t function,
            kis_mutex& mutex,
            wrapper_func_t pre_func = nullptr,
            wrapper_func_t post_func = nullptr) :
        kis_net_web_endpoint{},
        function{function},
        mutex{mutex},
        use_mutex{true},
        pre_func{pre_func},
        post_func{post_func} { }

    virtual ~kis_net_web_function_endpoint() { }

    virtual void handle_request(std::shared_ptr<kis_net_beast_httpd_connection> con) override;

protected:
    function_t function;

    kis_mutex& mutex;
    kis_mutex dfl_mutex;
    bool use_mutex{false};

    wrapper_func_t pre_func, post_func;
};

class kis_net_web_tracked_endpoint : public kis_net_web_endpoint {
public:
    using gen_func_t =
        std::function<std::shared_ptr<tracker_element> (std::shared_ptr<kis_net_beast_httpd_connection>)>;
    using wrapper_func_t = std::function<void (std::shared_ptr<tracker_element>)>;

    kis_net_web_tracked_endpoint(std::shared_ptr<tracker_element> content,
            kis_mutex& mutex,
            wrapper_func_t pre_func = nullptr,
            wrapper_func_t post_func = nullptr) :
        content{content},
        mutex{mutex},
        use_mutex{true},
        pre_func{pre_func},
        post_func{post_func} { }

    kis_net_web_tracked_endpoint(std::shared_ptr<tracker_element> content) :
        content{content},
        mutex{dfl_mutex} { }

    kis_net_web_tracked_endpoint(gen_func_t generator,
            wrapper_func_t pre_func = nullptr,
            wrapper_func_t post_func = nullptr) :
        mutex{dfl_mutex},
        use_mutex{true},
        generator{generator},
        pre_func{pre_func},
        post_func{post_func} { }

    kis_net_web_tracked_endpoint(gen_func_t generator, kis_mutex& mutex) :
        mutex{mutex},
        use_mutex{true},
        generator{generator} { }

    virtual void handle_request(std::shared_ptr<kis_net_beast_httpd_connection> con) override;

protected:
    std::shared_ptr<tracker_element> content;

    kis_mutex& mutex;
    kis_mutex dfl_mutex;
    bool use_mutex{false};

    gen_func_t generator;
    wrapper_func_t pre_func;
    wrapper_func_t post_func;
};

class kis_net_web_websocket_endpoint : public kis_net_web_endpoint,
    public std::enable_shared_from_this<kis_net_web_websocket_endpoint> {

        typedef struct {
            std::string data;
            bool text;
        } ws_data;

        using ws_plain_t = boost::beast::websocket::stream<boost::beast::tcp_stream>;
        using ws_tls_t = boost::beast::websocket::stream<kis_net_beast_httpd_connection::tls_stream_t>;

        // One of these is set, by the kind of connection the websocket came from
        std::unique_ptr<ws_plain_t> ws_plain_;
        std::unique_ptr<ws_tls_t> ws_tls_;

        template<class F>
        auto with_ws(F&& f) {
            if (ws_tls_ != nullptr)
                return f(*ws_tls_);
            return f(*ws_plain_);
        }

public:
    using handler_func_t = std::function<void (std::shared_ptr<kis_net_web_websocket_endpoint> ws,
            std::shared_ptr<boost::asio::streambuf> buf, bool text)>;

    kis_net_web_websocket_endpoint(std::shared_ptr<kis_net_beast_httpd_connection> con, handler_func_t handler_func) :
        kis_net_web_endpoint{},
		strand_{Globalreg::globalreg->io},
        ws_max_queue_{Globalreg::fetch_mandatory_global_as<kis_net_beast_httpd>()->websocket_max_queue()},
        auth_timer_{Globalreg::globalreg->io},
        handler_cb{handler_func} {
            if (con->tls() != nullptr)
                ws_tls_ = std::make_unique<ws_tls_t>(con->release_tls_stream());
            else
                ws_plain_ = std::make_unique<ws_plain_t>(con->release_stream());
        }

    virtual ~kis_net_web_websocket_endpoint() { }

    virtual void handle_request(std::shared_ptr<kis_net_beast_httpd_connection> con) override;

    void write(std::string data) {
        boost::asio::post(strand_,
                boost::beast::bind_front_handler(&kis_net_web_websocket_endpoint::on_write,
                    shared_from_this(), data));
    }

    void write(const char *data, size_t len) {
        boost::asio::post(strand_,
                boost::beast::bind_front_handler(&kis_net_web_websocket_endpoint::on_write,
                    shared_from_this(), std::string(data, len)));
    }

    virtual void close();

    // An API key was revoked; closes this socket if its login used it
    void auth_revoked(const std::string& token);

    virtual std::string remote_address() {
        return with_ws([](auto& ws) -> std::string {
                boost::system::error_code ec;
                auto ep = boost::beast::get_lowest_layer(ws).socket().remote_endpoint(ec);
                if (ec)
                    return "";
                return ep.address().to_string();
            });
    }

	virtual void binary() {
		with_ws([](auto& ws) { ws.binary(true); });
	}

	virtual void text() {
		with_ws([](auto& ws) { ws.text(true); });
	}

	boost::asio::io_context::strand &strand() { return strand_; };

protected:
    virtual void close_impl();

    virtual void start_read(std::shared_ptr<kis_net_web_websocket_endpoint> ref);
    void handle_read(boost::beast::error_code ec, std::size_t);

    void on_write(const std::string& msg);
    void handle_write();


    // boost::beast::flat_buffer buffer_;
    std::shared_ptr<boost::asio::streambuf> buffer_;
	boost::asio::io_context::strand strand_;

	std::queue<std::string, std::deque<std::string>> ws_write_queue_;
    size_t ws_write_queue_bytes_{0};
    size_t ws_max_queue_{0};

    // Largest message a client may send; remote capture frames are under MAX_EXTERNAL_FRAME_LEN
    // and every other websocket takes small JSON requests
    static constexpr size_t ws_read_message_max = 1024 * 1024;

    // The login is checked again when it expires, and at least this often: expiry is wall
    // clock time, which can step after the timer is set on a board with no clock of its own
    static constexpr std::chrono::seconds ws_auth_recheck_max{60 * 60};
    boost::asio::steady_timer auth_timer_;
    std::string auth_token_;

    void check_auth();

    std::promise<void> handle_pr;

    handler_func_t handler_cb;

    std::atomic<bool> running{false};
    std::promise<void> running_promise;

};

class kis_net_web_jsonable_endpoint : public kis_net_web_endpoint {
public:
    using wrapper_func_t = std::function<void (json_adapter_v2::jsonable *)>;

    kis_net_web_jsonable_endpoint(json_adapter_v2::jsonable *content,
            kis_mutex& mutex,
            wrapper_func_t pre_func = nullptr,
            wrapper_func_t post_func = nullptr) :
        content{content},
        mutex{mutex},
        use_mutex{true},
        pre_func{pre_func},
        post_func{post_func} { }

    kis_net_web_jsonable_endpoint(std::unique_ptr<json_adapter_v2::jsonable> content,
            kis_mutex& mutex,
            wrapper_func_t pre_func = nullptr,
            wrapper_func_t post_func = nullptr) :
        content{content.get()},
        unique_content{std::move(content)},
        mutex{mutex},
        use_mutex{true},
        pre_func{pre_func},
        post_func{post_func} { }

    kis_net_web_jsonable_endpoint(json_adapter_v2::jsonable *content) :
        content{content},
        mutex{dfl_mutex} { }

    kis_net_web_jsonable_endpoint(std::unique_ptr<json_adapter_v2::jsonable> content) :
        content{content.get()},
        unique_content{std::move(content)},
        mutex{dfl_mutex} { }

    virtual void handle_request(std::shared_ptr<kis_net_beast_httpd_connection> con) override;

protected:
    json_adapter_v2::jsonable *content;
    std::unique_ptr<json_adapter_v2::jsonable> unique_content;

    kis_mutex& mutex;
    kis_mutex dfl_mutex;
    bool use_mutex{false};

    wrapper_func_t pre_func;
    wrapper_func_t post_func;
};

// Routes map a templated URL path to a callback generator which creates the content.
//
// Routes are formatted of the type /path/:key/etc, matched literally apart from the keys
// (kis_httpd_route)
//
// Routes constructed with no role match any role.
// Routes constructed with a role match "login" *or* that role.
//
// Routes constructed with *no* extensions list match *only* that route
// Routes constructed with an *empty* extensions list {} match *all file types* and resolve at serialization
// Routes constructed with an explicit extensions list {"json", "prettyjson"} resolve ONLY those types
//
// Keys are extracted from the URL and placed in the uri_params dictionary.
// The FILETYPE key is automatically populated with the extracted request file extension (HTML, JSON, etc)
// The GETVARS key is automatically populated with the raw HTTP GET variables string
class kis_net_beast_route {
public:
    kis_net_beast_route(const std::string& route, const std::list<boost::beast::http::verb>& verbs,
            bool login, const std::list<std::string>& roles,
            std::shared_ptr<kis_net_web_endpoint> handler,
            kis_net_route_effect effect = kis_net_route_effect::read_only);
    kis_net_beast_route(const std::string& route, const std::list<boost::beast::http::verb>& verbs,
            bool login, const std::list<std::string>& roles,
            const std::list<std::string>& extensions,
            std::shared_ptr<kis_net_web_endpoint> handler,
            kis_net_route_effect effect = kis_net_route_effect::read_only);

    // Does a URL match this route?  If so, populate uri params and uri variables
    bool match_url(std::string_view url, kis_net_beast_httpd_connection::uri_param_t& uri_params,
            kis_net_beast_httpd::http_var_map_t& uri_variables);

    // Is the verb compatible?
    bool match_verb(boost::beast::http::verb verb);

    // Is the role compatible?
    bool match_role(bool login, const std::string& role);

    // Invoke our registered callback
    void invoke(std::shared_ptr<kis_net_beast_httpd_connection> connection);

    std::string& route() { return route_; }
    const std::shared_ptr<kis_net_web_endpoint>& get_handler() const { return handler; }

    // A larger request body than the default, given only to logins this route accepts; 0
    // keeps the default
    void set_body_limit(size_t limit) { body_limit_ = limit; }
    size_t body_limit() const { return body_limit_; }

    kis_net_route_effect effect() const { return effect_; }

protected:
    std::shared_ptr<kis_net_web_endpoint> handler;

    std::string route_;

    std::list<boost::beast::http::verb> verbs_;

    bool login_;

    std::list<std::string> roles_;

    std::atomic<size_t> body_limit_{0};

    const kis_net_route_effect effect_;

    kis_httpd_route::pattern pattern_;
};

struct auth_construction_error : public std::exception {
    const char *what() const throw () {
        return "could not process auth json";
    }
};

// A request an endpoint refuses (a field missing or of the wrong type): a 400 with this text,
// which names the problem and never echoes the request
struct kis_net_web_request_error : public std::runtime_error {
    using std::runtime_error::runtime_error;
};

// A well-formed key, id or name in a request that matches nothing: a 404 with this text,
// which never echoes the request
struct kis_net_web_not_found_error : public std::runtime_error {
    using std::runtime_error::runtime_error;
};

// A request that conflicts with the current state (already running, already paused, already
// exists): a 409 with this text, which never echoes the request
struct kis_net_web_conflict_error : public std::runtime_error {
    using std::runtime_error::runtime_error;
};

// The string field in_key of a request's JSON; a kis_net_web_request_error when the JSON isn't
// an object, or the field is missing or not a string
inline std::string kis_net_web_request_string(const nlohmann::json& in_json, const std::string& in_key) {
    const auto f = in_json.find(in_key);

    if (f == in_json.end() || !f->is_string())
        throw kis_net_web_request_error(fmt::format("'{}' must be a string", in_key));

    return f->get<std::string>();
}

// Authentication record, loading from the http auth file.  Authentication tokens may have
// optional role; a role of '*' has full access to all capabilities.  The meaning of roles is
// defined by the endpoints
class kis_net_beast_auth {
public:
    kis_net_beast_auth(const nlohmann::json& json);
    kis_net_beast_auth(const std::string& token, const std::string& name,
            const std::string& role, time_t expires);
    kis_net_beast_auth(const jwt::decoded_jwt<jwt::traits::kazuho_picojson>& jwt);

    bool check_auth(const boost::beast::string_view& token) const;

    const std::string& token() { return token_; }
    const std::string& name() { return name_; }
    const std::string& role() { return role_; }

    const time_t& expires() { return time_expires_; }
    const time_t& accessed() { return time_accessed_; }
    const time_t& created() { return time_created_; }

    // Valid if it never expires or has not expired yet
    bool is_valid() const { return time_expires_ == 0 || time_expires_ > time(0); }
    void access() { time_accessed_ = time(0); }
    void set_expiration(time_t e) { time_expires_ = e; }
    void set_role(const std::string& r) { role_ = r; }

    nlohmann::json as_json();

protected:
    std::string token_;
    std::string name_;
    std::string role_;
    time_t time_created_, time_accessed_, time_expires_;

};

// Basic constant-time string compare for passwords and session keys
struct boost_stringview_constant_time_string_compare_ne {
    bool operator()(const boost::beast::string_view& a, const boost::beast::string_view& b) const {
        bool r = true;

        if (a.length() != b.length())
            r = false;

        for (size_t x = 0; x < a.length() && x < b.length(); x++) {
            if (a[x] != b[x])
                r = false;
        }

        return r == false;
    }

};

#endif /* ifndef KIS_NET_BEAST_HTTPD_H */
