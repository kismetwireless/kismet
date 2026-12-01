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
#include "kis_httpd_ssl.h"

#include <algorithm>
#include <exception>
#include <random>
#include <utility>

#include <sys/socket.h>

#include "globalregistry.h"

#include "alertracker.h"
#include "configfile.h"
#include "kis_external_policy.h"
#include "messagebus.h"
#include "util.h"

const std::string kis_net_beast_httpd::LOGON_ROLE{"admin"};
const std::string kis_net_beast_httpd::ANY_ROLE{"any"};
const std::string kis_net_beast_httpd::RO_ROLE{"readonly"};

const std::string kis_net_beast_httpd::AUTH_COOKIE{"KISMET"};

std::shared_ptr<kis_net_beast_httpd> kis_net_beast_httpd::create_httpd() {
    auto httpd_interface =
        Globalreg::globalreg->kismet_config->fetch_opt_dfl("httpd_bind_address", "0.0.0.0");
    auto httpd_port =
        Globalreg::globalreg->kismet_config->fetch_opt_as<unsigned short>("httpd_port", 2501);

    boost::asio::ip::address bind_address;

    try {
       bind_address = boost::asio::ip::make_address(httpd_interface);
    } catch (const std::exception& e) {
        _MSG_FATAL("Invalid bind address {} for httpd server; expected interface address: {}",
                httpd_interface,  e.what());
        Globalreg::globalreg->fatal_condition = 1;
        return nullptr;
    }

    std::shared_ptr<kis_net_beast_httpd> mon;

    // TODO probably need to build SSL here?

    try {
        auto endpoint = boost::asio::ip::tcp::endpoint(bind_address, httpd_port);

        _MSG_INFO("Starting Beast webserver on {}:{}", endpoint.address(), endpoint.port());

        mon = std::shared_ptr<kis_net_beast_httpd>(new kis_net_beast_httpd(endpoint));
    } catch (const std::exception& e) {
        _MSG_FATAL("Unable to start httpd server on {}:{}: {}",
                httpd_interface, httpd_port, e.what());
        Globalreg::globalreg->fatal_condition = 1;
        return nullptr;
    }

    Globalreg::globalreg->register_lifetime_global(mon);
    Globalreg::globalreg->register_deferred_global(mon);
    Globalreg::globalreg->insert_global(global_name(), mon);

    return mon;
}

kis_net_beast_httpd::kis_net_beast_httpd(boost::asio::ip::tcp::endpoint& endpoint) :
    lifetime_global{},
    deferred_startup{},
    running{false},
    endpoint{endpoint},
    acceptor{Globalreg::globalreg->io},
    max_connections_{512},
    max_connections_per_addr_{128},
    conn_count_{0},
    conn_limit_warned_{0},
    max_websockets_{256},
    max_websockets_per_addr_{64},
    ws_count_{0},
    ws_limit_warned_{0},
    ws_max_queue_{64 * 1024 * 1024},
    conns_stopping_{false},
    ssl_acceptor{Globalreg::globalreg->io} {

    route_mutex.set_name("kis_net_beast_httpd route vector");
    auth_mutex.set_name("kis_net_beast_httpd auth");
    conn_mutex.set_name("kis_net_beast_httpd connections");
    login_limit_mutex.set_name("kis_net_beast_httpd login limit");
    static_dir_mutex.set_name("kis_net_beast_httpd static dirs");

    // Reported by fetch_port() and fetch_using_ssl(), for the server announcement and the console
    port = endpoint.port();
    auth_cookie_name = fmt::format("{}_{}", AUTH_COOKIE, port);
    use_ssl = false;
    https_proxy_ = false;
}

void kis_net_beast_httpd::trigger_deferred_startup() {
    auto alertracker = Globalreg::fetch_mandatory_global_as<alert_tracker>();

    register_mime_type("html", "text/html");
    register_mime_type("htm", "text/html");
    register_mime_type("css", "text/css");
    register_mime_type("js", "application/javascript");
    register_mime_type("json", "application/json");
    register_mime_type("webmanifest", "application/manifest+json");
    register_mime_type("prettyjson", "application/json");
    register_mime_type("ekjson", "application/json");
    register_mime_type("itjson", "application/json");
    register_mime_type("cmd", "application/json");
    register_mime_type("jcmd", "application/json");
    register_mime_type("xml", "application/xml");
    register_mime_type("png", "image/png");
    register_mime_type("jpg", "image/jpeg");
    register_mime_type("jpeg", "image/jpeg");
    register_mime_type("gif", "image/gif");
    register_mime_type("bmp", "image/bmp");
    register_mime_type("ico", "image/vnd.microsoft.icon");
    register_mime_type("svg", "image/svg+xml");
    register_mime_type("svgz", "image/svg+xml");
    register_mime_type("txt", "text/plain");
    register_mime_type("pcap", "application/vnd.tcpdump.pcap");
    register_mime_type("pcapng", "application/vnd.tcpdump.pcap");
    register_mime_type("ttf", "font/ttf");
    register_mime_type("otf", "font/otf");
    register_mime_type("eot", "application/vnd.ms-fontobject");
    register_mime_type("woff", "font/woff");
    register_mime_type("woff2", "font/woff2");


    for (const auto& m : Globalreg::globalreg->kismet_config->fetch_opt_vec("httpd_mime")) {
        auto comps = str_tokenize(m, ":");

        if (comps.size() != 2) {
            _MSG_ERROR("Expected config option httpd_mime=extension:type, got {}", m);
            continue;
        }

        register_mime_type(comps[0], comps[1]);
    }

    allow_auth_creation = Globalreg::globalreg->kismet_config->fetch_opt_bool("httpd_allow_auth_creation", true);
    allow_auth_view = Globalreg::globalreg->kismet_config->fetch_opt_bool("httpd_allow_auth_view", true);

    admin_username = Globalreg::globalreg->kismet_config->fetch_opt("httpd_username");
    admin_password = Globalreg::globalreg->kismet_config->fetch_opt("httpd_password");

    auto user_config_path =
        Globalreg::globalreg->kismet_config->fetch_opt_path("httpd_auth_file",
                "%h/.kismet/kismet_httpd.conf");

    if (admin_username != "" || admin_password != "") {
        if (admin_username == "") {
            _MSG_FATAL("Found a httpd_password in a global configuration file, such as kismet.conf, "
                    "kismet_httpd.conf, or kismet_site.conf, but did not find a httpd_username "
                    "configuration option.");
            Globalreg::globalreg->fatal_condition = 1;
            return;
        } else if (admin_password == "") {
            _MSG_FATAL("Found a httpd_username in a global configuration file, such as kismet.conf, "
                    "kismet_httpd.conf, or kismet_site.conf, but did not find a httpd_password "
                    "configuration option.");
            Globalreg::globalreg->fatal_condition = 1;
            return;
        } else {
            alertracker->raise_one_shot("GLOBALHTTPDUSER",
                    "SYSTEM", kis_alert_severity::info,
                    fmt::format("Found a httpd_username and httpd_password configuration in a global Kismet "
                        "config file, such as kismet.conf, kismet_httpd.conf, or kismet_site.conf.  "
                        "Any login in the user configuration file {} will be ignored.", user_config_path), -1);
        }

        global_login_config = true;
    } else {
        global_login_config = false;

        config_file user_httpd_config;
        user_httpd_config.set_plain(true);
        user_httpd_config.parse_config(user_config_path);

        admin_username = user_httpd_config.fetch_opt("httpd_username");
        admin_password = user_httpd_config.fetch_opt("httpd_password");

        if ((admin_username == "" || admin_password == "") && (admin_username != "" || admin_password != "")) {
            _MSG_ERROR("Found a partial configuration in {}, resetting login information.", user_config_path);
            admin_username = "";
            admin_password = "";
        }
    }

    if (admin_password == "") {
        _MSG("This is the first time Kismet has been run as this user.  You will need to set an "
                "administrator username and password before you can use any features of Kismet.  Visit "
                "http://localhost:2501/ to configure the initial login, or consult the Kismet "
                "documentation at https://www.kismetwireless.net/docs/readme/configuring/webserver/ about how to "
                "set a password manually.", MSGFLAG_INFO | MSGFLAG_LOCAL);
    }

    load_auth();

    // HMAC-SHA256 keys shorter than its 32 byte output can be guessed offline from one token
    constexpr size_t jwt_key_min = 32;

    jwt_auth_key = Globalreg::globalreg->kismet_config->fetch_opt_dfl("httpd_jwt_key", "");
    if (jwt_auth_key.length() == 0) {
        std::random_device rnd;
        // uint8_t isn't a valid uniform_int_distribution type
        auto dist = std::uniform_int_distribution<unsigned int>(0, 0xFF);
        char rdata[jwt_key_min];

        for (size_t i = 0; i < jwt_key_min; i++)
            rdata[i] = static_cast<char>(dist(rnd));

        jwt_auth_key = std::string(rdata, jwt_key_min);
    } else if (jwt_auth_key.length() < jwt_key_min) {
        _MSG_FATAL("Invalid httpd_jwt_key value, expected at least {} characters; remove it to "
                "use a random key for each run", jwt_key_min);
        Globalreg::globalreg->fatal_condition = 1;
        return;
    }

    jwt_auth_issuer = Globalreg::globalreg->kismet_config->fetch_opt_dfl("httpd_jwt_issuer", "kismet");

    allow_cors_ =
        Globalreg::globalreg->kismet_config->fetch_opt_bool("httpd_allow_cors", false);
    allowed_cors_referrer_ =
        Globalreg::globalreg->kismet_config->fetch_opt_dfl("httpd_allowed_origin", "");

    max_connections_ =
        Globalreg::globalreg->kismet_config->fetch_opt_as<unsigned int>("httpd_max_connections",
                max_connections_);
    max_connections_per_addr_ =
        Globalreg::globalreg->kismet_config->fetch_opt_as<unsigned int>("httpd_max_connections_per_ip",
                max_connections_per_addr_);
    max_websockets_ =
        Globalreg::globalreg->kismet_config->fetch_opt_as<unsigned int>("httpd_max_websockets",
                max_websockets_);
    max_websockets_per_addr_ =
        Globalreg::globalreg->kismet_config->fetch_opt_as<unsigned int>("httpd_max_websockets_per_ip",
                max_websockets_per_addr_);
    large_lists_.set_max(
        Globalreg::globalreg->kismet_config->fetch_opt_as<unsigned int>("httpd_max_large_lists",
                large_lists_.max()));
    ws_max_queue_ =
        static_cast<size_t>(Globalreg::globalreg->kismet_config->fetch_opt_as<unsigned int>("httpd_websocket_max_queue_mb",
                    ws_max_queue_ / (1024 * 1024))) * 1024 * 1024;

    {
        login_failure_limit::settings ls;
        auto conf_seconds = [](const std::string& key, std::chrono::seconds dfl) {
            return std::chrono::seconds{Globalreg::globalreg->kismet_config->fetch_opt_as<unsigned int>(key,
                    static_cast<unsigned int>(dfl.count()))};
        };

        ls.max_failures =
            Globalreg::globalreg->kismet_config->fetch_opt_as<unsigned int>("httpd_login_max_failures",
                    ls.max_failures);
        ls.window = conf_seconds("httpd_login_failure_window", ls.window);
        ls.lockout = conf_seconds("httpd_login_lockout", ls.lockout);
        ls.max_lockout = conf_seconds("httpd_login_max_lockout", ls.max_lockout);

        auto alert_ref =
            alertracker->activate_configured_alert("LOGINLOCKOUT", "SYSTEM", kis_alert_severity::high,
                    "Too many wrong web login passwords came from one address, so passwords from it "
                    "are refused for a while (httpd_login_max_failures).  Someone may be guessing "
                    "the Kismet password.");

        kis_lock_guard<kis_mutex> lk(login_limit_mutex, "httpd login limit config");
        login_limit_.configure(ls);
        login_lockout_alert_ref_ = alert_ref;
    }

    https_proxy_ = Globalreg::globalreg->kismet_config->fetch_opt_bool("httpd_https_proxy", false);
    public_url_ = Globalreg::globalreg->kismet_config->fetch_opt_dfl("httpd_public_url", "");
    if (public_url_.length()) {
        bool valid = public_url_.length() < 1024 &&
            (public_url_.rfind("https://", 0) == 0 || public_url_.rfind("http://", 0) == 0) &&
            std::all_of(public_url_.begin(), public_url_.end(),
                    [](unsigned char c) { return c > 0x20 && c < 0x7F && c != '"' && c != '<' && c != '>' && c != '\\'; });
        if (!valid) {
            _MSG_ERROR("Ignoring httpd_public_url '{}', expected an http:// or https:// address", public_url_);
            public_url_ = "";
        } else if (public_url_.back() != '/') {
            public_url_ += "/";
        }
    }
    if (https_proxy_ && public_url_.rfind("https://", 0) != 0)
        _MSG_ERROR("httpd_https_proxy is set, but httpd_public_url is not an https:// address; set it to the "
                "address the proxy serves Kismet at");

    map_tile_url_ = Globalreg::globalreg->kismet_config->fetch_opt_dfl("httpd_map_tile_url", "");
    if (map_tile_url_.length()) {
        bool valid = map_tile_url_.length() < 1024 &&
            (map_tile_url_.rfind("https://", 0) == 0 || map_tile_url_.rfind("http://", 0) == 0) &&
            map_tile_url_.find("{z}") != std::string::npos &&
            map_tile_url_.find("{x}") != std::string::npos &&
            map_tile_url_.find("{y}") != std::string::npos &&
            std::all_of(map_tile_url_.begin(), map_tile_url_.end(),
                    [](unsigned char c) { return c > 0x20 && c < 0x7F && c != '"' && c != '\'' && c != '<' && c != '>'; });
        if (!valid) {
            _MSG_ERROR("Ignoring httpd_map_tile_url '{}', expected an http:// or https:// address with "
                    "{{z}}, {{x}} and {{y}}", map_tile_url_);
            map_tile_url_ = "";
        }
    }
    map_tile_attribution_ =
        Globalreg::globalreg->kismet_config->fetch_opt_dfl("httpd_map_tile_attribution", "");
    map_tiles_ = Globalreg::globalreg->kismet_config->fetch_opt_dfl("httpd_map_tiles", "ask");
    if (map_tiles_ == "allow") {
        _MSG_ERROR("Ignoring httpd_map_tiles=allow: browsers always ask before loading map tiles; "
                "expected ask or deny");
        map_tiles_ = "ask";
    } else if (map_tiles_ != "deny" && map_tiles_ != "ask") {
        _MSG_ERROR("Ignoring httpd_map_tiles '{}', expected ask or deny", map_tiles_);
        map_tiles_ = "ask";
    }

    redirect_unknown_target_ =
        Globalreg::globalreg->kismet_config->fetch_opt_dfl("httpd_redirect_unknown", "");
    redirect_unknown_ = redirect_unknown_target_.length();

    auto http_data_dir =
        Globalreg::globalreg->kismet_config->fetch_opt_path("httpd_home", "");
    if (http_data_dir == "") {
        _MSG_ERROR("No httpd_home found in the Kismet configs, disabling static file serving. "
                "This will disable the webui entirely, however the REST endpoints will still "
                "function.");
    } else {
        serve_files = true;
        _MSG_INFO("Serving static file content from {}", http_data_dir);

        register_static_dir("/", http_data_dir);
        legacy_ui_dir = http_data_dir + "/legacy";
    }

    allowed_prefix =
        Globalreg::globalreg->kismet_config->fetch_opt("httpd_uri_prefix");

    // Basic session management endpoints
    register_unauth_route("/session/check_setup_ok", {"GET"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                con->set_mime_type("text/plain");
                std::ostream os(&con->response_stream());

                kis_lock_guard<kis_mutex> lk(admin_login_mutex, "httpd check_setup_ok");

                if (global_login_config) {
                    con->set_status(406);
                    os << "Login configured in global config\n";
                } else if (admin_password != "") {
                    con->set_status(200);
                    os << "Login configured in user config\n";
                } else {
                    con->set_status(500);
                    os << "Login not configured\n";
                }
            }));

    register_route("/session/check_login", {"GET"}, LOGON_ROLE,
            std::make_shared<kis_net_web_function_endpoint>(
                [](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                con->set_mime_type("text/plain");
                std::ostream os(&con->response_stream());
                os << "Login valid\n";
            }));

    register_route("/session/check_session", {"GET"}, ANY_ROLE,
            std::make_shared<kis_net_web_function_endpoint>(
                [](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                con->set_mime_type("text/plain");
                std::ostream os(&con->response_stream());
                os << "Session valid\n";
            }));

    register_unauth_route("/session/set_password", {"POST"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {

                con->set_mime_type("text/plain");

                std::ostream os(&con->response_stream());

                if (global_login_config) {
                    con->set_status(boost::beast::http::status::forbidden);
                    os << "Login is configured in global Kismet configuration and may not "
                        "be configured via this API.\n";
                    return;
                }

                // Held from the check through the save, so two first-run requests can't
                // both see no login and race to set it
                kis_lock_guard<kis_mutex> lk(admin_login_mutex, "httpd set_password");

                if (admin_password != "") {
                    if (!con->login_valid() || con->login_role() != LOGON_ROLE) {
                        con->set_status(boost::beast::http::status::forbidden);
                        os << "Login is already configured; The existing login is required "
                            "before it can be changed via this API.\n";
                        return;
                    }
                }

                auto u_k = con->http_variables().find("username");
                auto p_k = con->http_variables().find("password");

                if (u_k == con->http_variables().end() || p_k == con->http_variables().end()) {
                    con->set_status(boost::beast::http::status::bad_request);
                    os << "Missing username or password in request\n";
                    return;
                }

                // The login is saved as config lines, so it must read back unchanged; an
                // empty one would also leave the server open to the next first-run request
                for (const auto& [what, value] : {std::pair<const char *, const std::string&>{"Username", u_k->second},
                        std::pair<const char *, const std::string&>{"Password", p_k->second}}) {
                    auto problem = admin_login_problem(value);
                    if (!problem.empty()) {
                        con->set_status(boost::beast::http::status::bad_request);
                        os << what << " " << problem << "\n";
                        return;
                    }
                }

                if (!set_admin_login(u_k->second, p_k->second)) {
                    con->set_status(boost::beast::http::status::internal_server_error);
                    os << "Could not save the login; check the Kismet log\n";
                    return;
                }

                _MSG_INFO("A new administrator login and password have been set.");

                os << "Login configured\n";
            }));

    register_route("/auth/apikey/generate", {"POST"}, LOGON_ROLE, {"cmd"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    con->set_mime_type("text/plain");

                    if (!allow_auth_creation)
                        throw std::runtime_error("auth creation is disabled in the kismet configuration");

                    auto n_auth_name = con->json()["name"].get<std::string>();
                    auto n_auth_role = con->json()["role"].get<std::string>();
                    auto n_duration = con->json()["duration"].get<uint64_t>();

                    time_t expiration = 0;

                    if (n_duration != 0)
                        expiration = time(0) + n_duration;

                    auto token = create_auth(n_auth_name, n_auth_role, expiration);

                    std::ostream os(&con->response_stream());
                    os << token;
                }));

    register_route("/auth/apikey/revoke", {"POST"}, LOGON_ROLE, {"cmd"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    con->set_mime_type("text/plain");

                    if (!allow_auth_creation)
                        throw std::runtime_error("auth creation/deletion is disabled in the kismet configuration");

                    auto n_auth_name = con->json()["name"].get<std::string>();

                    if (n_auth_name == "web logon")
                        throw std::runtime_error("cannot remove autoprovisioned web logon");

                    auto r = remove_auth(n_auth_name);

                    if (!r)
                        throw std::runtime_error("cannot delete unknown auth record");

                    std::ostream os(&con->response_stream());
                    os << "revoked\n";
                }));

    register_route("/auth/apikey/list", {"GET"}, LOGON_ROLE, {},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {

                auto ret = std::make_shared<tracker_element_vector>();

                for (const auto& a : auth_vec) {
                    if (a->name() == "web logon")
                        continue;

                    // Be lazy and don't generate a full tracked element, this is a super rare endpoint anyhow
                    auto amap = std::make_shared<tracker_element_string_map>();
                    amap->insert(std::make_pair("kismet.httpd.auth.name",
                                std::make_shared<tracker_element_string>(a->name())));
                    amap->insert(std::make_pair("kismet.httpd.auth.role",
                                std::make_shared<tracker_element_string>(a->role())));
                    amap->insert(std::make_pair("kismet.httpd.auth.expiration",
                                std::make_shared<tracker_element_uint64>(0, a->expires())));

                    if (allow_auth_view)
                        amap->insert(std::make_pair("kismet.httpd.auth.token",
                                    std::make_shared<tracker_element_string>(a->token())));

                    ret->push_back(amap);
                }

                return ret;

                }, auth_mutex));


    // Test echo websocket
    register_websocket_route("/debug/echo", LOGON_ROLE, {"ws"},
            std::make_shared<kis_net_web_function_endpoint>(
                [](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                con->stream().expires_never();
                auto ws =
                    std::make_shared<kis_net_web_websocket_endpoint>(con,
                        [](std::shared_ptr<kis_net_web_websocket_endpoint> ws,
                            std::shared_ptr<boost::asio::streambuf> buf, bool text) {
                            // Simple echo protocol
                            ws->write(static_cast<const char *>(buf->data().data()), buf->size());
                        });

                ws->text();
                ws->handle_request(con);
                }));

    configure_ssl();

    // How to reach the HTTPS listener, and the CA to trust it with when Kismet made the
    // certificate; both are public, and needed before a client can log in over HTTPS
    register_unauth_route("/ssl/status", {"GET"}, {"json"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                con->set_mime_type("application/json");
                std::ostream os(&con->response_stream());

                nlohmann::json j;
                j["enabled"] = ssl_enabled();
                j["port"] = ssl_enabled() ? fetch_ssl_port() : 0;
                j["generated"] = ssl_ca_pem.length() > 0;
                j["ca_sha256"] = ssl_ca_fingerprint;
                j["https_proxy"] = https_proxy_;
                j["public_url"] = public_url_;
                os << j.dump();
                }));

    // Where the web UI map loads its background from, unless the browser has its own
    // settings; none of it is secret, so any client may read it
    register_unauth_route("/ui/map_tiles", {"GET"}, {"json"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                con->set_mime_type("application/json");
                std::ostream os(&con->response_stream());

                nlohmann::json j;
                j["url"] = map_tile_url_;
                j["attribution"] = map_tile_attribution_;
                j["tiles"] = map_tiles_;
                os << j.dump();
                }));

    register_unauth_route("/ssl/kismet_ca", {"GET"}, {"crt"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                std::ostream os(&con->response_stream());

                if (ssl_ca_pem.length() == 0) {
                    con->set_status(404);
                    con->set_mime_type("text/plain");
                    os << "Kismet did not make the HTTPS certificate\n";
                    return;
                }

                con->set_mime_type("application/x-x509-ca-cert");
                con->set_target_file("kismet_ca.crt");
                os << ssl_ca_pem;
                }));
}

void kis_net_beast_httpd::configure_ssl() {
    auto config = Globalreg::globalreg->kismet_config;

    if (!config->fetch_opt_bool("httpd_ssl", false))
        return;

    auto ssl_port = config->fetch_opt_as<unsigned short>("httpd_ssl_port", 2502);
    auto cert = config->fetch_opt_path("httpd_ssl_cert", "");
    auto key = config->fetch_opt_path("httpd_ssl_key", "");

    try {
        if (ssl_port == 0 || ssl_port == port)
            throw std::runtime_error("httpd_ssl_port needs to be a port other than httpd_port");

        if (cert.empty() != key.empty())
            throw std::runtime_error("httpd_ssl_cert and httpd_ssl_key need to be set together");

        if (cert.empty()) {
            std::vector<std::string> names;
            for (const auto& n : config->fetch_opt_vec("httpd_ssl_names"))
                for (const auto& t : str_tokenize(n, ","))
                    if (t.length())
                        names.push_back(t);

            auto g = kis_httpd_ssl::ensure(config->fetch_opt_path("httpd_ssl_dir", "%h/.kismet/ssl/"), names);
            cert = g.chain_file;
            key = g.key_file;
            ssl_ca_pem = g.ca_pem;
            ssl_ca_fingerprint = g.ca_fingerprint;

            _MSG_INFO("HTTPS: the Kismet CA fingerprint is SHA-256 {}; check it matches when installing "
                    "the CA on a device", ssl_ca_fingerprint);
        }

        auto ctx = std::make_shared<boost::asio::ssl::context>(boost::asio::ssl::context::tls_server);
        ctx->set_options(boost::asio::ssl::context::default_workarounds |
                boost::asio::ssl::context::no_sslv2 |
                boost::asio::ssl::context::no_sslv3 |
                boost::asio::ssl::context::no_tlsv1 |
                boost::asio::ssl::context::no_tlsv1_1 |
                boost::asio::ssl::context::single_dh_use);
        SSL_CTX_set_min_proto_version(ctx->native_handle(), TLS1_2_VERSION);

        // TLS 1.2 limited to forward-secret AEAD suites whatever the system default is;
        // TLS 1.3 suites are all AEAD already
        auto ciphers = config->fetch_opt_dfl("httpd_ssl_ciphers",
                "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
                "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
                "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256");
        if (SSL_CTX_set_cipher_list(ctx->native_handle(), ciphers.c_str()) != 1)
            throw std::runtime_error(fmt::format("no usable cipher in httpd_ssl_ciphers '{}'", ciphers));

        ctx->use_certificate_chain_file(cert);
        ctx->use_private_key_file(key, boost::asio::ssl::context::pem);

        ssl_endpoint = boost::asio::ip::tcp::endpoint(endpoint.address(), ssl_port);
        ssl_ctx = ctx;
    } catch (const std::exception& e) {
        _MSG_FATAL("Could not set up the HTTPS server: {}", e.what());
        Globalreg::globalreg->fatal_condition = 1;
    }
}

kis_net_beast_httpd::~kis_net_beast_httpd() {
    _MSG_INFO("Shutting down HTTPD server...");
    stop_httpd();
}

int kis_net_beast_httpd::start_httpd() {
    if (running)
        return 0;

    boost::system::error_code ec;

    acceptor.open(endpoint.protocol(), ec);
    if (ec) {
        _MSG_FATAL("Could not initialize HTTP server on {}:{} - {}", endpoint.address(), endpoint.port(),
                ec.message());
        Globalreg::globalreg->fatal_condition = 1;
        return -1;
    }

    acceptor.set_option(boost::asio::socket_base::reuse_address(true), ec);
    if (ec) {
        _MSG_FATAL("Could not initialize HTTP server on {}:{}, could not set socket options - {}",
                endpoint.address(), endpoint.port(), ec.message());
        Globalreg::globalreg->fatal_condition = 1;
        return -1;
    }

    acceptor.bind(endpoint, ec);
    if (ec) {
        _MSG_FATAL("Could not initialize HTTP server on {}:{}, could not bind socket - {}",
                endpoint.address(), endpoint.port(), ec.message());
        Globalreg::globalreg->fatal_condition = 1;
        return -1;
    }

    acceptor.listen(boost::asio::socket_base::max_listen_connections, ec);
    if (ec) {
        _MSG_FATAL("Could not initialize HTTP server on {}:{}, could not initiate listen - {}",
                endpoint.address(), endpoint.port(), ec.message());
        Globalreg::globalreg->fatal_condition = 1;
        return -1;
    }

    _MSG_INFO("HTTP server listening on {}:{}", endpoint.address(), endpoint.port());

    if (ssl_ctx != nullptr) {
        ssl_acceptor.open(ssl_endpoint.protocol(), ec);
        if (!ec)
            ssl_acceptor.set_option(boost::asio::socket_base::reuse_address(true), ec);
        if (!ec)
            ssl_acceptor.bind(ssl_endpoint, ec);
        if (!ec)
            ssl_acceptor.listen(boost::asio::socket_base::max_listen_connections, ec);
        if (ec) {
            _MSG_FATAL("Could not initialize HTTPS server on {}:{} - {}", ssl_endpoint.address(),
                    ssl_endpoint.port(), ec.message());
            Globalreg::globalreg->fatal_condition = 1;
            return -1;
        }

        _MSG_INFO("HTTPS server listening on {}:{}", ssl_endpoint.address(), ssl_endpoint.port());
    }

    running = true;

    start_accept();

    if (ssl_ctx != nullptr)
        start_ssl_accept();

    return 1;
}

int kis_net_beast_httpd::stop_httpd() {
    if (!running)
        return 0;

    running = false;

    if (acceptor.is_open()) {
        try {
            acceptor.cancel();
            acceptor.close();
        } catch (const std::exception& e) {
            ;
        }
    }

    if (ssl_acceptor.is_open()) {
        try {
            ssl_acceptor.cancel();
            ssl_acceptor.close();
        } catch (const std::exception& e) {
            ;
        }
    }

    // Wake every open connection, including long-lived websockets, and wait for them to finish
    std::unique_lock<kis_mutex> lk(conn_mutex);
    conns_stopping_ = true;

    for (const auto& [s, fd] : conn_fds_)
        ::shutdown(fd, SHUT_RDWR);

    if (!conn_cv_.wait_for(lk, std::chrono::seconds(5), [this] { return conn_count_ == 0; }))
        _MSG_ERROR("{} HTTP connection(s) still open after stopping the web server", conn_count_);

    return 1;
}

std::string kis_net_beast_httpd::decode_uri(boost::beast::string_view in, bool query) {
    std::string ret;
    ret.reserve(in.length());

    std::string::size_type p = 0;

    while (p < in.length()) {
        if (in[p] == '%' && (p + 2) < in.length() &&
                std::isxdigit(static_cast<unsigned char>(in[p+1])) &&
                std::isxdigit(static_cast<unsigned char>(in[p+2]))) {
            char c1 = in[p+1] - (in[p+1] <= '9' ? '0' : (in[p+1] <= 'F' ? 'A' : 'a') - 10);
            char c2 = in[p+2] - (in[p+2] <= '9' ? '0' : (in[p+2] <= 'F' ? 'A' : 'a') - 10);
            ret += char(16 * c1 + c2);
            p += 3;
            continue;
        }

        // Plusses are spaces in queries but not URIs
        if (query && in[p] == '+') {
            ret += ' ';
            p++;
            continue;
        }

        ret += in[p++];
    }

    return ret;
}

// Split on the raw text and decode each name and value after, so an encoded & or = stays
// part of its value instead of starting another variable
void kis_net_beast_httpd::decode_variables(const boost::beast::string_view raw,
        http_var_map_t& var_map, bool query) {
    boost::beast::string_view::size_type pos = 0;
    while (pos != boost::beast::string_view::npos) {
        auto next = raw.find("&", pos);

        boost::beast::string_view varline;

        if (next == boost::beast::string_view::npos) {
            varline = raw.substr(pos, raw.length());
            pos = next;
        } else {
            varline = raw.substr(pos, next - pos);
            pos = next + 1;
        }

        auto eqpos = varline.find("=");

        if (eqpos == boost::beast::string_view::npos)
            var_map[decode_uri(varline, query)] = "";
        else
            var_map[decode_uri(varline.substr(0, eqpos), query)] =
                decode_uri(varline.substr(eqpos + 1, varline.length()), query);
    }
}

std::string kis_net_beast_httpd::decode_get_variables(const boost::beast::string_view uri,
        http_var_map_t& var_map) {

    auto q_pos = uri.find_first_of("?");

    if (q_pos == boost::beast::string_view::npos)
        return std::string(uri);

    kis_net_beast_httpd::decode_variables(uri.substr(q_pos + 1, uri.length()), var_map, false);

    return std::string(uri.substr(0, q_pos));
}

// Like variables, split the raw header and decode each name and value after
void kis_net_beast_httpd::decode_cookies(const boost::beast::string_view raw, http_cookie_map_t& var_map) {
    boost::beast::string_view::size_type pos = 0;
    while (pos != boost::beast::string_view::npos && pos < raw.length()) {
        if (raw[pos] == ' ') {
            pos++;
            continue;
        }

        auto eq = raw.find("=", pos);

        if (eq == boost::beast::string_view::npos)
            break;

        auto end = raw.find(";", eq);

        if (end == boost::beast::string_view::npos)
            end = raw.length();

        var_map[decode_uri(raw.substr(pos, eq - pos), true)] =
            decode_uri(raw.substr(eq + 1, end - (eq + 1)), true);

        pos = end + 1;
    }
}

void kis_net_beast_httpd::register_mime_type(const std::string& extension, const std::string& type) {
    mime_map.emplace(std::make_pair(extension, type));
}

void kis_net_beast_httpd::remove_mime_type(const std::string& extension) {
    auto k = mime_map.find(extension);
    if (k != mime_map.end())
        mime_map.erase(k);
}

std::string kis_net_beast_httpd::resolve_mime_type(const std::string& extension) {
    auto dpos = extension.find_last_of(".");

    if (dpos == std::string::npos) {
        auto k = mime_map.find(extension);
        if (k != mime_map.end())
            return k->second;
    } else {
        auto k = mime_map.find(extension.substr(dpos + 1, extension.length()));
        if (k != mime_map.end())
            return k->second;
    }

    return "text/plain";
}

std::string kis_net_beast_httpd::resolve_mime_type(const boost::beast::string_view& extension) {
    auto dpos = extension.find_last_of(".");

    if (dpos == boost::beast::string_view::npos) {
        auto k = mime_map.find(static_cast<std::string>(extension));
        if (k != mime_map.end())
            return k->second;
    } else {
        auto k = mime_map.find(static_cast<std::string>(extension.substr(dpos + 1, extension.length())));
        if (k != mime_map.end())
            return k->second;
    }

    return "text/plain";

}

void kis_net_beast_httpd::register_route(const std::string& route, const std::list<std::string>& verbs,
        const std::string& role, std::shared_ptr<kis_net_web_endpoint> handler) {

    if (role.length() == 0)
        throw std::runtime_error("can not register auth http route with no role");

    return register_route(route, verbs, std::list<std::string>{role}, handler);
}

void kis_net_beast_httpd::register_route(const std::string& route, const std::list<std::string>& verbs,
        const std::list<std::string>& roles, std::shared_ptr<kis_net_web_endpoint> handler) {

    if (roles.size() == 0)
        throw std::runtime_error("can not register auth http route with no role");

    kis_lock_guard<kis_mutex> lk(route_mutex, "beast_httpd register_route");

    std::list<boost::beast::http::verb> b_verbs;
    for (const auto& v : verbs)
        b_verbs.emplace_back(boost::beast::http::string_to_verb(v));

    route_vec.emplace_back(std::make_shared<kis_net_beast_route>(route, b_verbs, true, roles, handler));
}

void kis_net_beast_httpd::register_route(const std::string& route,
        const std::list<std::string>& verbs, const std::string& role,
        const std::list<std::string>& extensions, std::shared_ptr<kis_net_web_endpoint> handler) {

    if (role.length() == 0)
        throw std::runtime_error("can not register auth http route with no role");

    return register_route(route, verbs, std::list<std::string>{role}, extensions, handler);
}

void kis_net_beast_httpd::register_route(const std::string& route,
        const std::list<std::string>& verbs, const std::list<std::string>& roles,
        const std::list<std::string>& extensions, std::shared_ptr<kis_net_web_endpoint> handler) {

    if (roles.size() == 0)
        throw std::runtime_error("can not register auth http route with no role");

    kis_lock_guard<kis_mutex> lk(route_mutex, "beast_httpd register_route (extensions)");

    std::list<boost::beast::http::verb> b_verbs;
    for (const auto& v : verbs)
        b_verbs.emplace_back(boost::beast::http::string_to_verb(v));

    route_vec.emplace_back(std::make_shared<kis_net_beast_route>(route, b_verbs, true, roles, extensions, handler));
}

void kis_net_beast_httpd::set_route_body_limit(const std::shared_ptr<kis_net_web_endpoint>& handler,
        size_t limit) {
    kis_lock_guard<kis_mutex> lk(route_mutex, "beast_httpd set_route_body_limit");

    for (const auto& r : route_vec)
        if (r->get_handler() == handler)
            r->set_body_limit(limit);
}

void kis_net_beast_httpd::remove_route(const std::string& route) {
    kis_lock_guard<kis_mutex> lk(route_mutex, "beast_httpd remove_route");

    for (auto i = route_vec.begin(); i != route_vec.end(); ++i) {
        if ((*i)->route() == route) {
            route_vec.erase(i);
            return;
        }
    }
}

void kis_net_beast_httpd::remove_route(const std::shared_ptr<kis_net_web_endpoint>& handler) {
    kis_lock_guard<kis_mutex> lk(route_mutex, "beast_httpd remove_route handler");

    const auto owned = [&handler](const std::shared_ptr<kis_net_beast_route>& r) {
        return r->get_handler() == handler;
    };

    route_vec.erase(std::remove_if(route_vec.begin(), route_vec.end(), owned), route_vec.end());
    std::erase_if(external_route_vec, [&owned](const external_route& e) { return owned(e.route); });
}

std::string kis_net_beast_httpd::register_external_route(const std::string& path, const std::string& verb,
        uint64_t owner, std::shared_ptr<kis_net_web_endpoint> handler) {
    auto problem = external_route_problem(path);
    if (!problem.empty())
        return problem;

    if (!external_route_verb_ok(verb))
        return "method must be GET, POST, PUT or DELETE";

    // Files and built-in routes win at request time anyway; refusing here tells the plugin
    if (static_file_exists(path))
        return "path is a static file";

    // Every route regex is built and matched under route_mutex, as std::regex's locale use races
    kis_lock_guard<kis_mutex> lk(route_mutex, "beast_httpd register_external_route");

    kis_net_beast_httpd_connection::uri_param_t params;
    http_var_map_t vars;

    for (const auto& r : route_vec)
        if (r->match_url(path, params, vars))
            return "path is served by a built-in route";

    // Plugin routes are literal, so the same request path is the same string
    for (const auto& e : external_route_vec) {
        if (e.path != path)
            continue;

        auto clash = external_route_clash(owner, verb, e.owner, e.verb);
        if (!clash.empty())
            return clash;
    }

    // No peer-chosen regex: the pattern is the escaped literal path
    external_route_vec.emplace_back(external_route{owner, path, verb,
            std::make_shared<kis_net_beast_route>(external_route_pattern(path),
                std::list<boost::beast::http::verb>{boost::beast::http::string_to_verb(verb)},
                true, std::list<std::string>{LOGON_ROLE}, handler)});
    return {};
}

void kis_net_beast_httpd::register_unauth_route(const std::string& route,
        const std::list<std::string>& verbs,
        std::shared_ptr<kis_net_web_endpoint> handler) {
    kis_lock_guard<kis_mutex> lk(route_mutex, "beast_httpd register_unauth_route");
    std::list<boost::beast::http::verb> b_verbs;
    for (const auto& v : verbs)
        b_verbs.emplace_back(boost::beast::http::string_to_verb(v));
    route_vec.emplace_back(std::make_shared<kis_net_beast_route>(route, b_verbs, false,
                std::list<std::string>{""}, handler));
}

void kis_net_beast_httpd::register_unauth_route(const std::string& route,
        const std::list<std::string>& verbs,
        const std::list<std::string>& extensions, std::shared_ptr<kis_net_web_endpoint> handler) {
    kis_lock_guard<kis_mutex> lk(route_mutex, "beast_httpd register_unauth_route (extensions)");
    std::list<boost::beast::http::verb> b_verbs;
    for (const auto& v : verbs)
        b_verbs.emplace_back(boost::beast::http::string_to_verb(v));
    route_vec.emplace_back(std::make_shared<kis_net_beast_route>(route, b_verbs, false,
                std::list<std::string>{""},
                extensions, handler));
}

void kis_net_beast_httpd::register_websocket_route(const std::string& route,
        const std::string& role, const std::list<std::string>& extensions,
        std::shared_ptr<kis_net_web_endpoint> handler) {
    return register_websocket_route(route, std::list<std::string>{role}, extensions, handler);
}

void kis_net_beast_httpd::register_websocket_route(const std::string& route,
        const std::list<std::string>& roles, const std::list<std::string>& extensions,
        std::shared_ptr<kis_net_web_endpoint> handler) {
    kis_lock_guard<kis_mutex> lk(route_mutex, "beast_httpd register_websocket_route");

    websocket_route_vec.emplace_back(std::make_shared<kis_net_beast_route>(route,
                std::list<boost::beast::http::verb>{}, true, roles, extensions, handler));

}

std::shared_ptr<kis_net_beast_route> kis_net_beast_httpd::find_endpoint(std::shared_ptr<kis_net_beast_httpd_connection> con) {
    const auto uri = static_cast<const std::string>(con->uri());
    std::shared_ptr<kis_net_beast_route> external;

    {
        kis_lock_guard<kis_mutex> lk(route_mutex, "beast_httpd find_endpoint");

        for (const auto& r : route_vec) {
            if (r->match_url(uri, con->uri_params_, con->http_variables_))
                return r;
        }

        // One route per verb on a plugin path; take the request's verb, or any route on the
        // path so the request gets a 405
        const external_route *path_match = nullptr;

        for (const auto& e : external_route_vec) {
            if (path_match == nullptr) {
                if (!e.route->match_url(uri, con->uri_params_, con->http_variables_))
                    continue;
                path_match = &e;
            } else if (e.path != path_match->path) {
                continue;
            }

            if (e.route->match_verb(con->verb())) {
                external = e.route;
                break;
            }
        }

        if (external == nullptr && path_match != nullptr)
            external = path_match->route;
    }

    // Plugin routes come after static files too; only a matched one costs a file check, and
    // that stays outside the route lock
    if (external != nullptr && static_file_exists(uri.substr(0, uri.find('?'))))
        return nullptr;

    return external;
}

std::shared_ptr<kis_net_beast_route> kis_net_beast_httpd::find_websocket_endpoint(std::shared_ptr<kis_net_beast_httpd_connection> con) {
    kis_lock_guard<kis_mutex> lk(route_mutex, "beast_httpd find_websocket_endpoint");

    for (const auto& r : websocket_route_vec) {
        if (r->match_url(static_cast<const std::string>(con->uri()), con->uri_params_, con->http_variables_))
            return r;
    }

    return nullptr;
}

void kis_net_beast_httpd::strip_uri_prefix(boost::beast::string_view& uri_view) {
    if (allowed_prefix.length() == 0)
        return;

    if (uri_view.starts_with(allowed_prefix)) {
        uri_view.remove_prefix(std::min(allowed_prefix.length(), uri_view.size()));
    }
}

kis_net_beast_route::kis_net_beast_route(const std::string& route,
        const std::list<boost::beast::http::verb>& verbs,
        bool login, const std::list<std::string>& roles, std::shared_ptr<kis_net_web_endpoint> handler) :
    handler{handler},
    route_{route},
    verbs_{verbs},
    login_{login},
    roles_{roles},
    match_types{false} {

    // Generate the keys list
    for (auto i = std::sregex_token_iterator(route.begin(), route.end(), path_re);
            i != std::sregex_token_iterator(); i++) {
        match_keys.push_back(static_cast<std::string>(*i));
    }

    match_keys.push_back("GETVARS");

    // Generate the extractor expressions
    auto ext_str = std::regex_replace(route, path_re, path_capture_pattern);
    // Match the RE + http variables
    match_re = std::regex(fmt::format("^{}(\\?.*?)?$", ext_str));
}

kis_net_beast_route::kis_net_beast_route(const std::string& route,
        const std::list<boost::beast::http::verb>& verbs,
        bool login, const std::list<std::string>& roles,
        const std::list<std::string>& extensions, std::shared_ptr<kis_net_web_endpoint> handler) :
    handler{handler},
    route_{route},
    verbs_{verbs},
    login_{login},
    roles_{roles},
    match_types{true} {

    // Generate the keys list
    for (auto i = std::sregex_token_iterator(route.begin(), route.end(), path_re);
            i != std::sregex_token_iterator(); i++) {
        match_keys.push_back(static_cast<std::string>(*i));
    }

    match_keys.push_back("FILETYPE");
    match_keys.push_back("GETVARS");

    // Generate the file type regex
    auto ft_regex = std::string("\\.(");
    if (extensions.size() == 0) {
        // If passed an empty list we accept all types and resolve during serialization
        ft_regex += "[A-Za-z0-9]+";
    } else {
        bool prepend_pipe = false;
        for (const auto& i : extensions) {
            if (prepend_pipe)
                ft_regex += fmt::format("|{}", i);
            else
                ft_regex += fmt::format("{}", i);
            prepend_pipe = true;
        }
    }
    ft_regex += ")";

    // Generate the extractor expressions
    auto ext_str = std::regex_replace(route, path_re, path_capture_pattern);

    // Match the RE + filetypes + http variables
    match_re = std::regex(fmt::format("^{}{}(\\?.*?)?$", ext_str, ft_regex));
}

bool kis_net_beast_route::match_url(const std::string& url,
        kis_net_beast_httpd_connection::uri_param_t& uri_params,
        kis_net_beast_httpd::http_var_map_t& uri_variables) {

    auto match_values = std::smatch();

    if (!std::regex_match(url, match_values, match_re))
        return false;

    if (match_values.size() != match_keys.size() + 1) {
        // _MSG_ERROR("(DEBUG) HTTP req {} didn't match enough elements, {} wanted {}", url, match_values.size(), match_keys.size());
        return false;
    }

    size_t key_num = 0;
    bool first = true;
    for (const auto& i : match_values) {
        if (first) {
            first = false;
            continue;
        }

        if (key_num >= match_keys.size()) {
            // _MSG_ERROR("(DEBUG) HTTP req {} matched more values than known keys in route, something is wrong key pos {}", url, key_num);
            continue;
        }

        uri_params.emplace(std::make_pair(match_keys[key_num], static_cast<std::string>(i)));
        key_num++;
    }

    return true;
}

bool kis_net_beast_route::match_verb(boost::beast::http::verb verb) {
    for (const auto& v : verbs_)
        if (v == verb)
            return true;
    return false;
}

bool kis_net_beast_route::match_role(bool login, const std::string& role) {
    // Routes without a login are open to everyone, whatever the role of a token or cookie
    // the client sends along
    if (!login_)
        return true;

    if (!login)
        return false;

    bool valid = false;
    bool any = false;

    for (const auto& r : roles_) {
        if (r == kis_net_beast_httpd::ANY_ROLE)
            any = true;

        constant_time_string_compare_ne compare;

        if (!compare(r, role))
            valid = true;
    }

    // If the endpoint allows any role, always accept
    if (any)
        return true;

    // If the supplied role is logon, it can do everything
    if (role == kis_net_beast_httpd::LOGON_ROLE)
        return true;

    return valid;
}

void kis_net_beast_route::invoke(std::shared_ptr<kis_net_beast_httpd_connection> connection) {
    handler->handle_request(connection);
}
