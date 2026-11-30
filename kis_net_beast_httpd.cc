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

#include <boost/asio/post.hpp>
#include <atomic>
#include <exception>
#include <future>

#include <algorithm>
#include <cstring>
#include <iostream>
#include <fstream>
#include <limits>
#include <random>
#include <sstream>
#include <utility>

#include <ftw.h>
#include <sys/socket.h>
#include <stdio.h>
#include <sys/stat.h>

#include "globalregistry.h"

#include "alertracker.h"
#include "base64.h"
#include "configfile.h"
#include "json_number.h"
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
    kis_lock_guard<kis_mutex> lk(conn_mutex, "beast_httpd claim_connection");

    auto ai = conn_by_addr_.find(addr);
    auto addr_count = ai == conn_by_addr_.end() ? 0 : ai->second;

    if ((max_connections_ > 0 && conn_count_ >= max_connections_) ||
            (max_connections_per_addr_ > 0 && addr_count >= max_connections_per_addr_)) {
        auto now = time(0);

        if (now - conn_limit_warned_ >= 60) {
            conn_limit_warned_ = now;
            _MSG_ERROR("Refusing HTTP connections from {}: too many open connections ({} from "
                    "this address, {} total; httpd_max_connections_per_ip={}, "
                    "httpd_max_connections={})", addr, addr_count, conn_count_,
                    max_connections_per_addr_, max_connections_);
        }

        return nullptr;
    }

    conn_count_++;
    conn_by_addr_[addr] = addr_count + 1;

    return std::unique_ptr<kis_net_beast_conn_slot>(new kis_net_beast_conn_slot(shared_from_this(), addr));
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
                    "total; httpd_max_websockets_per_ip={}, httpd_max_websockets={})", addr,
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

void kis_net_beast_httpd::watch_websocket_auth(const std::shared_ptr<kis_net_web_websocket_endpoint>& ws) {
    kis_lock_guard<kis_mutex> lk(ws_auth_mutex, "beast_httpd watch_websocket_auth");

    // Closed sockets are dropped here, so the list only holds open ones
    ws_auth_watch_.erase(std::remove_if(ws_auth_watch_.begin(), ws_auth_watch_.end(),
                [](const auto& w) { return w.expired(); }), ws_auth_watch_.end());

    ws_auth_watch_.emplace_back(ws);
}

// Request bodies on routes without their own limit
constexpr size_t default_body_limit = 100000;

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

                    slot->attach(tcp_socket.socket().native_handle());

                    boost::beast::flat_buffer read_buffer;

                    while (tcp_socket.socket().is_open()) {
                        // Associate the socket
                        auto conn = std::make_shared<kis_net_beast_httpd_connection>(tcp_socket,
                                read_buffer, shared_from_this());

                        // Run the connection
                        auto retain = conn->start();

                        if (retain == false)
                            break;

                        // An idle keep-alive socket holds only the pipelined bytes, if any
                        read_buffer.shrink_to_fit();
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

                    slot->attach(boost::beast::get_lowest_layer(*tls).socket().native_handle());

                    // The handshake runs on the socket's strand so a stalled client times out
                    auto hs_promise = std::make_shared<std::promise<boost::system::error_code>>();
                    auto hs_future = hs_promise->get_future();
                    boost::system::error_code hs_ec;

                    try {
                        boost::asio::post(tls->get_executor(), [tls, hs_promise]() {
                            try {
                                boost::beast::get_lowest_layer(*tls).expires_after(std::chrono::seconds(30));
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

                    while (boost::beast::get_lowest_layer(*tls).socket().is_open()) {
                        auto conn = std::make_shared<kis_net_beast_httpd_connection>(*tls,
                                read_buffer, shared_from_this());

                        if (conn->start() == false)
                            break;

                        read_buffer.shrink_to_fit();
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

std::string kis_net_beast_httpd::admin_login_problem(const std::string& value) {
    if (value.empty())
        return "can not be empty";

    if (value.length() > admin_login_max)
        return fmt::format("can be at most {} characters", admin_login_max);

    // Control characters include line breaks, which would split the saved line
    for (const auto c : value) {
        const auto u = static_cast<unsigned char>(c);
        if (u < 0x20 || u == 0x7f)
            return "can not contain control characters";
    }

    // The config file reader strips spaces at either end
    if (value.front() == ' ' || value.back() == ' ')
        return "can not start or end with a space";

    return "";
}

bool kis_net_beast_httpd::set_admin_login(const std::string& username, const std::string& password) {
    auto user_config_path =
        Globalreg::globalreg->kismet_config->fetch_opt_path("httpd_auth_file",
                "%h/.kismet/kismet_httpd.conf");

    config_file user_httpd_config;
    user_httpd_config.set_plain(true);
    user_httpd_config.parse_config(user_config_path);

    kis_lock_guard<kis_mutex> lk(admin_login_mutex, "httpd set_admin_login");

    user_httpd_config.set_opt("httpd_username", username, true);
    user_httpd_config.set_opt("httpd_password", password, true);

    // A login that isn't saved would be gone after a restart, leaving the server open to
    // the next first-run request, so the old one stays until the new one is saved
    if (user_httpd_config.save_config(user_config_path) < 0)
        return false;

    admin_username = username;
    admin_password = password;

    return true;
}

bool kis_net_beast_httpd::check_admin_login(const std::string& username, const std::string& password) {
    constant_time_string_compare_ne compare;
    kis_lock_guard<kis_mutex> lk(admin_login_mutex, "httpd check_admin_login");
    // Both are always compared, so the time taken doesn't show whether the username matched
    const bool user_ok = !compare(username, admin_username);
    const bool pass_ok = !compare(password, admin_password);
    return user_ok & pass_ok;
}

bool kis_net_beast_httpd::admin_login_configured() {
    kis_lock_guard<kis_mutex> lk(admin_login_mutex, "httpd admin_login_configured");
    return admin_password != "";
}

kis_net_beast_httpd::password_login kis_net_beast_httpd::check_password_login(const std::string& addr,
        const std::string& username, const std::string& password, std::chrono::seconds& retry_after) {
    retry_after = std::chrono::seconds{0};

    // With no login set there's nothing to guess, and first-run setup stays open (ACCESS-006)
    if (!admin_login_configured())
        return check_admin_login(username, password) ? password_login::valid : password_login::invalid;

    // An IPv6 client is counted by its /64
    const auto key = login_failure_limit::addr_key(addr);
    std::optional<login_failure_limit::lockout> lockout;
    unsigned int unlogged = 0;
    bool log_lockout = false;
    int alert_ref = -1;

    {
        kis_lock_guard<kis_mutex> lk(login_limit_mutex, "httpd check_password_login");

        if (!login_limit_.enabled())
            return check_admin_login(username, password) ? password_login::valid : password_login::invalid;

        const auto now = login_failure_limit::clock::now();

        retry_after = login_limit_.locked_for(key, now);
        if (retry_after.count() > 0)
            return password_login::locked_out;

        if (check_admin_login(username, password)) {
            login_limit_.succeeded(key, now);
            return password_login::valid;
        }

        lockout = login_limit_.failed(key, now);

        if (lockout.has_value()) {
            alert_ref = login_lockout_alert_ref_;

            if (now - login_lockout_log_minute_ >= std::chrono::minutes{1}) {
                login_lockout_log_minute_ = now;
                login_lockout_logged_ = 0;
            }

            if (login_lockout_logged_ < login_lockout_logs_per_min) {
                login_lockout_logged_++;
                log_lockout = true;
                unlogged = std::exchange(login_lockout_unlogged_, 0);
            } else {
                login_lockout_unlogged_++;
            }
        }
    }

    // Never the username or password tried
    if (lockout.has_value()) {
        if (log_lockout) {
            if (unlogged > 0)
                _MSG_ERROR("Refusing web login passwords from {} for {} seconds after {} wrong passwords "
                        "(httpd_login_max_failures); {} more lockout(s) were not logged", censor::ip(key),
                        lockout->length.count(), lockout->failures, unlogged);
            else
                _MSG_ERROR("Refusing web login passwords from {} for {} seconds after {} wrong passwords "
                        "(httpd_login_max_failures)", censor::ip(key), lockout->length.count(), lockout->failures);
        }

        auto alertracker = Globalreg::fetch_global_as<alert_tracker>();
        if (alertracker != nullptr && alert_ref >= 0)
            alertracker->raise_alert(alert_ref, nullptr, mac_addr{}, mac_addr{},
                    mac_addr{}, mac_addr{}, "",
                    censor::format("Refusing web login passwords from {} for {} seconds after {} wrong "
                        "passwords (httpd_login_max_failures)", censor::ip(key), lockout->length.count(),
                        lockout->failures));
    }

    return password_login::invalid;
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

std::string kis_net_beast_httpd::create_auth(const std::string& name, const std::string& role, time_t expiry) {
    kis_lock_guard<kis_mutex> lk(auth_mutex, "beast_httpd create_auth");

    return create_auth_impl(name, role, expiry);
}

std::string kis_net_beast_httpd::create_auth_impl(const std::string& name, const std::string& role, time_t expiry) {

    // Pull an existing token if one exists for this name
    for (const auto& a : auth_vec) {
        if (a->name() == name) {
            throw std::runtime_error("cannot create duplicate auth");
        }
    }


    std::random_device rnd;
    auto dist = std::uniform_int_distribution<unsigned int>(0, 0xFF);
    uint8_t rdata[16];

    for (auto i = 0; i < 16; i++)
        rdata[i] = static_cast<uint8_t>(dist(rnd));

    auto token = uint8_to_hex_str(rdata, 16);
    auto auth = std::make_shared<kis_net_beast_auth>(token, name, role, expiry);

    auth_vec.emplace_back(auth);
    store_auth();

    return token;
}

std::string kis_net_beast_httpd::create_or_find_auth(const std::string& name,
        const std::string& role, time_t expiry) {
    kis_lock_guard<kis_mutex> lk(auth_mutex, "beast_httpd create_or_find_auth");

    // Pull an existing token if one exists for this name
    for (const auto& a : auth_vec) {
        if (a->name() == name) {
            /*
            if (a->role() != role)
                throw std::runtime_error(fmt::format("conflicting role for creating or finding "
                            "auth (found existing login for {} tried to create for {})",
                            a->role, role));
                            */

            // Reset the role to the new one
            if (a->role() != role)
                a->set_role(role);

            if (a->expires() < expiry) {
                a->set_expiration(expiry);
                store_auth();
            }

            return a->token();
        }
    }

    return create_auth_impl(name, role, expiry);
}

std::string kis_net_beast_httpd::create_jwt_auth(const std::string& name,
        const std::string& role, time_t expiry) {

    auto token = jwt::create()
        .set_issuer(jwt_auth_issuer)
        .set_type("JWS")
        .set_payload_claim("name", jwt::claim(name))
        .set_payload_claim("role", jwt::claim(role))
        .set_payload_claim("created", picojson::value(static_cast<double>(Globalreg::globalreg->last_tv_sec)))
        .set_payload_claim("expires", picojson::value(static_cast<double>(expiry)))
        .set_expires_at(std::chrono::system_clock::from_time_t(expiry))
        .sign(jwt::algorithm::hs256{jwt_auth_key});

    return token;
}


bool kis_net_beast_httpd::remove_auth(const std::string& auth_name) {
    std::string token;

    {
        kis_lock_guard<kis_mutex> lk(auth_mutex, "beast_httpd remove_auth");

        for (auto a = auth_vec.begin(); a != auth_vec.end(); ++a) {
            if ((*a)->name() == auth_name) {
                token = (*a)->token();
                auth_vec.erase(a);
                store_auth();
                break;
            }
        }
    }

    if (token.empty())
        return false;

    // Each socket compares the token on its own strand, which owns it
    kis_lock_guard<kis_mutex> lk(ws_auth_mutex, "beast_httpd remove_auth websockets");
    for (const auto& w : ws_auth_watch_)
        if (auto ws = w.lock())
            ws->auth_revoked(token);

    return true;
}

std::shared_ptr<kis_net_beast_auth> kis_net_beast_httpd::check_auth_token(const boost::beast::string_view& token) {
    kis_lock_guard<kis_mutex> lk(auth_mutex, "beast_httpd check_auth_token");

    // Step one: is it a JWT token?
    auto authtoken = check_jwt_token(token);

    if (authtoken != nullptr) {
        if (!authtoken->is_valid())
            return nullptr;
        return authtoken;
    }

    for (const auto& a : auth_vec) {
        if (a->check_auth(token)) {
            if (!a->is_valid())
                return nullptr;
            return a;
        }
    }

    return nullptr;
}

std::shared_ptr<kis_net_beast_auth> kis_net_beast_httpd::check_jwt_token(const boost::beast::string_view& token) {
    try {
        auto decoded = jwt::decode(std::string(token));

        auto verifier = jwt::verify()
            .allow_algorithm(jwt::algorithm::hs256{jwt_auth_key})
            .with_issuer(jwt_auth_issuer);

        verifier.verify(decoded);

        auto auth = std::make_shared<kis_net_beast_auth>(decoded);

        return auth;

    } catch (...) {
        return nullptr;
    }

    return nullptr;
}

void kis_net_beast_httpd::store_auth() {
    kis_lock_guard<kis_mutex> lk(auth_mutex, "beast_httpd store_auth");

    nlohmann::json::array_t vec;

    for (const auto& a : auth_vec) {
        if (a->is_valid())
            vec.push_back(a->as_json());
    }

    /*
    for (auto a = auth_vec.begin(); a != auth_vec.end(); ++a) {
        if (!(*a)->is_valid()) {
            auth_vec.erase(a);
            a = auth_vec.begin();
        }
    }
    */

    auto sessiondb_file =
        Globalreg::globalreg->kismet_config->fetch_opt_path("httpd_session_db", "%h/.kismet/session.db");
    // The tokens are logins, so only the user may read them
    std::string err;
    if (!write_private_file(sessiondb_file, ((nlohmann::json) vec).dump(), err))
        _MSG_ERROR("(HTTPD) Could not write session data file: {}", err);
}

void kis_net_beast_httpd::load_auth() {
    kis_lock_guard<kis_mutex> lk(auth_mutex, "beast_httpd load_auth");

    auth_vec.clear();

    auto sessiondb_file =
        Globalreg::globalreg->kismet_config->fetch_opt_path("httpd_session_db",
                "%h/.kismet/session.db");
    auto sf = std::ifstream(sessiondb_file, std::ifstream::binary);

    nlohmann::json json;

    try {
        json = nlohmann::json::parse(sf);
    } catch (const std::exception& e) {
        _MSG_INFO("(HTTPD) Could not read session data file, skipping loading saved sessions.");
        return;
    }

    try {
        for (const auto& j : json) {
            try {
                auto auth = std::make_shared<kis_net_beast_auth>(j);
                if (auth->is_valid())
                    auth_vec.emplace_back(auth);
            } catch (const auth_construction_error& e) {
                ;
            }
        }
    } catch (const std::exception& e) {
        _MSG_ERROR("(HTTPD) Could not process session data file, skipping loading saved sessions.");
        return;
    }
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

namespace {
    struct content_stamp_acc {
        int64_t newest;
        uint64_t count;
        uint64_t bytes;
    };

    thread_local content_stamp_acc stamp_acc;

    int content_stamp_walk(const char *, const struct stat *sb, int type, struct FTW *) {
        if (type == FTW_F) {
            stamp_acc.newest = std::max<int64_t>(stamp_acc.newest, sb->st_mtime);
            stamp_acc.count++;
            stamp_acc.bytes += static_cast<uint64_t>(sb->st_size);
        }
        return 0;
    }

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

    // A malformed request is the client's error, 400; any other json error (such as 316,
    // invalid UTF-8 on dump) is a server fault, 500.  Neither sends the exception text.
    // Other exceptions are a 500 with their text, as before.  Returns the detail of a json
    // error for the log, written once the caller holds no lock.
    endpoint_error write_endpoint_error(kis_net_beast_httpd_connection& con, std::ostream& os,
            const std::exception& e) {
        const auto je = dynamic_cast<const nlohmann::json::exception *>(&e);
        const bool bad_request = je != nullptr && json_request_error(je->id);

        try {
            con.set_status(bad_request ? 400 : 500);
        } catch (const std::exception&) {
            ;
        }

        if (je == nullptr) {
            os << "ERROR: " << e.what() << "\n";
            return {};
        }

        if (bad_request)
            os << "ERROR: Invalid or missing field in request\n";
        else
            os << "ERROR: Internal error handling request\n";

        constexpr size_t max_log_uri = 128;
        constexpr size_t max_log_what = 256;
        const auto uri = con.uri();
        const auto what = std::string_view(e.what());
        auto what_p = munge_to_printable(what.data(), std::min(what.size(), max_log_what));

        if (what_p.size() > max_log_what)
            what_p.resize(max_log_what);

        return {fmt::format("{} {}: {}", bad_request ? 400 : 500,
                munge_to_printable(uri.data(), std::min(uri.size(), max_log_uri)), what_p),
                bad_request};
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
}

std::string kis_net_beast_httpd::static_content_stamp() {
    stamp_acc = {0, 0, 0};

    const auto dirs = static_dirs();

    // Physical walk; symlinked directories aren't followed
    for (const auto& sd : *dirs)
        nftw(sd.path.c_str(), content_stamp_walk, 16, FTW_PHYS);

    return fmt::format("{}:{}:{}", stamp_acc.newest, stamp_acc.count, stamp_acc.bytes);
}

std::shared_ptr<const kis_net_beast_httpd::static_dir_list> kis_net_beast_httpd::static_dirs() {
    kis_lock_guard<kis_mutex> lk(static_dir_mutex, "beast_httpd static_dirs");
    return static_dir_vec;
}

void kis_net_beast_httpd::register_static_dir(const std::string& prefix, const std::string& path) {
    kis_lock_guard<kis_mutex> lk(static_dir_mutex, "beast_httpd register_static_dir");

    // Copied, so a snapshot a request is walking never changes under it
    auto dirs = std::make_shared<static_dir_list>(*static_dir_vec);
    dirs->emplace_back(prefix, path);
    static_dir_vec = std::move(dirs);
}

std::string kis_net_beast_httpd::escape_html(const boost::beast::string_view& html) {
    std::stringstream ss;

    for (const auto& c : html) {
        switch (c) {
            case '&':
                ss << "&amp;";
                break;
            case '<':
                ss << "&lt;";
                break;
            case '>':
                ss << "&gt;";
                break;
            case '"':
                ss << "&quot;";
                break;
            case '/':
                ss << "&#x2F;";
                break;
            default:
                ss << c;
        }
    }

    return ss.str();
}

std::string kis_net_beast_httpd::static_file_uri(std::string uri) {
    if (uri.length() == 0)
        uri = "/index.html";
    else if (uri.back() == '/')
        uri += "index.html";

    return uri;
}

std::optional<std::string> kis_net_beast_httpd::static_dir_file(const static_content_dir& sd,
        const std::string& uri) {
    if (uri.size() < sd.prefix.size())
        return std::nullopt;

    if (uri.find(sd.prefix) != 0)
        return std::nullopt;

    auto modified_fpath = sd.path + "/" + uri.substr(sd.prefix.length(), uri.length());

    const auto base_realpath = realpath_string(sd.path);
    const auto modified_realpath = realpath_string(modified_fpath);

    if (!base_realpath || !modified_realpath)
        return std::nullopt;

    // A matching path prefix alone can also match a sibling directory.
    const auto& base = *base_realpath;
    const auto& modified = *modified_realpath;
    if (!modified.starts_with(base) ||
            (base.back() != '/' && modified.size() > base.size() &&
             modified[base.size()] != '/'))
        return std::nullopt;

    // Only regular files; a directory opens, but reading it fails and the request hangs
    struct stat st;
    if (stat(modified.c_str(), &st) != 0 || !S_ISREG(st.st_mode))
        return std::nullopt;

    return modified;
}

bool kis_net_beast_httpd::static_file_exists(const std::string& uri) {
    const auto file_uri = static_file_uri(uri);

    const auto dirs = static_dirs();

    for (const auto& sd : *dirs)
        if (static_dir_file(sd, file_uri))
            return true;

    return false;
}

kis_net_beast_httpd::serve_result kis_net_beast_httpd::serve_file(std::shared_ptr<kis_net_beast_httpd_connection> con,
                                     std::string uri) {
    boost::beast::error_code ec;

    uri = static_file_uri(uri);

    const auto dirs = static_dirs();

    for (const auto& sd : *dirs) {
        ec = {};

        const auto file = static_dir_file(sd, uri);
        if (!file)
            continue;

        const auto& modified = *file;

        boost::beast::http::file_body::value_type body;
        body.open(modified.c_str(), boost::beast::file_mode::scan, ec);

        if (ec == boost::beast::errc::no_such_file_or_directory) {
            continue;
        } else if (ec) {
            // _MSG_ERROR("(DEBUG) {} - {}", uri, ec.message());
            continue;
        }

        auto const size = body.size();

        if (con->request().method() == boost::beast::http::verb::head) {
            boost::beast::http::response<boost::beast::http::empty_body> res{boost::beast::http::status::ok,
                con->request().version()};

            con->append_common_headers(res, uri);

            res.content_length(size);

            if (con->write_timeout(res))
                return serve_result::failed;

            return serve_result::served;
        }

        boost::beast::http::response<boost::beast::http::file_body> res{std::piecewise_construct,
                std::make_tuple(std::move(body)), std::make_tuple(boost::beast::http::status::ok,
                        con->request().version())};

        con->append_common_headers(res, uri);
        res.content_length(size);

        // A file that shrinks or fails to read mid-body leaves the socket healthy but short of
        // the promised Content-Length
        if (con->write_timeout(res))
            return serve_result::failed;

        return serve_result::served;
    }

    return serve_result::not_found;
}

kis_net_beast_httpd::serve_result kis_net_beast_httpd::serve_file(std::shared_ptr<kis_net_beast_httpd_connection> con) {

    std::string uri;
    auto encoding_pos = con->uri().find_first_of("?");
    if (encoding_pos != con->uri().npos)
        uri = static_cast<std::string>(con->uri().substr(0, encoding_pos));
    else
        uri = static_cast<std::string>(con->uri());

    return serve_file(con, uri);
}

void kis_net_beast_httpd::map_legacy_uri(std::string& uri) {
    constexpr auto legacy_prefix = "/legacy/";
    constexpr size_t legacy_prefix_len = 8;

    if (legacy_ui_dir.empty() || uri.compare(0, legacy_prefix_len, legacy_prefix) != 0)
        return;

    auto rel = uri.substr(legacy_prefix_len - 1);

    // serve_file resolves and checks the path of anything that stays a file request
    if (rel.find("..") == std::string::npos) {
        auto fpath = legacy_ui_dir + rel;
        if (fpath.back() == '/')
            fpath += "index.html";

        struct stat st;
        if (stat(fpath.c_str(), &st) == 0 && S_ISREG(st.st_mode))
            return;
    }

    uri = rel;
}

void kis_net_beast_httpd::strip_uri_prefix(boost::beast::string_view& uri_view) {
    if (allowed_prefix.length() == 0)
        return;

    if (uri_view.starts_with(allowed_prefix)) {
        uri_view.remove_prefix(std::min(allowed_prefix.length(), uri_view.size()));
    }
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
            "httpd_max_large_lists={} large lists ({} more turned away since the last report)",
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

void kis_net_beast_httpd_connection::check_login(
        const boost::beast::http::request<boost::beast::http::string_body>& hdr) {
    // Extract the auth cookie
    auto cookie_h = hdr.find(boost::beast::http::field::cookie);
    if (cookie_h != hdr.end()) {
        httpd->decode_cookies(cookie_h->value(), cookies_);

        auto auth_cookie_k = cookies_.find(httpd->auth_cookie());
        if (auth_cookie_k == cookies_.end())
            auth_cookie_k = cookies_.find(httpd->AUTH_COOKIE);
        if (auth_cookie_k != cookies_.end())
            auth_token_ = auth_cookie_k->second;
    }

    // Websockets can't set headers, so a client on another origin passes its token in the
    // URI; it wins over a cookie, which may be another server's on the same host
    auto uri_cookie_k = http_variables_.find(httpd->AUTH_COOKIE);
    if (uri_cookie_k != http_variables_.end())
        auth_token_ = uri_cookie_k->second;

    // An API token given as a bearer token, by clients that can't rely on the cookie
    auto bearer_h = hdr.find(boost::beast::http::field::authorization);
    if (bearer_h != hdr.end() && bearer_h->value().starts_with("Bearer "))
        auth_token_ = static_cast<std::string>(bearer_h->value().substr(7));

    auto auth_t = httpd->check_auth_token(auth_token_);
    if (auth_t != nullptr) {
        login_valid_ = true;
        login_role_ = auth_t->role();
    } else {
        // _MSG_INFO("(DEBUG) {} {} had auth {} but isn't valid", verb_, uri_, auth_token_);

        // Never echo an unvalidated client token back in Set-Cookie
        auth_token_.clear();

        // Extract the basic auth
        auto auth_h = hdr.find(boost::beast::http::field::authorization);
        if (auth_h != hdr.end()) {
            auto sp = auth_h->value().find_first_of(" ");

            if (sp != boost::beast::string_view::npos) {
                auto auth_type = auth_h->value().substr(0, sp);
                if (auth_type == "Basic") {
                    auto auth_data =
                        base64::decode(static_cast<std::string>(auth_h->value().substr(sp + 1,
                                        auth_h->value().length())));

                    auto cp = auth_data.find_first_of(":");

                    if (cp != std::string::npos) {
                        auto user = auth_data.substr(0, cp);
                        auto pass = auth_data.substr(cp + 1, auth_data.length());

                        // Basic auth *always* grants us the login role and overrides a session check
                        login_valid_ = httpd->check_password_login(beast_peer_addr(stream_.socket()), user, pass,
                                login_retry_after_) == kis_net_beast_httpd::password_login::valid;

                        if (login_valid_) {
                            login_role_ = kis_net_beast_httpd::LOGON_ROLE;

                            // If we have a valid pw login and no, or an invalid, auth token, create one
                            // auth_token_ = httpd->create_or_find_auth("web logon", httpd->LOGON_ROLE, time(0) + (60*60*24));
                            auth_token_ = httpd->create_jwt_auth("web logon", httpd->LOGON_ROLE, time(0) + (60*60*24));
                        }
                    }
                }
            }
        } else {
            auto uri_user_k = http_variables_.find("user");
            auto uri_pass_k = http_variables_.find("password");

            if (uri_user_k != http_variables_.end() && uri_pass_k != http_variables_.end()) {
                login_valid_ = httpd->check_password_login(beast_peer_addr(stream_.socket()), uri_user_k->second,
                        uri_pass_k->second, login_retry_after_) == kis_net_beast_httpd::password_login::valid;

                if (login_valid_) {
                    login_role_ = kis_net_beast_httpd::LOGON_ROLE;

                    // auth_token_ = httpd->create_or_find_auth("web logon", httpd->LOGON_ROLE, time(0) + (60*60*24));
                    auth_token_ = httpd->create_jwt_auth("web logon", httpd->LOGON_ROLE, time(0) + (60*60*24));
                }
            }
        }
    }
}

bool kis_net_beast_httpd_connection::start() {
    // The body limit is set once the headers are read and the route and login are known
    parser_.emplace();
    parser_->body_limit(boost::none);

    // The stream and its timer must be accessed through the socket's strand.
    // The connection thread waits while the asynchronous read is in progress.
    auto read_request = [this](bool header_only) -> bool {
        auto read_promise = std::make_shared<std::promise<boost::beast::error_code>>();
        auto read_future = read_promise->get_future();

        try {
            boost::asio::post(stream_.get_executor(), [this, read_promise, header_only]() {
                try {
                    stream_.expires_after(std::chrono::seconds(30));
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

            return !read_future.get();
        } catch (const std::exception&) {
            // Also handle failures to schedule or initiate the read.
            return false;
        }
    };

    // The headers come first, so a route can take a larger body once its login is checked
    if (!read_request(true))
        return do_close();

    const auto& hdr = parser_->get();

    uri_ = hdr.target();
    verb_ = hdr.method();

    httpd->strip_uri_prefix(uri_);
    auto trimmed_uri = httpd->decode_get_variables(uri_, http_variables_);

    // Fix any double-slashes which will break the parser/splitter
    std::regex re("/+/");
    trimmed_uri = std::regex_replace(trimmed_uri, re, "/");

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
        check_login(hdr);

        // Only a route's own logins get its larger body limit
        if (!boost::beast::websocket::is_upgrade(hdr)) {
            route = httpd->find_endpoint(shared_from_this());

            if (route != nullptr && route->body_limit() > 0 && route->match_verb(verb_) &&
                    route->match_role(login_valid_, login_role_))
                body_limit = route->body_limit();
        }
    }

    // A password from a locked out address wasn't checked; refuse it without reading the body
    if (login_retry_after_.count() > 0) {
        boost::beast::http::response<boost::beast::http::string_body>
            res{boost::beast::http::status::too_many_requests, hdr.version()};

        res.set(boost::beast::http::field::server, "Kismet");
        res.set(boost::beast::http::field::content_type, "text/html");
        res.set(boost::beast::http::field::connection, "close");
        res.set(boost::beast::http::field::retry_after, fmt::format("{}", login_retry_after_.count()));
        res.body() = std::string("<html><head><title>429 Too many login failures</title></head><body>"
                "<h1>429 Too many login failures</h1><br><p>Too many wrong passwords came from this "
                "address; try again later.</p></body></html>\n");
        res.prepare_payload();

        append_cors_headers(res);

        // Closed either way, so a write error changes nothing
        write_timeout(res);

        return do_close();
    }

    // A chunked body is checked against the limit as it's read, but a Content-Length only
    // while the headers are, so that is checked here
    parser_->body_limit(body_limit);

    auto content_len = parser_->content_length();
    if (content_len.has_value() && *content_len > body_limit) {
        boost::beast::http::response<boost::beast::http::string_body>
            res{boost::beast::http::status::payload_too_large, hdr.version()};

        res.set(boost::beast::http::field::server, "Kismet");
        res.set(boost::beast::http::field::content_type, "text/html");
        res.set(boost::beast::http::field::connection, "close");
        res.body() = std::string("<html><head><title>413 Request too large</title></head><body>"
                "<h1>413 Request too large</h1><br><p>The request body is larger than this "
                "resource accepts.</p></body></html>\n");
        res.prepare_payload();

        append_cors_headers(res);

        boost::system::error_code error;
        error = write_timeout(res);

        return do_close();
    }

    if (!read_request(false))
        return do_close();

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
        error = write_header_timeout(sr);

        if (error)
            return do_close();

        // Send the completion record for the chunked response
        response.body().data = nullptr;
        response.body().size = 0;
        response.body().more = false;

        error = write_timeout(sr);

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

            error = write_timeout(res);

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

            error = write_timeout(res);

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

            error = write_timeout(res);

            return do_close();
        }

        struct ws_slot {
            std::shared_ptr<kis_net_beast_httpd> httpd;
            std::string addr;
            ~ws_slot() { httpd->release_websocket(addr); }
        } slot{httpd, ws_addr};

        boost::beast::get_lowest_layer(stream_).expires_never();

        route->invoke(shared_from_this());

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

            error = write_timeout(res);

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

                if (ua.find_first_of("Wget") == 0) {
                    res.set(boost::beast::http::field::www_authenticate, "Basic realm=Kismet");
                }
            }

            res.set(boost::beast::http::field::server, "Kismet");
            res.set(boost::beast::http::field::content_type, "text/html");
            res.body() = std::string("<html><head><title>401 Permission denied</title></head><body><h1>401 Permission denied</h1><br><p>This resource requires a login or session token.</p></body></html>\n");
            res.prepare_payload();

            append_cors_headers(res);

            boost::system::error_code error;

            error = write_timeout(res);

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

            error = write_timeout(res);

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

        if (boost::beast::iequals(content_type, "application/x-www-form-urlencoded") ||
                boost::beast::iequals(content_type, "application/x-www-form-urlencoded; charset=UTF-8")) {
            httpd->decode_variables(http_post, http_variables_, true);

            auto j_k = http_variables_.find("json");
            if (j_k != http_variables_.end()) {
                try {
                    std::stringstream ss(j_k->second);
                    ss >> json_;
                } catch (std::exception& e) {
                    ;
                }
            }
        } else if (boost::beast::iequals(content_type, "application/json") ||
                boost::beast::iequals(content_type, "application/json; charset=UTF-8")) {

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

    std::thread tr([this, route, generator_launched = std::move(generator_launched),
            self = shared_from_this()]() mutable {
        thread_set_process_name("BEAST-WAIT");

        generator_launched.set_value();

        try {
            route->invoke(self);
        } catch (const std::exception& e) {
            std::ostream os(&response_stream_);
            log_endpoint_error(write_endpoint_error(*this, os, e));
        } catch (...) {
            // Anything else leaving this detached thread would end the server
            try {
                set_status(500);
            } catch (...) {
                ;
            }

            std::ostream os(&response_stream_);
            os << "ERROR: unknown error";
        }

        log_list_refused();

        response_stream_.complete();
    });
    tr.detach();

    generator_ft.wait();

    boost::system::error_code error;
    while (future_chainbuf_pending(response_stream_)) {
        auto sz = response_stream_.size();

        if (sz) {
            // Write the headers once we have body content
            if (!first_response_write) {
                error = write_header_timeout(sr);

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

            error = write_timeout(sr);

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

    error = write_timeout(sr);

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


// A session time as as_json() writes it: an integer that fits an unsigned int.  A
// negative one would wrap to a far future time, and expires = -1 would never expire.
static time_t session_db_time(const nlohmann::json& json, const char *key) {
    auto t = json_number::unsigned_integer(json.at(key), std::numeric_limits<unsigned int>::max());

    if (!t)
        throw auth_construction_error();

    return static_cast<time_t>(*t);
}

kis_net_beast_auth::kis_net_beast_auth(const nlohmann::json& json)  {
    try {
        // at() throws on a missing key, where a const [] would assert
        token_ = json.at("token").get<std::string>();
        name_ = json.at("name").get<std::string>();
        role_ = json.at("role").get<std::string>();
        time_created_ = session_db_time(json, "created");
        time_accessed_ = session_db_time(json, "accessed");
        time_expires_ = session_db_time(json, "expires");

    } catch (const std::exception& e) {
        throw auth_construction_error();
    }
}

kis_net_beast_auth::kis_net_beast_auth(const std::string& token, const std::string& name,
        const std::string& role, time_t expires) :
    token_{token},
    name_{name},
    role_{role},
    time_created_{time(0)},
    time_accessed_{0},
    time_expires_{expires} { }

kis_net_beast_auth::kis_net_beast_auth(const jwt::decoded_jwt<jwt::traits::kazuho_picojson>& jwt) {
    try {
        token_ = "jwt";
        name_ = jwt.get_payload_claim("name").as_string();
        role_ = jwt.get_payload_claim("role").as_string();
        time_created_ = static_cast<time_t>(jwt.get_payload_claim("created").as_number());
        time_expires_ = static_cast<time_t>(jwt.get_payload_claim("expires").as_number());
    } catch (...) {
        throw auth_construction_error();
    }

}

bool kis_net_beast_auth::check_auth(const boost::beast::string_view& token) const {
    constant_time_string_compare_ne compare;
    return !compare(token_, static_cast<std::string>(token));
}

nlohmann::json kis_net_beast_auth::as_json() {
    nlohmann::json ret;

    ret["token"] = token_;
    ret["name"] = name_;
    ret["role"] = role_;
    ret["created"] = (unsigned int) time_created_;
    ret["accessed"] = (unsigned int) time_accessed_;
    ret["expires"] = (unsigned int) time_expires_;

    return ret;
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



void kis_net_web_websocket_endpoint::close() {
    close_impl();
}

void kis_net_web_websocket_endpoint::close_impl() {
    running = false;

    try {
        with_ws([](auto& ws) {
                boost::beast::get_lowest_layer(ws).socket().shutdown(boost::asio::ip::tcp::socket::shutdown_send);
            });
    } catch (...) { }

    try {
        running_promise.set_value();
    } catch (const std::future_error& e) {
        // If somehow we already pulled the future, fail silently
    }
}

void kis_net_web_websocket_endpoint::check_auth() {
    if (!running)
        return;

    auto httpd = Globalreg::fetch_global_as<kis_net_beast_httpd>();
    auto auth = httpd == nullptr ? nullptr : httpd->check_auth_token(auth_token_);

    if (auth == nullptr) {
        _MSG_INFO("Closing websocket to {}: its login has expired or was revoked", remote_address());
        return close_impl();
    }

    // Wake when the login expires; an API key's expiry can be extended, so this checks again
    // then rather than closing
    auto wait = ws_auth_recheck_max;
    if (auth->expires() != 0)
        wait = std::min(wait, std::chrono::seconds(auth->expires() - time(0)));

    auth_timer_.expires_after(wait);
    auth_timer_.async_wait(boost::asio::bind_executor(strand_,
                [weak = weak_from_this()](const boost::system::error_code& ec) {
                    auto self = weak.lock();

                    if (ec || self == nullptr)
                        return;

                    self->check_auth();
                }));
}

void kis_net_web_websocket_endpoint::auth_revoked(const std::string& token) {
    boost::asio::post(strand_, [weak = weak_from_this(), token]() {
            auto self = weak.lock();

            if (self == nullptr || !self->running || self->auth_token_ != token)
                return;

            _MSG_INFO("Closing websocket to {}: its API key was revoked", self->remote_address());
            self->close_impl();
        });
}

void kis_net_web_websocket_endpoint::start_read(std::shared_ptr<kis_net_web_websocket_endpoint> ref) {

    buffer_ = Globalreg::globalreg->streambuf_pool.acquire();

    with_ws([&](auto& ws) {
            ws.async_read(*buffer_.get(),
                boost::asio::bind_executor(
                    strand_,
                    std::bind(
                        &kis_net_web_websocket_endpoint::handle_read,
                        shared_from_this(),
                        std::placeholders::_1,
                        std::placeholders::_2)));
        });
}

void kis_net_web_websocket_endpoint::handle_read(boost::beast::error_code ec, std::size_t) {
    if (ec) {
        buffer_ = nullptr;
        return close_impl();
    }

    if (!running) {
        buffer_ = nullptr;
        return close_impl();
    }

    try {
        handler_cb(shared_from_this(), buffer_, with_ws([](auto& ws) { return ws.got_text(); }));


        buffer_ = Globalreg::globalreg->streambuf_pool.acquire();

        with_ws([&](auto& ws) {
                ws.async_read(*buffer_.get(),
                    boost::asio::bind_executor(
                        strand_,
                        std::bind(
                            &kis_net_web_websocket_endpoint::handle_read,
                            shared_from_this(),
                            std::placeholders::_1,
                            std::placeholders::_2)));
            });
    } catch (const std::exception& e) {
        return close_impl();
    }
}

void kis_net_web_websocket_endpoint::on_write(const std::string& msg) {
    if (!running || !with_ws([](auto& ws) { return ws.is_open(); }))
        return;

    // A client that can't keep up is closed; dropping messages would leave silent gaps
    if (ws_max_queue_ > 0 && !ws_write_queue_.empty() &&
            ws_write_queue_bytes_ + msg.size() > ws_max_queue_) {
        _MSG_ERROR("Closing websocket to {}: it has {} bytes waiting to send, over "
                "httpd_websocket_max_queue_mb", remote_address(), ws_write_queue_bytes_);
        return close_impl();
    }

    ws_write_queue_.push(msg);
    ws_write_queue_bytes_ += msg.size();

    // _MSG_DEBUG("ws {} write len {} queue {}", fmt::ptr(this), msg.size(), ws_write_queue_.size());

    if (ws_write_queue_.size() > 1)
        return;

    boost::asio::post(strand_,
            [self = shared_from_this()]() {
                self->handle_write();
            });
}

void kis_net_web_websocket_endpoint::handle_write() {
    if (!running || !with_ws([](auto& ws) { return ws.is_open(); }) || ws_write_queue_.empty()) {
        return;
    }

    with_ws([&](auto& ws) {
            ws.async_write(boost::asio::buffer(ws_write_queue_.front()),
                    boost::asio::bind_executor(
                        strand_,
                        std::bind(
                            [self = shared_from_this()](const boost::system::error_code& ec, std::size_t) {
                                if (ec) {
                                    if (ec != boost::beast::websocket::error::closed) {
                                        _MSG_ERROR("Websocket error: {}", ec.message());
                                    }

                                    return self->close_impl();
                                }

                                self->ws_write_queue_bytes_ -= self->ws_write_queue_.front().size();
                                self->ws_write_queue_.pop();

                                if (!self->ws_write_queue_.empty()) {
                                    return self->handle_write();
                                }
                            },
                            std::placeholders::_1,
                            std::placeholders::_2)));
        });
}


void kis_net_web_websocket_endpoint::handle_request(std::shared_ptr<kis_net_beast_httpd_connection> con) {
    // _MSG_DEBUG("websocket {} - {}", fmt::ptr(this), con->uri());
    thread_set_process_name("BEAST-WS");

    // Set the default timeouts
    with_ws([&](auto& ws) {
            ws.set_option(boost::beast::websocket::stream_base::timeout::suggested(
                        boost::beast::role_type::server));
            ws.read_message_max(ws_read_message_max);
            ws.accept(con->request());
        });

    running = true;

    auto running_future = running_promise.get_future();

    // Launch an async read loop
    start_read(shared_from_this());

    auth_token_ = con->auth_token();
    if (!auth_token_.empty()) {
        // Watched before the first check, so a key revoked in between is still caught
        if (auto httpd = Globalreg::fetch_global_as<kis_net_beast_httpd>())
            httpd->watch_websocket_auth(shared_from_this());

        boost::asio::post(strand_, [self = shared_from_this()]() { self->check_auth(); });
    }

    // That will eventually complete this future
    running_future.wait();
}

