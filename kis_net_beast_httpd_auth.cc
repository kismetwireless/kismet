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

#include <algorithm>
#include <exception>
#include <fstream>
#include <limits>
#include <random>
#include <utility>

#include "globalregistry.h"

#include "alertracker.h"
#include "configfile.h"
#include "json_number.h"
#include "messagebus.h"
#include "util.h"

void kis_net_beast_httpd::watch_websocket_auth(const std::shared_ptr<kis_net_web_websocket_endpoint>& ws) {
    kis_lock_guard<kis_mutex> lk(ws_auth_mutex, "beast_httpd watch_websocket_auth");

    // Closed sockets are dropped here, so the list only holds open ones
    ws_auth_watch_.erase(std::remove_if(ws_auth_watch_.begin(), ws_auth_watch_.end(),
                [](const auto& w) { return w.expired(); }), ws_auth_watch_.end());

    ws_auth_watch_.emplace_back(ws);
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
        Globalreg::globalreg->kismet_config->fetch_opt_path("httpd.auth.file",
                "%h/.kismet/kismet_httpd.conf");

    config_file user_httpd_config;
    user_httpd_config.set_plain(true);
    user_httpd_config.parse_config(user_config_path);

    kis_lock_guard<kis_mutex> lk(admin_login_mutex, "httpd set_admin_login");

    user_httpd_config.set_opt("httpd.username", username, true);
    user_httpd_config.set_opt("httpd.password", password, true);

    // A login that isn't saved would be gone after a restart, leaving the server open to
    // the next first-run request, so the old one stays until the new one is saved
    if (user_httpd_config.save_config(user_config_path) < 0)
        return false;

    admin_username = username;
    admin_password = password;

    return true;
}

bool kis_net_beast_httpd::compare_admin_login(const std::string& username, const std::string& password) {
    constant_time_string_compare_ne compare;
    // Both are always compared, so the time taken doesn't show whether the username matched
    const bool user_ok = !compare(username, admin_username);
    const bool pass_ok = !compare(password, admin_password);
    return user_ok & pass_ok;
}

std::string_view kis_net_beast_httpd::password_kind_text(password_kind kind) {
    switch (kind) {
        case password_kind::basic:
            return "Basic auth";
        case password_kind::uri:
            return "URI (?user=&password=)";
        case password_kind::websocket:
            return "websocket URI (?user=&password=)";
    }

    return "unknown";
}

kis_net_beast_httpd::password_login kis_net_beast_httpd::check_password_login(const std::string& addr,
        password_kind kind, const std::string& username, const std::string& password,
        std::chrono::seconds& retry_after) {
    retry_after = std::chrono::seconds{0};

    // An IPv6 client is counted by its /64
    const auto key = login_failure_limit::addr_key(addr);
    std::optional<login_failure_limit::lockout> lockout;
    unsigned int unlogged = 0;
    bool log_lockout = false;
    int alert_ref = -1;

    {
        kis_lock_guard<kis_mutex> lk(login_limit_mutex, "httpd check_password_login");
        // Held from the check for a login through the compare, so a login saved by first-run
        // setup in between can't be guessed outside the limit
        kis_lock_guard<kis_mutex> alk(admin_login_mutex, "httpd check_password_login admin");

        auto& limit = login_limits_[kind];

        // With no login set there's nothing to guess, and first-run setup stays open (ACCESS-006)
        if (admin_password.empty() || !limit.enabled())
            return compare_admin_login(username, password) ? password_login::valid : password_login::invalid;

        const auto now = login_failure_limit::clock::now();

        retry_after = limit.locked_for(key, now);
        if (retry_after.count() > 0)
            return password_login::locked_out;

        if (compare_admin_login(username, password)) {
            limit.succeeded(key, now);
            return password_login::valid;
        }

        lockout = limit.failed(key, now);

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
        const auto kind_text = password_kind_text(kind);

        if (log_lockout) {
            if (unlogged > 0)
                _MSG_ERROR("Refusing {} web login passwords from {} for {} seconds after {} wrong passwords "
                        "(httpd.login.max_failures); {} more lockout(s) were not logged", kind_text,
                        censor::ip(key), lockout->length.count(), lockout->failures, unlogged);
            else
                _MSG_ERROR("Refusing {} web login passwords from {} for {} seconds after {} wrong passwords "
                        "(httpd.login.max_failures)", kind_text, censor::ip(key), lockout->length.count(),
                        lockout->failures);
        }

        auto alertracker = Globalreg::fetch_global_as<alert_tracker>();
        if (alertracker != nullptr && alert_ref >= 0)
            alertracker->raise_alert(alert_ref, nullptr, mac_addr{}, mac_addr{},
                    mac_addr{}, mac_addr{}, "",
                    censor::format("Refusing {} web login passwords from {} for {} seconds after {} wrong "
                        "passwords (httpd.login.max_failures)", kind_text, censor::ip(key),
                        lockout->length.count(), lockout->failures));
    }

    return password_login::invalid;
}

void kis_net_beast_httpd::log_cross_site_password(const std::string& addr, password_kind kind,
        std::optional<std::string_view> origin) {
    const auto key = login_failure_limit::addr_key(addr);
    unsigned int unlogged = 0;
    bool log = false;

    {
        kis_lock_guard<kis_mutex> lk(login_refusal_mutex, "httpd log_cross_site_password");
        log = login_refusal_log_.admit(key, login_refusal_log::clock::now(), unlogged);
    }

    if (!log)
        return;

    constexpr size_t max_log_origin = 128;
    const auto origin_v = origin.value_or("(none)");
    auto origin_p = munge_to_printable(origin_v.data(), std::min(origin_v.size(), max_log_origin));
    if (origin_p.size() > max_log_origin)
        origin_p.resize(max_log_origin);

    _MSG_INFO("(HTTP) Ignored a {} web login password sent from another site (origin {}) from {}; it was "
            "not checked or counted toward httpd.login.max_failures ({} other cross-site passwords "
            "not logged since the last line)", password_kind_text(kind), origin_p, censor::ip(key), unlogged);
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
        Globalreg::globalreg->kismet_config->fetch_opt_path("httpd.auth.session_db", "%h/.kismet/session.db");
    // The tokens are logins, so only the user may read them
    std::string err;
    if (!write_private_file(sessiondb_file, ((nlohmann::json) vec).dump(), err))
        _MSG_ERROR("(HTTPD) Could not write session data file: {}", err);
}

void kis_net_beast_httpd::load_auth() {
    kis_lock_guard<kis_mutex> lk(auth_mutex, "beast_httpd load_auth");

    auth_vec.clear();

    auto sessiondb_file =
        Globalreg::globalreg->kismet_config->fetch_opt_path("httpd.auth.session_db",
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
