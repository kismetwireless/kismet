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
#include <future>

#include "globalregistry.h"

#include "messagebus.h"
#include "util.h"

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
                "httpd.limits.websocket_queue_mb", remote_address(), ws_write_queue_bytes_);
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
