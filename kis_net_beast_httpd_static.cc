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
#include <sstream>

#include <ftw.h>
#include <sys/stat.h>

#include "messagebus.h"
#include "util.h"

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
