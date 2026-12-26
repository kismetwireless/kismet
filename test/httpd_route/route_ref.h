/* The route matching the web server used before kis_httpd_route, kept as the reference for
 * route_test and route_fuzz: the route text became a regex with each ':name' a lazy capture,
 * the extensions an alternation, and a '?' tail.  With escape_literals the literal text and
 * the extensions are escaped first, which is what every route meant; without it a '.' in a
 * route matched any character, as it did in the server.
 *
 * std::regex recurses per character here, so callers keep paths to a few thousand bytes.
 */

#ifndef __HTTPD_ROUTE_REF_H__
#define __HTTPD_ROUTE_REF_H__

#include <regex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace route_ref {

using param_map_t = std::unordered_map<std::string, std::string>;

inline std::string escape(const std::string& s) {
    std::string out;
    for (const auto c : s) {
        if (std::string_view("\\^$.|?*+()[]{}").find(c) != std::string_view::npos)
            out += '\\';
        out += c;
    }
    return out;
}

struct route {
    std::vector<std::string> keys;
    std::regex re;

    route(const std::string& r, bool has_ext, const std::vector<std::string>& exts,
            bool escape_literals) {
        static const std::regex path_re(":([^\\/]+)?");
        static const std::string capture = "(?:([^\\/]+?))";

        for (auto i = std::sregex_token_iterator(r.begin(), r.end(), path_re);
                i != std::sregex_token_iterator(); i++)
            keys.push_back(static_cast<std::string>(*i));

        if (has_ext)
            keys.push_back("FILETYPE");
        keys.push_back("GETVARS");

        std::string body;
        if (!escape_literals) {
            body = std::regex_replace(r, path_re, capture);
        } else {
            auto last = r.cbegin();
            for (auto i = std::sregex_iterator(r.begin(), r.end(), path_re); i != std::sregex_iterator(); i++) {
                body += escape(std::string(last, r.cbegin() + i->position()));
                body += capture;
                last = r.cbegin() + i->position() + i->length();
            }
            body += escape(std::string(last, r.cend()));
        }

        std::string ft;
        if (has_ext) {
            ft = "\\.(";
            if (exts.empty()) {
                ft += "[A-Za-z0-9]+";
            } else {
                bool pipe = false;
                for (const auto& e : exts) {
                    if (pipe)
                        ft += "|";
                    ft += escape_literals ? escape(e) : e;
                    pipe = true;
                }
            }
            ft += ")";
        }

        re = std::regex("^" + body + ft + "(\\?.*?)?$");
    }

    // The server's match_url before kis_httpd_route
    bool match(const std::string& url, param_map_t& params) const {
        std::smatch values;

        if (!std::regex_match(url, values, re))
            return false;

        if (values.size() != keys.size() + 1)
            return false;

        size_t k = 0;
        bool first = true;
        for (const auto& v : values) {
            if (first) {
                first = false;
                continue;
            }
            if (k >= keys.size())
                continue;
            params.emplace(keys[k], static_cast<std::string>(v));
            k++;
        }

        return true;
    }
};

}

#endif
