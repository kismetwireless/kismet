/* Lint of config option names in the source: every literal key passed to a config_file fetch
 * or set, or to one of the wrappers that pass their key on to one, must be a namespaced name
 * from config_names.h.  An old name still works through the table, but the code should name
 * what the shipped confs and the docs name; a name in neither is a typo that silently reads
 * the default.
 *
 *   make test/config_names/lint_test && test/config_names/lint_test [tree]
 */

#include "config.h"

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "config_names.h"

namespace fs = std::filesystem;

namespace {

// config_file methods taking an option name first
const std::set<std::string_view> config_methods{
    "fetch_opt", "fetch_opt_dfl", "fetch_opt_vec", "fetch_opt_vec_sourced", "fetch_opt_bool",
    "fetch_opt_bool_any", "fetch_opt_int", "fetch_opt_uint", "fetch_opt_ulong", "fetch_opt_path",
    "fetch_opt_complex", "fetch_opt_as", "fetch_opt_dirty", "set_opt", "set_opt_vec", "set_opt_dirty",
    "fetch_opt_definitions",
};

// Helpers that pass their first argument on to config_file as the option name
const std::set<std::string_view> config_wrappers{
    "log_limit_opt", "alert_pcap_opt", "conf_seconds", "fetch_ignore_bssids", "opt_in_range",
    "config_seconds", "get_config_overrides",
};

// util.h reads per-source options and sub-options with these, from a vector or map given second
const std::set<std::string_view> suboption_functions{
    "fetch_opt", "fetch_opt_bool", "fetch_opt_vec",
};

// Keys that are deliberately not namespaced option names
struct allowed_key {
    std::string_view file;
    std::string_view key;
};

const std::vector<allowed_key> allowed_keys{
    // Plugin manifest.conf keys, read with option names off
    {"plugintracker.cc", "name"},
    {"plugintracker.cc", "description"},
    {"plugintracker.cc", "author"},
    {"plugintracker.cc", "version"},
    {"plugintracker.cc", "object"},
    {"plugintracker.cc", "httpexternal"},
    {"plugintracker.cc", "kisexternal"},
    {"plugintracker.cc", "js"},
    {"plugintracker.cc", "ui2"},
    {"plugintracker.cc", "devicerules"},
    // Retired; read only to say it's ignored
    {"kismet_server.cc", "server_announce"},
    // A saved login file written by an older Kismet still reads
    {"test/httpd_login_conf/login_conf_test.cc", "httpd_username"},
    {"test/httpd_login_conf/login_conf_test.cc", "httpd_password"},
};

// Tests of the old names themselves, and this file
const std::set<std::string_view> skipped_dirs{
    ".git", "test/config_names",
};

// Fewer calls than this means the scan is broken or pointed at the wrong tree
constexpr size_t min_literal_calls = 250;

bool is_ident(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

bool is_space(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

// The index just past a string or character literal starting at i, or i when none starts there
size_t literal_end(const std::string& in, size_t i) {
    const char c = in[i];
    const bool after_ident = i > 0 && is_ident(in[i - 1]);

    if (c == 'R' && i + 1 < in.size() && in[i + 1] == '"' && !after_ident) {
        const auto p = in.find('(', i + 2);
        if (p == std::string::npos)
            return in.size();
        std::string close(1, ')');
        close.append(in, i + 2, p - i - 2);
        close.push_back('"');
        const auto e = in.find(close, p);
        return e == std::string::npos ? in.size() : e + close.size();
    }

    // A quote after an identifier character is a digit separator (1'000), not a literal
    if (c != '"' && (c != '\'' || after_ident))
        return i;

    i++;
    while (i < in.size() && in[i] != c && in[i] != '\n') {
        if (in[i] == '\\')
            i++;
        i++;
    }

    return std::min(i + 1, in.size());
}

// The text with comments blanked out (newlines kept, so line numbers hold), and string and
// character literals kept
std::string strip_comments(const std::string& in) {
    std::string out = in;
    size_t i = 0;

    while (i < in.size()) {
        if (in[i] == '/' && i + 1 < in.size() && in[i + 1] == '/') {
            while (i < in.size() && in[i] != '\n')
                out[i++] = ' ';
        } else if (in[i] == '/' && i + 1 < in.size() && in[i + 1] == '*') {
            const auto e = in.find("*/", i + 2);
            const size_t end = e == std::string::npos ? in.size() : e + 2;
            for (; i < end; i++) {
                if (in[i] != '\n')
                    out[i] = ' ';
            }
        } else {
            const auto e = literal_end(in, i);
            i = e > i ? e : i + 1;
        }
    }

    return out;
}

size_t skip_space(const std::string& t, size_t i) {
    while (i < t.size() && is_space(t[i]))
        i++;
    return i;
}

// From just after an opening paren, the end of the argument starting at i: the index of the
// ',' or ')' that ends it at depth 0
size_t argument_end(const std::string& t, size_t i) {
    int depth = 0;

    while (i < t.size()) {
        const char c = t[i];

        if (c == '"' || c == '\'') {
            i++;
            while (i < t.size() && t[i] != c) {
                if (t[i] == '\\')
                    i++;
                i++;
            }
        } else if (c == '(' || c == '[' || c == '{') {
            depth++;
        } else if (c == ')' || c == ']' || c == '}') {
            if (depth == 0)
                return i;
            depth--;
        } else if (c == ',' && depth == 0) {
            return i;
        }

        i++;
    }

    return t.size();
}

std::string trimmed(std::string_view s) {
    while (!s.empty() && is_space(s.front()))
        s.remove_prefix(1);
    while (!s.empty() && is_space(s.back()))
        s.remove_suffix(1);
    return std::string{s};
}

struct scan_result {
    size_t literal_calls = 0;
    size_t files = 0;
    std::vector<std::string> errors;
};

bool key_allowed(const std::string& rel, const std::string& key) {
    for (const auto& a : allowed_keys) {
        if (a.file == rel && a.key == key)
            return true;
    }

    return false;
}

void check_key(const std::string& rel, size_t line, std::string_view fn, const std::string& key, scan_result& r) {
    r.literal_calls++;

    for (const auto& a : config_name_aliases) {
        if (a.name == key)
            return;
    }

    if (key_allowed(rel, key))
        return;

    std::ostringstream os;
    os << rel << ":" << line << ": " << fn << "(\"" << key << "\"): ";

    if (const auto a = find_legacy_config_name(key))
        os << "old option name, use \"" << a->name << "\"";
    else
        os << "not a config option name in config_names.h";

    r.errors.push_back(os.str());
}

void scan_file(const std::string& rel, const std::string& raw, scan_result& r) {
    const std::string t = strip_comments(raw);
    size_t i = 0;

    while (i < t.size()) {
        // Names inside a string or character literal are text, not calls
        if (const auto le = literal_end(t, i); le > i) {
            i = le;
            continue;
        }

        if (!is_ident(t[i]) || (i > 0 && is_ident(t[i - 1]))) {
            i++;
            continue;
        }

        size_t e = i;
        while (e < t.size() && is_ident(t[e]))
            e++;

        const std::string_view word{t.data() + i, e - i};
        const bool method = config_methods.count(word) > 0;
        const bool wrapper = config_wrappers.count(word) > 0;

        if (!method && !wrapper) {
            i = e;
            continue;
        }

        // What comes before: a member call (-> or .), a qualified name (a definition), or nothing
        size_t b = i;
        while (b > 0 && is_space(t[b - 1]))
            b--;
        const bool member = (b >= 1 && t[b - 1] == '.') || (b >= 2 && t[b - 2] == '-' && t[b - 1] == '>');
        const bool qualified = b >= 2 && t[b - 2] == ':' && t[b - 1] == ':';

        size_t p = skip_space(t, e);
        if (p < t.size() && t[p] == '<') {
            const auto close = t.find('>', p);
            if (close == std::string::npos)
                break;
            p = skip_space(t, close + 1);
        }

        if (qualified || p >= t.size() || t[p] != '(') {
            i = e;
            continue;
        }

        const size_t a0 = skip_space(t, p + 1);
        const size_t a0_end = argument_end(t, a0);

        // A receiverless util.h call reading a per-source option or a sub-option
        if (!member && suboption_functions.count(word) > 0 && a0_end < t.size() && t[a0_end] == ',') {
            const size_t a1 = skip_space(t, a0_end + 1);
            const auto a1_text = trimmed(std::string_view{t}.substr(a1, argument_end(t, a1) - a1));
            if (!a1_text.empty() && (a1_text[0] == '&' || a1_text == "source_definition_opts")) {
                i = e;
                continue;
            }
        }

        if (a0 < t.size() && t[a0] == '"') {
            const size_t q = t.find('"', a0 + 1);
            if (q == std::string::npos)
                break;
            const auto after = skip_space(t, q + 1);
            const size_t line = 1 + static_cast<size_t>(std::count(t.begin(), t.begin() + static_cast<long>(i), '\n'));

            // A key built from literal pieces can't be checked here
            if (after < t.size() && t[after] == '"') {
                std::ostringstream os;
                os << rel << ":" << line << ": " << word << "(): key built from adjacent literals";
                r.errors.push_back(os.str());
            } else {
                check_key(rel, line, word, t.substr(a0 + 1, q - a0 - 1), r);
            }
        }

        // Keys passed in a variable come from the wrappers above, whose own call sites are checked
        i = e;
    }
}

// The scanner on known snippets, so a scanner that stops seeing calls can't pass the tree
bool self_test() {
    struct snippet {
        const char *file;
        const char *text;
        size_t keys;
        size_t errors;
    };

    const snippet cases[] = {
        {"a.cc", "c->fetch_opt(\"channel_hop\");", 1, 1},
        {"a.cc", "c->fetch_opt(\"kismet.channels.hop\");", 1, 0},
        {"a.cc", "c->fetch_opt_definitions(\"source\"); c->fetch_opt_definitions(\"kismet.source\");", 2, 1},
        {"a.cc", "conf.fetch_opt_as<unsigned int>(\n    \"httpd_port\", 2501);", 1, 1},
        {"a.cc", "c->fetch_opt_bool (\n\t\"no_such_option\", true);", 1, 1},
        {"configfile.cc", "pfx = fetch_opt_dfl(\"log_prefix\", \"./\");", 1, 1},
        {"a.cc", "alert_pcap_opt(\"kis_log_alert_pcap_seconds\", 1, 2);", 1, 1},
        {"a.cc", "fetch_opt(\"channel_hop\", &opts); fetch_opt_bool(\"name\", source_definition_opts, 0);", 0, 0},
        {"a.cc", "// c->fetch_opt(\"channel_hop\");\n/* c->set_opt(\"source\", x); */", 0, 0},
        {"a.cc", "x = \"c->fetch_opt(\\\"channel_hop\\\")\";", 0, 0},
        {"a.cc", "x = R\"js(c->fetch_opt(\"channel_hop\"))js\"; c->fetch_opt(\"source\");", 1, 1},
        {"a.cc", "x = 1'000; c->fetch_opt(\"source\");", 1, 1},
        {"a.cc", "std::string config_file::fetch_opt(std::string in_key) { return fetch_opt_dfl(in_key, \"\"); }", 0, 0},
        {"a.cc", "c->fetch_opt(\"httpd_\" \"port\");", 0, 1},
        {"plugintracker.cc", "pc.fetch_opt(\"name\");", 1, 0},
        {"other.cc", "pc.fetch_opt(\"name\");", 1, 1},
    };

    bool ok = true;

    for (const auto& c : cases) {
        scan_result r;
        scan_file(c.file, c.text, r);

        if (r.literal_calls != c.keys || r.errors.size() != c.errors) {
            fprintf(stderr, "FAIL self test: %s: '%s': %zu keys and %zu errors, expected %zu and %zu\n",
                    c.file, c.text, r.literal_calls, r.errors.size(), c.keys, c.errors);
            ok = false;
        }
    }

    return ok;
}

bool skipped(const std::string& rel) {
    for (const auto& d : skipped_dirs) {
        if (rel == d || (rel.size() > d.size() && rel.compare(0, d.size(), d) == 0 && rel[d.size()] == '/'))
            return true;
    }

    return false;
}

bool source_file(const fs::path& p) {
    const auto x = p.extension().string();
    return x == ".cc" || x == ".h" || x == ".cpp" || x == ".hpp";
}

}

int main(int argc, char *argv[]) {
    const fs::path root = argc > 1 ? argv[1] : ".";

    if (!self_test())
        return 1;

    if (!fs::exists(root / "config_names.h") || !fs::exists(root / "configfile.cc")) {
        fprintf(stderr, "FAIL %s is not a Kismet tree\n", root.string().c_str());
        return 1;
    }

    scan_result r;
    std::error_code ec;
    auto it = fs::recursive_directory_iterator(root, fs::directory_options::none, ec);

    if (ec) {
        fprintf(stderr, "FAIL %s: %s\n", root.string().c_str(), ec.message().c_str());
        return 1;
    }

    for (; it != fs::recursive_directory_iterator(); it.increment(ec)) {
        if (ec) {
            fprintf(stderr, "FAIL walking %s: %s\n", root.string().c_str(), ec.message().c_str());
            return 1;
        }

        const auto rel = it->path().lexically_relative(root).generic_string();

        if (it->is_directory() && skipped(rel)) {
            it.disable_recursion_pending();
            continue;
        }

        if (!it->is_regular_file() || !source_file(it->path()))
            continue;

        std::ifstream f(it->path(), std::ios::binary);
        std::stringstream ss;
        ss << f.rdbuf();

        if (!f.good() && !f.eof()) {
            fprintf(stderr, "FAIL reading %s\n", rel.c_str());
            return 1;
        }

        r.files++;
        scan_file(rel, ss.str(), r);
    }

    for (const auto& e : r.errors)
        fprintf(stderr, "%s\n", e.c_str());

    if (r.literal_calls < min_literal_calls) {
        fprintf(stderr, "FAIL only %zu option name keys found in %zu files; is %s the tree?\n",
                r.literal_calls, r.files, root.string().c_str());
        return 1;
    }

    if (!r.errors.empty()) {
        fprintf(stderr, "FAIL %zu of %zu option name keys in %zu files\n", r.errors.size(), r.literal_calls, r.files);
        return 1;
    }

    printf("PASS %zu option name keys in %zu files\n", r.literal_calls, r.files);
    return 0;
}
