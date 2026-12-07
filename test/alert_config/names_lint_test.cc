/* Lint of the shipped alert rates: every alerts.rate in the conf/ files, one-line or grouped, names
 * an alert the source raises (a literal or an alert_* constant passed to
 * activate_configured_alert, define_alert or register_alert), and every rate in
 * kismet_alerts.conf has a "# NAME: what it detects" note there, with no note for an alert that
 * has no rate.  A rate for an alert nothing raises does nothing; it's usually a renamed or
 * removed alert.
 *
 *   make test/alert_config/names_lint_test && test/alert_config/names_lint_test [tree]
 */

#include "config.h"

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <map>
#include <regex>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {

// Functions whose first argument is an alert name
const std::set<std::string> alert_functions{
    "activate_configured_alert", "define_alert", "register_alert",
};

// Tests and this lint's own snippets aren't the source
const std::set<std::string> skipped_dirs{
    ".git", "test",
};

// Fewer than this means the scan is broken or pointed at the wrong tree
constexpr size_t min_raised_names = 60;
constexpr size_t min_shipped_rates = 60;

bool is_ident(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

bool is_space(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

bool is_name_char(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

// The index just past a string or character literal starting at i, or i when none starts there
// (as test/config_names/lint_test.cc reads them: raw strings, and 1'000 digit separators)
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

// The text with comments blanked out (newlines kept), and string and character literals kept
std::string strip_comments(const std::string& in) {
    std::string out = in;
    size_t i = 0;

    while (i < in.size()) {
        if (in.compare(i, 2, "//") == 0) {
            while (i < in.size() && in[i] != '\n')
                out[i++] = ' ';
        } else if (in.compare(i, 2, "/*") == 0) {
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

// The NAME of a "NAME" literal at i (A-Z and 0-9 only), or empty
std::string name_literal(const std::string& t, size_t i) {
    if (i >= t.size() || t[i] != '"')
        return "";

    size_t e = i + 1;
    while (e < t.size() && is_name_char(t[e]))
        e++;

    if (e == i + 1 || e >= t.size() || t[e] != '"')
        return "";

    return t.substr(i + 1, e - i - 1);
}

// Alert names a source file raises: literal first arguments of the alert functions, and the
// alert_* name constants (phy_cell_decisions.h) passed to them by name
void scan_source(const std::string& in_text, std::set<std::string>& io_names) {
    const auto t = strip_comments(in_text);
    size_t i = 0;

    while (i < t.size()) {
        // Names inside a literal are text, not calls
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

        const auto word = t.substr(i, e - i);
        i = e;

        if (alert_functions.count(word) > 0) {
            const auto p = skip_space(t, e);
            if (p < t.size() && t[p] == '(') {
                const auto n = name_literal(t, skip_space(t, p + 1));
                if (!n.empty())
                    io_names.insert(n);
            }
        } else if (word.compare(0, 6, "alert_") == 0) {
            // alert_x = "NAME", declared constexpr on the same line
            const auto bol = t.rfind('\n', e);
            const auto line_start = bol == std::string::npos ? 0 : bol + 1;
            const auto p = skip_space(t, e);

            if (p < t.size() && t[p] == '=' && t.find("constexpr", line_start) < e) {
                const auto n = name_literal(t, skip_space(t, p + 1));
                if (!n.empty())
                    io_names.insert(n);
            }
        }
    }
}

std::string upper(std::string s) {
    for (auto& c : s) {
        if (c >= 'a' && c <= 'z')
            c = static_cast<char>(c - 'a' + 'A');
    }
    return s;
}

struct shipped_rate {
    std::string file;
    int line = 0;
};

// The alert names of every alerts.rate line in a conf file, in either form: NAME,limit,burst,
// alerts.rate.<label>[.<option>] (the label is the name) and alerts.rate.<label>=<name>
void scan_conf(const std::string& in_file, const std::string& in_text,
        std::multimap<std::string, shipped_rate>& io_rates) {
    static const std::regex line_re(R"(^\s*alerts\.rate\s*\+?=\s*([^,]*),)", std::regex::icase);
    static const std::regex group_re(R"(^\s*alerts\.rate\.([A-Za-z0-9_-]+)(\.[A-Za-z0-9_]+)?\s*(\+?=\s*(.*))?$)",
            std::regex::icase);

    std::istringstream is(in_text);
    std::string l;
    int n = 0;

    while (std::getline(is, l)) {
        n++;
        std::smatch m;

        if (std::regex_search(l, m, line_re)) {
            io_rates.insert({upper(m[1].str()), {in_file, n}});
        } else if (std::regex_match(l, m, group_re)) {
            // A valued root names its alert; option lines and bare roots are named by the label
            const bool valued_root = !m[2].matched && m[3].matched;
            io_rates.insert({upper(valued_root ? m[4].str() : m[1].str()), {in_file, n}});
        }
    }
}

// "# NAME: ..." notes in a conf file
std::set<std::string> notes_of(const std::string& in_text) {
    static const std::regex note_re(R"(^#\s*([A-Z][A-Z0-9]+): )");
    std::set<std::string> r;
    std::istringstream is(in_text);
    std::string l;

    while (std::getline(is, l)) {
        std::smatch m;
        if (std::regex_search(l, m, note_re))
            r.insert(m[1].str());
    }

    return r;
}

std::string read_file(const fs::path& p, bool& io_ok) {
    std::ifstream f(p, std::ios::binary);
    std::stringstream ss;
    ss << f.rdbuf();

    if (!f.good() && !f.eof())
        io_ok = false;

    return ss.str();
}

bool self_test() {
    bool ok = true;

    std::set<std::string> names;
    scan_source("a->activate_configured_alert(\"ONE\", \"X\");\n"
            "// a->activate_configured_alert(\"COMMENTED\", \"X\");\n"
            "/* define_alert(\"BLOCK\", sat_second) */\n"
            "define_alert ( \"TWO\", sat_second, 1);\n"
            "register_alert(\"THREE\", c);\n"
            "x = \"activate_configured_alert(\\\"INSTRING\\\")\";\n"
            "inline constexpr const char *alert_four = \"FOUR\";\n"
            "alert_five = \"NOTCONST\"; if (alert_six == \"NOTDEF\") {}\n"
            "x = R\"js(define_alert(\"RAW\"))js\"; c->define_alert(\n    \"SPLIT\", a);\n"
            "other_call(\"NOTANALERT\"); define_alert(name, 1); define_alert(\"lower\", 1);\n", names);

    if (names != std::set<std::string>{"ONE", "TWO", "THREE", "FOUR", "SPLIT"}) {
        fprintf(stderr, "FAIL self test: source scan found");
        for (const auto& n : names)
            fprintf(stderr, " %s", n.c_str());
        fprintf(stderr, "\n");
        ok = false;
    }

    std::multimap<std::string, shipped_rate> rates;
    scan_conf("t.conf", "alerts.rate=one,1,1\n#alerts.rate=COMMENT,1,1\n# alerts.rate.foo.limit=1\n"
            "alerts.rate+=Two,1,1\nAlerts.Rate.three.limit=1\nalerts.rate.x=FOUR\nalerts.rate.five\n"
            "alerts.rate.six.burst=1/sec\nalerts.ratex=SEVEN,1,1\n", rates);

    std::set<std::string> rnames;
    for (const auto& [n, _] : rates)
        rnames.insert(n);

    if (rnames != std::set<std::string>{"ONE", "TWO", "THREE", "FOUR", "FIVE", "SIX"}) {
        fprintf(stderr, "FAIL self test: conf scan found");
        for (const auto& n : rnames)
            fprintf(stderr, " %s", n.c_str());
        fprintf(stderr, "\n");
        ok = false;
    }

    if (notes_of("# ONE: x\n#TWO: y\n# Three: z\n# FOUR rules\n# FIVE:y\n") != std::set<std::string>{"ONE", "TWO"}) {
        fprintf(stderr, "FAIL self test: notes\n");
        ok = false;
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

}

int main(int argc, char *argv[]) {
    const fs::path root = argc > 1 ? argv[1] : ".";

    if (!self_test())
        return 1;

    if (!fs::exists(root / "alertracker.cc") || !fs::exists(root / "conf" / "kismet_alerts.conf")) {
        fprintf(stderr, "FAIL %s is not a Kismet tree\n", root.string().c_str());
        return 1;
    }

    bool read_ok = true;
    std::set<std::string> raised;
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

        const auto x = it->path().extension().string();

        if (it->is_regular_file() && (x == ".cc" || x == ".h" || x == ".cpp" || x == ".hpp"))
            scan_source(read_file(it->path(), read_ok), raised);
    }

    std::multimap<std::string, shipped_rate> rates;
    std::string alerts_conf;

    for (const auto& e : fs::directory_iterator(root / "conf", ec)) {
        if (e.path().extension() != ".conf")
            continue;

        const auto text = read_file(e.path(), read_ok);
        scan_conf(e.path().filename().string(), text, rates);

        if (e.path().filename() == "kismet_alerts.conf")
            alerts_conf = text;
    }

    if (ec || !read_ok) {
        fprintf(stderr, "FAIL reading the tree\n");
        return 1;
    }

    size_t errors = 0;

    for (const auto& [name, where] : rates) {
        if (raised.count(name) == 0) {
            fprintf(stderr, "%s:%d: alerts.rate for %s, which nothing raises\n", where.file.c_str(), where.line, name.c_str());
            errors++;
        }
    }

    // Every rate in kismet_alerts.conf has its note there, and every note a rate
    const auto notes = notes_of(alerts_conf);
    std::set<std::string> alert_rates;

    for (const auto& [name, where] : rates) {
        if (where.file == "kismet_alerts.conf")
            alert_rates.insert(name);
    }

    for (const auto& n : alert_rates) {
        if (notes.count(n) == 0) {
            fprintf(stderr, "kismet_alerts.conf: %s has a rate but no \"# %s: ...\" note\n", n.c_str(), n.c_str());
            errors++;
        }
    }

    for (const auto& n : notes) {
        if (alert_rates.count(n) == 0) {
            fprintf(stderr, "kismet_alerts.conf: a \"# %s:\" note but no rate for %s\n", n.c_str(), n.c_str());
            errors++;
        }
    }

    if (raised.size() < min_raised_names || alert_rates.size() < min_shipped_rates) {
        fprintf(stderr, "FAIL only %zu raised alert names and %zu shipped rates; is %s the tree?\n",
                raised.size(), alert_rates.size(), root.string().c_str());
        return 1;
    }

    if (errors > 0) {
        fprintf(stderr, "FAIL %zu problem(s)\n", errors);
        return 1;
    }

    printf("PASS %zu shipped alert rates, %zu alert names raised in the source, %zu notes\n",
            alert_rates.size(), raised.size(), notes.size());
    return 0;
}
