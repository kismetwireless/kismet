/* Tests for what kismet_list_sources prints (tools/list_sources_output.h): the JSON equals the
 * server's list_interfaces JSON for the same inputs (golden_json.h), and nothing a capture tool
 * sends reaches a terminal as a control sequence or breaks the JSON.
 *
 *   make test/list_sources/output_test && test/list_sources/output_test
 */

#include "config.h"

#include <cstdio>
#include <string>
#include <vector>

#include "../../tools/list_sources_output.h"
#include "nlohmann/json.hpp"
#include "util.h"

#include "golden_inputs.h"
#include "golden_json.h"

static int failures = 0;

#define CHECK(...) do { \
    if (!(__VA_ARGS__)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #__VA_ARGS__); \
        failures++; \
    } \
} while (0)

using namespace list_sources;

static void test_golden() {
    const auto tool = nlohmann::json::parse(render_json(golden::inputs()));
    const auto want = golden::reduce_driver(nlohmann::json::parse(golden::json));
    CHECK(tool == want);
    if (tool != want)
        fprintf(stderr, "tool:\n%s\nwant:\n%s\n", tool.dump(4).c_str(), want.dump(4).c_str());

    CHECK(render_json({}) == "[]\n");
}

// No C0 other than newline, no DEL, C1, bidi or zero-width marks, valid UTF-8
static bool terminal_safe(const std::string& s) {
    if (!is_valid_utf8(s))
        return false;
    for (size_t i = 0; i < s.size(); i++) {
        const auto c = static_cast<unsigned char>(s[i]);
        if ((c < 0x20 && c != '\n') || c == 0x7f)
            return false;
    }
    // Lines are printable once their newlines are taken out
    for (const auto& line : str_tokenize(s, "\n", 1))
        if (!is_printable_utf8(line))
            return false;
    return true;
}

static const std::string hostile =
    "a\x1b[2J\x1b]0;title\x07\r\b\x7f\xc2\x9b" "31m\xe2\x80\xae" "evil\xe2\x80\x8b\xef\xbb\xbf\xc0\x80\xf4\x90\x80\x80\xff";

static std::vector<helper_result> hostile_results() {
    std::vector<helper_result> rs;

    // Raw text in every field, past what the decoder would let through
    auto r = golden::result_for("linuxwifi");
    r.version = hostile;
    r.ifaces.push_back({hostile, hostile, hostile, hostile});
    r.ifaces.push_back({std::string(5000, 'n'), "", std::nullopt, std::string(5000, 'h')});
    r.messages.push_back(hostile);
    r.stderr_text = hostile + "\n" + hostile + "\n";
    rs.push_back(r);

    auto f = golden::result_for("rtl433");
    f.result = outcome::helper_error;
    f.reason = hostile;
    f.messages.push_back(hostile);
    f.stderr_text = hostile;
    rs.push_back(f);

    auto t = golden::result_for("cellat");
    t.result = outcome::ok;
    t.n_refused = 3;
    rs.push_back(t);

    return rs;
}

static void test_human_hostile() {
    for (bool verbose : {false, true}) {
        const auto out = render_human(hostile_results(), verbose);
        CHECK(terminal_safe(out));
        CHECK(out.find("Problems:") != std::string::npos);
        CHECK(out.find("3 interface(s) left out") != std::string::npos);
        // Long names are cut
        CHECK(out.find(std::string(display_text_max + 1, 'n')) == std::string::npos);
    }

    for (bool verbose : {false, true})
        CHECK(terminal_safe(render_status(hostile_results(), verbose)));
}

static void test_json_hostile() {
    const auto out = render_json(hostile_results());
    CHECK(is_valid_utf8(out));
    bool parsed = true;
    nlohmann::json j;
    try {
        j = nlohmann::json::parse(out);
    } catch (const std::exception&) {
        parsed = false;
    }
    CHECK(parsed);
    CHECK(parsed && j.is_array() && j.size() == 2);
    // Only the line ending is a raw control byte
    for (size_t i = 0; i + 1 < out.size(); i++)
        CHECK(static_cast<unsigned char>(out[i]) >= 0x20);
}

static void test_human_layout() {
    const auto out = render_human(golden::inputs(), false);
    CHECK(out.find("linuxwifi  ") == 0);
    CHECK(out.find("source: wlan9:type=linuxwifi\n") != std::string::npos);
    CHECK(out.find("source: fake0:type=linuxwifi\n") != std::string::npos);
    CHECK(out.find("capture: fake0mon") != std::string::npos);
    CHECK(out.find("source: rtl433-0:type=rtl433\n") != std::string::npos);
    CHECK(out.find("Problems:") == std::string::npos);

    std::vector<helper_result> rs;
    auto none = golden::result_for("usbwifi");
    rs.push_back(none);
    auto missing = golden::result_for("ubertooth");
    missing.result = outcome::not_installed;
    rs.push_back(missing);
    auto ex = golden::result_for("wired");
    ex.result = outcome::excluded;
    rs.push_back(ex);
    auto to = golden::result_for("ticc2540");
    to.result = outcome::timeout;
    to.reason = "did not answer within 10 s";
    rs.push_back(to);

    auto quiet = render_human(rs, false);
    CHECK(quiet.find("No interfaces found.\n") != std::string::npos);
    CHECK(quiet.find("No devices: usbwifi\n") != std::string::npos);
    CHECK(quiet.find("Not installed: 1 type(s) (-v to show)\n") != std::string::npos);
    CHECK(quiet.find("Excluded") == std::string::npos);
    CHECK(quiet.find("  ticc2540: did not answer within 10 s\n") != std::string::npos);

    auto loud = render_human(rs, true);
    CHECK(loud.find("Not installed: ubertooth\n") != std::string::npos);
    CHECK(loud.find("Excluded: wired\n") != std::string::npos);

    auto status = render_status(rs, false);
    CHECK(status == "ticc2540: timeout: did not answer within 10 s\n");
}

static void test_exclude() {
    auto rs = golden::inputs();
    drop_excluded_interfaces(rs[0], {"fake0mon"});
    CHECK(rs[0].ifaces.size() == 1 && rs[0].ifaces[0].iface == "wlan9");
    drop_excluded_interfaces(rs[0], {"wlan9"});
    CHECK(rs[0].ifaces.empty());
    // Exact match only
    drop_excluded_interfaces(rs[1], {"rtl433", "RTL433-0", "rtl433-00"});
    CHECK(rs[1].ifaces.size() == 1);
}

int main() {
    test_golden();
    test_human_hostile();
    test_json_hostile();
    test_human_layout();
    test_exclude();

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    printf("list_sources output tests passed\n");
    return 0;
}
