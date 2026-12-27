/* string_to_n on a value that isn't a valid T throws string_parse_error, which the web
 * server answers with a 400, and its text never carries the value or a type name; valid
 * values still parse, and callers that catch std::runtime_error still catch it.
 *
 *   tools/unit.sh <tree> test/httpd_param_errors/parse_error_test.cc macaddr.cc uuid.cc --set util
 */

#include "config.h"

#include <cstdio>
#include <stdexcept>
#include <string>

#include "macaddr.h"
#include "util.h"
#include "uuid.h"

namespace {

int failures = 0;

void check(bool ok, const char *what, const std::string& detail = "") {
    if (!ok) {
        fprintf(stderr, "FAIL %s %s\n", what, detail.c_str());
        failures++;
    }
}

// Throws string_parse_error, and a std::runtime_error handler still catches it
template<typename T>
void expect_parse_error(const std::string& in, const char *label) {
    try {
        string_to_n<T>(in);
        check(false, label, "parsed");
    } catch (const string_parse_error& e) {
        // A fixed text: none of the input, no type name
        const std::string what = e.what();
        check(what == "invalid value", label, what.substr(0, 64));
    } catch (...) {
        check(false, label, "wrong exception type");
    }

    try {
        string_to_n<T>(in);
    } catch (const std::runtime_error&) {
        return;
    }
    check(false, label, "not a runtime_error");
}

}

int main() {
    const std::string long_bad(4000, 'Q');

    for (const auto& bad : {std::string{"zzz"}, std::string{"kq7bad"}, long_bad, std::string{""},
            std::string{"12zz"}}) {
        const auto label = [&bad](const char *t) { return std::string(t) + " '" + bad.substr(0, 8) + "'"; };
        expect_parse_error<unsigned int>(bad, label("unsigned").c_str());
        expect_parse_error<uint32_t>(bad, label("uint32").c_str());
        expect_parse_error<size_t>(bad, label("size_t").c_str());
        expect_parse_error<long>(bad, label("long").c_str());
        expect_parse_error<int>(bad, label("int").c_str());
        expect_parse_error<double>(bad, label("double").c_str());
        expect_parse_error<mac_addr>(bad, label("mac_addr").c_str());
        expect_parse_error<uuid>(bad, label("uuid").c_str());
    }

    expect_parse_error<unsigned int>("-1", "unsigned '-1'");
    expect_parse_error<size_t>("-1", "size_t '-1'");

    check(string_to_n<long>("-30") == -30, "long -30");
    check(string_to_n<unsigned int>(" 42 ") == 42, "unsigned 42");
    check(string_to_n<uint32_t>("0x10", 16) == 16, "hex 0x10");
    check(string_to_n<double>("1.5") == 1.5, "double 1.5");
    check(!string_to_n<mac_addr>("02:00:00:00:4e:01").error(), "mac");
    check(!string_to_n<uuid>("5fe308bd-0000-0000-0000-00000000c0de").error, "uuid");
    check(string_to_n_dfl<int>("zzz", 7) == 7, "dfl");

    if (failures != 0) {
        fprintf(stderr, "parse_error_test: %d failures\n", failures);
        return 1;
    }

    printf("parse_error_test: PASS\n");
    return 0;
}
