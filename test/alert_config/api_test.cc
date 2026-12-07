/* The define_alert REST body (alert_api.h): a valid body reads as given, and every missing or
 * wrong-typed field, out of range severity, bad name or class, long or control-character
 * description and bad rate is refused, with a message that names the field and never echoes a
 * value, and the body is never changed.  Built with KIS_UNIT_FUZZ it's a libFuzzer harness:
 * any JSON body, and what's accepted keeps every rule.
 *
 *   tools/unit.sh <tree> test/alert_config/api_test.cc alert_config.cc config_definition.cc util.cc
 *   make test/alert_config/api_test && test/alert_config/api_test
 */

#include "config.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <string>

#include "alert_api.h"
#include "nlohmann/json.hpp"

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

using json = nlohmann::json;

// In every hostile value; no field name or rule text holds a '@'
static const std::string marker{"v@lue"};

static json valid_body() {
    return json{
        {"name", "TESTALERT"},
        {"class", "SYSTEM"},
        {"description", "A test alert"},
        {"severity", 10},
        {"throttle", "10/min"},
        {"burst", "1/sec"},
    };
}

static bool contains(const std::string& s, const std::string& what) {
    return s.find(what) != std::string::npos;
}

// in_body is refused with a message naming in_field (when given) and holding no value; the body
// is left as it was
static void refused(const json& in_body, const char *in_field, int in_line) {
    const auto before = in_body.dump();

    alert_api_definition def;
    const auto e = read_alert_api_definition(in_body, def);

    if (e.empty()) {
        fprintf(stderr, "line %d: accepted %.160s\n", in_line, before.c_str());
        failures++;
        return;
    }

    if (in_field != nullptr && !contains(e, std::string{"'"} + in_field + "'")) {
        fprintf(stderr, "line %d: '%s' doesn't name %s\n", in_line, e.c_str(), in_field);
        failures++;
    }

    if (contains(e, "@")) {
        fprintf(stderr, "line %d: '%s' echoes a value\n", in_line, e.c_str());
        failures++;
    }

    if (in_body.dump() != before) {
        fprintf(stderr, "line %d: the body changed\n", in_line);
        failures++;
    }
}

static json with(const char *in_field, const json& in_value) {
    auto b = valid_body();
    b[in_field] = in_value;
    return b;
}

static json without(const char *in_field) {
    auto b = valid_body();
    b.erase(in_field);
    return b;
}

#define REFUSED(body, field) refused(body, field, __LINE__)

static bool accepted(const json& in_body, alert_api_definition& out_def) {
    return read_alert_api_definition(in_body, out_def).empty();
}

static void test_valid() {
    alert_api_definition d;
    CHECK(accepted(valid_body(), d));
    CHECK(d.name == "TESTALERT");
    CHECK(d.alertclass == "SYSTEM");
    CHECK(d.description == "A test alert");
    CHECK(d.severity == 10);
    CHECK(d.limit.unit == sat_minute && d.limit.count == 10);
    CHECK(d.burst.unit == sat_second && d.burst.count == 1);
    CHECK(d.phyname.empty());

    // Mixed case kept as given, the edges of every rule
    auto b = valid_body();
    b["name"] = "a" + std::string(max_alert_name_len - 1, 'Z');
    b["class"] = "x-_9";
    b["description"] = std::string(max_alert_description_len, 'd');
    b["severity"] = 0;
    b["throttle"] = "0";
    b["burst"] = "5/MIN";
    b["phyname"] = "any";
    CHECK(accepted(b, d));
    CHECK(d.name.size() == max_alert_name_len);
    CHECK(d.severity == 0);
    CHECK(d.limit.unit == sat_minute && d.limit.count == 0);
    CHECK(d.burst.unit == sat_minute && d.burst.count == 5);
    CHECK(d.phyname == "any");

    // UTF-8 and an empty description; severity as a negative-capable integer type
    b = valid_body();
    b["description"] = "caf\xc3\xa9 \xe2\x9a\xa0";
    CHECK(accepted(b, d));
    b["description"] = "";
    CHECK(accepted(b, d));
    b["severity"] = static_cast<int64_t>(20);
    CHECK(accepted(b, d) && d.severity == 20);
    b["severity"] = max_alert_api_severity;
    CHECK(accepted(b, d) && d.severity == max_alert_api_severity);

    // Fields it doesn't know are ignored
    b = valid_body();
    b["extra"] = json::array({1, 2});
    CHECK(accepted(b, d));
}

static void test_not_object() {
    for (const auto& j : {json(), json::array(), json(marker), json(5), json(true), json::array({valid_body()})})
        REFUSED(j, nullptr);
}

static void test_missing() {
    for (const auto f : {"name", "class", "description", "severity", "throttle", "burst"})
        REFUSED(without(f), f);
}

static void test_wrong_types() {
    const json others[] = {
        json(), json(5), json(-1), json(1.5), json(true), json::array({marker}), json{{"k", marker}},
    };

    for (const auto f : {"name", "class", "description", "throttle", "burst", "phyname"}) {
        for (const auto& v : others)
            REFUSED(with(f, v), f);
    }

    const json severities[] = {
        json(), json("10"), json(marker), json(true), json::array({10}), json{{"k", 10}},
        json(-1), json(INT64_MIN), json(10.0), json(1e306), json(-1e306), json(0.5),
        json(max_alert_api_severity + 1), json(UINT32_MAX), json(static_cast<uint64_t>(UINT32_MAX) + 10),
        json(UINT64_MAX),
    };

    for (const auto& v : severities)
        REFUSED(with("severity", v), "severity");

    // Non-finite doubles serialize as null but are still floats in the tree
    REFUSED(with("severity", json(std::numeric_limits<double>::infinity())), "severity");
    REFUSED(with("severity", json(std::numeric_limits<double>::quiet_NaN())), "severity");
}

static void test_names() {
    const std::string bad[] = {
        "",
        std::string(max_alert_name_len + 1, 'A'),
        std::string(100000, 'A'),
        "A B", "A,B", "A/B", "../" + marker, ".hidden", "A.B", "A\nB", "A\rB", "A\tB", std::string("A\0B", 3),
        "%s%n", "{}", "<script>", "\"Q\"", "A;B", "A=B",
        "\xc3\x84LERT", "ALERT\xe2\x80\xae", "\xef\xbc\xa1", marker,
    };

    for (const auto f : {"name", "class"}) {
        for (const auto& v : bad)
            REFUSED(with(f, v), f);
    }
}

static void test_descriptions() {
    const std::string bad[] = {
        std::string(max_alert_description_len + 1, 'd'),
        std::string(1000000, 'd'),
        "line\n" + marker, "cr\r", "tab\t", "esc\x1b[31m", "del\x7f", std::string("nul\0x", 5), "\x01",
    };

    for (const auto& v : bad)
        REFUSED(with("description", v), "description");
}

static void test_rates() {
    const std::string bad[] = {
        "", "x", "10/fortnight", "10/min/x", "-1", "-1/sec", "99999999999", "/min", marker,
    };

    for (const auto f : {"throttle", "burst"}) {
        for (const auto& v : bad)
            REFUSED(with(f, v), f);
    }

    // A burst unit longer than the throttle's
    auto b = valid_body();
    b["throttle"] = "10/sec";
    b["burst"] = "1/min";
    REFUSED(b, nullptr);

    b["throttle"] = "1/day";
    b["burst"] = "1/day";
    alert_api_definition d;
    CHECK(accepted(b, d));
}

// Any JSON: never throws, and what it accepts keeps every rule
static void check_any(const json& in_body) {
    alert_api_definition d;

    if (!read_alert_api_definition(in_body, d).empty())
        return;

    if (!alert_name_valid(d.name) || !alert_name_valid(d.alertclass) ||
            d.description.size() > max_alert_description_len || d.severity > max_alert_api_severity ||
            !alert_rate_units_valid(d.limit, d.burst))
        abort();

    for (const auto c : d.description) {
        if (static_cast<unsigned char>(c) < 0x20 || c == 0x7f)
            abort();
    }
}

#ifdef KIS_UNIT_FUZZ
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    const auto j = json::parse(data, data + size, nullptr, false);

    if (!j.is_discarded())
        check_any(j);

    return 0;
}
#else
int main() {
    check_any(valid_body());

    test_valid();
    test_not_object();
    test_missing();
    test_wrong_types();
    test_names();
    test_descriptions();
    test_rates();

    if (failures != 0) {
        fprintf(stderr, "api_test: %d failures\n", failures);
        return 1;
    }

    printf("api_test: ok\n");
    return 0;
}
#endif
