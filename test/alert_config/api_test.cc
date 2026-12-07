/* The define_alert, raise_alerts and alerts_view REST bodies (alert_api.h): a valid body reads as
 * given, and every missing or wrong-typed field, severity other than the five levels, bad name or
 * class, long or control-character text, bad MAC and bad rate is refused, with a message that
 * names the field and never echoes a value, and the body is never changed.  Built with
 * KIS_UNIT_FUZZ it's a libFuzzer harness: any JSON body, and what's accepted keeps every rule.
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

// in_body is refused by in_reader with a message naming in_field (when given) and holding no
// value; the body is left as it was
template <typename T>
static void refused_by(std::string (*in_reader)(const json&, T&), const json& in_body, const char *in_field,
        int in_line) {
    const auto before = in_body.dump();

    T out;
    const auto e = in_reader(in_body, out);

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

#define REFUSED(body, field) refused_by(read_alert_api_definition, body, field, __LINE__)
#define REFUSED_RAISE(body, field) refused_by(read_alert_api_raise, body, field, __LINE__)
#define REFUSED_FIELDS(body, field) refused_by(read_alert_api_fields, body, field, __LINE__)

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
    for (const auto s : {0, 5, 10, 15, 20}) {
        b["severity"] = s;
        CHECK(accepted(b, d) && d.severity == static_cast<unsigned int>(s));
    }

    b = valid_body();
    b["phyname"] = std::string(max_alert_phyname_len, 'P');
    CHECK(accepted(b, d) && d.phyname.size() == max_alert_phyname_len);
    b["phyname"] = "IEEE802.11";
    CHECK(accepted(b, d) && d.phyname == "IEEE802.11");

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
        json(1), json(4), json(6), json(19), json(21), json(25), json(255),
        json(UINT32_MAX), json(static_cast<uint64_t>(UINT32_MAX) + 10), json(UINT64_MAX),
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

static void test_phynames() {
    const std::string bad[] = {
        std::string(max_alert_phyname_len + 1, 'P'), std::string(1000000, 'P'),
        "phy\n" + marker, "esc\x1b[31m", "del\x7f", std::string("nul\0x", 5),
    };

    for (const auto& v : bad)
        REFUSED(with("phyname", v), "phyname");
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

static json raise_body() {
    return json{
        {"name", "TESTALERT"},
        {"text", "Something happened"},
    };
}

static json raise_with(const char *in_field, const json& in_value) {
    auto b = raise_body();
    b[in_field] = in_value;
    return b;
}

static bool raise_accepted(const json& in_body, alert_api_raise& out_raise) {
    return read_alert_api_raise(in_body, out_raise).empty();
}

static void test_raise_valid() {
    alert_api_raise r;
    CHECK(raise_accepted(raise_body(), r));
    CHECK(r.name == "TESTALERT");
    CHECK(r.text == "Something happened");
    CHECK(r.channel.empty());
    for (const auto& m : {r.bssid, r.source, r.dest, r.other})
        CHECK(m.longmac == 0 && !m.error());

    auto b = raise_body();
    b["name"] = "a" + std::string(max_alert_name_len - 1, 'Z');
    b["text"] = std::string(max_alert_description_len, 't');
    b["channel"] = std::string(max_alert_channel_len, 'c');
    b["bssid"] = "02:00:00:00:00:01";
    b["source"] = "0a:bB:Cc:dD:eE:fF";
    b["dest"] = "FF:FF:FF:FF:FF:FF";
    b["other"] = "";
    b["extra"] = json::object();
    CHECK(raise_accepted(b, r));
    CHECK(r.name.size() == max_alert_name_len);
    CHECK(r.text.size() == max_alert_description_len);
    CHECK(r.channel.size() == max_alert_channel_len);
    const uint8_t bssid_bytes[] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
    const uint8_t source_bytes[] = {0x0a, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    const uint8_t dest_bytes[] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    CHECK(r.bssid == mac_addr(bssid_bytes, 6) && !r.bssid.error());
    CHECK(r.source == mac_addr(source_bytes, 6) && !r.source.error());
    CHECK(r.dest == mac_addr(dest_bytes, 6) && !r.dest.error());
    CHECK(r.other.longmac == 0);

    b = raise_body();
    b["text"] = "";
    b["channel"] = "6HT40+";
    CHECK(raise_accepted(b, r) && r.text.empty() && r.channel == "6HT40+");
    b["text"] = "caf\xc3\xa9 \xe2\x9a\xa0";
    CHECK(raise_accepted(b, r));
}

static void test_raise_refused() {
    for (const auto& j : {json(), json::array(), json(marker), json(5), json::array({raise_body()})})
        REFUSED_RAISE(j, nullptr);

    for (const auto f : {"name", "text"}) {
        auto b = raise_body();
        b.erase(f);
        REFUSED_RAISE(b, f);
    }

    const json others[] = {
        json(), json(5), json(-1), json(1.5), json(true), json::array({marker}), json{{"k", marker}},
    };

    for (const auto f : {"name", "text", "channel", "bssid", "source", "dest", "other"}) {
        for (const auto& v : others)
            REFUSED_RAISE(raise_with(f, v), f);
    }

    for (const auto& v : {std::string(max_alert_name_len + 1, 'A'), std::string{}, std::string{"A B"},
            "../" + marker, std::string{"A\nB"}, std::string{"\xc3\x84LERT"}, marker})
        REFUSED_RAISE(raise_with("name", v), "name");

    const std::string bad_text[] = {
        "line\n" + marker, "cr\r", "tab\t", "esc\x1b[31m", "del\x7f", std::string("nul\0x", 5), "\x01",
    };

    for (const auto& v : bad_text) {
        REFUSED_RAISE(raise_with("text", v), "text");
        REFUSED_RAISE(raise_with("channel", v), "channel");
    }

    REFUSED_RAISE(raise_with("text", std::string(max_alert_description_len + 1, 't')), "text");
    REFUSED_RAISE(raise_with("text", std::string(1000000, 't')), "text");
    REFUSED_RAISE(raise_with("channel", std::string(max_alert_channel_len + 1, 'c')), "channel");

    // mac_addr's own parser takes every one of these
    const std::string bad_macs[] = {
        "02:00:00:00:00", "02:00:00:00:00:01:02", "02:00:00:00:00:0", "02-00-00-00-00-01", "020000000001",
        "02:00:00:00:00:01/FF:FF:FF:00:00:00", "02:00:00:00:00:*", "02:00:00:00:00:0g", " 2:00:00:00:00:01",
        "+2:00:00:00:00:01", "02:00:00:00:00:01 ", "02::00:00:00:00:01", "0x:00:00:00:00:01", "AA", marker,
        std::string("02:00:00:00:00:0\0", 17), std::string(100000, 'A'),
    };

    for (const auto f : {"bssid", "source", "dest", "other"}) {
        for (const auto& v : bad_macs)
            REFUSED_RAISE(raise_with(f, v), f);
    }
}

static void test_fields() {
    alert_api_fields f;

    CHECK(read_alert_api_fields(json(), f).empty() && f.empty());
    CHECK(read_alert_api_fields(json::object(), f).empty() && f.empty());
    CHECK(read_alert_api_fields(json{{"colmap", json::object()}}, f).empty() && f.empty());
    CHECK(read_alert_api_fields(json{{"fields", json::array()}}, f).empty() && f.empty());

    const json b = {
        {"fields", json::array({"kismet.alert.text", json::array({"kismet.alert.header", "hdr"}),
                json{{"field", json::array({"a", "b"})}}, 5, nullptr})},
    };
    const auto before = b.dump();
    CHECK(read_alert_api_fields(b, f).empty());
    CHECK(f.size() == 2);
    CHECK(f.size() == 2 && f[0].first == "kismet.alert.text" && f[0].second.empty());
    CHECK(f.size() == 2 && f[1].first == "kismet.alert.header" && f[1].second == "hdr");
    CHECK(b.dump() == before);

    for (const auto& j : {json::array(), json(marker), json(5), json(true)})
        REFUSED_FIELDS(j, nullptr);

    for (const auto& v : {json(marker), json(5), json::object(), json{{"k", marker}}, json(nullptr)})
        REFUSED_FIELDS(json({{"fields", v}}), "fields");

    for (const auto& v : {json::array(), json::array({marker}), json::array({marker, marker, marker}),
            json::array({marker, 5}), json::array({5, marker}), json::array({json::array({marker}), marker})})
        REFUSED_FIELDS(json({{"fields", json::array({v})}}), "fields");
}

// Any JSON: never throws, and what it accepts keeps every rule
static void check_any_raise(const json& in_body) {
    alert_api_raise r;

    if (!read_alert_api_raise(in_body, r).empty())
        return;

    if (!alert_name_valid(r.name) || r.text.size() > max_alert_description_len ||
            r.channel.size() > max_alert_channel_len)
        abort();

    for (const auto& s : {r.text, r.channel}) {
        for (const auto c : s) {
            if (static_cast<unsigned char>(c) < 0x20 || c == 0x7f)
                abort();
        }
    }

    for (const auto& m : {r.bssid, r.source, r.dest, r.other}) {
        if (m.error() || m.length() != 6 || m.maskbits != 64)
            abort();
    }
}

static void check_any_fields(const json& in_body) {
    alert_api_fields f;

    if (!read_alert_api_fields(in_body, f).empty())
        return;

    if (!in_body.is_null() && !in_body.is_object())
        abort();
}

static void check_any(const json& in_body) {
    check_any_raise(in_body);
    check_any_fields(in_body);

    alert_api_definition d;

    if (!read_alert_api_definition(in_body, d).empty())
        return;

    if (!alert_name_valid(d.name) || !alert_name_valid(d.alertclass) ||
            d.description.size() > max_alert_description_len || d.severity > 20 || d.severity % 5 != 0 ||
            d.phyname.size() > max_alert_phyname_len || !alert_rate_units_valid(d.limit, d.burst))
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
    test_phynames();
    test_rates();
    test_raise_valid();
    test_raise_refused();
    test_fields();
    check_any(raise_body());

    if (failures != 0) {
        fprintf(stderr, "api_test: %d failures\n", failures);
        return 1;
    }

    printf("api_test: ok\n");
    return 0;
}
#endif
