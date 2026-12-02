/* Tests for parse_search_fields, the 'search_fields' list of a device list request; built
 * with KIS_UNIT_FUZZ it's a libFuzzer target taking a JSON request body.
 *
 *   make test/device_search/search_fields_test && test/device_search/search_fields_test
 */

#include "config.h"

#include <cstdio>
#include <set>
#include <string>
#include <vector>

#include "devicetracker_view_search.h"

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

static const std::set<std::string> fixed_errors = {
    "search_fields must be a list of field names",
    "search_fields takes at most 32 fields",
    "search_fields names must be 1 to 512 bytes",
};

/* What every result must hold, whatever the input */
static bool well_formed(bool ok, const std::vector<std::string>& out, const std::string& err) {
    if (!ok)
        return out.empty() && fixed_errors.count(err) == 1;

    if (out.size() > max_search_fields)
        return false;

    std::set<std::string> seen;
    for (const auto& s : out) {
        if (s.empty() || s.size() > max_search_field_len || !seen.insert(s).second)
            return false;
    }

    return true;
}

static bool parse(const nlohmann::json& j, std::vector<std::string>& out, std::string& err) {
    err.clear();
    /* Results of an earlier call never leak into a failed one */
    out = {"stale"};
    auto ok = parse_search_fields(j, out, err);
    CHECK(well_formed(ok, out, err));
    return ok;
}

static nlohmann::json names(size_t n) {
    auto j = nlohmann::json::array();
    for (size_t i = 0; i < n; i++)
        j.push_back("f" + std::to_string(i));
    return j;
}

static void test_shapes() {
    std::vector<std::string> out;
    std::string err;

    CHECK(parse(nlohmann::json::array(), out, err) && out.empty());

    CHECK(!parse(nlohmann::json(nullptr), out, err));
    CHECK(err == "search_fields must be a list of field names");
    CHECK(!parse(nlohmann::json("dot11.device"), out, err));
    CHECK(!parse(nlohmann::json(5), out, err));
    CHECK(!parse(nlohmann::json::object(), out, err));
    CHECK(!parse(nlohmann::json::parse(R"({"a": "b"})"), out, err));

    /* A non-string anywhere fails the list */
    CHECK(!parse(nlohmann::json::parse(R"(["a", 1])"), out, err));
    CHECK(err == "search_fields must be a list of field names");
    CHECK(!parse(nlohmann::json::parse(R"(["a", null])"), out, err));
    CHECK(!parse(nlohmann::json::parse(R"(["a", ["b"]])"), out, err));
    CHECK(!parse(nlohmann::json::parse(R"(["a", {"b": 1}])"), out, err));
    CHECK(!parse(nlohmann::json::parse(R"([true])"), out, err));
}

static void test_counts() {
    std::vector<std::string> out;
    std::string err;

    CHECK(parse(names(1), out, err) && out.size() == 1);
    CHECK(parse(names(32), out, err) && out.size() == 32);
    CHECK(!parse(names(33), out, err));
    CHECK(err == "search_fields takes at most 32 fields");
    CHECK(!parse(names(10000), out, err));

    /* The count is of the list as sent, before duplicates go */
    auto dups = nlohmann::json::array();
    for (int i = 0; i < 33; i++)
        dups.push_back("same");
    CHECK(!parse(dups, out, err));
}

static void test_lengths() {
    std::vector<std::string> out;
    std::string err;

    CHECK(parse(nlohmann::json::array({std::string(512, 'a')}), out, err) && out[0].size() == 512);
    CHECK(!parse(nlohmann::json::array({std::string(513, 'a')}), out, err));
    CHECK(err == "search_fields names must be 1 to 512 bytes");
    CHECK(!parse(nlohmann::json::array({""}), out, err));
    CHECK(!parse(nlohmann::json::array({"a", std::string(100000, 'b')}), out, err));
}

static void test_duplicates() {
    std::vector<std::string> out;
    std::string err;

    CHECK(parse(nlohmann::json::parse(R"(["a", "b", "a", "c", "b"])"), out, err));
    CHECK((out == std::vector<std::string>{"a", "b", "c"}));
    /* Names are compared as given */
    CHECK(parse(nlohmann::json::parse(R"(["a", "A"])"), out, err) && out.size() == 2);
}

static void test_names_are_only_names() {
    std::vector<std::string> out;
    std::string err;

    /* Anything else is a name to look up, which matches nothing when unknown; the error
     * text never holds the request */
    CHECK(parse(nlohmann::json::parse(R"(["../../etc/passwd", "a/b/../c", "été", "%s%n", "\u0000x"])"),
                out, err));
    CHECK(out.size() == 5);
    CHECK(out[4] == std::string("\0x", 2));

    CHECK(!parse(nlohmann::json::parse(R"(["<script>", 7])"), out, err));
    CHECK(err.find("<script>") == std::string::npos);
}

static void test_paths() {
    std::vector<std::string> out;
    std::string err;

    /* The paths the web UI sends */
    auto j = nlohmann::json::array({
        "ethernet.device/ethernet.device.ipv4/ethernet.device.ip.address",
        "ethernet.device/ethernet.device.ipv6/ethernet.device.ip.address",
        "ethernet.device/ethernet.device.names/ethernet.device.name.name",
        "dot11.device/dot11.device.client_map/dot11.client.dhcp_host",
        "dot11.device/dot11.device.client_map/dot11.client.ipdata/kismet.common.ipdata.address",
    });
    CHECK(parse(j, out, err) && out.size() == 5);
}

#ifdef KIS_UNIT_FUZZ
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    auto body = nlohmann::json::parse(data, data + size, nullptr, false);
    if (body.is_discarded())
        return 0;

    std::vector<std::string> out;
    std::string err;

    /* The whole body, and its search_fields as the handler takes them */
    auto ok = parse_search_fields(body, out, err);
    if (!well_formed(ok, out, err))
        __builtin_trap();

    if (body.is_object()) {
        auto sf = body.find("search_fields");
        if (sf != body.end()) {
            ok = parse_search_fields(*sf, out, err);
            if (!well_formed(ok, out, err))
                __builtin_trap();
        }
    }

    return 0;
}
#else
int main() {
    test_shapes();
    test_counts();
    test_lengths();
    test_duplicates();
    test_names_are_only_names();
    test_paths();

    if (failures != 0) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }

    printf("search_fields: all tests passed\n");
    return 0;
}
#endif
