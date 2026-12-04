/* Tests for the datasource catalog (datasource_catalog.h) and its comparison with the
 * registered builders, without the server.
 *
 *   make test/datasource_catalog/catalog_test && test/datasource_catalog/catalog_test
 */

#include "config.h"

#include <algorithm>
#include <cstdio>
#include <set>
#include <string>
#include <vector>

#include "datasource_catalog.h"

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

using lines = std::vector<std::string>;

static const datasource_catalog_entry small_catalog[] = {
    { "alpha", "kismet_cap_alpha", "Alpha", true },
    { "beta", "kismet_cap_beta", "Beta", false },
    { "gamma", "", "Gamma", false },
};
static constexpr size_t small_len = sizeof(small_catalog) / sizeof(small_catalog[0]);

static std::vector<datasource_catalog_observed> observed_from(const datasource_catalog_entry *cat, size_t len) {
    std::vector<datasource_catalog_observed> r;
    for (size_t i = 0; i < len; i++)
        r.push_back({std::string(cat[i].type), std::string(cat[i].binary), std::string(cat[i].description),
                cat[i].list_capable, std::string(datasource_catalog_hw_share_group(cat[i].type))});
    return r;
}

static lines compare_small(const std::vector<datasource_catalog_observed>& reg) {
    return datasource_catalog_mismatches(reg, small_catalog, small_len);
}

static void print_lines(const lines& l) {
    for (const auto& s : l)
        fprintf(stderr, "    got: %s\n", s.c_str());
}

#define CHECK_LINES(got, ...) do { \
    const lines expect_ = __VA_ARGS__; \
    if ((got) != expect_) { \
        fprintf(stderr, "%s:%d: mismatch lines differ\n", __FILE__, __LINE__); \
        print_lines(got); \
        for (const auto& s_ : expect_) \
            fprintf(stderr, "    expected: %s\n", s_.c_str()); \
        failures++; \
    } \
} while (0)

static void test_identical() {
    CHECK(compare_small(observed_from(small_catalog, small_len)).empty());
}

// kismet_list_sources prints the catalog's descriptions, so they are compared too
static void test_description_differs() {
    auto reg = observed_from(small_catalog, small_len);
    reg[1].description = "Something else";
    CHECK_LINES(compare_small(reg), {"type 'beta': description \"Something else\" registered, catalog has \"Beta\""});
}

static void test_registered_only() {
    auto reg = observed_from(small_catalog, small_len);
    reg.push_back({"delta", "kismet_cap_delta", "Delta", true, ""});
    CHECK_LINES(compare_small(reg), {"type 'delta' is registered but not in the catalog"});
}

static void test_catalog_only() {
    auto reg = observed_from(small_catalog, small_len);
    reg.erase(reg.begin() + 1);
    CHECK_LINES(compare_small(reg), {"type 'beta' is in the catalog but not registered"});
}

static void test_registered_twice() {
    auto reg = observed_from(small_catalog, small_len);
    reg.push_back(reg[0]);
    CHECK_LINES(compare_small(reg), {"type 'alpha' is registered more than once"});
}

static void test_catalog_twice() {
    const datasource_catalog_entry cat[] = {
        { "alpha", "kismet_cap_alpha", "Alpha", true },
        { "alpha", "kismet_cap_alpha", "Alpha", true },
    };
    auto reg = observed_from(cat, 1);
    CHECK_LINES(datasource_catalog_mismatches(reg, cat, 2), {"type 'alpha' is in the catalog more than once"});
}

static void test_binary_differs() {
    auto reg = observed_from(small_catalog, small_len);
    reg[0].binary = "kismet_cap_alpha2";
    CHECK_LINES(compare_small(reg),
            {"type 'alpha': helper 'kismet_cap_alpha2' registered, catalog has 'kismet_cap_alpha'"});

    // A source that gained a helper
    reg = observed_from(small_catalog, small_len);
    reg[2].binary = "kismet_cap_gamma";
    CHECK_LINES(compare_small(reg), {"type 'gamma': helper 'kismet_cap_gamma' registered, catalog has ''"});
}

static void test_list_capable_differs() {
    auto reg = observed_from(small_catalog, small_len);
    reg[1].list_capable = true;
    CHECK_LINES(compare_small(reg), {"type 'beta': list_capable true registered, catalog has false"});
    reg = observed_from(small_catalog, small_len);
    reg[0].list_capable = false;
    CHECK_LINES(compare_small(reg), {"type 'alpha': list_capable false registered, catalog has true"});
}

// kismet_list_sources keys hardware by these groups, so a builder that changes one is caught
static void test_share_group_differs() {
    auto reg = observed_from(small_catalog, small_len);
    reg[0].hw_share_group = "wifi";
    CHECK_LINES(compare_small(reg), {"type 'alpha': hw_share_group 'wifi' registered, catalog has ''"});

    auto real = observed_from(datasource_catalog.data(), datasource_catalog.size());
    for (auto& o : real) {
        if (o.type == "usbwifi")
            o.hw_share_group = "";
        if (o.type == "pcapfile")
            o.hw_share_group = "rtlsdr";
    }
    CHECK_LINES(datasource_catalog_mismatches(real), {
            "type 'pcapfile': hw_share_group 'rtlsdr' registered, catalog has ''",
            "type 'usbwifi': hw_share_group '' registered, catalog has 'wifi'",
            });
}

static void test_share_group_table() {
    CHECK(datasource_catalog_hw_share_group("linuxwifi") == "wifi");
    CHECK(datasource_catalog_hw_share_group("usbwifi") == "wifi");
    CHECK(datasource_catalog_hw_share_group("rtl433") == "rtlsdr");
    CHECK(datasource_catalog_hw_share_group("zigbee900sdr") == "rtlsdr");
    CHECK(datasource_catalog_hw_share_group("wired").empty());
    CHECK(datasource_catalog_hw_share_group("").empty());
    CHECK(datasource_catalog_rules::share_groups_ok());
}

// Same types, other order: the first out-of-place type is named once, positions from 1
static void test_order_differs() {
    auto reg = observed_from(small_catalog, small_len);
    std::swap(reg[0], reg[2]);
    CHECK_LINES(compare_small(reg), {"type 'gamma' is registered at position 1, catalog has it at 3"});
}

// Several differences at once are all reported, registered order first
static void test_several() {
    auto reg = observed_from(small_catalog, small_len);
    reg[0].binary = "kismet_cap_other";
    reg[2].list_capable = true;
    reg.erase(reg.begin() + 1);
    reg.push_back({"delta", "", "Delta", false, ""});
    CHECK_LINES(compare_small(reg), {
            "type 'alpha': helper 'kismet_cap_other' registered, catalog has 'kismet_cap_alpha'",
            "type 'gamma': list_capable true registered, catalog has false",
            "type 'delta' is registered but not in the catalog",
            "type 'beta' is in the catalog but not registered",
            });
}

static void test_empty() {
    CHECK(datasource_catalog_mismatches({}, small_catalog, 0).empty());
    CHECK_LINES(datasource_catalog_mismatches({}, small_catalog, 1), {"type 'alpha' is in the catalog but not registered"});
    auto reg = observed_from(small_catalog, 1);
    CHECK_LINES(datasource_catalog_mismatches(reg, small_catalog, 0), {"type 'alpha' is registered but not in the catalog"});
}

// The real catalog agrees with itself, through the default overload
static void test_real_self() {
    CHECK(datasource_catalog_mismatches(observed_from(datasource_catalog.data(), datasource_catalog.size())).empty());
}

static void test_real_contents() {
    CHECK(datasource_catalog.size() == 36);
    CHECK(datasource_catalog.front().type == "pcapfile");
    CHECK(datasource_catalog.back().type == "wired");

    // mqtt runs in the server
    auto mqtt = std::find_if(datasource_catalog.begin(), datasource_catalog.end(),
            [](const auto& e) { return e.type == "mqtt"; });
    CHECK(mqtt != datasource_catalog.end() && mqtt->binary.empty() && !mqtt->list_capable);

    std::set<std::string> listable;
    for (const auto& e : datasource_catalog)
        if (e.list_capable)
            listable.insert(std::string(e.type));

    std::set<std::string> expect = {
        "rtl433", "rtladsb", "rtlais", "rtlaisadsb", "nrfmousejack", "ticc2540", "ubertooth",
        "rzkillerbee", "ticc2531", "bladerf-wiphy", "hak5wificoconut", "usbwifi", "mm8108",
        "radiacode-usb", "wch-ble-pro", "cellat", "celldiag", "cellqmi",
    };
#ifdef SYS_LINUX
    expect.insert({"linuxwifi", "linuxbluetooth", "wired"});
#endif
#ifdef SYS_OPENBSD
    expect.insert("openbsdwifi");
#endif
#ifdef SYS_DARWIN
    expect.insert("osxcorewlanwifi");
#endif
    CHECK(listable == expect);
}

// The name rules the header's static_asserts apply
static void test_name_rules() {
    using namespace datasource_catalog_rules;
    CHECK(type_ok("bladerf-wiphy"));
    CHECK(type_ok("nxp_kw41z"));
    CHECK(!type_ok(""));
    CHECK(!type_ok("Linuxwifi"));
    CHECK(!type_ok("a/b"));
    CHECK(!type_ok("../x"));
    CHECK(type_ok(std::string(type_max, 'a')));
    CHECK(!type_ok(std::string(type_max + 1, 'a')));

    CHECK(binary_ok(""));
    CHECK(binary_ok("kismet_cap_x"));
    CHECK(!binary_ok("kismet_cap_"));
    CHECK(!binary_ok("kismet_cap_a-b"));
    CHECK(!binary_ok("kismet_cap_a/b"));
    CHECK(!binary_ok("cap_x"));
    CHECK(!binary_ok("/usr/bin/kismet_cap_x"));
    CHECK(binary_ok("kismet_cap_" + std::string(name_max - binary_prefix.size(), 'a')));
    CHECK(!binary_ok("kismet_cap_" + std::string(name_max - binary_prefix.size() + 1, 'a')));
}

int main() {
    test_identical();
    test_description_differs();
    test_registered_only();
    test_catalog_only();
    test_registered_twice();
    test_catalog_twice();
    test_binary_differs();
    test_list_capable_differs();
    test_share_group_differs();
    test_share_group_table();
    test_order_differs();
    test_several();
    test_empty();
    test_real_self();
    test_real_contents();
    test_name_rules();

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    printf("datasource catalog tests passed\n");
    return 0;
}
