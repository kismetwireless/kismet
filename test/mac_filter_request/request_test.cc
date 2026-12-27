/* The class and packet MAC filter request checks: a set or remove body of the wrong shape, a
 * bad MAC or a value that isn't a JSON boolean is a kis_net_web_request_error (a 400) whose
 * text never carries the input, and every entry is checked before the caller applies any; phy
 * and block names are checked the same way.
 *
 *   tools/unit.sh <tree> test/mac_filter_request/request_test.cc macaddr.cc --set util
 */

#include "config.h"

#include <cstdio>
#include <string>
#include <vector>

#include "mac_filter_request.h"

namespace {

int failures = 0;

void check(bool ok, const std::string& what, const std::string& detail = "") {
    if (!ok) {
        fprintf(stderr, "FAIL %s %s\n", what.c_str(), detail.c_str());
        failures++;
    }
}

// Throws kis_net_web_request_error with exactly want, and the text has none of needle
template<typename F>
void expect_error(F f, const std::string& want, const std::string& label, const std::string& needle = "") {
    try {
        f();
        check(false, label, "accepted");
    } catch (const kis_net_web_request_error& e) {
        const std::string what = e.what();
        check(what == want, label, "text '" + what.substr(0, 80) + "'");
        if (!needle.empty())
            check(what.find(needle) == std::string::npos, label, "echoes the input");
    } catch (const std::exception& e) {
        check(false, label, std::string("wrong exception: ") + e.what());
    }
}

nlohmann::json body(const nlohmann::json& filter) {
    return nlohmann::json{{"filter", filter}};
}

void set_shapes() {
    const auto want = mac_filter_set_shape_error;

    expect_error([] { mac_filter_set_entries(nlohmann::json()); }, want, "set: null body");
    expect_error([] { mac_filter_set_entries(nlohmann::json::array({1, 2})); }, want, "set: array body");
    expect_error([] { mac_filter_set_entries(nlohmann::json("kq7str")); }, want, "set: string body", "kq7str");
    expect_error([] { mac_filter_set_entries(nlohmann::json::object()); }, want, "set: no filter");
    expect_error([] { mac_filter_set_entries(nlohmann::json{{"filtre", nlohmann::json::object()}}); }, want,
            "set: misspelt filter");
    expect_error([] { mac_filter_set_entries(body(nullptr)); }, want, "set: filter null");
    expect_error([] { mac_filter_set_entries(body("kq7str")); }, want, "set: filter string", "kq7str");
    expect_error([] { mac_filter_set_entries(body(5)); }, want, "set: filter number");
    expect_error([] { mac_filter_set_entries(body(true)); }, want, "set: filter bool");
    expect_error([] { mac_filter_set_entries(body(nlohmann::json::array({"02:00:00:00:4e:01"}))); }, want,
            "set: filter array");

    check(mac_filter_set_entries(body(nlohmann::json::object())).empty(), "set: empty object is a no-op");
}

void set_entries() {
    const std::string long_key(4000, 'Q');

    for (const auto& bad : {std::string{""}, std::string{"kq7mac"}, long_key, std::string{"02:00:00:00:4e:0g"},
            std::string{"02:00:00:00:4e:01\x00kq7", 20}, std::string{"\xff\xfe"},
            std::string{"02:00:00:00:00:00/00:00:00:00:00:00"}, std::string{":::::"}, std::string{"/FF"},
            std::string{"-1"}, std::string{"02-00-00-00-4e-01"}, std::string{"02:00:00:*"}, std::string{"*FF"},
            std::string{"02:00:00:00:00:00*00:00:00:00:00:00"}, std::string{"02:00:00:00:00:00**FF:FF:FF"},
            std::string{"02:00:00:00:00:00//FF:FF:FF"}, std::string{"02:00:00:00:00:00/FF:FF*FF"},
            std::string{"02:00:00:00:00:00*FF:FF/FF"},
            std::string{" 02:00:00:00:4e:01"}, std::string(65, '0')}) {
        const auto label = "set: bad key '" + bad.substr(0, 12) + "'";
        auto j = body(nlohmann::json::object());
        j["filter"][bad] = true;
        expect_error([&j] { mac_filter_set_entries(j); }, mac_filter_invalid_mac_error, label,
                bad.size() > 3 ? bad : "");
    }

    // A good entry sorts before the bad one, so an apply-as-you-go loop would keep it
    expect_error([] { mac_filter_set_entries(body({{"02:00:00:00:4e:10", true}, {"kq7mac", true}})); },
            mac_filter_invalid_mac_error, "set: mixed with a bad MAC", "kq7mac");

    for (const auto& v : {nlohmann::json(0), nlohmann::json(1), nlohmann::json("true"), nlohmann::json("kq7val"),
            nlohmann::json(nullptr), nlohmann::json::object(), nlohmann::json::array(), nlohmann::json(1.5)}) {
        expect_error([&v] { mac_filter_set_entries(body({{"02:00:00:00:4e:11", true}, {"02:00:00:00:4e:12", v}})); },
                mac_filter_value_error, "set: value " + v.dump(), "kq7val");
    }

    const auto e = mac_filter_set_entries(body({{"02:00:00:00:4e:01", true}, {"02:00:00:00:4e:02", false},
                {"06:00:00:00:00:00/FF:FF:FF:00:00:00", true}}));
    check(e.size() == 3, "set: three entries");
    if (e.size() == 3) {
        check(e[0].first == mac_addr("02:00:00:00:4e:01") && e[0].second, "set: entry 0");
        check(e[1].first == mac_addr("02:00:00:00:4e:02") && !e[1].second, "set: entry 1");
        check(e[2].first.maskbits == 24 && e[2].second, "set: masked entry");
    }

    // '*' separates the mask the same as '/', as mac_addr and the config parser take it
    const auto star = mac_filter_set_entries(body({{"02:00:00:00:00:00*FF:FF:FF:00:00:00", true}}));
    check(star.size() == 1 && star[0].first.maskbits == 24 &&
            star[0].first == mac_addr("02:00:00:00:00:00/FF:FF:FF:00:00:00"), "set: '*' masked MAC");
    const auto star_rm = mac_filter_remove_entries(body(nlohmann::json::array({"06:00:00:00:00:00*FF:FF:00:00:00:00"})));
    check(star_rm.size() == 1 && star_rm[0].maskbits == 16, "remove: '*' masked MAC");
    check(mac_filter_mac_text_ok("02:00:00:00:00:00*FF:FF:FF:00:00:00") &&
            !mac_filter_mac_text_ok("02:00:00:00:00:00*FF/FF"), "one separator, '/' or '*'");

    // The longest form: 8 bytes and an 8-byte mask, 47 characters
    const auto longest = mac_filter_set_entries(body({{"02:00:00:00:4e:01:00:00/ff:ff:ff:ff:ff:ff:00:00", true}}));
    check(longest.size() == 1 && longest[0].first.maskbits == 48, "set: 8-byte masked MAC");

    // Two spellings of one address: both kept, applied in order
    const auto dup = mac_filter_set_entries(body({{"02:00:00:00:4e:01", true}, {"02:00:00:00:4E:01", false}}));
    check(dup.size() == 2, "set: duplicate spellings");
}

void remove_entries() {
    const auto want = mac_filter_remove_shape_error;

    expect_error([] { mac_filter_remove_entries(nlohmann::json()); }, want, "remove: null body");
    expect_error([] { mac_filter_remove_entries(nlohmann::json::array()); }, want, "remove: array body");
    expect_error([] { mac_filter_remove_entries(nlohmann::json::object()); }, want, "remove: no filter");
    expect_error([] { mac_filter_remove_entries(body("kq7str")); }, want, "remove: filter string", "kq7str");
    expect_error([] { mac_filter_remove_entries(body(5)); }, want, "remove: filter number");
    expect_error([] { mac_filter_remove_entries(body({{"02:00:00:00:4e:01", true}})); }, want,
            "remove: filter object");

    for (const auto& v : {nlohmann::json(5), nlohmann::json(nullptr), nlohmann::json::object(),
            nlohmann::json::array(), nlohmann::json(true), nlohmann::json("kq7mac"), nlohmann::json("")}) {
        expect_error([&v] { mac_filter_remove_entries(body(nlohmann::json::array({"02:00:00:00:4e:13", v}))); },
                mac_filter_invalid_mac_error, "remove: element " + v.dump(), "kq7mac");
    }

    check(mac_filter_remove_entries(body(nlohmann::json::array())).empty(), "remove: empty array is a no-op");

    const auto m = mac_filter_remove_entries(body(nlohmann::json::array({"02:00:00:00:4e:13", "02:00:00:00:4e:14",
                "02:00:00:00:4e:13"})));
    check(m.size() == 3 && m[0] == mac_addr("02:00:00:00:4e:13") && m[1] == mac_addr("02:00:00:00:4e:14"),
            "remove: entries in order, duplicates kept");
}

void phy_names() {
    for (const auto *ok : {"IEEE802.11", "802.15.4", "ADSB", "AIS", "ANT", "Bluetooth", "BTLE", "Cellular",
            "IEEE802.3", "MeshCore", "Meshtastic", "METER", "NrfMousejack", "RADIATION", "RFSENSOR", "UAV",
            "Z-Wave", "testphy", "a_b", "..", "."}) {
        check(mac_filter_phy_name_ok(ok), std::string("phy name ok: ") + ok);
    }

    check(mac_filter_phy_name_ok(std::string(64, 'p')), "phy name 64 bytes ok");

    // Route parameters aren't percent-decoded, so kq7%2F..%2Fx arrives as is and fails on '%'
    for (const auto& bad : {std::string{""}, std::string(65, 'p'), std::string{"kq7/../x"}, std::string{"kq7%2F..%2Fx"},
            std::string{"a b"}, std::string{"a\tb"}, std::string{"a\nb"}, std::string{"a\x01" "b"},
            std::string{"a\x00" "b", 3}, std::string{"\xc3\xa9t\xc3\xa9"}, std::string{"a:b"}, std::string{"a\\b"}}) {
        check(!mac_filter_phy_name_ok(bad), "phy name refused: '" + bad.substr(0, 12) + "'");
        expect_error([&bad] { mac_filter_check_phy_name(bad); }, mac_filter_phy_name_error, "phy name error",
                bad.size() > 3 ? bad : "");
    }
}

void blocks() {
    check(mac_filter_block_from("source") == mac_filter_block::source, "block source");
    check(mac_filter_block_from("destination") == mac_filter_block::destination, "block destination");
    check(mac_filter_block_from("network") == mac_filter_block::network, "block network");
    check(mac_filter_block_from("other") == mac_filter_block::other, "block other");
    check(mac_filter_block_from("any") == mac_filter_block::any, "block any");

    for (const auto *bad : {"", "Source", "src", "kq7bad", "any ", "dest"}) {
        check(!mac_filter_block_from(bad).has_value(), std::string("block refused: ") + bad);
        // The text names the valid blocks, so only the kq7 marker is looked for
        expect_error([bad] { mac_filter_parse_block(bad); }, mac_filter_unknown_block_error,
                std::string("block error ") + bad, "kq7");
    }

    check(mac_filter_blocks.size() == 5, "five blocks");
}

}

int main() {
    set_shapes();
    set_entries();
    remove_entries();
    phy_names();
    blocks();

    if (failures != 0) {
        fprintf(stderr, "mac_filter request_test: %d failures\n", failures);
        return 1;
    }

    printf("mac_filter request_test: PASS\n");
    return 0;
}
