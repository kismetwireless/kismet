/* Tests for the encryption change detail in the ADVCRYPTCHANGE alert (phy_80211_crypt_change.h):
 * every dot11_crypt_* bit has its own name, and two sets that print the same still name the
 * bits that changed.
 *
 *   make test/dot11_crypt_change/crypt_change_test && test/dot11_crypt_change/crypt_change_test
 */

#include "config.h"

#include <bit>
#include <cstdio>
#include <set>
#include <string>
#include <string_view>

#include "packet_ieee80211.h"
#include "phy_80211_crypt_change.h"

using namespace dot11_crypt_change;

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

#define CHECK_EQ(a, b) do { \
    const std::string a_ = (a), b_ = (b); \
    if (a_ != b_) { \
        fprintf(stderr, "%s:%d: '%s' != '%s'\n", __FILE__, __LINE__, a_.c_str(), b_.c_str()); \
        failures++; \
    } \
} while (0)

static std::string_view name_of(uint64_t bit) {
    return bit_names[std::countr_zero(bit)];
}

static void test_names_match_bits() {
    struct { uint64_t bit; std::string_view name; } known[] = {
        {dot11_crypt_general_wep, "WEP"}, {dot11_crypt_general_wpa, "WPA"},
        {dot11_crypt_general_wpa1, "WPA1"}, {dot11_crypt_general_wpa2, "WPA2"},
        {dot11_crypt_general_wpa3, "WPA3"}, {dot11_crypt_general_unknown_suite, "UNKNOWN-SUITE"},
        {dot11_crypt_group_wep40, "group-WEP40"}, {dot11_crypt_group_wep104, "group-WEP104"},
        {dot11_crypt_group_tkip, "group-TKIP"}, {dot11_crypt_group_ccmp128, "group-CCMP"},
        {dot11_crypt_group_bip_cmac128, "group-BIP-CMAC128"}, {dot11_crypt_group_gcmp128, "group-GCMP128"},
        {dot11_crypt_group_gcmp256, "group-GCMP256"}, {dot11_crypt_group_ccmp256, "group-CCMP256"},
        {dot11_crypt_group_bip_gmac128, "group-BIP-GMAC128"}, {dot11_crypt_group_bip_gmac256, "group-BIP-GMAC256"},
        {dot11_crypt_group_bip_cmac256, "group-BIP-CMAC256"}, {dot11_crypt_group_ocb, "group-OCB"},
        {dot11_crypt_pairwise_wep40, "pairwise-WEP40"}, {dot11_crypt_pairwise_wep104, "pairwise-WEP104"},
        {dot11_crypt_pairwise_tkip, "pairwise-TKIP"}, {dot11_crypt_pairwise_ccmp128, "pairwise-CCMP"},
        {dot11_crypt_pairwise_bip_cmac128, "pairwise-BIP-CMAC128"},
        {dot11_crypt_pairwise_gcmp128, "pairwise-GCMP128"}, {dot11_crypt_pairwise_gcmp256, "pairwise-GCMP256"},
        {dot11_crypt_pairwise_ccmp256, "pairwise-CCMP256"},
        {dot11_crypt_pairwise_bip_gmac128, "pairwise-BIP-GMAC128"},
        {dot11_crypt_pairwise_bip_gmac256, "pairwise-BIP-GMAC256"},
        {dot11_crypt_pairwise_bip_cmac256, "pairwise-BIP-CMAC256"}, {dot11_crypt_pairwise_ocb, "pairwise-OCB"},
        {dot11_crypt_akm_1x, "EAP"}, {dot11_crypt_akm_psk, "PSK"}, {dot11_crypt_akm_1x_ft, "EAP-FT"},
        {dot11_crypt_akm_psk_ft, "PSK-FT"}, {dot11_crypt_akm_1x_sha256, "EAP-SHA256"},
        {dot11_crypt_akm_psk_sha256, "PSK-SHA256"}, {dot11_crypt_akm_tdls, "TDLS"},
        {dot11_crypt_akm_sae, "SAE"}, {dot11_crypt_akm_sae_ft, "SAE-FT"}, {dot11_crypt_akm_ap_peer, "AP-PEER"},
        {dot11_crypt_akm_1x_suiteb_sha256, "EAP-SUITEB-SHA256"},
        {dot11_crypt_akm_1x_suiteb_sha384, "EAP-SUITEB-SHA384"},
        {dot11_crypt_akm_1x_ft_sha384, "EAP-FT-SHA384"}, {dot11_crypt_akm_fils_sha256, "FILS-SHA256"},
        {dot11_crypt_akm_fils_sha384, "FILS-SHA384"}, {dot11_crypt_akm_fils_sha256_ft, "FILS-SHA256-FT"},
        {dot11_crypt_akm_fils_sha384_ft, "FILS-SHA384-FT"}, {dot11_crypt_akm_owe, "OWE"},
        {dot11_crypt_akm_psk_sha384_ft, "PSK-SHA384-FT"}, {dot11_crypt_akm_psk_sha384, "PSK-SHA384"},
        {dot11_crypt_akm_wps, "WPS"}, {dot11_crypt_eap_leap, "LEAP"}, {dot11_crypt_eap_tls, "EAP-TLS"},
        {dot11_crypt_eap_ttls, "EAP-TTLS"}, {dot11_crypt_eap_peap, "PEAP"},
        {dot11_crypt_eap_identity, "EAP-IDENTITY"},
    };

    uint64_t named = 0;
    for (const auto& k : known) {
        CHECK(std::popcount(k.bit) == 1);
        CHECK(name_of(k.bit) == k.name);
        named |= k.bit;
    }

    // Reserved bits are the only unnamed ones, and no two bits share a name
    std::set<std::string_view> seen;
    for (size_t b = 0; b < bit_names.size(); b++) {
        CHECK(bit_names[b].empty() == ((named & (1ULL << b)) == 0));
        if (!bit_names[b].empty())
            CHECK(seen.insert(bit_names[b]).second);
    }
    CHECK(seen.size() == 56);
}

static void test_bits_to_names() {
    CHECK_EQ(bits_to_names(0), "");
    CHECK_EQ(bits_to_names(dot11_crypt_general_wpa1), "WPA1");
    CHECK_EQ(bits_to_names(dot11_crypt_general_wpa2 | dot11_crypt_general_wpa1), "WPA1 WPA2");
    CHECK_EQ(bits_to_names(dot11_crypt_general_reserve2), "bit6");
    CHECK_EQ(bits_to_names(dot11_crypt_eap_reserve1), "bit63");
    CHECK_EQ(bits_to_names(dot11_crypt_group_tkip | dot11_crypt_pairwise_tkip), "group-TKIP pairwise-TKIP");

    const auto all = bits_to_names(~0ULL);
    CHECK(all.rfind("WEP WPA WPA1 ", 0) == 0);
    CHECK(all.size() > 18 && all.compare(all.size() - 18, 18, "EAP-IDENTITY bit63") == 0);
}

static void test_change_detail() {
    constexpr uint64_t wpa2_mixed = dot11_crypt_general_wpa | dot11_crypt_general_wpa2 |
        dot11_crypt_group_tkip | dot11_crypt_pairwise_tkip | dot11_crypt_pairwise_ccmp128 |
        dot11_crypt_akm_psk;

    // A WPA+WPA2 AP dropping its WPA1 element prints "WPA2 WPA2-PSK TKIP AES-CCMP" both times
    CHECK_EQ(change_detail(wpa2_mixed | dot11_crypt_general_wpa1, wpa2_mixed), "removed WPA1");
    CHECK_EQ(change_detail(wpa2_mixed, wpa2_mixed | dot11_crypt_general_wpa1), "added WPA1");

    // A cipher moving from pairwise to group only
    CHECK_EQ(change_detail(dot11_crypt_pairwise_tkip | dot11_crypt_group_ccmp128,
                dot11_crypt_group_tkip | dot11_crypt_group_ccmp128),
            "added group-TKIP; removed pairwise-TKIP");

    CHECK_EQ(change_detail(dot11_crypt_akm_psk, dot11_crypt_akm_sae | dot11_crypt_akm_psk_sha256),
            "added PSK-SHA256 SAE; removed PSK");

    CHECK_EQ(change_detail(wpa2_mixed, wpa2_mixed), "");
    CHECK_EQ(change_detail(0, 0), "");
    CHECK_EQ(change_detail(0, dot11_crypt_general_wep), "added WEP");
    CHECK_EQ(change_detail(~0ULL, 0).substr(0, 12), "removed WEP ");
}

int main() {
    test_names_match_bits();
    test_bits_to_names();
    test_change_detail();

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    printf("crypt change tests passed\n");
    return 0;
}
