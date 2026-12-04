/* Both RSN element parsers (string and stream) must give the same suites, and every truncated
 * element must fail in both.
 * make test/dot11_ie/rsn_test && test/dot11_ie/rsn_test
 */

#include <cstdio>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>

#include "dot11_parsers/dot11_ie_48_rsn.h"

namespace {

void require(bool value, const char *description) {
    if (!value)
        throw std::runtime_error(description);
}

const std::string ieee_oui{"\x00\x0f\xac", 3};
const std::string vendor_oui{"\x02\x00\x01", 3};
const std::string wfa_oui{"\x50\x6f\x9a", 3};

// Version 1, CCMP group; CCMP and a vendor type 4 pairwise; PSK and DPP AKMs; MFP capable
const std::string rsn_element{
    "\x01\x00"
    "\x00\x0f\xac\x04"
    "\x02\x00" "\x00\x0f\xac\x04" "\x02\x00\x01\x04"
    "\x02\x00" "\x00\x0f\xac\x02" "\x50\x6f\x9a\x02"
    "\x80\x00", 28};

bool parse_string(dot11_ie_48_rsn& rsn, const std::string& data) {
    try {
        rsn.parse(data);
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

bool parse_stream(dot11_ie_48_rsn& rsn, const std::string& data) {
    try {
        std::istringstream is(data);
        rsn.parse(std::make_shared<kaitai::kstream>(&is));
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

void check_suites(const dot11_ie_48_rsn& rsn) {
    require(rsn.rsn_version() == 1, "version");
    require(rsn.group_cipher().cipher_suite_oui() == ieee_oui, "group oui");
    require(rsn.group_cipher().cipher_type() == 4, "group type");

    require(rsn.pairwise_count() == 2, "pairwise count");
    require(rsn.pairwise_ciphers().size() == 2, "pairwise suites");
    require(rsn.pairwise_ciphers()[0].cipher_suite_oui() == ieee_oui, "pairwise 0 oui");
    require(rsn.pairwise_ciphers()[0].cipher_type() == 4, "pairwise 0 type");
    require(rsn.pairwise_ciphers()[1].cipher_suite_oui() == vendor_oui, "pairwise 1 oui");
    require(rsn.pairwise_ciphers()[1].cipher_type() == 4, "pairwise 1 type");

    require(rsn.akm_count() == 2, "akm count");
    require(rsn.akm_ciphers().size() == 2, "akm suites");
    require(rsn.akm_ciphers()[0].management_suite_oui() == ieee_oui, "akm 0 oui");
    require(rsn.akm_ciphers()[0].management_type() == 2, "akm 0 type");
    require(rsn.akm_ciphers()[1].management_suite_oui() == wfa_oui, "akm 1 oui");
    require(rsn.akm_ciphers()[1].management_type() == 2, "akm 1 type");

    require(rsn.rsn_capabilities() == 0x0080, "capabilities");
    require(rsn.rsn_capability_mfp_supported(), "mfp supported");
}

}

int main() {
    try {
        dot11_ie_48_rsn rsn;

        require(parse_string(rsn, rsn_element), "string parse");
        check_suites(rsn);

        // Reused records start over
        require(parse_stream(rsn, rsn_element), "stream parse");
        check_suites(rsn);

        rsn.reset();
        require(parse_stream(rsn, rsn_element), "stream parse after reset");
        check_suites(rsn);

        for (size_t len = 0; len < rsn_element.size(); len++) {
            const auto cut = rsn_element.substr(0, len);
            dot11_ie_48_rsn a, b;
            require(!parse_string(a, cut), "truncated string parse failed");
            require(!parse_stream(b, cut), "truncated stream parse failed");
        }
    } catch (const std::exception& e) {
        std::fprintf(stderr, "rsn test: %s\n", e.what());
        return 1;
    }

    std::printf("rsn test: ok\n");
    return 0;
}
