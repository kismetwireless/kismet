/* PMKID KDEs (vendor 00:0f:ac type 4) count only with exactly 16 bytes of PMKID, through both
 * parser overloads.
 * make test/dot11_ie/pmkid_test && test/dot11_ie/pmkid_test
 */

#include <cstdio>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>

#include "dot11_parsers/dot11_ie_221_rsn_pmkid.h"
#include "dot11_parsers/dot11_ie_221_vendor.h"

namespace {

void require(bool value, const char *description) {
    if (!value)
        throw std::runtime_error(description);
}

// The KDE body as the dissector sees it: OUI, type, PMKID
std::string kde(size_t pmkid_len) {
    return std::string("\x00\x0f\xac\x04", 4) + std::string(pmkid_len, '\x5a');
}

// pmkid_valid() of the parsed KDE, or -1 when parsing throws
int parse_string(const std::string& tag_data) {
    try {
        dot11_ie_221_vendor vendor;
        vendor.parse(tag_data);
        dot11_ie_221_rsn_pmkid pmkid;
        pmkid.parse(vendor.vendor_tag());
        if (pmkid.vendor_type() != 4)
            return -2;
        return pmkid.pmkid_valid();
    } catch (const std::exception&) {
        return -1;
    }
}

int parse_stream(const std::string& tag_data) {
    try {
        dot11_ie_221_vendor vendor;
        vendor.parse(tag_data);
        std::istringstream is(vendor.vendor_tag());
        dot11_ie_221_rsn_pmkid pmkid;
        pmkid.parse(std::make_shared<kaitai::kstream>(&is));
        return pmkid.pmkid_valid();
    } catch (const std::exception&) {
        return -1;
    }
}

}

int main() {
    try {
        require(dot11_ie_221_rsn_pmkid::pmkid_len() == 16, "pmkid length");

        for (const int n : {0, 1, 15, 16, 17, 32, 251}) {
            const auto len = static_cast<size_t>(n);
            const int want = len == dot11_ie_221_rsn_pmkid::pmkid_len() ? 1 : 0;
            require(parse_string(kde(len)) == want, "string parse");
            require(parse_stream(kde(len)) == want, "stream parse");
        }

        // OUI with no type byte: nothing to parse
        require(parse_string(std::string("\x00\x0f\xac", 3)) == -1, "string parse without type");
        require(parse_stream(std::string("\x00\x0f\xac", 3)) == -1, "stream parse without type");

        // A reused record takes the new length
        dot11_ie_221_rsn_pmkid pmkid;
        pmkid.parse(kde(16).substr(3));
        require(pmkid.pmkid_valid(), "valid first");
        pmkid.parse(kde(15).substr(3));
        require(!pmkid.pmkid_valid(), "short second");
    } catch (const std::exception& e) {
        std::fprintf(stderr, "pmkid test: %s\n", e.what());
        return 1;
    }

    std::printf("pmkid test: ok\n");
    return 0;
}
