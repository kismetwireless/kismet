/* make test/dot11_ie/vendor_test && test/dot11_ie/vendor_test */

#include <cstdio>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>

#include "dot11_parsers/dot11_ie_150_vendor.h"
#include "dot11_parsers/dot11_ie_221_vendor.h"

template<typename Vendor, typename Parse>
void check_subtype(Parse parse) {
    Vendor vendor;
    const std::string oui{"\x02\x00\x01", 3};
    const std::string payload{"\xb1\x00", 2};

    parse(vendor, oui + payload);
    if (vendor.vendor_oui_int() != 0x020001 || vendor.vendor_oui_type() != 0xb1 ||
            vendor.vendor_tag() != payload)
        throw std::runtime_error("vendor header or payload changed");

    parse(vendor, oui);
    if (vendor.vendor_oui_int() != 0x020001 || vendor.vendor_oui_type() != 0 ||
            !vendor.vendor_tag().empty())
        throw std::runtime_error("OUI-only IE retained the previous subtype");
}

int main() {
    auto bytes = [](auto& vendor, const std::string& data) { vendor.parse(data); };
    auto stream = [](auto& vendor, const std::string& data) {
        std::istringstream input{data};
        vendor.parse(std::make_shared<kaitai::kstream>(&input));
    };

    try {
        check_subtype<dot11_ie_150_vendor>(bytes);
        check_subtype<dot11_ie_150_vendor>(stream);
        check_subtype<dot11_ie_221_vendor>(bytes);
        check_subtype<dot11_ie_221_vendor>(stream);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "vendor IE test: %s\n", e.what());
        return 1;
    }
}
