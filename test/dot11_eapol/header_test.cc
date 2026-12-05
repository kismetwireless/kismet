/* The 802.1X header peek must report the declared body length of a frame cut short of its body,
 * and nothing for a frame shorter than the header.
 * make test/dot11_eapol/header_test && test/dot11_eapol/header_test
 */

#include <cstdio>
#include <stdexcept>
#include <string>

#include "dot11_parsers/dot11_wpa_eap.h"

namespace {

void require(bool value, const std::string& description) {
    if (!value)
        throw std::runtime_error(description);
}

}

int main() {
    try {
        // Version 2, key, declares 0xfffe bytes and carries 3
        const std::string truncated{"\x02\x03\xff\xfe\x02\x00\x8a", 7};

        for (size_t len = 0; len < 4; len++)
            require(!dot11_wpa_eap::peek_header(truncated.substr(0, len)), "header cut at " + std::to_string(len));

        const auto h = dot11_wpa_eap::peek_header(truncated);
        require(h && h->version == 2 && h->type == dot11_wpa_eap::dot1x_type_eap_key && h->len == 0xfffe,
                "declared header fields");

        const auto exact = dot11_wpa_eap::peek_header(truncated.substr(0, 4));
        require(exact && exact->len == 0xfffe, "header with no body");

        // The bounded parser still refuses the same frame
        dot11_wpa_eap eap;
        bool threw = false;
        try {
            eap.parse(truncated);
        } catch (const std::exception&) {
            threw = true;
        }
        require(threw, "parser accepted a body shorter than declared");
    } catch (const std::exception& e) {
        std::fprintf(stderr, "dot1x header test: %s\n", e.what());
        return 1;
    }

    std::printf("dot1x header test: ok\n");
}
