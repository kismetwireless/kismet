/* A truncated element must leave parsed() false in every parser overload, so the tracker never
 * takes fields from an element that was cut off.
 * make test/dot11_ie/parsed_test && test/dot11_ie/parsed_test
 */

#include <cstdio>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>

#include "dot11_parsers/dot11_ie_36_supported_channels.h"
#include "dot11_parsers/dot11_ie_48_rsn.h"
#include "dot11_parsers/dot11_ie_54_mobility.h"

namespace {

void require(bool value, const std::string& description) {
    if (!value)
        throw std::runtime_error(description);
}

// Mobility domain 0xa55a, FT over DS
const std::string mobility_element{"\x5a\xa5\x01", 3};

// Version 1, CCMP group, CCMP pairwise, PSK, MFP capable
const std::string rsn_element{
    "\x01\x00"
    "\x00\x0f\xac\x04"
    "\x01\x00" "\x00\x0f\xac\x04"
    "\x01\x00" "\x00\x0f\xac\x02"
    "\x80\x00", 20};

// Channels 1-11 and 36-39
const std::string channels_element{"\x01\x0b\x24\x04", 4};

template<typename Element>
bool parse_string(Element& element, const std::string& data) {
    try {
        element.parse(data);
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

template<typename Element>
bool parse_stream(Element& element, const std::string& data) {
    try {
        std::istringstream is(data);
        element.parse(std::make_shared<kaitai::kstream>(&is));
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

// Every cut of the element fails and leaves parsed() false; the whole element parses
template<typename Element, typename Parse>
void check_truncated(const char *name, const std::string& data, Parse parse) {
    for (size_t len = 0; len < data.length(); len++) {
        Element element;
        const auto label = std::string(name) + " cut at " + std::to_string(len);
        require(!parse(element, data.substr(0, len)), label + " parsed");
        require(!element.parsed(), label + " left parsed() true");
    }

    Element element;
    require(parse(element, data), std::string(name) + " failed");
    require(element.parsed(), std::string(name) + " left parsed() false");

    // A reused element that was parsed whole is no longer parsed() after a cut one
    for (size_t len = 0; len < data.length(); len++) {
        Element reused;
        const auto label = std::string(name) + " reused, cut at " + std::to_string(len);
        require(parse(reused, data), label + ": first parse failed");
        require(!parse(reused, data.substr(0, len)), label + " parsed");
        require(!reused.parsed(), label + " left parsed() true");
    }
}

}

int main() {
    auto string_parse = [](auto& e, const std::string& d) { return parse_string(e, d); };
    auto stream_parse = [](auto& e, const std::string& d) { return parse_stream(e, d); };
    int failed = 0;

    auto run = [&failed](auto check) {
        try {
            check();
        } catch (const std::exception& e) {
            std::fprintf(stderr, "parsed flag test: %s\n", e.what());
            failed = 1;
        }
    };

    run([&] { check_truncated<dot11_ie_54_mobility>("mobility string", mobility_element, string_parse); });
    run([&] { check_truncated<dot11_ie_54_mobility>("mobility stream", mobility_element, stream_parse); });

    run([&] {
        dot11_ie_54_mobility mobility;
        parse_string(mobility, mobility_element);
        require(mobility.mobility_domain() == 0xa55a && mobility.policy_fastbss_over_ds(), "mobility fields");
    });

    run([&] { check_truncated<dot11_ie_48_rsn>("rsn string", rsn_element, string_parse); });
    run([&] { check_truncated<dot11_ie_48_rsn>("rsn stream", rsn_element, stream_parse); });

    // Only odd lengths cut a channel pair; even cuts are shorter, valid lists
    run([&] {
        for (const size_t len : {size_t{1}, size_t{3}}) {
            dot11_ie_36_supported_channels channels;
            const auto label = "channels cut at " + std::to_string(len);
            require(!parse_stream(channels, channels_element.substr(0, len)), label + " parsed");
            require(!channels.parsed(), label + " left parsed() true");
        }

        dot11_ie_36_supported_channels full;
        require(parse_stream(full, channels_element) && full.parsed(), "channels failed");
        require(!parse_stream(full, channels_element.substr(0, 1)) && !full.parsed(),
                "channels reused, cut at 1 left parsed() true");
    });

    if (!failed)
        std::printf("parsed flag test: ok\n");

    return failed;
}
