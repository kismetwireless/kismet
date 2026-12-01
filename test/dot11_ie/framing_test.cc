/* Compare the packet-buffer path with the stream parser at every IE boundary.
 * make test/dot11_ie/framing_test && test/dot11_ie/framing_test
 */

#include <algorithm>
#include <cstdio>
#include <ios>
#include <stdexcept>
#include <string>

#include "dot11_parsers/dot11_ie.h"

namespace {

void require(bool value, const char *description) {
    if (!value)
        throw std::runtime_error(description);
}

template<typename Parse>
bool completed(Parse parse) {
    try {
        parse();
        return true;
    } catch (const std::ios_base::failure&) {
        return false;
    }
}

void compare(const dot11_ie& expected, const dot11_ie& actual, size_t bytes) {
    require(expected.tags().size() == actual.tags().size(), "ordered tag count");
    require(expected.size() == actual.size(), "indexed tag count");
    auto a = actual.tags().begin();
    for (const auto& e : expected.tags()) {
        require(e.tag_num() == a->tag_num(), "tag id");
        require(e.tag_data() == a->tag_data(), "owned payload");
        // For a trailing ID alone the stream parser has not filled in the length.
        if (bytes >= 2) {
            require(e.tag_len() == a->tag_len(), "tag length");
            bytes -= std::min<size_t>(bytes, 2 + e.tag_len());
        }
        auto em = expected.tags_map().find(e.tag_num());
        auto am = actual.tags_map().find(a->tag_num());
        require((em == expected.tags_map().end()) == (am == actual.tags_map().end()), "indexed id");
        if (em != expected.tags_map().end())
            require((em->second == &e) == (am->second == &*a), "last occurrence indexed");
        ++a;
    }
}

void check_prefix(const std::string& seed, std::string input) {
    dot11_ie reference, direct, string_input;
    kaitai::kstream seed_stream(seed);
    reference.parse(seed_stream);
    direct.parse_bytes(seed);
    string_input.parse(seed);
    const auto* first = &direct.tags().front();

    kaitai::kstream reference_stream(input);
    bool expected = completed([&] { reference.parse(reference_stream); });
    require(completed([&] { direct.parse_bytes(input); }) == expected, "view completion");
    require(completed([&] { string_input.parse(input); }) == expected, "string completion");
    std::fill(input.begin(), input.end(), '\0');
    require(&direct.tags().front() == first, "stable tag address on append");
    compare(reference, direct, seed.size() + input.size());
    compare(reference, string_input, seed.size() + input.size());

    direct.reset();
    require(direct.tags().empty() && direct.tags_map().empty(), "reset");
}

}

int main() {
    // A hidden SSID, two vendor elements sharing an ID, and an HT capabilities element.
    const std::string seed("\x00\x00\xdd\x04\x02\x00\x00\x01", 8);
    const std::string vendor("\xdd\x05\x02\x00\x00\x02\x00", 7);
    const auto tags = vendor + std::string("\x2d\x1a", 2) + std::string(26, '\0');
    try {
        for (size_t n = 0; n <= tags.size(); ++n)
            check_prefix(seed, tags.substr(0, n));
    } catch (const std::exception& e) {
        std::fprintf(stderr, "IE framing test: %s\n", e.what());
        return 1;
    }
}
