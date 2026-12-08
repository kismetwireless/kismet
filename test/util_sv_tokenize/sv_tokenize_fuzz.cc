/* libFuzzer harness for base_sv_tokenize.
 *
 * The first two bytes pick the separator length (0-3) and the quote length (0-2); the
 * separator, the quote and the input string follow.  Checked on every input:
 *
 *  - every token is a view inside the input;
 *  - with no quote, an empty input gives no tokens, an empty separator gives the input as the
 *    only token, and otherwise no token holds the separator and the tokens joined with it give
 *    the input back byte for byte; it never throws;
 *  - with a quote, the only exception is std::runtime_error;
 *  - a quote that never appears in the input gives the same tokens as no quote.
 *
 * Built without KIS_UNIT_FUZZ it runs the seed inputs and then seeded random inputs instead,
 * for the normal, asan and ubsan flavors.
 */

#include "config.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <iterator>
#include <random>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "util.h"

namespace {

void fail(const char *what, std::string_view s) {
    fprintf(stderr, "sv_tokenize_fuzz: %s (%zu bytes)\n", what, s.size());
    abort();
}

void check_inside(std::string_view in, const std::vector<std::string_view>& toks) {
    for (const auto& t : toks) {
        if (t.data() < in.data() || t.data() + t.size() > in.data() + in.size())
            fail("token outside the input", in);
    }
}

void check_unquoted(std::string_view in, const std::string& split, const std::vector<std::string_view>& toks) {
    if (in.empty()) {
        if (!toks.empty())
            fail("tokens from an empty input", in);
        return;
    }

    if (split.empty()) {
        if (toks.size() != 1 || toks[0] != in)
            fail("empty separator did not give the input", in);
        return;
    }

    std::string joined;
    for (size_t i = 0; i < toks.size(); i++) {
        if (toks[i].find(split) != std::string_view::npos)
            fail("separator inside a token", in);
        if (i > 0)
            joined += split;
        joined += toks[i];
    }

    if (joined != in)
        fail("tokens do not rejoin to the input", in);
}

}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2)
        return 0;

    const size_t split_len = data[0] % 4;
    const size_t quote_len = data[1] % 3;
    data += 2;
    size -= 2;

    if (size < split_len + quote_len)
        return 0;

    const auto text = reinterpret_cast<const char *>(data);
    const std::string split(text, split_len);
    const std::string quote(text + split_len, quote_len);
    const std::string_view in(text + split_len + quote_len, size - split_len - quote_len);

    const auto plain = base_sv_tokenize(in, split, "");
    check_inside(in, plain);
    check_unquoted(in, split, plain);

    std::vector<std::string_view> quoted;
    bool threw = false;

    try {
        quoted = base_sv_tokenize(in, split, quote);
    } catch (const std::runtime_error&) {
        threw = true;
    }

    if (!threw)
        check_inside(in, quoted);

    if (!quote.empty() && in.find(quote) == std::string_view::npos && (threw || quoted != plain))
        fail("absent quote changed the tokens", in);

    return 0;
}

#ifndef KIS_UNIT_FUZZ
int main(int argc, char **argv) {
    const unsigned runs = argc > 1 ? static_cast<unsigned>(atoi(argv[1])) : 200000;

    // Seeds: a CSV line with a quoted field, quotes doubled at a field edge, two-byte separator
    // and quote, no separator, and a separator with no quote
    using namespace std::string_view_literals;
    static constexpr std::string_view seeds[] = {
        "\x01\x01,\"906.875,250,11,5,2b,1715770553,RXLOG,-31.00,5.75,FFFF0A"sv,
        "\x01\x01,\"\"ab\",c,\"d\","sv,
        "\x02\x02::\"\"a::\"\"b\"\"::c"sv,
        "\x00\x00" "abc"sv,
        "\x01\x00,name,AA=="sv,
    };

    for (const auto& s : seeds)
        LLVMFuzzerTestOneInput(reinterpret_cast<const uint8_t *>(s.data()), s.size());

    std::mt19937 rng(42);
    std::vector<uint8_t> buf;

    // Bytes weighted toward a few, so the separator and quote taken from the input recur in it
    static const uint8_t pool[] = {',', ',', ':', ':', '"', '"', '\'', ' ', 'a', 'b', 0x00, 0xff};

    for (unsigned i = 0; i < runs; i++) {
        buf.resize(2 + rng() % 64);
        for (size_t j = 0; j < buf.size(); j++)
            buf[j] = j < 2 || rng() % 8 == 0 ? static_cast<uint8_t>(rng()) : pool[rng() % std::size(pool)];
        LLVMFuzzerTestOneInput(buf.data(), buf.size());
    }

    printf("sv_tokenize_fuzz: %zu seeds, %u inputs\n", std::size(seeds), runs);
    return 0;
}
#endif
