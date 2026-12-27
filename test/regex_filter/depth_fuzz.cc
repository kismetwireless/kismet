/* Fuzz harness for the group nesting bound in regex_filter.cc: for any pattern, PCRE2 with
 * its nest limit set to paren_depth_bound() never reports the groups as nested too deep, so
 * the bound is never below the real depth.  Patterns the bound accepts compile and match
 * under the limits without a crash.
 *
 * Built without KIS_UNIT_FUZZ it runs seeded random patterns made of regex syntax instead,
 * for the normal, asan and ubsan flavors.  Needs PCRE2.
 */

#include "config.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <random>
#include <string>
#include <string_view>

#include "regex_filter.h"

using namespace kis_regex;

#ifdef HAVE_LIBPCRE2
static void fail(const std::string& p, uint32_t bound) {
    fprintf(stderr, "depth_fuzz: PCRE2 nests a %zu-byte pattern deeper than the bound %u:\n", p.size(), bound);
    for (unsigned char c : p)
        fprintf(stderr, (c >= 0x20 && c < 0x7f) ? "%c" : "\\x%02x", c);
    fprintf(stderr, "\n");
    abort();
}
#endif

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size > max_pattern_len)
        return 0;

    const std::string p(reinterpret_cast<const char *>(data), size);
    [[maybe_unused]] const auto bound = paren_depth_bound(p);

#ifdef HAVE_LIBPCRE2
    /* PCRE2 checks its nest limit while parsing, before compiling recurses */
    if (bound < 1000) {
        auto cctx = pcre2_compile_context_create(nullptr);
        pcre2_set_parens_nest_limit(cctx, bound);
        int en;
        PCRE2_SIZE eo;
        auto re = pcre2_compile((PCRE2_SPTR8) p.data(), p.size(), 0, &en, &eo, cctx);
        pcre2_compile_context_free(cctx);
        if (re != nullptr)
            pcre2_code_free(re);
        else if (en == PCRE2_ERROR_PARENTHESES_NEST_TOO_DEEP)
            fail(p, bound);
    }
#endif

    try {
        bounded_regex re{p};
        match_scratch scratch;
        re.match(std::string_view(p).substr(0, 64), scratch);
    } catch (const regex_error&) {
    }

    return 0;
}

#ifndef KIS_UNIT_FUZZ
int main(int argc, char **argv) {
    const unsigned runs = argc > 1 ? static_cast<unsigned>(atoi(argv[1])) : 200000;
    std::mt19937 rng(578);
    static const char *tokens[] = {
        "(", "(", "(", ")", ")", ")", "[", "]", "\\", "\\Q", "\\E", "\\c", "(?#", "(*MARK:", "(*:",
        "(*atomic:", "(?C\"", "(?C1)", "\"", "(?x)", "(?xx)", "#", "\n", " ", "^", "[:alpha:]", "[:",
        ":]", "\\x{", "}", "\\k<", ">", "'", "(?:", "(?<n>", "(?|", "(?(1)", "(?=", "a", "b", "|", "*",
        "+", "?", "{2}", "\\d", "(?[", "])", "(*UTF)",
    };
    constexpr size_t ntokens = sizeof(tokens) / sizeof(tokens[0]);

    for (unsigned r = 0; r < runs; r++) {
        std::string s;
        const size_t n = rng() % 80;
        for (size_t i = 0; i < n; i++)
            s += tokens[rng() % ntokens];
        LLVMFuzzerTestOneInput(reinterpret_cast<const uint8_t *>(s.data()), s.size());
    }

    printf("depth_fuzz: %u seeded runs passed\n", runs);
    return 0;
}
#endif
