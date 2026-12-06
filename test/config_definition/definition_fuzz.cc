/* libFuzzer harness for config_definition::from_line.  The input is the definition line.
 * Checked on every input:
 *
 *  - line() is the input byte for byte;
 *  - the header is everything before the first ':', and the options text everything after;
 *  - elements() is what string_to_opts gives for the options text, name, value and quoted;
 *  - first(), all() and last_wins_map() give what the util.h lookups and the datasource's
 *    lowercased map give, for every element name and other cases of it.
 *
 * Built without KIS_UNIT_FUZZ it runs seeded random inputs instead, for the normal, asan
 * and ubsan flavors.
 */

#include "config.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <random>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "config_definition.h"
#include "util.h"

namespace {

void fail(const char *what, std::string_view s) {
    fprintf(stderr, "definition_fuzz: %s (%zu bytes)\n", what, s.size());
    abort();
}

void run(const uint8_t *data, size_t size) {
    const std::string in(reinterpret_cast<const char *>(data), size);
    const auto d = config_definition::from_line(in);

    if (d.line() != in)
        fail("line() differs from the input", in);

    const auto cpos = in.find(':');
    std::vector<opt_pair> opts;

    if (cpos == std::string::npos) {
        if (d.header() != in || d.has_options() || !d.options_text().empty())
            fail("split without ':'", in);
    } else {
        if (d.header() != in.substr(0, cpos) || !d.has_options() || d.options_text() != in.substr(cpos + 1))
            fail("split at the first ':'", in);
        string_to_opts(in.substr(cpos + 1), ",", &opts);
    }

    const auto& e = d.elements();

    if (e.size() != opts.size())
        fail("element count", in);

    for (size_t i = 0; i < e.size(); i++) {
        if (e[i].opt != opts[i].opt || e[i].val != opts[i].val || e[i].quoted != opts[i].quoted)
            fail("element differs", in);
    }

    std::set<std::string> keys{"", "type", "uuid", "name"};
    for (const auto& o : opts) {
        keys.insert(o.opt);
        keys.insert(str_lower(o.opt));
        keys.insert(str_upper(o.opt));
    }

    for (const auto& k : keys) {
        if (d.first(k, "\x01") != fetch_opt(k, &opts, "\x01"))
            fail("first", k);
        if (d.all(k) != fetch_opt_vec(k, &opts))
            fail("all", k);
    }

    std::map<std::string, std::string> m;
    for (const auto& o : opts)
        m[str_lower(o.opt)] = o.val;

    if (d.last_wins_map() != m)
        fail("last_wins_map", in);
}

}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    run(data, size);
    return 0;
}

#ifndef KIS_UNIT_FUZZ
int main(int argc, char **argv) {
    const unsigned runs = argc > 1 ? static_cast<unsigned>(atoi(argv[1])) : 200000;
    std::mt19937 rng(42);
    std::vector<uint8_t> buf;

    // Bytes weighted toward the ones the split reacts to, and case and encoding edges
    static const uint8_t pool[] = {':', ':', ',', ',', '=', '=', '"', '"', 'a', 'A', 'b', 'T', 't',
        ' ', '\t', 0x00, 0x7f, 0x80, 0xc3, 0xa9, 0xff};

    for (unsigned i = 0; i < runs; i++) {
        buf.resize(rng() % 96);
        for (auto& b : buf)
            b = rng() % 8 == 0 ? static_cast<uint8_t>(rng()) : pool[rng() % sizeof(pool)];
        run(buf.data(), buf.size());
    }

    printf("definition_fuzz: %u inputs\n", runs);
    return 0;
}
#endif
