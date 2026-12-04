/* Hardware ids from capture tools through datasource_hwid::hw_id_ok and hw_key: an accepted id
 * is at most 64 bytes of [0-9a-z:.-] behind a known scheme, and only an accepted id gets a key.
 *
 *   tools/unit.sh <tree> test/datasource_hwid/hwid_fuzz.cc datasource_hwid.cc --flavor fuzz
 *
 * Built without KIS_UNIT_FUZZ it runs seeded random ids instead, for the normal, asan and ubsan
 * flavors.
 */

#include "config.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <random>
#include <string>
#include <string_view>

#include "datasource_hwid.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    const std::string id(reinterpret_cast<const char *>(data), size);
    const bool ok = datasource_hwid::hw_id_ok(id);
    const auto key = datasource_hwid::hw_key("wifi", id);

    if (ok != !key.empty())
        abort();

    if (!ok)
        return 0;

    if (id.size() > datasource_hwid::hw_id_max_len || key.size() != 16)
        abort();

    const std::string_view scheme(id.data(), 4);
    if (scheme != "usb:" && scheme != "pci:" && scheme != "sys:")
        abort();

    for (char c : id.substr(4))
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || c == ':' || c == '.' || c == '-'))
            abort();

    return 0;
}

#ifndef KIS_UNIT_FUZZ
int main(int argc, char **argv) {
    const unsigned runs = argc > 1 ? static_cast<unsigned>(atoi(argv[1])) : 200000;
    static const char *prefixes[] = { "usb:", "pci:", "sys:", "usb:1-", "pci:0000:", "" };
    static const char pool[] = "0123456789abcdefABz:.-/ \x01\xff";
    std::mt19937 rng(42);
    unsigned accepted = 0;

    for (unsigned r = 0; r < runs; r++) {
        std::string id = prefixes[rng() % (sizeof(prefixes) / sizeof(prefixes[0]))];
        const size_t n = rng() % 70;
        for (size_t i = 0; i < n; i++)
            id.push_back(pool[rng() % (sizeof(pool) - 1)]);

        LLVMFuzzerTestOneInput(reinterpret_cast<const uint8_t *>(id.data()), id.size());
        accepted += datasource_hwid::hw_id_ok(id) ? 1 : 0;
    }

    printf("hwid_fuzz: %u seeded runs passed, %u accepted\n", runs, accepted);
    return 0;
}
#endif
