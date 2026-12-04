/* Helper-side hardware ids (capture_hwid.c) against the server's grammar: any id a helper
 * builds from sysfs names, subsystems and paths passes datasource_hwid::hw_id_ok, fits the
 * buffer, and a USB device name round-trips unchanged.  The rtl-sdr ordinal matcher only
 * pairs an index with a device whose strings are equal, and never two indices with one device.
 *
 *   tools/unit.sh <tree> test/capture_hwid/hwid_fuzz.cc --src capture_hwid.c datasource_hwid.cc \
 *       --flavor fuzz
 *
 * Built without KIS_UNIT_FUZZ it runs seeded random inputs instead, for the normal, asan and
 * ubsan flavors.
 */

#include "config.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <string>
#include <vector>

#include "capture_hwid.h"
#include "datasource_hwid.h"

static void check_id(int r, const char *id) {
    if (r < 0) {
        if (id[0] != 0)
            abort();
        return;
    }

    if (strlen(id) >= CF_HWID_BUFSZ || !datasource_hwid::hw_id_ok(id))
        abort();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Five NUL-separated fields: name, subsystem, parent name, parent subsystem, devpath
    std::vector<std::string> f(5);
    size_t k = 0;
    for (size_t i = 0; i < size && k < f.size(); i++) {
        if (data[i] == 0)
            k++;
        else
            f[k].push_back(static_cast<char>(data[i]));
    }

    char id[CF_HWID_BUFSZ];

    int r = cf_hwid_classify(f[0].c_str(), f[1].c_str(), f[2].empty() ? nullptr : f[2].c_str(),
            f[3].empty() ? nullptr : f[3].c_str(), f[4].c_str(), id, sizeof(id));
    check_id(r, id);

    r = cf_hwid_usb_name(id, sizeof(id), f[0].c_str());
    check_id(r, id);
    if (r == 0 && f[0] != id + 4)
        abort();

    r = cf_hwid_pci_name(id, sizeof(id), f[0].c_str());
    check_id(r, id);

    r = cf_hwid_sys(id, sizeof(id), f[4].c_str());
    check_id(r, id);

    // Ordinal matching: each byte picks a string set (or an unread one) for an rtl index or a
    // USB device; a pick has equal strings and no two indices get the same device
    {
        static const char *serials[] = { "1", "2", "", "1" };
        std::vector<cf_hwid_usb_strings_t> rtl, usb;
        for (size_t i = 0; i < size && i < 24; i++) {
            cf_hwid_usb_strings_t s;
            memset(&s, 0, sizeof(s));
            s.valid = (data[i] & 0x08) == 0;
            snprintf(s.manuf, sizeof(s.manuf), "%s", (data[i] & 0x04) ? "Realtek" : "");
            snprintf(s.serial, sizeof(s.serial), "%s", serials[data[i] & 0x03]);
            ((data[i] & 0x10) ? rtl : usb).push_back(s);
        }

        std::vector<int> used(usb.size(), 0);
        for (size_t i = 0; i < rtl.size(); i++) {
            const int u = cf_hwid_match_ordinal(rtl.data(), rtl.size(), usb.data(), usb.size(), i);
            if (u < 0)
                continue;
            if (static_cast<size_t>(u) >= usb.size() || !rtl[i].valid || !usb[u].valid ||
                    strcmp(usb[u].manuf, rtl[i].manuf) != 0 || strcmp(usb[u].serial, rtl[i].serial) != 0 ||
                    used[u]++ != 0)
                abort();
        }
    }

    // Short buffers never overflow and give no id
    char small[9];
    r = cf_hwid_usb_name(small, sizeof(small), f[0].c_str());
    if (r == 0 && strlen(small) >= sizeof(small))
        abort();

    return 0;
}

#ifndef KIS_UNIT_FUZZ
int main(int argc, char **argv) {
    const unsigned runs = argc > 1 ? static_cast<unsigned>(atoi(argv[1])) : 200000;
    static const char *names[] = { "1-2.3", "1-2.3:1.0", "usb1", "0000:03:00.0", "10000:e1:00.0",
        "mmc1:0001:1", "", "255-255.255.255.255.255.255.255" };
    static const char *subs[] = { "usb", "pci", "sdio", "platform", "", "mac80211_hwsim" };
    static const char *paths[] = { "/devices/", "/devices/virtual/", "/devices/platform/x", "/sys/devices/", "" };
    static const char pool[] = "0123456789abcdefA:.-/ \x01\xff";
    std::mt19937 rng(42);
    unsigned accepted = 0;

    auto mutate = [&](std::string s) {
        const size_t n = rng() % 6;
        for (size_t i = 0; i < n; i++) {
            const char c = pool[rng() % (sizeof(pool) - 1)];
            if (!s.empty() && rng() % 2)
                s[rng() % s.size()] = c;
            else
                s.push_back(c);
        }
        return s;
    };

    for (unsigned r = 0; r < runs; r++) {
        std::string in = mutate(names[rng() % 8]);
        in.push_back(0);
        in += subs[rng() % 6];
        in.push_back(0);
        in += mutate(names[rng() % 8]);
        in.push_back(0);
        in += subs[rng() % 6];
        in.push_back(0);
        in += mutate(paths[rng() % 5]);

        LLVMFuzzerTestOneInput(reinterpret_cast<const uint8_t *>(in.data()), in.size());

        char id[CF_HWID_BUFSZ];
        accepted += cf_hwid_usb_name(id, sizeof(id), in.c_str()) == 0 ? 1 : 0;
    }

    printf("capture hwid_fuzz: %u seeded runs passed, %u usb names accepted\n", runs, accepted);
    return 0;
}
#endif
