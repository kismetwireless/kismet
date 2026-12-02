/* libFuzzer harness for the DHCP device name rules.  The input is split into three strings
 * (hostname, FQDN, DHCPv6 FQDN) and two times.  Checked on every input:
 *
 *  - a usable name is 1-64 bytes of valid UTF-8 that escaping leaves alone apart from quotes
 *    and backslashes, with nothing hidden, and not only spaces;
 *  - pick returns the whole hostname when it's usable, else the usable first label of an
 *    FQDN option, or nothing;
 *  - a blank name (empty or only spaces) is never usable and holds no other ASCII;
 *  - decide never lets two different names each replace the other, and a candidate never
 *    replaces itself;
 *  - is_mac_name is symmetric; packet_time is 0 or within the allowed range.
 *
 * Built without KIS_UNIT_FUZZ it runs seeded random inputs instead, for the normal, asan
 * and ubsan flavors.
 */

#include "config.h"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <string>
#include <string_view>
#include <vector>

#include "dhcp_name.h"
#include "kis_l3_parse.h"
#include "util.h"

namespace {

void fail(const char *what, std::string_view s) {
    fprintf(stderr, "name_fuzz: %s (%zu bytes)\n", what, s.size());
    abort();
}

void check_usable(std::string_view s) {
    if (!dhcp_name::usable(s))
        return;

    if (s.empty() || s.size() > dhcp_name::max_len)
        fail("usable length", s);

    if (!is_valid_utf8(s.data(), s.size()))
        fail("usable but not UTF-8", s);

    std::string plain;
    for (auto c : s)
        if (c != '"' && c != '\\')
            plain.push_back(c);
    if (munge_to_printable(plain) != plain)
        fail("usable but escaped", s);

    if (kis_l3::escape_hidden(std::string(s)) != std::string(s))
        fail("usable but hides text", s);

    if (s.find_first_not_of(' ') == std::string_view::npos)
        fail("usable but blank", s);
}

void check_pick(std::string_view h, std::string_view f, std::string_view v6, int64_t ts) {
    const auto c = dhcp_name::pick(h, f, v6, ts);

    if (c.src == dhcp_name::source::none) {
        if (!c.name.empty())
            fail("pick none with a name", c.name);
        return;
    }

    if (!dhcp_name::usable(c.name) || c.ts != ts)
        fail("pick returned an unusable name", c.name);

    if (c.src == dhcp_name::source::dhcp_hostname) {
        if (c.name.data() != h.data() || c.name.size() != h.size())
            fail("pick hostname isn't the whole option", c.name);
        return;
    }

    if (dhcp_name::usable(h))
        fail("pick skipped a usable hostname", h);

    const auto from = c.src == dhcp_name::source::dhcp_fqdn ? f : v6;
    if (c.name.find('.') != std::string_view::npos || c.name.data() != from.data() ||
            from.substr(0, c.name.size()) != c.name)
        fail("pick FQDN name isn't the first label of its option", c.name);
}

void check_blank(std::string_view s) {
    const bool b = dhcp_name::blank(s);

    if (b && dhcp_name::usable(s))
        fail("blank and usable", s);

    if (b && !is_valid_utf8(s.data(), s.size()))
        fail("blank but not UTF-8", s);

    // Empty or ASCII spaces only
    if (!b && s.find_first_not_of(' ') == std::string_view::npos)
        fail("spaces not blank", s);

    // A blank name shows nothing: no ASCII other than space
    if (b && std::any_of(s.begin(), s.end(), [](char c) {
                return static_cast<unsigned char>(c) < 0x80 && c != ' '; }))
        fail("blank with text", s);
}

void check_decide(const dhcp_name::candidate& a, const dhcp_name::candidate& b) {
    if (a.src == dhcp_name::source::none || b.src == dhcp_name::source::none)
        return;

    if (dhcp_name::decide(a, a.name, a.src, a.ts) != dhcp_name::update::none)
        fail("candidate replaces itself", a.name);

    const auto ab = dhcp_name::decide(a, b.name, b.src, b.ts);
    const auto ba = dhcp_name::decide(b, a.name, a.src, a.ts);

    if (ab != dhcp_name::update::none && ba != dhcp_name::update::none)
        fail("both replace each other", a.name);

    if (ab == dhcp_name::update::time && !dhcp_name::same_name(a.name, b.name))
        fail("time update for another name", a.name);
}

void run(const uint8_t *data, size_t size) {
    // Three 1-byte lengths and two 8-byte times, then the strings
    if (size < 19)
        return;

    int64_t t1, t2;
    memcpy(&t1, data + 3, 8);
    memcpy(&t2, data + 11, 8);

    std::string_view rest(reinterpret_cast<const char *>(data + 19), size - 19);
    std::string_view parts[3];
    for (size_t i = 0; i < 3; i++) {
        const auto n = std::min<size_t>(data[i], rest.size());
        parts[i] = rest.substr(0, n);
        rest.remove_prefix(n);
    }

    for (const auto& p : parts) {
        check_usable(p);
        check_usable(dhcp_name::first_label(p));
        check_blank(p);
    }

    const int64_t now = 1700000000;
    for (auto t : {t1, t2}) {
        const auto pt = dhcp_name::packet_time(t, now);
        if (pt != 0 && (pt < 0 || pt > now + dhcp_name::max_future_skew_s))
            fail("packet_time out of range", {});
    }

    check_pick(parts[0], parts[1], parts[2], t1);

    const auto a = dhcp_name::pick(parts[0], parts[1], parts[2], t1 % 4);
    const auto b = dhcp_name::pick(parts[2], parts[0], parts[1], t2 % 4);
    check_decide(a, b);

    if (dhcp_name::is_mac_name(parts[0], parts[1]) != dhcp_name::is_mac_name(parts[1], parts[0]))
        fail("is_mac_name not symmetric", parts[0]);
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

    // Bytes weighted toward the interesting ones: ASCII letters, dots, spaces, UTF-8 leads
    static const uint8_t pool[] = {'a', 'B', 'z', '0', '.', ' ', ':', '-', '"', '\\', 0x00, 0x1b,
        0x7f, 0x80, 0xa0, 0xad, 0xbf, 0xc2, 0xc3, 0xe2, 0xe3, 0xef, 0xf0, 0xf3, 0xf4, 0xff};

    for (unsigned i = 0; i < runs; i++) {
        buf.resize(19 + rng() % 200);
        for (size_t j = 0; j < buf.size(); j++)
            buf[j] = j < 19 || rng() % 4 == 0 ? static_cast<uint8_t>(rng()) : pool[rng() % sizeof(pool)];
        for (size_t j = 0; j < 3; j++)
            buf[j] %= 80;
        run(buf.data(), buf.size());
    }

    printf("name_fuzz: %u inputs\n", runs);
    return 0;
}
#endif
