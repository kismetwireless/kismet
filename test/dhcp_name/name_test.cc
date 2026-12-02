/* Tests for the DHCP device name rules: which names are usable, which option of a message
 * names the device, packet times, when a new name replaces the current one, and the name a
 * device is listed under.
 *
 *   make test/dhcp_name/name_test && test/dhcp_name/name_test
 */

#include "config.h"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <random>
#include <string>
#include <vector>

#include "dhcp_name.h"

using dhcp_name::source;
using dhcp_name::update;

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

static bool usable(const std::string& s) {
    return dhcp_name::usable(s);
}

static void test_usable() {
    CHECK(usable("laptop"));
    CHECK(usable("a"));
    CHECK(usable("Living Room TV"));
    CHECK(usable("host_1-2"));
    CHECK(usable("caf\xc3\xa9"));
    CHECK(usable("\xe5\x8f\xb0\xe5\xbc\x8f"));         // CJK
    CHECK(usable("\xf0\x9f\x98\x80 phone"));            // emoji
    CHECK(usable("quote\"back\\slash<&]]>'"));          // printable; escaped by every output
    CHECK(usable("=cmd|' /C calc'!A0"));                // formula text; CSV output escapes it
    CHECK(usable(" lead and trail "));

    CHECK(usable(std::string(64, 'a')));
    CHECK(!usable(std::string(65, 'a')));
    // 64 bytes of 2-byte characters, and one byte over
    std::string e2;
    for (int i = 0; i < 32; i++)
        e2 += "\xc3\xa9";
    CHECK(usable(e2));
    CHECK(!usable(e2 + "a"));

    CHECK(!usable(""));
    CHECK(!usable(" "));
    CHECK(!usable("   "));
    CHECK(!usable("\xc2\xa0"));                        // no-break space only
    CHECK(!usable("\xe3\x80\x80 \xe2\x80\x83"));       // ideographic and em spaces only

    // Controls, DEL, C1
    CHECK(!usable(std::string("nul\0x", 5)));
    CHECK(!usable("tab\there"));
    CHECK(!usable("new\nline"));
    CHECK(!usable("esc\x1b[31m"));
    CHECK(!usable("del\x7f"));
    CHECK(!usable("c1\xc2\x85"));
    CHECK(!usable("c1\xc2\x9b"));

    // Invalid UTF-8: stray continuation, truncated, overlong, surrogate, past U+10FFFF, F5+
    CHECK(!usable("a\x80"));
    CHECK(!usable("a\xc3"));
    CHECK(!usable("\xe2\x82"));
    CHECK(!usable("\xc0\x80"));
    CHECK(!usable("\xc1\xbf"));
    CHECK(!usable("\xe0\x80\xaf"));
    CHECK(!usable("\xed\xa0\x80"));
    CHECK(!usable("\xf4\x90\x80\x80"));
    CHECK(!usable("\xf5\x80\x80\x80"));
    CHECK(!usable("\xff"));

    // Bidi and format characters that hide or reorder text
    CHECK(!usable("abc\xe2\x80\xaex"));                // RLO
    CHECK(!usable("abc\xe2\x81\xa6x"));                // LRI
    CHECK(!usable("a\xe2\x80\x8b" "b"));               // zero width space
    CHECK(!usable("a\xe2\x80\x8d" "b"));               // zero width joiner
    CHECK(!usable("\xef\xbb\xbfname"));                // BOM
    CHECK(!usable("a\xc2\xad" "b"));                   // soft hyphen
    CHECK(!usable("a\xe2\x80\xa8" "b"));               // line separator
    CHECK(!usable("\xd8\x80" "1"));                    // Arabic number sign
    CHECK(!usable("\xf3\xa0\x80\x81"));                // language tag

    // Fillers, selectors, private use, replacement, noncharacters
    CHECK(!usable("\xe3\x85\xa4"));                    // Hangul filler alone
    CHECK(!usable("a\xe3\x85\xa4"));
    CHECK(!usable("a\xef\xb8\x8f"));                   // variation selector 16
    CHECK(!usable("a\xcd\x8f"));                       // combining grapheme joiner
    CHECK(!usable("a\xe1\xa0\x8e"));                   // Mongolian vowel separator
    CHECK(!usable("a\xee\x80\x80"));                   // U+E000
    CHECK(!usable("a\xf3\xb0\x80\x80"));               // U+F0000
    CHECK(!usable("a\xef\xbf\xbd"));                   // U+FFFD
    CHECK(!usable("a\xef\xbf\xbc"));                   // U+FFFC
    CHECK(!usable("a\xef\xb7\x90"));                   // U+FDD0
    CHECK(!usable("a\xef\xbf\xbe"));                   // U+FFFE
    CHECK(!usable("a\xf0\x9f\xbf\xbf"));               // U+1FFFF
}

static void test_blank() {
    CHECK(dhcp_name::blank(""));
    CHECK(dhcp_name::blank(" "));
    CHECK(dhcp_name::blank("    "));
    CHECK(dhcp_name::blank("\xc2\xa0"));                   // no-break space
    CHECK(dhcp_name::blank("\xe3\x80\x80 \xe2\x80\x83"));   // ideographic and em spaces

    CHECK(!dhcp_name::blank("a"));
    CHECK(!dhcp_name::blank(" a "));
    CHECK(!dhcp_name::blank("hidden-hs"));
    CHECK(!dhcp_name::blank("caf\xc3\xa9"));
    // Not printable UTF-8: something, if not a usable name
    CHECK(!dhcp_name::blank(std::string("\0", 1)));
    CHECK(!dhcp_name::blank("\t"));
    CHECK(!dhcp_name::blank(" \xff"));
    CHECK(!dhcp_name::blank("\\x00\\x00"));                // a munged NUL SSID

    // Never both
    for (const char *s : {"", " ", "a", " a", "\xc2\xa0", "\xc2\xa0x"})
        CHECK(!(dhcp_name::blank(s) && dhcp_name::usable(s)));
}

static void test_first_label() {
    CHECK(dhcp_name::first_label("laptop") == "laptop");
    CHECK(dhcp_name::first_label("laptop.example.net") == "laptop");
    CHECK(dhcp_name::first_label("laptop.") == "laptop");
    CHECK(dhcp_name::first_label(".example.net") == "");
    CHECK(dhcp_name::first_label("") == "");
    CHECK(dhcp_name::first_label("a..b") == "a");
}

static void test_pick() {
    auto c = dhcp_name::pick("laptop", "other.example.net", "v6.example.net", 100);
    CHECK(c.src == source::dhcp_hostname && c.name == "laptop" && c.ts == 100);

    // The hostname is used whole, dots and all; FQDNs give their first label
    c = dhcp_name::pick("laptop.corp", "", "", 100);
    CHECK(c.src == source::dhcp_hostname && c.name == "laptop.corp");
    c = dhcp_name::pick("Mr. Smith's PC", "smith.example.com", "", 100);
    CHECK(c.src == source::dhcp_hostname && c.name == "Mr. Smith's PC");
    c = dhcp_name::pick(".hidden", "", "", 100);
    CHECK(c.src == source::dhcp_hostname && c.name == ".hidden");
    c = dhcp_name::pick("", "laptop.example.com", "", 100);
    CHECK(c.src == source::dhcp_fqdn && c.name == "laptop");

    c = dhcp_name::pick("", "desk.example.net", "v6.example.net", 100);
    CHECK(c.src == source::dhcp_fqdn && c.name == "desk");

    c = dhcp_name::pick("", "", "v6.example.net", 100);
    CHECK(c.src == source::dhcpv6_fqdn && c.name == "v6");

    // An unusable option falls through to the next
    c = dhcp_name::pick("bad\x01", "desk.example.net", "", 100);
    CHECK(c.src == source::dhcp_fqdn && c.name == "desk");
    c = dhcp_name::pick(std::string(65, 'a'), ".example.net", "v6", 100);
    CHECK(c.src == source::dhcpv6_fqdn && c.name == "v6");

    c = dhcp_name::pick("", "", "", 100);
    CHECK(c.src == source::none && c.name.empty());
    c = dhcp_name::pick("\xe2\x80\xae", " ", ".", 100);
    CHECK(c.src == source::none);
}

static void test_packet_time() {
    const int64_t now = 1700000000;
    CHECK(dhcp_name::packet_time(now, now) == now);
    CHECK(dhcp_name::packet_time(now + 60, now) == now + 60);
    CHECK(dhcp_name::packet_time(now + 61, now) == 0);
    CHECK(dhcp_name::packet_time(1, now) == 1);
    CHECK(dhcp_name::packet_time(0, now) == 0);
    CHECK(dhcp_name::packet_time(INT64_MAX, now) == 0);
    CHECK(dhcp_name::packet_time(INT64_MIN, now) == 0);
    // 2^31 seconds (2038) arrives sign-extended; it's past now + 60 here, and fine later
    CHECK(dhcp_name::packet_time(-(INT64_C(1) << 31), now) == 0);
    CHECK(dhcp_name::packet_time(-(INT64_C(1) << 31), INT64_C(1) << 32) == INT64_C(1) << 31);
    CHECK(dhcp_name::packet_time(-(INT64_C(1) << 31) - 1, INT64_C(1) << 32) == 0);
}

static void test_same_name() {
    CHECK(dhcp_name::same_name("Laptop", "lAPTOP"));
    CHECK(!dhcp_name::same_name("laptop", "laptop2"));
    CHECK(!dhcp_name::same_name("caf\xc3\xa9", "CAF\xc3\x89"));     // ASCII case only
    CHECK(dhcp_name::same_name("", ""));
}

static void test_decide() {
    using dhcp_name::candidate;

    // No current DHCP name
    CHECK(dhcp_name::decide(candidate{"a", source::dhcpv6_fqdn, 1}, "", source::none, 0) == update::name);
    // Nothing usable
    CHECK(dhcp_name::decide(candidate{}, "", source::none, 0) == update::none);
    CHECK(dhcp_name::decide(candidate{"", source::dhcp_hostname, 5}, "a", source::dhcp_hostname, 1) ==
            update::none);

    // Newer and older packets
    CHECK(dhcp_name::decide(candidate{"b", source::dhcpv6_fqdn, 11}, "a", source::dhcp_hostname, 10) ==
            update::name);
    CHECK(dhcp_name::decide(candidate{"b", source::dhcp_hostname, 9}, "a", source::dhcpv6_fqdn, 10) ==
            update::none);

    // Same second: rank, then the smaller name
    CHECK(dhcp_name::decide(candidate{"b", source::dhcp_hostname, 10}, "a", source::dhcp_fqdn, 10) ==
            update::name);
    CHECK(dhcp_name::decide(candidate{"a", source::dhcp_fqdn, 10}, "b", source::dhcp_hostname, 10) ==
            update::none);
    CHECK(dhcp_name::decide(candidate{"a", source::dhcp_hostname, 10}, "b", source::dhcp_hostname, 10) ==
            update::name);
    CHECK(dhcp_name::decide(candidate{"b", source::dhcp_hostname, 10}, "a", source::dhcp_hostname, 10) ==
            update::none);

    // The same name, any ASCII case: only the time moves, and only forward
    CHECK(dhcp_name::decide(candidate{"LAPTOP", source::dhcp_hostname, 11}, "laptop", source::dhcp_hostname, 10) ==
            update::time);
    CHECK(dhcp_name::decide(candidate{"laptop", source::dhcpv6_fqdn, 11}, "laptop", source::dhcp_hostname, 10) ==
            update::time);
    CHECK(dhcp_name::decide(candidate{"laptop", source::dhcp_hostname, 10}, "Laptop", source::dhcp_fqdn, 10) ==
            update::time);
    CHECK(dhcp_name::decide(candidate{"laptop", source::dhcp_fqdn, 10}, "Laptop", source::dhcp_hostname, 10) ==
            update::none);
    CHECK(dhcp_name::decide(candidate{"laptop", source::dhcp_hostname, 10}, "laptop", source::dhcp_hostname, 10) ==
            update::none);
    CHECK(dhcp_name::decide(candidate{"laptop", source::dhcp_hostname, 9}, "laptop", source::dhcp_hostname, 10) ==
            update::none);

    // Same second and source: the smaller name ignoring case
    CHECK(dhcp_name::decide(candidate{"B", source::dhcp_hostname, 10}, "a", source::dhcp_hostname, 10) ==
            update::none);
    CHECK(dhcp_name::decide(candidate{"a", source::dhcp_hostname, 10}, "B", source::dhcp_hostname, 10) ==
            update::name);
    CHECK(dhcp_name::compare_names("abc", "ABD") < 0);
    CHECK(dhcp_name::compare_names("ab", "AB") == 0);
    CHECK(dhcp_name::compare_names("ab", "abc") < 0);
    CHECK(dhcp_name::compare_names("\xc3\xa9", "z") > 0);
}

struct state {
    std::string name;
    source src = source::none;
    int64_t ts = 0;

    void apply(const dhcp_name::candidate& c) {
        switch (dhcp_name::decide(c, name, src, ts)) {
            case update::name:
                name = std::string(c.name);
                src = c.src;
                ts = c.ts;
                break;
            case update::time:
                src = c.src;
                ts = c.ts;
                break;
            default:
                break;
        }
    }
};

// Every order of the messages ends with the same name (ignoring case), source and time
static bool all_orders_agree(const std::vector<dhcp_name::candidate>& msgs, state& want) {
    std::vector<size_t> order(msgs.size());
    for (size_t i = 0; i < order.size(); i++)
        order[i] = i;

    bool first = true;
    bool agree = true;

    do {
        state s;
        for (auto i : order)
            s.apply(msgs[i]);

        if (first) {
            want = s;
            first = false;
        }

        if (!dhcp_name::same_name(s.name, want.name) || s.src != want.src || s.ts != want.ts)
            agree = false;
    } while (std::next_permutation(order.begin(), order.end()));

    return agree;
}

static void test_order_independent() {
    state want;

    CHECK(all_orders_agree({
        {"alpha", source::dhcp_hostname, 1},
        {"beta", source::dhcp_hostname, 3},
        {"alpha", source::dhcp_hostname, 5},
        {"gamma", source::dhcp_fqdn, 5},
        {"delta", source::dhcpv6_fqdn, 5},
        {"epsilon", source::dhcp_hostname, 2},
    }, want));
    CHECK(want.name == "alpha" && want.src == source::dhcp_hostname && want.ts == 5);

    // One name from several sources and times, beside another name in the same second
    CHECK(all_orders_agree({
        {"x", source::dhcpv6_fqdn, 5},
        {"y", source::dhcp_fqdn, 5},
        {"X", source::dhcp_hostname, 1},
        {"x", source::dhcp_hostname, 5},
    }, want));
    CHECK(want.name == "x" && want.src == source::dhcp_hostname && want.ts == 5);

    // Random sets of up to 6 messages over a few names, case variants, sources and seconds
    static const char *names[] = {"a", "A", "b", "B", "c"};
    static const source srcs[] = {source::dhcpv6_fqdn, source::dhcp_fqdn, source::dhcp_hostname};
    std::mt19937 rng(1);

    for (int round = 0; round < 300; round++) {
        std::vector<dhcp_name::candidate> msgs;
        const auto n = 2 + rng() % 5;
        for (size_t i = 0; i < n; i++)
            msgs.push_back({names[rng() % 5], srcs[rng() % 3], static_cast<int64_t>(1 + rng() % 3)});

        CHECK(all_orders_agree(msgs, want));
    }
}

// The device's own DHCP message against a name it inherited: newer wins, the own one on a tie
static void test_decide_own_vs_linked() {
    using dhcp_name::candidate;

    CHECK(dhcp_name::decide(candidate{"own", source::dhcp_hostname, 10}, "wired", source::linked_dhcp, 10) ==
            update::name);
    CHECK(dhcp_name::decide(candidate{"own", source::dhcpv6_fqdn, 10}, "wired", source::linked_dhcp, 10) ==
            update::name);
    CHECK(dhcp_name::decide(candidate{"own", source::dhcp_hostname, 11}, "wired", source::linked_dhcp, 10) ==
            update::name);
    CHECK(dhcp_name::decide(candidate{"own", source::dhcp_hostname, 9}, "wired", source::linked_dhcp, 10) ==
            update::none);
    // The same name from the device itself takes over as its own
    CHECK(dhcp_name::decide(candidate{"WIRED", source::dhcp_hostname, 10}, "wired", source::linked_dhcp, 10) ==
            update::time);

    CHECK(!dhcp_name::own_source(source::none));
    CHECK(!dhcp_name::own_source(source::linked_dhcp));
    CHECK(dhcp_name::own_source(source::dhcpv6_fqdn));
    CHECK(dhcp_name::own_source(source::dhcp_fqdn));
    CHECK(dhcp_name::own_source(source::dhcp_hostname));
}

static void test_decide_inherit() {
    using dhcp_name::inherit;
    using dhcp_name::name_state;
    const auto d = dhcp_name::decide_inherit;

    const name_state wired{false, source::dhcp_hostname, "wired", 100};
    const name_state wired_v6{false, source::dhcpv6_fqdn, "wired", 100};
    const name_state wired_none{};
    const name_state wired_real{true, source::none, "", 0};
    // Ethernet records never inherit, but a linked name there is still not one to pass on
    const name_state wired_linked{false, source::linked_dhcp, "relay", 100};

    const name_state none{};
    const name_state real{true, source::none, "", 0};
    const name_state linked_same{false, source::linked_dhcp, "wired", 100};
    const name_state linked_old{false, source::linked_dhcp, "older", 50};
    const name_state linked_time{false, source::linked_dhcp, "wired", 50};
    const name_state linked_case{false, source::linked_dhcp, "WIRED", 100};
    const name_state own_old{false, source::dhcp_hostname, "own", 50};
    const name_state own_new{false, source::dhcp_hostname, "own", 150};
    const name_state own_tie{false, source::dhcp_hostname, "own", 100};
    const name_state own_same{false, source::dhcp_hostname, "Wired", 50};

    // No name: set only over a qualifying link from a present record with a DHCP name
    CHECK(d(none, true, wired, true) == inherit::set);
    CHECK(d(none, true, wired_v6, true) == inherit::set);
    CHECK(d(none, true, wired, false) == inherit::none);
    CHECK(d(none, false, wired, true) == inherit::none);
    CHECK(d(none, true, wired_none, true) == inherit::none);
    CHECK(d(none, true, wired_real, true) == inherit::none);
    CHECK(d(none, true, wired_linked, true) == inherit::none);
    CHECK(d(none, true, name_state{false, source::dhcp_hostname, "", 100}, true) == inherit::none);

    // A real name is never touched
    CHECK(d(real, true, wired, true) == inherit::none);
    CHECK(d(real, true, wired, false) == inherit::none);
    CHECK(d(real, false, wired, true) == inherit::none);

    // Inherited: follows the Ethernet name and time, clears when the link or that name goes,
    // stays when the Ethernet record is gone
    CHECK(d(linked_same, true, wired, true) == inherit::none);
    CHECK(d(linked_old, true, wired, true) == inherit::set);
    CHECK(d(linked_time, true, wired, true) == inherit::set);
    CHECK(d(linked_case, true, wired, true) == inherit::set);
    CHECK(d(linked_same, true, wired, false) == inherit::clear);
    CHECK(d(linked_same, true, wired_none, true) == inherit::clear);
    CHECK(d(linked_same, true, wired_real, true) == inherit::clear);
    CHECK(d(linked_same, true, wired_linked, true) == inherit::clear);
    CHECK(d(linked_same, false, wired, true) == inherit::none);
    CHECK(d(linked_same, false, wired_none, false) == inherit::none);

    // Own name: the newer one wins, the own one on a tie or the same name; never cleared
    CHECK(d(own_old, true, wired, true) == inherit::set);
    CHECK(d(own_new, true, wired, true) == inherit::none);
    CHECK(d(own_tie, true, wired, true) == inherit::none);
    CHECK(d(own_same, true, wired, true) == inherit::none);
    CHECK(d(own_old, true, wired, false) == inherit::none);
    CHECK(d(own_old, true, wired_none, true) == inherit::none);
    CHECK(d(own_old, false, wired, true) == inherit::none);
    CHECK(d(name_state{false, source::dhcpv6_fqdn, "own", 50}, true, wired, true) == inherit::set);
}

static void test_is_mac_name() {
    const char *mac = "02:00:5E:00:53:0A";
    CHECK(dhcp_name::is_mac_name("02:00:5E:00:53:0A", mac));
    CHECK(dhcp_name::is_mac_name("02:00:5e:00:53:0a", mac));
    CHECK(dhcp_name::is_mac_name("02-00-5e-00-53-0a", mac));
    CHECK(dhcp_name::is_mac_name("0200.5e00.530a", mac));
    CHECK(dhcp_name::is_mac_name("02005E00530A", mac));
    CHECK(!dhcp_name::is_mac_name("02:00:5e:00:53:0b", mac));
    CHECK(!dhcp_name::is_mac_name("02:00-5e:00:53:0a", mac));
    CHECK(!dhcp_name::is_mac_name("02:00:5e:00:53:0a ", mac));
    CHECK(!dhcp_name::is_mac_name("0200:5e00:530a", mac));
    CHECK(!dhcp_name::is_mac_name("02:00:5g:00:53:0a", mac));
    CHECK(!dhcp_name::is_mac_name("laptop", mac));
    CHECK(!dhcp_name::is_mac_name("", mac));
    CHECK(!dhcp_name::is_mac_name("02:00:5e:00:53:0a", ""));
}

static void test_common_name() {
    const char *mac = "02:00:5E:00:53:0A";

    // No user name, or a cleared one: the device name from any source, else the MAC
    CHECK(dhcp_name::common_name("", "", mac) == mac);
    CHECK(dhcp_name::common_name("", "laptop", mac) == "laptop");

    // A user name wins over both
    CHECK(dhcp_name::common_name("my laptop", "laptop", mac) == "my laptop");
    CHECK(dhcp_name::common_name("my laptop", "", mac) == "my laptop");

    // Non-empty names are shown as given, as set_devicename and set_username show them
    CHECK(dhcp_name::common_name("", " ", mac) == " ");
    CHECK(dhcp_name::common_name(" ", "laptop", mac) == " ");

    static_assert(dhcp_name::common_name("", "", "m") == "m");
    static_assert(dhcp_name::common_name("u", "d", "m") == "u");
}

int main() {
    test_usable();
    test_blank();
    test_first_label();
    test_pick();
    test_packet_time();
    test_same_name();
    test_decide();
    test_order_independent();
    test_decide_own_vs_linked();
    test_decide_inherit();
    test_is_mac_name();
    test_common_name();

    if (failures != 0) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }

    printf("dhcp_name: all tests passed\n");
    return 0;
}
