/* Tests for ipv4_text: device ipdata addresses (first octet in the top byte) as dotted
 * text.  Documentation addresses only.
 *
 *   make test/util_ipv4/ipv4_text_test && test/util_ipv4/ipv4_text_test
 */

#include "config.h"

#include <array>
#include <cstdio>
#include <cstring>
#include <string>

#include "util.h"

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

/* The stored value as kis_dissector_ipdata's ipdata_addr makes it from address bytes */
static uint32_t stored(uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
    return ((uint32_t) a << 24) | ((uint32_t) b << 16) | ((uint32_t) c << 8) | d;
}

static std::string text(uint32_t v) {
    std::array<char, 16> buf;
    memset(buf.data(), 'x', buf.size());
    auto sv = ipv4_text(v, buf);
    /* The view is inside the buffer, which is never written past */
    CHECK(sv.data() == buf.data());
    CHECK(sv.size() < buf.size());
    return std::string(sv);
}

static void test_known() {
    /* The value the entity graph test stores for 192.0.2.10 */
    CHECK(text(3221225994u) == "192.0.2.10");
    CHECK(text(stored(192, 0, 2, 10)) == "192.0.2.10");
    CHECK(text(stored(198, 51, 100, 0)) == "198.51.100.0");
    CHECK(text(stored(203, 0, 113, 255)) == "203.0.113.255");
    CHECK(text(stored(0, 0, 0, 1)) == "0.0.0.1");
    CHECK(text(0) == "0.0.0.0");
    CHECK(text(stored(255, 255, 255, 255)) == "255.255.255.255");
    CHECK(text(stored(255, 255, 255, 0)) == "255.255.255.0");
    CHECK(text(stored(10, 0, 0, 1)) == "10.0.0.1");
}

static void test_every_octet() {
    for (unsigned int i = 0; i < 256; i++) {
        auto o = std::to_string(i);
        CHECK(text(stored(i, 0, 0, 0)) == o + ".0.0.0");
        CHECK(text(stored(0, i, 0, 0)) == "0." + o + ".0.0");
        CHECK(text(stored(0, 0, i, 0)) == "0.0." + o + ".0");
        CHECK(text(stored(0, 0, 0, i)) == "0.0.0." + o);
    }
}

int main() {
    test_known();
    test_every_octet();

    if (failures != 0) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }

    printf("ipv4_text: all tests passed\n");
    return 0;
}
