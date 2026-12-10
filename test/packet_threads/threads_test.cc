/* Tests for the packet thread count chosen from kismet.packets.threads and the core count:
 * 0 and negative values follow the core count with a floor and the cap, configured values
 * above the cap are reduced to it, and the option text parses as it does in the config.
 *
 *   make test/packet_threads/threads_test && test/packet_threads/threads_test
 */

#include "config.h"

#include <cstdio>
#include <stdexcept>
#include <string>

#include "packetchain_threads.h"
#include "util.h"

using namespace packet_thread_config;

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

static_assert(max_threads == 64);
static_assert(min_auto_threads == 4);
static_assert(min_auto_threads <= max_threads);
static_assert(choose_threads(0, 16).threads == 4);
static_assert(choose_threads(65, 16).how == choice::clamped);

static bool is(thread_count c, unsigned int threads, choice how) {
    if (c.threads == threads && c.how == how)
        return true;
    fprintf(stderr, "  got %u threads, choice %d; wanted %u, %d\n", c.threads, static_cast<int>(c.how), threads,
            static_cast<int>(how));
    return false;
}

static void test_automatic() {
    /* No core count from the system, and small machines, get the floor */
    CHECK(is(choose_threads(0, 0), 4, choice::automatic));
    CHECK(is(choose_threads(0, 1), 4, choice::automatic));
    CHECK(is(choose_threads(0, 16), 4, choice::automatic));
    CHECK(is(choose_threads(0, 19), 4, choice::automatic));
    CHECK(is(choose_threads(0, 20), 5, choice::automatic));
    CHECK(is(choose_threads(0, 128), 32, choice::automatic));
    CHECK(is(choose_threads(0, 256), 64, choice::automatic));
    CHECK(is(choose_threads(0, 259), 64, choice::automatic));

    /* Past 256 cores a quarter would be over the cap */
    CHECK(is(choose_threads(0, 260), 64, choice::automatic));
    CHECK(is(choose_threads(0, 1024), 64, choice::automatic));
    CHECK(is(choose_threads(0, UINT32_MAX), 64, choice::automatic));
}

static void test_configured() {
    CHECK(is(choose_threads(1, 64), 1, choice::configured));
    CHECK(is(choose_threads(2, 0), 2, choice::configured));
    CHECK(is(choose_threads(8, 4), 8, choice::configured));
    CHECK(is(choose_threads(63, 4), 63, choice::configured));
    CHECK(is(choose_threads(64, 4), 64, choice::configured));
}

static void test_clamped() {
    CHECK(is(choose_threads(65, 4), 64, choice::clamped));
    CHECK(is(choose_threads(1000, 1024), 64, choice::clamped));
    /* Values an unsigned int read would have wrapped or truncated */
    CHECK(is(choose_threads(static_cast<int64_t>(UINT32_MAX) + 1, 4), 64, choice::clamped));
    CHECK(is(choose_threads(INT64_MAX, 4), 64, choice::clamped));
}

static void test_negative() {
    CHECK(is(choose_threads(-1, 16), 4, choice::negative));
    CHECK(is(choose_threads(-1, 128), 32, choice::negative));
    CHECK(is(choose_threads(-65, 1024), 64, choice::negative));
    CHECK(is(choose_threads(INT64_MIN, 0), 4, choice::negative));
}

/* The option goes through fetch_opt_as<int64_t>, which is string_to_n: a negative number
 * now parses, and text that isn't a whole number falls back to the default 0 */
static bool parses(const std::string& text, int64_t want) {
    try {
        return string_to_n<int64_t>(text) == want;
    } catch (const std::runtime_error&) {
        return false;
    }
}

static bool rejected(const std::string& text) {
    try {
        string_to_n<int64_t>(text);
    } catch (const std::runtime_error&) {
        return true;
    }
    return false;
}

static void test_option_text() {
    CHECK(parses("0", 0));
    CHECK(parses("8", 8));
    CHECK(parses(" 16 ", 16));
    CHECK(parses("+4", 4));
    CHECK(parses("-1", -1));
    CHECK(parses("100000", 100000));
    CHECK(parses("9223372036854775807", INT64_MAX));
    CHECK(rejected(""));
    CHECK(rejected("four"));
    CHECK(rejected("4 threads"));
    CHECK(rejected("1.5"));
    CHECK(rejected("9223372036854775808"));
    CHECK(rejected("-"));
}

int main() {
    test_automatic();
    test_configured();
    test_clamped();
    test_negative();
    test_option_text();

    if (failures != 0) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }

    printf("packet threads: all tests passed\n");
    return 0;
}
