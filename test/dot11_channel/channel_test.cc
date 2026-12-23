/* Tests for the Wi-Fi device channel decision (phy_80211_channel.h): an element or source channel
 * string wins, a channel from the frequency follows the device when its frequency moves, and a
 * named channel holds against frames in the same band.  The replays are run.sh.
 *
 *   make test/dot11_channel/channel_test && test/dot11_channel/channel_test
 *
 * Built with -DCHANNEL_TEST_OLD_RULE it checks the rule before T-496, where the frequency only
 * filled an empty channel, and fails.
 */

#include "config.h"

#include <cstdio>
#include <limits>

#include "phy_80211_channel.h"

using namespace dot11_channel;

#ifdef CHANNEL_TEST_OLD_RULE
static decision decide_under_test(const memo& m, const frame& f) {
    const auto b = band_of(f.khz);
    if (f.element)
        return {action::element, {source::element, b}};
    if (f.capture)
        return {action::capture, {source::capture, b}};
    if (b != band::none && !f.has_channel)
        return {action::freq, {source::freq, b}};
    return {action::keep, m};
}
#else
static constexpr decision decide_under_test(const memo& m, const frame& f) {
    return decide(m, f);
}
#endif

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

static_assert(band_of(2412000) == band::b2g4);
static_assert(band_of(5180000) == band::b5g);
static_assert(decide({}, {.khz = 5180000}).act == action::freq);

static frame moved(double khz) {
    return {.khz = khz, .freq_changed = true, .has_channel = true};
}

static frame same(double khz) {
    return {.khz = khz, .freq_changed = false, .has_channel = true};
}

static void test_bands() {
    CHECK(band_of(0) == band::none);
    CHECK(band_of(-5) == band::none);
    CHECK(band_of(std::numeric_limits<double>::quiet_NaN()) == band::none);
    CHECK(band_of(std::numeric_limits<double>::infinity()) == band::none);
    CHECK(band_of(2e9) == band::none);

    CHECK(band_of(868300) == band::s1g);
    CHECK(band_of(915500) == band::s1g);
    CHECK(band_of(2412000) == band::b2g4);
    CHECK(band_of(2484000) == band::b2g4);
    CHECK(band_of(4920000) == band::b5g);
    CHECK(band_of(5180000) == band::b5g);
    CHECK(band_of(5745000) == band::b5g);
    CHECK(band_of(5860000) == band::b5g);
    CHECK(band_of(5900000) == band::b5g);
    CHECK(band_of(5920000) == band::b5g);
    CHECK(band_of(5925000) == band::b6g);
    CHECK(band_of(5935000) == band::b6g);
    CHECK(band_of(5955000) == band::b6g);
    CHECK(band_of(7115000) == band::b6g);
    CHECK(band_of(58320000) == band::b60g);
    CHECK(band_of(3657500) == band::other);
    CHECK(band_of(1500000) == band::other);
    CHECK(band_of(7200000) == band::other);
}

// The frequency is all there is: the channel follows it, in any band
static void test_freq_follows() {
    memo m{};

    auto d = decide_under_test(m, {.khz = 5180000, .freq_changed = true});
    CHECK(d.act == action::freq);
    CHECK(d.next.src == source::freq && d.next.bnd == band::b5g);
    m = d.next;

    d = decide_under_test(m, same(5180000));
    CHECK(d.act == action::keep);

    // 5180 -> 5200 (a DFS/ACS move of an AP without a DS Parameter Set)
    d = decide_under_test(m, moved(5200000));
    CHECK(d.act == action::freq);
    m = d.next;

    // A client 5180 -> 5745, an OCB station 5860 -> 5900, 5 -> 2.4 GHz
    CHECK(decide_under_test(m, moved(5745000)).act == action::freq);
    CHECK(decide_under_test({source::freq, band::b5g}, moved(5900000)).act == action::freq);
    CHECK(decide_under_test(m, moved(2437000)).act == action::freq);

    // A frame that didn't move the device frequency (it only names the device) doesn't move it
    CHECK(decide_under_test(m, same(5745000)).act == action::keep);
}

// An element channel holds against leakage in its band, and moves with another band
static void test_element_guard() {
    auto d = decide_under_test({}, {.element = true, .khz = 2412000, .freq_changed = true});
    CHECK(d.act == action::element);
    CHECK(d.next.src == source::element && d.next.bnd == band::b2g4);
    const auto m = d.next;

    d = decide_under_test(m, moved(2437000));
    CHECK(d.act == action::keep);
    CHECK(d.next.src == source::element && d.next.bnd == band::b2g4);
    CHECK(decide_under_test(m, moved(2462000)).act == action::keep);
    CHECK(decide_under_test(m, moved(2484000)).act == action::keep);

    d = decide_under_test(m, moved(5180000));
    CHECK(d.act == action::freq);
    CHECK(d.next.src == source::freq && d.next.bnd == band::b5g);

    // A later element replaces it, same band or not
    d = decide_under_test(m, {.element = true, .khz = 2437000, .freq_changed = true, .has_channel = true});
    CHECK(d.act == action::element);

    // An S1G operation channel holds in S1G
    const memo s1g{source::element, band::s1g};
    CHECK(decide_under_test(s1g, moved(916500)).act == action::keep);

    // 5.9 GHz ITS is in the 5 GHz band
    const memo five{source::element, band::b5g};
    CHECK(decide_under_test(five, moved(5900000)).act == action::keep);
    CHECK(decide_under_test(five, moved(5955000)).act == action::freq);

    // Frequencies outside the known bands are never the same band
    const memo other{source::element, band::other};
    CHECK(decide_under_test(other, moved(3660000)).act == action::freq);
}

// A source's channel string is kept like an element
static void test_capture() {
    auto d = decide_under_test({source::freq, band::b5g},
            {.capture = true, .khz = 5180000, .freq_changed = true, .has_channel = true});
    CHECK(d.act == action::capture);
    CHECK(d.next.src == source::capture && d.next.bnd == band::b5g);

    CHECK(decide_under_test(d.next, moved(5200000)).act == action::keep);
    CHECK(decide_under_test(d.next, moved(2412000)).act == action::freq);

    // The element wins over the string
    d = decide_under_test({}, {.element = true, .capture = true, .khz = 2412000});
    CHECK(d.act == action::element);
}

// A named channel from a frame with no frequency takes the band of the next one
static void test_no_freq() {
    auto d = decide_under_test({}, {.element = true, .khz = 0});
    CHECK(d.act == action::element);
    CHECK(d.next.bnd == band::none);

    d = decide_under_test(d.next, moved(2437000));
    CHECK(d.act == action::keep);
    CHECK(d.next.src == source::element && d.next.bnd == band::b2g4);
    CHECK(decide_under_test(d.next, moved(2462000)).act == action::keep);
    CHECK(decide_under_test(d.next, moved(5180000)).act == action::freq);
}

// Without a usable frequency nothing changes, and an empty channel stays empty
static void test_bad_freq() {
    const memo m{source::freq, band::b5g};
    const double bad[] = {0, -1, 0.5, 2e9, std::numeric_limits<double>::quiet_NaN(),
        std::numeric_limits<double>::infinity(), -std::numeric_limits<double>::infinity()};

    for (auto k : bad) {
        auto d = decide_under_test(m, moved(k));
        CHECK(d.act == action::keep);
        CHECK(d.next.src == m.src && d.next.bnd == m.bnd);
        CHECK(decide_under_test({}, {.khz = k}).act == action::keep);
    }
}

// An empty channel is filled from any frame with a frequency, whatever the memo says
static void test_fill() {
    CHECK(decide_under_test({}, {.khz = 2412000}).act == action::freq);
    CHECK(decide_under_test({source::element, band::b2g4}, {.khz = 2437000}).act == action::freq);
    CHECK(decide_under_test({source::freq, band::b5g}, {.khz = 5180000}).act == action::freq);

    // A channel that isn't ours (memo none) moves with the frequency, and is kept otherwise
    CHECK(decide_under_test({}, moved(5180000)).act == action::freq);
    CHECK(decide_under_test({}, same(5180000)).act == action::keep);
}

int main() {
    test_bands();
    test_freq_follows();
    test_element_guard();
    test_capture();
    test_no_freq();
    test_bad_freq();
    test_fill();

    if (failures) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }

    printf("channel_test: all passed\n");
    return 0;
}
