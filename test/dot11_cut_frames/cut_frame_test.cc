/* Tests for the cut frame decisions (phy_80211_cut_frame.h): which frames count as cut, which
 * element fields a cut frame may update, and when an SSID record's encryption is compared,
 * confirmed or kept.  The replay of cut beacons and probe responses is run.sh.
 *
 *   make test/dot11_cut_frames/cut_frame_test && test/dot11_cut_frames/cut_frame_test
 */

#include "config.h"

#include <cstdio>
#include <limits>

#include "phy_80211_cut_frame.h"

using namespace dot11_cut_frame;

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

static_assert(frame_cut(99, true, 94));
static_assert(!frame_cut(99, true, 95));
static_assert(!frame_cut(4097, true, 24));
static_assert(crypt_update_alerts(crypt_update::confirm, 2, 0));

static void test_frame_cut() {
    // Captured short: snap length 44 of a 99 byte beacon
    CHECK(frame_cut(99, true, 44));
    CHECK(frame_cut(99, true, 94));

    // Whole frame
    CHECK(!frame_cut(99, true, 99));

    // Up to 4 bytes short is an FCS dropped from the capture but counted in the original length
    // (editcap -C 4 without -L); no element fits in it
    CHECK(!frame_cut(99, true, 98));
    CHECK(!frame_cut(99, true, 95));
    CHECK(frame_cut(99, true, 94));
    CHECK(!frame_cut(9 + 99 + 4, true, 9 + 99));

    // Radiotap (9) + 99 + FCS (4) captured whole: the link frame keeps its FCS even when the
    // 802.11 frame handed to the dissectors is stripped of it
    const size_t rtap_fcs_link = 9 + 99 + 4;
    CHECK(!frame_cut(rtap_fcs_link, true, rtap_fcs_link));

    // The same captured to 9 + 53 bytes
    CHECK(frame_cut(rtap_fcs_link, true, 9 + 53));

    // A source reporting no original length, or a shorter one, is never cut
    CHECK(!frame_cut(0, true, 99));
    CHECK(!frame_cut(50, true, 99));

    // No link frame to judge
    CHECK(!frame_cut(99, false, 0));
    CHECK(!frame_cut(99, false, 44));

    // Original lengths up to 4096 can be cut; a larger one is no management frame Kismet trusts
    // a cut of (a beacon padded past the helpers' 8192 byte capture), and counts as complete
    CHECK(frame_cut(4096, true, 4096 - 5));
    CHECK(frame_cut(4096, true, 24));
    CHECK(!frame_cut(4097, true, 4097 - 5));
    CHECK(!frame_cut(8192 + 600, true, 8192));

    // Inflated original lengths
    CHECK(!frame_cut(std::numeric_limits<uint32_t>::max(), true, 99));
    CHECK(!frame_cut(std::numeric_limits<uint64_t>::max(), true, 99));
    CHECK(!frame_cut(std::numeric_limits<uint64_t>::max(), true, std::numeric_limits<size_t>::max() - 1));
    CHECK(!frame_cut(std::numeric_limits<uint32_t>::max(), true, std::numeric_limits<uint32_t>::max()));

    // Captured longer than the original length
    CHECK(!frame_cut(99, true, std::numeric_limits<size_t>::max()));
}

static void test_element_known() {
    CHECK(element_known(false, true));
    CHECK(element_known(false, false));
    CHECK(element_known(true, true));
    CHECK(!element_known(true, false));
}

static void test_ssid_crypt_update() {
    constexpr uint64_t wpa2 = (1ULL << 1) | (1ULL << 3) | (1ULL << 10) | (1ULL << 26) | (1ULL << 38);
    constexpr uint64_t wpa1 = 1ULL << 2;

    // A cut frame never changes or confirms a record, whatever it lacks
    CHECK(ssid_crypt_update(true, false, wpa2, 0) == crypt_update::keep);
    CHECK(ssid_crypt_update(true, false, wpa2 | wpa1, wpa2) == crypt_update::keep);
    CHECK(ssid_crypt_update(true, true, 0, 0) == crypt_update::keep);
    CHECK(ssid_crypt_update(true, true, 0, wpa2) == crypt_update::keep);
    CHECK(ssid_crypt_update(true, false, wpa2, wpa2) == crypt_update::keep);

    // A record made from a cut frame takes the first complete frame's, changed or not
    CHECK(ssid_crypt_update(false, true, 0, wpa2) == crypt_update::confirm);
    CHECK(ssid_crypt_update(false, true, wpa2, wpa2) == crypt_update::confirm);
    CHECK(ssid_crypt_update(false, true, wpa2, 0) == crypt_update::confirm);
    CHECK(ssid_crypt_update(false, true, wpa2, wpa2 | wpa1) == crypt_update::confirm);

    // Complete frames on a confirmed record: a change alerts, the same set doesn't
    CHECK(ssid_crypt_update(false, false, wpa2, 0) == crypt_update::change);
    CHECK(ssid_crypt_update(false, false, 0, wpa2) == crypt_update::change);
    CHECK(ssid_crypt_update(false, false, wpa2 | wpa1, wpa2) == crypt_update::change);
    CHECK(ssid_crypt_update(false, false, wpa2, wpa2) == crypt_update::keep);
    CHECK(ssid_crypt_update(false, false, 0, 0) == crypt_update::keep);
}

static void test_crypt_update_alerts() {
    constexpr uint64_t wpa2 = (1ULL << 1) | (1ULL << 3) | (1ULL << 10) | (1ULL << 26) | (1ULL << 38);
    constexpr uint64_t wpa1 = 1ULL << 2;
    constexpr uint64_t tkip = 1ULL << 9;

    CHECK(!crypt_update_alerts(crypt_update::keep, wpa2, 0));

    // A change alerts on any difference
    CHECK(crypt_update_alerts(crypt_update::change, wpa2, 0));
    CHECK(crypt_update_alerts(crypt_update::change, 0, wpa2));
    CHECK(crypt_update_alerts(crypt_update::change, wpa2, wpa2 | wpa1));
    CHECK(crypt_update_alerts(crypt_update::change, wpa2 | wpa1, wpa2));

    // A confirmation alerts on what the cut frame showed and the complete one lacks, never on
    // what the cut frame may have lost
    CHECK(crypt_update_alerts(crypt_update::confirm, wpa2, 0));
    CHECK(crypt_update_alerts(crypt_update::confirm, wpa2 | wpa1, wpa2));
    CHECK(crypt_update_alerts(crypt_update::confirm, wpa2 | wpa1, wpa1 | tkip));
    CHECK(!crypt_update_alerts(crypt_update::confirm, 0, wpa2));
    CHECK(!crypt_update_alerts(crypt_update::confirm, wpa2, wpa2));
    CHECK(!crypt_update_alerts(crypt_update::confirm, wpa2, wpa2 | wpa1));
    CHECK(!crypt_update_alerts(crypt_update::confirm, 0, 0));
}

static void test_cached_ie_csum() {
    constexpr uint32_t csums[] = { 0, 1, 0x12345678, cut_ie_csum_salt, std::numeric_limits<uint32_t>::max() };

    // A complete frame caches its checksum as is; a cut frame's entry matches copies of the cut
    // frame and never the complete frame with the same captured elements
    for (const auto c : csums) {
        CHECK(cached_ie_csum(c, false) == c);
        CHECK(cached_ie_csum(c, true) == cached_ie_csum(c, true));
        CHECK(cached_ie_csum(c, true) != cached_ie_csum(c, false));
    }
}

int main() {
    test_frame_cut();
    test_element_known();
    test_cached_ie_csum();
    test_ssid_crypt_update();
    test_crypt_update_alerts();

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    printf("cut frame tests passed\n");
    return 0;
}
