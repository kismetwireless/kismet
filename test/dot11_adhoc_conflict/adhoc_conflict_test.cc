/* Tests for the ad-hoc / access point conflict checks (phy_80211_adhoc_conflict.h); the replay
 * scenarios are in run.sh.
 *
 *   make test/dot11_adhoc_conflict/adhoc_conflict_test && test/dot11_adhoc_conflict/adhoc_conflict_test
 */

#include <cstdint>
#include <cstdio>
#include <initializer_list>

#include "phy_80211_adhoc_conflict.h"

using namespace dot11_adhoc_conflict;

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

// advertised_role(beacon_or_probe_resp, ess, ibss, sent_by_bssid)
static_assert(advertised_role(true, true, false, true) == role::ap);
static_assert(advertised_role(true, true, false, false) == role::none);    // ESS, not from the BSSID
static_assert(advertised_role(true, false, true, false) == role::adhoc);   // IBSS member station
static_assert(advertised_role(true, false, true, true) == role::adhoc);
static_assert(advertised_role(true, true, true, true) == role::none);      // both bits
static_assert(advertised_role(true, false, false, true) == role::none);    // neither (mesh)
static_assert(advertised_role(false, false, true, true) == role::none);    // (re)association
static_assert(advertised_role(false, true, false, true) == role::none);

constexpr bool sequence_ok() {
    role last = role::none;
    if (observe(last, role::none) != change::none || last != role::none)
        return false;
    if (observe(last, role::ap) != change::none || last != role::ap)
        return false;
    if (observe(last, role::ap) != change::none)
        return false;
    if (observe(last, role::none) != change::none || last != role::ap)
        return false;
    if (observe(last, role::adhoc) != change::ap_to_adhoc || last != role::adhoc)
        return false;
    if (observe(last, role::adhoc) != change::none)
        return false;
    if (observe(last, role::ap) != change::adhoc_to_ap || last != role::ap)
        return false;
    if (observe(last, role::adhoc) != change::ap_to_adhoc)
        return false;
    return true;
}
static_assert(sequence_ok());

int main() {
    // A first role never alerts
    for (auto r : {role::ap, role::adhoc}) {
        role last = role::none;
        CHECK(observe(last, r) == change::none);
        CHECK(last == r);
    }

    // Every flip alerts again; repeats and frames with no role don't
    role last = role::adhoc;
    int flips = 0;
    const role seen[] = {role::adhoc, role::none, role::ap, role::ap, role::none, role::adhoc,
        role::ap, role::none, role::none, role::adhoc, role::adhoc};
    for (auto r : seen)
        if (observe(last, r) != change::none)
            flips++;
    CHECK(flips == 4);
    CHECK(last == role::adhoc);

    // An out-of-range stored value is treated as no earlier role
    role bad = static_cast<role>(0x7f);
    CHECK(observe(bad, role::ap) == change::none);
    CHECK(bad == role::ap);

    // The type a frame gives, for every frame class and capability combination
    for (int adv = 0; adv < 2; adv++) {
        for (int ess = 0; ess < 2; ess++) {
            for (int ibss = 0; ibss < 2; ibss++) {
                for (int sent = 0; sent < 2; sent++) {
                    const auto r = advertised_role(adv, ess, ibss, sent);
                    const auto t = frame_bss_type(r, ibss);
                    bss_type want;

                    if (adv && ess && !ibss && sent)
                        want = bss_type::ap;
                    else if (adv && ibss && !ess)
                        want = bss_type::adhoc;
                    else if (ibss)
                        want = bss_type::keep;          // (re)association, both bits
                    else
                        want = bss_type::ap_fallback;   // other frames, ESS not from the BSSID

                    if (t != want)
                        fprintf(stderr, "frame_bss_type adv=%d ess=%d ibss=%d sent=%d: got %d want %d\n",
                                adv, ess, ibss, sent, static_cast<int>(t), static_cast<int>(want));
                    CHECK(t == want);
                }
            }
        }
    }

    // Only an advertised role, never the IBSS bit alone, makes a BSSID ad-hoc or restores an AP
    CHECK(frame_bss_type(role::none, true) == bss_type::keep);
    CHECK(frame_bss_type(role::none, false) == bss_type::ap_fallback);
    CHECK(frame_bss_type(role::ap, true) == bss_type::ap);
    CHECK(frame_bss_type(role::adhoc, false) == bss_type::adhoc);

    // Scan reports type only a device with no AP, client or peer bit; wired doesn't count
    for (uint64_t b = 0; b < 16; b++) {
        const bool typed = (b & (basic_type_ap | basic_type_client | basic_type_peer)) != 0;
        CHECK(scan_may_set_type(b) == !typed);
    }
    CHECK(scan_may_set_type(4));
    CHECK(!scan_may_set_type(~uint64_t{0}));
    CHECK(scan_may_set_type(~uint64_t{0} & ~(basic_type_ap | basic_type_client | basic_type_peer)));

    if (failures == 0)
        printf("adhoc_conflict_test: all checks passed\n");
    return failures == 0 ? 0 : 1;
}
