/* Tests for the 802.11 pending alert queue (phy_80211_pending_alert.h).
 *
 *   make test/dot11_mtwifi/pending_alert_test && test/dot11_mtwifi/pending_alert_test
 */

#include "config.h"

#include <cstdio>

#include "phy_80211_pending_alert.h"

using namespace dot11_pending_alert;

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

static_assert(max_entries == 6);

static mac_addr m(const char *s) {
    mac_addr r(s);
    CHECK(!r.error());
    return r;
}

static void test_queue() {
    queue q;
    CHECK(q.empty());
    CHECK(q.size() == 0);
    CHECK(q.begin() == q.end());

    const auto bssid = m("02:00:5e:10:00:01");

    for (unsigned int i = 0; i < max_entries; i++) {
        mac_addr client(m("02:00:5e:10:00:10"));
        client.longmac += static_cast<uint64_t>(i) << 16;
        CHECK(q.push(entry{kind::noclientmfp, bssid, client}));
        CHECK(q.size() == i + 1);
    }

    // Full: the new entry is dropped and the old ones stay
    CHECK(!q.push(entry{kind::noclientmfp, bssid, m("02:00:5e:10:00:20")}));
    CHECK(q.size() == max_entries);

    unsigned int n = 0;
    for (const auto& e : q) {
        mac_addr want(m("02:00:5e:10:00:10"));
        want.longmac += static_cast<uint64_t>(n) << 16;
        CHECK(e.what == kind::noclientmfp);
        CHECK(e.bssid == bssid);
        CHECK(e.client == want);
        n++;
    }
    CHECK(n == max_entries);

    // A pooled packet's queue is cleared for the next one
    q.clear();
    CHECK(q.empty());
    CHECK(q.begin() == q.end());
    CHECK(q.push(entry{kind::noclientmfp, bssid, m("02:00:5e:10:00:30")}));
    CHECK(q.size() == 1);
    CHECK(q.begin()->client == m("02:00:5e:10:00:30"));

    // Entries given only the addresses carry no details; the details survive the queue
    CHECK(q.begin()->reason == 0 && q.begin()->flags == 0 && !q.begin()->weaker && q.begin()->number == 0);
    CHECK(q.push(entry{kind::wps_assoc_bypass, bssid, m("02:00:5e:10:00:31"), 3, 0x0d, true}));
    const auto& e = *(q.begin() + 1);
    CHECK(e.what == kind::wps_assoc_bypass && e.reason == 3 && e.flags == 0x0d && e.weaker && e.number == 0);

    // The 16-bit number keeps every value
    CHECK(q.push(entry{kind::client_removal, bssid, m("02:00:5e:10:00:32"), 1, 0, false, 0xfffe}));
    CHECK(q.push(entry{kind::sae_assoc_nomfp, bssid, m("02:00:5e:10:00:33"), 2, 0x01, false, 0xffff}));
    // One request can queue all five association kinds, plus one more
    CHECK(q.push(entry{kind::sae_open_login, bssid, m("02:00:5e:10:00:34"), 60, 0x21, true, 3000}));
    CHECK(q.push(entry{kind::assoc_ssid_mismatch, bssid, m("02:00:5e:10:00:35"), 0, 0xc1}));
    CHECK(q.size() == max_entries);
    CHECK(!q.push(entry{kind::noclientmfp, bssid, m("02:00:5e:10:00:36")}));
    CHECK((q.begin() + 4)->what == kind::sae_open_login && (q.begin() + 4)->number == 3000 &&
            (q.begin() + 4)->reason == 60 && (q.begin() + 4)->weaker);
    CHECK((q.begin() + 5)->what == kind::assoc_ssid_mismatch && (q.begin() + 5)->flags == 0xc1);
    CHECK((q.begin() + 2)->what == kind::client_removal && (q.begin() + 2)->number == 0xfffe);
    CHECK((q.begin() + 3)->what == kind::sae_assoc_nomfp && (q.begin() + 3)->number == 0xffff &&
            (q.begin() + 3)->flags == 0x01);
}

int main() {
    test_queue();

    if (failures) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }

    printf("pending alert tests passed\n");
    return 0;
}
