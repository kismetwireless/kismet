/* Tests for the channel request a datasource restores on re-open and remote reconnect.
 *
 *   make test/datasource_channel_lock/lock_test && test/datasource_channel_lock/lock_test
 */

#include "config.h"

#include <cmath>
#include <cstdio>
#include <limits>
#include <map>
#include <string>
#include <vector>

#include "datasource_channel_lock.h"

using namespace datasource_channel_lock;

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

static void test_fixed_request() {
    for (const char *c : {"11", "6HT40+", "36VHT80", "433.92MHz", "915000kHz", "LTE:B4", "a"}) {
        auto r = fixed_request(c);
        CHECK(r.has_value());
        if (r.has_value()) {
            CHECK(r->k == kind::fixed);
            CHECK(r->channel == c);
            CHECK(r->hop_list.empty());
        }
    }

    // Runtime settings sent through set_channel, never channels
    for (const char *c : {"strategy=auto", "probe=1", "probe_interval=30", "mask=default", "=",
            "11=", "=11", "file=x.log"})
        CHECK(!fixed_request(c).has_value());

    CHECK(!fixed_request("").has_value());

    const std::string at_cap(channel_max_len, '1');
    const std::string over_cap(channel_max_len + 1, '1');
    CHECK(fixed_request(at_cap).has_value());
    CHECK(!fixed_request(over_cap).has_value());
    CHECK(!fixed_request("123", 2).has_value());
    CHECK(fixed_request("12", 2).has_value());

    // Not a C string: an embedded NUL is kept, not cut
    const std::string nul("1\0" "1", 3);
    auto r = fixed_request(nul);
    CHECK(r.has_value() && r->channel.length() == 3);
}

static void test_hop_request() {
    const std::vector<std::string> list{"1", "6", "11"};

    auto r = hop_request(2.5, list, true, 7);
    CHECK(r.has_value());
    if (r.has_value()) {
        CHECK(r->k == kind::hop);
        CHECK(r->rate == 2.5);
        CHECK(r->shuffle);
        CHECK(r->offset == 7);
        CHECK(r->hop_list == list);
        CHECK(r->channel.empty());
    }

    CHECK(!hop_request(std::nan(""), list, false, 0).has_value());
    CHECK(!hop_request(std::numeric_limits<double>::infinity(), list, false, 0).has_value());
    CHECK(!hop_request(-std::numeric_limits<double>::infinity(), list, false, 0).has_value());
    CHECK(!hop_request(0, list, false, 0).has_value());
    CHECK(!hop_request(-1, list, false, 0).has_value());
    CHECK(!hop_request(1, {}, false, 0).has_value());
    CHECK(hop_request(std::numeric_limits<double>::min(), {"1"}, false, 0).has_value());
}

// The rules, stated once more independently of the implementation's order
static restore_action expected_restore(kind req, bool chanctl, bool calc, bool can_hop, bool restores_fixed,
        bool rep_hop, bool rep_chan) {
    // A capture tool without channel control gets no request, as if there were none
    if (!chanctl)
        req = kind::none;
    if (req == kind::hop)
        return restore_action::send_hop;
    if (req == kind::fixed && restores_fixed)
        return restore_action::send_fixed;
    // A fixed request a type doesn't restore leaves the decision as with no request
    if (can_hop && !calc)
        return restore_action::decide_hopping;
    if (rep_hop)
        return restore_action::resend_reported_hop;
    if (rep_chan)
        return restore_action::resend_reported_channel;
    return restore_action::none;
}

static void test_plan_restore() {
    unsigned int n = 0;

    for (kind req : {kind::none, kind::fixed, kind::hop})
        for (int bits = 0; bits < 64; bits++) {
            const bool calc = bits & 1, can_hop = bits & 2, restores_fixed = bits & 4,
                  rep_hop = bits & 8, rep_chan = bits & 16, chanctl = bits & 32;

            // Without channel control the source can't hop either
            if (!chanctl && can_hop)
                continue;

            CHECK(plan_restore(req, chanctl, calc, can_hop, restores_fixed, rep_hop, rep_chan) ==
                    expected_restore(req, chanctl, calc, can_hop, restores_fixed, rep_hop, rep_chan));
            n++;
        }

    CHECK(n == 144);

    // The cases the scenarios hit
    // error retry of a locked source: the lock, not the new helper's channel
    CHECK(plan_restore(kind::fixed, true, true, true, true, false, true) == restore_action::send_fixed);
    // the first open failed and nothing was set: the tracker decides (hop-after-failed-open)
    CHECK(plan_restore(kind::none, true, false, true, true, false, true) == restore_action::decide_hopping);
    // a lock set while hopping was undecided still wins over deciding
    CHECK(plan_restore(kind::fixed, true, false, true, true, false, true) == restore_action::send_fixed);
    // cellat: its band lock isn't restored here, its hop pattern is
    CHECK(plan_restore(kind::fixed, true, true, false, false, false, true) == restore_action::resend_reported_channel);
    CHECK(plan_restore(kind::hop, true, true, false, false, true, false) == restore_action::send_hop);
    // a channel_hop=false source with no request sends its channel again
    CHECK(plan_restore(kind::none, true, true, true, true, false, true) == restore_action::resend_reported_channel);
    CHECK(plan_restore(kind::none, true, true, false, true, false, false) == restore_action::none);
    // an old rtl433 tool without channel control: neither request is sent, the reported state is
    CHECK(plan_restore(kind::hop, false, true, false, true, true, false) == restore_action::resend_reported_hop);
    CHECK(plan_restore(kind::fixed, false, true, false, true, false, true) == restore_action::resend_reported_channel);
    CHECK(plan_restore(kind::fixed, false, true, false, true, false, false) == restore_action::none);

    static_assert(plan_restore(kind::hop, true, false, false, false, false, false) == restore_action::send_hop);
    static_assert(plan_restore(kind::hop, false, false, false, false, false, false) == restore_action::none);
}

static void test_remote_reconnect() {
    CHECK(remote_reconnect_restores(kind::fixed, true));
    CHECK(!remote_reconnect_restores(kind::fixed, false));
    CHECK(!remote_reconnect_restores(kind::hop, true));
    CHECK(!remote_reconnect_restores(kind::hop, false));
    CHECK(!remote_reconnect_restores(kind::none, true));
    CHECK(!remote_reconnect_restores(kind::none, false));
}

static void test_hop_keys() {
    unsigned int n = 0;

    for (const auto& k : hop_definition_keys) {
        CHECK(is_hop_definition_key(k));
        n++;
    }

    CHECK(n == 7);

    for (const char *k : {"name", "uuid", "channels_x", "CHANNELS", "Channel_Hop", "", "hopgroup", "channel "})
        CHECK(!is_hop_definition_key(k));

    static_assert(is_hop_definition_key("block_channels"));
}

static void test_hop_options_changed() {
    const std::map<std::string, std::string> base{
        {"name", "a"}, {"channels", "1,6,11"}, {"channel_hop", "true"}, {"uuid", "x"}
    };

    CHECK(!hop_options_changed(base, base));
    CHECK(!hop_options_changed({}, {}));

    // Each hop key, added, changed and removed
    for (const auto& k : hop_definition_keys) {
        auto added = base;
        added[std::string(k)] = "zz";
        CHECK(hop_options_changed(base, added));
        CHECK(hop_options_changed(added, base));
    }

    auto changed = base;
    changed["channels"] = "1,6";
    CHECK(hop_options_changed(base, changed));

    // Not hop options
    auto other = base;
    other["name"] = "b";
    other["uuid"] = "y";
    other["hopgroup"] = "g";
    other["info_antenna_type"] = "omni";
    CHECK(!hop_options_changed(base, other));

    // Missing is the same as empty
    auto empty = base;
    empty["channel"] = "";
    CHECK(!hop_options_changed(base, empty));

    // Definition keys are lower case; an upper-case key isn't an option the tracker reads
    auto upper = base;
    upper["CHANNELS"] = "36";
    CHECK(!hop_options_changed(base, upper));

    // Values compare exactly
    auto cased = base;
    cased["channel_hop"] = "True";
    CHECK(hop_options_changed(base, cased));
}

static void test_restore_refusals() {
    restore_refusals r;

    // The second refusal in a row of one request drops it
    CHECK(!r.refused(1));
    CHECK(r.refused(1));
    CHECK(r.refused(1));

    // An accepted restore in between resets the count
    restore_refusals a;
    CHECK(!a.refused(3));
    a.accepted(3);
    CHECK(!a.refused(3));
    CHECK(a.refused(3));

    // Accepting another generation doesn't
    restore_refusals b;
    CHECK(!b.refused(4));
    b.accepted(5);
    CHECK(b.refused(4));

    // A new request starts over
    restore_refusals c;
    CHECK(!c.refused(6));
    CHECK(!c.refused(7));
    CHECK(c.refused(7));
    CHECK(!c.refused(6));

    // Refused for ever, never wraps back to keeping it
    restore_refusals d;
    for (unsigned int i = 0; i < 100000; i++)
        d.refused(9);
    CHECK(d.refused(9));
}

static void test_restore_attempts() {
    // Three restores that never got an answer, then the fourth is dropped instead of sent
    restore_refusals r;
    CHECK(!r.attempt(1));
    CHECK(!r.attempt(1));
    CHECK(!r.attempt(1));
    CHECK(r.attempt(1));
    CHECK(r.attempt(1));

    // One cancelled restore then an accepted one keeps it, and starts the count over
    restore_refusals a;
    CHECK(!a.attempt(2));
    CHECK(!a.attempt(2));
    a.accepted(2);
    CHECK(!a.attempt(2));
    CHECK(!a.attempt(2));
    CHECK(!a.attempt(2));
    CHECK(a.attempt(2));

    // Refusals still drop on the second, whatever the attempts say
    restore_refusals b;
    CHECK(!b.attempt(3));
    CHECK(!b.refused(3));
    CHECK(!b.attempt(3));
    CHECK(b.refused(3));

    // A new request starts both counts over
    restore_refusals c;
    CHECK(!c.attempt(4));
    CHECK(!c.attempt(4));
    CHECK(!c.attempt(4));
    CHECK(!c.attempt(5));
    CHECK(!c.refused(5));

    // Accepting another generation resets nothing
    restore_refusals d;
    CHECK(!d.attempt(6));
    CHECK(!d.attempt(6));
    CHECK(!d.attempt(6));
    d.accepted(7);
    CHECK(d.attempt(7) == false);
    CHECK(!d.attempt(6));

    // Never wraps back to keeping it
    restore_refusals e;
    for (unsigned int i = 0; i < 100000; i++)
        e.attempt(8);
    CHECK(e.attempt(8));
}

// T-391: the hop group re-split for a capture tool that never syncs must not hop a source set to
// a fixed channel since its first split
static void test_resplit_allowed() {
    CHECK(!resplit_allowed(kind::fixed, false));
    CHECK(!resplit_allowed(kind::fixed, true));
    CHECK(resplit_allowed(kind::hop, true));
    CHECK(resplit_allowed(kind::none, true));
    CHECK(!resplit_allowed(kind::none, false));
    CHECK(!resplit_allowed(kind::hop, false));
    static_assert(!resplit_allowed(kind::fixed, true));
}

static void test_hop_options() {
    const std::map<std::string, std::string> opts{
        {"name", "a"}, {"channels", "1,6"}, {"uuid", "x"}, {"channel_hop", "true"}, {"CHANNEL", "11"}
    };
    const auto h = hop_options(opts);
    CHECK(h.size() == 2);
    CHECK(h.count("channels") == 1 && h.at("channels") == "1,6");
    CHECK(h.count("channel_hop") == 1);
    CHECK(hop_options({}).empty());

    // A remote restarted without channels=: the fresh options differ even though a merged map
    // would still hold the old value
    const std::map<std::string, std::string> before{{"name", "a"}, {"channels", "1,6"}};
    const std::map<std::string, std::string> after{{"name", "a"}};
    CHECK(hop_options_changed(hop_options(before), hop_options(after)));
    CHECK(!hop_options_changed(hop_options(before), hop_options(before)));
}

int main() {
    test_fixed_request();
    test_hop_request();
    test_plan_restore();
    test_remote_reconnect();
    test_hop_keys();
    test_hop_options_changed();
    test_restore_refusals();
    test_restore_attempts();
    test_hop_options();
    test_resplit_allowed();

    if (failures != 0) {
        fprintf(stderr, "lock_test: %d failures\n", failures);
        return 1;
    }

    printf("lock_test: all passed\n");
    return 0;
}
