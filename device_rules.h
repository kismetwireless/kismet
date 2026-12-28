/*
    This file is part of Kismet

    Kismet is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

    Kismet is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with Kismet; if not, write to the Free Software
    Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
*/

#ifndef __DEVICE_RULES_H__
#define __DEVICE_RULES_H__

#include "config.h"

#include <atomic>
#include <chrono>
#include <deque>
#include <list>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "censor.h"
#include "devicerules/dr_core.h"
#include "devicetracker.h"
#include "devicetracker_view.h"
#include "globalregistry.h"
#include "kis_mutex.h"
#include "kis_net_beast_httpd.h"
#include "regex_filter.h"
#include "trackedcomponent.h"
#include "webhooks.h"

// Server-side device rules: tag, color, collect into views, and alert on devices that
// match rules written in the device rules language (see devicerules/).  Rules are
// checked on a timer against devices changed since the last pass, and rules marked
// 'live' are also checked as packets update a device.

// Rule results on a device; only present on devices that match a rule or whose regex tests
// live passes hold off
class device_rule_state : public tracker_component {
public:
    device_rule_state() :
        tracker_component(0) {
        register_fields();
        reserve_fields(nullptr);
    }

    device_rule_state(int in_id) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(nullptr);
    }

    device_rule_state(int in_id, std::shared_ptr<tracker_element_map> e) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(e);
    }

    device_rule_state(const device_rule_state *p) :
        tracker_component{p} {
        __ImportField(matched, p);
        __ImportField(tags, p);
        __ImportField(color, p);
        __ImportField(excluded, p);
        reserve_fields(nullptr);
    }

    virtual uint32_t get_signature() const override {
        return adler32_checksum("device_rule_state");
    }

    virtual std::shared_ptr<tracker_element> clone_type() noexcept override {
        using this_t = typename std::remove_pointer<decltype(this)>::type;
        auto r = std::make_shared<this_t>(this);
        r->set_id(this->get_id());
        return r;
    }

    __ProxyTrackable(matched, tracker_element_vector_string, matched);
    __ProxyTrackable(tags, tracker_element_vector_string, tags);
    __Proxy(color, std::string, std::string, std::string, color);
    __Proxy(excluded, uint8_t, bool, bool, excluded);

    // Rule set the hits are for, and which of its rules matched
    uint32_t gen = 0;
    std::vector<uint8_t> hits;

    // Set when a live pass took the device over its regex time
    devicerules::regex_hold regex_hold;

protected:
    virtual void register_fields() override {
        tracker_component::register_fields();

        register_field("kismet.device.rules.matched", "names of the device rules this device matches", &matched);
        register_field("kismet.device.rules.tags", "tags from matching device rules", &tags);
        register_field("kismet.device.rules.color", "highlight color from the first matching device rule", &color);
        register_field("kismet.device.rules.excluded", "a matching device rule leaves this device out of the default view", &excluded);
    }

    std::shared_ptr<tracker_element_vector_string> matched;
    std::shared_ptr<tracker_element_vector_string> tags;
    std::shared_ptr<tracker_element_string> color;
    std::shared_ptr<tracker_element_uint8> excluded;
};

class device_rules : public lifetime_global, public deferred_startup {
public:
    static std::string global_name() { return "DEVICERULES"; }

    static std::shared_ptr<device_rules> create_device_rules() {
        std::shared_ptr<device_rules> mon(new device_rules());
        Globalreg::globalreg->register_lifetime_global(mon);
        Globalreg::globalreg->register_deferred_global(mon);
        Globalreg::globalreg->insert_global(global_name(), mon);
        return mon;
    }

private:
    device_rules();

public:
    virtual ~device_rules();

    virtual void trigger_deferred_startup() override;
    virtual void trigger_deferred_shutdown() override;

    // One parse of rule text and what each of its includes read, so the configured
    // rules can be rebuilt without reading their files again
    struct rules_chunk {
        std::string text;
        std::string origin;
        size_t line_base;
        size_t col_base;
        devicerules::parse_source::block only;
        std::vector<std::vector<rules_chunk>> includes;
    };

    // Check every rule against one unlocked device now, rather than on the next pass,
    // such as when the user names or tags it
    void check_device(const std::shared_ptr<kis_tracked_device_base>& dev);

    // Order devices by a sort from the active rules; false with the reason when there's
    // no such sort.  Only the first 'first' devices need to come back in order.
    bool sort_devices(const std::string& sort, std::shared_ptr<tracker_element_vector>& devices,
            std::string& err, size_t first = SIZE_MAX);

    // A device list filter, sort or search that runs longer than this stops with an error
    static constexpr std::chrono::seconds max_query_time{10};

    // Compile before taking the view snapshot so an exact MAC can limit the
    // candidates. Either filter or sort may be empty. text() in the filter searches
    // text_fields (the first max_text_fields of them) and search_fields.
    // Throws parse_error for a bad filter or sort.
    std::shared_ptr<const devicerules::ruleset> compile_query(const std::string& filter, const std::string& sort,
            const std::vector<std::string>& text_fields, const std::vector<std::string>& search_fields);

    // Keep matching devices. Only the first 'first' need to come back in order.
    void filter_devices(const devicerules::ruleset& rs,
            std::shared_ptr<tracker_element_vector>& devices, size_t first = SIZE_MAX);
    void filter_devices(const std::string& filter, const std::string& sort,
            const std::vector<std::string>& text_fields, const std::vector<std::string>& search_fields,
            std::shared_ptr<tracker_element_vector>& devices, size_t first = SIZE_MAX);

    // A compiled rule set and what goes with it; replaced whole, never changed
    struct active_set {
        std::unique_ptr<devicerules::ruleset> rs;
        std::string text;
        uint32_t gen;
        bool jit;
        std::string jit_error;

        std::vector<uint8_t> live_want;
        // Live rules without a regex test: a held live pass keeps the last result of the others
        std::vector<uint8_t> live_held_want;
        bool any_live;

        // Rules using 'now', the only ones a device that hasn't changed can start or stop
        // matching
        std::vector<uint8_t> now_want;

        // Every rule but the baseline filters, which only run on their own schedule
        std::vector<uint8_t> rule_want;
        bool any_baseline;

        // Webhooks of each rule, and which rules have one that sees repeat matches
        std::vector<std::vector<std::shared_ptr<webhook_binding>>> hooks;
        std::vector<uint8_t> hook_repeat;
        bool any_hooks;

        // Index into rs of each rule by name
        std::map<std::string, size_t> by_name;
        std::map<std::string, size_t> sorts_by_name;
        // View per rule, null for rules without one
        std::vector<std::shared_ptr<device_tracker_view>> views;
        // Views of rules no longer in the set, or no longer with a view, by name
        std::map<std::string, std::shared_ptr<device_tracker_view>> retired;
        // Distinct tag index of each rule's tags, for de-duplicating per device
        std::vector<std::vector<uint32_t>> tag_ids;
        size_t tag_count;

        // Rules switched off by the user, left out of rs, each with the number of
        // rules of the whole set ahead of it
        std::vector<std::pair<size_t, std::unique_ptr<devicerules::rule_def>>> disabled;
    };

    // A view change is applied from the device's rule state at the time, not from
    // when it was queued, so changes from different threads can't land out of order
    struct pending_change {
        std::shared_ptr<kis_tracked_device_base> device;
        std::shared_ptr<device_tracker_view> view;
        // Rule the view belongs to
        std::string rule;
        // Alert text, when this change raises one
        censor::marked_string alert;
        mac_addr mac;
    };

    // A device rules file named in a plugin's manifest, read now and built in by
    // plugins_loaded, once every plugin has registered its fields
    // Files outside plugin_dir, by include or symlink, aren't read
    void add_plugin_rules(const std::string& plugin, const std::string& plugin_dir, const std::string& path);

    // Every plugin is loaded: build their rules in after the configured rules files
    // and before the rules on config lines.  A plugin whose rules don't build is
    // left out, with the error logged.
    void plugins_loaded();

    // Replace the rules set over the API, which come after the configured rules; throws
    // parse_error, leaving the old rules in place.  saved says whether they were written
    // to the API rules file, with save_err when that failed.
    std::shared_ptr<active_set> set_api_rules(const std::string& text, bool& saved, std::string& save_err);

    // Switch a rule of the current set off or back on; a rule that's off isn't checked,
    // and its tags, color, view, alerts and webhooks go with it.  The choice is saved
    // and kept across restarts.  Throws when there's no such rule, or the rules don't
    // build without it.  False with save_err when the choice couldn't be saved.
    bool set_rule_enabled(const std::string& name, bool enabled, std::string& save_err);

protected:
    kis_mutex mutex;

    // Serializes building and installing rule sets; taken before mutex
    kis_mutex set_mutex;

    // Rules from the config, as read at startup, and the rules set over the API
    std::vector<rules_chunk> config_chunks;

    // What defined a rule: a rules file ("file"), a config line ("config"), a plugin
    // ("plugin") or the API ("api"), and the file, config file or plugin name
    struct rule_source {
        std::string type;
        std::string name;
    };

    // Plugin rules read but not yet built in, and the ones built in, in plugin load
    // order, each with its plugin
    std::vector<std::pair<std::string, std::vector<rules_chunk>>> plugin_pending, plugin_chunks;

    // The source of each origin file, filled as rules are read; needs set_mutex
    std::map<std::string, rule_source> sources;
    static rule_source source_of(const std::map<std::string, rule_source>& srcs, const std::string& origin);
    void note_sources(const std::vector<rules_chunk>& chunks, const rule_source& src);

    // Config rules files, built-in plugin rules, then config lines, without the disables
    void replay_configured(devicerules::ruleset& rs) const;
    std::vector<std::string> rule_disables, sort_disables;
    std::string api_text;
    bool api_save;
    std::string api_file;

    // Rules the user switched off, by name, kept in disabled_file; a name with no
    // rule stays, for when the rule comes back.  Needs set_mutex.
    std::vector<std::string> user_disabled;
    std::string disabled_file;
    void load_user_disabled();
    bool save_user_disabled(std::string& err);

    // Configured rules, then disables, then the given API rules, less the rules the
    // user switched off
    std::shared_ptr<active_set> build_set(const std::string& api);

    bool save_api(const std::string& text, std::string& err);

    std::shared_ptr<device_tracker> devicetracker;
    std::shared_ptr<entry_tracker> entrytracker;
    std::shared_ptr<kis_webhooks> webhooks;

    std::shared_ptr<active_set> current;
    std::atomic<uint32_t> next_gen{1};

    // Views are never destroyed: their routes hold the view, so a rule that goes away
    // leaves an empty view that a later rule of the same name takes over
    std::map<std::string, std::shared_ptr<device_tracker_view>> views;
    // Emptied views of rules no longer in the set, out of the tracker; see install_set
    std::map<std::string, std::shared_ptr<device_tracker_view>> parked_views;

    // Every device that no 'exclude' rule matches
    std::shared_ptr<device_tracker_view> default_view;

    // Devices matching each rule, by name, as of each device's last check; counted
    // again at most every count_max_age
    kis_mutex count_mutex;
    std::map<std::string, uint64_t> match_counts;
    std::chrono::steady_clock::time_point counts_at;
    static constexpr std::chrono::seconds count_max_age{2};
    std::map<std::string, uint64_t> count_matches();

    int rule_state_id;
    // Days each device was heard, kept when baseline rules are on
    int day_presence_id;
    bool baseline_enabled;
    int alert_ref;
    int timer_id;
    int pchain_id;

    bool use_jit;
    // Most devices one baseline filter changes in one run
    size_t baseline_max_changes;

    // Per baseline filter, by name so they carry over a reload
    struct baseline_stats {
        time_t last_run = 0;
        uint64_t runs = 0;
        uint64_t added = 0, removed = 0, expired = 0, held = 0, skipped = 0;
    };
    kis_mutex bl_stats_mutex;
    std::map<std::string, baseline_stats> bl_stats;

    // Devices whose live regex hold started, oldest first, for the timer pass to check once the
    // hold ends so a device that went quiet doesn't keep a rule state that only held it.  Each
    // start costs a packet thread the 50 ms regex ceiling, which bounds the queue.  Taken under
    // a device lock (device -> hold_mutex); never take a device lock under it.
    struct held_device {
        std::weak_ptr<kis_tracked_device_base> dev;
        devicerules::regex_hold::clock::time_point until;
    };
    kis_mutex hold_mutex;
    std::deque<held_device> held_devices;

    // Seconds between passes, and between checks of unchanged devices for rules using
    // 'now' without their own 'recheck' (0 never)
    unsigned int pass_interval;
    unsigned int full_interval;
    bool full_pending;

    std::atomic<uint64_t> stat_passes{0}, stat_devices{0}, stat_last_us{0};

    // Serializes checking a device's rule state and updating its view membership
    kis_mutex view_apply_mutex;

    // Alerts held back by the rate limit, raised as it allows
    kis_mutex alert_mutex;
    std::deque<std::pair<mac_addr, censor::marked_string>> alert_backlog;
    size_t alert_backlog_max;
    void raise_or_hold(const mac_addr& mac, const censor::marked_string& text);
    void drain_alerts();

    struct pass_state;
    std::unique_ptr<pass_state> pass;

    std::shared_ptr<active_set> get_current() {
        return std::atomic_load(&current);
    }

    std::shared_ptr<active_set> compile_set(const std::string& text);

    // Compiled device list filters and sorts, most recently used first
    kis_mutex query_mutex;
    std::list<std::pair<std::string, std::shared_ptr<devicerules::ruleset>>> query_cache;
    std::shared_ptr<active_set> finish_set(std::unique_ptr<devicerules::ruleset> rs, const std::string& text);
    void install_set(std::shared_ptr<active_set> as);

    // Read the rules files, directories and lines in the config into config_chunks
    void load_configured();

    static std::string describe(const devicerules::parse_error& e);

    void timer_pass();
    int packet_hook(const std::shared_ptr<kis_packet>& in_pack);

    // A device a baseline filter acts on: it matched, or (expire) its tag from that filter
    // is old enough to come off
    struct baseline_hit {
        size_t rule;
        bool expire;
        std::shared_ptr<kis_tracked_device_base> device;
    };

    enum class eval_pass : uint8_t { other, live };

    // Evaluate one locked device, queueing view and alert changes for after it's unlocked.
    // Baseline filters wanted this time queue their hits in bl_hits.  Live passes hold off a
    // device's regex tests after it goes over its regex time (devicerules::regex_hold).
    void eval_device(active_set& as, devicerules::eval_ctx& ctx, const std::shared_ptr<kis_tracked_device_base>& dev,
            const uint8_t *want, std::vector<uint8_t>& out, std::vector<uint8_t>& prev,
            std::vector<pending_change>& changes, std::vector<baseline_hit> *bl_hits = nullptr,
            eval_pass kind = eval_pass::other);

    // Apply a pass's baseline filter hits: removes first, at most baseline_max_changes per
    // filter, with the tag writes batched
    void apply_baseline(active_set& as, std::vector<baseline_hit>& hits);

    void apply_changes(std::vector<pending_change>& changes);

    // Whether an unlocked device belongs in the view of a rule right now
    bool wants_view(const std::shared_ptr<kis_tracked_device_base>& dev,
            const std::shared_ptr<device_tracker_view>& view, const std::string& rule);

    std::shared_ptr<tracker_element> rules_endpoint();
    std::shared_ptr<tracker_element> sources_endpoint();
    std::shared_ptr<tracker_element_map> rule_record(const devicerules::rule_def& rd, const rule_source& src,
            bool enabled, uint64_t matching);
    std::shared_ptr<tracker_element_map> sort_record(const devicerules::sort_def& sd, const rule_source& src);
    void check_endpoint(std::shared_ptr<kis_net_beast_httpd_connection> con);
    void set_endpoint(std::shared_ptr<kis_net_beast_httpd_connection> con);
    void enable_endpoint(std::shared_ptr<kis_net_beast_httpd_connection> con);
    void test_endpoint(std::shared_ptr<kis_net_beast_httpd_connection> con);

    int pack_comp_device;

    // Device evaluations stopped at the regex time ceiling, logged by the timer pass
    kis_regex::skip_log rule_skips;
    void note_over(devicerules::eval_ctx& ctx) noexcept {
        rule_skips.note(std::exchange(ctx.over_count, 0));
    }
};

#endif
