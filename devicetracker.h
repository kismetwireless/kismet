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

#ifndef __DEVICE_TRACKER_H__
#define __DEVICE_TRACKER_H__

#include "config.h"

#include <atomic>
#include <stdio.h>
#include <time.h>
#include <list>
#include <map>
#include <unordered_map>
#include <vector>
#include <algorithm>
#include <string>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include <functional>
#include <stdexcept>
#include <utility>

#include "globalregistry.h"
#include "kis_mutex.h"
#include "trackedelement.h"
#include "entrytracker.h"
#include "packetchain.h"
#include "timetracker.h"
#include "uuid.h"
#include "configfile.h"
#include "kis_datasource.h"
#include "packinfo_signal.h"
#include "devicetracker_component.h"
#include "timetracker.h"
#include "kis_net_beast_httpd.h"
#include "devicetracker_view.h"
#include "devicetracker_view_workers.h"
#include "kis_database.h"
#include "eventbus.h"
#include "unordered_dense.h"
#include "streamtracker.h"
#include "phyhandler.h"

#define KIS_PHY_ANY	-1
#define KIS_PHY_UNKNOWN -2

// Device monitor websockets (all devices and per view): update rate in seconds,
// and monitor requests per connection
inline constexpr int device_monitor_rate_min = 1;
inline constexpr int device_monitor_rate_max = 3600;
inline constexpr size_t device_monitor_max_requests = 64;

class kis_phy_handler;
class kis_packet;
class range_tracker;

class device_tracker : public lifetime_global, public kis_database, 
    public deferred_startup, public std::enable_shared_from_this<device_tracker> {

public:
    static std::string global_name() { return "DEVICETRACKER"; }

    static std::shared_ptr<device_tracker> create_device_tracker() {
        std::shared_ptr<device_tracker> mon(new device_tracker());
        Globalreg::globalreg->devicetracker = mon.get();
        Globalreg::globalreg->register_lifetime_global(mon);
        Globalreg::globalreg->register_deferred_global(mon);
        Globalreg::globalreg->insert_global(global_name(), mon);
        return mon;
    }

private:
	device_tracker();

public:
	virtual ~device_tracker();

    virtual void trigger_deferred_startup() override;

	// Register a phy handler weak class, used to instantiate the strong class
	// inside devtracker
	int register_phy_handler(kis_phy_handler *in_weak_handler);

	kis_phy_handler *fetch_phy_handler(int in_phy);
    kis_phy_handler *fetch_phy_handler_by_name(const std::string& in_name);

    static std::string event_new_phy() {
        return "NEW_PHY";
    }

    static std::string event_new_device() {
        return "NEW_DEVICE";
    }

    std::string fetch_phy_name(int in_phy);

	int fetch_num_devices();
	int fetch_num_packets();

    // Memory settings, fixed at startup
    int get_device_idle_expiration() const { return device_idle_expiration; }
    unsigned int get_device_idle_min_packets() const { return device_idle_min_packets; }
    unsigned int get_max_num_devices() const { return max_num_devices; }
    bool get_ram_no_rrd() const { return ram_no_rrd; }
    bool get_map_seenby_views() const { return map_seenby_views; }
    bool get_map_phy_views() const { return map_phy_views; }
    unsigned int get_device_presize() const { return device_presize; }
    bool get_track_persource_history() const { return track_persource_history; }
    bool get_track_history_cloud() const { return track_history_cloud; }

	int add_filter(std::string in_filter);
	int add_net_cli_filter(std::string in_filter);

    // Flag that we've altered the device structure in a way that a client should
    // perform a full pull.  For instance, removing devices or device record
    // components due to timeouts / max device cleanup
    void update_full_refresh();

	// Look for an existing device record under read-only shared lock
    std::shared_ptr<kis_tracked_device_base> fetch_device(const device_key& in_key);

    // Fetch one or more devices by mac address or mac mask
    std::vector<std::shared_ptr<kis_tracked_device_base>> fetch_devices(const mac_addr& in_mac);

    // Look for an existing device record, without lock - must be called under some form of existing
    // lock to be safely used
    std::shared_ptr<kis_tracked_device_base> fetch_device_nr(const device_key& in_key);

    // Do work on all devices, this applies to the 'all' device view
    std::shared_ptr<tracker_element_vector> do_device_work(device_tracker_view_worker& worker);
    std::shared_ptr<tracker_element_vector> do_readonly_device_work(device_tracker_view_worker& worker);

    // Do work on all devices, but using a limited sub-section vector.  This does NOT
    // make an immutable copy of the vector.
    std::shared_ptr<tracker_element_vector> do_device_work(device_tracker_view_worker& worker, 
            std::shared_ptr<tracker_element_vector> source_vec);
    // Perform a readonly filter, MUST NOT modify devices
    std::shared_ptr<tracker_element_vector> do_readonly_device_work(device_tracker_view_worker& worker, 
            std::shared_ptr<tracker_element_vector> source_vec);

    using device_map_t = ankerl::unordered_dense::map<device_key, std::shared_ptr<kis_tracked_device_base>>;
    using device_itr = device_map_t::iterator;
    using const_device_itr = device_map_t::const_iterator;

	static void usage(char *argv);

    // Add common into to a device.  If necessary, create the new device.
    //
    // The specified mac is used to create the device; for phys with multiple devices
    // per packet (such as dot11), this is uses to specify which address the
    // device is linked to
    //
    // This will update location, signal, manufacturer, and seenby values.
    // It will NOT update packet count, data size, or encryption options:  The
    // Phy handler should update those values itself.
    //
    // Phy handlers should call this to populate associated devices when a phy
    // packet is encountered.
    //
    // It is recommended that plugin developers look at the update_common_device
    // implementation in devicetracker.cc as well as the reference implementations
    // in phy80211 and other native code, as this is one of the most complex
    // functions a phy handler will interact with when building trackable devices.
    //
    // Accepts a bitset of flags for what attributes of the device should be
    // automatically updated based on the known packet data.
    //
    // Returns the device.
// Update signal levels in common device
#define UCD_UPDATE_SIGNAL       1
// Update frequency/channel and the seenby maps in common device
#define UCD_UPDATE_FREQUENCIES  (1 << 1)
// Update packet counts in common device
#define UCD_UPDATE_PACKETS      (1 << 2)
// Update GPS data in common device
#define UCD_UPDATE_LOCATION     (1 << 3)
// Update device seenby records
#define UCD_UPDATE_SEENBY       (1 << 4)
// Update encryption options
#define UCD_UPDATE_ENCRYPTION   (1 << 5)
// Never create a new device, only update an existing one
#define UCD_UPDATE_EXISTING_ONLY    (1 << 6)
// Only update signal if we have no existing data
#define UCD_UPDATE_EMPTY_SIGNAL     (1 << 7)
// Only update location if we have no existing location
#define UCD_UPDATE_EMPTY_LOCATION   (1 << 8)
// Update the location the device reports for itself, from the packet's
// reported_gps, into the device's reported_location
#define UCD_UPDATE_REPORTED_LOCATION    (1 << 9)
// Skip the view update; the caller updates the views itself once it has finished with the device
#define UCD_UPDATE_DEFER_VIEWS      (1 << 10)

    std::shared_ptr<kis_tracked_device_base> update_common_device(
            const mac_addr& in_mac, kis_phy_handler *phy,
            const std::shared_ptr<kis_packet>& in_pack, unsigned int in_flags,
            const std::string& in_basic_type);

    // Add a packet's position to one of a device's location sets
    void update_location_set(const std::shared_ptr<kis_tracked_location>& loc,
            const kis_gps_packinfo& gps, const std::shared_ptr<kis_packet>& in_pack,
            const std::function<std::shared_ptr<kis_location_rrd> ()>& get_cloud);

    // Add the position a device reports in a packet to the device, and to the receiver
    // range for that kind of device; the caller holds the device lock
    void update_reported_location(const std::shared_ptr<kis_tracked_device_base>& device,
            const std::string& kind, const std::shared_ptr<kis_packet>& in_pack);

    // The UCD_UPDATE_FREQUENCIES (signal, frequency, channel) and UCD_UPDATE_LOCATION /
    // _EMPTY_LOCATION parts of update_common_device, for a phy that decides them only once it
    // holds the device; the caller holds the device lock.  Returns whether it moved the device
    // frequency (a new device's first one included).
    bool update_device_radio(const std::shared_ptr<kis_tracked_device_base>& device,
            const std::shared_ptr<kis_packet>& in_pack, unsigned int in_flags);

    // The UCD_UPDATE_SEENBY part (per-source counts, and with per-source stats the signal,
    // frequency and position), likewise; UCD_UPDATE_DEFER_VIEWS skips the view update
    void update_device_seenby(const std::shared_ptr<kis_tracked_device_base>& device,
            const std::shared_ptr<kis_packet>& in_pack, unsigned int in_flags);

    void set_range_tracker(range_tracker *rt) {
        range.store(rt, std::memory_order_release);
    }

    // Called for each device forgotten (expired, trimmed to tracker.devices.max or evicted by
    // a phy) after it's marked removed, with the device list mutex held and no device lock.
    // A hook may only take leaf locks.  Returns the id remove_removed_hook takes.
    using removed_hook_t = std::function<void (const kis_tracked_device_base&)>;
    unsigned long add_removed_hook(removed_hook_t hook);
    void remove_removed_hook(unsigned long id);

    std::shared_ptr<kis_tracked_device_base> update_common_device(
            const mac_addr& in_mac, kis_phy_handler *phy,
            const std::shared_ptr<kis_packet>& in_pack, unsigned int in_flags,
            const std::string& in_basic_type, bool& new_device);

    // As above, but the device is returned still locked exclusively by held_lock, so a phy
    // can finish its own update of the device without locking it a second time.  held_lock
    // must be unbound, and is left unbound when no device is returned.  freq_changed, when
    // given, is set when UCD_UPDATE_FREQUENCIES moved the device frequency.
    std::shared_ptr<kis_tracked_device_base> update_common_device(
            const mac_addr& in_mac, kis_phy_handler *phy,
            const std::shared_ptr<kis_packet>& in_pack, unsigned int in_flags,
            const std::string& in_basic_type, kis_device_lock& held_lock,
            bool *freq_changed = nullptr);

    // Set the common name of a device (and log it in the database for future runs)
    void set_device_user_name(std::shared_ptr<kis_tracked_device_base> in_dev,
            const std::string& in_username);

    // Set an arbitrary tag (and log it in the database for future runs).  An ephemeral tag
    // lasts for this run only and is never saved; it never replaces a saved tag, and
    // returns false if the device has one by that name.  Setting a saved tag over an
    // ephemeral one saves it.
    bool set_device_tag(std::shared_ptr<kis_tracked_device_base> in_dev,
            const std::string& in_tag, const std::string& in_content, bool ephemeral = false);

    // Remove a tag (and from the database); returns false if the device had no such tag
    bool remove_device_tag(std::shared_ptr<kis_tracked_device_base> in_dev,
            const std::string& in_tag);

    // One tag change for apply_tag_ops
    struct tag_op {
        std::shared_ptr<kis_tracked_device_base> dev;
        std::string tag;
        std::string content;
        bool remove;
        bool ephemeral;
    };

    // Apply tag changes as set_device_tag and remove_device_tag would, in order, with the
    // saved ones written in one database transaction.  applied, when given, is set to
    // whether each change was made.  No device may be locked.
    void apply_tag_ops(const std::vector<tag_op>& ops, std::vector<uint8_t> *applied = nullptr);

    // With the device locked: whether it has a tag that's written to the database
    bool has_saved_tag(kis_tracked_device_base *dev);

    // Forget the devices pred picks.  pred runs with the device list lock held and each
    // device write-locked, so it must lock neither.  Returns how many were forgotten.
    size_t expire_devices(const std::function<bool(kis_tracked_device_base&)>& pred);

    // Forget one device if pred picks it; pred runs as above.  Call holding no device lock.
    bool expire_device(const device_key& key, const std::function<bool(kis_tracked_device_base&)>& pred);

    // Limits on tags set through the API
    static constexpr size_t max_tag_name = 256;
    static constexpr size_t max_tag_value = 65536;

    // The user tag marking a device as part of the baseline
    static constexpr const char *baseline_tag = "baseline";
    // Who added a device to the baseline: a baseline filter's name, or "user"
    static constexpr const char *baseline_by_tag = "baseline-by";
    // Set when a device is taken out of the baseline, by a filter's name or "user";
    // baseline filters don't add it back until the user does
    static constexpr const char *baseline_hold_tag = "baseline-hold";
    // Set (ephemeral) to the filter whose 'expire' took the device out, so that filter
    // doesn't add it again this run
    static constexpr const char *baseline_expired_tag = "baseline-expired";
    static constexpr const char *baseline_user = "user";

    // Whether a tracked device with this MAC (mac_addr::longmac) is in the baseline, for
    // rules that look at a related device.  Takes only its own lock, so it's safe to call
    // with a device locked.
    bool mac_in_baseline(uint64_t mac);

    // Queue devices as they're modified, for a consumer that only wants changed devices;
    // the consumer must drain the queue with take_modified regularly
    void enable_modified_queue(bool enable);
    // Devices modified since the last call, each once, ready to be queued again.  Takes the
    // device list lock, so no device may be locked.
    void take_modified(std::vector<std::shared_ptr<kis_tracked_device_base>>& out);

    // Independent snapshots of the all-device view. A full snapshot replaces
    // the consumer's previous state. Never take one holding a device lock.
    enum class periodic_reader : uint8_t { channels = 2, database = 4 };
    struct periodic_snapshot {
        bool full;
        std::vector<std::shared_ptr<kis_tracked_device_base>> devices;
        std::vector<device_key> removed;
    };
    periodic_snapshot take_periodic_changes(periodic_reader reader, bool force_full = false);
    void record_view_change(kis_tracked_device_base& device);

    // Check the device rules against a device the user just named or tagged
    void recheck_rules(std::shared_ptr<kis_tracked_device_base> in_dev);

    // CLI extension
    static void usage(const char *name);

    void lock_devicelist();
    void unlock_devicelist();

    std::shared_ptr<kis_tracked_rrd<> > get_packets_rrd() {
        return packets_rrd;
    }

    // Database API
    virtual int database_upgrade_db() override;
    virtual void database_close() override;

    // Store all devices to the database
    virtual void databaselog_write_devices();

    // Store every device, changed or not, such as into a new kismetdb file; leaves the
    // regular device log's bookkeeping alone
    void databaselog_write_all_devices();

    // View API
    virtual bool add_view(std::shared_ptr<device_tracker_view> in_view);
    virtual void remove_view(const std::string& in_view_id);

    virtual void new_view_device(std::shared_ptr<kis_tracked_device_base> in_device);
    virtual void update_view_device(std::shared_ptr<kis_tracked_device_base> in_device);
    // Packet tracking adds seen-by records through inc_seenby_count. Other callers
    // may have changed the map directly and use update_view_device to recheck all views.
    void update_packet_views(const std::shared_ptr<kis_tracked_device_base>& device);
    virtual void remove_view_device(std::shared_ptr<kis_tracked_device_base> in_device);

    // Get phy views
    std::shared_ptr<device_tracker_view> get_phy_view(int in_phy);

    // The view of every device, kept whatever the view options; null before deferred startup
    std::shared_ptr<device_tracker_view> get_all_view();

    // Devices tracked for a phy, whether or not phy views are kept; takes the device list lock
    size_t count_phy_devices(int in_phy);

    // Get a cached simple type, such as "Wi-Fi" or "BTLE", which logs and filters work on;
    // use this to de-dup thousands of devices of the same types.
    device_simple_type get_cached_devicetype(const std::string& type);

    // Get a cached display type, such as "Wi-Fi AP" or "Apple Watch", shown as the device
    // type.  With a simple type, the name is also registered as a type for new devices:
    // update_common_device with "Wi-Fi AP" makes a "Wi-Fi" device shown as "Wi-Fi AP".
    device_display_type get_cached_display_type(const std::string& display,
            const std::string& simple = "");

    // Register a name for new devices which only stands for a simple type, such as
    // "Bluetooth Device" for "Bluetooth"; devices made with it are shown as the simple type
    void register_type_alias(const std::string& name, const std::string& simple);

    // Get a cached phyname; use this to de-dup thousands of devices phynames
    std::shared_ptr<tracker_element_string> get_cached_phyname(const std::string& phyname);

    // Expose to devicelist mutex for external batch locking
    kis_mutex& get_devicelist_mutex() {
        return devicelist_mutex;
    }

protected:
    std::atomic<range_tracker *> range{nullptr};

    std::shared_ptr<entry_tracker> entrytracker;
    std::shared_ptr<packet_chain> packetchain;
    std::shared_ptr<event_bus> eventbus;
    std::shared_ptr<alert_tracker> alertracker;
    std::shared_ptr<time_tracker> timetracker;
    std::shared_ptr<stream_tracker> streamtracker;

    void timetracker_event(int eventid);

    // Drop a device marked removed from the maps and views; needs the device list lock
    void forget_device(const std::shared_ptr<kis_tracked_device_base>& d);

	// Common classifier for keeping phy counts
	int common_tracker(const std::shared_ptr<kis_packet>&);

    unsigned long new_datasource_evt_id, new_device_evt_id;

    int packetchain_common_id, packetchain_tracking_done_id;

    std::shared_ptr<device_tracker_view> all_view;

    // Map of seen-by views
    bool map_seenby_views;
    ankerl::unordered_dense::map<uuid, std::shared_ptr<device_tracker_view>> seenby_view_map;

    // Map of phy views
    bool map_phy_views;
    ankerl::unordered_dense::map<int, std::shared_ptr<device_tracker_view>> phy_view_map;

    // Base IDs for tracker components
    int device_list_base_id, device_base_id;
    int device_summary_base_id;
    int device_update_required_id, device_update_timestamp_id;

    // Names of a device's ephemeral tags, present only on devices that have one
    int ephemeral_tags_id;
    // With the device locked: whether a tag is ephemeral, and marking it either way
    bool tag_is_ephemeral(kis_tracked_device_base *dev, const std::string& tag);
    void mark_ephemeral(kis_tracked_device_base *dev, const std::string& tag, bool ephemeral);

    // The in-memory half of a tag change, and whether it was refused, needs nothing more,
    // or needs saving to the database
    enum class tag_result : uint8_t { refused, memory, save };
    tag_result set_tag_memory(const std::shared_ptr<kis_tracked_device_base>& dev,
            const std::string& tag, const std::string& content, bool ephemeral);
    tag_result remove_tag_memory(const std::shared_ptr<kis_tracked_device_base>& dev,
            const std::string& tag);

    struct tag_write {
        std::string key;
        std::string tag;
        std::string content;
        bool remove;
    };
    void write_tags(const std::vector<tag_write>& writes);

    int dt_length_id, dt_filter_id, dt_draw_id;

	// Total # of packets
    std::atomic<int> num_packets{0};
	std::atomic<int> num_datapackets{0};
	std::atomic<int> num_errorpackets{0};
	std::atomic<int> num_filterpackets{0};

	// Per-phy #s of packets
    std::map<int, std::atomic<int>> phy_packets;
	std::map<int, std::atomic<int>> phy_datapackets;
	std::map<int, std::atomic<int>> phy_errorpackets;
	std::map<int, std::atomic<int>> phy_filterpackets;

    // Total packet history
    std::shared_ptr<kis_tracked_rrd<> > packets_rrd;

    // Timeout of idle devices
    int device_idle_expiration;
    int device_idle_timer;

    // Minimum number of packets a device may have to be eligible for
    // being timed out
    unsigned int device_idle_min_packets = 0;

    // Maximum number of devices
    unsigned int max_num_devices;
    unsigned int device_presize;
    int max_devices_timer;

    // Timer event for storing devices
    int device_storage_timer;

    // Timestamp for the last time we removed a device
    std::atomic<time_t> full_refresh_time;

    bool track_history_cloud;
    bool track_persource_history;

	// Common device component
	int devcomp_ref_common;

    // Packet components we add or interact with
    int pack_comp_device, pack_comp_basicdata, pack_comp_datasrc,
        pack_comp_mangleframe, pack_comp_devicetag;


    // Generic device alert based on flagged MACs
    int alert_macdevice_found_ref, alert_macdevice_lost_ref;
    // Timeouts
    int devicefound_timeout;
    int devicelost_timeout;
    // Configuration map for devices we look for
    // 1 = seen only
    // 2 = lost only
    // 3 = seen and lost
    std::map<mac_addr, unsigned int> macdevice_alert_conf_map;
    // Protects macdevice_alert_conf_map and macdevice_flagged_vec; nothing else is
    // locked while it's held
    kis_mutex macdevice_mutex;
    // Timeout event
    int macdevice_alert_timeout_timer;
    // Trigger event called to see if we need to alert devices have
    // stopped transmitting
    void macdevice_timer_event();
    // Devices we've flagged for timeout alerts
    std::vector<std::shared_ptr<kis_tracked_device_base>> macdevice_flagged_vec;

    // Signal threshold
    int device_location_signal_threshold;

	// Tracked devices
    device_map_t tracked_map;

    // Entries of tracked_map per phy id; changed with it, under the device list lock
    ankerl::unordered_dense::map<int, size_t> phy_device_counts;

    // MAC address lookups are incredibly expensive from the webui if we don't
    // track by map; in theory multiple objects in different PHYs could have the
    // same MAC so it's not a simple 1:1 map
    std::multimap<mac_addr, std::shared_ptr<kis_tracked_device_base> > tracked_mac_multimap;

    // Source of kis_internal_id: unique, never reused, and increasing, so it orders
    // devices by creation and pair locks; under the device list lock
    uint64_t next_device_id = 0;

    // List of views using new API as we transition the rest to the new API; modified
    // under the device list lock
    std::shared_ptr<tracker_element_vector> view_vec;

    // Copy of view_vec rebuilt whenever it changes, so per-packet view updates can walk
    // the views without holding a lock that would order before device locks
    using view_list = std::vector<std::shared_ptr<tracker_element>>;
    using view_snapshot_t = std::shared_ptr<const view_list>;
    kis_mutex view_snapshot_mutex;
    view_snapshot_t view_snapshot;
    view_snapshot_t regular_view_snapshot;

    view_snapshot_t get_view_snapshot(bool include_fixed = true) {
        kis_lock_guard<kis_mutex> lk(view_snapshot_mutex, "device_tracker view snapshot");
        return include_fixed ? view_snapshot : regular_view_snapshot;
    }

    // Caller holds the device list lock
    void rebuild_view_snapshot() {
        auto v = std::make_shared<view_list>(view_vec->begin(), view_vec->end());
        auto regular = std::make_shared<view_list>();
        for (const auto& i : *v) {
            if (!static_cast<device_tracker_view *>(i.get())->fixed_membership)
                regular->push_back(i);
        }
        kis_lock_guard<kis_mutex> lk(view_snapshot_mutex, "device_tracker view snapshot");
        view_snapshot = v;
        regular_view_snapshot = regular;
    }

    std::shared_ptr<kis_tracked_device_base> update_common_device_impl(
            const mac_addr& in_mac, kis_phy_handler *phy,
            const std::shared_ptr<kis_packet>& in_pack, unsigned int in_flags,
            const std::string& in_basic_type, bool& new_device, kis_device_lock& held_lock,
            bool *freq_changed);

    // Common device update for a device the caller has locked; returns update_device_radio's
    bool update_common_device_locked(const std::shared_ptr<kis_tracked_device_base>& device,
            const mac_addr& in_mac, const std::shared_ptr<kis_packet>& in_pack,
            unsigned int in_flags, bool new_device);

    using shared_con = std::shared_ptr<kis_net_beast_httpd_connection>;
    std::shared_ptr<tracker_element> multimac_endp_handler(shared_con con);
    std::shared_ptr<tracker_element> all_phys_endp_handler(shared_con con);

    int phy_phyentry_id, phy_phyname_id, phy_devices_count_id, 
        phy_packets_count_id, phy_phyid_id;

    // Multikey endpoint
    std::shared_ptr<tracker_element> multikey_endp_handler(shared_con con, bool as_object);

	// Registered PHY types
	int next_phy_id;
    ankerl::unordered_dense::map<int, std::unique_ptr<kis_phy_handler>> phy_handler_map;
    kis_shared_mutex phy_mutex;

    // New multimutex primitive
    kis_mutex devicelist_mutex;

    kis_mutex storing_mutex;
    std::atomic<bool> devices_storing{false};

    // If we log devices to the kismet database...
    int databaselog_timer;
    std::atomic<time_t> last_database_logged{0};
    std::atomic<bool> databaselog_logging{false};
    // The device log runs from its timer and from a kismetdb rotation; one pass at a time
    std::mutex databaselog_pass_mutex;

    // Do we constrain memory by not tracking RRD data?
    bool ram_no_rrd;

    // Handle new datasources and create endpoints for them
    void handle_new_datasource_event(std::shared_ptr<eventbus_event> evt);

    // Handle a new device & add it to views, trigger alerts, etc
    void handle_new_device_event(std::shared_ptr<eventbus_event> evt);

    // Insert a device directly into the records
    void add_device(std::shared_ptr<kis_tracked_device_base> device);

    // Stored name and tags for a device key, looked up before a device is created so the
    // queries don't run under the device list lock
    struct stored_device_info {
        bool has_name = false;
        std::string name;
        std::vector<std::pair<std::string, std::string>> tags;
    };

    void lookup_stored_name(const std::string& keystring, stored_device_info& info);
    void lookup_stored_tags(const std::string& keystring, stored_device_info& info);

    // Tracked devices in the baseline, by MAC; a MAC on several phys counts once for each.
    // A leaf lock: nothing else is taken while it's held.
    kis_mutex baseline_mac_mutex;
    std::unordered_map<uint64_t, uint32_t> baseline_macs;
    void count_baseline(const mac_addr& mac, bool add);

    // Stored name and tag queries run for every new device, so they're prepared once
    // per database handle; ds_mutex must be held, and they're finalized before the
    // handle is closed
    sqlite3_stmt *stored_name_stmt = nullptr;
    sqlite3_stmt *stored_tags_stmt = nullptr;
    sqlite3 *stored_stmt_db = nullptr;

    sqlite3_stmt *get_stored_stmt(sqlite3_stmt*& stmt, const char *sql);
    void finalize_stored_stmts();

    // Cached simple types
    std::map<std::string, device_simple_type> device_type_cache;
    kis_mutex device_type_cache_mutex;

    // Cached shown types, and the names new devices can be made with which map to a simple
    // type and display type; under device_type_cache_mutex
    std::map<std::string, std::shared_ptr<tracker_element_string>> display_type_cache;
    struct new_device_type {
        device_simple_type simple;
        std::shared_ptr<tracker_element_string> display;
    };
    std::map<std::string, new_device_type> new_device_types;

    device_simple_type get_cached_devicetype_nl(const std::string& type);
    std::shared_ptr<tracker_element_string> get_cached_shown_type_nl(const std::string& type);
    new_device_type resolve_new_device_type(const std::string& name);

    // Cached phyname map
    std::map<std::string, std::shared_ptr<tracker_element_string>> device_phy_name_cache;
    kis_mutex device_phy_name_cache_mutex;

    std::shared_ptr<kis_tracked_device_base> device_builder;

    // Under the device list mutex.  Last, so the members before keep their offsets.
    std::vector<std::pair<unsigned long, removed_hook_t>> removed_hooks;
    unsigned long next_removed_hook_id = 1;

    // Skip the per-packet alert lookup while the monitored MAC list is empty.
    // The add endpoint sets it under macdevice_mutex before inserting the first entry;
    // the constructor sets it after loading the config list, before packets flow.
    std::atomic<bool> macdevice_alerts_active{false};
};

class devicelist_scope_locker {
public:
    devicelist_scope_locker(device_tracker *in_tracker) {
        in_tracker->lock_devicelist();
        tracker = in_tracker;
    }

    devicelist_scope_locker(std::shared_ptr<device_tracker> in_tracker) {
        in_tracker->lock_devicelist();
        sharedtracker = in_tracker;
        tracker = NULL;
    }

    ~devicelist_scope_locker() {
        if (tracker != NULL)
            tracker->unlock_devicelist();
        else if (sharedtracker != NULL)
            sharedtracker->unlock_devicelist();
    }

private:
    device_tracker *tracker;
    std::shared_ptr<device_tracker> sharedtracker;
};

struct pcapng_devicetracker_accept_ftor {
    pcapng_devicetracker_accept_ftor(device_key in_devkey) :
		devkey{in_devkey} {
            auto packetchain = Globalreg::fetch_mandatory_global_as<packet_chain>();
			pack_comp_device = packetchain->register_packet_component("DEVICE");
        }

    bool operator()(std::shared_ptr<kis_packet> in_pack) {
		const auto devinfo = in_pack->fetch<kis_tracked_device_info>(pack_comp_device);

		if (devinfo == nullptr)
			return false;

		for (const auto& dri : devinfo->devrefs) {
			if (dri.second->get_key() == devkey)
				return true;
		}

		return false;
    }

	int pack_comp_device;
	device_key devkey;
};

#endif

