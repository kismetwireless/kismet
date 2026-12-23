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

#ifndef __DEVICETRACKER_COMPONENT_H__
#define __DEVICETRACKER_COMPONENT_H__

#include "config.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <list>
#include <map>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <pthread.h>

#include "dhcp_name.h"
#include "globalregistry.h"
#include "trackedelement.h"
#include "entrytracker.h"
#include "packet.h"
#include "uuid.h"
#include "trackedlocation.h"
#include "trackedrrd.h"
#include "packinfo_signal.h"

class kis_datasource;

enum kis_ipdata_type {
	ipdata_unknown = 0,
	ipdata_factoryguess = 1,
	ipdata_udptcp = 2,
	ipdata_arp = 3,
	ipdata_dhcp = 4,
	ipdata_group = 5
};

// New component-based ip data
class kis_tracked_ip_data : public tracker_component {
public:
    kis_tracked_ip_data();
    kis_tracked_ip_data(int in_id);
    kis_tracked_ip_data(int in_id, std::shared_ptr<tracker_element_map> e);
    kis_tracked_ip_data(const kis_tracked_ip_data *ip);

    virtual std::shared_ptr<tracker_element> clone_type() noexcept override {
        using this_t = typename std::remove_pointer<decltype(this)>::type;
        auto r = std::make_shared<this_t>(this);
        r->set_id(this->get_id());
        return r;
    }

    __Proxy(ip_type, int32_t, kis_ipdata_type, kis_ipdata_type, ip_type);
    __Proxy(ip_addr, uint64_t, uint64_t, uint64_t, ip_addr_block);
    __Proxy(ip_netmask, uint64_t, uint64_t, uint64_t, ip_netmask);
    __Proxy(ip_gateway, uint64_t, uint64_t, uint64_t, ip_gateway);

protected:
    virtual void register_fields() override;

    std::shared_ptr<tracker_element_int32> ip_type;
    std::shared_ptr<tracker_element_uint64> ip_addr_block;
    std::shared_ptr<tracker_element_uint64> ip_netmask;
    std::shared_ptr<tracker_element_uint64> ip_gateway;
};

// Component-tracker based signal data
// TODO operator overloading once rssi/dbm fixed upstream
class kis_tracked_signal_data : public tracker_component {
public:
    kis_tracked_signal_data();
    kis_tracked_signal_data(int in_id);
    kis_tracked_signal_data(int in_id, std::shared_ptr<tracker_element_map> e);
    kis_tracked_signal_data(const kis_tracked_signal_data *);

    virtual std::shared_ptr<tracker_element> clone_type() noexcept override {
        using this_t = typename std::remove_pointer<decltype(this)>::type;
        auto r = std::make_shared<this_t>(this);
        r->set_id(this->get_id());
        return r;
    }

    void append_signal(const kis_layer1_packinfo& lay1, bool update_rrd, time_t rrd_ts);
    void append_signal(const packinfo_sig_combo& in, bool update_rrd, time_t rrd_ts);

    // update_range also records the strongest signal over time; only the
    // device's own signal keeps that, not the per-datasource records
    void append_signal(const kis_layer1_packinfo *lay1, const kis_gps_packinfo *gps,
            bool update_rrd, time_t rrd_ts, bool update_range = false);

    __ProxyGet(signal_type, std::string, std::string, signal_type);

    __ProxyGet(last_signal, int32_t, int, last_signal);
    __ProxyGet(min_signal, int32_t, int, min_signal);
    __ProxyGet(max_signal, int32_t, int, max_signal);

    __ProxyGet(last_noise, int32_t, int, last_noise);
    __ProxyGet(min_noise, int32_t, int, min_noise);
    __ProxyGet(max_noise, int32_t, int, max_noise);

    __ProxyGet(maxseenrate, double, double, maxseenrate);
    __ProxyGet(encodingset, uint64_t, uint64_t, encodingset);
    __ProxyGet(carrierset, uint64_t, uint64_t, carrierset);

    __ProxyFullyDynamicTrackable(signal_min_rrd, kis_tracked_minute_rrd<kis_tracked_rrd_peak_signal_aggregator>,
                                 signal_min_rrd_id);

    __ProxyFullyDynamicTrackable(range_max_rrd, kis_tracked_rrd<kis_tracked_rrd_max_signal_aggregator>,
                                 range_max_rrd_id);

    __ProxyFullyDynamicTrackable(peak_loc, kis_tracked_location_triplet, peak_loc_id);

protected:
    virtual void register_fields() override;

    std::shared_ptr<tracker_element_int32> last_signal;
    std::shared_ptr<tracker_element_int32> last_noise;

    std::shared_ptr<tracker_element_int32> min_signal;
    std::shared_ptr<tracker_element_int32> min_noise;

    std::shared_ptr<tracker_element_int32> max_signal;
    std::shared_ptr<tracker_element_int32> max_noise;

    std::shared_ptr<tracker_element_string> signal_type;

    uint16_t peak_loc_id;

    std::shared_ptr<tracker_element_double> maxseenrate;
    std::shared_ptr<tracker_element_uint64> encodingset;
    std::shared_ptr<tracker_element_uint64> carrierset;

    // Signal record over the past minute, either rssi or dbm.  Devices
    // should not mix rssi and dbm signal reporting.
    uint16_t signal_min_rrd_id;

    // Strongest signal per second, minute, and hour, over the past day
    uint16_t range_max_rrd_id;

    void add_range_sample(double signal, time_t rrd_ts);

    int sig_type;
};

class kis_tracked_seenby_data : public tracker_component {
public:
    kis_tracked_seenby_data();
    kis_tracked_seenby_data(int in_id);
    kis_tracked_seenby_data(int in_id, std::shared_ptr<tracker_element_map> e);
    kis_tracked_seenby_data(const kis_tracked_seenby_data *);

    virtual std::shared_ptr<tracker_element> clone_type() noexcept override {
        using this_t = typename std::remove_pointer<decltype(this)>::type;
        auto r = std::make_shared<this_t>(this);
        r->set_id(this->get_id());
        return r;
    }

	void set_datasource_alias(std::shared_ptr<kis_datasource> src);

    __Proxy(first_time, uint64_t, time_t, time_t, first_time);
    __ProxySetIfEarlier(first_time, uint64_t, uint64_t, first_time);
    __Proxy(last_time, uint64_t, time_t, time_t, last_time);
    __ProxySetIfLess(last_time, uint64_t, uint64_t, last_time);
    __Proxy(num_packets, uint64_t, uint64_t, uint64_t, num_packets);
    __ProxyIncDec(num_packets, uint64_t, uint64_t, num_packets);

    __ProxyFullyDynamicTrackable(freq_khz_map, tracker_element_double_map_double, freq_khz_map_id);
    __ProxyFullyDynamicTrackable(signal_data, kis_tracked_signal_data, signal_data_id);

    void inc_frequency_count(int frequency);

protected:
    virtual void register_fields() override;

	// Leave an alias to the datasource uuid for compatibility with older parsers, even though we're going to
	// embed the entire datasource now
    std::shared_ptr<tracker_element_alias> src_uuid;

	std::shared_ptr<tracker_element_alias> datasource_alias;

    std::shared_ptr<tracker_element_uint64> first_time;
    std::shared_ptr<tracker_element_uint64> last_time;
    std::shared_ptr<tracker_element_uint64> num_packets;

    uint16_t freq_khz_map_id;
    uint16_t frequency_val_id;

    uint16_t signal_data_id;
};



// Bitfield of basic types a device is classified as.  The device may be multiple
// of these depending on the phy.  The UI will display them based on the type
// in the display filter.
//
// Generic device.  Everything is a device.  If the phy has no
// distinguishing factors for classifying it as anything else, this is
// what it gets to be.
#define KIS_DEVICE_BASICTYPE_DEVICE		0
// Access point (in wifi terms) or otherwise central coordinating device
// (if available in other PHYs)
#define KIS_DEVICE_BASICTYPE_AP			1
// Wireless client device (up to the implementor if a peer-to-peer phy
// classifies all as clients, APs, or simply devices)
#define KIS_DEVICE_BASICTYPE_CLIENT		2
// Bridged/wired client, something that isn't itself homed on the wireless
// medium
#define KIS_DEVICE_BASICTYPE_WIRED		4
// Adhoc/peer network
#define KIS_DEVICE_BASICTYPE_PEER		8
// Common mask of client types
#define KIS_DEVICE_BASICTYPE_CLIENTMASK	6

// Basic encryption types
#define KIS_DEVICE_BASICCRYPT_NONE		0
#define KIS_DEVICE_BASICCRYPT_ENCRYPTED	(1 << 1)
// More detailed encryption data if available
#define KIS_DEVICE_BASICCRYPT_L2		(1 << 2)
#define KIS_DEVICE_BASICCRYPT_L3		(1 << 3)
#define KIS_DEVICE_BASICCRYPT_WEAKCRYPT	(1 << 4)
#define KIS_DEVICE_BASICCRYPT_DECRYPTED	(1 << 5)

// device_mutex is not recursive; each thread records the devices it holds so that nested
// locking (such as serializing a device inside a locked device worker) doesn't deadlock
struct kis_device_lock_entry {
    const void *device;
    unsigned int depth;
    bool shared;
    // The device list lock was taken on behalf of this device
    bool list_locked;
};

inline thread_local std::vector<kis_device_lock_entry> kis_device_locks_held;

// Lock order is the device list, then devices, then views.  Going backwards is reported
// once per site; set KISMET_LOCK_ORDER_ABORT to abort instead so tests fail loudly.
inline thread_local unsigned int kis_view_locks_held = 0;

// The device tracker's device list lock, set by the device tracker
inline kis_mutex *kis_devicelist_mutex = nullptr;

inline bool kis_devicelist_owned() {
    return kis_devicelist_mutex != nullptr && kis_devicelist_mutex->owned_by_this_thread();
}

class kis_tracked_device_base;

// Each consumer clears its own bit when it takes a snapshot. Repeated packets
// for an already queued device don't need the queue lock.
inline std::atomic<uint8_t> kis_device_mod_mask{0};
inline std::atomic<void (*)(kis_tracked_device_base *)> kis_device_mod_hook{nullptr};

inline void kis_lock_order_violation(const char *what, std::atomic<bool>& reported) {
    static const bool abort_on_violation = getenv("KISMET_LOCK_ORDER_ABORT") != nullptr;

    if (!reported.exchange(true))
        fprintf(stderr, "LOCK ORDER VIOLATION: %s\n", what);

    if (abort_on_violation)
        abort();
}

// Call before acquiring the device list lock; re-locking a list lock this thread already
// holds is not a violation
#define KIS_CHECK_NO_DEVICE_LOCKS(where) \
    do { \
        if ((!kis_device_locks_held.empty() || kis_view_locks_held != 0) && !kis_devicelist_owned()) { \
            static std::atomic<bool> kis_lock_order_reported{false}; \
            kis_lock_order_violation(where " takes the device list while holding a device or view lock", \
                    kis_lock_order_reported); \
        } \
    } while (0)

// A simple type from device_tracker::get_cached_devicetype, such as "Wi-Fi" or "BTLE": the
// simple type field, and the same name as the shown type for devices without a more
// specific one.  Both are shared per name.
struct device_simple_type {
    std::shared_ptr<tracker_element_string> simple;
    std::shared_ptr<tracker_element_string> shown;
};

// A shown type from device_tracker::get_cached_display_type, such as "Wi-Fi AP" or
// "Apple Watch"
struct device_display_type {
    std::shared_ptr<tracker_element_string> type;

    explicit operator bool() const {
        return type != nullptr;
    }

    bool operator==(const device_display_type& o) const {
        return type == o.type;
    }
};

// Base of all device tracking under the new trackerentry system
class kis_tracked_device_base : public tracker_component {
public:
    kis_tracked_device_base() :
        tracker_component() {
        register_fields();
        reserve_fields(NULL);
        device_mutex.set_name("device");
    }

    kis_tracked_device_base(int in_id) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(NULL);
        device_mutex.set_name("device");
    }

    kis_tracked_device_base(int in_id, std::shared_ptr<tracker_element_map> e) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(e);
        device_mutex.set_name("device");
    }

    kis_tracked_device_base(const kis_tracked_device_base *p) :
        tracker_component{p} {
            device_mutex.set_name("device");
            __ImportField(key, p);
            __ImportField(macaddr, p);
            __ImportField(phyname, p);
            __ImportField(devicename, p);

            __ImportId(username_id, p);

            __ImportField(commonname, p);
            __ImportField(type_string, p);
            __ImportField(simple_type, p);
            __ImportField(basic_type_set,p );
            __ImportField(crypt_string, p);
            __ImportField(basic_crypt_set, p);
            __ImportField(first_time, p);
            __ImportField(last_time, p);
            __ImportField(mod_time, p);

            __ImportField(packets, p);
            __ImportField(rx_packets, p);
            __ImportField(tx_packets, p);
            __ImportField(llc_packets, p);
            __ImportField(error_packets, p);
            __ImportField(data_packets, p);
            __ImportField(crypt_packets, p);
            __ImportField(filter_packets, p);


            __ImportField(datasize, p);

            __ImportId(packets_rrd_id, p);
            __ImportId(data_rrd_id, p);

            __ImportId(packets_tx_rrd_id, p);
            __ImportId(packets_rx_rrd_id, p);

            __ImportField(channel, p);
            __ImportField(frequency, p);

            __ImportId(signal_data_id, p);

            __ImportField(freq_khz_map, p);
            __ImportField(manuf, p);
            __ImportField(alert, p);

            __ImportId(tag_map_id, p);
            __ImportId(tag_entry_id, p);

            __ImportId(location_id, p);

            __ImportField(seenby_map, p);

            __ImportId(frequency_val_id, p);
            __ImportId(seenby_val_id, p);

            __ImportField(related_devices_map, p);
            __ImportId(related_device_group_id, p);

            __ImportId(location_cloud_id, p);

            __ImportId(reported_location_id, p);
            __ImportId(reported_location_cloud_id, p);

            reserve_fields(nullptr);
        }

    virtual ~kis_tracked_device_base() { }

    virtual uint32_t get_signature() const override {
        return adler32_checksum("kis_tracked_device_base");
    }

    static uint32_t get_static_signature() {
        return adler32_checksum("kis_tracked_device_base");
    }

    virtual std::shared_ptr<tracker_element> clone_type() noexcept override {
        using this_t = typename std::remove_pointer<decltype(this)>::type;
        auto r = std::make_shared<this_t>(this);
        r->set_id(this->get_id());
        return r;
    }

    __Proxy(key, device_key, device_key, device_key, key);
    __ProxyL(macaddr, mac_addr, mac_addr, mac_addr, macaddr,
            [this](mac_addr m) -> bool {

            // Only set the mac as the common name to the mac if it's empty
            if (get_commonname() == "")
                set_commonname(m.mac_to_string());

            return true;

            });

    // __Proxy(phyname, std::string, std::string, std::string, phyname);
    __ProxySwappingTrackable(phyname, tracker_element_string, phyname);
    __ProxyGet(phyname, std::string, std::string, phyname);

    int get_phyid() const {
        return phy_id;
    }

    void set_phyid(int id) {
        phy_id = id;
        view_membership_changed.store(true, std::memory_order_release);
    }

    // Written out rather than __ProxyL, which stores the value before its lambda runs
    inline shared_tracker_element get_tracker_devicename() {
        return (std::shared_ptr<tracker_element>) devicename;
    }

    inline std::string get_devicename() const {
        return get_tracker_value<std::string>(devicename);
    }

    // Any name a phy sets replaces a DHCP name, except a blank one (a hidden SSID), which
    // isn't a name and leaves the DHCP name in place
    inline bool set_devicename(const std::string& in) {
        if (dhcp_name_src != dhcp_name::source::none) {
            if (dhcp_name::blank(in))
                return true;

            drop_dhcp_name();
        }

        set_tracker_value<std::string>(devicename, in);

        if (in == "")
            return true;

        // Override the common name if there's no username
        if (has_username()) {
            if (get_username() == "")
                set_commonname(in);
        } else {
            set_commonname(in);
        }

        return true;
    }

    inline void set_only_devicename(const std::string& in) {
        set_tracker_value<std::string>(devicename, in);
    }

    // A cleared user name puts the device or MAC name back
    __ProxyDynamicL(username, std::string, std::string, std::string, username, username_id,
            [this](const std::string&) -> bool {
            reset_commonname();
            return true;
            });

    __Proxy(commonname, std::string, std::string, std::string, commonname);

    // Names from the device's own DHCP messages.  One is shown only while the device has no
    // real name (none, blank, or its own MAC address); any non-blank name set with
    // set_devicename replaces it.  While shown, the device carries
    // kismet.device.base.name_source ("dhcp") and kismet.device.base.name_time (the message's
    // packet time).  Called under the device lock.
    // True when the name or its time changed.
    bool update_dhcp_name(const dhcp_name::candidate& c);

    // The DHCP name of the Ethernet record linked to this Wi-Fi record (entity linking), with
    // that record's name time; name_source is then "linked_dhcp".  The caller decides with
    // dhcp_name::decide_inherit under the device lock.
    void set_linked_dhcp_name(std::string_view name, int64_t ts);

    // Drop an inherited name: no name, and the common name back to the user name or the MAC
    void clear_linked_dhcp_name();

    // The common name from the current user name, device name and MAC (dhcp_name::common_name)
    void reset_commonname();

    // A name the device gives itself (SSID, Bluetooth name...) or a phy set, as opposed to
    // none, a blank name, a DHCP name, or its own MAC address
    bool has_real_name() const;

    dhcp_name::source get_dhcp_name_source() const {
        return dhcp_name_src;
    }

    // Packet time of the DHCP name, 0 without one
    int64_t get_dhcp_name_time() const;

    // The name source and time fields, registered once at startup by the device tracker
    static void register_name_fields(entry_tracker *et);

    // try to return the "most appropriate" name for printing that a message came from this
    // device.  user attached names are the most likely, then descend down the list
    const std::string& get_most_apt_name() {
        if (has_username()) {
            if (username->length() != 0) {
                return username->get();
            }
        }

        if (devicename->length() != 0) {
            return devicename->get();
        }

        return commonname->get();
    }

    __Proxy(basic_type_set, uint64_t, uint64_t, uint64_t, basic_type_set);
    __ProxyBitset(basic_type_set, uint64_t, basic_type_set);

    // Wired is only inferred from bridged traffic, so any sign of a radio (client or AP)
    // clears it and keeps it from being set again; the result doesn't depend on the order
    // packets are processed in
    void bitset_basic_type_radio(uint64_t in_bits) {
        bitset_basic_type_set(in_bits);
        bitclear_basic_type_set(KIS_DEVICE_BASICTYPE_WIRED);
    }

    void bitset_basic_type_wired() {
        if (!(get_basic_type_set() & (KIS_DEVICE_BASICTYPE_CLIENT | KIS_DEVICE_BASICTYPE_AP)))
            bitset_basic_type_set(KIS_DEVICE_BASICTYPE_WIRED);
    }

    // The type the device is shown as, such as "Wi-Fi AP" or "Apple Watch", or its simple
    // type when nothing more specific is known
    __ProxyGet(type_string, std::string, std::string, type_string);

    // The phy's basic classification, such as "Wi-Fi" or "BTLE", which logs, filters and
    // phy views work on
    __ProxyGet(simple_type, std::string, std::string, simple_type);

    void set_simple_type(const device_simple_type& in) {
        if (simple_type == in.simple)
            return;

        const bool shown_simple = !has_display_type();

        swap_type_element(simple_type, in.simple);

        if (shown_simple)
            swap_type_element(type_string, in.shown);
    }

    bool has_display_type() const {
        return type_string->get() != simple_type->get();
    }

    // The shown type, when it is more specific than the simple type
    device_display_type get_display_type() const {
        if (!has_display_type())
            return {};
        return device_display_type{type_string};
    }

    // Show a more specific type; an empty one shows the simple type again
    void set_display_type(const device_display_type& in) {
        if (in.type == nullptr) {
            if (has_display_type())
                swap_type_element(type_string, shown_simple_type());
            return;
        }

        swap_type_element(type_string, in.type);
    }

    std::string get_display_type_string() const {
        return type_string->get();
    }

    // Display types set by the basic type, as the type string helpers below
    void set_display_type_if(const device_display_type& in, uint64_t if_set) {
        if (get_basic_type_set() & if_set)
            set_display_type(in);
    }

    void set_display_type_ifonly(const device_display_type& in, uint64_t if_set) {
        if (get_basic_type_set() == if_set)
            set_display_type(in);
    }

    void set_display_type_ifnot(const device_display_type& in, uint64_t if_set) {
        if ((get_basic_type_set() & if_set) != if_set)
            set_display_type(in);
    }

    void set_display_type_ifnotany(const device_display_type& in, uint64_t if_set) {
        if (!(get_basic_type_set() & if_set))
            set_display_type(in);
    }

    void set_crypt_string(const std::string& string) {
        crypt_string->set(Globalreg::cache_string(string));
    }

    void set_crypt_string(const char *string) {
        crypt_string->set(Globalreg::cache_string(string));
    }

    __Proxy(basic_crypt_set, uint64_t, uint64_t, uint64_t, basic_crypt_set);
    void add_basic_crypt(uint64_t in) { (*basic_crypt_set) |= in; }

    __Proxy(first_time, uint64_t, time_t, time_t, first_time);
    __ProxySetIfEarlier(first_time, uint64_t, uint64_t, first_time);
    __Proxy(last_time, uint64_t, time_t, time_t, last_time);
    __ProxySetIfLess(last_time, uint64_t, uint64_t, last_time);

    // Simple management of last modified time
    __Proxy(mod_time, uint64_t, time_t, time_t, mod_time);
    void update_modtime() {
        set_mod_time(Globalreg::globalreg->last_tv_sec);

        const auto mask = kis_device_mod_mask.load(std::memory_order_acquire);
        if ((mod_queued.load(std::memory_order_relaxed) & mask) != mask) {
            if (auto hook = kis_device_mod_hook.load(std::memory_order_acquire))
                hook(this);
        }
    }

    __Proxy(packets, uint64_t, uint64_t, uint64_t, packets);
    __ProxyIncDec(packets, uint64_t, uint64_t, packets);

    __Proxy(tx_packets, uint64_t, uint64_t, uint64_t, tx_packets);
    __ProxyIncDec(tx_packets, uint64_t, uint64_t, tx_packets);

    __Proxy(rx_packets, uint64_t, uint64_t, uint64_t, rx_packets);
    __ProxyIncDec(rx_packets, uint64_t, uint64_t, rx_packets);

    __Proxy(llc_packets, uint64_t, uint64_t, uint64_t, llc_packets);
    __ProxyIncDec(llc_packets, uint64_t, uint64_t, llc_packets);

    __Proxy(error_packets, uint64_t, uint64_t, uint64_t, error_packets);
    __ProxyIncDec(error_packets, uint64_t, uint64_t, error_packets);

    __Proxy(data_packets, uint64_t, uint64_t, uint64_t, data_packets);
    __ProxyIncDec(data_packets, uint64_t, uint64_t, data_packets);

    __Proxy(crypt_packets, uint64_t, uint64_t, uint64_t, crypt_packets);
    __ProxyIncDec(crypt_packets, uint64_t, uint64_t, crypt_packets);

    __Proxy(filter_packets, uint64_t, uint64_t, uint64_t, filter_packets);
    __ProxyIncDec(filter_packets, uint64_t, uint64_t, filter_packets);

    __Proxy(datasize, uint64_t, uint64_t, uint64_t, datasize);
    __ProxyIncDec(datasize, uint64_t, uint64_t, datasize);

    typedef kis_tracked_rrd<> rrdt;
    __ProxyFullyDynamicTrackable(packets_rrd, kis_tracked_rrd<>, packets_rrd_id);
    __ProxyFullyDynamicTrackable(tx_packets_rrd, kis_tracked_rrd<>, packets_tx_rrd_id);
    __ProxyFullyDynamicTrackable(rx_packets_rrd, kis_tracked_rrd<>, packets_rx_rrd_id);

    __ProxyFullyDynamicTrackable(location, kis_tracked_location, location_id);
    __ProxyFullyDynamicTrackable(data_rrd, rrdt, data_rrd_id);

    __Proxy(channel, std::string, std::string, std::string, channel);
    bool has_channel() const { return !channel->get().empty(); }
    __Proxy(frequency, double, double, double, frequency);

    __ProxyTrackable(manuf, tracker_element_string, manuf);
    __Proxy(manuf, std::string, std::string, std::string, manuf);

    __Proxy(num_alerts, uint32_t, unsigned int, unsigned int, alert);

    __ProxyDynamicTrackable(signal_data, kis_tracked_signal_data, signal_data,
            signal_data_id);

    __ProxyTrackable(freq_khz_map, tracker_element_double_map_double, freq_khz_map);

    void inc_frequency_count(double frequency);

    __ProxyTrackable(seenby_map, tracker_element_int_map, seenby_map);

    void inc_seenby_count(kis_datasource *source, time_t tv_sec, int frequency,
            packinfo_sig_combo *siginfo, bool update_rrd);

    void inc_seenby_count(kis_datasource *source, time_t tv_sec, int frequency,
            const kis_layer1_packinfo *lay1, const kis_gps_packinfo *gps,
            bool update_rrd);

    __ProxyDynamicTrackable(tag_map, tracker_element_string_map, tag_map, tag_map_id);

    void set_server_uuid(std::shared_ptr<tracker_element_uuid> uuid) {
        insert(uuid);
    }

    __ProxyTrackable(related_devices_map, tracker_element_string_map, related_devices_map);
    void add_related_device(const std::string& in_relationship, const device_key in_key);
    // Removes the relationship too once its last device goes; false when it wasn't there
    bool remove_related_device(const std::string& in_relationship, const device_key in_key);

    // Non-exported internal counter used for structured sorting
    uint64_t get_kis_internal_id() {
        return kis_internal_id;
    }

    void set_kis_internal_id(uint64_t in_id) {
        kis_internal_id = in_id;
    }

    // Optional location cloud
    __ProxyFullyDynamicTrackable(location_cloud, kis_location_rrd, location_cloud_id);

    // Where the device says it is, for devices that report their own position
    // (ADS-B, AIS, Remote ID...); only present on those devices.  location and
    // location_cloud always hold where kismet was when it heard the device.
    //
    // Major change to the location data (2026-10-R1, kismetdb v11): those phys
    // previously wrote the reported position into location / location_cloud.
    // Consumers that want the device's own position must read these fields.
    __ProxyFullyDynamicTrackable(reported_location, kis_tracked_location, reported_location_id);
    __ProxyFullyDynamicTrackable(reported_location_cloud, kis_location_rrd, reported_location_cloud_id);

    kis_shared_mutex device_mutex;

    static constexpr unsigned int view_membership_capacity = 128;

    // Safe default until the owning phy says otherwise
    bool requires_list_lock{true};

    // Set while devicename holds a DHCP name and the name source and time fields are present;
    // read with get_dhcp_name_source.  In the padding after requires_list_lock, so no other
    // member moves and the record doesn't grow.
    dhcp_name::source dhcp_name_src{dhcp_name::source::none};

    std::array<std::atomic<uint64_t>, view_membership_capacity / 64> view_membership{};

    std::atomic<bool> removed{false};

    std::atomic<uint8_t> mod_queued{0};

    // Recheck all, phy and source views on the first packet, when the phy or
    // sources change, and after a direct membership edit.
    std::atomic<bool> view_membership_changed{true};

    // Lock the device, or nest inside a lock this thread already holds.  An exclusive
    // request while this thread holds only a shared lock can't be satisfied and throws.
    void lock_device(bool shared) {
        for (auto& e : kis_device_locks_held) {
            if (e.device != this)
                continue;

            if (e.shared && !shared)
                throw std::runtime_error("device lock upgrade from shared to exclusive");

            e.depth++;
            return;
        }

        if (kis_view_locks_held != 0) {
            static std::atomic<bool> reported{false};
            kis_lock_order_violation("device lock acquired while holding a view lock", reported);
        }

        // Devices from phys which don't lock devices are written under the device list
        bool list_locked = false;

        if (requires_list_lock && kis_devicelist_mutex != nullptr && !kis_devicelist_owned()) {
            if (!kis_device_locks_held.empty()) {
                static std::atomic<bool> reported{false};
                kis_lock_order_violation("device list lock taken for a device while holding another device lock",
                        reported);
            }

            kis_devicelist_mutex->lock();
            list_locked = true;
        }

        if (shared)
            device_mutex.lock_shared();
        else
            device_mutex.lock();

        kis_device_locks_held.push_back({this, 1, shared, list_locked});
    }

    void unlock_device() {
        for (auto i = kis_device_locks_held.begin(); i != kis_device_locks_held.end(); ++i) {
            if (i->device != this)
                continue;

            if (--i->depth == 0) {
                const bool list_locked = i->list_locked;

                if (i->shared)
                    device_mutex.unlock_shared();
                else
                    device_mutex.unlock();

                kis_device_locks_held.erase(i);

                if (list_locked)
                    kis_devicelist_mutex->unlock();
            }

            return;
        }
    }

    // Set from the phy at creation; see kis_phy_handler::uses_device_locking
    void set_requires_list_lock(bool r) {
        requires_list_lock = r;
    }

    // Set under the device lock when the device is expired from the tracker; anything
    // holding a stale reference must look the device up again instead of updating it
    bool get_removed() const {
        return removed.load(std::memory_order_acquire);
    }

    void set_removed() {
        removed.store(true, std::memory_order_release);
    }

    // Which views hold this device, so per-packet view updates can skip the view lock when
    // membership doesn't change.  Only changed under the view's exclusive lock.
    bool in_view(unsigned int index) const {
        return (view_membership[index / 64].load(std::memory_order_acquire) >> (index % 64)) & 1;
    }

    void set_in_view(unsigned int index, bool in) {
        const auto bit = uint64_t{1} << (index % 64);

        if (in)
            view_membership[index / 64].fetch_or(bit, std::memory_order_release);
        else
            view_membership[index / 64].fetch_and(~bit, std::memory_order_release);
    }

    // Serializers hold a shared lock on the device while reading it
    virtual void pre_serialize() override {
        lock_device(true);
    }

    virtual void post_serialize() override {
        unlock_device();
    }

protected:
    virtual void register_fields() override;
    virtual void reserve_fields(std::shared_ptr<tracker_element_map> e) override;

    // Unique, meaningless, incremental ID.  Practically, this is the order
    // in which kismet saw devices; it has no purpose other than a sorting
    // key which will always preserve order - time, etc, will not.  Used for breaking
    // up long-running queries.
    uint64_t kis_internal_id;

    // Unique key
    std::shared_ptr<tracker_element_device_key> key;

    // Mac address (probably the key, but could be different)
    std::shared_ptr<tracker_element_mac_addr> macaddr;

    // Phy name
    std::shared_ptr<tracker_element_string> phyname;
    int phy_id;

    // Printable name for UI summary.  For APs could be latest SSID, for BT the UAP guess, etc.
    std::shared_ptr<tracker_element_string> devicename;

    // User name for arbitrary naming
    std::shared_ptr<tracker_element_string> username;
    int username_id;

    // Common name connected via preserialize
    std::shared_ptr<tracker_element_string> commonname;

    // Shown type ("Wi-Fi AP", "Apple Watch") and simple type ("Wi-Fi", "BTLE"); both are
    // shared per name, so they're swapped, never written
    std::shared_ptr<tracker_element_string> type_string;
    std::shared_ptr<tracker_element_string> simple_type;

    void swap_type_element(std::shared_ptr<tracker_element_string>& cvar,
            const std::shared_ptr<tracker_element_string>& in) {
        if (cvar == in || in == nullptr)
            return;
        if (cvar != nullptr)
            erase(cvar);
        insert(in);
        cvar = in;
    }

    // The shown type element for the current simple type
    std::shared_ptr<tracker_element_string> shown_simple_type() const;

    // Basic phy-neutral type for sorting and classification
    std::shared_ptr<tracker_element_uint64> basic_type_set;

    // Printable crypt string, which is set by the phy and is the best printable
    // representation of the phy crypt options.  This should be empty if the phy
    // layer hasn't added something intelligent.
    std::shared_ptr<tracker_element_string_ptr> crypt_string;

    // Bitset of basic phy-neutral crypt options
    std::shared_ptr<tracker_element_uint64> basic_crypt_set;

    // First and last seen
    std::shared_ptr<tracker_element_uint64> first_time;
    std::shared_ptr<tracker_element_uint64> last_time;
    std::shared_ptr<tracker_element_uint64> mod_time;

    // Packet counts
    std::shared_ptr<tracker_element_uint64> packets;
    std::shared_ptr<tracker_element_uint64> rx_packets;
    std::shared_ptr<tracker_element_uint64> tx_packets;
    std::shared_ptr<tracker_element_uint64> llc_packets;
    std::shared_ptr<tracker_element_uint64> error_packets;
    std::shared_ptr<tracker_element_uint64> data_packets;
    std::shared_ptr<tracker_element_uint64> crypt_packets;
    std::shared_ptr<tracker_element_uint64> filter_packets;

    std::shared_ptr<tracker_element_uint64> datasize;

    // Packets and data RRDs
    uint16_t packets_rrd_id;
    uint16_t data_rrd_id;

    uint16_t packets_rx_rrd_id;
    uint16_t packets_tx_rrd_id;

	// Channel and frequency as per PHY type
    std::shared_ptr<tracker_element_string> channel;
    std::shared_ptr<tracker_element_double> frequency;

    // Signal data
    uint16_t signal_data_id;
    std::shared_ptr<kis_tracked_signal_data> signal_data;

    // Global frequency distribution
    std::shared_ptr<tracker_element_double_map_double> freq_khz_map;

    // Manufacturer, if we're able to derive, either from OUI or
    // from other data (phy-dependent)
    std::shared_ptr<tracker_element_string> manuf;

    // Alerts triggered on this device
    std::shared_ptr<tracker_element_uint32> alert;

    // Stringmap of tags
    std::shared_ptr<tracker_element_string_map> tag_map;
    uint16_t tag_map_id;
    // Entry ID for tag map
    uint16_t tag_entry_id;

    // Location min/max/avg
    uint16_t location_id;

    // Seenby map (mapped by int16 device id)
    std::shared_ptr<tracker_element_int_map> seenby_map;
    uint16_t seenby_map_id;

    // Non-exported local value for frequency count
    uint16_t frequency_val_id;

    // Non-exported local value for seenby content
    uint16_t seenby_val_id;

    // Related devices, keyed by strings.  Each related device group is then a key map
    // presented as a vector
    std::shared_ptr<tracker_element_string_map> related_devices_map;
    uint16_t related_device_group_id;

    uint16_t location_cloud_id;

    // Device-reported position; see the proxies above, major change in 2026-10-R1
    uint16_t reported_location_id;
    uint16_t reported_location_cloud_id;

    // Erase the name source and time, before a real name replaces the DHCP name
    void drop_dhcp_name();

    // Show name as the device name and common name (unless a user name is set), not as a real name
    void show_dhcp_name(const std::string& name);

    // Set the name source and time fields for a DHCP name from src
    void set_dhcp_name_fields(dhcp_name::source src, int64_t ts);

    static inline int name_time_id = -1;
    // Shared, never written "dhcp" and "linked_dhcp" elements for every device's name source
    static inline std::shared_ptr<tracker_element_string> name_source_dhcp;
    static inline std::shared_ptr<tracker_element_string> name_source_linked;
};

// Scoped device lock that tolerates nesting within the same thread
class kis_device_lock {
public:
    // Unbound until lock(), such as when update_common_device hands back the device locked
    kis_device_lock() :
        device{nullptr} { }

    kis_device_lock(kis_tracked_device_base *device, bool shared) :
        device{device} {
        device->lock_device(shared);
    }

    kis_device_lock(const std::shared_ptr<kis_tracked_device_base>& device, bool shared) :
        kis_device_lock(device.get(), shared) { }

    ~kis_device_lock() {
        if (device != nullptr)
            device->unlock_device();
    }

    void lock(kis_tracked_device_base *in_device, bool shared) {
        if (device != nullptr)
            throw std::runtime_error("kis_device_lock already holds a device");

        in_device->lock_device(shared);
        device = in_device;
    }

    void lock(const std::shared_ptr<kis_tracked_device_base>& in_device, bool shared) {
        lock(in_device.get(), shared);
    }

    void unlock() {
        if (device != nullptr) {
            device->unlock_device();
            device = nullptr;
        }
    }

    kis_device_lock(const kis_device_lock&) = delete;
    kis_device_lock& operator=(const kis_device_lock&) = delete;

protected:
    kis_tracked_device_base *device;
};

// Exclusive lock on two devices for updates which must change both together (such as a
// client and its access point).  Devices are always locked in kis_internal_id order so
// threads locking the same pair can't deadlock; either may be null, or both the same.
class kis_device_pair_lock {
public:
    kis_device_pair_lock(const std::shared_ptr<kis_tracked_device_base>& a,
            const std::shared_ptr<kis_tracked_device_base>& b) :
        first{a.get()},
        second{b.get()} {

        if (first == second)
            second = nullptr;

        if (first == nullptr)
            std::swap(first, second);

        if (second != nullptr && second->get_kis_internal_id() < first->get_kis_internal_id())
            std::swap(first, second);

        // Holding any other device here could invert the order with another thread
        for (const auto& e : kis_device_locks_held) {
            if (e.device != first && e.device != second) {
                static std::atomic<bool> reported{false};
                kis_lock_order_violation("device pair lock taken while holding another device lock", reported);
                break;
            }
        }

        if (first != nullptr)
            first->lock_device(false);

        if (second != nullptr)
            second->lock_device(false);
    }

    ~kis_device_pair_lock() {
        if (second != nullptr)
            second->unlock_device();

        if (first != nullptr)
            first->unlock_device();
    }

    kis_device_pair_lock(const kis_device_pair_lock&) = delete;
    kis_device_pair_lock& operator=(const kis_device_pair_lock&) = delete;

protected:
    kis_tracked_device_base *first;
    kis_tracked_device_base *second;
};

// Packinfo references
class kis_tracked_device_info : public packet_component {
public:
	kis_tracked_device_info() { }

    // Which devices this packet updated; per packet, so never borrowed by a duplicate
    virtual bool unique() override { return true; }

    // We don't use mac masks here so an unordered map is safe
    std::unordered_map<mac_addr, std::shared_ptr<kis_tracked_device_base> > devrefs;
};

#endif
