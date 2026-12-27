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

#include "config.h"

#include "packetchain.h"
#include "packet.h"
#include "trackedcomponent.h"
#include "eventbus.h"
#include "kis_net_beast_httpd.h"
#include "mac_filter_request.h"

#include <atomic>
#include <shared_mutex>

// Common packet filter mechanism which can be used in multiple locations;
// implements basic default behavior, filtering by address, and REST endpoints.
//
// Filters act on 'true' results:  Default behavior of 'true' defaults to BLOCKING packets.
// Default behavior of 'false' defaults to PASSING packets.

class packet_filter : public tracker_component {
public:
    packet_filter(const std::string& in_id, const std::string& in_description,
            const std::string& in_type);

    virtual ~packet_filter() { }

    __ProxyGet(filter_id, std::string, std::string, filter_id);
    __ProxyGet(filter_description, std::string, std::string, filter_description);
    __ProxyGet(filter_type, std::string, std::string, filter_type);

    // The packet path reads the default from an atomic copy; the tracked element is what the
    // REST API shows, and set_filter_default changes both under mutex.  Relaxed: the flag
    // publishes no other data.
    bool get_filter_default() const {
        return filter_default_fast.load(std::memory_order_relaxed);
    }
    void set_filter_default(bool in_default);

    virtual bool filter_packet(std::shared_ptr<kis_packet> packet) = 0;
    virtual bool filter_packet(const kis_packet* packet) = 0;

protected:
    bool filterstring_to_bool(const std::string& str);

    __ProxySet(filter_id, std::string, std::string, filter_id);
    __ProxySet(filter_description, std::string, std::string, filter_description);
    __ProxySet(filter_type, std::string, std::string, filter_type);

    virtual void register_fields() override {
        tracker_component::register_fields();

        register_field("kismet.packetfilter.id", "Filter ID/Endpoint", &filter_id);
        register_field("kismet.packetfilter.description", "Filter description", &filter_description);
        register_field("kismet.packetfilter.type", "Filter mechanism", &filter_type);
        register_field("kismet.packetfilter.default", "Default filter (pass/reject)", &filter_default);
    }

    kis_mutex mutex;

    std::string base_uri;

    std::shared_ptr<tracker_element_string> filter_id;
    std::shared_ptr<tracker_element_string> filter_description;
    std::shared_ptr<tracker_element_string> filter_type;
    std::shared_ptr<tracker_element_uint8> filter_default;
    std::atomic<bool> filter_default_fast{false};

    // Default endpoint
    void default_set_endp_handler(std::shared_ptr<kis_net_beast_httpd_connection> con);

    // Build the return object; subfilters must implement this to bypass class hierarchy & call
    // build_self_content
    virtual std::shared_ptr<tracker_element_map> self_endp_handler() = 0;
    // Cascading build
    virtual void build_self_content(std::shared_ptr<tracker_element_map> content);
};

// Mac-address based filter.
// Filters can be applied to 'ANY', source, destination, network, or transmitter
// (in wifi terms, source, dest, bssid, or 4mac transmitter for wds).
// Filters are true (filter/reject packet), or false (pass packet).  Packets not matched
// by any filter are passed to the default filter term.
class packet_filter_mac_addr : public packet_filter {
public:
    packet_filter_mac_addr(const std::string& in_id, const std::string& in_description);
    virtual ~packet_filter_mac_addr();

    virtual bool filter_packet(std::shared_ptr<kis_packet> packet) override;
    virtual bool filter_packet(const kis_packet* packet) override;

    // One-entry wrappers around set_filters/remove_filters, which the REST routes call;
    // subclasses override those
    virtual void set_filter(mac_addr in_mac, const std::string& in_phy,
            const std::string& in_block, bool value);
    virtual void remove_filter(mac_addr in_mac, const std::string &in_phy,
            const std::string& in_block);

    // A whole batch under one hold of each lock, so the packet path never sees part of it
    virtual void set_filters(const std::vector<std::pair<mac_addr, bool>>& in_entries,
            const std::string& in_phy, mac_filter_block in_block);
    virtual void remove_filters(const std::vector<mac_addr>& in_macs, const std::string& in_phy,
            mac_filter_block in_block);

protected:
    virtual void register_fields() override {
        packet_filter::register_fields();

		// Phy-based map
        register_field("kismet.packetfilter.macaddr.blocks_by_phy",
                "MAC address filters", &filter_phy_blocks);

        filter_sub_value_id =
            register_field("kismet.packetfilter.macaddr.value",
                    tracker_element_factory<tracker_element_uint8>(),
                    "Filter value");

        filter_source_id =
            register_field("kismet.packetfilter.macaddr.source",
                    tracker_element_factory<tracker_element_macfilter_map>(),
                    "Source address filters");

        filter_dest_id =
            register_field("kismet.packetfilter.macaddr.destination",
                    tracker_element_factory<tracker_element_macfilter_map>(),
                    "Destination address filters");

        filter_network_id =
            register_field("kismet.packetfilter.macaddr.network",
                    tracker_element_factory<tracker_element_macfilter_map>(),
                    "Network/BSSID address filters");

        filter_other_id =
            register_field("kismet.packetfilter.macaddr.other",
                    tracker_element_factory<tracker_element_macfilter_map>(),
                    "Other address filters");

        filter_any_id =
            register_field("kismet.packetfilter.macaddr.any",
                    tracker_element_factory<tracker_element_macfilter_map>(),
                    "Any matching address type");
    }

    std::shared_ptr<device_tracker> devicetracker;
	std::shared_ptr<event_bus> eventbus;
	unsigned long eb_id;

	void update_phy_map(std::shared_ptr<eventbus_event> evt);

    int filter_sub_value_id = -1, filter_source_id = -1, filter_dest_id = -1,
        filter_network_id = -1, filter_other_id = -1, filter_any_id = -1;

    // Externally exposed tracked table
    std::shared_ptr<tracker_element_string_map> filter_phy_blocks;

    struct phy_filter_group {
        std::map<mac_addr, bool> filter_source;
        std::map<mac_addr, bool> filter_dest;
        std::map<mac_addr, bool> filter_network;
        std::map<mac_addr, bool> filter_other;
        std::map<mac_addr, bool> filter_any;
    };

    // Lock order: mutex, then the device tracker's phy lookup, then phy_mac_filter_mutex.
    // filter_packet takes only the shared phy_mac_filter_mutex and the default atomic.

	// Internal fast lookup tables per-phy we use for actual filtering; read per packet
	// under a shared lock, changed under an exclusive one with mutex held
	std::map<int, struct phy_filter_group> phy_mac_filter_map;
	std::shared_mutex phy_mac_filter_mutex;
	// Internal unknown phy map for filters registered before we had a phy ID; under mutex
	std::map<std::string, struct phy_filter_group> unknown_phy_mac_filter_map;

    static std::map<mac_addr, bool> phy_filter_group::*group_block(mac_filter_block in_block);
    int block_field_id(mac_filter_block in_block) const;

    // The tracked block map shown by the REST API, created with all five blocks of the phy when
    // in_create is set; nullptr when it doesn't exist.  Needs mutex.
    std::shared_ptr<tracker_element_macfilter_map> tracked_block(const std::string& in_phy,
            mac_filter_block in_block, bool in_create);

    // The fast-table group of a registered phy, with any filters cached under its name before
    // it registered folded in (entries already in the group win); nullptr when there is none
    // and in_create is false.  Needs mutex and the exclusive phy_mac_filter_mutex.
    phy_filter_group *known_group(int in_phy_id, const std::string& in_phy_name, bool in_create);

    // Address management endpoint keyed on path
    void edit_endp_handler(std::shared_ptr<kis_net_beast_httpd_connection> con);
    void remove_endp_handler(std::shared_ptr<kis_net_beast_httpd_connection> con);

    virtual std::shared_ptr<tracker_element_map> self_endp_handler() override;
    virtual void build_self_content(std::shared_ptr<tracker_element_map> content) override;
};

