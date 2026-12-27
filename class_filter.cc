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

#include <limits>

#include "fmt.h"
#include "class_filter.h"
#include "util.h"
#include "devicetracker.h"

namespace {
    // A route parameter; empty when missing, which the phy name check refuses
    std::string uri_param(kis_net_beast_httpd_connection& con, const std::string& key) {
        const auto k = con.uri_params().find(key);
        return k == con.uri_params().end() ? std::string{} : k->second;
    }
}

class_filter::class_filter(const std::string& in_id, const std::string& in_description,
        const std::string& in_type) :
    tracker_component() {

    mutex.set_name("classfilter");

    register_fields();
    reserve_fields(nullptr);

    set_filter_id(in_id);
    set_filter_description(in_description);
    set_filter_type(in_type);

    set_filter_default(false);

    base_uri = fmt::format("/filters/class/{}", in_id);

    auto url = fmt::format("{}/filter", base_uri);

    auto httpd = Globalreg::fetch_mandatory_global_as<kis_net_beast_httpd>();

    httpd->register_route(url, {"GET", "POST"}, httpd->RO_ROLE, {},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this, url](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    return self_endp_handler();
                }, mutex));

    auto posturl = fmt::format("{}/set_default", base_uri);

    httpd->register_route(posturl, {"POST"}, httpd->LOGON_ROLE, {"cmd"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this, posturl](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    return default_set_endp_handler(con);
                }, mutex));
}

void class_filter::default_set_endp_handler(std::shared_ptr<kis_net_beast_httpd_connection> con) {
    std::ostream stream(&con->response_stream());

    set_filter_default(mac_filter_parse_default(con->json()));
    stream << "Default filter: " << get_filter_default() << "\n";
}

void class_filter::build_self_content(std::shared_ptr<tracker_element_map> content) {
    content->insert(filter_id);
    content->insert(filter_description);
    content->insert(filter_type);
    content->insert(filter_default);
}

class_filter_mac_addr::class_filter_mac_addr(const std::string& in_id, const std::string& in_description) :
    class_filter(in_id, in_description, "mac_addr") {

        register_fields();
        reserve_fields(nullptr);

        devicetracker = Globalreg::fetch_mandatory_global_as<device_tracker>();

        eventbus = Globalreg::fetch_mandatory_global_as<event_bus>();
        eb_id = 
            eventbus->register_listener(device_tracker::event_new_phy(),
                    [this](std::shared_ptr<eventbus_event> evt) {
                    update_phy_map(evt);
                    });

    // Set and clear endpoints
    auto seturl = fmt::format("/filters/class/{}/:phyname/set_filter", get_filter_id());
    auto remurl = fmt::format("/filters/class/{}/:phyname/remove_filter", get_filter_id());

    auto httpd = Globalreg::fetch_mandatory_global_as<kis_net_beast_httpd>();

    httpd->register_route(seturl, {"POST"}, httpd->LOGON_ROLE, {"cmd"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this, seturl](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    return edit_endp_handler(con);
                }, mutex));

    httpd->register_route(remurl, {"POST"}, httpd->LOGON_ROLE, {"cmd"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this, seturl](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    return remove_endp_handler(con);
                }, mutex));
}

class_filter_mac_addr::~class_filter_mac_addr() {
    if (eventbus != nullptr) 
        eventbus->remove_listener(eb_id);
}

void class_filter_mac_addr::set_filter(mac_addr in_mac, const std::string& in_phy, bool value) {
    set_filters({{in_mac, value}}, in_phy);
}

void class_filter_mac_addr::remove_filter(mac_addr in_mac, const std::string& in_phy) {
    remove_filters({in_mac}, in_phy);
}

mac_filter_entries *class_filter_mac_addr::known_map(int in_phy_id, const std::string& in_phy_name,
        bool in_create) {
    auto known = phy_mac_filter_map.find(in_phy_id);
    auto unknown = unknown_phy_mac_filter_map.find(in_phy_name);

    if (unknown != unknown_phy_mac_filter_map.end()) {
        if (known == phy_mac_filter_map.end())
            known = phy_mac_filter_map.emplace(in_phy_id, mac_filter_entries{}).first;

        known->second.merge(unknown->second);
        unknown_phy_mac_filter_map.erase(unknown);
    }

    if (known == phy_mac_filter_map.end()) {
        if (!in_create)
            return nullptr;

        known = phy_mac_filter_map.emplace(in_phy_id, mac_filter_entries{}).first;
    }

    return &known->second;
}

void class_filter_mac_addr::set_filters(const std::vector<std::pair<mac_addr, bool>>& in_entries,
        const std::string& in_phy) {
    if (in_entries.empty())
        return;

    kis_lock_guard<kis_mutex> lk(mutex, "class_filter_mac_addr set_filters");

    // Build the tracked version of the record, building any containers we need along the way, this
    // always gets built even for unknown phys
    auto tracked_phy_key = filter_phy_block->find(in_phy);
    std::shared_ptr<tracker_element_macfilter_map> tracked_mac_map;

    if (tracked_phy_key == filter_phy_block->end()) {
        tracked_mac_map = std::make_shared<tracker_element_macfilter_map>(filter_sub_mac_id);
        filter_phy_block->insert(in_phy, tracked_mac_map);
    } else {
        tracked_mac_map = tracker_element::safe_cast_as<tracker_element_macfilter_map>(tracked_phy_key->second);
    }

    for (const auto& [m, v] : in_entries) {
        if (mac_filter_is_phy_wide(m)) {
            auto tracked_wide_key = filter_phy_wide->find(in_phy);

            if (tracked_wide_key == filter_phy_wide->end()) {
                auto tracked_value = std::make_shared<tracker_element_uint8>(filter_sub_value_id);
                tracked_value->set(v);
                filter_phy_wide->insert(in_phy, tracked_value);
            } else {
                tracker_element::safe_cast_as<tracker_element_uint8>(tracked_wide_key->second)->set(v);
            }

            continue;
        }

        auto tracked_mac_key = tracked_mac_map->find(m);

        if (tracked_mac_key == tracked_mac_map->end()) {
            auto tracked_value = std::make_shared<tracker_element_uint8>(filter_sub_value_id);
            tracked_value->set(v);
            tracked_mac_map->insert(m, tracked_value);
        } else {
            tracker_element::safe_cast_as<tracker_element_uint8>(tracked_mac_key->second)->set(v);
        }
    }

    auto phy = devicetracker->fetch_phy_handler_by_name(in_phy);

    // Cached by name until the phy registers
    if (phy == nullptr) {
        unknown_phy_mac_filter_map[in_phy].set(in_entries);
        return;
    }

    known_map(phy->fetch_phy_id(), in_phy, true)->set(in_entries);
}

void class_filter_mac_addr::remove_filters(const std::vector<mac_addr>& in_macs, const std::string& in_phy) {
    if (in_macs.empty())
        return;

    kis_lock_guard<kis_mutex> lk(mutex, "class_filter_mac_addr remove_filters");

    // Remove it from the tracked version we display
    auto tracked_phy_key = filter_phy_block->find(in_phy);
    if (tracked_phy_key != filter_phy_block->end()) {
        auto tracked_mac_map = tracker_element::safe_cast_as<tracker_element_macfilter_map>(tracked_phy_key->second);

        for (const auto& m : in_macs) {
            if (mac_filter_is_phy_wide(m))
                continue;

            auto tracked_mac_key = tracked_mac_map->find(m);

            if (tracked_mac_key != tracked_mac_map->end())
                tracked_mac_map->erase(tracked_mac_key);
        }
    }

    for (const auto& m : in_macs) {
        if (!mac_filter_is_phy_wide(m))
            continue;

        // The map's erase by key doesn't check for a missing key
        auto tracked_wide_key = filter_phy_wide->find(in_phy);

        if (tracked_wide_key != filter_phy_wide->end())
            filter_phy_wide->erase(tracked_wide_key);
    }

    // Remove it from the known and unknown internal tables
    auto phy = devicetracker->fetch_phy_handler_by_name(in_phy);

    if (phy == nullptr) {
        auto unknown_phy = unknown_phy_mac_filter_map.find(in_phy);

        if (unknown_phy != unknown_phy_mac_filter_map.end())
            unknown_phy->second.remove(in_macs);

        return;
    }

    auto known = known_map(phy->fetch_phy_id(), in_phy, false);

    if (known != nullptr)
        known->remove(in_macs);
}

void class_filter_mac_addr::update_phy_map(std::shared_ptr<eventbus_event> evt) {
    kis_lock_guard<kis_mutex> lk(mutex, "class_filter_mac_addr update_phy_map");

    if (unknown_phy_mac_filter_map.size() == 0)
        return;

    const auto phyname_k = 
        evt->get_event_content()->find(devicetracker->event_new_phy());

    if (phyname_k == evt->get_event_content()->end())
        return;

    auto phy = devicetracker->fetch_phy_handler_by_name(get_tracker_value<std::string>(phyname_k->second));

    if (phy == nullptr)
        return;

    // Do we have any pending filters that match this key?
    auto unknown_key = unknown_phy_mac_filter_map.find(phy->fetch_phy_name());

    if (unknown_key == unknown_phy_mac_filter_map.end())
        return;

    // Merged rather than assigned: a change that already saw the phy registered may have
    // filled its map
    known_map(phy->fetch_phy_id(), phy->fetch_phy_name(), false);
}

void class_filter_mac_addr::edit_endp_handler(std::shared_ptr<kis_net_beast_httpd_connection> con) {
    std::ostream stream(&con->response_stream());

    // Everything is checked before anything changes
    const auto phy = uri_param(*con, ":phyname");
    mac_filter_check_phy_name(phy);
    const auto entries = mac_filter_set_entries(con->json());

    set_filters(entries, phy);

    stream << "Set filter\n";
}

void class_filter_mac_addr::remove_endp_handler(std::shared_ptr<kis_net_beast_httpd_connection> con) {
    std::ostream stream(&con->response_stream());

    const auto phy = uri_param(*con, ":phyname");
    mac_filter_check_phy_name(phy);
    const auto macs = mac_filter_remove_entries(con->json());

    remove_filters(macs, phy);

    stream << "Removed filter\n";
}

bool class_filter_mac_addr::filter(mac_addr mac, unsigned int phy) {
    // Device logging waits here while a filter GET serializes under mutex; accepted, since the
    // maps are small and only an admin changes them
    kis_lock_guard<kis_mutex> lk(mutex, "class_filter_mac_addr filter");

    // Phy ids are ints; one out of that range has no entries
    if (phy > static_cast<unsigned int>(std::numeric_limits<int>::max()))
        return get_filter_default();

    auto pi = phy_mac_filter_map.find(static_cast<int>(phy));

    if (pi == phy_mac_filter_map.end())
        return get_filter_default();

    return pi->second.verdict(mac, get_filter_default());
}

std::shared_ptr<tracker_element_map> class_filter_mac_addr::self_endp_handler() {
    auto ret = std::make_shared<tracker_element_map>();
    build_self_content(ret);
    return ret;
}

void class_filter_mac_addr::build_self_content(std::shared_ptr<tracker_element_map> content) { 
    class_filter::build_self_content(content);

    content->insert(filter_phy_block);
    content->insert(filter_phy_wide);
}


