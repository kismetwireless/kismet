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

#include "fmt.h"
#include "packet_filter.h"
#include "util.h"
#include "packet.h"
#include "packetchain.h"
#include "devicetracker.h"

namespace {
    // A route parameter; empty when missing, which the checks refuse
    std::string uri_param(kis_net_beast_httpd_connection& con, const std::string& key) {
        const auto k = con.uri_params().find(key);
        return k == con.uri_params().end() ? std::string{} : k->second;
    }
}

packet_filter::packet_filter(const std::string& in_id, const std::string& in_description,
        const std::string& in_type) :
    tracker_component() {

    register_fields();
    reserve_fields(nullptr);

    set_filter_id(in_id);
    set_filter_description(in_description);
    set_filter_type(in_type);

    set_filter_default(false);

    base_uri = fmt::format("/filters/packet/{}", in_id);

    auto url = fmt::format("{}/filter", base_uri);

    auto httpd = Globalreg::fetch_mandatory_global_as<kis_net_beast_httpd>();

    httpd->register_route(url, {"GET", "POST"}, httpd->RO_ROLE, {},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    return self_endp_handler();
                }, mutex));

    auto posturl = fmt::format("{}/set_default", base_uri);

    httpd->register_route(posturl, {"POST"}, httpd->LOGON_ROLE, {"cmd"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this, posturl](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    kis_lock_guard<kis_mutex> lk(mutex, posturl);
                    return default_set_endp_handler(con);
                }));
}

void packet_filter::set_filter_default(bool in_default) {
    kis_lock_guard<kis_mutex> lk(mutex, "packet_filter set_filter_default");

    filter_default->set(in_default ? 1 : 0);
    filter_default_fast.store(in_default, std::memory_order_relaxed);
}

void packet_filter::default_set_endp_handler(std::shared_ptr<kis_net_beast_httpd_connection> con) {
    std::ostream stream(&con->response_stream());

    set_filter_default(filterstring_to_bool(con->json()["default"]));
    stream << "Default filter: " << get_filter_default() << "\n";
}

void packet_filter::build_self_content(std::shared_ptr<tracker_element_map> content) {
    content->insert(filter_id);
    content->insert(filter_description);
    content->insert(filter_type);
    content->insert(filter_default);
}

bool packet_filter::filterstring_to_bool(const std::string& str) {
    auto cstr = str_lower(str);

    if (cstr == "1")
        return true;

    if (cstr == "true")
        return true;

    if (cstr == "t")
        return true;

    if (cstr == "reject")
        return true;

    if (cstr == "deny")
        return true;

    if (cstr == "filter")
        return true;

    if (cstr == "block")
        return true;

    return false;
}

packet_filter_mac_addr::packet_filter_mac_addr(const std::string& in_id, const std::string& in_description) :
    packet_filter(in_id, in_description, "mac_addr") {

        register_fields();
        reserve_fields(nullptr);

        devicetracker = Globalreg::fetch_mandatory_global_as<device_tracker>();

        eventbus = Globalreg::fetch_mandatory_global_as<event_bus>();
        eb_id =
            eventbus->register_listener(device_tracker::event_new_phy(),
                    [this](std::shared_ptr<eventbus_event> evt) {
                    update_phy_map(evt);
                    });

    auto httpd = Globalreg::fetch_mandatory_global_as<kis_net_beast_httpd>();

    // Set and clear endpoints
    auto seturl = fmt::format("/filters/packet/{}/:phyname/:block/set_filter", get_filter_id());
    auto remurl = fmt::format("/filters/packet/{}/:phyname/:block/remove_filter", get_filter_id());

    httpd->register_route(seturl, {"POST"}, httpd->LOGON_ROLE, {"cmd"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this, seturl](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    kis_lock_guard<kis_mutex> lk(mutex, seturl);
                    return edit_endp_handler(con);
                }));

    httpd->register_route(remurl, {"POST"}, httpd->LOGON_ROLE, {"cmd"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this, seturl](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    kis_lock_guard<kis_mutex> lk(mutex, seturl);
                    return remove_endp_handler(con);
                }));

    auto packetchain = Globalreg::fetch_mandatory_global_as<packet_chain>();
}

packet_filter_mac_addr::~packet_filter_mac_addr() {
    if (eventbus != nullptr)
        eventbus->remove_listener(eb_id);
}

auto packet_filter_mac_addr::group_block(mac_filter_block in_block) -> std::map<mac_addr, bool> phy_filter_group::* {
    switch (in_block) {
        case mac_filter_block::source:
            return &phy_filter_group::filter_source;
        case mac_filter_block::destination:
            return &phy_filter_group::filter_dest;
        case mac_filter_block::network:
            return &phy_filter_group::filter_network;
        case mac_filter_block::other:
            return &phy_filter_group::filter_other;
        case mac_filter_block::any:
            return &phy_filter_group::filter_any;
    }

    return &phy_filter_group::filter_any;
}

int packet_filter_mac_addr::block_field_id(mac_filter_block in_block) const {
    switch (in_block) {
        case mac_filter_block::source:
            return filter_source_id;
        case mac_filter_block::destination:
            return filter_dest_id;
        case mac_filter_block::network:
            return filter_network_id;
        case mac_filter_block::other:
            return filter_other_id;
        case mac_filter_block::any:
            return filter_any_id;
    }

    return filter_any_id;
}

std::shared_ptr<tracker_element_macfilter_map> packet_filter_mac_addr::tracked_block(const std::string& in_phy,
        mac_filter_block in_block, bool in_create) {
    std::shared_ptr<tracker_element_map> tracked_phy_map;

    auto tracked_phy_key = filter_phy_blocks->find(in_phy);

    if (tracked_phy_key != filter_phy_blocks->end()) {
        tracked_phy_map = tracker_element::safe_cast_as<tracker_element_map>(tracked_phy_key->second);
    } else if (in_create) {
        tracked_phy_map = std::make_shared<tracker_element_map>();

        for (const auto b : mac_filter_blocks)
            tracked_phy_map->insert(std::make_shared<tracker_element_macfilter_map>(block_field_id(b)));

        filter_phy_blocks->insert(in_phy, tracked_phy_map);
    } else {
        return nullptr;
    }

    return tracked_phy_map->get_sub_as<tracker_element_macfilter_map>(block_field_id(in_block));
}

packet_filter_mac_addr::phy_filter_group *packet_filter_mac_addr::known_group(int in_phy_id,
        const std::string& in_phy_name, bool in_create) {
    auto group = phy_mac_filter_map.find(in_phy_id);
    auto unknown = unknown_phy_mac_filter_map.find(in_phy_name);

    if (unknown != unknown_phy_mac_filter_map.end()) {
        if (group == phy_mac_filter_map.end())
            group = phy_mac_filter_map.emplace(in_phy_id, phy_filter_group{}).first;

        for (const auto b : mac_filter_blocks) {
            const auto& cached = unknown->second.*group_block(b);
            (group->second.*group_block(b)).insert(cached.begin(), cached.end());
        }

        unknown_phy_mac_filter_map.erase(unknown);
    }

    if (group == phy_mac_filter_map.end()) {
        if (!in_create)
            return nullptr;

        group = phy_mac_filter_map.emplace(in_phy_id, phy_filter_group{}).first;
    }

    return &group->second;
}

void packet_filter_mac_addr::update_phy_map(std::shared_ptr<eventbus_event> evt) {
    kis_lock_guard<kis_mutex> lk(mutex, "packet_filter_mac_addr update_phy_map");

    if (unknown_phy_mac_filter_map.size() == 0)
        return;

    const auto phyname_k =
        evt->get_event_content()->find(device_tracker::event_new_phy());

    if (phyname_k == evt->get_event_content()->end())
        return;

    auto phy = devicetracker->fetch_phy_handler_by_name(get_tracker_value<std::string>(phyname_k->second));

    if (phy == nullptr)
        return;

    if (!unknown_phy_mac_filter_map.contains(phy->fetch_phy_name()))
        return;

    // Merged rather than assigned: a change that already saw the phy registered may have
    // filled its group
    std::unique_lock<std::shared_mutex> tlk(phy_mac_filter_mutex);
    known_group(phy->fetch_phy_id(), phy->fetch_phy_name(), false);
}

void packet_filter_mac_addr::set_filter(mac_addr in_mac, const std::string& in_phy,
        const std::string& in_block, bool value) {
    set_filters({{in_mac, value}}, in_phy, mac_filter_parse_block(in_block));
}

void packet_filter_mac_addr::remove_filter(mac_addr in_mac, const std::string& in_phy,
        const std::string& in_block) {
    remove_filters({in_mac}, in_phy, mac_filter_parse_block(in_block));
}

void packet_filter_mac_addr::set_filters(const std::vector<std::pair<mac_addr, bool>>& in_entries,
        const std::string& in_phy, mac_filter_block in_block) {
    if (in_entries.empty())
        return;

    kis_lock_guard<kis_mutex> lk(mutex, "packet_filter_mac_addr set_filters");

    // The tracked version is built even for phys that aren't registered yet
    auto tracked = tracked_block(in_phy, in_block, true);

    if (tracked != nullptr) {
        for (const auto& [m, v] : in_entries) {
            auto tracked_mac_key = tracked->find(m);

            if (tracked_mac_key == tracked->end()) {
                auto tracked_value = std::make_shared<tracker_element_uint8>(filter_sub_value_id);
                tracked_value->set(v);
                tracked->insert(m, tracked_value);
            } else {
                tracker_element::safe_cast_as<tracker_element_uint8>(tracked_mac_key->second)->set(v);
            }
        }
    }

    const auto block = group_block(in_block);
    auto phy = devicetracker->fetch_phy_handler_by_name(in_phy);

    // Cached by name until the phy registers
    if (phy == nullptr) {
        auto& cached = unknown_phy_mac_filter_map[in_phy].*block;

        for (const auto& [m, v] : in_entries)
            cached[m] = v;

        return;
    }

    std::unique_lock<std::shared_mutex> tlk(phy_mac_filter_mutex);

    auto& target = known_group(phy->fetch_phy_id(), in_phy, true)->*block;

    for (const auto& [m, v] : in_entries)
        target[m] = v;
}

void packet_filter_mac_addr::remove_filters(const std::vector<mac_addr>& in_macs, const std::string& in_phy,
        mac_filter_block in_block) {
    if (in_macs.empty())
        return;

    kis_lock_guard<kis_mutex> lk(mutex, "packet_filter_mac_addr remove_filters");

    auto tracked = tracked_block(in_phy, in_block, false);

    if (tracked != nullptr) {
        for (const auto& m : in_macs) {
            auto tracked_mac_key = tracked->find(m);

            if (tracked_mac_key != tracked->end())
                tracked->erase(tracked_mac_key);
        }
    }

    const auto block = group_block(in_block);
    auto phy = devicetracker->fetch_phy_handler_by_name(in_phy);

    if (phy == nullptr) {
        auto unknown = unknown_phy_mac_filter_map.find(in_phy);

        if (unknown != unknown_phy_mac_filter_map.end()) {
            for (const auto& m : in_macs)
                (unknown->second.*block).erase(m);
        }

        return;
    }

    std::unique_lock<std::shared_mutex> tlk(phy_mac_filter_mutex);

    auto group = known_group(phy->fetch_phy_id(), in_phy, false);

    if (group == nullptr)
        return;

    for (const auto& m : in_macs)
        (group->*block).erase(m);
}

void packet_filter_mac_addr::edit_endp_handler(std::shared_ptr<kis_net_beast_httpd_connection> con) {
    std::ostream stream(&con->response_stream());

    // Everything is checked before anything changes
    const auto phy = uri_param(*con, ":phyname");
    mac_filter_check_phy_name(phy);
    const auto block = mac_filter_parse_block(uri_param(*con, ":block"));
    const auto entries = mac_filter_set_entries(con->json());

    set_filters(entries, phy, block);

    stream << "set filter\n";
}

void packet_filter_mac_addr::remove_endp_handler(std::shared_ptr<kis_net_beast_httpd_connection> con) {
    std::ostream stream(&con->response_stream());

    const auto phy = uri_param(*con, ":phyname");
    mac_filter_check_phy_name(phy);
    const auto block = mac_filter_parse_block(uri_param(*con, ":block"));
    const auto macs = mac_filter_remove_entries(con->json());

    remove_filters(macs, phy, block);

    stream << "Removed filter\n";
}

bool packet_filter_mac_addr::filter_packet(std::shared_ptr<kis_packet> packet) {
    return filter_packet(packet.get());
}

bool packet_filter_mac_addr::filter_packet(const kis_packet* packet) {
    if (!packet->common_info.common_info_ok)
        return get_filter_default();

    std::shared_lock<std::shared_mutex> tlk(phy_mac_filter_mutex);

    auto phy_filter_group =
        phy_mac_filter_map.find(packet->common_info.phyid);

    if (phy_filter_group == phy_mac_filter_map.end())
        return get_filter_default();

    auto si = phy_filter_group->second.filter_source.find(packet->common_info.source);
    if (si != phy_filter_group->second.filter_source.end()) {
        return si->second;
    }

    auto di = phy_filter_group->second.filter_dest.find(packet->common_info.dest);
    if (di != phy_filter_group->second.filter_dest.end()) {
        return di->second;
    }

    auto ni = phy_filter_group->second.filter_network.find(packet->common_info.network);
    if (ni != phy_filter_group->second.filter_network.end()) {
        return ni->second;
    }

    auto oi = phy_filter_group->second.filter_other.find(packet->common_info.transmitter);
    if (oi != phy_filter_group->second.filter_other.end()) {
        return oi->second;
    }

    auto ai = phy_filter_group->second.filter_any.find(packet->common_info.source);

    if (ai == phy_filter_group->second.filter_any.end())
        ai = phy_filter_group->second.filter_any.find(packet->common_info.dest);

    if (ai == phy_filter_group->second.filter_any.end())
        ai = phy_filter_group->second.filter_any.find(packet->common_info.network);

    if (ai == phy_filter_group->second.filter_any.end())
        ai = phy_filter_group->second.filter_any.find(packet->common_info.transmitter);

    if (ai == phy_filter_group->second.filter_any.end())
        ai = phy_filter_group->second.filter_any.find(packet->common_info.dest);

    if (ai != phy_filter_group->second.filter_any.end())
        return ai->second;

    return get_filter_default();
}

std::shared_ptr<tracker_element_map> packet_filter_mac_addr::self_endp_handler() {
    auto ret = std::make_shared<tracker_element_map>();
    build_self_content(ret);
    return ret;
}

void packet_filter_mac_addr::build_self_content(std::shared_ptr<tracker_element_map> content) {
    packet_filter::build_self_content(content);

    content->insert(filter_phy_blocks);
}

