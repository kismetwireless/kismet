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

#include "phy_80211_ssidtracker.h"

#include "boost_like_hash.h"
#include "phy_80211.h"
#include "timetracker.h"
#include "trackedelement_workers.h"
#include "messagebus.h"

#include <algorithm>
#include <limits>

// Devices remembered per SSID group, per role
constexpr size_t ssid_group_max_devices = 4096;

dot11_tracked_ssid_group::dot11_tracked_ssid_group(const dot11_tracked_ssid_group *p, const std::string& in_ssid, unsigned int in_ssid_len,
        size_t in_ssid_hash, unsigned int in_crypt_set) :
    tracker_component(p) {
        mutex.set_name("dot11_tracked_ssid_group internal");

        __ImportField(ssid_hash, p);
        __ImportField(ssid, p);
        __ImportField(ssid_len, p);
        __ImportField(crypt_set, p);
        __ImportField(crypt_string, p);

        __ImportField(advertising_device_map, p);
        __ImportField(responding_device_map, p);
        __ImportField(probing_device_map, p);

        __ImportField(advertising_device_len, p);
        __ImportField(responding_device_len, p);
        __ImportField(probing_device_len, p);

        __ImportField(first_time, p);
        __ImportField(last_time, p);

        reserve_fields(nullptr);

        set_ssid(in_ssid);
        set_ssid_len(in_ssid_len);
        set_crypt_set(in_crypt_set);

        auto crypt_s = kis_80211_phy::crypt_to_simple_string(in_crypt_set);
        set_crypt_string(crypt_s);

        set_ssid_hash(in_ssid_hash);
}

dot11_tracked_ssid_group::dot11_tracked_ssid_group(const dot11_tracked_ssid_group *p,
        const dot11_tracked_ssid_group& src, const snapshot& snap) :
    tracker_component(p) {
        mutex.set_name("dot11_tracked_ssid_group detached");

        __ImportField(ssid_hash, p);
        __ImportField(ssid, p);
        __ImportField(ssid_len, p);
        __ImportField(crypt_set, p);
        __ImportField(crypt_string, p);

        __ImportField(advertising_device_map, p);
        __ImportField(responding_device_map, p);
        __ImportField(probing_device_map, p);

        __ImportField(advertising_device_len, p);
        __ImportField(responding_device_len, p);
        __ImportField(probing_device_len, p);

        __ImportField(first_time, p);
        __ImportField(last_time, p);

        reserve_fields(nullptr);

        // Set once when src was created, before it was published under the tracker mutex;
        // the strings are interned, so the pointers can be shared
        ssid->set(src.ssid->get());
        crypt_string->set(src.crypt_string->get());
        set_ssid_hash(src.get_ssid_hash());
        set_ssid_len(src.get_ssid_len());
        set_crypt_set(src.get_crypt_set());

        set_first_time(snap.first_time);
        set_last_time(snap.last_time);
        set_advertising_device_len(snap.advertising_len);
        set_responding_device_len(snap.responding_len);
        set_probing_device_len(snap.probing_len);
}

void dot11_tracked_ssid_group::register_fields() {
    tracker_component::register_fields();

    register_field("dot11.ssidgroup.hash", "unique hash of ssid and encryption options", &ssid_hash);
    register_field("dot11.ssidgroup.ssid", "SSID", &ssid);
    register_field("dot11.ssidgroup.ssid_len", "Length of SSID", &ssid_len);
    register_field("dot11.ssidgroup.crypt_set", "Advertised encryption set", &crypt_set);

    register_field("dot11.ssidgroup.crypt_string", "printable encryption information", &crypt_string);

    register_field("dot11.ssidgroup.first_time", "First time seen (unix timestamp)", &first_time);
    register_field("dot11.ssidgroup.last_time", "Last time seen (unix timestamp)", &last_time);

    register_field("dot11.ssidgroup.probing_devices", "Probing device keys", &probing_device_map);
    register_field("dot11.ssidgroup.responding_devices", "Responding device keys", &responding_device_map);
    register_field("dot11.ssidgroup.advertising_devices", "Advertising device keys", &advertising_device_map);

    register_field("dot11.ssidgroup.probing_devices_len", "Number of probing devices", &probing_device_len);
    register_field("dot11.ssidgroup.responding_devices_len", "Number of responding devices", &responding_device_len);
    register_field("dot11.ssidgroup.advertising_devices_len", "Number of advertising devices", &advertising_device_len);

}

void dot11_tracked_ssid_group::reserve_fields(std::shared_ptr<tracker_element_map> e) {
    tracker_component::reserve_fields(e);

    // Treat all of these as key vectors; we serialize out the key values as a list instead of a map,
    // we just use it as a map to make lookups more efficient.
    advertising_device_map->set_as_key_vector(true);
    responding_device_map->set_as_key_vector(true);
    probing_device_map->set_as_key_vector(true);

}

void dot11_tracked_ssid_group::add_advertising_device(std::shared_ptr<kis_tracked_device_base> device) {
    kis_lock_guard<kis_mutex> lk(mutex);
    if (advertising_device_map->size() < ssid_group_max_devices)
        advertising_device_map->insert(device->get_key(), nullptr);

    if (device->get_first_time() < get_first_time() || get_first_time() == 0)
        set_first_time(device->get_first_time());

    if (device->get_last_time() > get_last_time())
        set_last_time(device->get_last_time());
}

void dot11_tracked_ssid_group::add_probing_device(std::shared_ptr<kis_tracked_device_base> device) {
    kis_lock_guard<kis_mutex> lk(mutex);
    if (probing_device_map->size() < ssid_group_max_devices)
        probing_device_map->insert(device->get_key(), nullptr);

    if (device->get_first_time() < get_first_time() || get_first_time() == 0)
        set_first_time(device->get_first_time());

    if (device->get_last_time() > get_last_time())
        set_last_time(device->get_last_time());
}

void dot11_tracked_ssid_group::add_responding_device(std::shared_ptr<kis_tracked_device_base> device) {
    kis_lock_guard<kis_mutex> lk(mutex);
    if (responding_device_map->size() < ssid_group_max_devices)
        responding_device_map->insert(device->get_key(), nullptr);

    if (device->get_first_time() < get_first_time() || get_first_time() == 0)
        set_first_time(device->get_first_time());

    if (device->get_last_time() > get_last_time())
        set_last_time(device->get_last_time());
}

phy_80211_ssid_tracker::phy_80211_ssid_tracker() {
    mutex.set_name("phy_80211_ssid_tracker");

    auto timetracker = Globalreg::fetch_mandatory_global_as<time_tracker>();

    cleanup_timer_id = -1;

    tracked_ssid_id = 
        Globalreg::globalreg->entrytracker->register_field("dot11.ssidtracker.ssid",
                tracker_element_factory<dot11_tracked_ssid_group>(),
                "Tracked SSID grouping");
    group_builder = std::make_shared<dot11_tracked_ssid_group>(tracked_ssid_id);

    ssid_vector = std::make_shared<tracker_element_vector>();

    ssid_tracking_enabled = true;

    max_ssid_groups =
        Globalreg::globalreg->kismet_config->fetch_opt_as<size_t>("dot11.ssids.max_groups", 10000);

    if (!Globalreg::globalreg->kismet_config->fetch_opt_bool("dot11.views.ssids", true)) {
        _MSG_INFO("Disabling 802.11 SSID view (dot11.views.ssids=false in configuration)");
        ssid_tracking_enabled = false;
    }

    // Always register the endpoint so we don't get a 404, it'll just return nothing if 
    // ssid tracking is disabled since we'll never populate our SSID table

    auto httpd = Globalreg::fetch_mandatory_global_as<kis_net_beast_httpd>();

    httpd->register_route("/phy/phy80211/ssids/views/ssids", {"GET", "POST"}, httpd->RO_ROLE, {},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    return ssid_endpoint_handler(con);
                }));

    httpd->register_route("/phy/phy80211/ssids/by-hash/:hash/ssid", {"GET", "POST"}, httpd->RO_ROLE, {},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    return detail_endpoint_handler(con);
                }));

}

// Over the cap, drop the least recently seen tenth so a beacon flood can't grow the
// table forever or freeze out real networks.  Called under mutex.
void phy_80211_ssid_tracker::trim_groups() {
    if (max_ssid_groups == 0 || ssid_map.size() <= max_ssid_groups)
        return;

    std::vector<std::pair<time_t, size_t>> ages;
    ages.reserve(ssid_map.size());

    for (const auto& s : ssid_map)
        ages.emplace_back(s.second->get_last_time(), s.first);

    auto drop = ssid_map.size() - (max_ssid_groups - max_ssid_groups / 10);
    std::nth_element(ages.begin(), ages.begin() + drop, ages.end());

    for (size_t i = 0; i < drop; i++)
        ssid_map.erase(ages[i].second);

    ssid_vector->clear();
    for (const auto& s : ssid_map)
        ssid_vector->push_back(s.second);
}

phy_80211_ssid_tracker::~phy_80211_ssid_tracker() {
    auto timetracker = Globalreg::fetch_mandatory_global_as<time_tracker>();

    timetracker->remove_timer(cleanup_timer_id);

}

// The last_time filter: a unix time, or a negative offset from now; 0 is no filter.  Only
// integers in time_t's range; floats and other types throw
static time_t ssid_filter_time(const nlohmann::json& j, time_t now) {
    if (j.is_number_unsigned()) {
        const auto v = j.get<uint64_t>();
        if (v > static_cast<uint64_t>(std::numeric_limits<time_t>::max()))
            throw std::runtime_error("last_time out of range");
        return static_cast<time_t>(v);
    }

    if (!j.is_number_integer())
        throw std::runtime_error("last_time must be an integer");

    const auto v = j.get<int64_t>();

    if (v >= 0) {
        if (static_cast<uint64_t>(v) > static_cast<uint64_t>(std::numeric_limits<time_t>::max()))
            throw std::runtime_error("last_time out of range");
        return static_cast<time_t>(v);
    }

    // Further back than the epoch filters nothing out
    if (now <= 0 || v <= -static_cast<int64_t>(now))
        return 0;

    return now + static_cast<time_t>(v);
}

void phy_80211_ssid_tracker::ssid_endpoint_handler(std::shared_ptr<kis_net_beast_httpd_connection> con) {
    std::ostream stream(&con->response_stream());

    auto summary_vec = std::vector<SharedElementSummary>{};
    auto rename_map = Globalreg::new_from_pool<tracker_element_serializer::rename_map>();

    time_t timestamp_min = 0;

    auto search_term = std::string{};

    auto search_paths = std::vector<std::vector<int>>{};

    auto order_field = std::vector<int>{};

    // A request without a body is null; the value() lookups below need an object
    auto& req_json = con->json();
    if (req_json.is_null())
        req_json = nlohmann::json::object();

    // find() doesn't insert into the request
    const auto regex_k = req_json.find("regex");
    const auto regex = regex_k != req_json.end() ? *regex_k : nlohmann::json{};

    std::shared_ptr<tracker_element_string_map> wrapper_elem;

    std::shared_ptr<tracker_element> transmit;

    auto length_elem = std::make_shared<tracker_element_uint64>();
    auto start_elem = std::make_shared<tracker_element_uint64>();

    auto total_sz_elem = std::make_shared<tracker_element_uint64>();
    auto filtered_sz_elem = std::make_shared<tracker_element_uint64>();
    auto max_page_elem = std::make_shared<tracker_element_uint64>();

    auto output_ssids_elem = std::make_shared<tracker_element_vector>();

    auto dt_draw_elem = std::make_shared<tracker_element_uint64>();

    try {
        // If the structured component has a 'fields' record, derive the fields simplification; we need this to
        // compute the search path so we have to implement our own copy of the code
        auto fields = con->json().value("fields", nlohmann::json::array_t{});

        for (const auto& i : fields) {
            if (i.is_string()) {
                // _MSG_DEBUG("ssid summary vec adding {}", i.get<std::string>());

                summary_vec.push_back(std::make_shared<tracker_element_summary>(i.get<std::string>()));
            } else if (i.is_array()) {
                if (i.size() != 2) 
                    throw std::runtime_error("Invalid field map, expected [field, rename]");

                summary_vec.push_back(std::make_shared<tracker_element_summary>(i[0].get<std::string>(), i[1].get<std::string>()));
            } else {
                throw std::runtime_error("Invalid field map, exected field or [field, rename]");
            }
        }

        const auto ts_k = req_json.find("last_time");
        if (ts_k != req_json.end())
            timestamp_min = ssid_filter_time(*ts_k, time(0));
    } catch (const std::runtime_error& e) {
        throw kis_net_web_request_error(fmt::format("Invalid request: {}", e.what()));
    } catch (const nlohmann::json::exception& e) {
        throw kis_net_web_request_error(fmt::format("Invalid request: {}", e.what()));
    }

    // Input fields from variables
    unsigned int in_window_start = 0;
    unsigned int in_window_len = 0;
    unsigned int in_dt_draw = 0;
    std::string in_order_column_num = "0";
    unsigned int in_order_direction = 0;

    // Parse datatables sub-data for windowing, etc
    // Extract the column number -> column fieldpath data
    auto column_number_map = con->json()["colmap"];

    auto start_k = con->http_variables().find("page");
    if (start_k != con->http_variables().end()) {
        in_window_start = string_to_n<unsigned int>(start_k->second);

        auto length_k = con->http_variables().find("length");
        if (length_k != con->http_variables().end()) {
            in_window_len = string_to_n<unsigned int>(length_k->second);

            in_window_start = page_window_start(in_window_start, in_window_len);
        } else {
            length_k = con->http_variables().find("size");
            if (length_k != con->http_variables().end())
                in_window_len = string_to_n<unsigned int>(length_k->second);

            in_window_start = page_window_start(in_window_start, in_window_len);
        }

        // Set the window elements for datatables
        start_elem->set(in_window_start);
        dt_draw_elem->set(in_dt_draw);

        // Set up the datatables wrapper
        wrapper_elem = std::make_shared<tracker_element_string_map>();
        transmit = wrapper_elem;

        wrapper_elem->insert("data", output_ssids_elem);
        wrapper_elem->insert("last_page", max_page_elem);
        wrapper_elem->insert("last_row", filtered_sz_elem);
        wrapper_elem->insert("total_row", total_sz_elem);

        // We transmit the wrapper elem
        transmit = wrapper_elem;
    } 

    auto sort_k = con->http_variables().find("sort");
    if (sort_k != con->http_variables().end()) {
        order_field = tracker_element_summary(sort_k->second).resolved_path;

        auto dir_k = con->http_variables().find("sort_dir");
        if (dir_k != con->http_variables().end() && dir_k->second == "asc")
            in_order_direction = 1;
        else
            in_order_direction = 0;
    }

    auto search_k = con->http_variables().find("search");
    if (search_k != con->http_variables().end())
        search_term = search_k->second;

    // Search every field we return
    if (search_term.length() != 0) 
        for (const auto& svi : summary_vec)
            search_paths.push_back(svi->resolved_path);

    // Snapshot every group under the tracker mutex: the times and device counts change as packets
    // arrive.  The filters, regex and sort then run on detached copies with no lock held, so packet
    // processing never waits on them; the groups stay alive through the snapshot.
    struct ssid_entry {
        std::shared_ptr<dot11_tracked_ssid_group> group;
        dot11_tracked_ssid_group::snapshot snap;
        std::shared_ptr<dot11_tracked_ssid_group> copy;
    };

    auto entries = std::vector<ssid_entry>{};

    {
        kis_lock_guard<kis_mutex> lk(mutex, "phy_80211_ssid_tracker ssid_endpoint_handler");

        entries.reserve(ssid_vector->size());

        for (const auto& e : *ssid_vector) {
            auto g = std::static_pointer_cast<dot11_tracked_ssid_group>(e);
            entries.push_back(ssid_entry{g, g->take_snapshot(), nullptr});
        }
    }

    total_sz_elem->set(entries.size());

    // If we have a time filter, apply that first, it's the fastest.
    if (timestamp_min > 0)
        std::erase_if(entries, [timestamp_min](const ssid_entry& e) {
                return e.snap.last_time < timestamp_min;
            });

    const bool search = search_term.length() > 0 && search_paths.size() > 0;

    std::optional<tracker_element_regex_worker> regex_worker;

    if (!regex.is_null()) {
        try {
            regex_worker.emplace(regex, std::chrono::steady_clock::now() + kis_regex::max_filter_time);
        } catch (const kis_regex::regex_error& e) {
            throw kis_net_web_request_error(e.what());
        }
    }

    // Filters and sorts on the group's fixed fields read the group itself, and a sort on its times
    // or device counts reads the snapshot; anything else works on copies, which cost about 2 us
    // a group
    auto fixed_paths = [this](const std::vector<std::vector<int>>& paths) {
        return std::all_of(paths.begin(), paths.end(), [this](const std::vector<int>& p) {
                return p.size() == 1 && group_builder->fixed_field(p[0]);
            });
    };

    const bool search_fixed = fixed_paths(search_paths);
    const bool regex_fixed = regex_worker.has_value() && fixed_paths(regex_worker->target_paths());
    const bool sort_snapshot = order_field.size() == 1 &&
        (group_builder->snapshot_value(order_field[0], {}).has_value() ||
         group_builder->fixed_field(order_field[0]));

    if ((search && !search_fixed) || (regex_worker.has_value() && !regex_fixed) ||
            (order_field.size() > 0 && !sort_snapshot))
        for (auto& e : entries)
            e.copy = std::make_shared<dot11_tracked_ssid_group>(group_builder.get(), *e.group, e.snap);

    // Apply a string filter
    if (search) {
        auto worker = tracker_element_icasestringmatch_worker(search_term, search_paths);
        std::erase_if(entries, [&worker, search_fixed](const ssid_entry& e) {
                return !worker.match_element(search_fixed ? e.group : e.copy);
            });
    }

    // Apply a regex filter
    if (regex_worker.has_value()) {
        try {
            std::erase_if(entries, [&regex_worker, regex_fixed](const ssid_entry& e) {
                    return !regex_worker->match_element(regex_fixed ? e.group : e.copy);
                });
            regex_worker->report_skipped();
        } catch (const kis_regex::regex_error& e) {
            throw kis_net_web_request_error(e.what());
        }
    }

    // Apply the filtered length
    filtered_sz_elem->set(entries.size());

    if (in_window_len > 0) {
        max_page_elem->set(ceil(((float) entries.size()) / in_window_len));
    }

    // Slice from the beginning of the list
    if (in_window_start >= entries.size())
        in_window_start = 0;

    // Update the start
    start_elem->set(in_window_start);

    size_t window_end = entries.size();

    if (in_window_len != 0 && in_window_len < entries.size() - in_window_start)
        window_end = in_window_start + in_window_len;

    // Update the end
    length_elem->set(window_end - in_window_start);

    // Unfortunately we need to do a stable sort to get a consistent display
    if (order_field.size() > 0) {
        std::stable_sort(entries.begin(), entries.end(),
                [&](const ssid_entry& a, const ssid_entry& b) -> bool {
                if (sort_snapshot) {
                    const auto va = a.group->snapshot_value(order_field[0], a.snap);

                    if (va.has_value()) {
                        const auto vb = b.group->snapshot_value(order_field[0], b.snap).value_or(0);

                        if (in_order_direction == 0)
                            return *va < vb;
                        return vb < *va;
                    }
                }

                // A fixed field is read from the group itself
                const auto fa = get_tracker_element_path(order_field, sort_snapshot ? a.group : a.copy);
                const auto fb = get_tracker_element_path(order_field, sort_snapshot ? b.group : b.copy);

                if (fa == nullptr || fb == nullptr) {
                    if (fa == fb)
                        return false;
                    return (fa == nullptr) == (in_order_direction == 0);
                }

                if (in_order_direction == 0)
                    return fast_sort_tracker_element_less(fa, fb);

                return fast_sort_tracker_element_less(fb, fa);
            });
    }

    // Summarize the live groups into the output element; serializing them takes each group's lock
    for (size_t i = in_window_start; i < window_end; i++) {
        output_ssids_elem->push_back(dot11_tracked_ssid_group::summarize(entries[i].group, summary_vec, rename_map));
    }

    // If the transmit wasn't assigned to a wrapper...
    if (transmit == nullptr)
        transmit = output_ssids_elem;

    // serialize
    Globalreg::globalreg->entrytracker->serialize(static_cast<std::string>(con->uri()), stream, 
            transmit, rename_map);
}

std::shared_ptr<tracker_element> phy_80211_ssid_tracker::detail_endpoint_handler(std::shared_ptr<kis_net_beast_httpd_connection> con) {
    kis_lock_guard<kis_mutex> lk(mutex, "phy_80211_ssid_tracker detail_endpoint_handler");

    auto h = string_to_n<size_t>(con->uri_params()[":hash"]);
    auto k = ssid_map.find(h);

    if (k == ssid_map.end())
        throw kis_net_web_not_found_error("unknown ssid");

    return k->second;
}


void phy_80211_ssid_tracker::handle_broadcast_ssid(const std::string& ssid, unsigned int ssid_len,
        size_t ssid_hash, uint64_t crypt_set, std::shared_ptr<kis_tracked_device_base> device) {

    if (!ssid_tracking_enabled)
        return;

    if (ssid_len == 0)
        return;

    auto key = ssid_hash;

    kis_lock_guard<kis_mutex> lk(mutex);

    auto mapdev = ssid_map.find(key);

    if (mapdev == ssid_map.end()) {
        auto tssid = std::make_shared<dot11_tracked_ssid_group>(group_builder.get(), ssid, ssid_len, ssid_hash, crypt_set);
        tssid->add_advertising_device(device);
        ssid_map[key] = tssid;
        ssid_vector->push_back(tssid);
        trim_groups();
    } else {
        auto tssid = static_cast<dot11_tracked_ssid_group *>(mapdev->second.get());
        tssid->add_advertising_device(device);
    }
}

time_t phy_80211_ssid_tracker::handle_response_ssid(const std::string& ssid, unsigned int ssid_len,
        size_t ssid_hash, uint64_t crypt_set, std::shared_ptr<kis_tracked_device_base> device) {

    if (!ssid_tracking_enabled)
        return 0;

    if (ssid_len == 0)
        return 0;

    auto key = ssid_hash;

    kis_lock_guard<kis_mutex> lk(mutex);

    auto mapdev = ssid_map.find(key);

    if (mapdev == ssid_map.end()) {
        auto tssid = std::make_shared<dot11_tracked_ssid_group>(group_builder.get(), ssid, ssid_len, ssid_hash, crypt_set);
        tssid->add_responding_device(device);
        ssid_map[key] = tssid;
        ssid_vector->push_back(tssid);
        trim_groups();
        return 0;
    }

    auto tssid = static_cast<dot11_tracked_ssid_group *>(mapdev->second.get());
    tssid->add_responding_device(device);
    return tssid->last_probe_ts;
}

void phy_80211_ssid_tracker::karma_match_probes(dot11_karma::state& st, time_t probe_window) {
    if (!ssid_tracking_enabled)
        return;

    kis_lock_guard<kis_mutex> lk(mutex);

    for (auto& e : st.entries) {
        if (dot11_karma::has(e.flags, dot11_karma::flag::matched) ||
                dot11_karma::has(e.flags, dot11_karma::flag::excluded) ||
                dot11_karma::has(e.flags, dot11_karma::flag::beaconed))
            continue;

        // Only probes near the newest response are still arriving
        if (!dot11_karma::in_window(st.newest, e.last, probe_window))
            continue;

        auto mapdev = ssid_map.find(e.hash);

        if (mapdev == ssid_map.end())
            continue;

        auto tssid = static_cast<dot11_tracked_ssid_group *>(mapdev->second.get());

        if (dot11_karma::probe_matches(e.first, e.last, tssid->last_probe_ts, probe_window))
            e.flags = e.flags | dot11_karma::flag::matched;
    }
}

void phy_80211_ssid_tracker::karma_exclude_related(dot11_karma::state& st,
        const std::vector<device_key>& related) {
    if (!ssid_tracking_enabled || related.empty())
        return;

    // Group device maps only change under this mutex as well as the group mutex
    kis_lock_guard<kis_mutex> lk(mutex);

    for (auto *list : {&st.entries, &st.pool}) {
        for (auto& e : *list) {
            if (dot11_karma::has(e.flags, dot11_karma::flag::excluded))
                continue;

            auto mapdev = ssid_map.find(e.hash);

            if (mapdev == ssid_map.end())
                continue;

            if (static_cast<dot11_tracked_ssid_group *>(mapdev->second.get())->advertised_by_any(related))
                e.flags = e.flags | dot11_karma::flag::excluded;
        }
    }
}

void phy_80211_ssid_tracker::update_ssid_time(size_t ssid_hash, time_t in_time) {
    if (!ssid_tracking_enabled)
        return;

    kis_lock_guard<kis_mutex> lk(mutex);

    auto mapdev = ssid_map.find(ssid_hash);

    if (mapdev != ssid_map.end())
        static_cast<dot11_tracked_ssid_group *>(mapdev->second.get())->update_last_time(in_time);
}

void phy_80211_ssid_tracker::handle_probe_ssid(const std::string& ssid, unsigned int ssid_len,
        size_t ssid_hash, uint64_t crypt_set, std::shared_ptr<kis_tracked_device_base> device,
        time_t probe_ts) {

    if (!ssid_tracking_enabled)
        return;

    if (ssid_len == 0)
        return;

    auto key = ssid_hash;

    kis_lock_guard<kis_mutex> lk(mutex);

    auto mapdev = ssid_map.find(key);

    if (mapdev == ssid_map.end()) {
        auto tssid = std::make_shared<dot11_tracked_ssid_group>(group_builder.get(), ssid, ssid_len, ssid_hash, crypt_set);
        tssid->add_probing_device(device);
        tssid->last_probe_ts = probe_ts;
        ssid_map[key] = tssid;
        ssid_vector->push_back(tssid);
        trim_groups();
    } else {
        auto tssid = static_cast<dot11_tracked_ssid_group *>(mapdev->second.get());
        tssid->add_probing_device(device);
        tssid->last_probe_ts = std::max(tssid->last_probe_ts, probe_ts);
    }

}

