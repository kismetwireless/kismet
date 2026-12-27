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

#include <algorithm>
#include <optional>

#ifdef HAVE_CPP17_PARALLEL
#include <execution>
#endif

#include "devicetracker_view.h"
#include "devicetracker.h"
#include "device_rules.h"
#include "devicetracker_component.h"
#include "devicetracker_view_search.h"
#include "util.h"

#include "kis_mutex.h"
#include "kismet_algorithm.h"

std::atomic<unsigned int> device_tracker_view::next_view_index{0};

device_tracker_view::device_tracker_view(const std::string& in_id, const std::string& in_description,
        new_device_cb in_new_cb, updated_device_cb in_update_cb) :
    tracker_component{},
    new_cb {in_new_cb},
    update_cb {in_update_cb} {

    devicetracker = Globalreg::fetch_mandatory_global_as<device_tracker>();

    register_fields();
    reserve_fields(nullptr);

    view_id->set(in_id);
    view_description->set(in_description);
    view_indexed->set(true);

    view_mutex.set_name("device_tracker_view");
    view_index = next_view_index.fetch_add(1);
    device_list = std::make_shared<tracker_element_vector>();

    register_urls(in_id);
}

device_tracker_view::device_tracker_view(const std::string& in_id, const std::string& in_description,
        const std::vector<std::string>& in_aux_path,
        new_device_cb in_new_cb, updated_device_cb in_update_cb) :
    tracker_component{},
    new_cb {in_new_cb},
    update_cb {in_update_cb} {

    devicetracker = Globalreg::fetch_mandatory_global_as<device_tracker>();

    register_fields();
    reserve_fields(nullptr);

    view_id->set(in_id);
    view_description->set(in_description);
    view_indexed->set(true);

    view_mutex.set_name("device_tracker_view");
    view_index = next_view_index.fetch_add(1);
    device_list = std::make_shared<tracker_element_vector>();

    register_urls(in_id);

    if (in_aux_path.size() == 0)
        return;

    // Join the alternate path elements and register the same endpoint handlers there;
    // register_urls adds the slash before "devices"
    std::stringstream ss;
    for (size_t i = 0; i < in_aux_path.size(); i++) {
        if (i > 0)
            ss << "/";
        ss << in_aux_path[i];
    }

    register_urls(ss.str());
}

void device_tracker_view::register_urls(const std::string& in_id) {
    auto httpd = Globalreg::fetch_mandatory_global_as<kis_net_beast_httpd>();

    auto uri = fmt::format("/devices/views/{}/devices", in_id);
    httpd->register_route(uri, {"GET", "POST"}, httpd->RO_ROLE, {},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    return device_endpoint_handler(con);
                }));

    uri = fmt::format("/devices/views/{}/last-time/:timestamp/devices", in_id);
    httpd->register_route(uri, {"GET", "POST"}, httpd->RO_ROLE, {},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    return device_time_endpoint(con, false);
                }));

    uri = fmt::format("/devices/views/{}/modified-since/:timestamp/devices", in_id);
    httpd->register_route(uri, {"GET", "POST"}, httpd->RO_ROLE, {},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    return device_time_endpoint(con, true);
                }));

    uri = fmt::format("/devices/views/{}/monitor", in_id);
    httpd->register_websocket_route(uri, httpd->RO_ROLE, {"ws"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {

                std::unordered_map<unsigned int, int> key_timer_map;
                auto timetracker = Globalreg::fetch_mandatory_global_as<time_tracker>();

                auto ws =
                    std::make_shared<kis_net_web_websocket_endpoint>(con,
                        [this, timetracker, &key_timer_map, con](std::shared_ptr<kis_net_web_websocket_endpoint> ws,
                            std::shared_ptr<boost::asio::streambuf> buf, bool text) {

                        if (!text) {
                            ws->close();
                            return;
                        }

                        std::stringstream ss(boost::beast::buffers_to_string(buf->data()));
                        nlohmann::json json;

                        unsigned int req_id;

                        try {
                            ss >> json;

                            auto cancel_j = json["cancel"];
                            if (cancel_j.is_number()) {
                                auto kt_v = key_timer_map.find(cancel_j);
                                if (kt_v != key_timer_map.end()) {
                                    timetracker->remove_timer(kt_v->second);
                                    key_timer_map.erase(kt_v);
                                }
                            }

                            auto monitor_j = json["monitor"];
                            if (!monitor_j.is_null()) {
                                req_id = json["request"];

                                std::string format_t = json.value("format", "json");

                                std::string dev_r = json["monitor"];
                                auto dev_k = device_key(json["monitor"]);
                                auto dev_m = mac_addr(json["monitor"].get<std::string>());

                                if (dev_r != "*" && dev_k.get_error() && dev_m.error())
                                    throw std::runtime_error("invalid device reference");

                                auto rate = json["rate"].get<int>();
                                if (rate < device_monitor_rate_min || rate > device_monitor_rate_max)
                                    throw std::runtime_error("invalid monitor rate");

                                // Each request is a timer for the life of the socket
                                if (key_timer_map.find(req_id) == key_timer_map.end() &&
                                        key_timer_map.size() >= device_monitor_max_requests)
                                    throw std::runtime_error("too many monitor requests on one connection");

                                // Remove any existing request under this ID
                                auto kt_v = key_timer_map.find(req_id);
                                if (kt_v != key_timer_map.end())
                                    timetracker->remove_timer(kt_v->second);

                                auto rename_map = Globalreg::new_from_pool<tracker_element_serializer::rename_map>();

                                auto last_tm = std::make_shared<time_t>(0);

                                // Generate a timer event that goes and looks for the devices and
                                // serializes them with the fields record
                                auto tid =
                                    timetracker->register_timer(std::chrono::seconds(rate), true,
                                            [this, con, dev_r, dev_k, dev_m, json, ws, last_tm, rename_map, format_t](int) -> int {
                                                if (dev_r == "*") {
                                                    auto worker = device_tracker_view_function_worker([json, last_tm, format_t, ws](std::shared_ptr<kis_tracked_device_base> dev) -> bool {
                                                        if (dev->get_mod_time() > *last_tm) {
                                                            std::stringstream ss;
                                                            Globalreg::globalreg->entrytracker->serialize_with_json_summary(format_t, ss, dev, json);
                                                            ws->write(ss.str());
                                                        }

                                                        return false;
                                                    });

                                                    do_device_work(worker);
                                                } else if (!dev_k.get_error()) {
                                                    kis_lock_guard<kis_mutex> lk(devicetracker->get_devicelist_mutex(), "view ws monitor timer serialize lambda");

                                                    auto dev = fetch_device(dev_k);
                                                    if (dev != nullptr) {
                                                        if (dev->get_mod_time() > *last_tm) {
                                                            std::stringstream ss;
                                                            Globalreg::globalreg->entrytracker->serialize_with_json_summary(format_t, ss, dev, json);
                                                            ws->write(ss.str());
                                                        }
                                                    }
                                                } else if (!dev_m.error()) {
                                                    kis_lock_guard<kis_mutex> lk(devicetracker->get_devicelist_mutex(), "view ws monitor timer serialize lambda");

                                                    auto mvec = devicetracker->fetch_devices(dev_m);

                                                    for (const auto& i : mvec) {
                                                        {
                                                            kis_view_lock vlk(view_mutex, true);
                                                            auto pk = device_presence_map.find(i->get_key());
                                                            if (pk == device_presence_map.end())
                                                                continue;
                                                        }

                                                        if (i->get_mod_time() > *last_tm) {
                                                            std::stringstream ss;
                                                            Globalreg::globalreg->entrytracker->serialize_with_json_summary(format_t, ss, i, json);
                                                            ws->write(ss.str());
                                                        }
                                                    }
                                                }

                                                *last_tm = time(0);

                                                return 1;
                                            });

                                key_timer_map[req_id] = tid;
                            }

                        } catch (const std::exception& e) {
                            _MSG_ERROR("Invalid device monitor request: {}", e.what());
                            return;
                        }

                    });

                ws->text();

                try {
                    ws->handle_request(con);
                } catch (const std::exception& e) {
                    ;
                }

                for (const auto &t : key_timer_map)
                    timetracker->remove_timer(t.second);

                }));
}

// Serializing a view writes only its own fields (the device list isn't a field), so the
// view's lock is enough; held across the serialization, released in post_serialize
void device_tracker_view::pre_serialize() {
    view_mutex.lock_shared();
    kis_view_locks_held++;
}

void device_tracker_view::post_serialize() {
    kis_view_locks_held--;
    view_mutex.unlock_shared();
}

std::shared_ptr<tracker_element_vector> device_tracker_view::do_device_work(device_tracker_view_worker& worker) {
    // Make a copy of the vector in case the worker manipulates the original
    std::shared_ptr<tracker_element_vector> immutable_copy;
    {
        kis_view_lock vlk(view_mutex, true);
        immutable_copy = std::make_shared<tracker_element_vector>(device_list);
    }

    return do_device_work(worker, immutable_copy);
}

std::shared_ptr<tracker_element_vector> device_tracker_view::do_readonly_device_work(device_tracker_view_worker& worker) {
    // Make a copy of the vector in case the worker manipulates the original
    std::shared_ptr<tracker_element_vector> immutable_copy;
    {
        kis_view_lock vlk(view_mutex, true);
        immutable_copy = std::make_shared<tracker_element_vector>(device_list);
    }

    return do_readonly_device_work(worker, immutable_copy);
}

std::shared_ptr<tracker_element_vector> device_tracker_view::copy_devices() {
    auto ret = std::make_shared<tracker_element_vector>();

    kis_view_lock vlk(view_mutex, true);
    ret->reserve(device_list->size() - list_holes);
    for (const auto& d : *device_list)
        if (d != nullptr)
            ret->push_back(d);

    return ret;
}

bool device_tracker_view::copy_devices_batch(walk_cursor& c, size_t max_slots,
        std::vector<std::shared_ptr<kis_tracked_device_base>>& out) {
    out.clear();

    kis_view_lock vlk(view_mutex, true);

    // A device's key is set before it joins a view and never changes
    return view_walk::batch(c, device_list->get(), slots_squeezed, max_slots,
            [this](const device_key& k) -> std::optional<view_walk::place> {
                const auto pi = device_presence_map.find(k);
                if (pi == device_presence_map.end())
                    return std::nullopt;
                return pi->second;
            },
            [](const shared_tracker_element& e) {
                return static_cast<kis_tracked_device_base *>(e.get())->get_key();
            },
            [&out](const shared_tracker_element& e) {
                out.push_back(std::static_pointer_cast<kis_tracked_device_base>(e));
            });
}

std::shared_ptr<tracker_element_vector> device_tracker_view::do_device_work(device_tracker_view_worker& worker,
        std::shared_ptr<tracker_element_vector> devices) {
    auto ret = std::make_shared<tracker_element_vector>();
    ret->reserve(devices->size());

    // Each device is locked as it's worked on; devices from phys without device locking
    // take the device list lock for just that device

    std::for_each(devices->begin(), devices->end(),
            [&](shared_tracker_element val) {

            if (val == nullptr)
                return;

            auto dev = std::static_pointer_cast<kis_tracked_device_base>(val);

            bool m;

            {
                kis_device_lock dlk(dev, false);
                m = worker.match_device(dev);
            }

            if (m)
                ret->push_back(dev);

        });

    worker.set_matched_devices(ret);

    worker.finalize();

    return ret;
}

std::shared_ptr<tracker_element_vector> device_tracker_view::do_readonly_device_work(device_tracker_view_worker& worker,
        std::shared_ptr<tracker_element_vector> devices) {
    auto ret = std::make_shared<tracker_element_vector>();
    ret->reserve(devices->size());

    // Each device is locked as it's read; devices from phys without device locking take
    // the device list lock for just that device

    std::for_each(devices->begin(), devices->end(),
            [&](shared_tracker_element val) {

            if (val == nullptr)
                return;

            auto dev = std::static_pointer_cast<kis_tracked_device_base>(val);

            bool m;

            {
                kis_device_lock dlk(dev, true);
                m = worker.match_device(dev);
            }

            if (m)
                ret->push_back(dev);

        });

    worker.set_matched_devices(ret);

    worker.finalize();

    return ret;
}

std::shared_ptr<kis_tracked_device_base> device_tracker_view::fetch_device(device_key in_key) {
    {
        kis_view_lock vlk(view_mutex, true);

        auto present_itr = device_presence_map.find(in_key);

        if (present_itr == device_presence_map.end())
            return nullptr;
    }

    // The device list is locked before views, so look it up after releasing the view
    return devicetracker->fetch_device(in_key);
}

void device_tracker_view::set_present(const std::shared_ptr<kis_tracked_device_base>& device, bool present) {
    auto dpmi = device_presence_map.find(device->get_key());

    if (present && dpmi == device_presence_map.end()) {
        // Serials wrap; the walk compares them for equality only
        device_presence_map[device->get_key()] =
            view_walk::place{static_cast<uint32_t>(device_list->size()), next_join_serial++};
        device_list->push_back(device);
    } else if (!present && dpmi != device_presence_map.end()) {
        (*device_list)[dpmi->second.slot] = nullptr;
        device_presence_map.erase(dpmi);
        list_holes++;

        // Squeeze out the holes in one pass, re-indexing what's left
        constexpr size_t min_holes = 256;
        if (list_holes >= min_holes && list_holes * 4 >= device_list->size()) {
            auto& v = device_list->get();
            size_t w = 0;
            for (size_t r = 0; r < v.size(); r++) {
                if (v[r] == nullptr)
                    continue;
                if (w != r)
                    v[w] = std::move(v[r]);
                device_presence_map[static_cast<kis_tracked_device_base *>(v[w].get())->get_key()].slot = static_cast<uint32_t>(w);
                w++;
            }
            slots_squeezed += v.size() - w;
            v.resize(w);
            list_holes = 0;
        }
    } else {
        return;
    }

    if (tracks_membership_on_device())
        device->set_in_view(view_index, present);

    if (track_periodic_changes)
        devicetracker->record_view_change(*device);

    list_sz->set(device_list->size() - list_holes);
}

void device_tracker_view::set_present_direct(const std::shared_ptr<kis_tracked_device_base>& device, bool present) {
    set_present(device, present);
    // Reconcile direct changes with the view predicate on the next packet.
    if (fixed_membership)
        device->view_membership_changed.store(true, std::memory_order_release);
}

void device_tracker_view::new_device(std::shared_ptr<kis_tracked_device_base> device) {
    if (new_cb != nullptr) {
        // Hold the device through the membership change so a concurrent update can't
        // apply a stale filter result
        kis_device_lock dlk(device, true);

        // Forgotten before the new device event reached the views; set_removed runs under
        // the device's write lock before it's removed from the views, so this can't miss
        if (device->get_removed())
            return;

        if (new_cb(device)) {
            kis_view_lock vlk(view_mutex, false);
            set_present(device, true);
        }
    }
}

void device_tracker_view::update_device(std::shared_ptr<kis_tracked_device_base> device) {

    if (update_cb == nullptr)
        return;

    // Hold the device through the membership change so a concurrent update can't apply
    // a stale filter result
    kis_device_lock dlk(device, true);

    if (device->get_removed())
        return;

    bool retain = update_cb(device);

    // This runs for every view on every packet, and membership rarely changes; check the
    // device's own record before touching the view lock
    if (tracks_membership_on_device()) {
        if (retain == device->in_view(view_index))
            return;
    } else {
        kis_view_lock vlk(view_mutex, true);

        if (retain == (device_presence_map.find(device->get_key()) != device_presence_map.end()))
            return;
    }

    kis_view_lock vlk(view_mutex, false);
    set_present(device, retain);
}

void device_tracker_view::remove_device(std::shared_ptr<kis_tracked_device_base> device) {
    kis_view_lock vlk(view_mutex, false);
    set_present_direct(device, false);
}

void device_tracker_view::add_device_direct(std::shared_ptr<kis_tracked_device_base> device) {
    KIS_CHECK_NO_DEVICE_LOCKS("device_tracker_view add_device_direct");
    kis_lock_guard<kis_mutex> lk(devicetracker->get_devicelist_mutex());

    // A device timed out after the caller looked it up would never leave the view
    if (device->get_removed())
        return;

    kis_view_lock vlk(view_mutex, false);
    set_present_direct(device, true);
}

void device_tracker_view::remove_device_direct(std::shared_ptr<kis_tracked_device_base> device) {
    KIS_CHECK_NO_DEVICE_LOCKS("device_tracker_view remove_device_direct");
    kis_lock_guard<kis_mutex> lk(devicetracker->get_devicelist_mutex());
    kis_view_lock vlk(view_mutex, false);
    set_present_direct(device, false);
}

std::shared_ptr<tracker_element>
device_tracker_view::device_time_endpoint(std::shared_ptr<kis_net_beast_httpd_connection> con,
        bool modified) {
    auto ret = Globalreg::new_from_pool<tracker_element_vector>();

    auto tv_k = con->uri_params().find(":timestamp");
    auto tv = string_to_n_dfl<int64_t>(tv_k->second, 0);
    time_t ts;

    if (tv < 0) {
        ts = time(0) + tv;
    } else {
        ts = tv;
    }

    // Regular expression terms, if any; find() doesn't insert into the request
    const auto& req_json = con->json();
    const auto regex = req_json.find("regex");

    auto worker =
        device_tracker_view_function_worker([&](std::shared_ptr<kis_tracked_device_base> dev) -> bool {
                auto dev_ts = modified ? dev->get_mod_time() : dev->get_last_time();
                if (dev_ts < ts)
                    return false;

                return true;
                });

    auto next_work_vec = do_device_work(worker);

    // Apply a regex filter
    if (regex != req_json.end() && !regex->is_null()) {
        try {
            auto worker = device_tracker_view_regex_worker(*regex,
                    std::chrono::steady_clock::now() + kis_regex::max_filter_time);
            next_work_vec = do_readonly_device_work(worker, next_work_vec);
            worker.report_skipped();
        } catch (const kis_regex::regex_error& e) {
            throw kis_net_web_request_error(e.what());
        }
    }

    return next_work_vec;
}

void device_tracker_view::device_endpoint_handler(std::shared_ptr<kis_net_beast_httpd_connection> con) {
    std::ostream os(&con->response_stream());

    // Summarization vector based on simplification part of shared data
    auto summary_vec = std::vector<SharedElementSummary>{};

    // Rename cache generated by summarization
    auto rename_map = Globalreg::new_from_pool<tracker_element_serializer::rename_map>();

    // Timestamp limitation
    time_t timestamp_min = 0;

    // String search term, if any
    auto search_term = std::string{};

    // Search paths, if any
    auto search_paths = std::vector<std::vector<int>>{};

    // Fields searched by the plain search and text() but not returned; their paths may
    // cross containers
    auto search_fields = std::vector<std::string>{};
    auto search_list_paths = std::vector<std::vector<int>>{};

    // Order path
    auto order_field = std::vector<int>{};

    // Sort from the device rules, which replaces the order path
    auto rule_sort = std::string{};

    // Device list filter and sort keys in the device rules language; text() in the
    // filter searches the requested fields
    auto filter = std::string{};
    auto filter_sort = std::string{};
    auto text_fields = std::vector<std::string>{};

    // A request without a body is null; the value() lookups below need an object
    auto& req_json = con->json();
    if (req_json.is_null())
        req_json = nlohmann::json::object();

    // Regular expression terms, if any; find() doesn't insert into the request
    const auto regex_k = req_json.find("regex");
    const auto regex = regex_k != req_json.end() ? *regex_k : nlohmann::json{};

    // Wrapper, if any, we insert under
    std::shared_ptr<tracker_element_string_map> wrapper_elem;

    // Field we transmit in the final stage (derived array, or map)
    std::shared_ptr<tracker_element> transmit;

    // Windowed response elements, used in datatables and others
    auto length_elem = std::make_shared<tracker_element_uint64>();
    auto start_elem = std::make_shared<tracker_element_uint64>();

    // Total and filtered output sizes
    auto total_sz_elem = std::make_shared<tracker_element_uint64>();
    auto filtered_sz_elem = std::make_shared<tracker_element_uint64>();

    auto max_page_elem = std::make_shared<tracker_element_uint64>();

    // Output device list, should be copied into for final output
    auto output_devices_elem = std::make_shared<tracker_element_vector>();

    // Datatables specific draw element
    auto dt_draw_elem = std::make_shared<tracker_element_uint64>();

    try {
        // If the json has a 'fields' record, derive the fields simplification
        auto fields = con->json().value("fields", nlohmann::json::array_t{});

        for (const auto& i : fields) {
            if (i.is_string()) {
                summary_vec.push_back(std::make_shared<tracker_element_summary>(i.get<std::string>()));
                text_fields.push_back(i.get<std::string>());
            } else if (i.is_array()) {
                if (i.size() != 2)
                    throw std::runtime_error("Invalid field map, expected [field, rename]");

                summary_vec.push_back(std::make_shared<tracker_element_summary>(i[0].get<std::string>(), i[1].get<std::string>()));
                text_fields.push_back(i[0].get<std::string>());
            } else {
                throw std::runtime_error("Invalid field map, exected field or [field, rename]");
            }
        }

        auto sf = con->json().find("search_fields");
        if (sf != con->json().end()) {
            std::string err;
            if (!parse_search_fields(*sf, search_fields, err))
                throw std::runtime_error(err);
        }

        // Capture timestamp and negative-offset timestamp
        auto raw_ts = con->json().value("last_time", static_cast<int64_t>(0));
        if (raw_ts < 0)
            timestamp_min = time(0) + raw_ts;
        else
            timestamp_min = raw_ts;
    } catch (const std::exception& e) {
        con->set_status(400);
        con->set_mime_type("text/plain");
        os << "Invalid request: " << e.what() << "\n";
        return;
    }

    // Input fields from variables
    unsigned int in_window_start = 0;
    unsigned int in_window_len = 0;
    unsigned int in_dt_draw = 0;
    std::string in_order_column_num;
    unsigned int in_order_direction = 0;

    const auto search_too_long = "search is longer than " + std::to_string(max_search_term_len) + " bytes";

    // Parse datatables sub-data for windowing, etc
    try {
        // Extract the column number -> column fieldpath data
        auto column_number_map = con->json()["colmap"];

        auto rule_sort_k = con->http_variables().find("rule_sort");
        if (rule_sort_k != con->http_variables().end())
            rule_sort = rule_sort_k->second;
        else
            rule_sort = con->json().value("rule_sort", std::string{});

        auto filter_k = con->http_variables().find("filter");
        if (filter_k != con->http_variables().end())
            filter = filter_k->second;
        else
            filter = con->json().value("filter", std::string{});

        auto filter_sort_k = con->http_variables().find("filter_sort");
        if (filter_sort_k != con->http_variables().end())
            filter_sort = filter_sort_k->second;
        else
            filter_sort = con->json().value("filter_sort", std::string{});

        // Generic pagination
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

            wrapper_elem->insert("data", output_devices_elem);
            wrapper_elem->insert("last_page", max_page_elem);
            wrapper_elem->insert("last_row", filtered_sz_elem);
            wrapper_elem->insert("total_row", total_sz_elem);

            // We transmit the wrapper elem
            transmit = wrapper_elem;
        }

        // Handle legacy datatable options, if datatable=true
        if (con->json().value("datatable", false)) {
            // Extract from the raw postvars
            auto start_k = con->http_variables().find("start");
            if (start_k != con->http_variables().end())
                in_window_start = string_to_n<unsigned int>(start_k->second);

            auto length_k = con->http_variables().find("length");
            if (length_k != con->http_variables().end())
                in_window_len = string_to_n<unsigned int>(length_k->second);

            auto draw_k = con->http_variables().find("draw");
            if (draw_k != con->http_variables().end())
                in_dt_draw = string_to_n<unsigned int>(draw_k->second);

            auto search_k = con->http_variables().find("search[value]");
            if (search_k != con->http_variables().end())
                search_term = search_k->second;

            if (search_term.length() > max_search_term_len)
                throw std::runtime_error(search_too_long);

            // Search every field we return
            if (search_term.length() != 0)
                for (const auto& svi : summary_vec)
                    search_paths.push_back(svi->resolved_path);

            // We only allow ordering by a single column, we don't do sub-ordering;
            // look for that single column
            auto order_k = con->http_variables().find("order[0][column]");
            if (order_k != con->http_variables().end())
                in_order_column_num = order_k->second;

            // We can only sort by a column that makes sense
            auto column_index = column_number_map[in_order_column_num];
            auto orderdir_k = con->http_variables().find("order[0][dir]");
            if (!column_index.is_null() && orderdir_k != con->http_variables().end()) {
                if (orderdir_k->second == "asc")
                    in_order_direction = 1;
                else
                    in_order_direction = 0;

                // Resolve the path, we only allow the first one
                if (column_index.is_array() && column_index.size() > 0) {
                    if (column_index[0].is_array()) {
                        // We only allow the first field, but make sure we're not a nested array
                        if (column_index[0].size() > 0) {
                            order_field = tracker_element_summary(column_index[0][0].get<std::string>()).resolved_path;
                        }
                    } else {
                        // Otherwise get the first array
                        if (column_index.size() >= 1) {
                            order_field = tracker_element_summary(column_index[0].get<std::string>()).resolved_path;
                        }
                    }
                }

            }

            if (in_window_len > 500)
                in_window_len = 500;

            // Set the window elements for datatables
            length_elem->set(in_window_len);
            start_elem->set(in_window_start);
            dt_draw_elem->set(in_dt_draw);

            // Set up the datatables wrapper
            wrapper_elem = std::make_shared<tracker_element_string_map>();
            transmit = wrapper_elem;

            wrapper_elem->insert("draw", dt_draw_elem);
            wrapper_elem->insert("data", output_devices_elem);
            wrapper_elem->insert("recordsTotal", total_sz_elem);
            wrapper_elem->insert("recordsFiltered", filtered_sz_elem);

            // We transmit the wrapper elem
            transmit = wrapper_elem;
        } else {
            // Otherwise handle generic sort options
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

            if (search_term.length() > max_search_term_len)
                throw std::runtime_error(search_too_long);

            // Search every field we return
            if (search_term.length() != 0)
                for (const auto& svi : summary_vec)
                    search_paths.push_back(svi->resolved_path);

        }
    } catch (const std::exception& e) {
        con->set_status(400);
        con->set_mime_type("text/plain");
        os << "Invalid request: " << e.what() << "\n";
        return;
    }

    // Next vector we do work on
    auto next_work_vec = std::make_shared<tracker_element_vector>();

    auto snapshot = [&](std::optional<uint64_t> exact_mac) {
        if (exact_mac) {
            mac_addr mac;
            mac.longmac = *exact_mac;

            // Keep the MAC index and view membership consistent across removal
            // and reinsertion. Release both locks before evaluating any device.
            kis_lock_guard<kis_mutex> lk(devicetracker->get_devicelist_mutex(), "view filter by MAC");
            const auto candidates = devicetracker->fetch_devices(mac);
            kis_view_lock vlk(view_mutex, true);
            total_sz_elem->set(device_list->size() - list_holes);

            // The same MAC can occur on several PHYs. View join order is the
            // default output order and breaks ties in a requested sort.
            std::vector<uint32_t> slots;
            slots.reserve(candidates.size());
            for (const auto& d : candidates) {
                const auto it = device_presence_map.find(d->get_key());
                if (it != device_presence_map.end() && (*device_list)[it->second.slot] == d)
                    slots.push_back(it->second.slot);
            }
            std::sort(slots.begin(), slots.end());
            for (auto slot : slots)
                next_work_vec->push_back((*device_list)[slot]);
            return;
        }

        kis_view_lock vlk(view_mutex, true);
        next_work_vec->reserve(device_list->size() - list_holes);
        for (const auto& d : *device_list)
            if (d != nullptr)
                next_work_vec->push_back(d);
        total_sz_elem->set(next_work_vec->size());
    };

    // Keep earlier filters and their errors in the same order. When the rule
    // is first, take the snapshot after compiling it, before evaluating it.
    const bool filter_first = !filter.empty() && timestamp_min <= 0 && search_term.empty() && regex.is_null();
    if (!filter_first)
        snapshot(std::nullopt);

    // If we have a time filter, apply that first, it's the fastest.
    if (timestamp_min > 0) {
        auto worker =
            device_tracker_view_function_worker([timestamp_min] (std::shared_ptr<kis_tracked_device_base> dev) -> bool {
                if (dev->get_last_time() < timestamp_min)
                    return false;
                return true;
            });

        // Do the work and copy the vector
        auto ts_vec = do_readonly_device_work(worker, next_work_vec);
        next_work_vec->set(ts_vec->begin(), ts_vec->end());
    }

    // Apply a string filter
    if (search_term.length() > 0) {
        // A search field that doesn't resolve matches nothing
        for (const auto& f : search_fields) {
            auto p = resolve_tracker_element_path(f);
            if (!p.empty())
                search_list_paths.push_back(std::move(p));
        }
    }

    if (search_term.length() > 0 && (search_paths.size() > 0 || search_list_paths.size() > 0)) {
        auto worker =
            device_tracker_view_icasestringmatch_worker(search_term, search_paths, search_list_paths,
                    std::chrono::steady_clock::now() + device_rules::max_query_time);
        auto s_vec = do_readonly_device_work(worker, next_work_vec);

        if (worker.timed_out()) {
            con->set_status(400);
            os << "Invalid search: the search took longer than " << device_rules::max_query_time.count() <<
                " seconds\n";
            return;
        }

        next_work_vec->set(s_vec->begin(), s_vec->end());
    }

    // Apply a regex filter
    if (!regex.is_null()) {
        try {
            auto worker = device_tracker_view_regex_worker(regex,
                    std::chrono::steady_clock::now() + kis_regex::max_filter_time);
            next_work_vec = do_readonly_device_work(worker, next_work_vec);
            worker.report_skipped();
        } catch (const kis_regex::regex_error& e) {
            throw kis_net_web_request_error(e.what());
        }
    }

    // A rules sort only has to order the devices up to the end of the window
    const size_t sort_first = in_window_len > 0 ?
        (size_t) in_window_start + (size_t) in_window_len : SIZE_MAX;

    // Filters and their sorts replace the vector, so they go before the window is
    // taken from it
    if (filter.length() > 0 || filter_sort.length() > 0) {
        auto rules = Globalreg::fetch_global_as<device_rules>();

        if (rules == nullptr) {
            con->set_status(400);
            os << nlohmann::json{{"ok", false}, {"error", "device rules aren't available"}}.dump();
            return;
        }

        try {
            auto query = rules->compile_query(filter, filter_sort, text_fields, search_fields);
            if (filter_first)
                snapshot(query->filter_mac());
            rules->filter_devices(*query, next_work_vec, sort_first);
        } catch (const devicerules::parse_error& e) {
            con->set_status(400);
            con->set_mime_type("application/json");
            os << nlohmann::json{{"ok", false}, {"error", e.what()}, {"line", e.line}, {"col", e.col},
                {"in", e.origin}}.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
            return;
        }

        if (filter_sort.length() > 0)
            order_field.clear();
    }

    // Apply the filtered length
    filtered_sz_elem->set(next_work_vec->size());

    // Rule sorts replace the vector, so they go before the window is taken from it
    if (rule_sort.length() > 0) {
        auto rules = Globalreg::fetch_global_as<device_rules>();
        std::string err = "device rules aren't available";

        if (rules == nullptr || !rules->sort_devices(rule_sort, next_work_vec, err, sort_first)) {
            con->set_status(400);
            os << "Invalid rule_sort: " << err << "\n";
            return;
        }

        order_field.clear();
    }

    if (in_window_len > 0) {
        max_page_elem->set(ceil(((float) next_work_vec->size()) / in_window_len));
    }

    // Slice from the beginning of the list
    if (in_window_start >= next_work_vec->size())
        in_window_start = 0;

    // Update the start
    start_elem->set(in_window_start);

    tracker_element_vector::iterator si = std::next(next_work_vec->begin(), in_window_start);
    tracker_element_vector::iterator ei;

    if (in_window_len == 0 || in_window_len >= next_work_vec->size() - in_window_start)
        ei = next_work_vec->end();
    else
        ei = std::next(next_work_vec->begin(), in_window_start + in_window_len);

    // Update the end
    length_elem->set(ei - si);

    // if (in_order_column_num.length() && order_field.size() > 0) {

    if (order_field.size() > 0) {
        // Comparing live fields would read two unlocked devices at once; copy each device's
        // sort key under its own lock and sort those instead
        std::vector<std::pair<shared_tracker_element, shared_tracker_element>> keyed;
        keyed.reserve(next_work_vec->size());

        for (const auto& d : *next_work_vec) {
            shared_tracker_element k;

            {
                kis_device_lock dlk(std::static_pointer_cast<kis_tracked_device_base>(d), true);
                k = clone_sortable_tracker_element(get_tracker_element_path(order_field, d));
            }

            keyed.emplace_back(std::move(k), d);
        }

        std::stable_sort(
#if defined(HAVE_CPP17_PARALLEL)
            std::execution::par_unseq,
#endif
            keyed.begin(), keyed.end(),
                [&](const std::pair<shared_tracker_element, shared_tracker_element>& a,
                    const std::pair<shared_tracker_element, shared_tracker_element>& b) -> bool {
                const auto& fa = a.first;
                const auto& fb = b.first;

                if (fa == nullptr || fb == nullptr) {
                    if (fa == fb)
                        return false;
                    return (fa == nullptr) == (in_order_direction == 0);
                }

                if (in_order_direction == 0)
                    return fast_sort_tracker_element_less(fa, fb);

                return fast_sort_tracker_element_less(fb, fa);
            });

        for (size_t i = 0; i < keyed.size(); i++)
            (*next_work_vec)[i] = keyed[i].second;
    }

    // A full list holds about its output size in memory until it's sent; the server only
    // builds so many at once, and stops one whose client has gone away
    concurrency_limit::slot list_slot;

    if (!con->claim_list_slot(static_cast<size_t>(std::distance(si, ei)), list_slot))
        return;

    // Summarize into the output element
    auto final_devices_vec = std::make_shared<tracker_element_vector>();

    for (auto i = si; i != ei; ++i) {
        if (con->cancelled())
            return;

        final_devices_vec->push_back(*i);
        output_devices_elem->push_back(summarize_tracker_element(*i, summary_vec, rename_map));
    }


    // If the transmit wasn't assigned to a wrapper...
    if (transmit == nullptr)
        transmit = output_devices_elem;

    // A cancelled stream throws out of the serializer instead of writing the rest
    os.exceptions(std::ios::badbit);

    // Done
    Globalreg::globalreg->entrytracker->serialize(static_cast<std::string>(con->uri()), os, transmit, rename_map);
}


