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

#include <memory>

#include <stdio.h>
#include <time.h>
#include <list>
#include <map>
#include <vector>

#include "kismet_algorithm.h"

#ifdef HAVE_CPP17_PARALLEL
#include <execution>
#endif

#include <string>
#include <sstream>

#include "alertracker.h"
#include "base64.h"
#include "configfile.h"
#include "datasourcetracker.h"
#include "devicetracker.h"
#include "devicetracker_component.h"
#include "device_rules.h"
#include "devicetracker_view.h"
#include "entrytracker.h"
#include "globalregistry.h"
#include "gpstracker.h"
#include "json_adapter.h"
#include "device_periodic.h"
#include "kis_datasource.h"
#include "kis_databaselogfile.h"
#include "manuf.h"
#include "messagebus.h"
#include "packet.h"
#include "packetchain.h"
#include "range_tracker.h"
#include "pcapng_stream_futurebuf.h"
#include "util.h"
#include "zstr.hpp"

namespace {
    // Scan reports can carry a mask. mac_addr orders by the left operand's
    // mask, so mixing masks in the index can hide a device from equal_range.
    // Index the same full value device rules compare, leaving the device alone.
    mac_addr mac_index_key(mac_addr mac) {
        mac.maskbits = 64;
        return mac;
    }

    // Keys of modified devices; a leaf lock, taken with a device locked
    std::mutex mod_queue_mutex;
    std::vector<device_key> mod_queue;
    constexpr uint8_t rules_bit = 1;
    constexpr auto channel_bit = static_cast<uint8_t>(device_tracker::periodic_reader::channels);
    constexpr auto log_bit = static_cast<uint8_t>(device_tracker::periodic_reader::database);
    device_periodic::pending<device_key> channel_queue, log_queue;

    // Caller holds mod_queue_mutex. A device may be modified before joining
    // the view, so membership changes must enqueue even an already marked key.
    void queue_periodic(kis_tracked_device_base& dev, uint8_t bits) {
        if (bits & channel_bit)
            channel_queue.push(dev.get_key());
        if (bits & log_bit)
            log_queue.push(dev.get_key());
    }

    void queue_modified(kis_tracked_device_base *dev) {
        std::lock_guard<std::mutex> lk(mod_queue_mutex);
        const auto mask = kis_device_mod_mask.load(std::memory_order_relaxed);
        const auto missing = mask & ~dev->mod_queued.fetch_or(mask, std::memory_order_relaxed);
        if (missing & rules_bit)
            mod_queue.push_back(dev->get_key());
        queue_periodic(*dev, missing);
    }
}

device_tracker::device_tracker() :
    lifetime_global(),
    kis_database("devicetracker"),
    deferred_startup() {

    Globalreg::enable_pool_type<kis_historic_location>([](auto *a) { a->reset(); });

    phy_mutex.set_name("device_tracker::phy_mutex");
    devicelist_mutex.set_name("devicetracker::devicelist");
    kis_devicelist_mutex = &devicelist_mutex;
    kis_device_mod_hook.store(&queue_modified, std::memory_order_release);
    baseline_mac_mutex.set_name("device_tracker::baseline_macs");

    next_phy_id = 0;

    entrytracker =
        Globalreg::fetch_mandatory_global_as<entry_tracker>();

	eventbus =
		Globalreg::fetch_mandatory_global_as<event_bus>();

    alertracker =
        Globalreg::fetch_mandatory_global_as<alert_tracker>();

    timetracker =
        Globalreg::fetch_mandatory_global_as<time_tracker>();

    streamtracker =
        Globalreg::fetch_mandatory_global_as<stream_tracker>();

    device_base_id =
        entrytracker->register_field("kismet.device.base",
                tracker_element_factory<kis_tracked_device_base>(),
                "core device record");
    device_builder = std::make_shared<kis_tracked_device_base>(device_base_id);
    // Registered with DHCP naming off too, so device rules naming the fields still load
    kis_tracked_device_base::register_name_fields(entrytracker.get());
    device_list_base_id =
        entrytracker->register_field("kismet.device.list",
                tracker_element_factory<tracker_element_vector>(),
                "list of devices");


    device_summary_base_id =
        entrytracker->register_field("kismet.device.summary_list",
                tracker_element_factory<tracker_element_vector>(),
                "summary list of devices");

    device_update_required_id =
        entrytracker->register_field("kismet.devicelist.refresh",
                tracker_element_factory<tracker_element_uint8>(),
                "device list refresh recommended");
    device_update_timestamp_id =
        entrytracker->register_field("kismet.devicelist.timestamp",
                tracker_element_factory<tracker_element_uint64>(),
                "device list timestamp");

    ephemeral_tags_id =
        entrytracker->register_field("kismet.device.base.ephemeral_tags",
                tracker_element_factory<tracker_element_vector_string>(),
                "user tags set for this run only, which aren't saved");

    // These need unique IDs to be put in the map for serialization.
    // They also need unique field names, we can rename them with setlocalname
    dt_length_id =
        entrytracker->register_field("kismet.datatables.recordsTotal",
                tracker_element_factory<tracker_element_uint64>(),
                "datatable records total");
    dt_filter_id =
        entrytracker->register_field("kismet.datatables.recordsFiltered",
                tracker_element_factory<tracker_element_uint64>(),
                "datatable records filtered");
    dt_draw_id =
        entrytracker->register_field("kismet.datatables.draw",
                tracker_element_factory<tracker_element_uint64>(),
                "Datatable records draw ID");

    // Generate the system-wide packet RRD
    packets_rrd =
        entrytracker->register_and_get_field_as<kis_tracked_rrd<>>("kismet.device.packets_rrd",
            tracker_element_factory<kis_tracked_rrd<>>(), "Packets seen RRD");
    packets_rrd->defer_same_second_rollups();

	num_packets = num_datapackets = num_errorpackets =
		num_filterpackets = 0;

    packetchain =
        Globalreg::fetch_mandatory_global_as<packet_chain>();

	// Register global packet components used by the device tracker and
	// subsequent parts
	pack_comp_device =
		packetchain->register_packet_component("DEVICE");

	pack_comp_basicdata =
		packetchain->register_packet_component("BASICDATA");

    pack_comp_mangleframe =
		packetchain->register_packet_component("MANGLEDATA");

	pack_comp_datasrc =
		packetchain->register_packet_component("KISDATASRC");

    pack_comp_devicetag =
        packetchain->register_packet_component("DEVICETAG");

	// Common tracker, very early in the tracker chain
    packetchain_common_id =
        packetchain->register_handler([](void *auxdata, const std::shared_ptr<kis_packet>& in_packet) -> int {
				auto devicetracker = reinterpret_cast<device_tracker *>(auxdata);
                return devicetracker->common_tracker(in_packet);
            }, this, CHAINPOS_TRACKER, -100);


    // Post any events related to the device generated during tracking mode
    // (like a new device being created) at the very END of tracking, so that
    // the device has as complete a view as possible; if we trigger it at the
    // BEGINNING of the chain, we get only the generic device with none of the
    // phy-specific attachments.
    packetchain_tracking_done_id =
        packetchain->register_handler([](void *auxdata, const std::shared_ptr<kis_packet>& in_packet) -> int {
				auto devicetracker = reinterpret_cast<device_tracker *>(auxdata);
				for (const auto& e : in_packet->process_complete_events)
					devicetracker->eventbus->publish(e);
				return 1;
        }, this, CHAINPOS_TRACKER, 0x7FFFFFFF);

    if (!Globalreg::globalreg->kismet_config->fetch_opt_bool("tracker.devices.rrds", true)) {
        _MSG("Not tracking historical packet data to save RAM", MSGFLAG_INFO);
        ram_no_rrd = true;
    } else {
        ram_no_rrd = false;
    }

    if (!Globalreg::globalreg->kismet_config->fetch_opt_bool("tracker.views.seenby", true)) {
        _MSG("Not building device seenby views to save RAM", MSGFLAG_INFO);
        map_seenby_views = false;
    } else {
        map_seenby_views = true;
    }

    if (!Globalreg::globalreg->kismet_config->fetch_opt_bool("tracker.views.phy", true)) {
        _MSG("Not building device phy views to save RAM", MSGFLAG_INFO);
        map_phy_views = false;
    } else {
        map_phy_views = true;
    }

    if (Globalreg::globalreg->kismet_config->fetch_opt_bool("logging.kismetdb.devices", true)) {
        unsigned int lograte =
            Globalreg::globalreg->kismet_config->fetch_opt_uint("logging.kismetdb.devices_rate", 30);

        _MSG_INFO("Saving devices to the Kismet database log every {} seconds", lograte);

        databaselog_logging = false;

        databaselog_timer =
            timetracker->register_timer(std::chrono::seconds(lograte), 1,
                [this](int id) -> int {
                    // _MSG_DEBUG("logging at {}", std::chrono::system_clock::now());

                    if (databaselog_logging) {
                        // _MSG_DEBUG("tried to log at {}", std::chrono::system_clock::now());
                        _MSG_ERROR("Attempting to log devices, but devices are still being "
                                "saved from the last logging attempt.  It's possible your "
                                "system is slow or you have a very large number of devices "
                                "to log.  Try increasing the delay in 'logging.kismetdb.devices_rate' "
                                "in kismet_logging.conf");
                        return 1;
                    }

                    // Don't even attempt to log if we're not logging
                    auto dbf = Globalreg::fetch_global_as<kis_database_logfile>();
                    if (dbf == nullptr)
                        return 1;

                    if (!dbf->is_enabled())
                        return 1;

                    databaselog_write_devices();
                    // _MSG_DEBUG("done logging at {}", std::chrono::system_clock::now());

                    return 1;
                });
    } else {
        databaselog_timer = -1;
    }

#if 0
    last_devicelist_saved = 0;
#endif

    last_database_logged = 0;

    // Preload the vector for speed
    device_presize =
        Globalreg::globalreg->kismet_config->fetch_opt_uint("tracker.devices.presize", 1000);

    tracked_map.reserve(device_presize);

    // Set up the device timeout
    device_idle_expiration =
        Globalreg::globalreg->kismet_config->fetch_opt_int("tracker.devices.timeout", 0);

    if (device_idle_expiration != 0) {
        device_idle_min_packets =
            Globalreg::globalreg->kismet_config->fetch_opt_uint("tracker.devices.timeout_packets", 0);

        std::stringstream ss;
        ss << "Removing tracked devices which have been inactive for more than " <<
            device_idle_expiration << " seconds";

        if (device_idle_min_packets > 2)
            ss << " and fewer than " << device_idle_min_packets << " packets";

        _MSG(ss.str(), MSGFLAG_INFO);

		// Schedule device idle reaping every minute
        device_idle_timer =
            timetracker->register_timer(std::chrono::seconds(60), 1,
                [this](int eventid) -> int {
                    timetracker_event(eventid);
                    return 1;
                });
    } else {
        device_idle_timer = -1;
    }

	max_num_devices =
		Globalreg::globalreg->kismet_config->fetch_opt_uint("tracker.devices.max", 0);

	if (max_num_devices > 0) {
        _MSG_INFO("Limiting maximum number of devices to {}, older devices will be "
                "removed from tracking when this limit is reached.", max_num_devices);

		// Schedule max device reaping every 5 seconds
		max_devices_timer =
			timetracker->register_timer(SERVER_TIMESLICES_SEC * 5, NULL, 1,
                [this](int eventid) -> int {
                    timetracker_event(eventid);
                    return 1;
                });
	} else {
		max_devices_timer = -1;
	}

    full_refresh_time = (time_t) Globalreg::globalreg->last_tv_sec;

    track_persource_history =
        Globalreg::globalreg->kismet_config->fetch_opt_bool("tracker.devices.per_source_stats", false);

    track_history_cloud =
        Globalreg::globalreg->kismet_config->fetch_opt_bool("tracker.devices.location_cloud", false);

    if (track_history_cloud)
        _MSG_INFO("Location history cloud tracking enabled; this may use more RAM.  To "
                  "save RAM, set tracker.devices.location_cloud=false");

    // Initialize the view system
    view_vec = std::make_shared<tracker_element_vector>();
    rebuild_view_snapshot();

    auto httpd = Globalreg::fetch_mandatory_global_as<kis_net_beast_httpd>();

    httpd->register_route("/devices/views/all_views", {"GET", "POST"}, httpd->RO_ROLE, {},
            std::make_shared<kis_net_web_tracked_endpoint>(view_vec, get_devicelist_mutex()));

    httpd->register_route("/devices/multimac/devices", {"POST"}, httpd->RO_ROLE, {},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](shared_con con) -> std::shared_ptr<tracker_element> {
                    return multimac_endp_handler(con);
                }));

    httpd->register_route("/devices/multikey/devices", {"POST"}, httpd->RO_ROLE, {},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](shared_con con) -> std::shared_ptr<tracker_element> {
                    return multikey_endp_handler(con, false);
                }));

    httpd->register_route("/devices/multikey/as-object/devices", {"POST"}, httpd->RO_ROLE, {},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](shared_con con) -> std::shared_ptr<tracker_element> {
                    return multikey_endp_handler(con, true);
                }));

    httpd->register_route("/devices/all_devices", {"GET", "POST"}, httpd->RO_ROLE, {"ekjson", "itjson"},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](shared_con con) -> std::shared_ptr<tracker_element> {
                    // A copy in creation order; devices are locked individually as they're serialized
                    if (all_view == nullptr)
                        return std::make_shared<tracker_element_vector>();
                    return all_view->copy_devices();
                }));

    httpd->register_route("/devices/by-key/:key/device", {"GET", "POST"}, httpd->RO_ROLE, {},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](shared_con con) -> std::shared_ptr<tracker_element> {
                    auto key_k = con->uri_params().find(":key");
                    auto devkey = string_to_n<device_key>(key_k->second);

                    if (devkey.get_error())
                        throw kis_net_web_request_error("invalid device key");

                    auto dev = fetch_device(devkey);

                    if (dev == nullptr)
                        throw kis_net_web_not_found_error("no such device");

                    return dev;
                }));

    httpd->register_route("/devices/by-mac/:mac/devices", {"GET", "POST"}, httpd->RO_ROLE, {},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](shared_con con) -> std::shared_ptr<tracker_element> {
                    auto mac_k = con->uri_params().find(":mac");
                    auto mac = string_to_n<mac_addr>(mac_k->second);

                    if (mac.error())
                        throw kis_net_web_request_error("invalid device MAC");

                    auto devvec = std::make_shared<tracker_element_vector>();

                    {
                        KIS_CHECK_NO_DEVICE_LOCKS("device_tracker by-mac endpoint");
                        kis_lock_guard<kis_mutex> lk(get_devicelist_mutex(), "by-mac endpoint");

                        const auto mmp = tracked_mac_multimap.equal_range(mac);
                        for (auto mmpi = mmp.first; mmpi != mmp.second; ++mmpi)
                            devvec->push_back(mmpi->second);
                    }

                    return devvec;
                }));

    // Devices seen (last_time, by packet) or modified (mod_time, any state change such as a
    // new tag) after a timestamp; negative timestamps are relative to now
    auto device_time_endpoint = [this](bool modified) {
        return std::make_shared<kis_net_web_tracked_endpoint>(
                [this, modified](shared_con con) -> std::shared_ptr<tracker_element> {
                    auto ts_k = con->uri_params().find(":timestamp");
                    auto tv = string_to_n<long>(ts_k->second);

                    // find() doesn't insert into the request, and a non-object has no regex
                    const auto& req_json = con->json();
                    const auto regex = req_json.find("regex");

                    time_t ts;

                    if (tv < 0) {
                        ts = (time_t) Globalreg::globalreg->last_tv_sec + tv;
                    } else {
                        ts = tv;
                    }

                    auto ts_worker = device_tracker_view_function_worker(
                        [ts, modified](std::shared_ptr<kis_tracked_device_base> d) -> bool {
                            auto dev_ts = modified ? d->get_mod_time() : d->get_last_time();
                            if (dev_ts <= ts)
                                return false;
                            return true;
                        });

                    auto next_work_vec = do_device_work(ts_worker);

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
                });
    };

    httpd->register_route("/devices/last-time/:timestamp/devices", {"GET", "POST"}, httpd->RO_ROLE, {},
            device_time_endpoint(false));

    httpd->register_route("/devices/modified-since/:timestamp/devices", {"GET", "POST"}, httpd->RO_ROLE, {},
            device_time_endpoint(true));

    httpd->register_route("/devices/by-key/:key/set_name", {"POST"}, httpd->LOGON_ROLE, {"cmd"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](shared_con con) {
                    auto key_k = con->uri_params().find(":key");
                    auto devkey = string_to_n<device_key>(key_k->second);

                    if (devkey.get_error())
                        throw kis_net_web_request_error("invalid device key");

                    auto dev = fetch_device(devkey);

                    if (dev == nullptr)
                        throw kis_net_web_not_found_error("no such device");

                    std::string name = con->json()["username"];

                    set_device_user_name(dev, name);
                    recheck_rules(dev);

                    std::ostream os(&con->response_stream());
                    os << "Device name set\n";
                }));

    httpd->register_route("/devices/by-key/:key/set_tag", {"POST"}, httpd->LOGON_ROLE, {"cmd"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](shared_con con) {
                    auto key_k = con->uri_params().find(":key");
                    auto devkey = string_to_n<device_key>(key_k->second);

                    if (devkey.get_error())
                        throw kis_net_web_request_error("invalid device key");

                    auto dev = fetch_device(devkey);

                    if (dev == nullptr)
                        throw kis_net_web_not_found_error("no such device");

                    const auto& j = con->json();

                    if (!j.contains("tagname") || !j["tagname"].is_string() ||
                            !j.contains("tagvalue") || !j["tagvalue"].is_string())
                        throw std::runtime_error("expected tagname and tagvalue strings");

                    const std::string tag = j["tagname"];
                    const std::string content = j["tagvalue"];

                    if (tag.empty() || tag.size() > max_tag_name)
                        throw std::runtime_error("tagname must be 1 to 256 characters");
                    if (content.size() > max_tag_value)
                        throw std::runtime_error("tagvalue is longer than 65536 bytes");

                    bool ephemeral = false;
                    if (j.contains("ephemeral")) {
                        if (!j["ephemeral"].is_boolean())
                            throw std::runtime_error("ephemeral must be true or false");
                        ephemeral = j["ephemeral"];
                    }

                    bool ok;

                    if (tag == baseline_tag) {
                        // Added by hand: by the user, and clear of any hold a filter put on it
                        ok = set_device_tag(dev, tag, content, ephemeral);
                        if (ok)
                            apply_tag_ops({
                                    {dev, baseline_by_tag, "", true, false},
                                    {dev, baseline_by_tag, baseline_user, false, ephemeral},
                                    {dev, baseline_hold_tag, "", true, false},
                                    {dev, baseline_expired_tag, "", true, false},
                                });
                    } else {
                        ok = set_device_tag(dev, tag, content, ephemeral);
                    }

                    if (!ok)
                        throw std::runtime_error("the device has a saved tag by that name; an "
                                "ephemeral tag can't replace it");
                    recheck_rules(dev);

                    std::ostream os(&con->response_stream());
                    os << "Device tag set\n";
                }));

    httpd->register_route("/devices/by-key/:key/delete_tag", {"POST"}, httpd->LOGON_ROLE, {"cmd"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](shared_con con) {
                    auto key_k = con->uri_params().find(":key");
                    auto devkey = string_to_n<device_key>(key_k->second);

                    if (devkey.get_error())
                        throw kis_net_web_request_error("invalid device key");

                    auto dev = fetch_device(devkey);

                    if (dev == nullptr)
                        throw kis_net_web_not_found_error("no such device");

                    const auto& j = con->json();
                    if (!j.contains("tagname") || !j["tagname"].is_string())
                        throw std::runtime_error("expected a tagname string");

                    const std::string tag = j["tagname"];

                    if (!remove_device_tag(dev, tag))
                        throw std::runtime_error("no such tag");

                    // Taken out by hand: baseline filters leave it out until it's added back
                    if (tag == baseline_tag)
                        apply_tag_ops({
                                {dev, baseline_by_tag, "", true, false},
                                {dev, baseline_hold_tag, baseline_user, false, false},
                            });
                    recheck_rules(dev);

                    std::ostream os(&con->response_stream());
                    os << "Device tag deleted\n";
                }));

    httpd->register_route("/devices/pcap/by-key/:key/packets", {"GET"}, httpd->RO_ROLE, {"pcapng"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    auto key_k = con->uri_params().find(":key");
                    auto devkey = string_to_n<device_key>(key_k->second);

                    if (devkey.get_error())
                        throw kis_net_web_request_error("invalid device key");

                    auto pcapng =
						std::make_shared<pcapng_stream_packetchain<pcapng_devicetracker_accept_ftor, pcapng_stream_select_ftor>>(&con->response_stream(),
								pcapng_devicetracker_accept_ftor(devkey), pcapng_stream_select_ftor(), (size_t) 1024*512);

                    con->clear_timeout();
                    con->set_target_file(fmt::format("kismet-device-{}.pcapng", devkey));

                    scoped_streamer stream_reg(streamtracker, pcapng, fmt::format("kismet-device-{}.pcapng", devkey),
                            "pcapng", "httpd",
                            fmt::format("pcapng of packets for dev key {}", devkey));

                    pcapng->start_stream();

                    // Once the packet handler exists to stop; runs at once if the client already left
                    con->set_closure_cb([pcapng]() { pcapng->stop_stream("http connection lost"); });

                    pcapng->block_until_stream_done();

                }));

    httpd->register_route("/devices/alerts/mac/:type/add", {"POST"}, httpd->LOGON_ROLE, {"cmd"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    auto type = con->uri_params()[":type"];
                    int type_set = 0;

                    if (type == "found")
                        type_set = 1;
                    else if (type == "lost")
                        type_set = 2;
                    else if (type == "both")
                        type_set = 3;
                    else
                        throw kis_net_web_request_error("Unknown alert type, expected found, lost, or both");

                    std::vector<mac_addr> mac_list;


                    if (!con->json()["mac"].is_null()) {
                        auto mac = mac_addr(con->json()["mac"].get<std::string>());

                        if (mac.error())
                            throw std::runtime_error("invalid MAC address");

                        mac_list.push_back(mac);
                    }

                    if (con->json()["macs"].is_array()) {
                        for (const auto& jv : con->json()["macs"]) {
                            auto mac = mac_addr(jv.get<std::string>());

                            if (mac.error())
                                throw std::runtime_error("invalid MAC address in macs list");

                            mac_list.push_back(mac);
                        }
                    }

                    if (mac_list.size() == 0)
                        throw std::runtime_error("expected MAC address in mac or macs[]");

                    kis_lock_guard<kis_mutex> mlk(macdevice_mutex, "macdevice add endpoint");
                    macdevice_alerts_active.store(true, std::memory_order_release);

                    for (const auto& mi : mac_list) {
                        auto ek = macdevice_alert_conf_map.find(mi);

                        if (ek != macdevice_alert_conf_map.end())
                            ek->second |= type_set;
                        else
                            macdevice_alert_conf_map[mi] = type_set;
                    }
                }));

    httpd->register_route("/devices/alerts/mac/:type/remove", {"POST"}, httpd->LOGON_ROLE, {"cmd"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    auto type = con->uri_params()[":type"];
                    int type_set = 0;

                    if (type == "found")
                        type_set = 1;
                    else if (type == "lost")
                        type_set = 2;
                    else if (type == "both")
                        type_set = 3;
                    else
                        throw kis_net_web_request_error("Unknown alert type, expected found, lost, or both");

                    std::vector<mac_addr> mac_list;

                    if (!con->json()["mac"].is_null()) {
                        auto mac = mac_addr(con->json()["mac"].get<std::string>());

                        if (mac.error())
                            throw std::runtime_error("invalid MAC address");

                        mac_list.push_back(mac);
                    }

                    if (con->json()["macs"].is_array()) {
                        for (const auto& jv : con->json()["macs"]) {
                            auto mac = mac_addr(jv.get<std::string>());

                            if (mac.error())
                                throw std::runtime_error("invalid MAC address in macs list");

                            mac_list.push_back(mac);
                        }
                    }

                    if (mac_list.size() == 0)
                        throw std::runtime_error("expected MAC address in mac or macs[]");

                    kis_lock_guard<kis_mutex> mlk(macdevice_mutex, "macdevice remove endpoint");

                    for (const auto& mi : mac_list) {
                        auto ek = macdevice_alert_conf_map.find(mi);

                        if (ek != macdevice_alert_conf_map.end()) {
                            ek->second &= ~type_set;

                            if (ek->second == 0) {
                                for (unsigned int mi2 = 0; mi2 < macdevice_flagged_vec.size(); mi2++) {
                                    if (mi == macdevice_flagged_vec[mi2]->get_macaddr()) {
                                        macdevice_flagged_vec.erase(macdevice_flagged_vec.begin() + mi2);
                                        break;
                                    }
                                }

                                macdevice_alert_conf_map.erase(ek);
                            }
                        }
                    }
                    if (macdevice_alert_conf_map.empty())
                        macdevice_alerts_active.store(false, std::memory_order_release);
                }));

    httpd->register_route("/devices/alerts/mac/:type/macs", {"GET"}, httpd->RO_ROLE, {},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) -> std::shared_ptr<tracker_element_vector> {
                    auto type = con->uri_params()[":type"];
                    int type_set = 0;

                    if (type == "found")
                        type_set = 1;
                    else if (type == "lost")
                        type_set = 2;
                    else if (type == "both")
                        type_set = 3;
                    else
                        throw kis_net_web_request_error("Unknown alert type, expected found, lost, or both");

                    auto ret = std::make_shared<tracker_element_vector>();

                    kis_lock_guard<kis_mutex> mlk(macdevice_mutex, "macdevice list endpoint");

                    for (const auto& mi : macdevice_alert_conf_map) {
                        if ((mi.second & type_set))
                            ret->push_back(std::make_shared<tracker_element_mac_addr>(mi.first));
                    }

                    return ret;
                }));

    httpd->register_websocket_route("/devices/monitor", httpd->RO_ROLE, {"ws"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {

                // consumer-supplied key# per monitor request, timer id of monitor event; lives
                // for the whole connection since handle_request blocks until it closes
                std::unordered_map<unsigned int, int> key_timer_map;

                auto ws =
                    std::make_shared<kis_net_web_websocket_endpoint>(con,
                        [this, con, &key_timer_map](std::shared_ptr<kis_net_web_websocket_endpoint> ws,
                            std::shared_ptr<boost::asio::streambuf> buf, bool text) mutable {
                        if (!text) {
							for (const auto& ti : key_timer_map) {
								timetracker->remove_timer(ti.second);
							}

                            ws->close();
                            return;
                        }

                        std::stringstream ss(boost::beast::buffers_to_string(buf->data()));
                        nlohmann::json json;

                        unsigned int req_id;

                        try {
                            ss >> json;

                            if (!json["cancel"].is_null()) {
                                auto kt_v = key_timer_map.find(json["cancel"]);
                                if (kt_v != key_timer_map.end()) {
                                    timetracker->remove_timer(kt_v->second);
                                    key_timer_map.erase(kt_v);
                                }
                            }

                            if (!json["monitor"].is_null()) {
                                req_id = json["request"];

                                std::string format_t = "json";

                                if (!json["format"].is_null())
                                    format_t = json["format"];

                                auto dev_r = json["monitor"];
                                auto dev_k = device_key(json["monitor"].get<std::string>());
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
                                // serializes them with the fields record.  Mod times are whole
                                // seconds, so a device changed in the second of the last send
                                // (such as a tag set on a quiet device) is sent again, not lost
                                auto tid =
                                    timetracker->register_timer(std::chrono::seconds(rate), true,
                                            [this, con, dev_r, dev_k, dev_m, json, ws, last_tm, rename_map, format_t](int) -> int {
                                                if (dev_r == "*") {
                                                    auto worker = device_tracker_view_function_worker([json, last_tm, format_t, this, ws](std::shared_ptr<kis_tracked_device_base> dev) -> bool {
                                                        if (dev->get_mod_time() >= *last_tm) {
                                                            std::stringstream ss;
                                                            entrytracker->serialize_with_json_summary(format_t, ss, dev, json);
                                                            auto data = ss.str();
                                                            ws->write(data);
                                                        }

                                                        return false;
                                                    });

                                                    do_device_work(worker);
                                                } else if (!dev_k.get_error()) {
                                                    kis_lock_guard<kis_mutex> lk(get_devicelist_mutex(), "ws monitor timer serialize lambda");

                                                    auto dev = fetch_device(dev_k);
                                                    if (dev != nullptr) {
                                                        if (dev->get_mod_time() >= *last_tm) {
                                                            std::stringstream ss;
                                                            entrytracker->serialize_with_json_summary(format_t, ss, dev, json);
                                                            auto data = ss.str();
                                                            ws->write(data);
                                                        }
                                                    }
                                                } else if (!dev_m.error()) {
                                                    kis_lock_guard<kis_mutex> lk(get_devicelist_mutex(), "ws monitor timer serialize lambda");

                                                    const auto mmp = tracked_mac_multimap.equal_range(dev_m);
                                                    for (auto mmpi = mmp.first; mmpi != mmp.second; ++mmpi) {
                                                        if (mmpi->second->get_mod_time() >= *last_tm) {
                                                            std::stringstream ss;
                                                            entrytracker->serialize_with_json_summary(format_t, ss, mmpi->second, json);
                                                            auto data = ss.str();
                                                            ws->write(data);
                                                        }
                                                    }
                                                }

                                                *last_tm = (time_t) Globalreg::globalreg->last_tv_sec;

                                                return 1;
                                            });

                                key_timer_map[req_id] = tid;
                            }

                        } catch (const std::exception& e) {
							for (const auto& ti : key_timer_map) {
								timetracker->remove_timer(ti.second);
							}

                            key_timer_map.clear();

                            _MSG_ERROR("Invalid device monitor request: {}", e.what());
                            return;
                        }

                    });

                ws->text();

                try {
                    ws->handle_request(con);
                } catch (...) { }

                for (const auto& ti : key_timer_map)
                    timetracker->remove_timer(ti.second);
            }));

    phy_phyentry_id =
        entrytracker->register_field("kismet.phy.phy",
                tracker_element_factory<tracker_element_map>(),
                "Kismet PHY handler");

    phy_phyname_id =
        entrytracker->register_field("kismet.phy.phy_name",
                tracker_element_factory<tracker_element_string>(),
                "Phy name (consistent across executions)");

    phy_phyid_id =
        entrytracker->register_field("kismet.phy.phy_id",
                tracker_element_factory<tracker_element_uint32>(),
                "Phy ID (dynamic runtime index, may change between executions)");

    phy_devices_count_id =
        entrytracker->register_field("kismet.phy.device_count",
                tracker_element_factory<tracker_element_uint64>(),
                "Devices present in phy");

    phy_packets_count_id =
        entrytracker->register_field("kismet.phy.packet_count",
                tracker_element_factory<tracker_element_uint64>(),
                "Packets seen in phy");

    httpd->register_route("/phy/all_phys", {"GET", "POST"}, httpd->RO_ROLE, {},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](shared_con con) -> std::shared_ptr<tracker_element> {
                    return all_phys_endp_handler(std::move(con));
            }));

    // Open and upgrade the DB, default path
    database_open("");
    database_upgrade_db();

    new_datasource_evt_id =
        eventbus->register_listener(datasource_tracker::event_new_datasource(),
                [this](std::shared_ptr<eventbus_event> evt) {
                    handle_new_datasource_event(std::move(evt));
                });

    new_device_evt_id =
        eventbus->register_listener(device_tracker::event_new_device(),
                [this](std::shared_ptr<eventbus_event> evt) {
                    handle_new_device_event(std::move(evt));
                });

    devicefound_timeout =
        Globalreg::globalreg->kismet_config->fetch_opt_uint("alerts.devicefound.timeout", 60);
    devicelost_timeout =
        Globalreg::globalreg->kismet_config->fetch_opt_uint("alerts.devicelost.timeout", 60);

    alert_macdevice_found_ref =
        alertracker->activate_configured_alert("DEVICEFOUND",
                "SYSTEM", kis_alert_severity::high,
                "A target device has been seen", -1);
    alert_macdevice_lost_ref =
        alertracker->activate_configured_alert("DEVICELOST",
                "SYSTEM", kis_alert_severity::high,
                "A target device has timed out", -1);

    auto found_vec =
        Globalreg::globalreg->kismet_config->fetch_opt_vec("alerts.devicefound.macs");
    for (const auto& m : found_vec) {
        auto mac = mac_addr(m);

        if (mac.state.error) {
            _MSG_ERROR("Invalid 'alerts.devicefound.macs=' option, expected MAC address "
                    "or MAC address mask");
            continue;
        }

        macdevice_alert_conf_map[mac] = 1;
    }

    auto lost_vec =
        Globalreg::globalreg->kismet_config->fetch_opt_vec("alerts.devicelost.macs");
    for (const auto& m : lost_vec) {
        auto mac = mac_addr(m);

        if (mac.state.error) {
            _MSG_ERROR("Invalid 'alerts.devicelost.macs=' option, expected MAC address "
                    "or MAC address mask.");
            continue;
        }

        auto k = macdevice_alert_conf_map.find(mac);
        if (k != macdevice_alert_conf_map.end())
            k->second = 3;
        else
            macdevice_alert_conf_map[mac] = 2;
    }

    macdevice_alerts_active.store(!macdevice_alert_conf_map.empty(), std::memory_order_release);

    macdevice_alert_timeout_timer =
        timetracker->register_timer(std::chrono::seconds(30), 1,
                [this](int) -> int {
                    macdevice_timer_event();
                    return 1;
                });

    device_location_signal_threshold =
        Globalreg::globalreg->kismet_config->fetch_opt_as<int>("tracker.location.signal_threshold_dbm", 0);

    if (device_location_signal_threshold != 0)
        _MSG_INFO("Device locations will only use packets at or above {} dBm; packets "
                "without a signal level are always used.", device_location_signal_threshold);

    // httpd->register_alias("/devices/summary/devices.json", "/devices/views/all/devices.json");
}

void device_tracker::trigger_deferred_startup() {
    // Defer view creation
    all_view =
        std::make_shared<device_tracker_view>("all",
                "All devices",
                [](const std::shared_ptr<kis_tracked_device_base>&) -> bool {
                    return true;
                },
                [](const std::shared_ptr<kis_tracked_device_base>&) -> bool {
                    return true;
                });
    all_view->fixed_membership = true;
    all_view->track_periodic_changes = true;
    add_view(all_view);

}

device_tracker::~device_tracker() {
    enable_modified_queue(false);
    {
        std::lock_guard<std::mutex> lk(mod_queue_mutex);
        kis_device_mod_mask.store(0, std::memory_order_release);
        kis_device_mod_hook.store(nullptr, std::memory_order_release);
        channel_queue.invalidate();
        log_queue.invalidate();
    }
    kis_devicelist_mutex = nullptr;

    // The kis_database destructor closes the handle after this runs
    {
        kis_lock_guard<kis_mutex> lk(ds_mutex, "~device_tracker stored stmts");
        finalize_stored_stmts();
    }

    if (eventbus != nullptr) {
        eventbus->remove_listener(new_datasource_evt_id);
        eventbus->remove_listener(new_device_evt_id);
    }

    Globalreg::globalreg->devicetracker = nullptr;
    Globalreg::globalreg->remove_global(global_name());

    packetchain = Globalreg::fetch_mandatory_global_as<packet_chain>();
    if (packetchain != nullptr) {
        packetchain->remove_handler(packetchain_common_id, CHAINPOS_TRACKER);
        packetchain->remove_handler(packetchain_tracking_done_id, CHAINPOS_TRACKER);
    }

    timetracker = Globalreg::fetch_global_as<time_tracker>();
    if (timetracker != nullptr) {
        timetracker->remove_timer(device_idle_timer);
        timetracker->remove_timer(max_devices_timer);
        timetracker->remove_timer(device_storage_timer);
    }

    // TODO broken for now
    /*
	if (track_filter != NULL)
		delete track_filter;
    */

    phy_handler_map.clear();

    tracked_mac_multimap.clear();
}

void device_tracker::macdevice_timer_event() {
    time_t now = Globalreg::globalreg->last_tv_sec;

    // Devices are locked after the flagged list is released; copy it first
    std::vector<std::shared_ptr<kis_tracked_device_base>> flagged;

    {
        kis_lock_guard<kis_mutex> mlk(macdevice_mutex, "macdevice timer copy");
        flagged = macdevice_flagged_vec;
    }

    std::vector<std::shared_ptr<kis_tracked_device_base>> lost;

    for (const auto& k : flagged) {
        censor::marked_string alrt;
        std::string channel;

        {
            kis_device_lock dlk(k, true);

            if (now - k->get_mod_time() <= devicelost_timeout)
                continue;

            alrt = censor::format("Monitored device {} ({}) hasn't been seen for {} "
                    "seconds.", k->get_macaddr(), censor::name(k->get_commonname()),
                    devicelost_timeout);
            channel = k->get_channel();
        }

        alertracker->raise_alert(alert_macdevice_lost_ref,
                nullptr, mac_addr{0}, k->get_macaddr(),
                mac_addr{0}, mac_addr{0}, channel,
                alrt);

        lost.push_back(k);
    }

    // Drop the lost devices; anything flagged since the copy is kept
    if (!lost.empty()) {
        kis_lock_guard<kis_mutex> mlk(macdevice_mutex, "macdevice timer prune");

        macdevice_flagged_vec.erase(std::remove_if(macdevice_flagged_vec.begin(), macdevice_flagged_vec.end(),
                    [&lost](const std::shared_ptr<kis_tracked_device_base>& d) {
                        return std::find(lost.begin(), lost.end(), d) != lost.end();
                    }), macdevice_flagged_vec.end());
    }
}

kis_phy_handler *device_tracker::fetch_phy_handler(int in_phy) {
    kis_shared_lock<kis_shared_mutex> lk(phy_mutex, "fetch_phy_handler");

	auto i = phy_handler_map.find(in_phy);

	if (i == phy_handler_map.end())
		return NULL;

	return i->second.get();
}

kis_phy_handler *device_tracker::fetch_phy_handler_by_name(const std::string& in_name) {
    kis_shared_lock<kis_shared_mutex> lk(phy_mutex, "fetch_phy_handler_by_name");

    for (const auto& i : phy_handler_map) {
        if (i.second->fetch_phy_name() == in_name) {
            return i.second.get();
        }
    }
    return NULL;
}

std::string device_tracker::fetch_phy_name(int in_phy) {
    if (in_phy == KIS_PHY_ANY) {
        return "ANY";
    }

    kis_phy_handler *phyh = fetch_phy_handler(in_phy);

    if (phyh == NULL) {
        return "UNKNOWN";
    }

    return phyh->fetch_phy_name();
}

int device_tracker::fetch_num_devices() {
    kis_lock_guard<kis_mutex> lk(get_devicelist_mutex(), "device_tracker fetch_num_devices");

    return tracked_map.size();
}

int device_tracker::fetch_num_packets() {
    return num_packets;
}


// The weak builder is never destroyed: phy destructors unregister hooks a builder never set up
int device_tracker::register_phy_handler(kis_phy_handler *in_weak_handler) {
    kis_unique_lock<kis_shared_mutex> lk(phy_mutex, "device_tracker register_phy_handler");

	int num = next_phy_id++;

    lk.unlock();
	auto strong_owner = std::unique_ptr<kis_phy_handler>(in_weak_handler->create_phy_handler(num));
    lk.lock();

    // Handlers are never removed until shutdown, so the pointer stays valid once unlocked
	kis_phy_handler *strongphy = strong_owner.get();
	phy_handler_map[num] = std::move(strong_owner);

	phy_packets[num] = 0;
	phy_datapackets[num] = 0;
	phy_errorpackets[num] = 0;
	phy_filterpackets[num] = 0;

    // phy_mutex is not recursive; release it before building views and publishing events
    lk.unlock();

    // Plugins register phys after the httpd and IO threads start; phy_view_map readers hold
    // devicelist_mutex.  The view (and its routes) is built unlocked, phy ids are never reused.
    if (map_phy_views) {
        auto phy_id = strongphy->fetch_phy_id();

        auto phy_view =
            std::make_shared<device_tracker_view>(fmt::format("phy-{}", strongphy->fetch_phy_name()),
                    fmt::format("{} devices", strongphy->fetch_phy_name()),
                    std::vector<std::string>{"phy", strongphy->fetch_phy_name()},
                    [phy_id](std::shared_ptr<kis_tracked_device_base> dev) -> bool {
                        return dev->get_phyid() == phy_id;
                    },
                    [phy_id](std::shared_ptr<kis_tracked_device_base> dev) -> bool {
                        return dev->get_phyid() == phy_id;
                    }
                    );

        phy_view->fixed_membership = true;
        if (!strongphy->fetch_phy_indexed()) {
            phy_view->set_indexed(false);
        }

        bool inserted = false;
        {
            kis_lock_guard<kis_mutex> dlk(devicelist_mutex, "device_tracker register_phy_handler phy_view_map");
            inserted = phy_view_map.try_emplace(phy_id, phy_view).second;
        }

        if (inserted) {
            add_view(phy_view);
        }
    }

    auto evt = eventbus->get_eventbus_event(event_new_phy());
    evt->get_event_content()->insert(event_new_phy(),
            std::make_shared<tracker_element_string>(strongphy->fetch_phy_name()));
    eventbus->publish(evt);

    _MSG_INFO("Registered PHY handler '{}' as ID {}", strongphy->fetch_phy_name(), num);

	return num;
}

void device_tracker::update_full_refresh() {
    full_refresh_time = (time_t) Globalreg::globalreg->last_tv_sec;
}

std::shared_ptr<kis_tracked_device_base> device_tracker::fetch_device(const device_key& in_key) {
    KIS_CHECK_NO_DEVICE_LOCKS("device_tracker fetch_device");
    kis_lock_guard<kis_mutex> lk(get_devicelist_mutex(), "device_tracker fetch_device");

	device_itr i = tracked_map.find(in_key);

	if (i != tracked_map.end())
		return i->second;

	return NULL;
}

std::shared_ptr<kis_tracked_device_base> device_tracker::fetch_device_nr(const device_key& in_key) {
	device_itr i = tracked_map.find(in_key);

	if (i != tracked_map.end())
		return i->second;

	return NULL;
}

// Fetch one or more devices by mac address or mac mask
std::vector<std::shared_ptr<kis_tracked_device_base>> device_tracker::fetch_devices(const mac_addr& in_mac) {
    KIS_CHECK_NO_DEVICE_LOCKS("device_tracker fetch_devices");
    kis_lock_guard<kis_mutex> lk(get_devicelist_mutex(), "device_tracker fetch_device mac");
    std::vector<std::shared_ptr<kis_tracked_device_base>> ret;

    const auto mmp = tracked_mac_multimap.equal_range(in_mac);
    for (auto mmpi = mmp.first; mmpi != mmp.second; ++mmpi) {
        ret.push_back(mmpi->second);
    }

    return ret;
}

int device_tracker::common_tracker(const std::shared_ptr<kis_packet>& in_pack) {
    kis_shared_lock<kis_shared_mutex> lk(phy_mutex, "device_tracker common_tracker");

    // All the statistics counters are atomic.
    // Phy specific counters are atomic inside a map protected by the phy mutex
    // RRDs have their own internal locking mechanisms to render them thread-safe
    // We only need to protect the integrity of a phy being added/removed during this

	if (in_pack->error) {
		// and bail
		num_errorpackets++;
		return 0;
	}

    if (!ram_no_rrd)
        packets_rrd->add_sample(1, Globalreg::globalreg->last_tv_sec);

    num_packets++;

	// If we can't figure it out at all (no common layer) just bail
	if (!in_pack->common_info.common_info_ok)
		return 0;

	if (in_pack->common_info.error) {
		// If we couldn't get any common data consider it an error
		// and bail
		num_errorpackets++;

		if (phy_handler_map.find(in_pack->common_info.phyid) != phy_handler_map.end()) {
			phy_errorpackets[in_pack->common_info.phyid]++;
		}

		return 0;
	}

	if (in_pack->filtered) {
		num_filterpackets++;
	}

	// Make sure our PHY is sane
	if (phy_handler_map.find(in_pack->common_info.phyid) == phy_handler_map.end()) {
        _MSG_ERROR("Invalid phy id {} in packet: something is wrong", in_pack->common_info.phyid);
		return 0;
	}

	phy_packets[in_pack->common_info.phyid]++;

	if (in_pack->error || in_pack->common_info.error) {
		phy_errorpackets[in_pack->common_info.phyid]++;
	}

	if (in_pack->filtered) {
		phy_filterpackets[in_pack->common_info.phyid]++;
		num_filterpackets++;
	} else {
		if (in_pack->common_info.type == packet_basic_data) {
			num_datapackets++;
			phy_datapackets[in_pack->common_info.phyid]++;
		}
	}

	return 1;
}

// This function handles populating the base common info about a device, transforming a
// kis_common_info record into a full kis_tracked_device_base (or updating an existing
// kis_tracked_device_base record);
//
// Because a phy can create multiple devices from a single packet (such as WiFi creating
// the access point, source, and destination devices), only the specific common device
// being passed will be updated.
// Add a position to one of a device's location sets (where kismet heard it,
// or where it reports itself): the full average once a second, and the
// history cloud at the same rate, the bounds and last location on every packet
void device_tracker::update_location_set(const std::shared_ptr<kis_tracked_location>& loc,
        const kis_gps_packinfo& gps, const std::shared_ptr<kis_packet>& in_pack,
        const std::function<std::shared_ptr<kis_location_rrd> ()>& get_cloud) {

    if (loc->get_last_location_time() != Globalreg::globalreg->last_tv_sec) {
        loc->set_last_location_time(Globalreg::globalreg->last_tv_sec);

        loc->add_loc_with_avg(gps.lat, gps.lon, gps.alt, gps.fix, gps.speed, gps.heading_if_valid(),
                gps.tv.tv_sec != 0 ? &gps.tv : &in_pack->ts);

        // Throttle history cloud to one update per second to prevent floods of
        // data from swamping the cloud
        if (track_history_cloud && gps.fix >= 2) {
            auto histloc = Globalreg::globalreg->entrytracker->new_from_pool<kis_historic_location>();

            histloc->set_lat(gps.lat);
            histloc->set_lon(gps.lon);
            histloc->set_alt(gps.alt);
            histloc->set_speed(gps.speed);
            histloc->set_heading(gps.heading);

            histloc->set_time_sec(in_pack->ts.tv_sec);

            if (in_pack->signal_info.data_ok) {
                if (freq_bounds::khz_valid(in_pack->signal_info.freq_khz))
                    histloc->set_frequency(in_pack->signal_info.freq_khz);
                if (in_pack->signal_info.signal_dbm != 0)
                    histloc->set_signal(in_pack->signal_info.signal_dbm);
                else
                    histloc->set_signal(in_pack->signal_info.signal_rssi);
            }

            get_cloud()->add_sample(histloc);
        }
    } else {
        loc->add_loc(gps.lat, gps.lon, gps.alt, gps.fix, gps.speed, gps.heading_if_valid(),
                gps.tv.tv_sec != 0 ? &gps.tv : &in_pack->ts);
    }
}

void device_tracker::update_reported_location(const std::shared_ptr<kis_tracked_device_base>& device,
        const std::string& kind, const std::shared_ptr<kis_packet>& in_pack) {
    auto rt = range.load(std::memory_order_acquire);

    if (rt != nullptr) {
        // Where the device said it was before this packet, to check the new position by
        double plat = 0, plon = 0;
        time_t ptime = 0;
        if (device->has_reported_location()) {
            auto loc = device->get_reported_location();
            if (loc->has_last_loc()) {
                auto last = loc->get_last_loc();
                plat = last->get_lat();
                plon = last->get_lon();
                ptime = last->has_time_sec() ? last->get_only_time_sec() : 0;
            }
        }

        rt->add(kind, in_pack, in_pack->gps_info, in_pack->reported_gps, plat, plon, ptime);
    }

    update_location_set(device->get_reported_location(), in_pack->reported_gps, in_pack,
            [&device]() { return device->get_reported_location_cloud(); });
}

std::shared_ptr<kis_tracked_device_base>
    device_tracker::update_common_device(const mac_addr& in_mac, kis_phy_handler *in_phy,
            const std::shared_ptr<kis_packet>& in_pack,
            unsigned int in_flags, const std::string& in_basic_type) {
    bool n;
    return update_common_device(in_mac, in_phy, in_pack, in_flags, in_basic_type, n);
}

std::shared_ptr<kis_tracked_device_base>
    device_tracker::update_common_device(const mac_addr& in_mac, kis_phy_handler *in_phy,
            const std::shared_ptr<kis_packet>& in_pack,
            unsigned int in_flags, const std::string& in_basic_type, bool &new_device) {
    kis_device_lock dlg;
    auto device = update_common_device_impl(in_mac, in_phy, in_pack, in_flags, in_basic_type,
            new_device, dlg, nullptr);
    dlg.unlock();

    // Without a packet to carry the new device event, publish it now that the device is
    // unlocked
    if (new_device && in_pack == nullptr) {
        new_view_device(device);
        auto evt = eventbus->get_eventbus_event(event_new_device());
        evt->get_event_content()->insert(event_new_device(), device);
        eventbus->publish(evt);
    }

    return device;
}

std::shared_ptr<kis_tracked_device_base>
    device_tracker::update_common_device(const mac_addr& in_mac, kis_phy_handler *in_phy,
            const std::shared_ptr<kis_packet>& in_pack,
            unsigned int in_flags, const std::string& in_basic_type,
            kis_device_lock& held_lock, bool *freq_changed) {
    if (in_pack == nullptr)
        throw std::runtime_error("update_common_device with a held lock requires a packet");

    bool new_device;
    return update_common_device_impl(in_mac, in_phy, in_pack, in_flags, in_basic_type,
            new_device, held_lock, freq_changed);
}

std::shared_ptr<kis_tracked_device_base>
    device_tracker::update_common_device_impl(const mac_addr& in_mac, kis_phy_handler *in_phy,
            const std::shared_ptr<kis_packet>& in_pack,
            unsigned int in_flags, const std::string& in_basic_type, bool &new_device,
            kis_device_lock& dlg, bool *freq_changed) {

    // Find or create the device under the device list lock, then update it holding only
    // its own lock; a device expired in between is looked up (or created) again
    KIS_CHECK_NO_DEVICE_LOCKS("device_tracker update_common_device");

    new_device = false;

    if (freq_changed != nullptr)
        *freq_changed = false;

    std::shared_ptr<kis_tracked_device_base> device;
    device_key key(in_phy->fetch_phyname_hash(), in_mac);

    // The manufacturer, stored name, and stored tags of a new device are looked up without
    // holding the device list lock, then the list is checked again before the device is
    // created, so a new device is never visible without them
    std::shared_ptr<tracker_element_string> new_manuf;
    stored_device_info stored;
    bool lookups_done = false;

    while (true) {
        bool need_lookups = false;

        {
            kis_lock_guard<kis_mutex> lg(get_devicelist_mutex(), "device_tracker update_common_device");

            device = fetch_device_nr(key);

            if (device == nullptr && !(in_flags & UCD_UPDATE_EXISTING_ONLY) && !lookups_done) {
                need_lookups = true;
            } else if (device == nullptr) {
                if (in_flags & UCD_UPDATE_EXISTING_ONLY)
                    return nullptr;

                device = std::make_shared<kis_tracked_device_base>(device_builder.get());

                device->set_kis_internal_id(next_device_id++);

                device->set_key(key);

                device->set_macaddr(in_mac);
                device->set_tracker_phyname(get_cached_phyname(in_phy->fetch_phy_name()));
                device->set_phyid(in_phy->fetch_phy_id());
                device->set_requires_list_lock(!in_phy->uses_device_locking());

                device->set_server_uuid(Globalreg::globalreg->server_uuid);

                device->set_first_time(in_pack->ts.tv_sec);

                // Seen now, so the idle timer can't expire it before its first update
                device->set_last_time(in_pack->ts.tv_sec);

                {
                    const auto nt = resolve_new_device_type(in_basic_type);
                    device->set_simple_type(nt.simple);
                    if (nt.display != nullptr)
                        device->set_display_type(device_display_type{nt.display});
                }

                if (new_manuf != nullptr)
                    device->set_manuf(new_manuf);

                if (stored.has_name)
                    device->set_username(stored.name);

                for (const auto& t : stored.tags) {
                    auto tagc = std::make_shared<tracker_element_string>();
                    tagc->set(t.second);
                    device->get_tag_map()->insert(t.first, tagc);

                    if (t.first == baseline_tag)
                        count_baseline(in_mac, true);
                }

                // Add it before releasing the list so other threads find this device
                tracked_map[key] = device;
                tracked_mac_multimap.emplace(mac_index_key(in_mac), device);
                phy_device_counts[in_phy->fetch_phy_id()]++;

                new_device = true;
            }
        }

        if (need_lookups) {
            if (Globalreg::globalreg->manufdb != nullptr)
                new_manuf = Globalreg::globalreg->manufdb->lookup_oui(in_mac);

            const auto keystring = key.as_string();
            lookup_stored_name(keystring, stored);
            lookup_stored_tags(keystring, stored);

            lookups_done = true;
            continue;
        }

        dlg.lock(device, false);

        if (device->get_removed()) {
            dlg.unlock();
            continue;
        }

        const bool moved = update_common_device_locked(device, in_mac, in_pack, in_flags, new_device);

        if (freq_changed != nullptr)
            *freq_changed = moved;

        break;
    }

    // Flag the packet to trigger a new device event at the end of the packet processing
    // stage of the chain; packetless updates are published by the caller once unlocked
    if (new_device && in_pack != nullptr) {
        auto evt = eventbus->get_eventbus_event(event_new_device());
        evt->get_event_content()->insert(event_new_device(), device);
        in_pack->process_complete_events.push_back(evt);
    }

    return device;
}

bool device_tracker::update_device_radio(const std::shared_ptr<kis_tracked_device_base>& device,
        const std::shared_ptr<kis_packet>& in_pack, unsigned int in_flags) {
    bool freq_changed = false;

	if ((in_flags & UCD_UPDATE_FREQUENCIES)) {
        bool set_channel = false;
        bool set_freq = false;

        if (in_pack->common_info.common_info_ok) {
            if (!in_pack->common_info.channel.empty() && in_pack->common_info.channel != "0") {
                set_channel = true;
                device->set_channel(in_pack->common_info.channel);
            }

            // Any phy or source may hand over any value; the int cast needs it in range
            if (freq_bounds::khz_valid(in_pack->common_info.freq_khz)) {
                set_freq = true;
                freq_changed = device->get_frequency() != in_pack->common_info.freq_khz;
                device->set_frequency(in_pack->common_info.freq_khz);
                device->inc_frequency_count((int) in_pack->common_info.freq_khz);
            }
        }

        if (in_pack->signal_info.data_ok) {
            if (set_channel == false && !in_pack->signal_info.channel.empty() && in_pack->signal_info.channel != "0") {
                device->set_channel(in_pack->signal_info.channel);
            }

            if (set_freq == false && freq_bounds::khz_valid(in_pack->signal_info.freq_khz)) {
                freq_changed = device->get_frequency() != in_pack->signal_info.freq_khz;
                device->set_frequency(in_pack->signal_info.freq_khz);
                device->inc_frequency_count((int) in_pack->signal_info.freq_khz);
            }

            // auto sc = std::make_shared<packinfo_sig_combo>(pack_l1info, pack_gpsinfo);
            // device->get_signal_data()->append_signal(*sc, !ram_no_rrd, in_pack->ts.tv_sec);
            device->get_signal_data()->append_signal(&in_pack->signal_info, &in_pack->gps_info,
                    !ram_no_rrd, in_pack->ts.tv_sec, true);
        }
	}

    if (((in_flags & UCD_UPDATE_LOCATION) ||
         ((in_flags & UCD_UPDATE_EMPTY_LOCATION) && !device->has_location())) &&
            in_pack->gps_info.gps_info_ok && (device_location_signal_threshold == 0 ||
                !in_pack->signal_info.data_ok ||
                in_pack->signal_info.signal_dbm >= device_location_signal_threshold)) {
        update_location_set(device->get_location(), in_pack->gps_info, in_pack,
                [&device]() { return device->get_location_cloud(); });
    }

    return freq_changed;
}

void device_tracker::update_device_seenby(const std::shared_ptr<kis_tracked_device_base>& device,
        const std::shared_ptr<kis_packet>& in_pack, unsigned int in_flags) {
    auto pack_datasrc = in_pack->fetch<packetchain_comp_datasource>(pack_comp_datasrc);

	// Update seenby records for time, frequency, packets
	if ((in_flags & UCD_UPDATE_SEENBY) && pack_datasrc != nullptr) {
        double f = -1;

        packinfo_sig_combo *sc = nullptr;

        if (in_pack->signal_info.data_ok && freq_bounds::khz_valid(in_pack->signal_info.freq_khz))
            f = in_pack->signal_info.freq_khz;

        if (track_persource_history) {
            // Only populate signal, frequency map, etc per-source if we're tracking that
            // auto sc = std::make_shared<packinfo_sig_combo>(pack_l1info, pack_gpsinfo);
            device->inc_seenby_count(pack_datasrc->ref_source, in_pack->ts.tv_sec, f,
                    &in_pack->signal_info, &in_pack->gps_info, !ram_no_rrd);
        } else {
            device->inc_seenby_count(pack_datasrc->ref_source, in_pack->ts.tv_sec, 0, nullptr, false);
        }

        if (map_seenby_views && !(in_flags & UCD_UPDATE_DEFER_VIEWS))
            update_packet_views(device);

        if (sc != nullptr)
            delete(sc);
	}
}

bool device_tracker::update_common_device_locked(const std::shared_ptr<kis_tracked_device_base>& device,
        const mac_addr& in_mac, const std::shared_ptr<kis_packet>& in_pack,
        unsigned int in_flags, bool new_device) {
    auto pack_tags = in_pack->fetch<kis_devicetag_packetinfo>(pack_comp_devicetag);

    // Tag the packet with the base device
    auto devinfo = in_pack->fetch<kis_tracked_device_info>(pack_comp_device);

    if (devinfo == nullptr) {
        devinfo = std::make_shared<kis_tracked_device_info>();
        in_pack->insert(pack_comp_device, devinfo);
	}

    devinfo->devrefs[in_mac] = device;

    // Update the mod data
    device->update_modtime();

    // Raise alerts for new devices or devices which have been idle and re-appeared
    // Also keep them in macdevice_flagged_vec to send devicelost alerts
    unsigned int macdevice_conf = 0;

    if (macdevice_alerts_active.load(std::memory_order_acquire)) {
        kis_lock_guard<kis_mutex> mlk(macdevice_mutex, "update_common_device macdevice");
        auto k = macdevice_alert_conf_map.find(device->get_macaddr());
        if (k != macdevice_alert_conf_map.end())
            macdevice_conf = k->second;
    }

    if (macdevice_conf != 0) {
        if (new_device || ((device->get_last_time() < in_pack->ts.tv_sec &&
            in_pack->ts.tv_sec - device->get_last_time() > devicefound_timeout))) {

            if (macdevice_conf & 0x1) {
                mac_addr dstmac, netmac, transmac;

                if (in_pack->common_info.common_info_ok) {
                    dstmac = in_pack->common_info.dest;
                    netmac = in_pack->common_info.network;
                    transmac = in_pack->common_info.transmitter;
                }

                auto alrt =
                    censor::format("Monitored device {} ({}) has been found.",
                            device->get_macaddr(), censor::name(device->get_commonname()));
                   alertracker->raise_alert(alert_macdevice_found_ref,
                           in_pack, netmac, device->get_macaddr(), dstmac, transmac,
                           device->get_channel(), alrt);
            }

            if (macdevice_conf & 0x2) {
                kis_lock_guard<kis_mutex> mlk(macdevice_mutex, "update_common_device macdevice flag");
                macdevice_flagged_vec.push_back(device);
            }
        }

    }

    device->set_if_earlier_first_time(in_pack->ts.tv_sec);
    device->set_if_lt_last_time(in_pack->ts.tv_sec);

    if (in_flags & UCD_UPDATE_PACKETS) {
        device->inc_packets();

        if (in_pack->common_info.common_info_ok) {
            if (in_pack->common_info.source == in_mac || in_pack->common_info.transmitter == in_mac) {
                device->inc_tx_packets();

                if (!ram_no_rrd)
                    device->get_tx_packets_rrd()->add_sample(1, Globalreg::globalreg->last_tv_sec);
            } else if (in_pack->common_info.dest == in_mac) {
                device->inc_rx_packets();

                if (!ram_no_rrd)
                    device->get_rx_packets_rrd()->add_sample(1, Globalreg::globalreg->last_tv_sec);
            }
        }

        if (!ram_no_rrd) {
            device->get_packets_rrd()->add_sample(1, Globalreg::globalreg->last_tv_sec);
        }

        if (in_pack->common_info.common_info_ok) {
            if (in_pack->common_info.error)
                device->inc_error_packets();

            if (in_pack->common_info.type == packet_basic_data) {
                // TODO fix directional data
                device->inc_data_packets();
                device->inc_datasize(in_pack->common_info.datasize);

                if (!ram_no_rrd) {
                    device->get_data_rrd()->add_sample(in_pack->common_info.datasize, Globalreg::globalreg->last_tv_sec);
                }

            } else if (in_pack->common_info.type == packet_basic_mgmt ||
                    in_pack->common_info.type == packet_basic_phy) {
                device->inc_llc_packets();
            }

        }
    }

    const bool freq_changed = update_device_radio(device, in_pack, in_flags);

    // The device's own position is good however weakly it was heard, so the
    // signal threshold doesn't apply
    if ((in_flags & UCD_UPDATE_REPORTED_LOCATION) && in_pack->reported_gps.gps_info_ok) {
        update_reported_location(device, device->get_phyname(), in_pack);
    }

    update_device_seenby(device, in_pack, in_flags);

    if (in_pack->common_info.common_info_ok)
        device->add_basic_crypt(in_pack->common_info.basic_crypt_set);

    if (pack_tags != nullptr) {
        for (const auto& i : pack_tags->tagmap) {
            set_device_tag(device, i.first, i.second);
        }
    }

    return freq_changed;
}

// Sort based on internal kismet ID
bool devicetracker_sort_internal_id(const std::shared_ptr<kis_tracked_device_base>& a,
	const std::shared_ptr<kis_tracked_device_base>& b) {
	return a->get_kis_internal_id() < b->get_kis_internal_id();
}

std::shared_ptr<tracker_element_vector> device_tracker::do_readonly_device_work(device_tracker_view_worker& worker,
        std::shared_ptr<tracker_element_vector> vec) {

    return all_view->do_readonly_device_work(worker, vec);
}

std::shared_ptr<tracker_element_vector> device_tracker::do_device_work(device_tracker_view_worker& worker) {
    return all_view->do_device_work(worker);
}

std::shared_ptr<tracker_element_vector> device_tracker::do_readonly_device_work(device_tracker_view_worker& worker) {
    return all_view->do_readonly_device_work(worker);
}

// Simple std::sort comparison function to order by the least frequently
// seen devices
void device_tracker::timetracker_event(int eventid) {
    if (eventid == device_idle_timer) {
        const time_t ts_now = Globalreg::globalreg->last_tv_sec;

        expire_devices([this, ts_now](kis_tracked_device_base& d) {
                return ts_now - d.get_last_time() > device_idle_expiration &&
                    (device_idle_min_packets == 0 || d.get_packets() < device_idle_min_packets);
            });

    } else if (eventid == max_devices_timer) {
        kis_lock_guard<kis_mutex> lk(get_devicelist_mutex(), "device_tracker timetracker_event max_devices_timer");

		// Do nothing if we don't care
		if (max_num_devices <= 0)
            return;

		// Do nothing if the number of devices is less than the max
		if (tracked_map.size() <= max_num_devices)
            return;

        // Keep the most recently seen devices.  Sort on copies of last_time taken under each
        // device's lock; comparing live devices would read them unlocked.
        std::vector<std::pair<time_t, std::shared_ptr<kis_tracked_device_base>>> by_time;
        by_time.reserve(tracked_map.size());

        for (const auto& [k, d] : tracked_map) {
            kis_device_lock dlk(d, true);
            by_time.emplace_back(d->get_last_time(), d);
        }

        const auto newest_first = [](const std::pair<time_t, std::shared_ptr<kis_tracked_device_base>>& a,
                const std::pair<time_t, std::shared_ptr<kis_tracked_device_base>>& b) {
            return a.first > b.first;
        };

#if defined(HAVE_CPP17_PARALLEL)
        std::stable_sort(std::execution::par_unseq, by_time.begin(), by_time.end(), newest_first);
#else
        std::stable_sort(by_time.begin(), by_time.end(), newest_first);
#endif

        if (by_time.size() <= static_cast<size_t>(max_num_devices))
            return;

        for (auto i = by_time.begin() + max_num_devices; i != by_time.end(); ++i) {
            const auto& d = i->second;

            {
                kis_device_lock dlk(d, false);
                d->set_removed();

                if (d->has_tag_map() && d->get_tag_map()->find(baseline_tag) != d->get_tag_map()->end())
                    count_baseline(d->get_macaddr(), false);
            }

            forget_device(d);
        }

        // Do an update since we're trimming something
        update_full_refresh();

	}
}

void device_tracker::forget_device(const std::shared_ptr<kis_tracked_device_base>& d) {
    device_itr mi = tracked_map.find(d->get_key());
    if (mi != tracked_map.end()) {
        tracked_map.erase(mi);

        auto ci = phy_device_counts.find(d->get_phyid());
        if (ci != phy_device_counts.end() && ci->second > 0)
            ci->second--;
    }

    auto mmp = tracked_mac_multimap.equal_range(mac_index_key(d->get_macaddr()));

    for (auto mmpi = mmp.first; mmpi != mmp.second; ++mmpi) {
        if (mmpi->second->get_key() == d->get_key()) {
            tracked_mac_multimap.erase(mmpi);
            break;
        }
    }

    remove_view_device(d);

    if (!removed_hooks.empty())
        for (const auto& [id, hook] : removed_hooks)
            hook(*d);
}

unsigned long device_tracker::add_removed_hook(removed_hook_t hook) {
    kis_lock_guard<kis_mutex> lk(get_devicelist_mutex(), "device_tracker add_removed_hook");
    const auto id = next_removed_hook_id++;
    removed_hooks.emplace_back(id, std::move(hook));
    return id;
}

void device_tracker::remove_removed_hook(unsigned long id) {
    kis_lock_guard<kis_mutex> lk(get_devicelist_mutex(), "device_tracker remove_removed_hook");
    std::erase_if(removed_hooks, [id](const auto& h) { return h.first == id; });
}

size_t device_tracker::expire_devices(const std::function<bool(kis_tracked_device_base&)>& pred) {
    kis_lock_guard<kis_mutex> lk(get_devicelist_mutex(), "device_tracker expire_devices");

    // Pick under each device's lock, then forget them; the map can't change mid-walk
    std::vector<std::shared_ptr<kis_tracked_device_base>> drop;

    for (const auto& [k, d] : tracked_map) {
        kis_device_lock dlk(d, false);

        if (d->get_removed() || !pred(*d))
            continue;

        // Marked under its own lock so anything holding a stale reference looks it up
        // again instead of updating a device we no longer track
        d->set_removed();

        if (d->has_tag_map() && d->get_tag_map()->find(baseline_tag) != d->get_tag_map()->end())
            count_baseline(d->get_macaddr(), false);

        drop.push_back(d);
    }

    for (const auto& d : drop)
        forget_device(d);

    if (!drop.empty())
        update_full_refresh();

    return drop.size();
}

bool device_tracker::expire_device(const device_key& key,
        const std::function<bool(kis_tracked_device_base&)>& pred) {
    KIS_CHECK_NO_DEVICE_LOCKS("device_tracker expire_device");
    kis_lock_guard<kis_mutex> lk(get_devicelist_mutex(), "device_tracker expire_device");

    auto mi = tracked_map.find(key);
    if (mi == tracked_map.end())
        return false;

    auto d = mi->second;

    {
        kis_device_lock dlk(d, false);

        if (d->get_removed() || !pred(*d))
            return false;

        d->set_removed();

        if (d->has_tag_map() && d->get_tag_map()->find(baseline_tag) != d->get_tag_map()->end())
            count_baseline(d->get_macaddr(), false);
    }

    forget_device(d);
    update_full_refresh();

    return true;
}

bool device_tracker::has_saved_tag(kis_tracked_device_base *dev) {
    if (!dev->has_tag_map())
        return false;

    for (const auto& t : *dev->get_tag_map())
        if (!tag_is_ephemeral(dev, t.first))
            return true;

    return false;
}

void device_tracker::usage(const char *name __attribute__((unused))) {
    printf("\n");
	printf(" *** Device Tracking Options ***\n");
	printf("     --device-timeout=n       Expire devices after N seconds\n"
          );
}

int device_tracker::database_upgrade_db() {
    kis_lock_guard<kis_mutex> lk(ds_mutex);

    unsigned int dbv = database_get_db_version();
    std::string sql;
    int r;
    char *sErrMsg = NULL;

    if (db == NULL)
        return -1;

    if (dbv < 2) {
        // Define a simple table for custom device names, and a similar simple table
        // for notes; we store them outside the device record so that we have an
        // architecture available for saving them without requiring device snapshotting
        //
        // Names and tags are saved in both the custom tables AND the stored device
        // record; stored devices retain their internal state, only new devices query
        // these tables.
    }

    if (dbv < 3) {
        sql =
            "DROP TABLE device_storage";

        sqlite3_exec(db, sql.c_str(),
                [] (void *, int, char **, char **) -> int { return 0; }, NULL, &sErrMsg);
    }

    if (dbv < 4) {
        sql =
            "DROP TABLE device_names";

        sqlite3_exec(db, sql.c_str(),
                [] (void *, int, char **, char **) -> int { return 0; }, NULL, &sErrMsg);

        sql =
            "DROP TABLE device_tags";

        sqlite3_exec(db, sql.c_str(),
                [] (void *, int, char **, char **) -> int { return 0; }, NULL, &sErrMsg);

        sql =
            "CREATE TABLE device_names ("
            "key TEXT, "
            "name TEXT, "
            "UNIQUE(key) ON CONFLICT REPLACE)";

        r = sqlite3_exec(db, sql.c_str(),
                [] (void *, int, char **, char **) -> int { return 0; }, NULL, &sErrMsg);

        if (r != SQLITE_OK) {
            _MSG("device_tracker unable to create device_names table in " + ds_dbfile + ": " +
                    std::string(sErrMsg), MSGFLAG_ERROR);
            finalize_stored_stmts();
            sqlite3_close(db);
            db = NULL;
            return -1;
        }

        // Tags are stored as a combination of phy, device, and tag name, and are loaded
        // into the tag map
        sql =
            "CREATE TABLE device_tags ("
            "key TEXT, "
            "tag TEXT, "
            "content TEXT, "
            "UNIQUE(key, tag) ON CONFLICT REPLACE)";

        r = sqlite3_exec(db, sql.c_str(),
                [] (void *, int, char **, char **) -> int { return 0; }, NULL, &sErrMsg);

        if (r != SQLITE_OK) {
            _MSG("device_tracker unable to create device_tags table in " + ds_dbfile + ": " +
                    std::string(sErrMsg), MSGFLAG_ERROR);
            finalize_stored_stmts();
            sqlite3_close(db);
            db = NULL;
            return -1;
        }
    }

    database_set_db_version(4);

    return 0;
}

void device_tracker::add_device(std::shared_ptr<kis_tracked_device_base> device) {
    kis_lock_guard<kis_mutex> lk(get_devicelist_mutex(), "device_tracker add_device");

    if (fetch_device_nr(device->get_key()) != NULL) {
        _MSG(censor::format("device_tracker tried to add device {} which already exists",
                    device->get_macaddr()), MSGFLAG_ERROR);
        return;
    }

    device->set_kis_internal_id(next_device_id++);

    tracked_map[device->get_key()] = device;
    phy_device_counts[device->get_phyid()]++;

    tracked_mac_multimap.emplace(mac_index_key(device->get_macaddr()), device);

    // Modified before it was listed, so its queued key couldn't be found
    if (device->mod_queued.load(std::memory_order_acquire) & rules_bit) {
        std::lock_guard<std::mutex> qlk(mod_queue_mutex);
        mod_queue.push_back(device->get_key());
    }
}

bool device_tracker::add_view(std::shared_ptr<device_tracker_view> in_view) {
    kis_lock_guard<kis_mutex> lk(devicelist_mutex);

    for (const auto& i : *view_vec) {
        auto vi = static_cast<device_tracker_view *>(i.get());
        if (vi->get_view_id() == in_view->get_view_id())
            return false;
    }

    view_vec->push_back(in_view);
    rebuild_view_snapshot();

    // In creation order, as views list devices
    std::vector<std::shared_ptr<kis_tracked_device_base>> devs;
    devs.reserve(tracked_map.size());
    for (const auto& [k, d] : tracked_map)
        devs.push_back(d);

    std::sort(devs.begin(), devs.end(), devicetracker_sort_internal_id);

    for (const auto& d : devs)
        in_view->new_device(d);

    return true;
}

void device_tracker::remove_view(const std::string& in_id) {
    kis_lock_guard<kis_mutex> lk(devicelist_mutex);

    for (auto i = view_vec->begin(); i != view_vec->end(); ++i) {
        auto vi = static_cast<device_tracker_view *>((*i).get());
        if (vi->get_view_id() == in_id) {
            view_vec->erase(i);
            rebuild_view_snapshot();
            return;
        }
    }
}

void device_tracker::new_view_device(std::shared_ptr<kis_tracked_device_base> in_device) {
    // No lock is held while calling into the views; they lock the device, then themselves
    const auto views = get_view_snapshot();

    for (const auto& i : *views) {
        auto vi = static_cast<device_tracker_view *>(i.get());
        vi->new_device(in_device);
    }
}

void device_tracker::update_view_device(std::shared_ptr<kis_tracked_device_base> in_device) {
    // No lock is held while calling into the views; they lock the device, then themselves
    const auto views = get_view_snapshot();

    for (const auto& i : *views) {
        auto vi = static_cast<device_tracker_view *>(i.get());
        vi->update_device(in_device);
    }
}

void device_tracker::update_packet_views(const std::shared_ptr<kis_tracked_device_base>& device) {
    if (device->view_membership_changed.load(std::memory_order_acquire) &&
            device->view_membership_changed.exchange(false, std::memory_order_acq_rel)) {
        try {
            update_view_device(device);
        } catch (...) {
            device->view_membership_changed.store(true, std::memory_order_release);
            throw;
        }
        return;
    }

    const auto views = get_view_snapshot(false);
    for (const auto& i : *views)
        static_cast<device_tracker_view *>(i.get())->update_device(device);
}

void device_tracker::remove_view_device(std::shared_ptr<kis_tracked_device_base> in_device) {
    // No lock is held while calling into the views; they lock the device, then themselves
    const auto views = get_view_snapshot();

    for (const auto& i : *views) {
        auto vi = static_cast<device_tracker_view *>(i.get());
        vi->remove_device(in_device);
    }
}

std::shared_ptr<device_tracker_view> device_tracker::get_phy_view(int in_phyid) {
    kis_lock_guard<kis_mutex> lk(devicelist_mutex);

    auto vk = phy_view_map.find(in_phyid);
    if (vk != phy_view_map.end())
        return vk->second;

    return nullptr;
}

std::shared_ptr<device_tracker_view> device_tracker::get_all_view() {
    kis_lock_guard<kis_mutex> lk(devicelist_mutex, "device_tracker get_all_view");
    return all_view;
}

size_t device_tracker::count_phy_devices(int in_phyid) {
    kis_lock_guard<kis_mutex> lk(get_devicelist_mutex(), "device_tracker count_phy_devices");

    auto ci = phy_device_counts.find(in_phyid);
    if (ci != phy_device_counts.end())
        return ci->second;

    return 0;
}

void device_tracker::record_view_change(kis_tracked_device_base& device) {
    std::lock_guard<std::mutex> lk(mod_queue_mutex);
    auto mask = kis_device_mod_mask.load(std::memory_order_relaxed) & (channel_bit | log_bit);
    device.mod_queued.fetch_or(mask, std::memory_order_relaxed);
    queue_periodic(device, mask);
}

device_tracker::periodic_snapshot device_tracker::take_periodic_changes(periodic_reader reader, bool force_full) {
    KIS_CHECK_NO_DEVICE_LOCKS("device_tracker take_periodic_changes");
    periodic_snapshot result;
    std::vector<device_key> keys;
    const auto bit = static_cast<uint8_t>(reader);

    // Same order as set_present. Pin view slots only while copying pointers,
    // and never take a device lock here. A writer racing the bit clear is
    // either visible under the later device lock or queued for the next pass.
    kis_view_lock vlk(all_view->view_mutex, true);
    {
        std::lock_guard<std::mutex> lk(mod_queue_mutex);
        kis_device_mod_mask.fetch_or(bit, std::memory_order_release);
        auto& queue = reader == periodic_reader::channels ? channel_queue : log_queue;
        result.full = queue.take(keys) || force_full;
    }

    auto append = [&](const shared_tracker_element& element) {
        auto dev = std::static_pointer_cast<kis_tracked_device_base>(element);
        dev->mod_queued.fetch_and(~bit, std::memory_order_relaxed);
        result.devices.push_back(std::move(dev));
    };

    if (result.full) {
        result.devices.reserve(all_view->device_presence_map.size());
        for (const auto& element : *all_view->device_list)
            if (element != nullptr)
                append(element);
    } else {
        // Keep view order and collapse repeated departures and joins.
        std::vector<uint32_t> slots;
        slots.reserve(keys.size());
        for (const auto& key : keys) {
            auto it = all_view->device_presence_map.find(key);
            if (it != all_view->device_presence_map.end())
                slots.push_back(it->second.slot);
            else if (reader == periodic_reader::channels)
                result.removed.push_back(key);
        }
        std::sort(slots.begin(), slots.end());
        auto end = std::unique(slots.begin(), slots.end());
        result.devices.reserve(end - slots.begin());
        for (auto it = slots.begin(); it != end; ++it)
            append((*all_view->device_list)[*it]);
    }
    return result;
}

void device_tracker::databaselog_write_devices() {
    auto dbf = Globalreg::fetch_global_as<kis_database_logfile>();

    if (dbf == nullptr)
        return;

    if (!dbf->is_enabled())
        return;

    std::lock_guard<std::mutex> pass_lk(databaselog_pass_mutex);

    const time_t since = last_database_logged;

    const time_t log_time = Globalreg::globalreg->last_tv_sec;
    databaselog_logging = true;
    try {
        auto changes = take_periodic_changes(periodic_reader::database);
        for (const auto& dev : changes.devices) {
            kis_device_lock dlk(dev, false);
            if (dev->get_mod_time() >= since)
                dbf->log_device(dev);

            // The next pass includes the second this pass started in.
            if (dev->get_mod_time() >= log_time) {
                std::lock_guard<std::mutex> lk(mod_queue_mutex);
                if (!(dev->mod_queued.fetch_or(log_bit, std::memory_order_relaxed) & log_bit))
                    log_queue.push(dev->get_key());
            }
        }
        if (log_time < since) {
            // Previously skipped records may now qualify on the next pass.
            std::lock_guard<std::mutex> lk(mod_queue_mutex);
            log_queue.invalidate();
        }
    } catch (...) {
        std::lock_guard<std::mutex> lk(mod_queue_mutex);
        log_queue.invalidate();
        databaselog_logging = false;
        throw;
    }
    databaselog_logging = false;
    last_database_logged = log_time;
}

void device_tracker::databaselog_write_all_devices() {
    auto dbf = Globalreg::fetch_global_as<kis_database_logfile>();

    if (dbf == nullptr || !dbf->is_enabled())
        return;

    device_tracker_view_function_worker worker([dbf](std::shared_ptr<kis_tracked_device_base> dev) -> bool {
            dbf->log_device(dev);
            return false;
        });

    do_device_work(worker);
}

sqlite3_stmt *device_tracker::get_stored_stmt(sqlite3_stmt*& stmt, const char *sql) {
    // Statements belong to the handle they were prepared on; re-prepare if it changed
    if (stored_stmt_db != db)
        finalize_stored_stmts();

    if (stmt == nullptr) {
        if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
            _MSG_ERROR("device_tracker unable to prepare stored device query in {}: {}",
                    ds_dbfile, sqlite3_errmsg(db));
            sqlite3_finalize(stmt);
            stmt = nullptr;
            return nullptr;
        }

        stored_stmt_db = db;
    }

    return stmt;
}

void device_tracker::finalize_stored_stmts() {
    sqlite3_finalize(stored_name_stmt);
    sqlite3_finalize(stored_tags_stmt);
    stored_name_stmt = nullptr;
    stored_tags_stmt = nullptr;
    stored_stmt_db = nullptr;
}

void device_tracker::database_close() {
    kis_lock_guard<kis_mutex> lk(ds_mutex, "device_tracker database_close");
    finalize_stored_stmts();
    kis_database::database_close();
}

void device_tracker::lookup_stored_name(const std::string& keystring, stored_device_info& info) {
    // Lock the database; we're doing a single query
    kis_lock_guard<kis_mutex> lk(ds_mutex);

    if (!database_valid())
        return;

    auto stmt = get_stored_stmt(stored_name_stmt, "SELECT name FROM device_names WHERE key = ?");
    if (stmt == nullptr)
        return;

    sqlite3_bind_text(stmt, 1, keystring.c_str(), keystring.length(), SQLITE_STATIC);

    while (1) {
        const auto r = sqlite3_step(stmt);

        if (r == SQLITE_ROW) {
            const auto rowstr = (const char *) sqlite3_column_text(stmt, 0);

            if (rowstr != nullptr) {
                info.name = rowstr;
                info.has_name = true;
            }
        } else if (r == SQLITE_DONE) {
            break;
        } else {
            _MSG("device_tracker encountered an error loading stored device username: " +
                    std::string(sqlite3_errmsg(db)), MSGFLAG_ERROR);
            break;
        }
    }

    // Reset so the statement doesn't hold a read transaction or keystring between devices
    sqlite3_reset(stmt);
    sqlite3_clear_bindings(stmt);
}

void device_tracker::lookup_stored_tags(const std::string& keystring, stored_device_info& info) {
    // Lock the database; we're doing a single query
    kis_lock_guard<kis_mutex> lk(ds_mutex);

    if (!database_valid())
        return;

    auto stmt = get_stored_stmt(stored_tags_stmt, "SELECT tag, content FROM device_tags WHERE key = ?");
    if (stmt == nullptr)
        return;

    sqlite3_bind_text(stmt, 1, keystring.c_str(), keystring.length(), SQLITE_STATIC);

    while (1) {
        const auto r = sqlite3_step(stmt);

        if (r == SQLITE_ROW) {
            const auto tagstr = (const char *) sqlite3_column_text(stmt, 0);
            const auto contentstr = (const char *) sqlite3_column_text(stmt, 1);

            if (tagstr == nullptr || contentstr == nullptr)
                continue;

            info.tags.emplace_back(tagstr, contentstr);
        } else if (r == SQLITE_DONE) {
            break;
        } else {
            _MSG("device_tracker encountered an error loading stored device username: " +
                    std::string(sqlite3_errmsg(db)), MSGFLAG_ERROR);
            break;
        }
    }

    // Reset so the statement doesn't hold a read transaction or keystring between devices
    sqlite3_reset(stmt);
    sqlite3_clear_bindings(stmt);
}

// Device rules see a name or tag change at once, so the views it moves the device between
// update without waiting for the next rules pass
void device_tracker::recheck_rules(std::shared_ptr<kis_tracked_device_base> in_dev) {
    auto rules = Globalreg::fetch_global_as<device_rules>();
    if (rules != nullptr)
        rules->check_device(in_dev);
}

void device_tracker::set_device_user_name(std::shared_ptr<kis_tracked_device_base> in_dev,
        const std::string& in_username) {

    {
        kis_device_lock dlk(in_dev, false);

        in_dev->set_username(in_username);

        // A name change is new device state; let last-time clients see it
        in_dev->update_modtime();
    }

    if (!database_valid()) {
        _MSG("Unable to store device name to permanent storage, the database connection "
                "is not available", MSGFLAG_ERROR);
        return;
    }

    std::string sql;

    int r;
    sqlite3_stmt *stmt = NULL;
    const char *pz = NULL;

    std::string keystring = in_dev->get_key().as_string();

    sql =
        "INSERT INTO device_names "
        "(key, name) "
        "VALUES (?, ?)";

    r = sqlite3_prepare(db, sql.c_str(), sql.length(), &stmt, &pz);

    if (r != SQLITE_OK) {
        _MSG("device_tracker unable to prepare database insert for device name in " +
                ds_dbfile + ":" + std::string(sqlite3_errmsg(db)), MSGFLAG_ERROR);
        return;
    }

    sqlite3_reset(stmt);

    sqlite3_bind_text(stmt, 1, keystring.c_str(), keystring.length(), 0);
    sqlite3_bind_text(stmt, 2, in_username.c_str(), in_username.length(), 0);

    // Only lock the database while we're inserting
    {
        kis_lock_guard<kis_mutex> lk(ds_mutex);
        sqlite3_step(stmt);
    }

    sqlite3_finalize(stmt);

    return;
}

bool device_tracker::tag_is_ephemeral(kis_tracked_device_base *dev, const std::string& tag) {
    auto eph = dev->get_sub_as<tracker_element_vector_string>(ephemeral_tags_id);
    if (eph == nullptr)
        return false;
    return std::find(eph->begin(), eph->end(), tag) != eph->end();
}

void device_tracker::mark_ephemeral(kis_tracked_device_base *dev, const std::string& tag, bool ephemeral) {
    auto eph = dev->get_sub_as<tracker_element_vector_string>(ephemeral_tags_id);

    if (ephemeral) {
        if (eph == nullptr) {
            eph = Globalreg::globalreg->entrytracker->get_shared_instance_as<tracker_element_vector_string>(ephemeral_tags_id);
            dev->insert(eph);
        }
        if (std::find(eph->begin(), eph->end(), tag) == eph->end())
            eph->push_back(tag);
        return;
    }

    if (eph == nullptr)
        return;

    auto i = std::find(eph->begin(), eph->end(), tag);
    if (i != eph->end())
        eph->erase(i);

    // Devices without ephemeral tags carry no list
    if (eph->empty())
        dev->erase(eph);
}

device_tracker::tag_result device_tracker::set_tag_memory(const std::shared_ptr<kis_tracked_device_base>& in_dev,
        const std::string& in_tag, const std::string& in_content, bool ephemeral) {

    auto e = std::make_shared<tracker_element_string>();
    e->set(in_content);

    kis_device_lock dlk(in_dev, false);

    auto sm = in_dev->get_tag_map();

    auto t = sm->find(in_tag);
    const bool was_ephemeral = t != sm->end() && tag_is_ephemeral(in_dev.get(), in_tag);

    if (ephemeral && t != sm->end() && !was_ephemeral)
        return tag_result::refused;

    if (t != sm->end()) {
        t->second = e;
    } else {
        sm->insert(in_tag, e);

        // A device already dropped from the list isn't counted again
        if (in_tag == baseline_tag && !in_dev->get_removed())
            count_baseline(in_dev->get_macaddr(), true);
    }

    if (ephemeral != was_ephemeral)
        mark_ephemeral(in_dev.get(), in_tag, ephemeral);

    // A tag change is new device state; let last-time clients see it
    in_dev->update_modtime();

    return ephemeral ? tag_result::memory : tag_result::save;
}

device_tracker::tag_result device_tracker::remove_tag_memory(const std::shared_ptr<kis_tracked_device_base>& in_dev,
        const std::string& in_tag) {

    kis_device_lock dlk(in_dev, false);

    auto sm = in_dev->get_tag_map();

    auto t = sm->find(in_tag);
    if (t == sm->end())
        return tag_result::refused;

    sm->erase(t);

    if (in_tag == baseline_tag && !in_dev->get_removed())
        count_baseline(in_dev->get_macaddr(), false);

    const bool was_ephemeral = tag_is_ephemeral(in_dev.get(), in_tag);
    if (was_ephemeral)
        mark_ephemeral(in_dev.get(), in_tag, false);

    // A tag change is new device state; let last-time clients see it
    in_dev->update_modtime();

    return was_ephemeral ? tag_result::memory : tag_result::save;
}

void device_tracker::write_tags(const std::vector<tag_write>& writes) {
    if (writes.empty())
        return;

    if (!database_valid()) {
        _MSG("Unable to store device tags to permanent storage, the database connection "
                "is not available", MSGFLAG_ERROR);
        return;
    }

    kis_lock_guard<kis_mutex> lk(ds_mutex, "device_tracker write_tags");

    sqlite3_stmt *ins = nullptr, *del = nullptr;
    const char *pz = nullptr;

    static constexpr const char *ins_sql =
        "INSERT INTO device_tags (key, tag, content) VALUES (?, ?, ?)";
    static constexpr const char *del_sql =
        "DELETE FROM device_tags WHERE key = ? AND tag = ?";

    if (sqlite3_prepare_v2(db, ins_sql, -1, &ins, &pz) != SQLITE_OK ||
            sqlite3_prepare_v2(db, del_sql, -1, &del, &pz) != SQLITE_OK) {
        _MSG("device_tracker unable to prepare database writes for device tags in " +
                ds_dbfile + ":" + std::string(sqlite3_errmsg(db)), MSGFLAG_ERROR);
        sqlite3_finalize(ins);
        sqlite3_finalize(del);
        return;
    }

    // Several writes go in one transaction, so a baseline pass costs one sync
    const bool batch = writes.size() > 1;
    if (batch)
        sqlite3_exec(db, "BEGIN TRANSACTION", nullptr, nullptr, nullptr);

    for (const auto& w : writes) {
        auto stmt = w.remove ? del : ins;
        sqlite3_reset(stmt);
        sqlite3_clear_bindings(stmt);
        sqlite3_bind_text(stmt, 1, w.key.c_str(), w.key.length(), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, w.tag.c_str(), w.tag.length(), SQLITE_TRANSIENT);
        if (!w.remove)
            sqlite3_bind_text(stmt, 3, w.content.c_str(), w.content.length(), SQLITE_TRANSIENT);
        sqlite3_step(stmt);
    }

    if (batch)
        sqlite3_exec(db, "COMMIT", nullptr, nullptr, nullptr);

    sqlite3_finalize(ins);
    sqlite3_finalize(del);
}

bool device_tracker::set_device_tag(std::shared_ptr<kis_tracked_device_base> in_dev,
        const std::string& in_tag, const std::string& in_content, bool ephemeral) {
    const auto r = set_tag_memory(in_dev, in_tag, in_content, ephemeral);

    if (r == tag_result::save)
        write_tags({{in_dev->get_key().as_string(), in_tag, in_content, false}});

    return r != tag_result::refused;
}

void device_tracker::apply_tag_ops(const std::vector<tag_op>& ops, std::vector<uint8_t> *applied) {
    KIS_CHECK_NO_DEVICE_LOCKS("device_tracker apply_tag_ops");

    std::vector<tag_write> writes;

    if (applied != nullptr)
        applied->assign(ops.size(), 0);

    for (size_t i = 0; i < ops.size(); i++) {
        const auto& op = ops[i];

        const auto r = op.remove ? remove_tag_memory(op.dev, op.tag) :
            set_tag_memory(op.dev, op.tag, op.content, op.ephemeral);

        if (r == tag_result::refused)
            continue;
        if (applied != nullptr)
            (*applied)[i] = 1;
        if (r == tag_result::save)
            writes.push_back({op.dev->get_key().as_string(), op.tag, op.content, op.remove});
    }

    write_tags(writes);
}

void device_tracker::enable_modified_queue(bool enable) {
    std::lock_guard<std::mutex> lk(mod_queue_mutex);
    if (enable) {
        kis_device_mod_mask.fetch_or(rules_bit, std::memory_order_release);
    } else {
        kis_device_mod_mask.fetch_and(~rules_bit, std::memory_order_release);
        mod_queue.clear();
        mod_queue.shrink_to_fit();
    }
}

void device_tracker::take_modified(std::vector<std::shared_ptr<kis_tracked_device_base>>& out) {
    KIS_CHECK_NO_DEVICE_LOCKS("device_tracker take_modified");

    std::vector<device_key> keys;
    {
        std::lock_guard<std::mutex> lk(mod_queue_mutex);
        keys.swap(mod_queue);
    }

    if (keys.empty())
        return;

    kis_lock_guard<kis_mutex> lk(get_devicelist_mutex(), "device_tracker take_modified");

    out.reserve(out.size() + keys.size());

    // A key queued twice, or for a device removed and made again, is only returned while
    // that device is still marked
    for (const auto& k : keys) {
        auto d = fetch_device_nr(k);
        if (d != nullptr && (d->mod_queued.fetch_and(~rules_bit, std::memory_order_acq_rel) & rules_bit))
            out.push_back(d);
    }
}

bool device_tracker::mac_in_baseline(uint64_t mac) {
    kis_lock_guard<kis_mutex> lk(baseline_mac_mutex, "device_tracker mac_in_baseline");
    return baseline_macs.find(mac) != baseline_macs.end();
}

void device_tracker::count_baseline(const mac_addr& mac, bool add) {
    kis_lock_guard<kis_mutex> lk(baseline_mac_mutex, "device_tracker count_baseline");

    if (add) {
        baseline_macs[mac.longmac]++;
        return;
    }

    auto i = baseline_macs.find(mac.longmac);
    if (i == baseline_macs.end())
        return;
    if (--i->second == 0)
        baseline_macs.erase(i);
}

bool device_tracker::remove_device_tag(std::shared_ptr<kis_tracked_device_base> in_dev,
        const std::string& in_tag) {

    const auto r = remove_tag_memory(in_dev, in_tag);

    if (r == tag_result::save)
        write_tags({{in_dev->get_key().as_string(), in_tag, std::string(), true}});

    return r != tag_result::refused;
}

void device_tracker::handle_new_datasource_event(std::shared_ptr<eventbus_event> evt) {
    auto ds_k = evt->get_event_content()->find(datasource_tracker::event_new_datasource());

    if (ds_k == evt->get_event_content()->end())
        return;

    auto datasource = std::static_pointer_cast<kis_datasource>(ds_k->second);

    if (map_seenby_views) {
        auto source_uuid =datasource->get_source_uuid();
        auto source_key = datasource->get_source_key();

        auto k = seenby_view_map.find(source_uuid);

        if (k == seenby_view_map.end()) {
            auto seenby_view =
                std::make_shared<device_tracker_view>(fmt::format("seenby-{}", source_uuid),
                        fmt::format("Devices seen by datasource {}", source_uuid),
                        std::vector<std::string>{"seenby-uuid", source_uuid.as_string()},
                        [source_key](std::shared_ptr<kis_tracked_device_base> dev) -> bool {
                            return dev->get_seenby_map()->find(source_key) != dev->get_seenby_map()->end();
                        },
                        [source_key](std::shared_ptr<kis_tracked_device_base> dev) -> bool {
                            return dev->get_seenby_map()->find(source_key) != dev->get_seenby_map()->end();
                        });
            seenby_view->fixed_membership = true;
            seenby_view_map[source_uuid] = seenby_view;
            add_view(seenby_view);
        }
    }
}

void device_tracker::handle_new_device_event(std::shared_ptr<eventbus_event> evt) {
    auto device_k = evt->get_event_content()->find(device_tracker::event_new_device());

    if (device_k == evt->get_event_content()->end())
        return;

    new_view_device(std::static_pointer_cast<kis_tracked_device_base>(device_k->second));
}

device_simple_type device_tracker::get_cached_devicetype(const std::string& type) {
    kis_lock_guard<kis_mutex> lk(device_type_cache_mutex, "device_tracker get_cached_devicetype");
    return get_cached_devicetype_nl(type);
}

device_simple_type device_tracker::get_cached_devicetype_nl(const std::string& type) {
    auto k = device_type_cache.find(type);

    if (k == device_type_cache.end()) {
        // Shared by every device of this type; give it the field id now so devices never
        // need to write it
        auto s = std::make_shared<tracker_element_string>(type);
        s->set_id(entrytracker->get_field_id("kismet.device.base.simple_type"));
        auto r = device_simple_type{s, get_cached_shown_type_nl(type)};
        device_type_cache[type] = r;
        return r;
    }

    return k->second;
}

std::shared_ptr<tracker_element_string> device_tracker::get_cached_shown_type_nl(const std::string& type) {
    auto k = display_type_cache.find(type);

    if (k == display_type_cache.end()) {
        auto r = std::make_shared<tracker_element_string>(type);
        r->set_id(entrytracker->get_field_id("kismet.device.base.type"));
        display_type_cache[type] = r;
        return r;
    }

    return k->second;
}

device_display_type device_tracker::get_cached_display_type(const std::string& display,
        const std::string& simple) {
    kis_lock_guard<kis_mutex> lk(device_type_cache_mutex, "device_tracker get_cached_display_type");

    auto r = get_cached_shown_type_nl(display);

    if (!simple.empty())
        new_device_types[display] = new_device_type{get_cached_devicetype_nl(simple), r};

    return device_display_type{r};
}

void device_tracker::register_type_alias(const std::string& name, const std::string& simple) {
    kis_lock_guard<kis_mutex> lk(device_type_cache_mutex, "device_tracker register_type_alias");
    new_device_types[name] = new_device_type{get_cached_devicetype_nl(simple), nullptr};
}

device_tracker::new_device_type device_tracker::resolve_new_device_type(const std::string& name) {
    kis_lock_guard<kis_mutex> lk(device_type_cache_mutex, "device_tracker resolve_new_device_type");

    auto k = new_device_types.find(name);
    if (k != new_device_types.end())
        return k->second;

    return new_device_type{get_cached_devicetype_nl(name), nullptr};
}

std::shared_ptr<tracker_element_string> device_tracker::get_cached_phyname(const std::string& phyname) {
    kis_lock_guard<kis_mutex> lk(device_phy_name_cache_mutex, "device_tracker get_cached_phyname");

    auto k = device_phy_name_cache.find(phyname);

    if (k == device_phy_name_cache.end()) {
        // Shared by every device of this phy; give it the field id now so devices never
        // need to write it
        auto r = std::make_shared<tracker_element_string>(phyname);
        r->set_id(entrytracker->get_field_id("kismet.device.base.phyname"));
        device_phy_name_cache[phyname] = r;
        return r;
    }

    return k->second;
}

