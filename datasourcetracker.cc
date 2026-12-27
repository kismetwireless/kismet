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

#include <string.h>
#include <getopt.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <mutex>
#include <stop_token>

#include <string_view>
#include <utility>

#include "alertracker.h"
#include "base64.h"
#include "config_definition.h"
#include "configfile.h"
#include "datasource_channel_lock.h"
#include "datasource_probe_reason.h"
#include "datasourcetracker.h"
#include "endian_magic.h"
#include "globalregistry.h"
#include "kis_databaselogfile.h"
#include "kis_external_frame.h"
#include "kis_external_policy.h"
#include "kis_httpd_registry.h"
#include "kis_mutex.h"
#include "messagebus.h"
#include "pcapng_stream_futurebuf.h"
#include "streamtracker.h"
#include "timetracker.h"

datasource_tracker_source_probe::datasource_tracker_source_probe(unsigned long probeid,
        std::string in_definition, std::shared_ptr<tracker_element_vector> in_protovec) :
    timetracker {Globalreg::fetch_mandatory_global_as<time_tracker>()},
    proto_vec {in_protovec},
    transaction_id {0},
    definition {in_definition},
    cancelled {false},
    probe_id{probeid} { }

datasource_tracker_source_probe::~datasource_tracker_source_probe() {
    kis_unique_lock<kis_mutex> lk(probe_lock, "~dstprobe");
    probe_cb = nullptr;
    lk.unlock();

    cancel();
}

void datasource_tracker_source_probe::cancel() {
    kis_unique_lock<kis_mutex> lk(probe_lock, "dstprobe cancel");

    if (cancelled)
        return;

    cancelled = true;

    // Cancel any timers; they hold this probe and call cancel(), which needs probe_lock,
    // so don't wait for them
    for (auto i : cancel_timer_vec)
        timetracker->cancel_timer(i);

    // Cleared before it runs, as the list does: the tracker's callback holds this probe
    if (probe_cb) {
        auto cb = std::exchange(probe_cb, nullptr);
        auto builder = source_builder;
        lk.unlock();
        cb(probe_id, builder);
        cb = nullptr;
        lk.lock();
    }

    // Cancel any other competing probing sources; this may trigger the callbacks
    // which will call the completion function, but we'll ignore them because
    // we're already cancelled.  A posted close holds its source, and the close
    // callback doesn't take this: cancel() also runs from the destructor.
    // Closed from a local copy, released after probe_lock: an inline close can
    // leave it the last reference, and a source must not be destroyed under probe_lock.
    std::map<unsigned int, shared_datasource> closing;
    closing.swap(ipc_probe_map);

    for (const auto& i : closing)
        i.second->close_source_async([]() {});

    lk.unlock();
}

shared_datasource_builder datasource_tracker_source_probe::get_proto() {
    kis_lock_guard<kis_mutex> lk(probe_lock, "dstprobe get_proto");
    return source_builder;
}

std::string datasource_tracker_source_probe::get_decline_reason() {
    kis_lock_guard<kis_mutex> lk(probe_lock, "dstprobe get_decline_reason");
    return decline_reason;
}

std::string datasource_tracker_source_probe::get_hardware_reason() {
    kis_lock_guard<kis_mutex> lk(probe_lock, "dstprobe get_hardware_reason");
    return hardware_reason;
}

void datasource_tracker_source_probe::complete_probe(bool in_success, unsigned int in_transaction,
        std::string in_reason) {

    // If we're already in cancelled state these callbacks mean nothing, ignore them, we're going
    // to be torn down so we don't even need to find our transaction
    if (cancelled)
        return;

    // Released after probe_lock: the probe doesn't keep sources that have answered
    shared_datasource answered;

    kis_unique_lock<kis_mutex> lk(probe_lock, "dstprobe complete_probe");

    auto v = ipc_probe_map.find(in_transaction);

    if (v != ipc_probe_map.end()) {
        if (in_success) {
            // _MSG_DEBUG("successful probe response");
            source_builder = v->second->get_source_builder();
        } else {
            // Keep the first reason from a driver that owns this definition, or
            // else from one that found the device: its decline names the hardware
            auto b = v->second->get_source_builder();
            if (!in_reason.empty() && b != nullptr) {
                if (datasource_reason_is_own_definition(definition, b->get_source_type())) {
                    if (decline_reason.empty())
                        decline_reason = in_reason;
                } else if (hardware_reason.empty() && v->second->get_probe_found_hardware()) {
                    hardware_reason = fmt::format("{}: {}", b->get_source_type(), in_reason);
                }
            }
        }

        answered = std::move(v->second);
        ipc_probe_map.erase(v);
    } else {
        // fprintf(stderr, "debug - dstp - complete_probe - couldn't find transaction record for transaction %u\n", in_transaction);
    }

    // If we've succeeded, cancel any others, cancel will take care of our
    // callback for completion
    if (in_success) {
        // _MSG_DEBUG("complete_probe calling cancel() for {}", probe_id);
        lk.unlock();
        cancel();
        return;
    } else {
        // If we've exhausted everything in the map, we're also done
        if (ipc_probe_map.size() == 0) {
            lk.unlock();
            cancel();
            return;
        }
    }
}

void datasource_tracker_source_probe::probe_sources(std::function<void (unsigned long, shared_datasource_builder)> in_cb) {
    kis_unique_lock<kis_mutex> lk(probe_lock, "dst probe_sources");

    probe_cb = in_cb;

    std::vector<shared_datasource_builder> remote_builders;

    unsigned int ncreated = 0;

    // Do some basic validation on the definition
    // A comma in the interface (before the first colon, or with no colon) is probably a
    // typo for the colon
    const auto header = config_definition::from_line(definition).header();
    const auto comma_pos = header.find(',');

    if (comma_pos != std::string::npos) {
        _MSG_ERROR("Found a ',' in the source definition '{}'.  Sources should be defined as "
                "interface:option1,option2,... this is likely a typo in your 'kismet.source=' config "
                "or in your '-c' option on the command line.",
                config_definition_display(header.substr(0, comma_pos)) + ",...");
        cancel();
        return;
    }

    // We don't actually need to lock here because the proto vec is only changed at construct

    for (const auto& i : *proto_vec) {
        auto b = std::static_pointer_cast<kis_datasource_builder>(i);

        if (!b->get_probe_capable())
            continue;

        unsigned int transaction = ++transaction_id;

        // Instantiate a local prober datasource
        shared_datasource pds = b->build_datasource(b);

        ipc_probe_map[transaction] = pds;
        ncreated++;

    }

    // Duplicate the launch map so that rapidly terminating sources can't race
    auto build_map = std::map<unsigned int, shared_datasource>(ipc_probe_map);

    for (const auto& i : build_map) {
        // Set up the cancellation timer
        int cancel_timer =
            timetracker->register_timer(std::chrono::seconds(2), false,
                    [self = shared_from_this()] (int) -> int {
                        _MSG_ERROR("Datasource {} cancelling source probe due to timeout",
                                kis_datasource::redact_source_definition(self->definition));
                        self->cancel();
                        return 0;
                    });

        // Log the cancellation timer
        {
            kis_lock_guard<kis_mutex> lk(probe_lock, "dstprobe probe_sources");
            cancel_timer_vec.push_back(cancel_timer);
        }

        i.second->probe_interface(definition, i.first,
                [cancel_timer, self=shared_from_this()](unsigned int transaction, bool success, std::string reason) {
                    self->timetracker->cancel_timer(cancel_timer);
                    self->complete_probe(success, transaction, reason);
                });
    }

    // We've done all we can; if we haven't gotten an answer yet and we
    // have nothing in our transactional map, we've failed
    if (ncreated == 0) {
        cancel();
        return;
    }

}

datasource_tracker_source_list::datasource_tracker_source_list(std::shared_ptr<tracker_element_vector> in_protovec) :
    timetracker {Globalreg::fetch_mandatory_global_as<time_tracker>()},
    proto_vec {in_protovec},
    transaction_id {0},
    cancelled {false},
    cancel_event_id {-1},
    launching {false} { }

datasource_tracker_source_list::~datasource_tracker_source_list() {
    kis_unique_lock<kis_mutex> lk(list_lock, "~dstlist");
    list_cb = nullptr;
    lk.unlock();

    cancel();
}

void datasource_tracker_source_list::cancel() {
    kis_unique_lock<kis_mutex> lk(list_lock, "dstlist cancel");

    if (cancelled)
        return;

    cancelled = true;

    // The timer holds this list and calls cancel(), which needs list_lock
    if (cancel_event_id >= 0)
        timetracker->cancel_timer(cancel_event_id);

    // Answer with whatever has arrived; a lister still running at the deadline
    // would otherwise leave the request waiting forever.  Cleared so nothing
    // answers twice.
    if (list_cb) {
        auto cb = list_cb;
        list_cb = nullptr;
        cb(listed_sources);
    }

    // Abort anything already underway; as in the probe, the close callback doesn't
    // take this, since cancel() also runs from the destructor, and the sources are
    // released after list_lock
    std::map<unsigned int, shared_datasource> closing;
    closing.swap(ipc_list_map);

    for (const auto& i : closing)
        i.second->close_source_async([]() {});

    lk.unlock();
}

void datasource_tracker_source_list::complete_list(std::shared_ptr<kis_datasource> source,
        std::vector<shared_interface> in_list, unsigned int in_transaction) {

    kis_lock_guard<kis_mutex> lk(list_lock, "dstlist complete_list");

    // If we're already in cancelled state these callbacks mean nothing, ignore them
    if (cancelled)
        return;

    for (const auto& i : in_list) {
        listed_sources.push_back(i);
    }

    // The caller holds the source, so it isn't released here under list_lock
    auto v = ipc_list_map.find(in_transaction);
    if (v != ipc_list_map.end())
        ipc_list_map.erase(v);

    source->close_source_async([]() {});

    // If we've emptied the vec, end, unless the remaining listers aren't launched yet
    if (ipc_list_map.size() == 0 && !launching) {
        cancel();
        return;
    }
}

void datasource_tracker_source_list::list_sources(std::shared_ptr<datasource_tracker_source_list> ref,
        std::function<void (std::vector<shared_interface>)> in_cb) {

    kis_unique_lock<kis_mutex> lk(list_lock, "dst list_sources");

    list_cb = in_cb;

    std::vector<shared_datasource_builder> remote_builders;

    launching = true;

    for (const auto& i : *proto_vec) {
        shared_datasource_builder b = std::static_pointer_cast<kis_datasource_builder>(i);

        if (!b->get_list_capable())
            continue;

        unsigned int transaction = ++transaction_id;

        // Instantiate a local lister
        shared_datasource pds = b->build_datasource(b);

        ipc_list_map[transaction] = pds;

        pds->list_interfaces(transaction,
            [self = shared_from_this()] (std::shared_ptr<kis_datasource> src, unsigned int transaction,
                std::vector<shared_interface> interfaces) mutable {
                self->complete_list(src, interfaces, transaction);
            });
    }

    launching = false;

    // Every lister already answered, or none launched
    if (ipc_list_map.size() == 0) {
        cancel();
        return;
    }

    auto list_timeout_s =
        Globalreg::globalreg->kismet_config->fetch_opt_uint("kismet.sources.list_timeout", 10);
    if (list_timeout_s == 0)
        list_timeout_s = 10;

    cancel_event_id =
        timetracker->register_timer(std::chrono::seconds(list_timeout_s), false,
            [self = shared_from_this()] (int) mutable -> int {
                self->cancel();
                return 0;
            });
}


datasource_tracker::datasource_tracker() :
    remotecap_enabled{false},
    remotecap_port{0},
    packet_stats_handler_id{-1},
    database_open_evt_id{0} {

    dst_lock.set_name("datasourcetracker");

    timetracker = Globalreg::fetch_mandatory_global_as<time_tracker>();
    eventbus = Globalreg::fetch_mandatory_global_as<event_bus>();
    streamtracker = Globalreg::fetch_mandatory_global_as<stream_tracker>();

    proto_id =
        Globalreg::globalreg->entrytracker->register_field("kismet.datasourcetracker.driver",
                tracker_element_factory<kis_datasource_builder>(),
                "Datasource driver information");

    source_id =
        Globalreg::globalreg->entrytracker->register_field("kismet.datasourcetracker.datasource",
                tracker_element_factory<kis_datasource>(nullptr),
                "Datasource");

    proto_vec =
        Globalreg::globalreg->entrytracker->register_and_get_field_as<tracker_element_vector>("kismet.datasourcetracker.drivers",
                tracker_element_factory<tracker_element_vector>(), "Known drivers");

    datasource_vec =
        Globalreg::globalreg->entrytracker->register_and_get_field_as<tracker_element_vector>("kismet.datasourcetracker.sources",
                tracker_element_factory<tracker_element_vector>(), "Configured sources");

    auto_masked_types =
        Globalreg::globalreg->kismet_config->fetch_opt_vec("kismet.sources.mask_type");

    masked_ifnames =
        Globalreg::globalreg->kismet_config->fetch_opt_vec("kismet.sources.mask_interface");
}

datasource_tracker::~datasource_tracker() {
    stop_launch_threads();

    Globalreg::globalreg->remove_global("DATASOURCETRACKER");

    if (completion_cleanup_id >= 0)
        timetracker->remove_timer(completion_cleanup_id);

    if (database_open_evt_id != 0)
        eventbus->remove_listener(database_open_evt_id);

    if (database_log_timer >= 0) {
        timetracker->remove_timer(database_log_timer);
        databaselog_write_datasources();
    }

    if (packet_stats_handler_id >= 0) {
        auto packetchain = Globalreg::fetch_global_as<packet_chain>();
        if (packetchain != nullptr)
            packetchain->remove_handler(packet_stats_handler_id, CHAINPOS_LOGGING);
    }

    for (auto i : probing_map)
        i.second->cancel();

    for (auto i : listing_map)
        i.second->cancel();
}

void datasource_tracker::databaselog_write_datasources() {
    if (!database_log_enabled)
        return;

    std::shared_ptr<kis_database_logfile> dbf =
        Globalreg::fetch_global_as<kis_database_logfile>("DATABASELOG");

    if (dbf == NULL)
        return;

    // Fire off a database log, using a copy of the datasource vec
    std::shared_ptr<tracker_element_vector> v;

    {
        kis_lock_guard<kis_mutex> lk(dst_lock, "dst databaselog_write_datasources");
        v = std::make_shared<tracker_element_vector>(datasource_vec);
    }

    dbf->log_datasources(v);
}

std::shared_ptr<datasource_tracker_defaults> datasource_tracker::get_config_defaults() {
    return config_defaults;
}

void datasource_tracker::trigger_deferred_startup() {
    completion_cleanup_id = -1;
    next_probe_id = 0;
    next_list_id = 0;

    next_source_num = 0;

    config_defaults =
        Globalreg::globalreg->entrytracker->register_and_get_field_as<datasource_tracker_defaults>("kismet.datasourcetracker.defaults",
                tracker_element_factory<datasource_tracker_defaults>(),
                "Datasource default values");

    if (Globalreg::globalreg->kismet_config->fetch_opt_bool("kismet.channels.hop", true)) {
        _MSG("Enabling channel hopping by default on sources which support channel "
                "control.", MSGFLAG_INFO);
        config_defaults->set_hop(true);
    }

    std::string optval;
    if ((optval = Globalreg::globalreg->kismet_config->fetch_opt("kismet.channels.hop_speed")) != "") {
        try {
            double dv = string_to_rate(optval, 1);
            config_defaults->set_hop_rate(dv);
            _MSG("Setting default channel hop rate to " + optval, MSGFLAG_INFO);
        } catch (const std::exception& e) {
            _MSG_FATAL("Could not parse kismet.channels.hop_speed={} config: {}", optval, e.what());
            Globalreg::globalreg->fatal_condition = 1;
            return;
        }
    } else {
        _MSG("No kismet.channels.hop_speed= in kismet config, setting hop "
                "rate to 1/sec", MSGFLAG_INFO);
        config_defaults->set_hop_rate(1);
    }

    if (Globalreg::globalreg->kismet_config->fetch_opt_bool("kismet.channels.split", true)) {
        _MSG("Enabling channel list splitting on sources which share the same list "
                "of channels", MSGFLAG_INFO);
        config_defaults->set_split_same_sources(true);
    }

    if (Globalreg::globalreg->kismet_config->fetch_opt_bool("kismet.channels.randomized", true)) {
        _MSG("Enabling channel list shuffling to optimize overlaps", MSGFLAG_INFO);
        config_defaults->set_random_channel_order(true);
    }

    if (Globalreg::globalreg->kismet_config->fetch_opt_bool("kismet.sources.retry", true)) {
        _MSG("Sources will be re-opened if they encounter an error", MSGFLAG_INFO);
        config_defaults->set_retry_on_error(true);
    }

    // Read once here; sources copy it, so a bad value is reported once and not on every retry
    auto retry_max_delay = Globalreg::globalreg->kismet_config->fetch_opt_uint("kismet.sources.retry_max_delay",
            datasource_tracker_defaults::retry_min_delay_s);

    if (retry_max_delay > datasource_tracker_defaults::retry_max_delay_cap_s) {
        _MSG_ERROR("kismet.sources.retry_max_delay={} is over {} seconds; using {}", retry_max_delay,
                datasource_tracker_defaults::retry_max_delay_cap_s, datasource_tracker_defaults::retry_max_delay_cap_s);
        retry_max_delay = datasource_tracker_defaults::retry_max_delay_cap_s;
    }

    config_defaults->set_retry_max_delay(retry_max_delay);

    auto remotecap_enable = Globalreg::globalreg->kismet_config->fetch_opt_bool("kismet.remote_capture.enabled", true);

    if (remotecap_enable) {
        remotecap_listen = Globalreg::globalreg->kismet_config->fetch_opt("kismet.remote_capture.listen");
        remotecap_port =
            Globalreg::globalreg->kismet_config->fetch_opt_uint("kismet.remote_capture.port", 0);

        if (remotecap_listen.length() == 0) {
            _MSG("No kismet.remote_capture.listen= found in kismet.conf; no remote "
                    "capture will be enabled.", MSGFLAG_INFO);
            remotecap_enabled = false;
        }

        if (remotecap_port == 0) {
            _MSG("No kismet.remote_capture.port= line in kismet.conf; no remote capture will be enabled.", MSGFLAG_INFO);
            remotecap_enabled = false;
        }
    } else {
        _MSG("Remote capture disabled via kismet.remote_capture.enabled; no remote capture will be enabled.", MSGFLAG_INFO);
    }

    // Still read, so a config that sets it is told it no longer does anything
    if (Globalreg::globalreg->kismet_config->fetch_opt_bool("kismet.remote_capture.allow_http_auth", false))
        _MSG_ERROR("kismet.remote_capture.allow_http_auth is no longer supported and is ignored: web login "
                "tokens are only given to external plugins Kismet launches itself, never to capture "
                "sources or remote captures.");

    if (Globalreg::globalreg->kismet_config->fetch_opt("kismet.remote_capture.tcp_buffer_kb").length())
        _MSG_INFO("kismet.remote_capture.tcp_buffer_kb is no longer used and is ignored.");

    config_defaults->set_remote_cap_listen(remotecap_listen);
    config_defaults->set_remote_cap_port(remotecap_port);

    config_defaults->set_remote_cap_timestamp(Globalreg::globalreg->kismet_config->fetch_opt_bool("kismet.remote_capture.override_timestamp", true));

    // Register js module for UI
    std::shared_ptr<kis_httpd_registry> httpregistry =
        Globalreg::fetch_mandatory_global_as<kis_httpd_registry>("WEBREGISTRY");
    httpregistry->register_js_module("kismet_ui_datasources",
            "js/kismet.ui.datasources.js");

    database_log_enabled = false;

    if (Globalreg::globalreg->kismet_config->fetch_opt_bool("logging.kismetdb.datasources", true)) {
        unsigned int lograte =
            Globalreg::globalreg->kismet_config->fetch_opt_uint("logging.kismetdb.datasources_rate", 30);

        _MSG_INFO("Saving datasources to the Kismet database log every {} seconds", lograte);

        database_log_enabled = true;
        database_logging = false;

        database_log_timer =
            timetracker->register_timer(SERVER_TIMESLICES_SEC * lograte, NULL, 1,
                    [this](int) -> int {
                        if (database_logging) {
                            // _MSG_DEBUG("datasource log failed at {}", std::chrono::system_clock::now());
                            _MSG("Attempting to log datasources, but datasources are still "
                                    "being saved from the last logging attempt.  It's possible "
                                    "your system is extremely over capacity; try increasing the "
                                    "delay in 'logging.kismetdb.datasources_rate' in kismet_logging.conf",
                                    MSGFLAG_ERROR);
                            return 1;
                        }

                        // _MSG_DEBUG("datasource logging at {}", std::chrono::system_clock::now());

                        database_logging = true;
                        databaselog_write_datasources();
                        database_logging = false;

                        // _MSG_DEBUG("datasource logging complete at {}", std::chrono::system_clock::now());

                        return 1;
                    });

        // A new kismetdb file, at startup or when the log rotates, gets the sources right
        // away instead of at the next timer, so its packets don't name unknown sources
        database_open_evt_id =
            eventbus->register_listener(kis_database_logfile::event_log_open(),
                    [this](std::shared_ptr<eventbus_event>) {
                        databaselog_write_datasources();
                    });
    } else {
        database_log_timer = -1;
    }


    // Create an alert for source errors
    auto alertracker = Globalreg::fetch_mandatory_global_as<alert_tracker>("ALERTTRACKER");

    alertracker->define_alert("SOURCEERROR", sat_second, 1, sat_second, 10);
    alertracker->activate_configured_alert("SOURCEERROR",
            "SYSTEM", kis_alert_severity::high,
            "A data source encountered an error.  Depending on the source configuration "
            "Kismet may automatically attempt to re-open the source.");

    auto packetchain = Globalreg::fetch_mandatory_global_as<packet_chain>();
    pack_comp_datasrc = packetchain->register_packet_component("KISDATASRC");

    // Run after everything else so any stage can have flagged the packet; this is where each
    // packet from a source is counted as valid, error or filtered
    packet_stats_handler_id =
        packetchain->register_handler([](void *auxdata, const std::shared_ptr<kis_packet>& packet) -> int {
                auto dst = reinterpret_cast<datasource_tracker *>(auxdata);
                const auto datasrcinfo =
                    packet->fetch<packetchain_comp_datasource>(dst->pack_comp_datasrc);

                if (datasrcinfo == nullptr || datasrcinfo->ref_source == nullptr)
                    return 1;

                // A failed FCS check counts as an error even if nothing flagged it
                const bool error = packet->error || (packet->crc_ok && !packet->checksum_valid);

                if (!error && !packet->filtered) {
                    datasrcinfo->ref_source->inc_source_num_packets(1);
                    return 1;
                }

                if (error)
                    datasrcinfo->ref_source->inc_source_num_error_packets(1);

                if (packet->filtered)
                    datasrcinfo->ref_source->inc_source_num_filtered_packets(1);

                return 1;
            }, this, CHAINPOS_LOGGING, 10000);

    // Activate remote capture
    if (config_defaults->get_remote_cap_listen().length() != 0 &&
            config_defaults->get_remote_cap_port() != 0) {
        _MSG_INFO("Launching remote capture server on {} {}", remotecap_listen, remotecap_port);

        try {
            if (config_defaults->get_remote_cap_listen() == "*" ||
                    config_defaults->get_remote_cap_listen() == "0.0.0.0") {
                auto v4_ep = tcp::endpoint(tcp::v4(), config_defaults->get_remote_cap_port());
                remotecap_v4 = std::make_shared<datasource_tracker_remote_server>(v4_ep);
            } else {
                auto v4_ep =
                    tcp::endpoint(boost::asio::ip::make_address(config_defaults->get_remote_cap_listen()),
                            config_defaults->get_remote_cap_port());
                remotecap_v4 = std::make_shared<datasource_tracker_remote_server>(v4_ep);
            }
        } catch (const std::exception& e) {
            _MSG_FATAL("Failed to create IPV4 remote capture server; check your kismet.remote_capture.listen= "
                    "and kismet.remote_capture.port= configuration: {}", e.what());
            Globalreg::globalreg->fatal_condition = 1;
            remotecap_enabled = false;
            return;
        }
    }

    auto httpd = Globalreg::fetch_mandatory_global_as<kis_net_beast_httpd>();

    httpd->register_route("/datasource/all_sources", {"GET", "POST"}, httpd->RO_ROLE, {},
            std::make_shared<kis_net_web_tracked_endpoint>(datasource_vec, dst_lock));

    httpd->register_route("/datasource/defaults", {"GET", "POST"}, httpd->RO_ROLE, {},
            std::make_shared<kis_net_web_tracked_endpoint>(config_defaults, dst_lock));

    httpd->register_route("/datasource/types", {"GET", "POST"}, httpd->RO_ROLE, {},
            std::make_shared<kis_net_web_tracked_endpoint>(proto_vec, dst_lock));

    httpd->register_route("/datasource/list_interfaces", {"GET", "POST"}, httpd->LOGON_ROLE, {},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    // Locker for waiting for the list callback
                    auto cl = std::make_shared<conditional_locker<std::vector<shared_interface> >>();

                    cl->lock();

                    // Initiate the open
                    list_interfaces(
                        [cl](std::vector<shared_interface> iflist) mutable {
                            cl->unlock(iflist);
                        });

                    // Block until the list cmd unlocks us
                    auto iflist = cl->block_until();

                    auto iv = std::make_shared<tracker_element_vector>();

                    for (auto li : iflist)
                        iv->push_back(li);

                    return iv;
                }), kis_net_route_effect::changes_state);

    httpd->register_route("/datasource/by-uuid/:uuid/source", {"GET", "POST"}, httpd->RO_ROLE, {},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) mutable -> std::shared_ptr<tracker_element> {
                    auto ds_uuid = string_to_n<uuid>(con->uri_params()[":uuid"]);

                    if (ds_uuid.error)
                        throw std::runtime_error("invalid uuid");

                    auto ds = find_datasource(ds_uuid);

                    if (ds == nullptr)
                        throw std::runtime_error("no such datasource");

                    return ds;
                }));


    httpd->register_route("/datasource/add_source", {"POST"}, httpd->LOGON_ROLE, {"cmd"},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) -> std::shared_ptr<tracker_element> {
                    shared_datasource r;
                    std::string error_reason;
                    bool success;

                    const auto definition = kis_net_web_request_string(con->json(), "definition");

                    auto create_promise = std::promise<void>();
                    auto create_ft = create_promise.get_future();

                    open_datasource(definition,
                            [&error_reason, &create_promise, &r, &success](bool cbsuccess, std::string reason,
                                shared_datasource ds) mutable {
                                success = cbsuccess;
                                error_reason = reason;
                                r = ds;
                                create_promise.set_value();
                                });

                    create_ft.wait();

                    if (success)
                        return r;

                    // Becomes a 500 with the reason, instead of an empty map
                    throw std::runtime_error(fmt::format("unable to open '{}': {}",
                                kis_datasource::redact_source_definition(definition), error_reason.empty() ?
                                "the open failed and gave no reason" : error_reason));
                }));

    httpd->register_route("/datasource/by-uuid/:uuid/set_channel", {"POST"}, httpd->LOGON_ROLE, {"cmd"},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) -> std::shared_ptr<tracker_element> {
                    auto ds_uuid = string_to_n<uuid>(con->uri_params()[":uuid"]);

                    if (ds_uuid.error)
                        throw std::runtime_error("invalid uuid");

                    auto ds = find_datasource(ds_uuid);

                    if (ds == nullptr)
                        throw std::runtime_error("no such datasource");

                    bool set_success = false;
                    std::string set_reason;
                    auto set_promise = std::promise<void>();
                    auto set_ft = set_promise.get_future();

                    if (!con->json()["channel"].is_null()) {
                        auto ch = con->json()["channel"].get<std::string>();

                        _MSG_INFO("Source '{}' ({}) setting channel {}",
                                ds->get_source_name(), ds->get_source_uuid(), ch);

                        ds->set_channel(ch, 0,
                                [&set_success, &set_reason, &set_promise](unsigned int t, bool success, std::string e) mutable {
                                set_success = success;
                                set_reason = e;
                                set_promise.set_value();
                                });

                        set_ft.wait();

                        if (set_success) {
                            // The rest of a hop group follows
                            for (const auto& p : hop_group_peers(ds)) {
                                _MSG_INFO("Source '{}' ({}) setting channel {} with hop group '{}'",
                                        p->get_source_name(), p->get_source_uuid(), ch,
                                        p->get_source_hop_group());
                                p->set_channel(ch, 0, nullptr);
                            }

                            return ds;
                        } else {
                            _MSG_ERROR("Source '{}' ({}) failed to set channel {}: {}",
                                    ds->get_source_name(), ds->get_source_uuid(), ch,
                                    set_reason.empty() ? "no reason given" : set_reason);
                            con->set_status(500);
                            return std::make_shared<tracker_element_map>();
                        }
                    } else if (!con->json()["channels"].is_null() || !con->json()["rate"].is_null()) {
                        auto converted_channels = std::vector<std::string>();

                        if (!con->json()["channels"].is_null()) {
                            for (const auto& ch : con->json()["channels"])
                                converted_channels.push_back(ch.get<std::string>());
                        } else {
                            for (const auto& c : *(ds->get_source_hop_vec()))
                                converted_channels.push_back(c);
                        }

                        double rate;
                        unsigned int shuffle;

                        // No rate given: the current one, or the definition's for a source
                        // that hasn't hopped
                        if (con->json()["rate"].is_null())
                            rate = current_or_definition_hop_rate(ds);
                        else
                            rate = con->json()["rate"].get<double>();

                        if (con->json()["shuffle"].is_null())
                            shuffle = ds->get_source_hop_shuffle();
                        else
                            shuffle = con->json()["shuffle"].get<unsigned int>();

                        _MSG_INFO("Source '{}' ({}) setting channel list and hopping",
                                ds->get_source_name(), ds->get_source_uuid());

                        ds->set_channel_hop(rate, converted_channels, shuffle,
                                ds->get_source_hop_offset(), 0,
                                [&set_success, &set_reason, &set_promise](unsigned int, bool success, std::string e) mutable {
                                set_success = success;
                                set_reason = e;
                                set_promise.set_value();
                                });

                        set_ft.wait();

                        if (set_success) {
                            for (const auto& p : hop_group_peers(ds)) {
                                _MSG_INFO("Source '{}' ({}) setting channel list and hopping with "
                                        "hop group '{}'", p->get_source_name(),
                                        p->get_source_uuid(), p->get_source_hop_group());
                                p->set_channel_hop(rate, converted_channels, shuffle,
                                        p->get_source_hop_offset(), 0, nullptr);
                            }

                            return ds;
                        } else {
                            _MSG_ERROR("Source '{}' ({}) failed to set channel list or hopping: {}",
                                    ds->get_source_name(), ds->get_source_uuid(),
                                    set_reason.empty() ? "no reason given" : set_reason);
                            con->set_status(500);
                            return std::make_shared<tracker_element_map>();
                        }
                    } else {
                        throw std::runtime_error("channel control API requires either 'channel' or "
                                "'channels' and 'rate'");
                    }
                }));

    httpd->register_route("/datasource/by-uuid/:uuid/set_hop", {"GET", "POST"}, httpd->LOGON_ROLE, {"cmd"},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) -> std::shared_ptr<tracker_element> {
                    auto ds_uuid = string_to_n<uuid>(con->uri_params()[":uuid"]);

                    if (ds_uuid.error)
                        throw std::runtime_error("invalid uuid");

                    auto ds = find_datasource(ds_uuid);

                    if (ds == nullptr)
                        throw std::runtime_error("no such datasource");

                    bool set_success = false;
                    std::string set_reason;
                    auto set_promise = std::promise<void>();
                    auto set_ft = set_promise.get_future();


                    _MSG_INFO("Source '{}' ({}) enabling channel hop on existing channel list",
                            ds->get_source_name(), ds->get_source_uuid());

                    ds->set_channel_hop(current_or_definition_hop_rate(ds),
                            ds->get_source_hop_vec(),
                            ds->get_source_hop_shuffle(),
                            ds->get_source_hop_offset(), 0,
                            [&set_success, &set_reason, &set_promise](unsigned int, bool success, std::string e) mutable {
                            set_success = success;
                            set_reason = e;
                            set_promise.set_value();
                            });

                    set_ft.wait();

                    if (set_success) {
                        for (const auto& p : hop_group_peers(ds)) {
                            _MSG_INFO("Source '{}' ({}) enabling channel hop with hop group '{}'",
                                    p->get_source_name(), p->get_source_uuid(),
                                    p->get_source_hop_group());
                            p->set_channel_hop(p->get_source_hop_rate(), p->get_source_hop_vec(),
                                    p->get_source_hop_shuffle(), p->get_source_hop_offset(), 0,
                                    nullptr);
                        }

                        return ds;
                    } else {
                        _MSG_ERROR("Source '{}' ({}) failed to enable channel hopping: {}",
                                ds->get_source_name(), ds->get_source_uuid(),
                                set_reason.empty() ? "no reason given" : set_reason);
                        con->set_status(500);
                        return std::make_shared<tracker_element_map>();
                    }
                }), kis_net_route_effect::changes_state);

    httpd->register_route("/datasource/by-uuid/:uuid/close_source", {"GET", "POST"}, httpd->LOGON_ROLE, {"cmd"},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) -> std::shared_ptr<tracker_element> {
                    auto ds_uuid = string_to_n<uuid>(con->uri_params()[":uuid"]);

                    if (ds_uuid.error)
                        throw std::runtime_error("invalid uuid");

                    auto ds = find_datasource(ds_uuid);

                    if (ds == nullptr)
                        throw std::runtime_error("no such datasource");

                    _MSG_INFO("Closing source '{}' ({})", ds->get_source_name(), ds->get_source_uuid());
                    ds->stop_source();
                    return(ds);
                }), kis_net_route_effect::changes_state);

    httpd->register_route("/datasource/by-uuid/:uuid/disable_source", {"GET", "POST"}, httpd->LOGON_ROLE, {"cmd"},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) -> std::shared_ptr<tracker_element> {
                    auto ds_uuid = string_to_n<uuid>(con->uri_params()[":uuid"]);

                    if (ds_uuid.error)
                        throw std::runtime_error("invalid uuid");

                    auto ds = find_datasource(ds_uuid);

                    if (ds == nullptr)
                        throw std::runtime_error("no such datasource");

                    _MSG_INFO("Disabling source '{}' ({})", ds->get_source_name(), ds->get_source_uuid());
                    ds->disable_source();
                    return(ds);
                }), kis_net_route_effect::changes_state);

    httpd->register_route("/datasource/by-uuid/:uuid/open_source", {"GET", "POST"}, httpd->LOGON_ROLE, {"cmd"},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) -> std::shared_ptr<tracker_element> {
                    auto ds_uuid = string_to_n<uuid>(con->uri_params()[":uuid"]);

                    if (ds_uuid.error)
                        throw std::runtime_error("invalid uuid");

                    auto ds = find_datasource(ds_uuid);

                    if (ds == nullptr)
                        throw std::runtime_error("no such datasource");

                    // Shared with the callback, which can run after a timed-out wait returns
                    auto set_promise = std::make_shared<std::promise<bool>>();
                    auto set_ft = set_promise->get_future();

                    if (ds->get_source_running())
                        throw std::runtime_error("source already running");

                    _MSG_INFO("Re-opening source '{}' ({})", ds->get_source_name(), ds->get_source_uuid());

                    ds->clear_source_disabled();

                    ds->open_interface(ds->get_source_definition(), 0,
                            [ds, set_promise](unsigned int, bool success, std::string) mutable {
                            // The new capture tool starts on one channel; hop or tune it as before,
                            // ahead of any restore a source does after this callback
                            if (success)
                                ds->reapply_channel_config();
                            set_promise->set_value(success);
                            });

                    // This endpoint's mutex is held while waiting, so the wait is bounded: the
                    // handshake deadline, the open command's deadline, and a margin
                    constexpr auto open_wait = std::chrono::seconds(kis_datasource::handshake_timeout_s +
                            kis_datasource::open_command_timeout_s + 15);

                    if (set_ft.wait_for(open_wait) != std::future_status::ready)
                        throw std::runtime_error("timed out waiting for the source to open");

                    if (set_ft.get()) {
                        return ds;
                    } else {
                        con->set_status(500);
                        return std::make_shared<tracker_element_map>();
                    }
                }), kis_net_route_effect::changes_state);

    /* Override source-definition options, to take effect on the NEXT open.
     *
     * Why this route exists: close_source + open_source cannot carry a new
     * definition.  open_source re-opens with `ds->get_source_definition()`,
     * the string the source already had, so close-then-reopen faithfully
     * restores the same options (for example, the same DIAG mask).  Upstream,
     * `update_source_definition()` has no callers outside its own header and
     * `append_source_definition()` is called only from two wifi datasource
     * constructors at build time.
     *
     * The machinery underneath is the existing one, not a new path:
     * parse_source_definition() already folds source_override_opts over the
     * parsed definition (kis_datasource.cc) and then re-synthesises
     * source_definition, so a later open_source picks the override up. This
     * route only supplies the caller that was missing.
     *
     * Refuses while the source is RUNNING rather than silently deferring. A
     * 200 on a request whose effect does not appear until some later reopen is
     * an acknowledgement that is not a measurement; the operator is told to
     * close the source first.
     *
     * "clear": [keys] drops those overrides, and an empty list drops them all:
     * each key reverts to its value before the override (the configured one,
     * or a remote helper's own) or leaves the definition, on the next open.
     * Clearing a key with no override is a no-op.  A request with both runs
     * the clear first, then sets "options", so {"clear": [], "options": {...}}
     * leaves exactly those overrides; both happen in one step under the
     * source's lock, which also refuses a source that started or began opening
     * since the running check.  The definition returned shows the result. */
    httpd->register_route("/datasource/by-uuid/:uuid/update_definition", {"POST"}, httpd->LOGON_ROLE, {"cmd"},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) -> std::shared_ptr<tracker_element> {
                    auto ds_uuid = string_to_n<uuid>(con->uri_params()[":uuid"]);

                    if (ds_uuid.error)
                        throw std::runtime_error("invalid uuid");

                    auto ds = find_datasource(ds_uuid);

                    if (ds == nullptr)
                        throw std::runtime_error("no such datasource");

                    // Only the cell sources' restart-time settings; file, command and
                    // identity options can't be changed through here
                    auto builder = ds->get_source_builder();
                    auto ds_type = builder == nullptr ? std::string() :
                        str_lower(builder->get_source_type());
                    if (ds_type != "cellat" && ds_type != "celldiag")
                        throw std::runtime_error("update_definition only applies to cell sources");

                    constexpr auto running_refusal = "source is running; close_source "
                        "first, then update_definition, then open_source "
                        "-- an option applied at bring-up cannot take "
                        "effect on a live source";

                    if (ds->get_source_running())
                        throw std::runtime_error(running_refusal);

                    auto opts = con->json()["options"];
                    auto clear = con->json()["clear"];

                    if (opts.is_null() && clear.is_null())
                        throw std::runtime_error("expected an 'options' object of "
                                "definition key/value pairs, or a 'clear' list of keys");

                    if (!opts.is_null() && !opts.is_object())
                        throw std::runtime_error("'options' must be an object");

                    if (!opts.is_null() && opts.size() == 0)
                        throw std::runtime_error("'options' is empty; an update "
                                "that changes nothing would report success");

                    static constexpr std::array<std::string_view, 5> at_opts{
                        "enabled", "strategy", "debug", "bandlock", "clock_anchor_sec"
                    };
                    static constexpr std::array<std::string_view, 7> diag_opts{
                        "enabled", "mask", "f3", "qsh", "nas", "rawpackets", "clock_anchor_sec"
                    };

                    auto is_at = ds_type == "cellat";

                    auto supported = [is_at](std::string_view k) {
                        return is_at ?
                            std::find(at_opts.begin(), at_opts.end(), k) != at_opts.end() :
                            std::find(diag_opts.begin(), diag_opts.end(), k) != diag_opts.end();
                    };

                    const auto unsupported = is_at ?
                        "unsupported option; update_definition accepts "
                        "enabled, strategy, debug, bandlock, clock_anchor_sec" :
                        "unsupported option; update_definition accepts "
                        "enabled, mask, f3, qsh, nas, rawpackets, clock_anchor_sec";

                    // Validate everything before applying anything; clear keys are never echoed.
                    // Duplicate names are cleared once.
                    std::optional<std::vector<std::string>> clear_keys;
                    std::map<std::string, std::string> set_opts;

                    if (!clear.is_null()) {
                        if (!clear.is_array())
                            throw std::runtime_error("'clear' must be a list of option names");

                        if (clear.size() > (is_at ? at_opts.size() : diag_opts.size()))
                            throw std::runtime_error("'clear' lists too many options");

                        clear_keys.emplace();

                        for (const auto& k : clear) {
                            if (!k.is_string())
                                throw std::runtime_error("'clear' must be a list of option names");

                            const auto& ks = k.get_ref<const std::string&>();

                            if (!datasource_def_override::valid_clear_key(ks) || !supported(ks))
                                throw std::runtime_error(unsupported);

                            clear_keys->push_back(ks);
                        }
                    }

                    for (auto& kv : opts.items()) {
                        if (!supported(kv.key()))
                            throw std::runtime_error(unsupported);

                        if (!kv.value().is_string())
                            throw std::runtime_error(fmt::format("option '{}' must "
                                        "be a string", kv.key()));

                        // Values are folded into the comma-separated definition
                        const auto& v = kv.value().get_ref<const std::string&>();
                        if (v.empty() || v.length() > 64)
                            throw std::runtime_error(fmt::format("option '{}' has an "
                                        "invalid value", kv.key()));

                        for (auto c : v) {
                            if (!isalnum(static_cast<unsigned char>(c)) && c != '_' &&
                                    c != '-' && c != '.')
                                throw std::runtime_error(fmt::format("option '{}' has an "
                                            "invalid value", kv.key()));
                        }

                        set_opts.emplace(kv.key(), v);
                    }

                    // Clear, then set, in one step that refuses a source started since the
                    // check above
                    const auto update = ds->apply_source_definition_overrides(clear_keys, set_opts);

                    if (!update.applied)
                        throw std::runtime_error(running_refusal);

                    // The value reverted to may be a remote helper's own
                    static constexpr size_t reverted_log_max_len = 64;

                    for (const auto& c : update.cleared) {
                        std::string to = "<unset>";

                        if (c.restored.has_value())
                            to = kis_datasource::is_secret_definition_opt(c.key) ?
                                std::string("<redacted>") :
                                munge_to_printable(c.restored->substr(0, reverted_log_max_len));

                        _MSG_INFO("Source '{}' ({}) definition override {} cleared; reverts "
                                "to {} (applies on next open)",
                                ds->get_source_name(), ds->get_source_uuid(), c.key, to);
                    }

                    for (const auto& [k, v] : set_opts) {
                        _MSG_INFO("Source '{}' ({}) definition override {}={} "
                                "(applies on next open)",
                                ds->get_source_name(), ds->get_source_uuid(),
                                k, kis_datasource::is_secret_definition_opt(k) ?
                                    std::string("<redacted>") : v);
                    }

                    return ds;
                }));

    httpd->register_route("/datasource/by-uuid/:uuid/pause_source", {"GET", "POST"}, httpd->LOGON_ROLE, {"cmd"},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) -> std::shared_ptr<tracker_element> {
                    auto ds_uuid = string_to_n<uuid>(con->uri_params()[":uuid"]);

                    if (ds_uuid.error)
                        throw std::runtime_error("invalid uuid");

                    auto ds = find_datasource(ds_uuid);

                    if (ds == nullptr)
                        throw std::runtime_error("no such datasource");

                    if (!ds->get_source_paused()) {
                        _MSG_INFO("Pausing source '{}' ({})", ds->get_source_name(), ds->get_source_uuid());
                        ds->pause_source();
                        return(ds);
                    } else {
                        throw std::runtime_error("Source already paused");
                    }
                }), kis_net_route_effect::changes_state);

    httpd->register_route("/datasource/by-uuid/:uuid/resume_source", {"GET", "POST"}, httpd->LOGON_ROLE, {"cmd"},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) -> std::shared_ptr<tracker_element> {
                    auto ds_uuid = string_to_n<uuid>(con->uri_params()[":uuid"]);

                    if (ds_uuid.error)
                        throw std::runtime_error("invalid uuid");

                    auto ds = find_datasource(ds_uuid);

                    if (ds == nullptr)
                        throw std::runtime_error("no such datasource");

                    if (ds->get_source_paused()) {
                        _MSG_INFO("Resuming source '{}' ({})", ds->get_source_name(), ds->get_source_uuid());
                        ds->resume_source();
                        return(ds);
                    } else {
                        throw std::runtime_error("Source already running");
                    }
                }), kis_net_route_effect::changes_state);


    httpd->register_route("/pcap/all_packets", {"GET"}, httpd->RO_ROLE, {"pcapng"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    // We use the future stalling function in the pcap future streambuf to hold
                    // this thread in wait until the stream is closed, keeping the http connection
                    // going.  The stream is fed from the packetchain callbacks.
                    auto pcapng =
						std::make_shared<pcapng_stream_packetchain<pcapng_stream_accept_ftor, pcapng_stream_select_ftor>>(&con->response_stream(),
								pcapng_stream_accept_ftor(), pcapng_stream_select_ftor(), (size_t) 1024*512);

                    con->clear_timeout();
                    con->set_target_file("kismet-all-packets.pcapng");

                    scoped_streamer stream_reg(streamtracker, pcapng, "kismet-all-packets.pcapng",
                            "pcapng", "httpd",
                            fmt::format("pcapng of all packets"));

                    pcapng->start_stream();

                    // Once the packet handler exists to stop; runs at once if the client already left
                    con->set_closure_cb([pcapng]() { pcapng->stop_stream("http connection lost"); });

                    pcapng->block_until_stream_done();

                }));

    httpd->register_route("/datasource/pcap/by-uuid/:uuid/packets", {"GET"}, httpd->RO_ROLE, {"pcapng"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    auto dsuuid = string_to_n<uuid>(con->uri_params()[":uuid"]);
                    if (dsuuid.error)
                        throw std::runtime_error("invalid uuid");

                    auto ds = find_datasource(dsuuid);
                    if (ds == nullptr)
                        throw std::runtime_error("no such datasource");

                    auto dsnum = ds->get_source_number();

                    auto pcapng = std::make_shared<pcapng_stream_packetchain<pcapng_datasourcetracker_accept_ftor, pcapng_stream_select_ftor>>(&con->response_stream(),
							pcapng_datasourcetracker_accept_ftor(dsnum),
							pcapng_stream_select_ftor(), (size_t) 1024*512);

                    con->clear_timeout();
                    con->set_target_file(fmt::format("kismet-datasource-{}-{}.pcapng",
                                ds->get_source_name(), dsuuid));

                    scoped_streamer stream_reg(streamtracker, pcapng, fmt::format("kismet-datasource-{}-{}.pcapng",
                                ds->get_source_name(), dsuuid),
                            "pcapng", "httpd",
                            fmt::format("pcapng of packets for datasource {} {}", ds->get_source_name(), dsuuid));

                    pcapng->start_stream();

                    // Once the packet handler exists to stop; runs at once if the client already left
                    con->set_closure_cb([pcapng]() { pcapng->stop_stream("http connection lost"); });

                    pcapng->block_until_stream_done();

                }));

    httpd->register_websocket_route("/datasource/remote/remotesource", "datasource", {"ws"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {

                std::shared_ptr<kis_net_web_websocket_endpoint> ws;

                auto ds_bridge = std::make_shared<dst_websocket_ds_bridge>();
                ds_bridge->mutex.set_name("incoming remote bridge");

                ws =
                    std::make_shared<kis_net_web_websocket_endpoint>(con,
                        [ds_bridge](std::shared_ptr<kis_net_web_websocket_endpoint> ws,
                            std::shared_ptr<boost::asio::streambuf> buf,bool text) {

                        kis_lock_guard<kis_mutex> lk(ds_bridge->mutex, "dst websocket rx");

                        auto ws_io = ds_bridge->io.lock();

                        if (ds_bridge->bridged_ds == nullptr || ws_io == nullptr) {
                            ws->close();
                            return;
                        }

                        // A message is one or more whole frames, read in order; there is no buffer
                        // across messages, so a partial frame is an error
                        const auto bytes = static_cast<const uint8_t *>(buf->data().data());
                        const size_t size = buf->size();

                        if (kis_external_scan_message(bytes, size, dst_websocket_max_frames).status ==
                                kis_external_frame_status::too_many_frames) {
                            auto cmd_ds = ds_bridge->bridged_ds;
                            kis_external_interface::conn_scope_guard scope(cmd_ds.get(), ws_io);
                            cmd_ds->trigger_error(fmt::format("websocket message with more than {} frames",
                                        dst_websocket_max_frames));
                            ws->close();
                            return;
                        }

                        size_t off = 0;
                        // runs once for an empty message, which drops the connection as before
                        do {
                            // A NEWSOURCE frame hands the connection to a new source, and another remote
                            // can take that source over meanwhile: the rest goes nowhere then
                            auto cmd_ds = ds_bridge->bridged_ds;

                            if (cmd_ds == nullptr || ws_io->stopped() || !cmd_ds->is_current_io(ws_io)) {
                                ws->close();
                                return;
                            }

                            // Errors this frame raises fail and close only this connection
                            kis_external_interface::conn_scope_guard scope(cmd_ds.get(), ws_io);

                            const auto f = kis_external_scan_frame(bytes + off, size - off);

                            // One frame, or bytes that aren't one: the message as it is, which
                            // handle_packet refuses as before.  Otherwise a copy, as the stream reader
                            // makes, which a packet may keep a reference to.
                            std::shared_ptr<boost::asio::streambuf> frame_buf;
                            size_t len = size - off;

                            if (f.status == kis_external_frame_status::complete)
                                len = f.length;

                            if (off == 0 && len == size) {
                                frame_buf = buf;
                            } else {
                                frame_buf = Globalreg::globalreg->streambuf_pool.acquire();
                                frame_buf->commit(boost::asio::buffer_copy(frame_buf->prepare(len),
                                            boost::asio::buffer(bytes + off, len)));
                            }

                            auto ret = cmd_ds->handle_packet(frame_buf);

                            if (ret != kis_external_interface::result_handle_packet_ok) {
                                // An error was reported and closed the interface already
                                if (ret != kis_external_interface::result_handle_packet_error)
                                    cmd_ds->trigger_error(fmt::format("unhandled websocket packet - {}", ret));
                                ws->close();
                                return;
                            }

                            off += len;
                        } while (off < size);

                        });

                ws->binary();

                // Weak, so the incoming source doesn't hold its own bridge and websocket
                auto incoming =
                    std::make_shared<dst_incoming_remote>(
                            [this, bridge_w = std::weak_ptr(ds_bridge), ws_w = std::weak_ptr(ws)]
                            (dst_incoming_remote *initiator, std::string in_type,
                                std::string in_def, uuid in_uuid) {

                            auto ds_bridge = bridge_w.lock();
                            auto ws = ws_w.lock();

                            if (ds_bridge == nullptr || ws == nullptr)
                                return;

                            kis_lock_guard<kis_mutex> lk(ds_bridge->mutex, "dst websocket completion");

                            // Retain a reference to it until we exit this loop
                            auto initiatior_ds = ds_bridge->bridged_ds;

                            auto new_ds =
                                datasourcetracker->open_remote_datasource(initiator, in_type, in_def,
                                    in_uuid, false);

                            // Every refusal was logged, rate limited, by open_remote_datasource
                            if (new_ds == nullptr) {
                                ws->close();
                                return;
                            }

                            ds_bridge->bridged_ds = new_ds;
                        });

                ds_bridge->bridged_ds = incoming;

                // _MSG_DEBUG("made remote bridge");

                auto write_cb =
                    [ws](const char *data, size_t sz, std::function<void (int, std::size_t)> comp) -> int {
                        ws->write(data, sz);

                        // Shim with both sizes for now since async always accepts all
                        comp(sz, sz);

                        return sz;
                    };

                auto closure_cb =
                    [ws]() {
                        ws->close();
                    };

                auto ws_io = std::make_shared<kis_external_ws>(incoming, ws, write_cb);

                {
                    kis_lock_guard<kis_mutex> lk(ds_bridge->mutex, "dst websocket bridge io");
                    ds_bridge->io = ws_io;
                }

                incoming->set_closure_cb(closure_cb);

                incoming->attach_io(ws_io);

                // Blind-catch all errors b/c we must release our listeners at the end
                try {
                    ws->handle_request(con);
                } catch (...) { }

                // Not under the bridge lock, which the websocket rx handler holds while it calls
                // into these sources.  A source that took this connection over is closed only
                // while it still uses it, so a newer remote for the same source keeps running.
                std::shared_ptr<kis_datasource> bridged;

                {
                    kis_lock_guard<kis_mutex> lk(ds_bridge->mutex, "dst websocket bridge teardown");
                    bridged = std::exchange(ds_bridge->bridged_ds, nullptr);
                }

                incoming->kill();

                // When the read loop ended the websocket (the peer closed it, a read failed),
                // handle_read ran close_impl on the ws strand after the last message's handler
                // returned, and close_impl's promise woke this thread: an ERROR in that message
                // is kept already.  A close from elsewhere (login expiry, a full write queue, the
                // server) can race a message still being handled and loses only its text.
                if (bridged != nullptr && bridged != incoming)
                    bridged->trigger_close_error_if_io(ws_io, "websocket connection closed");
                }));
}

// Open the sources from -c or kismet.source=.  Called by main() once plugins are active, so sources of a
// type a plugin registers can be opened too.
void datasource_tracker::launch_configured_sources() {
    bool used_args = false;

    std::vector<std::string> src_vec;

    int option_idx = 0;

	static struct option packetsource_long_options[] = {
		{ "capture-source", required_argument, 0, 'c' },
		{ 0, 0, 0, 0 }
	};

    optind = 0;

    while (1) {
        int r = getopt_long(Globalreg::globalreg->argc, Globalreg::globalreg->argv, "-c:",
                packetsource_long_options, &option_idx);

        if (r < 0) break;

        if (r == 'c') {
            used_args = true;
            src_vec.push_back(std::string(optarg));
        }
    }

    if (used_args) {
        _MSG("Data sources passed on the command line (via -c source), ignoring "
                "kismet.source= definitions and kismet.source.<label> groups in the Kismet "
                "config file.", MSGFLAG_INFO);
    } else {
        for (const auto& def : Globalreg::globalreg->kismet_config->fetch_opt_definitions("kismet.source"))
            src_vec.push_back(def.line());
    }

    if (src_vec.size() == 0) {
        _MSG("No data sources defined; Kismet will not capture anything until "
                "a source is added.", MSGFLAG_INFO);
        return;
    }

    auto stagger_thresh =
        Globalreg::globalreg->kismet_config->fetch_opt_uint("kismet.sources.stagger_threshold", 16);
    auto simul_open =
        Globalreg::globalreg->kismet_config->fetch_opt_uint("kismet.sources.launch_group", 10);
    auto simul_open_delay =
        Globalreg::globalreg->kismet_config->fetch_opt_uint("kismet.sources.launch_delay", 10);

    // Each group waits for its turn, and stops waiting or launching once shutdown starts
    auto launch_group = [this, simul_open_delay](std::stop_token st,
            const std::vector<std::string> group_vec, unsigned int gn, bool staggered) {
        if (gn > 0) {
            std::mutex m;
            std::condition_variable_any cv;
            std::unique_lock lk(m);
            cv.wait_for(lk, st, std::chrono::seconds(gn * simul_open_delay), [] { return false; });
        }

        if (st.stop_requested())
            return;

        if (staggered)
            _MSG_INFO("Launching local source group {}", gn + 1);

        for (const auto& i : group_vec) {
            if (st.stop_requested())
                return;
            launch_config_source(i, 0);
        }
    };

    std::lock_guard lk(launch_threads_mutex);

    if (stagger_thresh == 0 || src_vec.size() <= stagger_thresh) {
        launch_threads.emplace_back(launch_group, src_vec, 0, false);
    } else {
        std::vector<std::string> work_vec;
        unsigned int group_number = 0;

        for (const auto& i : src_vec) {
            work_vec.push_back(i);

            if (work_vec.size() >= simul_open) {
                launch_threads.emplace_back(launch_group, work_vec, group_number, true);
                work_vec.clear();
                group_number++;
            }
        }

        if (!work_vec.empty())
            launch_threads.emplace_back(launch_group, work_vec, group_number, true);
    }
}

void datasource_tracker::launch_config_source(const std::string& src, unsigned int attempt) {
    open_datasource(src,
            [this, src, attempt](bool success, std::string reason, shared_datasource ds) {
        if (success) {
            _MSG_INFO("Data source '{}' launched successfully", kis_datasource::redact_source_definition(src));
            return;
        }

        // A source that opened and then failed retries by itself; one no driver
        // claimed is gone, and a busy system can lose a probe, so probe it again
        if (ds == nullptr && attempt < config_probe_retries) {
            _MSG_INFO("Data source '{}' found no driver, probing it again in {} seconds",
                    kis_datasource::redact_source_definition(src), config_probe_retry_s);
            retry_config_source(src, attempt + 1);
            return;
        }

        if (reason.length() != 0) {
            _MSG_ERROR("Data source '{}' failed to launch: {}", kis_datasource::redact_source_definition(src), reason);
        } else {
            _MSG_ERROR("Data source '{}' failed to launch, no error provided.", kis_datasource::redact_source_definition(src));
        }
    });
}

void datasource_tracker::retry_config_source(const std::string& src, unsigned int attempt) {
    std::lock_guard lk(launch_threads_mutex);

    if (launch_stopped)
        return;

    launch_threads.emplace_back([this, src, attempt](std::stop_token st) {
        std::mutex m;
        std::condition_variable_any cv;
        std::unique_lock lk(m);
        cv.wait_for(lk, st, std::chrono::seconds(config_probe_retry_s), [] { return false; });

        if (st.stop_requested())
            return;

        launch_config_source(src, attempt);
    });
}

void datasource_tracker::stop_launch_threads() {
    // Joined without the lock, as a launch can be queueing a retry
    std::vector<std::jthread> threads;

    {
        std::lock_guard lk(launch_threads_mutex);
        launch_stopped = true;
        threads.swap(launch_threads);
    }

    for (auto& t : threads)
        t.request_stop();

    for (auto& t : threads) {
        // A launch which itself ends up shutting down the server can't wait on itself
        if (t.get_id() == std::this_thread::get_id())
            t.detach();
        else if (t.joinable())
            t.join();
    }
}

void datasource_tracker::trigger_deferred_shutdown() {
    // Nothing new opens once shutdown starts
    stop_launch_threads();

    shutting_down = true;

    std::vector<std::shared_ptr<kis_datasource>> sources;
    std::vector<shared_dst_source_probe> probes;
    std::vector<shared_dst_source_list> lists;

    {
        kis_lock_guard<kis_mutex> lk(dst_lock, "dst trigger_deferred_shutdown");

        for (auto i : *datasource_vec)
            sources.push_back(std::static_pointer_cast<kis_datasource>(i));

        for (const auto& p : probing_map)
            probes.push_back(p.second);

        for (const auto& l : listing_map)
            lists.push_back(l.second);
    }

    // Unlocked from here: a source finishing its close reports back through
    // the IO threads, and nothing here may hold what they need.

    // Probe and list helpers still running get their pipes closed now, like the sources'
    // (cancel calls back into the tracker, which takes dst_lock)
    for (const auto& p : probes)
        p->cancel();

    for (const auto& l : lists)
        l->cancel();

    unsigned int wait_ms = 0;

    for (const auto& s : sources) {
        s->close_source();
        wait_ms = std::max(wait_ms, s->get_graceful_close_wait_ms());
    }

    // Graceful closes: wait for them here, bounded.  The IO threads are
    // still running, so what a closing source sends now -- its end-of-capture
    // records -- is still received and queued for the packet chain; the log
    // tracker's deferred shutdown runs after this one and drains the chain
    // before it closes the logs.
    if (wait_ms > 0) {
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(wait_ms);

        while (std::chrono::steady_clock::now() < deadline) {
            bool pending = false;

            for (const auto& s : sources) {
                if (s->get_graceful_close_pending()) {
                    pending = true;
                    break;
                }
            }

            if (!pending)
                break;

            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }

        for (const auto& s : sources)
            s->abort_graceful_close("did not finish closing before Kismet shut down");
    }
}

void datasource_tracker::iterate_datasources(datasource_tracker_worker *in_worker) {
    std::shared_ptr<tracker_element_vector> immutable_copy;

    {
        kis_lock_guard<kis_mutex> lk(dst_lock, "dst iterate_datasources");
        immutable_copy = std::make_shared<tracker_element_vector>(datasource_vec);
    }

    for (auto kds : *immutable_copy) {
        in_worker->handle_datasource(std::static_pointer_cast<kis_datasource>(kds));
    }

    in_worker->finalize();
}

bool datasource_tracker::remove_datasource(const uuid& in_uuid) {
    kis_lock_guard<kis_mutex> lk(dst_lock, "dst remove_datasource");

    // Look for it in the sources vec and fully close it and get rid of it
    for (auto i = datasource_vec->begin(); i != datasource_vec->end(); ++i) {
        shared_datasource kds = std::static_pointer_cast<kis_datasource>(*i);

        if (kds->get_source_uuid() == in_uuid) {
            std::stringstream ss;

            _MSG_INFO("Closing source '{}' and removing it from the list of available "
                    "datasources.", kds->get_source_name());

            // close it
            kds->close_source();

            // Remove it
            datasource_vec->erase(i);

            // Done
            return true;
        }
    }

    return false;
}

shared_datasource datasource_tracker::find_datasource(const uuid& in_uuid) {
    kis_lock_guard<kis_mutex> lk(dst_lock, "dst find_datasource");

    for (auto i : *datasource_vec) {
        shared_datasource kds = std::static_pointer_cast<kis_datasource>(i);

        if (kds->get_source_uuid() == in_uuid)
            return kds;
    }

    return nullptr;
}

bool datasource_tracker::close_datasource(const uuid& in_uuid) {
    kis_lock_guard<kis_mutex> lk(dst_lock, "dst close_datasource");

    for (auto i : *datasource_vec) {
        auto kds = std::static_pointer_cast<kis_datasource>(i);

        if (kds->get_source_uuid() == in_uuid) {
            _MSG_INFO("Closing source '{}'", kds->get_source_name());

            // close it
            kds->close_source();

            // Done
            return true;
        }
    }

    return false;
}

int datasource_tracker::register_datasource(shared_datasource_builder in_builder) {
    kis_lock_guard<kis_mutex> lk(dst_lock, "dst register_datasource");

    for (auto i : *proto_vec) {
        shared_datasource_builder b = std::static_pointer_cast<kis_datasource_builder>(i);

        if (str_lower(b->get_source_type()) == str_lower(in_builder->get_source_type())) {
            _MSG_ERROR("Already registered a data source for type '{}', check that you don't have "
                    "two copies of the same plugin installed in different locations or under "
                    "different names.", b->get_source_type());
            return -1;
        }
    }

    proto_vec->push_back(in_builder);

    return 1;
}

void datasource_tracker::warn_definition_strays(const std::string& in_definition) {
    const auto def = config_definition::from_line(in_definition);
    const auto msg = config_definition_stray_message(def, config_definition_local_quote_hint);

    if (msg.empty())
        return;

    // Kept in memory only, with its secrets out
    const auto key = "local:" + config_definition_secrets_redacted(in_definition);
    std::optional<uint64_t> repeat;

    {
        kis_lock_guard<kis_mutex> lk(definition_warning_mutex, "dst warn_definition_strays");
        repeat = definition_warning_gates.due(key, kis_repeat_gate_kind::definition_warning, msg);
    }

    if (repeat)
        kis_log_limited_inject({}, censor::format("Source '{}': {}", config_definition_message_name(def), msg),
                *repeat, MSGFLAG_ERROR);
}

void datasource_tracker::open_datasource(const std::string& in_source,
        const std::function<void (bool, std::string, shared_datasource)>& in_cb) {
    // fprintf(stderr, "debug - DST open source %s\n", in_source.c_str());

    // Before the type is read, so a type= read into another name is explained before the probe
    warn_definition_strays(in_source);

    // Open a datasource only from the string definition

    const auto def = config_definition::from_line(in_source);
    const auto& interface = def.header();
    std::string type = "auto";

    // Type and uuid are read as the source reads its options: names in any case, the last of a
    // repeated option wins
    if (def.has_options()) {
        type = str_lower(def.last_wins("type"));

        if (type == "")
            type = "auto";

        // A source that names its UUID can't be opened next to one that already has it;
        // say so before a helper touches the hardware of the running source
        auto uuidstr = def.last_wins("uuid");

        if (uuidstr != "") {
            uuid u(uuidstr);

            if (!u.error) {
                auto existing = find_datasource(u);

                if (existing != nullptr) {
                    auto ss = fmt::format("Datasource {} already uses UUID {}; UUIDs must be unique, so "
                            "'{}' was not opened", existing->get_source_name(), u,
                            config_definition_display(interface));
                    _MSG_ERROR("{}", ss);

                    if (in_cb != NULL)
                        in_cb(false, ss, NULL);

                    return;
                }
            }
        }
    }

    // So long as we have a type - that is, an explicitly defined type which
    // is not "auto" - we know what driver is supposed to open it.  We look
    // for that driver in the prototype vector, confirm it can open it, and fire
    // the launch command at it
    if (type != "auto") {
        kis_unique_lock<kis_mutex> lock(dst_lock, std::defer_lock, "dst open_datasource auto");
        lock.lock();

        shared_datasource_builder proto;

        bool proto_found = false;

        for (auto i : *proto_vec) {
            proto = std::static_pointer_cast<kis_datasource_builder>(i);

            if (str_lower(proto->get_source_type()) == str_lower(type)) {
                proto_found = true;
                break;
            }
        }

        if (!proto_found) {
            auto ss = fmt::format("Unable to find datasource for '{}'.  Make sure that any "
                    "required plugins are installed, that the capture interface is available, "
                    "and that you installed all the Kismet helper packages.", config_definition_display(type));

            if (in_cb != NULL) {
                lock.unlock();
                in_cb(false, ss, NULL);
                lock.lock();
            }

            return;
        }

        // Open the source with the processed options
        open_datasource(in_source, proto, in_cb);
        return;
    }

    // Otherwise we have to initiate a probe, which is async itself, and
    // tell it to call our CB when it completes.  The probe will find if there
    // is a driver that can claim the source string we were given, and
    // we'll initiate opening it if there is
    _MSG_INFO("Probing interface '{}' to find datasource type", config_definition_display(interface));

    // Create a DSTProber to handle the probing
    std::shared_ptr<tracker_element_vector> filtered_proto_vec =
        std::make_shared<tracker_element_vector>();

    for (auto p : *proto_vec) {
        bool accept = true;

        auto pt = std::static_pointer_cast<kis_datasource_builder>(p);

        for (auto f : auto_masked_types) {
            if (pt->get_source_type() == f) {
                accept = false;
                break;
            }
        }

        if (accept)
            filtered_proto_vec->push_back(p);
    }


    // Lock while we initialize the probe
    kis_unique_lock<kis_mutex> lock(dst_lock, "dst probe_sources");
    unsigned int probeid = ++next_probe_id;
    auto dst_probe = std::make_shared<datasource_tracker_source_probe>(probeid, in_source, filtered_proto_vec);
    probing_map[probeid] = dst_probe;
    lock.unlock();

    // Initiate the probe with callback
    dst_probe->probe_sources([this, dst_probe, in_cb](unsigned long probeid, shared_datasource_builder builder) mutable {
        // Lock on completion
        kis_unique_lock<kis_mutex> lock(dst_lock, std::defer_lock, "dst probe_sources lambda");
        lock.lock();

        // fprintf(stderr, "debug - moving probe to completed vec\n");

        auto i = probing_map.find(probeid);

        if (i != probing_map.end()) {
            // Mark this object for completion when the callback triggers
            probing_complete_vec.push_back(i->second);

            auto probe_ref = i->second;

            // Cancelled by the shutdown: nothing opens and nothing is logged
            if (shutting_down) {
                lock.unlock();
                in_cb(false, "Kismet is shutting down", NULL);
                lock.lock();
            } else if (builder == nullptr) {
                // We couldn't find a type, return an error to our initial open CB
                auto ss = fmt::format("Unable to find driver for '{}'.  Make sure that any required plugins "
                        "are loaded, the interface is available, and any required Kismet helper packages are "
                        "installed.", kis_datasource::redact_source_definition(i->second->get_definition()));

                auto reason = i->second->get_decline_reason();
                if (reason.empty())
                    reason = i->second->get_hardware_reason();
                if (reason.length())
                    ss += fmt::format("  The closest matching driver said: {}", reason);
                _MSG(ss, MSGFLAG_ERROR);
                lock.unlock();
                in_cb(false, ss, NULL);
                lock.lock();
            } else {
                // We got a builder
                _MSG_INFO("Found type '{}' for '{}'", builder->get_source_type(),
                        kis_datasource::redact_source_definition(i->second->get_definition()));

                // Let go of the lock
                lock.unlock();

                // Initiate an open w/ a known builder, associate the prototype definition with it
                open_datasource(probe_ref->get_definition(), builder, in_cb);

                lock.lock();
            }

            // _MSG_DEBUG("removing probing event {} from probing map, count {}", probeid, probe_ref.use_count());

            // Remove us from the active vec
            probing_map.erase(i);

            // Schedule a cleanup
            schedule_cleanup();
        } else {
            // _MSG_DEBUG("probe returned unknown probeid {}", probeid);
            // fprintf(stderr, "debug - DST couldn't find response %u\n", probeid);
        }
    });

    return;
}

void datasource_tracker::open_datasource(const std::string& in_source,
        shared_datasource_builder in_proto,
        const std::function<void (bool, std::string, shared_datasource)>& in_cb) {

    // Make a data source from the builder
    shared_datasource ds = in_proto->build_datasource(in_proto);

    ds->open_interface(in_source, 0,
        [this, ds, in_cb] (unsigned int, bool success, std::string reason) mutable {
            // Always merge it so that it gets scheduled for re-opening; when we
            // know the type we know how to keep trying.  A source whose UUID is
            // already taken is stopped and not merged.
            if (!success)
                ds->assign_provisional_uuid();

            if (!merge_source(ds)) {
                in_cb(false, fmt::format("another datasource already uses UUID {}",
                            ds->get_source_uuid()), ds);
                return;
            }

            // Whenever we succeed (or fail) at opening a deferred open source,
            // call our callback w/ whatever we know
            if (success) {
                in_cb(true, "", ds);
            } else {
                // It's 'safe' to put them in the broken source vec because all we do is
                // clear that vector on a timer; if the source is in in_sourceerror state but
                // bound elsewhere in the system it won't be removed.
                kis_lock_guard<kis_mutex> lk(dst_lock, "dst open_datasource string open lambda broken");
                broken_source_vec.push_back(ds);
                in_cb(false, reason, ds);
                schedule_cleanup();
            }
        });
}

bool datasource_tracker::merge_source(shared_datasource in_source) {
    kis_lock_guard<kis_mutex> lk(dst_lock, "dst merge_source");

    const uuid u = in_source->get_source_uuid();

    // We should only ever have one copy of a datasource in the datasource vector,
    // unique by UUID.  If there's already a datasource in there that has the same uuid,
    // something has gone wrong, because re-opening an existing datasource doesn't create
    // a new datasource object!
    //
    // A remote ds will make sure an existing ds doesn't exist with the same UUID before
    // merging the incoming remote connection, and a local datasource should never hit
    // merge if it's not unique.  Check before giving it a source number or logging it,
    // so the existing source keeps its place.

    for (const auto& dsi : *datasource_vec) {
        auto ds = std::static_pointer_cast<kis_datasource>(dsi);

        if (ds->get_source_uuid() == u) {
            _MSG_ERROR("Conflict of new datasource {}/{} and existing datasource {} with "
                    "the same UUID.  Datasource UUIDs must be unique, check the Kismet documentation "
                    "for the datasources you are using, and ensure that any manually defined "
                    "UUIDs are unique.",
                    in_source->get_source_name(), u, ds->get_source_name());
            // Stopped, not just closed: its error retry would re-open it unlisted
            in_source->stop_source();
            return false;
        }
    }

    // We maintain a persistent map of source uuids to source numbers, which
    // persists even if a source is later removed entirely from the datasource
    // list.

    const auto& i = uuid_source_num_map.find(u);
    if (i != uuid_source_num_map.end()) {
        in_source->set_source_number(i->second);
    } else {
        in_source->set_source_number(++next_source_num);
        uuid_source_num_map[u] = in_source->get_source_number();

        auto evt = eventbus->get_eventbus_event(event_new_datasource());
        evt->get_event_content()->insert(event_new_datasource(), in_source);
        eventbus->publish(evt);
    }

    // Figure out channel hopping
    calculate_source_hopping(in_source);

    if (database_log_enabled) {
        std::shared_ptr<kis_database_logfile> dbf =
            Globalreg::fetch_global_as<kis_database_logfile>("DATABASELOG");

        if (dbf != NULL) {
            dbf->log_datasource(in_source);
        }
    }

    datasource_vec->push_back(in_source);

    return true;
}

std::string datasource_tracker::replace_source_uuid(shared_datasource in_source, const uuid& in_prev_uuid) {
    kis_unique_lock<kis_mutex> lk(dst_lock, "dst replace_source_uuid");

    const uuid u = in_source->get_source_uuid();
    bool listed = false;

    for (const auto& dsi : *datasource_vec) {
        auto ds = std::static_pointer_cast<kis_datasource>(dsi);

        if (ds == in_source) {
            listed = true;
            continue;
        }

        if (ds->get_source_uuid() == u) {
            const auto other = ds->get_source_name();
            lk.unlock();

            _MSG_ERROR("Conflict of datasource {} and existing datasource {}: its capture tool reported "
                    "UUID {}, which {} already uses.  Datasource UUIDs must be unique, check the Kismet "
                    "documentation for the datasources you are using, and ensure that any manually "
                    "defined UUIDs are unique.", in_source->get_source_name(), other, u, other);

            return fmt::format("another datasource ({}) already uses UUID {}", other, u);
        }
    }

    if (!listed)
        return "";

    // Same source number under the new UUID; nothing will report the provisional one again
    auto pi = uuid_source_num_map.find(in_prev_uuid);
    if (pi != uuid_source_num_map.end()) {
        const auto num = pi->second;
        uuid_source_num_map.erase(pi);
        uuid_source_num_map[u] = num;
    }

    const bool log_it = database_log_enabled;
    lk.unlock();

    if (log_it) {
        auto dbf = Globalreg::fetch_global_as<kis_database_logfile>("DATABASELOG");

        if (dbf != nullptr)
            dbf->log_datasource(in_source);
    }

    return "";
}

void datasource_tracker::list_interfaces(const std::function<void (std::vector<shared_interface>)>& in_cb) {
    kis_unique_lock<kis_mutex> lock(dst_lock, std::defer_lock, "dst list_interfaces");
    lock.lock();

    // Create a DSTProber to handle the probing
    std::shared_ptr<tracker_element_vector> filtered_proto_vec =
        std::make_shared<tracker_element_vector>();

    for (auto p : *proto_vec) {
        bool accept = true;

        auto pt = std::static_pointer_cast<kis_datasource_builder>(p);

        for (auto f : auto_masked_types) {
            if (pt->get_source_type() == f) {
                accept = false;
                break;
            }
        }

        if (accept)
            filtered_proto_vec->push_back(p);
    }

    // Create a DSTProber to handle the probing
    auto dst_list = std::make_shared<datasource_tracker_source_list>(filtered_proto_vec);
    unsigned int listid = ++next_list_id;

    // Record it
    listing_map[listid] = dst_list;

    // Release the mutex before initiating a sources list
    lock.unlock();

    // Initiate the probe
    dst_list->list_sources(dst_list, [this, listid, in_cb, dst_list](std::vector<shared_interface> interfaces) {
        kis_unique_lock<kis_mutex> lock(dst_lock, "dst list_sources cancel lambda");

        // Filter interfaces
        std::vector<shared_interface> f_interfaces;

        for (auto i : interfaces) {
            bool copy = true;

            for (const auto& mi : masked_ifnames) {
                if (i->get_interface() == mi) {
                    copy = false;
                    break;
                }

                if (i->get_cap_interface() == mi) {
                    copy = false;
                    break;
                }
            }

            if (copy) {
                f_interfaces.push_back(i);
            }
        }

        // Figure out what interfaces are in use by active sources and amend their
        // UUID records in the listing; by name, or by hardware key across types
        for (const auto& il : f_interfaces) {
            const auto il_hw_key = il->get_hw_key();

            for (const auto& s : *datasource_vec) {
                shared_datasource sds = std::static_pointer_cast<kis_datasource>(s);

                if (sds->get_source_remote() || !sds->get_source_running())
                    continue;

                // The listing holds what the capture tool reported, so compare the raw names
                const auto s_if = sds->get_source_interface_raw();
                const auto s_capif = sds->get_source_cap_interface_raw();

                if (il->get_interface() == s_if || il->get_interface() == s_capif ||
                        il->get_cap_interface() == s_if || il->get_cap_interface() == s_capif ||
                        (!il_hw_key.empty() && il_hw_key == sds->get_source_hw_key())) {
                    il->set_in_use_uuid(sds->get_source_uuid());
                    break;
                }
            }
        }

        lock.unlock();

        in_cb(f_interfaces);

        lock.lock();

        auto i = listing_map.find(listid);

        if (i != listing_map.end()) {
            listing_complete_vec.push_back(i->second);
            listing_map.erase(i);
            schedule_cleanup();
        }
    });
}

void datasource_tracker::report_hw_contention(const shared_datasource& in_source) {
    if (in_source == nullptr || in_source->get_source_remote())
        return;

    const auto key = in_source->get_source_hw_key();
    if (key.empty())
        return;

    std::string others;

    {
        kis_lock_guard<kis_mutex> lk(dst_lock, "dst report_hw_contention");

        for (const auto& s : *datasource_vec) {
            auto sds = std::static_pointer_cast<kis_datasource>(s);

            if (sds == in_source || sds->get_source_remote() || sds->get_source_last_hw_key() != key)
                continue;

            // A source closed on purpose has let go of the hardware
            if (!sds->get_source_running() && !sds->get_source_error())
                continue;

            if (!others.empty())
                others += "', '";
            others += sds->get_source_name();
        }
    }

    if (!others.empty())
        _MSG_INFO("Data source '{}' uses the same hardware as source(s) '{}'; only one of them can "
                "capture from it at a time.", in_source->get_source_name(), others);
}

void datasource_tracker::schedule_cleanup() {
    kis_lock_guard<kis_mutex> lg(dst_lock);

    if (completion_cleanup_id >= 0)
        return;

    completion_cleanup_id =
        timetracker->register_timer(1, NULL, 0, [this] (int) -> int {
            kis_unique_lock<kis_mutex> lock(dst_lock, std::defer_lock, "dst schedule_cleanup lambda");

            lock.lock();

            // Copy the vectors so we don't actually free the shared ptrs yet
            auto d_pcv = probing_complete_vec;
            auto d_lcv = listing_complete_vec;
            auto d_bsv = broken_source_vec;

            completion_cleanup_id = -1;

            // Clear the tracker level copies
            probing_complete_vec.clear();
            listing_complete_vec.clear();
            broken_source_vec.clear();
            lock.unlock();

            // Actually purge them outside of lockdown
            d_pcv.clear();
            d_lcv.clear();
            d_bsv.clear();

            return 0;
        });

}

namespace {
    // Lines anyone who reaches the remote capture port can cause, one limiter per kind so a
    // flood of one kind doesn't hide the others
    constexpr int64_t remote_log_interval_s = 10;
    constinit kis_log_limiter remote_local_uuid_log{remote_log_interval_s};
    constinit kis_log_limiter remote_type_mismatch_log{remote_log_interval_s};
    constinit kis_log_limiter remote_disabled_log{remote_log_interval_s};
    constinit kis_log_limiter remote_running_log{remote_log_interval_s};
    constinit kis_log_limiter remote_unknown_type_log{remote_log_interval_s};
    constinit kis_log_limiter remote_idle_log{remote_log_interval_s};
    constinit kis_log_limiter remote_command_log{remote_log_interval_s};
    constinit kis_log_limiter remote_bad_signature_log{remote_log_interval_s};
    constinit kis_log_limiter remote_oversized_log{remote_log_interval_s};
    constinit kis_log_limiter remote_setup_error_log{remote_log_interval_s};
    constinit kis_log_limiter remote_short_frame_log{remote_log_interval_s};
    constinit kis_log_limiter remote_protocol_log{remote_log_interval_s};
    constinit kis_log_limiter remote_failed_command_log{remote_log_interval_s};
    constinit kis_log_limiter remote_bad_message_log{remote_log_interval_s};
    constinit kis_log_limiter remote_bad_pong_log{remote_log_interval_s};
    constinit kis_log_limiter remote_write_log{remote_log_interval_s};
    constinit kis_log_limiter remote_bad_shutdown_log{remote_log_interval_s};
    constinit kis_log_limiter remote_shutdown_log{remote_log_interval_s};
    constinit kis_log_limiter remote_bad_announcement_log{remote_log_interval_s};
    constinit kis_log_limiter remote_invalid_type_log{remote_log_interval_s};
    constinit kis_log_limiter remote_invalid_definition_log{remote_log_interval_s};

    constexpr int64_t remote_message_log_interval_s = 1;
    constinit kis_log_limiter remote_message_log{remote_message_log_interval_s};

    // After NEWSOURCE: a remote can announce itself again and again, as the same source or a
    // new one, so these are limited across all connections too.  A burst keeps the lines of
    // a few remotes connecting together.
    constexpr int64_t remote_source_log_interval_s = 10;
    constexpr uint64_t remote_source_log_burst = 10;
    constinit kis_log_limiter remote_matched_log{remote_source_log_interval_s, remote_source_log_burst};
    constinit kis_log_limiter remote_connected_log{remote_source_log_interval_s, remote_source_log_burst};
    constinit kis_log_limiter remote_connect_failed_log{remote_source_log_interval_s, remote_source_log_burst};

    kis_log_limiter& remote_peer_error_log(kis_external_peer_error in_error) {
        switch (in_error) {
            case kis_external_peer_error::short_frame:
                return remote_short_frame_log;
            case kis_external_peer_error::unknown_protocol:
                return remote_protocol_log;
            case kis_external_peer_error::oversized_command:
                return remote_oversized_log;
            case kis_external_peer_error::failed_command:
                return remote_failed_command_log;
            case kis_external_peer_error::bad_message:
                return remote_bad_message_log;
            case kis_external_peer_error::bad_pong:
                return remote_bad_pong_log;
            case kis_external_peer_error::write_failed:
                return remote_write_log;
        }

        return remote_setup_error_log;
    }

    // A connection that hasn't sent NEWSOURCE by then is closed
    constexpr int64_t remote_announce_timeout_s = 5;
}

std::shared_ptr<kis_datasource> datasource_tracker::open_remote_datasource(dst_incoming_remote *incoming,
        const std::string& in_type, const std::string& in_definition, const uuid& in_uuid,
        bool connect_tcp) {

    shared_datasource merge_target_device;

    kis_unique_lock<kis_mutex> lock(dst_lock, "dst open_remote_datasource");

    // Look for an existing datasource with the same UUID, if the remote announced one
    for (auto p : *datasource_vec) {
        if (in_uuid.error)
            break;

        shared_datasource d = std::static_pointer_cast<kis_datasource>(p);

        if (d->get_source_uuid() == in_uuid) {
            merge_target_device = d;
            break;
        }
    }

    if (merge_target_device != NULL) {
        // A remote capture may only take over a source that was itself remote
        // The lines below name both sources, which is only worth building when they are logged
        if (!merge_target_device->get_source_remote()) {
            lock.unlock();
            if (const auto suppressed = remote_local_uuid_log.due())
                kis_log_limited_inject(incoming->remote_log_prefix(),
                        censor::format("for source '{}' has the UUID of local source '{}'; refusing it.  "
                            "Give the remote capture its own uuid= if it isn't a mistake.",
                            in_uuid.uuid_to_string(), merge_target_device->get_source_name()),
                        *suppressed, MSGFLAG_ERROR);
            incoming->kill();
            return nullptr;
        }

        if (merge_target_device->get_source_builder()->get_source_type() != in_type) {
            lock.unlock();
            if (const auto suppressed = remote_type_mismatch_log.due())
                kis_log_limited_inject(incoming->remote_log_prefix(),
                        censor::format("for source '{}' matches existing source '{}', but has a "
                            "different source type; refusing it.  Make sure that multiple remote "
                            "captures are not running for the same device, and that each remote "
                            "capture source has a unique UUID if manually assigned.  For some remote "
                            "source types such as the rtlsdr family, you may need to manually set the "
                            "uuid= source parameter.",
                            in_uuid.uuid_to_string(), merge_target_device->get_source_name()),
                        *suppressed, MSGFLAG_ERROR);
            incoming->kill();
            return nullptr;
        }

        if (merge_target_device->get_source_disabled()) {
            lock.unlock();
            if (const auto suppressed = remote_disabled_log.due())
                kis_log_limited_inject(incoming->remote_log_prefix(),
                        censor::format("for source '{}' matches existing source '{}', which has been "
                            "disabled; refusing it.  Re-open the source to accept the remote connection.",
                            in_uuid.uuid_to_string(), merge_target_device->get_source_name()),
                        *suppressed, MSGFLAG_ERROR);
            incoming->kill();
            return nullptr;
        }

        const bool was_running = merge_target_device->get_source_running();

        if (was_running) {
            lock.unlock();
            if (const auto suppressed = remote_running_log.due())
                kis_log_limited_inject(incoming->remote_log_prefix(),
                        censor::format("for source '{}' matches existing source '{}', which is still "
                            "running.  The running instance will be closed; make sure that multiple "
                            "remote captures are not running for the same source.  This may also "
                            "indicate multiple remote sources with the same serial number or UUID, "
                            "which may occur with rtlsdr and others.  You may need to set the uuid= "
                            "parameter in your remote source definition.",
                            in_uuid.uuid_to_string(), merge_target_device->get_source_name()),
                        *suppressed, MSGFLAG_ERROR);
            merge_target_device->close_source();
            lock.lock();
        }

        // Explicitly unlock our mutex before running a thread
        lock.unlock();

        // Logged once the lock is released; the running case logged above
        if (!was_running) {
            if (const auto suppressed = remote_matched_log.due())
                kis_log_limited_inject(incoming->remote_log_prefix(),
                        censor::format("announced source '{}', matching known source with UUID '{}'",
                            kis_datasource::redact_source_definition(in_definition), in_uuid.uuid_to_string()),
                        *suppressed, MSGFLAG_INFO);
        }

        merge_target_device->connect_remote(in_definition, incoming, in_uuid, connect_tcp,
                [this, merge_target_device, peer = incoming->remote_log_prefix()]
                (unsigned int, bool success, std::string msg) {
                    if (success) {
                        if (const auto suppressed = remote_connected_log.due())
                            kis_log_limited_inject(peer, censor::format("reconnected remote source {} ({})",
                                        merge_target_device->get_source_name(),
                                        merge_target_device->get_source_uuid()),
                                    *suppressed, MSGFLAG_INFO);

                        // A channel set before the drop comes back as it was; a hop pattern
                        // is split with the peers again, or restored if the source isn't split
                        if (merge_target_device->restores_channel_on_reconnect() ||
                                (!calculate_source_hopping(merge_target_device) &&
                                 merge_target_device->get_channel_request_kind() == datasource_channel_lock::kind::hop))
                            merge_target_device->reapply_channel_config();
                    } else if (msg == kis_datasource::open_replaced_reason) {
                        // A newer connection runs the source; this one's failure isn't logged
                        return;
                    } else if (const auto repeat = merge_target_device->remote_connect_error_due(msg)) {
                        if (const auto suppressed = remote_connect_failed_log.due_after_held(*repeat))
                            kis_log_limited_inject(peer, censor::format("could not reconnect remote source "
                                        "{} ({}) - {}", merge_target_device->get_source_name(),
                                        merge_target_device->get_source_uuid(), msg),
                                    *suppressed, MSGFLAG_ERROR);
                    }
                });

        return merge_target_device;
    }

    // Otherwise look for a prototype that can handle it
    for (auto p : *proto_vec) {
        shared_datasource_builder b = std::static_pointer_cast<kis_datasource_builder>(p);

        if (!b->get_remote_capable())
            continue;

        if (b->get_source_type() == in_type) {
            // Explicitly unlock the mutex before we fire the connection handler
            lock.unlock();

            // Make a data source from the builder
            shared_datasource ds = b->build_datasource(b);
            ds->connect_remote(in_definition, incoming, in_uuid, connect_tcp,
                [this, ds, peer = incoming->remote_log_prefix()](unsigned int, bool success, std::string msg) {
                    if (success) {
                        // Each is a new source in the list, so it is always logged
                        _MSG_INFO("New remote source {} ({}) connected", ds->get_source_name(),
                                ds->get_source_uuid());
                        merge_source(ds);
                    } else {
                        // Each failed connect is a new source object: its gate is the remote's,
                        // kept across connects.  One replaced by a newer connection isn't logged,
                        // but is still cleaned up.
                        const auto repeat = msg == kis_datasource::open_replaced_reason ? std::nullopt :
                            ds->remote_connect_error_due(msg);
                        if (repeat) {
                            if (const auto suppressed = remote_connect_failed_log.due_after_held(*repeat))
                                kis_log_limited_inject(peer, censor::format("could not connect new remote "
                                            "source {} ({}) - {}", ds->get_source_name(), ds->get_source_uuid(),
                                            msg), *suppressed, MSGFLAG_ERROR);
                        }
                        kis_lock_guard<kis_mutex> lk(dst_lock, "dst remote connect lambda broken");
                        broken_source_vec.push_back(ds);
                        schedule_cleanup();
                    }
                });

            return ds;
        }
    }

    lock.unlock();
    incoming->log_limited(remote_unknown_type_log, MSGFLAG_ERROR, "asked for a source type Kismet has no driver for: "
            "'{}' defined as '{}'; make sure that Kismet was compiled with all the "
            "data source drivers and that any necessary plugins have been loaded.",
            in_type, kis_datasource::redact_source_definition(in_definition));

    return nullptr;
}

// Basic DST worker for figuring out how many sources of the same type
// exist, and are hopping.  Members of a hop group which match the group's first source
// hop as one unit: they share an offset, so they sit on the same channel together.
class dst_chansplit_worker : public datasource_tracker_worker {
public:
    dst_chansplit_worker(datasource_tracker *in_dst,
            std::shared_ptr<datasource_tracker_defaults> in_defaults,
            shared_datasource in_ds, bool in_split, bool in_resplit = false) {
        dst = in_dst;
        defaults = in_defaults;
        split = in_split;
        resplit = in_resplit;
        target_sources.push_back(in_ds);
        initial_ds = in_ds;
        match_type = in_ds->get_source_builder()->get_source_type();
    }

    virtual void handle_datasource(shared_datasource in_src) {
        if (in_src->get_source_running())
            all_running.push_back(in_src);

        // Don't dupe ourselves
        if (in_src == initial_ds) {
            initial_seen = true;
            return;
        }

        // Without splitting each source hops on its own
        if (!split)
            return;

        // Don't look at ones we don't care about
        if (in_src->get_source_builder()->get_source_type() != match_type)
            return;

        // Don't look at ones that aren't open yet
        if (!in_src->get_source_running())
            return;

        // Sources that don't hop - channel_hop=false, or set to a fixed channel since - aren't
        // part of the split; calculate_source_hopping() only checks this for the new source
        if (!in_src->definition_wants_hop() || !in_src->get_source_hopping() ||
                !in_src->channel_control_available())
            return;

        bool match_list = true;

        auto initial_channels = initial_ds->get_source_channels_vec_copy();
        auto compare_channels = in_src->get_source_channels_vec_copy();

        if (initial_channels.size() != compare_channels.size())
            return;

        for (const auto& first_chan : initial_channels) {
            bool matched_cur_chan = false;

            for (const auto& comp_chan : compare_channels) {
                if (first_chan == comp_chan) {
                    matched_cur_chan = true;
                    break;
                }
            }

            if (!matched_cur_chan) {
                match_list = false;
                break;
            }
        }

        if (match_list)
            target_sources.push_back(in_src);
    }

    virtual void finalize() {
        // A newly merged source isn't in the source list yet
        if (!initial_seen && initial_ds->get_source_running())
            all_running.push_back(initial_ds);

        dst->update_hop_groups(all_running);

        // One unit per source, except group members hopping together share one
        std::vector<std::vector<shared_datasource>> units;
        std::map<std::string, size_t> group_units;

        for (const auto& ds : target_sources) {
            if (ds->get_source_hop_group_state() == "together") {
                auto g = group_units.find(ds->get_source_hop_group());

                if (g != group_units.end()) {
                    units[g->second].push_back(ds);
                    continue;
                }

                group_units[ds->get_source_hop_group()] = units.size();
            }

            units.push_back({ds});
        }

        if (units.size() > 1)
            _MSG_INFO("Splitting channels for interfaces using '{}' among {} interfaces",
                    match_type, units.size());

        for (size_t u = 0; u < units.size(); u++) {
            for (const auto& ds : units[u]) {
                // Checked again where it's applied: a lock to a fixed channel can land while
                // the sources are walked
                if (ds == initial_ds && resplit &&
                        !datasource_channel_lock::resplit_allowed(ds->get_channel_request_kind(),
                            ds->get_source_hopping()))
                    continue;

                // A source told a hop pattern before (a remote reconnecting) keeps its rate, order
                // and list, sent as a restore so a capture tool refusing it can drop it; only its
                // offset moves when it is actually split, within that list
                if (ds == initial_ds && ds->get_channel_request_kind() == datasource_channel_lock::kind::hop) {
                    std::optional<unsigned int> offt;

                    if (units.size() > 1) {
                        const auto req = ds->get_channel_request();
                        offt = static_cast<unsigned int>((req.hop_list.size() / units.size()) * u);
                    }

                    if (ds->restore_hop_request(offt))
                        continue;
                }

                auto ds_hopchans = ds->get_source_hop_vec();
                int ds_offt = (ds_hopchans->size() / units.size()) * u;

                // Peers already hopping keep the rate and order they run with, which may
                // have been set through the API; only their offset moves
                if (ds != initial_ds && ds->get_source_hopping())
                    ds->set_channel_hop(ds->get_source_hop_rate(), ds_hopchans,
                            ds->get_source_hop_shuffle(), ds_offt, 0, NULL);
                else
                    ds->set_channel_hop(dst->definition_hop_rate(ds), ds_hopchans,
                            defaults->get_random_channel_order(), ds_offt, 0, NULL);
            }
        }
    }

protected:
    std::string match_type;
    bool split;
    bool resplit;
    bool initial_seen = false;

    datasource_tracker *dst;

    shared_datasource initial_ds;
    std::vector<shared_datasource> target_sources;
    std::vector<shared_datasource> all_running;

    std::shared_ptr<datasource_tracker_defaults> defaults;

};

// Why a source can't be on the synced grid, or empty
static std::string hop_sync_problem(shared_datasource ds) {
    if (!ds->get_hop_sync())
        return "hopsync is off";

    if (ds->get_helper_not_syncing())
        return "helper doesn't sync";

    return "";
}

// Why a source can't hop together with the first source of its group, or empty
std::string datasource_tracker::hop_group_mismatch(shared_datasource leader,
        shared_datasource ds) {
    auto sync = hop_sync_problem(ds);
    if (!sync.empty())
        return sync;

    if (ds->get_source_builder()->get_source_type() !=
            leader->get_source_builder()->get_source_type())
        return fmt::format("source type {} is not {}",
                ds->get_source_builder()->get_source_type(),
                leader->get_source_builder()->get_source_type());

    if (ds->get_source_hardware() != leader->get_source_hardware())
        return fmt::format("hardware '{}' is not '{}'", ds->get_source_hardware(),
                leader->get_source_hardware());

    auto lchans = leader->get_source_channels_vec_copy();
    auto dchans = ds->get_source_channels_vec_copy();
    if (lchans != dchans)
        return "different channels";

    if (leader->get_source_hop_vec_copy() != ds->get_source_hop_vec_copy())
        return "different hop list";

    if (definition_hop_rate(ds) != definition_hop_rate(leader))
        return "different hop rate";

    return "";
}

// Work out every grouped source's state; the first running source of a group, in source
// order, is the one the others have to match
void datasource_tracker::update_hop_groups(const std::vector<shared_datasource>& running) {
    std::map<std::string, shared_datasource> leaders;
    std::map<std::string, unsigned int> together;

    for (const auto& ds : running) {
        auto g = ds->get_source_hop_group();
        if (g.empty())
            continue;

        auto l = leaders.find(g);
        if (l == leaders.end()) {
            auto sync = hop_sync_problem(ds);
            if (!sync.empty()) {
                auto state = fmt::format("alone: {}", sync);

                if (ds->get_source_hop_group_state() != state)
                    _MSG_ERROR("Source '{}' can't hop together with hop group '{}' ({}); it "
                            "hops on its own", ds->get_source_name(), g, sync);

                ds->set_source_hop_group_state(state);
                continue;
            }

            leaders[g] = ds;
            together[g] = 1;
            continue;
        }

        auto why = hop_group_mismatch(l->second, ds);
        if (!why.empty()) {
            auto state = fmt::format("alone: {}", why);

            if (ds->get_source_hop_group_state() != state)
                _MSG_ERROR("Source '{}' can't hop together with hop group '{}' ({}); it "
                        "hops on its own", ds->get_source_name(), g, why);

            ds->set_source_hop_group_state(state);
            continue;
        }

        together[g]++;
    }

    for (const auto& ds : running) {
        auto g = ds->get_source_hop_group();
        if (g.empty())
            continue;

        auto l = leaders.find(g);
        if (l == leaders.end())
            continue;

        if (ds != l->second && hop_group_mismatch(l->second, ds) != "")
            continue;

        ds->set_source_hop_group_state(together[g] > 1 ? "together" : "only member");
    }
}

// The other running sources hopping together with this one
std::vector<shared_datasource> datasource_tracker::hop_group_peers(shared_datasource in_ds) {
    std::vector<shared_datasource> peers;

    if (in_ds->get_source_hop_group().empty() ||
            in_ds->get_source_hop_group_state() != "together")
        return peers;

    kis_lock_guard<kis_mutex> lk(dst_lock, "dst hop_group_peers");

    for (const auto& i : *datasource_vec) {
        auto ds = std::static_pointer_cast<kis_datasource>(i);

        if (ds == in_ds || !ds->get_source_running())
            continue;

        if (ds->get_source_hop_group() == in_ds->get_source_hop_group() &&
                ds->get_source_hop_group_state() == "together")
            peers.push_back(ds);
    }

    return peers;
}

bool datasource_tracker::calculate_source_hopping(shared_datasource in_ds, bool in_resplit) {
    // Failed sources are merged so they can be re-opened, but there's nothing to configure
    // until then; their re-open calls this through reapply_channel_config
    if (!in_ds->get_source_running())
        return false;

    if (in_resplit && !datasource_channel_lock::resplit_allowed(in_ds->get_channel_request_kind(),
                in_ds->get_source_hopping()))
        return false;

    // Once hopping is decided, on or off, a re-open restores that instead of deciding again

    if (!in_ds->definition_wants_hop()) {
        // Source doesn't hop regardless of defaults
        in_ds->set_hop_calculated();
        return false;
    }

    // Nothing to hop between yet; a later open may report channels, and decides then
    auto hop_vec = in_ds->get_source_hop_vec();
    if (hop_vec == nullptr || hop_vec->size() == 0)
        return false;

    in_ds->set_hop_calculated();

    if (!config_defaults->get_hop())
        return false;

    // Turn on channel hopping if we do that; without splitting every source gets offset 0,
    // and the worker still works out the hop groups
    if (in_ds->channel_control_available() &&
            in_ds->get_source_builder()->get_hop_capable()) {
        dst_chansplit_worker worker(this, config_defaults, in_ds,
                config_defaults->get_split_same_sources(), in_resplit);
        iterate_datasources(&worker);

        // Once the helper has had time to ask for the clock, split again without it
        // if it never did
        if (!in_ds->get_source_hop_group().empty() && in_ds->get_hop_sync() &&
                !in_ds->get_helper_synced()) {
            std::weak_ptr<kis_datasource> weak_ds = in_ds;

            timetracker->register_timer(
                    std::chrono::seconds(kis_datasource::helper_sync_timeout_s + 1), 0,
                    [this, weak_ds](int) -> int {
                        auto ds = weak_ds.lock();

                        // calculate_source_hopping leaves alone a source set to a fixed channel since its split
                        if (ds != nullptr && ds->get_source_running() &&
                                ds->get_helper_not_syncing() &&
                                ds->get_source_hop_group_state() != "alone: helper doesn't sync")
                            calculate_source_hopping(ds, true);

                        return 0;
                    });
        }

        return true;
    }

    return false;
}

double datasource_tracker::current_or_definition_hop_rate(shared_datasource in_ds) {
    const auto rate = in_ds->get_source_hop_rate();

    if (std::isfinite(rate) && rate > 0)
        return rate;

    return definition_hop_rate(in_ds);
}

double datasource_tracker::definition_hop_rate(shared_datasource in_ds) {
    auto opt = in_ds->get_definition_opt("channel_hoprate");

    if (opt == "")
        opt = in_ds->default_hop_rate();

    if (opt == "")
        return config_defaults->get_hop_rate();

    double rate;

    try {
        rate = string_to_rate(opt, -1);
    } catch (const std::exception& e) {
        _MSG_ERROR("Source '{}' could not parse channel_hoprate= option: {}, using default "
                "channel rate.", in_ds->get_source_name(), e.what());
        return config_defaults->get_hop_rate();
    }

    // 0/sec or 0/dwell (infinite) would leave the source not hopping at all
    if (!std::isfinite(rate) || rate <= 0) {
        _MSG_ERROR("Source '{}' channel_hoprate={} is not a usable hop rate, using default "
                "channel rate.", in_ds->get_source_name(), opt);
        return config_defaults->get_hop_rate();
    }

    return rate;
}

double datasource_tracker::string_to_rate(std::string in_str, double in_default) {
    double v, dv;

    std::vector<std::string> toks = str_tokenize(in_str, "/");

    if (toks.size() != 2)
        throw std::runtime_error("Expected [value]/sec or [value]/min or [value]/dwell");

    v = string_to_n<double>(toks[0]);

    if (toks[1] == "sec") {
        return v;
    } else if (toks[1] == "dwell") {
        // Channel dwell is # of *seconds per hop* for very long hop intervals; so to get
        // hops per minute it's dwell seconds.  We convert to a double # of hops per minute,
        // then apply the formula below to turn that into the double value; simplified to:
        dv = 1.0f / v;

        return dv;
    } else if (toks[1] == "min") {
        // Channel hop is # of hops a second, timed in usec, so to get hops per
        // minute we get a minutes worth of usecs (60m), divide by the number
        // of hops per minute, then divide a second by that.
        // dv = (double) 1000000 / (double) ((double) (1000000 * 60) / (double) v);
        // simplified to:
        dv = v / 60.0f;

        return dv;
    } else {
        throw std::runtime_error("Expected [value]/sec or [value]/min");
    }
}



namespace {
    // A remote's definition is parsed for options and becomes the source name and
    // interface, so one that isn't plain printable text is refused, not munged
    constexpr size_t remote_definition_max_len = 8192;
    constexpr size_t remote_type_max_len = 64;

    bool remote_announcement_ok(const std::string& in_peer, const std::string& in_type,
            const std::string& in_definition) {
        if (in_type.empty() || in_type.length() > remote_type_max_len ||
                in_type.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                    "0123456789._-") != std::string::npos) {
            kis_log_limited(remote_invalid_type_log, MSGFLAG_ERROR, {}, "Remote capture connection "
                    "from {} announced an invalid source type; closing it.", in_peer);
            return false;
        }

        if (in_definition.empty() || in_definition.length() > remote_definition_max_len ||
                !is_printable_utf8(in_definition)) {
            kis_log_limited(remote_invalid_definition_log, MSGFLAG_ERROR, {}, "Remote capture connection "
                    "from {} for a '{}' source announced an invalid source definition; closing it.",
                    in_peer, in_type);
            return false;
        }

        return true;
    }
}

dst_incoming_remote::dst_incoming_remote(callback_t in_cb) :
    kis_datasource() {

    cb = in_cb;

    timerid =
        timetracker->register_timer(std::chrono::seconds(remote_announce_timeout_s), 0,
            [this] (int) -> int {
                log_limited(remote_idle_log, MSGFLAG_ERROR,
                        "did not announce a data source within {} seconds; closing it.",
                        remote_announce_timeout_s);
                close_external();
                return 0;
            });
}

dst_incoming_remote::~dst_incoming_remote() {
    // Kill the error timer
    timetracker->remove_timer(timerid);

    close_external();

    // Wait for the thread to finish
    if (handshake_thread.joinable())
        handshake_thread.join();
}

std::string dst_incoming_remote::remote_log_prefix() {
    return "Remote capture connection from " + peer_address();
}

void dst_incoming_remote::handle_msg_proxy(const std::string& msg, const int msgtype) {
    log_limited(remote_message_log, msgtype, "reports: {}", msg);
}

// The handlers below log once and kill() rather than trigger_error(), which would log again
// through handle_error
void dst_incoming_remote::handle_frame_error(kis_external_frame_error in_error, size_t in_data_sz) {
    if (in_error == kis_external_frame_error::bad_signature) {
        log_limited(remote_bad_signature_log, MSGFLAG_ERROR,
                "sent a frame with an invalid signature; it isn't a Kismet capture tool, or "
                "uses an unknown protocol.  Closing it.");
    } else {
        log_limited(remote_oversized_log, MSGFLAG_ERROR,
                "sent a {} byte frame, larger than Kismet accepts ({}); it may be a very old Kismet "
                "version.  Closing it.", in_data_sz, MAX_EXTERNAL_FRAME_LEN);
    }

    kill();
}

void dst_incoming_remote::handle_peer_error(kis_external_peer_error in_error, std::string_view,
        const std::string& in_reason) {
    log_limited(remote_peer_error_log(in_error), MSGFLAG_ERROR,
            "failed before announcing a data source: {}; closing it.", in_reason);

    kill();
}

void dst_incoming_remote::handle_remote_shutdown(bool in_parsed, const std::optional<std::string>& in_reason) {
    if (!in_parsed)
        log_limited(remote_bad_shutdown_log, MSGFLAG_ERROR,
                "sent a SHUTDOWN that can't be parsed before announcing a data source; closing it.");
    else if (!in_reason)
        log_limited(remote_shutdown_log, MSGFLAG_INFO,
                "closed before announcing a data source, giving no reason.");
    else if (const auto suppressed = remote_shutdown_log.due())
        kis_log_limited_inject(remote_log_prefix(), censor::format("closed before announcing a data source: {}",
                    clean_capture_text(*in_reason)), *suppressed, MSGFLAG_INFO);

    kill();
}

void dst_incoming_remote::handle_packet_shutdown_v3(uint32_t in_seqno, uint16_t code,
        const std::string_view& in_content) {
    std::optional<std::string> reason;
    const auto parsed = shutdown_reason_v3(in_content, reason);

    handle_remote_shutdown(parsed, reason);
}

void dst_incoming_remote::refuse_handshake(std::string_view v2_command) {
    // The v2 frame's command field is 32 bytes
    constexpr size_t command_log_max = 32;

    if (const auto suppressed = remote_command_log.due())
        kis_log_limited_inject(remote_log_prefix(),
                censor::format("sent {} before announcing a data source; closing it.",
                    munge_to_printable(v2_command.data(), std::min(v2_command.size(), command_log_max))),
                *suppressed, MSGFLAG_ERROR);

    kill();
}

void dst_incoming_remote::refuse_handshake(uint16_t v3_command) {
    log_limited(remote_command_log, MSGFLAG_ERROR,
            "sent command {} before announcing a data source; closing it.", v3_command);

    kill();
}

#ifdef HAVE_PROTOBUF_CPP
void dst_incoming_remote::handle_packet_shutdown(uint32_t in_seqno, const std::string_view& in_content) {
    std::optional<std::string> reason;
    const auto parsed = shutdown_reason_v2(in_content, reason);

    handle_remote_shutdown(parsed, reason);
}
#endif

#ifdef HAVE_PROTOBUF_CPP
bool dst_incoming_remote::dispatch_rx_packet(const std::string_view& command,
        uint32_t seqno, const std::string_view& content) {
    // Simple dispatch override, all we do is look for the new source
    if (command.compare("KDSNEWSOURCE") == 0) {
        handle_packet_newsource(seqno, content);
        return true;
    }

    if (!kis_external_v2_remote_handshake_cmd(command)) {
        refuse_handshake(command);
        return true;
    }

    if (kis_external_interface::dispatch_rx_packet(command, seqno, content))
        return true;

    return false;
}

void dst_incoming_remote::handle_packet_newsource(uint32_t in_seqno,
        const std::string_view in_content) {
    KismetDatasource::NewSource c;

    if (!c.ParseFromArray(in_content.data(), in_content.length())) {
        log_limited(remote_bad_announcement_log, MSGFLAG_ERROR,
                "sent a data source announcement that can't be processed; closing it.");
        kill();
        return;
    }

    if (cb != NULL && remote_announcement_ok(peer_address(), c.sourcetype(), c.definition())) {
        cb(this, c.sourcetype(), c.definition(), c.uuid());
    }

    kill();
}
#endif

bool dst_incoming_remote::dispatch_rx_packet_v3(std::shared_ptr<boost::asio::streambuf> buffer,
        uint16_t command, uint16_t code, uint32_t seqno, const std::string_view& content) {
    // override the new source command
    if (command == KIS_EXTERNAL_V3_KDS_NEWSOURCE) {
        handle_packet_newsource_v3(seqno, code, content);
        return true;
    }

    if (!kis_external_v3_remote_handshake_cmd(command)) {
        refuse_handshake(command);
        return true;
    }

    if (kis_external_interface::dispatch_rx_packet_v3(buffer, command, code, seqno, content)) {
        return true;
    }

    return false;
}

void dst_incoming_remote::handle_packet_newsource_v3(uint32_t in_seqno, uint16_t in_code,
        std::string_view in_packet) {

    mpack_tree_raii tree;
    mpack_node_t root;

    mpack_tree_init_data(&tree, in_packet.data(), in_packet.length());

    if (!mpack_tree_try_parse(&tree)) {
        log_limited(remote_bad_announcement_log, MSGFLAG_ERROR,
                "sent a data source announcement that can't be parsed; closing it.");
        kill();
        return;
    }

    root = mpack_tree_root(&tree);

    auto definition_n = mpack_node_map_uint(root, KIS_EXTERNAL_V3_KDS_NEWSOURCE_FIELD_DEFINITION);
    auto definition_s = mpack_node_str(definition_n);
    auto definition_sz = mpack_node_data_len(definition_n);


    auto type_n = mpack_node_map_uint(root, KIS_EXTERNAL_V3_KDS_NEWSOURCE_FIELD_SOURCETYPE);
    auto type_s = mpack_node_str(type_n);
    auto type_sz = mpack_node_data_len(type_n);

    // The UUID is optional; sources which only learn it when opening report it then
    auto uuid_n = mpack_node_map_uint_optional(root, KIS_EXTERNAL_V3_KDS_NEWSOURCE_FIELD_UUID);
    uuid u;

    if (!mpack_node_is_missing(uuid_n)) {
        auto uuid_s = mpack_node_str(uuid_n);
        auto uuid_sz = mpack_node_data_len(uuid_n);

        if (mpack_tree_error(&tree) == mpack_ok)
            u = uuid(std::string(uuid_s, uuid_sz));
    }

    if (mpack_tree_error(&tree)) {
        log_limited(remote_bad_announcement_log, MSGFLAG_ERROR,
                "sent a data source announcement that can't be processed; closing it.");
        kill();
        return;
    }

    auto definition = std::string(definition_s, definition_sz);
    auto srctype = std::string(type_s, type_sz);

    if (cb != NULL && remote_announcement_ok(peer_address(), srctype, definition)) {
        cb(this, srctype, definition, u);
    }

    kill();
}

void dst_incoming_remote::handle_error(const std::string& error) {
    log_limited(remote_setup_error_log, MSGFLAG_ERROR, "failed before announcing a data source: {}", error);

    kill();
}


void dst_incoming_remote::kill() {
    // Kill the error timer
    timetracker->remove_timer(timerid);

    // The tcp socket should be moved away from this connection by now; if not, kill it
    close_external();
}


datasource_tracker_remote_server::~datasource_tracker_remote_server() {
    stop();
}

void datasource_tracker_remote_server::stop() {
    stopped = true;

    if (acceptor.is_open()) {
        try {
            acceptor.cancel();
            acceptor.close();
        } catch (const std::exception& e) {
            ;
        }
    }
}

void datasource_tracker_remote_server::start_accept() {
    if (stopped)
        return;

    acceptor.async_accept(incoming_socket,
            [this](boost::system::error_code ec) {
                if (stopped)
                    return;

                handle_accept(ec, std::move(incoming_socket));

                start_accept();
            });

}

void datasource_tracker_remote_server::handle_accept(const boost::system::error_code& ec, tcp::socket socket) {
    if (!ec) {
        // Bind a new incoming remote which will pivot to the proper data source type
        auto remote =
            std::make_shared<dst_incoming_remote>([this] (dst_incoming_remote *initiator,
                        std::string in_type, std::string in_def, uuid in_uuid) {
                    datasourcetracker->open_remote_datasource(initiator, in_type, in_def, in_uuid, true);
                    });

        remote->attach_tcp_socket(socket);
    }
}

