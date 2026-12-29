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

// ITS-G5 (802.11p) stations: the GeoNetworking decode of OCB data frames, the its.device record
// of a station whose own packets decode, its reported location, and the OCB spoof alert

#include "config.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "alertracker.h"
#include "censor.h"
#include "configfile.h"
#include "devicetracker.h"
#include "its_geonet.h"
#include "kis_net_beast_httpd.h"
#include "messagebus.h"
#include "phy_80211.h"
#include "phy_80211_its.h"
#include "phy_80211_its_tracked.h"

static_assert(dot11_its::dot11_type_its == DOT11_DEVICE_TYPE_ITS);

void kis_80211_phy::register_its() {
    its_device_entry_id =
        Globalreg::globalreg->entrytracker->register_field("its.device",
                tracker_element_factory<dot11_its_station>(),
                "ITS-G5 station (802.11p GeoNetworking)");
    its_builder = std::make_shared<dot11_its_station>(its_device_entry_id);

    for (size_t k = 0; k < devtype_its.size(); k++)
        devtype_its[k] = devicetracker->get_cached_display_type(
                std::string(dot11_its::device_kind_name(static_cast<dot11_its::device_kind>(k))), "Wi-Fi");

    alert_ocb_spoof_ref =
        alertracker->activate_configured_alert("DOT11OCBSPOOF",
                "SPOOF", kis_alert_severity::medium,
                "An 802.11 OCB (802.11p / ITS-G5) frame came from the address of a device already "
                "seen as an access point, client, WDS or ad-hoc peer, or bridged device.  Vehicle "
                "and roadside stations don't take part in a network, so the frame may be spoofed to "
                "plant a position or station record on that device; Kismet ignores it.",
                phyid);

    alert_its_unsigned_ref =
        alertracker->activate_configured_alert("DOT11ITSUNSIGNED",
                "OTHER", kis_alert_severity::low,
                "An ITS-G5 station sent a CAM or DENM without an IEEE 1609.2 signature.  Deployed "
                "stations sign their messages, so receivers ignore an unsigned one; it may come from a "
                "test or misconfigured station, or be spoofed.  Kismet only looks for the signed "
                "envelope and doesn't check signatures.  Raised once per station, and only when "
                "dot11.its.alert_unsigned is set.",
                phyid);

    auto reg = [this](const std::string& name, auto builder, const std::string& desc) {
        return entrytracker->register_field("dot11.its." + name, std::move(builder), desc);
    };

    its_status_fields.status = reg("status", tracker_element_factory<tracker_element_map>(),
            "ITS-G5 decoding status");
    its_status_fields.decode = reg("decode", tracker_element_factory<tracker_element_uint8>(),
            "GeoNetworking in OCB data frames is decoded (dot11.its.decode)");
    its_status_fields.ignored_infra = reg("ignored_infra", tracker_element_factory<tracker_element_uint64>(),
            "OCB frames ignored because their transmitter is an access point, client, WDS or ad-hoc "
            "peer, or bridged device, since the server started");
    its_status_fields.revoked = reg("revoked", tracker_element_factory<tracker_element_uint64>(),
            "ITS stations dropped because their address later showed up as an access point, client, "
            "WDS or ad-hoc peer, or bridged device, since the server started");

    auto reg_count = [&reg](const std::string& name, const std::string& desc) {
        return reg(name, tracker_element_factory<tracker_element_uint64>(), desc);
    };

    its_status_fields.hazards_max = reg_count("hazards_max",
            "most hazard warnings tracked at once (dot11.its.hazards_max; 0 when not tracked)");
    its_status_fields.hazards_active = reg_count("hazards_active", "hazard warnings active now");
    its_status_fields.hazards_refused = reg_count("hazards_refused",
            "new hazard warnings refused because their station already had the most allowed");
    its_status_fields.hazards_evicted = reg_count("hazards_evicted",
            "active hazard warnings dropped (least recently heard first) because the table was full");
    its_status_fields.hazards_stale = reg_count("hazards_stale",
            "DENMs not tracked because their validity had already ended when they were heard");
    its_status_fields.hazards_future = reg_count("hazards_future",
            "DENMs not tracked because their detection or reference time was ahead of the packet time");
    its_status_fields.hazards_older = reg_count("hazards_older",
            "DENMs ignored because the warning already had a newer one");
    its_status_fields.hazards_unmatched = reg_count("hazards_unmatched",
            "cancellations and negations of warnings not active here");
    its_status_fields.hazard_events_dropped = reg_count("hazard_events_dropped",
            "new and changed DOT11_ITS_HAZARD events dropped because 1024 were already waiting");

    its_decode = Globalreg::globalreg->kismet_config->fetch_opt_bool("dot11.its.decode", true);
    its_reported_location =
        Globalreg::globalreg->kismet_config->fetch_opt_bool("dot11.its.reported_location", true);
    its_alert_unsigned =
        Globalreg::globalreg->kismet_config->fetch_opt_bool("dot11.its.alert_unsigned", false);

    if (its_decode && !dissect_data) {
        _MSG_INFO("dot11.hide_data is set, so ITS-G5 (802.11p) GeoNetworking isn't decoded; OCB stations "
                "are still shown as Wi-Fi OCB devices");
        its_decode = false;
    }

    if (its_alert_unsigned && !its_decode)
        _MSG_ERROR("dot11.its.alert_unsigned is set, but ITS-G5 packets aren't decoded "
                "(dot11.its.decode is off or dot11.hide_data is set), so the DOT11ITSUNSIGNED alert "
                "can't be raised");

    if (its_decode) {
        pack_comp_its = packetchain->register_packet_component("DOT11ITS");
        packetchain->register_handler(&packet_dot11_its_dissector, this, CHAINPOS_DATADISSECT, -100);
    }

    // A bit test per device and packet, as the access point view does
    if (its_decode && Globalreg::globalreg->kismet_config->fetch_opt_bool("dot11.views.its", true)) {
        auto its_filter = [this](std::shared_ptr<kis_tracked_device_base> dev) -> bool {
            auto dot11 = dev->get_sub_as<dot11_tracked_device>(dot11_device_entry_id);

            return dot11 != nullptr && dot11->bitcheck_type_set(DOT11_DEVICE_TYPE_ITS);
        };

        its_view =
            std::make_shared<device_tracker_view>("phydot11_its",
                    "IEEE802.11 ITS-G5 stations", its_filter, its_filter);
        devicetracker->add_view(its_view);
    }

    its_hazard_entry_id =
        Globalreg::globalreg->entrytracker->register_field("its.hazard",
                tracker_element_factory<dot11_its_hazard>(),
                "ITS DENM hazard warning");
    its_hazard_builder = std::make_shared<dot11_its_hazard>(its_hazard_entry_id);

    if (its_decode)
        register_its_hazards();

    auto httpd = Globalreg::fetch_mandatory_global_as<kis_net_beast_httpd>();

    httpd->register_route("/phy/phy80211/its/status", {"GET", "POST"}, httpd->RO_ROLE, {},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection>) {
                    return its_status();
                }));

    httpd->register_route("/phy/phy80211/its/hazards", {"GET", "POST"}, httpd->RO_ROLE, {},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection>) {
                    return its_hazards_endpoint();
                }));
}

namespace {

uint64_t steady_usec() {
    const auto d = std::chrono::steady_clock::now().time_since_epoch();
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(d).count());
}

uint64_t wall_usec() {
    const auto d = std::chrono::system_clock::now().time_since_epoch();
    return static_cast<uint64_t>(std::max<int64_t>(0,
                std::chrono::duration_cast<std::chrono::microseconds>(d).count()));
}
}

void kis_80211_phy::register_its_hazards() {
    size_t n = Globalreg::globalreg->kismet_config->fetch_opt_uint("dot11.its.hazards_max",
            its_hazard::default_max_entries);

    if (n > its_hazard::limit_max_entries) {
        _MSG_ERROR("dot11.its.hazards_max must be between 0 and {}; using {}",
                its_hazard::limit_max_entries, its_hazard::default_max_entries);
        n = its_hazard::default_max_entries;
    }

    if (n == 0) {
        _MSG_INFO("ITS hazard warnings (DENMs) aren't tracked: dot11.its.hazards_max is 0");
        return;
    }

    its_hazards = std::make_unique<its_hazard::table<device_key>>(n);
    its_hazard_timer = timetracker->register_timer(SERVER_TIMESLICES_SEC, nullptr, 1, this);
}

void kis_80211_phy::advance_its_clock(uint64_t pkt_usec) {
    if (its_hazards == nullptr || pkt_usec == 0)
        return;

    // Most ITS packets are CAMs, far more often than the clock needs; the steady clock covers the
    // gap, so the clock is at most a step behind the newest packet
    const auto due = [this](uint64_t t) {
        const auto seen = its_clock_seen.load(std::memory_order_relaxed);
        return t > seen && t - seen >= its_clock_step_usec;
    };

    if (!due(pkt_usec))
        return;

    // A source whose clock is ahead gets here with every packet; the table goes no further than
    // wall time, so most of them stop here
    if (!due(std::min(pkt_usec, wall_usec())))
        return;

    kis_lock_guard<kis_mutex> lk(its_hazard_mutex, "its_hazard advance");
    // Steady before wall: a stall in between can't look like wall time stepping back
    const auto steady = steady_usec();
    its_hazards->advance(pkt_usec, steady, wall_usec());
    its_clock_seen.store(its_hazards->clock_now(steady), std::memory_order_relaxed);
}

uint64_t kis_80211_phy::sync_its_clock() {
    const auto steady = steady_usec();
    const auto now = its_hazards->sync(steady, wall_usec());
    its_clock_seen.store(now, std::memory_order_relaxed);
    return now;
}

void kis_80211_phy::apply_its_hazard(const std::shared_ptr<kis_tracked_device_base>& dev,
        const its_gn::result& gn, const dot11_its::pdu_summary& pdu, uint64_t pkt_usec, uint8_t station_type) {
    if (its_hazards == nullptr)
        return;

    its_hazard::station<device_key> from;
    from.key = dev->get_key();
    const auto addr = dev->get_macaddr();
    for (size_t i = 0; i < from.addr.size(); i++)
        from.addr[i] = static_cast<uint8_t>(addr[static_cast<int>(i)]);
    from.type = station_type;
    from.position_valid = dot11_its::position_ok(gn.so_pv.lat, gn.so_pv.lon);
    if (from.position_valid) {
        from.lat = gn.so_pv.lat;
        from.lon = gn.so_pv.lon;
    }

    const auto d = dot11_its::hazard_denm(pdu);

    kis_lock_guard<kis_mutex> lk(its_hazard_mutex, "its_hazard apply");
    const auto steady = steady_usec();
    its_hazards->apply(d, from, pkt_usec, steady, wall_usec());
    its_clock_seen.store(its_hazards->clock_now(steady), std::memory_order_relaxed);
}

void kis_80211_phy::its_hazard_tick() {
    if (its_hazards == nullptr)
        return;

    // Only this timer uses its_hazard_events, and a timer never runs twice at once
    {
        kis_lock_guard<kis_mutex> lk(its_hazard_mutex, "its_hazard tick");
        its_hazards->expire(sync_its_clock());
        its_hazards->take_events(its_hazard_events);
    }

    // Events leave in the order the table decided them
    for (const auto& e : its_hazard_events) {
        auto evt = eventbus->get_eventbus_event(its_hazard_event);
        evt->get_event_content()->insert(its_hazard_event, make_its_hazard(e.h));
        evt->get_event_content()->insert("its.hazard.event",
                std::make_shared<tracker_element_string>(std::string(its_hazard::change_name(e.what))));
        eventbus->publish(evt);
    }

    // A burst of ended warnings can be as large as the table; don't keep its memory
    if (its_hazard_events.capacity() > 2 * its_hazard::max_pending_events)
        std::vector<its_hazard::event<device_key>>().swap(its_hazard_events);
}

std::shared_ptr<dot11_its_hazard> kis_80211_phy::make_its_hazard(const its_hazard::hazard<device_key>& h) {
    constexpr auto deg = dot11_its::pv_degree_scale;
    constexpr auto mac_len = static_cast<unsigned int>(dot11_its::mac_len);

    auto r = std::make_shared<dot11_its_hazard>(its_hazard_builder.get());

    r->set_action_station_id(h.originator);
    r->set_action_sequence(h.sequence);
    r->set_state(std::string(its_hazard::state_name(h.st)));
    r->set_cause_valid(h.cause_valid);
    r->set_cause(h.cause);
    r->set_subcause(h.subcause);
    r->set_event_position_valid(h.event_position_valid);
    r->set_event_lat(h.event_position_valid ? h.event_lat * deg : 0);
    r->set_event_lon(h.event_position_valid ? h.event_lon * deg : 0);
    r->set_detection_time(h.detection_time);
    r->set_reference_time(h.reference_time);
    r->set_validity_duration(h.validity_s);
    r->set_first_time(h.first_usec / its_hazard::usec_per_s);
    r->set_last_time(h.last_usec / its_hazard::usec_per_s);
    r->set_end_time(h.end_usec / its_hazard::usec_per_s);
    r->set_station_key(h.link.key);
    r->set_station_mac(mac_addr(h.link.addr.data(), mac_len));
    r->set_station_type(h.link.type);
    r->set_station_position_valid(h.link.position_valid);
    r->set_station_lat(h.link.position_valid ? h.link.lat * deg : 0);
    r->set_station_lon(h.link.position_valid ? h.link.lon * deg : 0);
    r->set_terminated_by(mac_addr(h.terminated_by.data(), mac_len));
    r->set_revision(h.revision);

    return r;
}

std::shared_ptr<tracker_element> kis_80211_phy::its_hazards_endpoint() {
    auto ret = std::make_shared<tracker_element_vector>();

    if (its_hazards == nullptr)
        return ret;

    // Copied in chunks, so a large table doesn't hold up the packet threads
    std::vector<its_hazard::hazard<device_key>> active;
    active.reserve(its_hazard_chunk);
    std::optional<its_hazard::action_key> cursor;
    bool more = true;

    while (more) {
        active.clear();

        {
            // Expired since the last tick: never served; its event leaves with the next tick
            kis_lock_guard<kis_mutex> lk(its_hazard_mutex, "its_hazard endpoint");
            its_hazards->expire(sync_its_clock());
            more = its_hazards->active_chunk(cursor, its_hazard_chunk, active);
        }

        for (const auto& h : active)
            ret->push_back(make_its_hazard(h));
    }

    return ret;
}

std::shared_ptr<tracker_element> kis_80211_phy::its_status() {
    const auto& ids = its_status_fields;

    auto ret = std::make_shared<tracker_element_map>(ids.status);

    ret->insert(std::make_shared<tracker_element_uint8>(ids.decode, its_decode));
    ret->insert(std::make_shared<tracker_element_uint64>(ids.ignored_infra,
                its_ignored_infra.load(std::memory_order_relaxed)));
    ret->insert(std::make_shared<tracker_element_uint64>(ids.revoked,
                its_revoked.load(std::memory_order_relaxed)));

    its_hazard::counters c;
    uint64_t max = 0, active = 0;

    if (its_hazards != nullptr) {
        kis_lock_guard<kis_mutex> lk(its_hazard_mutex, "its_hazard status");
        c = its_hazards->stats();
        max = its_hazards->max_entries();
        active = its_hazards->active_count();
    }

    const std::pair<int, uint64_t> hz[] = {
        {ids.hazards_max, max}, {ids.hazards_active, active}, {ids.hazards_refused, c.refused},
        {ids.hazards_evicted, c.evicted}, {ids.hazards_stale, c.stale}, {ids.hazards_future, c.future},
        {ids.hazards_older, c.older}, {ids.hazards_unmatched, c.unmatched},
        {ids.hazard_events_dropped, c.events_dropped},
    };

    for (const auto& [id, v] : hz)
        ret->insert(std::make_shared<tracker_element_uint64>(id, v));

    return ret;
}

int kis_80211_phy::packet_dot11_its_dissector(CHAINCALL_PARMS) {
    auto *d11phy = (kis_80211_phy *) auxdata;

    // A duplicate borrows the original's decode
    if (in_pack->error || in_pack->filtered || in_pack->duplicate)
        return 0;

    auto dot11info = in_pack->fetch<dot11_packinfo>(d11phy->pack_comp_80211);

    if (dot11info == nullptr || !dot11info->ocb || dot11info->type != packet_data || dot11info->corrupt)
        return 0;

    // Only unencrypted frames get a payload, and never with dot11.hide_data
    auto payload = in_pack->fetch<kis_datachunk>(d11phy->pack_comp_datapayload);

    if (payload == nullptr)
        return 0;

    const auto r = its_gn::parse_llc(std::span<const uint8_t>(
                reinterpret_cast<const uint8_t *>(payload->data()), payload->length()));

    if (r.st == its_gn::status::not_gn)
        return 0;

    std::array<uint8_t, 6> transmitter;
    for (size_t i = 0; i < transmitter.size(); i++)
        transmitter[i] = static_cast<uint8_t>(dot11info->source_mac[static_cast<int>(i)]);

    auto its = d11phy->packetchain->new_packet_component<dot11_its_packinfo>();
    its->gn = r;
    its->origin = its_gn::attribute(r, transmitter);

    // The ITS message is only ever applied to the station that sent it
    if (its->origin == its_gn::origin::transmitter && r.btp_valid && r.pdu_offset <= payload->length() &&
            r.pdu_len <= payload->length() - r.pdu_offset) {
        const auto pdu = std::span<const uint8_t>(
                reinterpret_cast<const uint8_t *>(payload->data()) + r.pdu_offset, r.pdu_len);
        its->pdu = dot11_its::summarize(its_uper::decode(pdu, r.btp_dst_port), r.so_pv.lat, r.so_pv.lon);
    }

    in_pack->insert(d11phy->pack_comp_its, its);

    return 1;
}

void kis_80211_phy::handle_its_source(const std::shared_ptr<kis_tracked_device_base>& dev,
        const std::shared_ptr<dot11_tracked_device>& dot11,
        const std::shared_ptr<kis_packet>& in_pack, dot11_packinfo *dot11info) {
    auto its = in_pack->fetch<dot11_its_packinfo>(pack_comp_its);

    if (its == nullptr)
        return;

    const auto& gn = its->gn;
    auto station = dev->get_sub_as<dot11_its_station>(its_device_entry_id);

    // Another station's packet relayed, or one that didn't decode: counted on a known station
    // only.  Its SO PV describes the originator, which never becomes a device.
    if (its->origin != its_gn::origin::transmitter) {
        if (station == nullptr)
            return;

        if (gn.st == its_gn::status::secured_undecoded) {
            station->inc_undecoded_secured();
        } else if (gn.st != its_gn::status::ok || its->origin == its_gn::origin::invalid) {
            station->inc_parse_errors();
        } else {
            station->inc_gn_packets();
            station->inc_forwarded_packets();
            if (gn.sec != its_gn::security::none)
                station->inc_secured_packets();
        }

        return;
    }

    if (station == nullptr) {
        station = std::make_shared<dot11_its_station>(its_builder.get());
        dev->insert(station);
    }

    station->inc_gn_packets();
    if (gn.sec != its_gn::security::none)
        station->inc_secured_packets();
    station->inc_message(dot11_its::message_from_port(gn.btp_valid ? gn.btp_dst_port : 0));

    // A CAM or DENM that didn't decode, or whose messageId isn't its port's
    const auto& pdu = its->pdu;
    if (pdu.error)
        station->inc_parse_errors();
    if (pdu.cam_misplaced)
        station->inc_misplaced_cams();

    if (its_alert_unsigned && dot11_its::unsigned_message(gn.sec, pdu))
        check_its_unsigned(station, pdu, dot11info);

    const uint64_t pkt_usec = dot11_its::merge_usec(in_pack->ts.tv_sec, in_pack->ts.tv_usec,
            Globalreg::globalreg->last_tv_sec);

    const bool newest = dot11_its::newer_or_same(pkt_usec, station->last_usec);

    if (newest) {
        station->last_usec = pkt_usec;
        station->set_last_time(static_cast<uint64_t>(in_pack->ts.tv_sec));

        const auto claim = dot11_its::station_type_of(pdu, gn.so_pv.station_type);
        const auto stored = dot11_its::stored_type_for(pdu, {station->type_source, station->get_station_type()});

        // A claim always has a source, so a new or restored station without one takes the first
        if (dot11_its::station_type_replaces(claim, stored) &&
                (claim.type != stored.type || claim.source != stored.source)) {
            station->type_source = claim.source;
            station->set_station_type(claim.type);
            station->set_station_type_name(std::string(dot11_its::station_type_name(claim.type)));
            station->set_station_type_source(std::string(dot11_its::station_type_source_name(claim.source)));
        }

        station->set_gn_mid(mac_addr(gn.so_pv.mid.data(), static_cast<unsigned int>(gn.so_pv.mid.size())));
        station->set_gn_manual(gn.so_pv.manual);

        // CAMs are single-hop and name their sender; a DENM's header can be the originator's
        // when another station repeats it, so only CAMs set the station id
        if (auto sid = pdu.cam ? station->get_station_id() : nullptr; sid != nullptr)
            sid->set(pdu.station_id);
    }

    if (pdu.denm) {
        update_its_denm(station, pdu, pkt_usec, in_pack->ts.tv_sec);
        // A DENM cut short loses its situation container; don't let it change the warning
        if (pdu.error)
            advance_its_clock(pkt_usec);
        else
            apply_its_hazard(dev, gn, pdu, pkt_usec, station->get_station_type());
    } else {
        advance_its_clock(pkt_usec);
    }

    if (!dot11->bitcheck_type_set(DOT11_DEVICE_TYPE_ITS)) {
        dot11->bitset_type_set(DOT11_DEVICE_TYPE_ITS);
        // Picked up by the ITS view on this packet's view update
        dev->view_membership_changed.store(true, std::memory_order_release);
    }

    // By the stored station type (a pointer compare; the string changes only with the type).  Only
    // on a peer, so an AP, client or bridged type set by other frames stays.
    dev->set_display_type_ifonly(
            devtype_its[static_cast<size_t>(dot11_its::device_kind_of(station->get_station_type()))],
            KIS_DEVICE_BASICTYPE_PEER);

    // A packet older than one already applied doesn't move the station back
    if (!its_reported_location || !newest)
        return;

    // The station's own claim, as for ADS-B or AIS, at the time it was heard
    const auto pos = dot11_its::position_from_pv(gn.so_pv.lat, gn.so_pv.lon, gn.so_pv.speed,
            gn.so_pv.heading);

    if (!pos.has_value())
        return;

    // The SO PV has no altitude; a CAM's basic container does
    const auto alt = pdu.cam_basic ? dot11_its::altitude_from_cam(pdu.cam_altitude) : std::nullopt;

    in_pack->reported_gps.set_reported(pos->lat, pos->lon, alt.value_or(0), pos->speed_kmh, pos->heading,
            alt.has_value() ? 3 : 2, in_pack->ts);
    devicetracker->update_reported_location(dev, "ITS", in_pack);
}

void kis_80211_phy::update_its_denm(const std::shared_ptr<dot11_its_station>& station,
        const dot11_its::pdu_summary& d, uint64_t pkt_usec, time_t pkt_sec) {
    // Newest wins, as for the station's own values, but by the DENMs' own packet times
    const auto prev = station->get_tracker_last_denm();
    if (!dot11_its::newer_or_same(pkt_usec, prev != nullptr ? prev->last_usec : 0))
        return;

    auto denm = station->get_last_denm();
    if (denm == nullptr)
        return;

    denm->last_usec = pkt_usec;
    denm->set_last_time(static_cast<uint64_t>(pkt_sec));
    denm->set_action_station_id(d.action_station_id);
    denm->set_action_sequence(d.action_sequence);
    denm->set_detection_time(d.detection_time);
    denm->set_reference_time(d.reference_time);
    denm->set_termination(d.denm_termination);
    denm->set_station_type(d.denm_station_type);
    denm->set_validity_duration(d.denm_validity);

    const bool ep_ok = dot11_its::position_ok(d.event_lat, d.event_lon);
    denm->set_event_position_valid(ep_ok);
    denm->set_event_lat(ep_ok ? d.event_lat * dot11_its::pv_degree_scale : 0);
    denm->set_event_lon(ep_ok ? d.event_lon * dot11_its::pv_degree_scale : 0);

    // summarize() leaves cause and subcause 0 without a situation container
    denm->set_cause_valid(d.denm_cause_valid);
    denm->set_cause(d.denm_cause);
    denm->set_subcause(d.denm_subcause);
}

void kis_80211_phy::refuse_ocb_source(const std::shared_ptr<kis_tracked_device_base>& dev,
        const std::shared_ptr<dot11_tracked_device>& dot11, dot11_packinfo *dot11info) {
    its_ignored_infra.fetch_add(1, std::memory_order_relaxed);

    const auto roles = dot11_its::ocb_claimed_roles(dot11->get_type_set(), dev->get_basic_type_set());

    if (roles == 0)
        return;

    dot11_pending_alert::entry e;
    e.what = dot11_pending_alert::kind::ocb_spoof;
    e.bssid = dot11info->bssid_mac;
    e.client = dot11info->source_mac;
    e.flags = roles;

    queue_pending_alert(dot11info, e);
}

void kis_80211_phy::revoke_its_station(const std::shared_ptr<kis_tracked_device_base>& dev,
        const std::shared_ptr<dot11_tracked_device>& dot11, dot11_packinfo *dot11info) {
    if (dev == nullptr || dot11 == nullptr || !dot11->bitcheck_type_set(DOT11_DEVICE_TYPE_ITS))
        return;

    const auto roles = dot11_its::ocb_claimed_roles(dot11->get_type_set(), dev->get_basic_type_set());

    if (roles == 0)
        return;

    dot11->bitclear_type_set(DOT11_DEVICE_TYPE_ITS);

    // The role code before this sets the role's display type on most paths, but not where it
    // only replaces a non-peer type (a hosted MBSSID BSS)
    const auto shown = dev->get_display_type();
    if (std::find(devtype_its.begin(), devtype_its.end(), shown) != devtype_its.end()) {
        if (roles & dot11_its::claim_ap)
            dev->set_display_type(devtype_ap);
        else if (roles & dot11_its::claim_client)
            dev->set_display_type(devtype_client);
        else if (roles & dot11_its::claim_bridged)
            dev->set_display_type(devtype_bridged);
        else if (dot11->bitcheck_type_set(DOT11_DEVICE_TYPE_ADHOC))
            dev->set_display_type(devtype_adhoc);
        else
            dev->set_display_type(devtype_wds);
    }

    auto si = dev->find(its_device_entry_id);
    if (si != dev->end())
        dev->erase(si);

    dev->clear_reported_location();
    dev->clear_reported_location_cloud();

    // Its warnings end too; the events leave with the next tick
    if (its_hazards != nullptr) {
        kis_lock_guard<kis_mutex> lk(its_hazard_mutex, "its_hazard revoke");
        its_hazards->end_station(dev->get_key(), steady_usec());
    }

    its_revoked.fetch_add(1, std::memory_order_relaxed);

    // Out of the ITS view now, not on the device's next packet
    dev->view_membership_changed.store(true, std::memory_order_release);
    devicetracker->update_packet_views(dev);

    if (dot11info == nullptr)
        return;

    dot11_pending_alert::entry e;
    e.what = dot11_pending_alert::kind::ocb_spoof;
    e.bssid = dot11info->bssid_mac;
    e.client = dev->get_macaddr();
    e.flags = roles | dot11_its::claim_revoked;

    queue_pending_alert(dot11info, e);
}

void kis_80211_phy::check_its_unsigned(const std::shared_ptr<dot11_its_station>& station,
        const dot11_its::pdu_summary& pdu, dot11_packinfo *dot11info) {
    const auto now = steady_usec();

    if (!station->unsigned_alert.due(now))
        return;

    dot11_pending_alert::entry e;
    e.what = dot11_pending_alert::kind::its_unsigned;
    e.bssid = dot11info->bssid_mac;
    e.client = dot11info->source_mac;
    e.reason = pdu.denm_header ? 1 : 0;

    if (alertracker->potential_alert(alert_its_unsigned_ref) && queue_pending_alert(dot11info, e))
        station->unsigned_alert.mark();
    else
        station->unsigned_alert.refused(now);
}

void kis_80211_phy::raise_its_unsigned(const std::shared_ptr<kis_packet>& in_pack,
        const dot11_packinfo *dot11info, const dot11_pending_alert::entry& a) {
    auto al = censor::format("ITS-G5 station {} sent a {} without an IEEE 1609.2 signature.  Deployed "
            "stations sign their messages; this may be a test or misconfigured station, or a spoofed "
            "message.", a.client, a.reason != 0 ? "DENM (hazard warning)" : "CAM (position beacon)");

    if (alertracker->raise_alert(alert_its_unsigned_ref, in_pack,
                dot11info->bssid_mac, dot11info->source_mac,
                dot11info->dest_mac, dot11info->other_mac,
                dot11info->channel, al) == 1)
        return;

    // Another station took the last alert the rate limit allowed since potential_alert; a later
    // message tries again, unless the station's record was dropped in between
    if (dot11info->source_dev == nullptr)
        return;

    kis_device_lock lk(dot11info->source_dev, false);

    auto station = dot11info->source_dev->get_sub_as<dot11_its_station>(its_device_entry_id);
    if (station != nullptr)
        station->unsigned_alert.refused(steady_usec());
}

void kis_80211_phy::raise_ocb_spoof(const std::shared_ptr<kis_packet>& in_pack,
        const dot11_packinfo *dot11info, const dot11_pending_alert::entry& a) {
    if (!alertracker->potential_alert(alert_ocb_spoof_ref))
        return;

    std::string roles;
    auto add = [&roles](const char *r) {
        if (!roles.empty())
            roles += ", ";
        roles += r;
    };

    if (a.flags & dot11_its::claim_ap)
        add("access point");
    if (a.flags & dot11_its::claim_client)
        add("client");
    if (a.flags & dot11_its::claim_peer)
        add("WDS or ad-hoc peer");
    if (a.flags & dot11_its::claim_bridged)
        add("bridged device");

    auto al = (a.flags & dot11_its::claim_revoked) ?
        censor::format("IEEE80211 device {} sent OCB (802.11p / ITS-G5) frames as an ITS station, and is "
            "now seen as {}.  Kismet has dropped its ITS station record and reported position; the "
            "frames may have been spoofed to plant them on the device.", a.client, roles) :
        censor::format("IEEE80211 device {} sent an OCB (802.11p / ITS-G5) frame, but was already "
            "seen as {}.  Kismet ignores the frame; it may be spoofed to plant a position or ITS station "
            "record on the device.", a.client, roles);

    alertracker->raise_alert(alert_ocb_spoof_ref, in_pack,
            dot11info->bssid_mac, dot11info->source_mac,
            dot11info->dest_mac, dot11info->other_mac,
            dot11info->channel, al);
}
