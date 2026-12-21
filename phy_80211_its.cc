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
#include <span>
#include <string>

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

    its_decode = Globalreg::globalreg->kismet_config->fetch_opt_bool("dot11.its.decode", true);
    its_reported_location =
        Globalreg::globalreg->kismet_config->fetch_opt_bool("dot11.its.reported_location", true);

    if (its_decode && !dissect_data) {
        _MSG_INFO("dot11.hide_data is set, so ITS-G5 (802.11p) GeoNetworking isn't decoded; OCB stations "
                "are still shown as Wi-Fi OCB devices");
        its_decode = false;
    }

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

    auto httpd = Globalreg::fetch_mandatory_global_as<kis_net_beast_httpd>();

    httpd->register_route("/phy/phy80211/its/status", {"GET", "POST"}, httpd->RO_ROLE, {},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection>) {
                    return its_status();
                }));
}

std::shared_ptr<tracker_element> kis_80211_phy::its_status() {
    const auto& ids = its_status_fields;

    auto ret = std::make_shared<tracker_element_map>(ids.status);

    ret->insert(std::make_shared<tracker_element_uint8>(ids.decode, its_decode));
    ret->insert(std::make_shared<tracker_element_uint64>(ids.ignored_infra,
                its_ignored_infra.load(std::memory_order_relaxed)));
    ret->insert(std::make_shared<tracker_element_uint64>(ids.revoked,
                its_revoked.load(std::memory_order_relaxed)));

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
        its->pdu = dot11_its::summarize(its_uper::decode(pdu, r.btp_dst_port));
    }

    in_pack->insert(d11phy->pack_comp_its, its);

    return 1;
}

void kis_80211_phy::handle_its_source(const std::shared_ptr<kis_tracked_device_base>& dev,
        const std::shared_ptr<dot11_tracked_device>& dot11,
        const std::shared_ptr<kis_packet>& in_pack) {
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

    const uint64_t pkt_usec = dot11_its::merge_usec(in_pack->ts.tv_sec, in_pack->ts.tv_usec,
            Globalreg::globalreg->last_tv_sec);

    const bool newest = dot11_its::newer_or_same(pkt_usec, station->last_usec);

    if (newest) {
        station->last_usec = pkt_usec;
        station->set_last_time(static_cast<uint64_t>(in_pack->ts.tv_sec));

        const auto claim = dot11_its::station_type_of(pdu, gn.so_pv.station_type);
        const dot11_its::station_type_claim stored{station->type_source, station->get_station_type()};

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

    if (pdu.denm)
        update_its_denm(station, pdu, pkt_usec, in_pack->ts.tv_sec);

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
