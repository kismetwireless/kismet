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

#ifndef __PHY_80211_ITS_TRACKED_H__
#define __PHY_80211_ITS_TRACKED_H__

#include "config.h"

#include "its_geonet.h"
#include "its_uper.h"
#include "packet.h"
#include "phy_80211_its.h"
#include "trackedcomponent.h"
#include "trackedelement.h"

// The GeoNetworking decode of an OCB data frame's payload (LLC/SNAP ethertype 0x8947), filled
// at CHAINPOS_DATADISSECT; the classifier applies it to the transmitter once the OCB guard passes
class dot11_its_packinfo : public packet_component {
public:
    dot11_its_packinfo() {
        reset();
    }

    void reset() {
        gn = its_gn::result{};
        origin = its_gn::origin::invalid;
        pdu = dot11_its::pdu_summary{};
    }

    its_gn::result gn;
    its_gn::origin origin;
    // The ITS PDU after the BTP header, decoded only for the transmitter's own packets
    dot11_its::pdu_summary pdu;
};

// The newest DENM an ITS station sent itself (its.device.last_denm).  The event position is
// where the event is, not where the station is, and never becomes a device location.
class dot11_its_denm : public tracker_component {
public:
    dot11_its_denm() :
        tracker_component() {
        register_fields();
        reserve_fields(nullptr);
    }

    dot11_its_denm(int in_id) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(nullptr);
    }

    dot11_its_denm(int in_id, std::shared_ptr<tracker_element_map> e) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(e);
    }

    virtual uint32_t get_signature() const override {
        return adler32_checksum("dot11_its_denm");
    }

    virtual std::shared_ptr<tracker_element> clone_type() noexcept override {
        using this_t = typename std::remove_pointer<decltype(this)>::type;
        auto r = std::make_shared<this_t>();
        r->set_id(this->get_id());
        return r;
    }

    __Proxy(last_time, uint64_t, uint64_t, uint64_t, last_time);
    __Proxy(action_station_id, uint32_t, uint32_t, uint32_t, action_station_id);
    __Proxy(action_sequence, uint16_t, uint16_t, uint16_t, action_sequence);
    __Proxy(detection_time, uint64_t, uint64_t, uint64_t, detection_time);
    __Proxy(reference_time, uint64_t, uint64_t, uint64_t, reference_time);
    __Proxy(termination, uint8_t, uint8_t, uint8_t, termination);
    __Proxy(event_position_valid, uint8_t, uint8_t, uint8_t, event_position_valid);
    __Proxy(event_lat, double, double, double, event_lat);
    __Proxy(event_lon, double, double, double, event_lon);
    __Proxy(station_type, uint8_t, uint8_t, uint8_t, station_type);
    __Proxy(cause_valid, uint8_t, uint8_t, uint8_t, cause_valid);
    __Proxy(cause, uint8_t, uint8_t, uint8_t, cause);
    __Proxy(subcause, uint8_t, uint8_t, uint8_t, subcause);
    __Proxy(validity_duration, uint32_t, uint32_t, uint32_t, validity_duration);

    // Packet time of the DENM shown; not exported
    uint64_t last_usec = 0;

protected:
    virtual void register_fields() override {
        tracker_component::register_fields();

        register_field("its.denm.last_time", "time the DENM was received (unix ts)", &last_time);
        register_field("its.denm.action_station_id", "station that detected the event (actionId)",
                &action_station_id);
        register_field("its.denm.action_sequence", "sequence number of the event (actionId)",
                &action_sequence);
        register_field("its.denm.detection_time",
                "time the event was detected, ms since 2004-01-01 00:00:00 UTC (TimestampIts)",
                &detection_time);
        register_field("its.denm.reference_time",
                "time the DENM was generated, ms since 2004-01-01 00:00:00 UTC (TimestampIts)",
                &reference_time);
        register_field("its.denm.termination", "0 an event, 1 its cancellation, 2 its negation",
                &termination);
        register_field("its.denm.event_position_valid", "event position available", &event_position_valid);
        register_field("its.denm.event_lat", "event position latitude (not the station's)", &event_lat);
        register_field("its.denm.event_lon", "event position longitude (not the station's)", &event_lon);
        register_field("its.denm.station_type", "ITS-S station type of the originating station",
                &station_type);
        register_field("its.denm.cause_valid", "situation container decoded (cause and sub cause)",
                &cause_valid);
        register_field("its.denm.cause", "event cause code (v2: CauseCodeChoice alternative)", &cause);
        register_field("its.denm.subcause", "event sub cause code", &subcause);
        register_field("its.denm.validity_duration",
                "seconds the event is valid from its detection time (600 when the DENM leaves it out)",
                &validity_duration);
    }

    std::shared_ptr<tracker_element_uint64> last_time;
    std::shared_ptr<tracker_element_uint32> action_station_id;
    std::shared_ptr<tracker_element_uint16> action_sequence;
    std::shared_ptr<tracker_element_uint64> detection_time;
    std::shared_ptr<tracker_element_uint64> reference_time;
    std::shared_ptr<tracker_element_uint8> termination;
    std::shared_ptr<tracker_element_uint8> event_position_valid;
    std::shared_ptr<tracker_element_double> event_lat;
    std::shared_ptr<tracker_element_double> event_lon;
    std::shared_ptr<tracker_element_uint8> station_type;
    std::shared_ptr<tracker_element_uint8> cause_valid;
    std::shared_ptr<tracker_element_uint8> cause;
    std::shared_ptr<tracker_element_uint8> subcause;
    std::shared_ptr<tracker_element_uint32> validity_duration;
};

// A DENM hazard warning by actionId (its.hazard), as /phy/phy80211/its/hazards and the
// DOT11_ITS_HAZARD event serve it: a copy of the warning table's entry, never a live record.
// Times from TimestampIts are ms since 2004 as sent; the others are packet times.
class dot11_its_hazard : public tracker_component {
public:
    dot11_its_hazard() :
        tracker_component() {
        register_fields();
        reserve_fields(nullptr);
    }

    dot11_its_hazard(int in_id) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(nullptr);
    }

    dot11_its_hazard(int in_id, std::shared_ptr<tracker_element_map> e) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(e);
    }

    dot11_its_hazard(const dot11_its_hazard *p) :
        tracker_component{p} {
        __ImportField(action_station_id, p);
        __ImportField(action_sequence, p);
        __ImportField(state, p);
        __ImportField(cause_valid, p);
        __ImportField(cause, p);
        __ImportField(subcause, p);
        __ImportField(event_position_valid, p);
        __ImportField(event_lat, p);
        __ImportField(event_lon, p);
        __ImportField(detection_time, p);
        __ImportField(reference_time, p);
        __ImportField(validity_duration, p);
        __ImportField(first_time, p);
        __ImportField(last_time, p);
        __ImportField(end_time, p);
        __ImportField(station_key, p);
        __ImportField(station_mac, p);
        __ImportField(station_type, p);
        __ImportField(station_position_valid, p);
        __ImportField(station_lat, p);
        __ImportField(station_lon, p);
        __ImportField(terminated_by, p);
        __ImportField(revision, p);

        reserve_fields(nullptr);
    }

    virtual uint32_t get_signature() const override {
        return adler32_checksum("dot11_its_hazard");
    }

    virtual std::shared_ptr<tracker_element> clone_type() noexcept override {
        using this_t = typename std::remove_pointer<decltype(this)>::type;
        auto r = std::make_shared<this_t>();
        r->set_id(this->get_id());
        return r;
    }

    __Proxy(action_station_id, uint32_t, uint32_t, uint32_t, action_station_id);
    __Proxy(action_sequence, uint16_t, uint16_t, uint16_t, action_sequence);
    __Proxy(state, std::string, std::string, std::string, state);
    __Proxy(cause_valid, uint8_t, uint8_t, uint8_t, cause_valid);
    __Proxy(cause, uint8_t, uint8_t, uint8_t, cause);
    __Proxy(subcause, uint8_t, uint8_t, uint8_t, subcause);
    __Proxy(event_position_valid, uint8_t, uint8_t, uint8_t, event_position_valid);
    __Proxy(event_lat, double, double, double, event_lat);
    __Proxy(event_lon, double, double, double, event_lon);
    __Proxy(detection_time, uint64_t, uint64_t, uint64_t, detection_time);
    __Proxy(reference_time, uint64_t, uint64_t, uint64_t, reference_time);
    __Proxy(validity_duration, uint32_t, uint32_t, uint32_t, validity_duration);
    __Proxy(first_time, uint64_t, uint64_t, uint64_t, first_time);
    __Proxy(last_time, uint64_t, uint64_t, uint64_t, last_time);
    __Proxy(end_time, uint64_t, uint64_t, uint64_t, end_time);
    __Proxy(station_key, device_key, device_key, device_key, station_key);
    __Proxy(station_mac, mac_addr, mac_addr, mac_addr, station_mac);
    __Proxy(station_type, uint8_t, uint8_t, uint8_t, station_type);
    __Proxy(station_position_valid, uint8_t, uint8_t, uint8_t, station_position_valid);
    __Proxy(station_lat, double, double, double, station_lat);
    __Proxy(station_lon, double, double, double, station_lon);
    __Proxy(terminated_by, mac_addr, mac_addr, mac_addr, terminated_by);
    __Proxy(revision, uint32_t, uint32_t, uint32_t, revision);

protected:
    virtual void register_fields() override {
        tracker_component::register_fields();

        register_field("its.hazard.action_station_id", "station that detected the event (actionId)",
                &action_station_id);
        register_field("its.hazard.action_sequence", "sequence number of the event (actionId)", &action_sequence);
        register_field("its.hazard.state", "active, cancelled, negated, expired, revoked (its station was "
                "dropped as spoofed) or evicted (the warning table was full)", &state);
        register_field("its.hazard.cause_valid", "situation container decoded (cause and sub cause)", &cause_valid);
        register_field("its.hazard.cause", "event cause code (v2: CauseCodeChoice alternative)", &cause);
        register_field("its.hazard.subcause", "event sub cause code", &subcause);
        register_field("its.hazard.event_position_valid", "event position available", &event_position_valid);
        register_field("its.hazard.event_lat", "event position latitude", &event_lat);
        register_field("its.hazard.event_lon", "event position longitude", &event_lon);
        register_field("its.hazard.detection_time",
                "time the event was detected, ms since 2004-01-01 00:00:00 UTC (TimestampIts)", &detection_time);
        register_field("its.hazard.reference_time",
                "time the newest DENM applied was generated (the terminating one once ended), ms since "
                "2004-01-01 00:00:00 UTC (TimestampIts)", &reference_time);
        register_field("its.hazard.validity_duration", "seconds the event is valid from its detection time",
                &validity_duration);
        register_field("its.hazard.first_time", "time the warning was first heard (unix ts)", &first_time);
        register_field("its.hazard.last_time", "time the warning was last heard (unix ts)", &last_time);
        register_field("its.hazard.end_time", "time the warning ends, or ended (unix ts, capture clock)",
                &end_time);
        register_field("its.hazard.station_key", "device key of the station that sent the newest DENM",
                &station_key);
        register_field("its.hazard.station_mac", "address of the station that sent the newest DENM",
                &station_mac);
        register_field("its.hazard.station_type", "ITS-S station type of that station", &station_type);
        register_field("its.hazard.station_position_valid", "that station's own position available",
                &station_position_valid);
        register_field("its.hazard.station_lat", "that station's own latitude when it sent the DENM",
                &station_lat);
        register_field("its.hazard.station_lon", "that station's own longitude when it sent the DENM",
                &station_lon);
        register_field("its.hazard.terminated_by",
                "address of the station that cancelled or negated it (00:00:00:00:00:00 if not)", &terminated_by);
        register_field("its.hazard.revision", "number of changes (cause, sub cause, validity, position) so far",
                &revision);
    }

    std::shared_ptr<tracker_element_uint32> action_station_id;
    std::shared_ptr<tracker_element_uint16> action_sequence;
    std::shared_ptr<tracker_element_string> state;
    std::shared_ptr<tracker_element_uint8> cause_valid;
    std::shared_ptr<tracker_element_uint8> cause;
    std::shared_ptr<tracker_element_uint8> subcause;
    std::shared_ptr<tracker_element_uint8> event_position_valid;
    std::shared_ptr<tracker_element_double> event_lat;
    std::shared_ptr<tracker_element_double> event_lon;
    std::shared_ptr<tracker_element_uint64> detection_time;
    std::shared_ptr<tracker_element_uint64> reference_time;
    std::shared_ptr<tracker_element_uint32> validity_duration;
    std::shared_ptr<tracker_element_uint64> first_time;
    std::shared_ptr<tracker_element_uint64> last_time;
    std::shared_ptr<tracker_element_uint64> end_time;
    std::shared_ptr<tracker_element_device_key> station_key;
    std::shared_ptr<tracker_element_mac_addr> station_mac;
    std::shared_ptr<tracker_element_uint8> station_type;
    std::shared_ptr<tracker_element_uint8> station_position_valid;
    std::shared_ptr<tracker_element_double> station_lat;
    std::shared_ptr<tracker_element_double> station_lon;
    std::shared_ptr<tracker_element_mac_addr> terminated_by;
    std::shared_ptr<tracker_element_uint32> revision;
};

// An ITS-G5 station (its.device), attached to the dot11 device of an OCB transmitter whose own
// GeoNetworking packet (SO PV naming it, not forwarded) parsed.  Nothing in it comes from the
// air as text.
class dot11_its_station : public tracker_component {
public:
    dot11_its_station() :
        tracker_component() {
        register_fields();
        reserve_fields(nullptr);
    }

    dot11_its_station(int in_id) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(nullptr);
    }

    dot11_its_station(int in_id, std::shared_ptr<tracker_element_map> e) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(e);
        type_source = dot11_its::station_type_source_from_name(get_station_type_source());
    }

    dot11_its_station(const dot11_its_station *p) :
        tracker_component{p} {
        __ImportField(last_time, p);
        __ImportField(station_type, p);
        __ImportField(station_type_name, p);
        __ImportField(station_type_source, p);
        __ImportField(gn_mid, p);
        __ImportField(gn_manual, p);
        __ImportField(gn_packets, p);
        __ImportField(secured_packets, p);
        __ImportField(undecoded_secured, p);
        __ImportField(forwarded_packets, p);
        __ImportField(parse_errors, p);
        __ImportField(misplaced_cams, p);
        __ImportField(cam_packets, p);
        __ImportField(denm_packets, p);
        __ImportField(mapem_packets, p);
        __ImportField(spatem_packets, p);
        __ImportField(ivim_packets, p);
        __ImportField(cpm_packets, p);
        __ImportField(vam_packets, p);
        __ImportField(other_packets, p);
        __ImportId(station_id_id, p);
        __ImportId(last_denm_id, p);

        reserve_fields(nullptr);
    }

    virtual uint32_t get_signature() const override {
        return adler32_checksum("dot11_its_station");
    }

    virtual std::shared_ptr<tracker_element> clone_type() noexcept override {
        using this_t = typename std::remove_pointer<decltype(this)>::type;
        auto r = std::make_shared<this_t>();
        r->set_id(this->get_id());
        return r;
    }

    __Proxy(last_time, uint64_t, uint64_t, uint64_t, last_time);
    __Proxy(station_type, uint8_t, uint8_t, uint8_t, station_type);
    __Proxy(station_type_name, std::string, std::string, std::string, station_type_name);
    __Proxy(station_type_source, std::string, std::string, std::string, station_type_source);
    __Proxy(gn_mid, mac_addr, mac_addr, mac_addr, gn_mid);
    __Proxy(gn_manual, uint8_t, uint8_t, uint8_t, gn_manual);

    __ProxyIncDec(gn_packets, uint64_t, uint64_t, gn_packets);
    __ProxyIncDec(secured_packets, uint64_t, uint64_t, secured_packets);
    __ProxyIncDec(undecoded_secured, uint64_t, uint64_t, undecoded_secured);
    __ProxyIncDec(forwarded_packets, uint64_t, uint64_t, forwarded_packets);
    __ProxyIncDec(parse_errors, uint64_t, uint64_t, parse_errors);
    __ProxyIncDec(misplaced_cams, uint64_t, uint64_t, misplaced_cams);

    __Proxy(cam_packets, uint64_t, uint64_t, uint64_t, cam_packets);
    __Proxy(denm_packets, uint64_t, uint64_t, uint64_t, denm_packets);

    // Both absent until a CAM, or a DENM, of the station's own decodes
    __ProxyDynamicTrackable(station_id, tracker_element_uint32, station_id, station_id_id);
    __ProxyDynamicTrackable(last_denm, dot11_its_denm, last_denm, last_denm_id);

    void inc_message(dot11_its::its_message m) {
        switch (m) {
            case dot11_its::its_message::cam:
                (*cam_packets) += 1;
                break;
            case dot11_its::its_message::denm:
                (*denm_packets) += 1;
                break;
            case dot11_its::its_message::mapem:
                (*mapem_packets) += 1;
                break;
            case dot11_its::its_message::spatem:
                (*spatem_packets) += 1;
                break;
            case dot11_its::its_message::ivim:
                (*ivim_packets) += 1;
                break;
            case dot11_its::its_message::cpm:
                (*cpm_packets) += 1;
                break;
            case dot11_its::its_message::vam:
                (*vam_packets) += 1;
                break;
            case dot11_its::its_message::other:
                (*other_packets) += 1;
                break;
        }
    }

    // Packet time of the newest values; not exported, and 0 after a restore so the next
    // packet sets them
    uint64_t last_usec = 0;

    // DOT11ITSUNSIGNED for this station; not exported, so it starts over after a restore.  Under
    // the device lock
    dot11_its::once_alert unsigned_alert;

    // station_type_source as stored, for the precedence check without a string compare
    dot11_its::station_type_source type_source = dot11_its::station_type_source::none;

protected:
    virtual void register_fields() override {
        tracker_component::register_fields();

        register_field("its.device.last_time", "time of the newest GeoNetworking packet (unix ts)",
                &last_time);
        station_id_id = register_dynamic_field("its.device.station_id",
                "ITS-S station id (ItsPduHeader of the station's CAMs)", &station_id);
        register_field("its.device.station_type",
                "ITS-S station type (CAM basic container, else a DENM the station originated, else GN address; "
                "an unknown type never replaces a known one, unless a newer CAM is misplaced)", &station_type);
        register_field("its.device.station_type_name", "ITS-S station type name", &station_type_name);
        register_field("its.device.station_type_source", "where the station type came from (cam, denm, gn)",
                &station_type_source);
        register_field("its.device.gn_mid", "GN address MID", &gn_mid);
        register_field("its.device.gn_manual", "GN address manually configured", &gn_manual);
        register_field("its.device.gn_packets", "GeoNetworking packets sent", &gn_packets);
        register_field("its.device.secured_packets", "GeoNetworking packets in an IEEE 1609.2 envelope",
                &secured_packets);
        register_field("its.device.undecoded_secured", "secured packets not decoded (encrypted, other forms)",
                &undecoded_secured);
        register_field("its.device.forwarded_packets", "GeoNetworking packets of other stations relayed",
                &forwarded_packets);
        register_field("its.device.parse_errors",
                "packets whose GeoNetworking headers or ITS message did not decode", &parse_errors);
        register_field("its.device.misplaced_cams",
                "CAMs ignored for a position over 1 km from their packet's own sender position", &misplaced_cams);
        register_field("its.device.cam_packets", "CAM packets (BTP port 2001)", &cam_packets);
        register_field("its.device.denm_packets", "DENM packets (BTP port 2002)", &denm_packets);
        register_field("its.device.mapem_packets", "MAPEM packets (BTP port 2003)", &mapem_packets);
        register_field("its.device.spatem_packets", "SPATEM packets (BTP port 2004)", &spatem_packets);
        register_field("its.device.ivim_packets", "IVIM packets (BTP port 2006)", &ivim_packets);
        register_field("its.device.cpm_packets", "CPM packets (BTP port 2009)", &cpm_packets);
        register_field("its.device.vam_packets", "VAM packets (BTP port 2018)", &vam_packets);
        register_field("its.device.other_packets", "packets to other or no BTP ports", &other_packets);
        last_denm_id = register_dynamic_field("its.device.last_denm", "newest DENM the station sent",
                &last_denm);
    }

    std::shared_ptr<tracker_element_uint64> last_time;
    std::shared_ptr<tracker_element_uint8> station_type;
    std::shared_ptr<tracker_element_string> station_type_name;
    std::shared_ptr<tracker_element_string> station_type_source;
    std::shared_ptr<tracker_element_mac_addr> gn_mid;
    std::shared_ptr<tracker_element_uint8> gn_manual;
    std::shared_ptr<tracker_element_uint64> gn_packets;
    std::shared_ptr<tracker_element_uint64> secured_packets;
    std::shared_ptr<tracker_element_uint64> undecoded_secured;
    std::shared_ptr<tracker_element_uint64> forwarded_packets;
    std::shared_ptr<tracker_element_uint64> parse_errors;
    std::shared_ptr<tracker_element_uint64> misplaced_cams;
    std::shared_ptr<tracker_element_uint64> cam_packets;
    std::shared_ptr<tracker_element_uint64> denm_packets;
    std::shared_ptr<tracker_element_uint64> mapem_packets;
    std::shared_ptr<tracker_element_uint64> spatem_packets;
    std::shared_ptr<tracker_element_uint64> ivim_packets;
    std::shared_ptr<tracker_element_uint64> cpm_packets;
    std::shared_ptr<tracker_element_uint64> vam_packets;
    std::shared_ptr<tracker_element_uint64> other_packets;
    std::shared_ptr<tracker_element_uint32> station_id;
    uint16_t station_id_id = 0;
    std::shared_ptr<dot11_its_denm> last_denm;
    uint16_t last_denm_id = 0;
};

#endif
