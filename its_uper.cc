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

#include "its_uper.h"

#include <utility>

namespace its_uper {

namespace {

// Reads fields in order; after the first failure every read is skipped and the failure kept,
// and a field is written only when it was read whole
class field_reader {
public:
    explicit field_reader(bit_reader& br) :
        br_{br} { }

    bool ok() const {
        return st_ == status::ok;
    }

    status st() const {
        return st_;
    }

    template<int64_t lb, int64_t ub, typename T>
    void get(T& out) {
        static_assert(lb <= ub && std::in_range<T>(lb) && std::in_range<T>(ub));

        if (st_ != status::ok)
            return;

        int64_t v = 0;
        st_ = br_.read_constrained(lb, ub, v);
        if (st_ == status::ok)
            out = static_cast<T>(v);
    }

    void bit(bool& out) {
        if (st_ == status::ok)
            st_ = br_.read_bit(out);
    }

    void skip(unsigned int n) {
        uint32_t unused = 0;
        if (st_ == status::ok)
            st_ = br_.read(n, unused);
    }

private:
    bit_reader& br_;
    status st_ = status::ok;
};

// Latitude, longitude, confidence ellipse (two SemiAxisLength and an orientation of 0..3601 in
// both versions) and Altitude (value, and a 16-value ENUMERATED without extension)
void read_reference_position(field_reader& f, reference_position& p) {
    f.get<latitude_min, latitude_max>(p.lat);
    f.get<longitude_min, longitude_max>(p.lon);
    f.get<0, semi_axis_max>(p.semi_major);
    f.get<0, semi_axis_max>(p.semi_minor);
    f.get<0, heading_value_max>(p.semi_major_orientation);
    f.get<altitude_min, altitude_max>(p.altitude);
    f.get<0, altitude_confidence_max>(p.altitude_confidence);
}

// CoopAwareness / CamPayload: generationDeltaTime, then CamParameters
status read_cam(field_reader& f, result& r) {
    auto& c = r.cam;

    f.get<0, generation_delta_time_max>(c.generation_delta_time);
    if (!f.ok())
        return f.st();
    c.generation_valid = true;

    // CamParameters: extension bit (its additions come after every root container, so they
    // don't hide anything read here), low frequency and special vehicle presence bits
    f.skip(3);

    // BasicContainer: extension bit, stationType, referencePosition
    bool basic_ext = false;
    uint8_t station_type = 0;
    reference_position position;
    f.bit(basic_ext);
    f.get<0, 255>(station_type);
    read_reference_position(f, position);
    if (!f.ok())
        return f.st();
    c.station_type = station_type;
    c.position = position;
    c.basic_valid = true;

    // The high frequency container comes after the basic container's extension additions
    if (basic_ext) {
        r.stopped_at_extension = true;
        return status::ok;
    }

    // HighFrequencyContainer CHOICE: extension bit (set: an alternative added later), then
    // basicVehicleContainerHighFrequency (0) or rsuContainerHighFrequency (1)
    bool hf_ext = false;
    f.bit(hf_ext);
    if (!f.ok())
        return f.st();
    if (hf_ext) {
        r.stopped_at_extension = true;
        return status::ok;
    }

    bool rsu = false;
    f.bit(rsu);
    if (!f.ok())
        return f.st();
    if (rsu) {
        c.hf_valid = true;
        return status::ok;
    }

    // BasicVehicleContainerHighFrequency: no extension marker, seven optional fields' presence
    // bits, then heading and speed with their confidences
    cam_fields hf;
    f.skip(7);
    f.get<0, heading_value_max>(hf.heading);
    f.get<confidence_min, confidence_max>(hf.heading_confidence);
    f.get<0, speed_value_max>(hf.speed);
    f.get<confidence_min, confidence_max>(hf.speed_confidence);
    if (!f.ok())
        return f.st();
    c.heading = hf.heading;
    c.heading_confidence = hf.heading_confidence;
    c.speed = hf.speed;
    c.speed_confidence = hf.speed_confidence;
    c.hf_valid = true;
    c.hf_vehicle = true;

    return status::ok;
}

// DecentralizedEnvironmentalNotificationMessage / DenmPayload: management, then situation
status read_denm(field_reader& f, result& r) {
    // Read into a copy, kept only once the management container is read whole
    denm_fields d;

    // No extension marker; situation, then location and alacarte presence bits
    bool situation = false;
    f.bit(situation);
    f.skip(2);

    // ManagementContainer: extension bit, then the presence bits of termination,
    // awarenessDistance / relevanceDistance, awarenessTrafficDirection /
    // relevanceTrafficDirection, validityDuration (DEFAULT) and transmissionInterval
    bool mgmt_ext = false;
    bool has_termination = false, has_distance = false, has_direction = false;
    bool has_validity = false, has_interval = false;
    f.bit(mgmt_ext);
    f.bit(has_termination);
    f.bit(has_distance);
    f.bit(has_direction);
    f.bit(has_validity);
    f.bit(has_interval);

    // ActionId / ActionID: originatingStationId, sequenceNumber
    f.get<0, station_id_max>(d.action_station_id);
    if (f.ok()) {
        r.denm_originator_valid = true;
        r.denm_originator = d.action_station_id;
    }
    f.get<0, sequence_number_max>(d.action_sequence);

    f.get<0, timestamp_its_max>(d.detection_time);
    f.get<0, timestamp_its_max>(d.reference_time);

    if (has_termination)
        f.get<0, termination_max>(d.termination);

    read_reference_position(f, d.event_position);

    if (has_distance)
        f.get<0, standard_length_3b_max>(d.awareness_distance);
    if (has_direction)
        f.get<0, traffic_direction_max>(d.traffic_direction);

    d.validity_duration = validity_duration_default;
    if (has_validity)
        f.get<0, validity_duration_max>(d.validity_duration);

    if (has_interval)
        f.get<transmission_interval_min, transmission_interval_max>(d.transmission_interval);

    f.get<0, 255>(d.station_type);

    if (!f.ok())
        return f.st();

    d.situation_present = situation;
    d.termination_present = has_termination;
    d.awareness_distance_present = has_distance;
    d.traffic_direction_present = has_direction;
    d.transmission_interval_present = has_interval;
    d.management_valid = true;
    r.denm = d;

    // The situation container comes after the management container's extension additions
    if (mgmt_ext) {
        r.stopped_at_extension = true;
        return status::ok;
    }

    if (!situation)
        return status::ok;

    // SituationContainer: extension bit (additions at its end), presence bits of linkedCause
    // and eventZone / eventHistory, informationQuality, eventType
    uint8_t quality = 0, cause = 0, subcause = 0;
    f.skip(3);
    f.get<0, information_quality_max>(quality);

    // v1 CauseCode { causeCode, subCauseCode } (TS 102 894-2 v1.2.1, no extension marker, as
    // Wireshark's DENMv1 reads it); v2 CauseCodeV2 { ccAndScc, ... } starts with an extension
    // bit, and its CHOICE has no extension marker
    if (r.hdr.protocol_version == 1) {
        f.get<0, 255>(cause);
    } else {
        f.skip(1);
        // A CHOICE index past 128 is bad_value; every causeCode defined so far is 99 or less
        f.get<0, cause_code_choice_max>(cause);
    }

    f.get<0, 255>(subcause);

    if (!f.ok())
        return f.st();

    r.denm.information_quality = quality;
    r.denm.cause = cause;
    r.denm.subcause = subcause;
    r.denm.situation_valid = true;

    return status::ok;
}

status read_pdu(field_reader& f, uint16_t btp_dst_port, result& r) {
    const uint8_t want = message_id_for_port(btp_dst_port);

    if (want == 0)
        return status::not_decoded;

    if (want == message_id_cam)
        r.kind = message::cam;
    else if (want == message_id_denm)
        r.kind = message::denm;

    // ItsPduHeader: protocolVersion, messageId, stationId; no extension marker in v1 or v2
    header h;
    f.get<0, 255>(h.protocol_version);
    f.get<0, 255>(h.message_id);
    f.get<0, station_id_max>(h.station_id);
    if (!f.ok())
        return f.st();

    r.hdr = h;

    if (h.message_id != want)
        return status::wrong_message;

    r.header_valid = true;

    if (r.kind == message::other)
        return status::ok;

    if (h.protocol_version != 1 && h.protocol_version != 2)
        return status::unknown_version;

    if (r.kind == message::cam)
        return read_cam(f, r);

    return read_denm(f, r);
}

result run(bit_reader& br, uint16_t btp_dst_port) {
    result r;
    field_reader f(br);

    r.st = read_pdu(f, btp_dst_port, r);
    r.bits_read = br.position();

    return r;
}

}

result decode_bits(std::span<const uint8_t> pdu, size_t nbits, uint16_t btp_dst_port) {
    bit_reader br(pdu, nbits);
    return run(br, btp_dst_port);
}

result decode(std::span<const uint8_t> pdu, uint16_t btp_dst_port) {
    bit_reader br(pdu);
    return run(br, btp_dst_port);
}

}
