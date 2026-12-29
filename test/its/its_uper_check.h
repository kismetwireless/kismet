/* Invariants of an its_uper decode, shared by its_uper_test and the fuzz harness.  Returns
 * nullptr when they hold, or what broke. */

#ifndef __ITS_UPER_CHECK_H__
#define __ITS_UPER_CHECK_H__

#include <cstddef>
#include <cstdint>
#include <span>

#include "its_uper.h"

// Nested in its_uper so its names resolve without a using-directive in a header
namespace its_uper::check {

inline const char *uper_invariants(const result& r, size_t in_bits, uint16_t port) {
    const uint8_t want = message_id_for_port(port);
    const auto& c = r.cam;
    const auto& d = r.denm;
    const auto& p = c.position;
    const auto& e = d.event_position;

    if (r.bits_read > in_bits)
        return "read past the input";

    if (want == 0) {
        if (r.st != status::not_decoded || r.bits_read != 0 || r.header_valid)
            return "decoded a port without a known message";
        return nullptr;
    }
    if (r.st == status::not_decoded)
        return "not_decoded for a known port";

    const auto kind = want == message_id_cam ? message::cam : want == message_id_denm ? message::denm : message::other;
    if (r.kind != kind)
        return "kind isn't the port's";

    if (r.header_valid != (r.bits_read >= 48 && r.hdr.message_id == want && r.st != status::wrong_message))
        return "header_valid";
    if (r.st == status::wrong_message && (r.hdr.message_id == want || r.bits_read != 48))
        return "wrong_message";
    if (r.st == status::unknown_version &&
            (!r.header_valid || r.hdr.protocol_version == 1 || r.hdr.protocol_version == 2 ||
             kind == message::other || r.bits_read != 48))
        return "unknown_version";
    if (r.stopped_at_extension && r.st != status::ok)
        return "stopped at an extension without ok";

    // Each part only after the one before it
    if (c.generation_valid && (!r.header_valid || kind != message::cam))
        return "CAM body without a CAM header";
    if (c.basic_valid && !c.generation_valid)
        return "basic container without generation time";
    if (c.hf_valid && (!c.basic_valid || r.stopped_at_extension))
        return "HF container without the basic container";
    if (c.hf_vehicle && !c.hf_valid)
        return "vehicle HF without HF";
    if (d.management_valid && (!r.header_valid || kind != message::denm))
        return "DENM body without a DENM header";
    // 57 bits of header and presence bits, then the originator's 32
    if (r.denm_originator_valid != (r.header_valid && kind == message::denm && r.bits_read >= 89))
        return "DENM originator";
    if (r.denm_originator_valid ? d.management_valid && r.denm_originator != d.action_station_id :
            d.management_valid || r.denm_originator)
        return "DENM originator isn't the management container's";
    if (d.situation_valid && (!d.management_valid || !d.situation_present || r.stopped_at_extension))
        return "situation without management";

    if (r.st == status::ok && kind == message::cam && !(c.basic_valid && (c.hf_valid || r.stopped_at_extension)))
        return "CAM ok without its containers";
    if (r.st == status::ok && kind == message::denm &&
            !(d.management_valid && (r.stopped_at_extension || !d.situation_present || d.situation_valid)))
        return "DENM ok without its containers";

    // Only whole containers are kept
    if (!c.basic_valid && (c.station_type || p.lat || p.lon || p.altitude || p.semi_major))
        return "basic container fields without basic_valid";
    if (!c.hf_vehicle && (c.heading || c.heading_confidence || c.speed || c.speed_confidence))
        return "HF fields without a vehicle HF";
    if (!d.management_valid && (d.action_station_id || d.detection_time || d.reference_time || e.lat ||
            d.validity_duration || d.station_type || d.situation_present))
        return "management fields without management_valid";
    if (!d.situation_valid && (d.information_quality || d.cause || d.subcause))
        return "situation fields without situation_valid";

    // Ranges
    auto pos_ok = [](const reference_position& q) {
        return q.lat >= latitude_min && q.lat <= latitude_max && q.lon >= longitude_min &&
            q.lon <= longitude_max && q.semi_major <= semi_axis_max && q.semi_minor <= semi_axis_max &&
            q.semi_major_orientation <= heading_value_max && q.altitude >= altitude_min &&
            q.altitude <= altitude_max && q.altitude_confidence <= altitude_confidence_max;
    };
    if (!pos_ok(p) || !pos_ok(e))
        return "position out of range";
    if (c.hf_vehicle && (c.heading > heading_value_max || c.heading_confidence < confidence_min ||
            c.heading_confidence > confidence_max || c.speed > speed_value_max ||
            c.speed_confidence < confidence_min || c.speed_confidence > confidence_max))
        return "HF value out of range";
    if (d.management_valid) {
        if (d.detection_time > static_cast<uint64_t>(timestamp_its_max) ||
                d.reference_time > static_cast<uint64_t>(timestamp_its_max))
            return "TimestampIts past 42 bits";
        if (d.termination > termination_max || d.awareness_distance > standard_length_3b_max ||
                d.traffic_direction > traffic_direction_max || d.validity_duration > validity_duration_max)
            return "management value out of range";
        if (d.transmission_interval_present != (d.transmission_interval != 0) ||
                d.transmission_interval > transmission_interval_max)
            return "transmission interval";
        if ((!d.termination_present && d.termination) || (!d.awareness_distance_present && d.awareness_distance) ||
                (!d.traffic_direction_present && d.traffic_direction))
            return "absent optional field with a value";
    }
    if (d.situation_valid && (d.information_quality > information_quality_max ||
            (r.hdr.protocol_version != 1 && d.cause > cause_code_choice_max)))
        return "situation value out of range";

    return nullptr;
}

}

using its_uper::check::uper_invariants;

#endif
