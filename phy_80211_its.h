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

#ifndef __PHY_80211_ITS_H__
#define __PHY_80211_ITS_H__

#include "config.h"

#include <cstddef>
#include <cstdint>
#include <iterator>
#include <optional>
#include <span>
#include <string_view>

#include "its_geonet.h"
#include "its_hazard.h"
#include "its_uper.h"

// 802.11 stations outside the context of a BSS (OCB, 802.11p / ITS-G5 vehicle and roadside
// stations).  The transmitter address of an OCB frame is chosen by the sender, so it can name an
// AP or client already seen; OCB frames never change a device that has acted in a BSS or IBSS.
namespace dot11_its {

constexpr unsigned int frame_type_mgmt = 0;
constexpr unsigned int frame_type_data = 2;
// Timing Advertisement, the one management frame sent outside a BSS (IEEE 802.11-2016 Table 9-1)
constexpr unsigned int mgmt_subtype_timing_advertisement = 6;
// Its fixed fields, Timestamp and Capability Information (IEEE 802.11-2016 9.3.3.15)
constexpr size_t timing_advertisement_fixed_len = 10;

constexpr size_t mac_len = 6;

// OCB frames carry the wildcard BSSID in address 3 (IEEE 802.11-2016 11.19)
constexpr bool wildcard_bssid(std::span<const uint8_t> addr3) {
    if (addr3.size() < mac_len)
        return false;

    for (size_t i = 0; i < mac_len; i++) {
        if (addr3[i] != 0xff)
            return false;
    }

    return true;
}

// A data frame or Timing Advertisement with neither DS bit and the wildcard BSSID; decided on
// the frame alone, since test rigs and SDRs use OCB outside the 5.9 GHz band
constexpr bool is_ocb(unsigned int type, unsigned int subtype, bool to_ds, bool from_ds,
        std::span<const uint8_t> addr3) {
    if (to_ds || from_ds)
        return false;

    if (type != frame_type_data &&
            !(type == frame_type_mgmt && subtype == mgmt_subtype_timing_advertisement))
        return false;

    return wildcard_bssid(addr3);
}

// Link types an 802.11 frame is stored with (kismetdb packets.dlt)
constexpr uint32_t dlt_ieee80211 = 105;
constexpr uint32_t dlt_radiotap = 127;
constexpr uint32_t dlt_ppi = 192;

// Frame control, duration, addresses 1 to 3 and sequence control
constexpr size_t dot11_header_len = 24;
constexpr size_t addr3_offset = 16;

// The 802.11 frame inside a stored link frame: raw, radiotap, or PPI carrying raw 802.11.  Empty
// for other link types and for a radio header longer than what was stored.
constexpr std::span<const uint8_t> dot11_in_link(uint32_t dlt, std::span<const uint8_t> link) {
    if (dlt == dlt_ieee80211)
        return link;

    if (dlt != dlt_radiotap && dlt != dlt_ppi)
        return {};

    // Both headers keep their own length, little endian, at offset 2; PPI names the inner link
    // type in the next four bytes
    constexpr size_t radiotap_min_len = 8;

    if (link.size() < radiotap_min_len)
        return {};

    const size_t hdr_len = static_cast<size_t>(link[2]) | (static_cast<size_t>(link[3]) << 8);

    if (dlt == dlt_ppi) {
        const uint32_t inner = static_cast<uint32_t>(link[4]) | (static_cast<uint32_t>(link[5]) << 8) |
            (static_cast<uint32_t>(link[6]) << 16) | (static_cast<uint32_t>(link[7]) << 24);
        if (inner != dlt_ieee80211)
            return {};
    }

    if (hdr_len < radiotap_min_len || hdr_len > link.size())
        return {};

    return link.subspan(hdr_len);
}

// Whether a stored 802.11 frame is an OCB frame, from its frame control and address 3
constexpr bool frame_is_ocb(std::span<const uint8_t> frame) {
    if (frame.size() < dot11_header_len)
        return false;

    const unsigned int type = (frame[0] >> 2) & 0x03;
    const unsigned int subtype = (frame[0] >> 4) & 0x0f;
    const bool to_ds = (frame[1] & 0x01) != 0;
    const bool from_ds = (frame[1] & 0x02) != 0;

    return is_ocb(type, subtype, to_ds, from_ds, frame.subspan(addr3_offset, mac_len));
}

// The bits of dot11_tracked_device::type_set (DOT11_DEVICE_TYPE_*) and of the base device's
// basic type set (KIS_DEVICE_BASICTYPE_*) the guard reads; phy_80211.cc checks they match
constexpr uint64_t dot11_type_beacon_ap = 1ULL << 0;
constexpr uint64_t dot11_type_adhoc = 1ULL << 1;
constexpr uint64_t dot11_type_probe_ap = 1ULL << 8;
constexpr uint64_t dot11_type_mbssid = 1ULL << 9;
constexpr uint64_t dot11_type_ocb = 1ULL << 10;
constexpr uint64_t dot11_type_its = 1ULL << 11;

constexpr uint64_t basic_type_ap = 1;
constexpr uint64_t basic_type_client = 2;
constexpr uint64_t basic_type_wired = 4;
constexpr uint64_t basic_type_peer = 8;

// Beaconed, answered probes, was advertised by another AP, or beaconed as IBSS
constexpr uint64_t infra_dot11_types =
    dot11_type_beacon_ap | dot11_type_adhoc | dot11_type_probe_ap | dot11_type_mbssid;

// AP (sent from-DS data or management as a BSSID), client (to-DS data, null data, management
// frames, addressed by management frames) or bridged behind an AP
constexpr uint64_t infra_basic_types = basic_type_ap | basic_type_client | basic_type_wired;

// Whether an OCB frame may show its transmitter (or a unicast receiver) as an OCB station, with
// the signal, frequency and location of the frame: only a device with no BSS or IBSS role, and
// no peer role (WDS, IBSS data) other than one OCB frames gave it
constexpr bool ocb_allowed(uint64_t dot11_type_set, uint64_t basic_type_set) {
    if ((dot11_type_set & infra_dot11_types) != 0)
        return false;

    if ((basic_type_set & infra_basic_types) != 0)
        return false;

    if ((basic_type_set & basic_type_peer) != 0 && (dot11_type_set & dot11_type_ocb) == 0)
        return false;

    return true;
}

// What a BSS frame (management, null data, data outside OCB) does to the roles of an address
// it names as AP or client:
//  apply     not an OCB-only peer (a WDS AP has the AP role too): take the BSS role as before,
//            keeping any peer role
//  ignore    an OCB peer the frame only names (receiver, or a BSSID the frame wasn't sent
//            from): no role change, so a forged frame to a station can't end its OCB role
//  end_peer  an OCB peer that sent the frame itself (address 2): it moved to a BSS; the peer
//            role OCB frames gave it ends and the BSS role applies
enum class ocb_bss_role : uint8_t {
    apply,
    ignore,
    end_peer,
};

constexpr ocb_bss_role ocb_bss_role_change(uint64_t dot11_type_set, uint64_t basic_type_set, bool sent) {
    // Not an OCB-only peer: no OCB frames, an IBSS role, no peer role, or already a BSS role
    if ((dot11_type_set & dot11_type_ocb) == 0 || (dot11_type_set & dot11_type_adhoc) != 0 ||
            (basic_type_set & basic_type_peer) == 0 || (basic_type_set & infra_basic_types) != 0)
        return ocb_bss_role::apply;

    if (!sent)
        return ocb_bss_role::ignore;

    return ocb_bss_role::end_peer;
}

// The roles an address an OCB frame claims already has, for the OCB spoof alert
constexpr uint8_t claim_ap = 0x01;
constexpr uint8_t claim_client = 0x02;
constexpr uint8_t claim_peer = 0x04;
constexpr uint8_t claim_bridged = 0x08;
// Alert flag, not a role: the ITS frames came first and the role later
constexpr uint8_t claim_revoked = 0x80;

// The roles that made ocb_allowed refuse a device: AP (beaconed, answered probes, advertised by
// another AP, or sent as a BSSID), client, WDS or ad-hoc peer, bridged.  Never 0 when
// ocb_allowed is false.
constexpr uint8_t ocb_claimed_roles(uint64_t dot11_type_set, uint64_t basic_type_set) {
    constexpr uint64_t bss_dot11_types = dot11_type_beacon_ap | dot11_type_probe_ap | dot11_type_mbssid;

    uint8_t roles = 0;

    if ((dot11_type_set & bss_dot11_types) != 0 || (basic_type_set & basic_type_ap) != 0)
        roles |= claim_ap;
    if ((basic_type_set & basic_type_client) != 0)
        roles |= claim_client;
    if ((basic_type_set & basic_type_wired) != 0)
        roles |= claim_bridged;
    if ((dot11_type_set & dot11_type_adhoc) != 0 ||
            ((basic_type_set & basic_type_peer) != 0 && (dot11_type_set & dot11_type_ocb) == 0))
        roles |= claim_peer;

    return roles;
}

// ITS messages counted per station, by BTP destination port (ETSI TS 103 248)
enum class its_message : uint8_t {
    cam,
    denm,
    mapem,
    spatem,
    ivim,
    cpm,
    vam,
    other,
};

constexpr its_message message_from_port(uint16_t btp_dst_port) {
    switch (btp_dst_port) {
        case 2001:
            return its_message::cam;
        case 2002:
            return its_message::denm;
        case 2003:
            return its_message::mapem;
        case 2004:
            return its_message::spatem;
        case 2006:
            return its_message::ivim;
        case 2009:
            return its_message::cpm;
        case 2018:
            return its_message::vam;
        default:
            return its_message::other;
    }
}

// ITS-S station type (ETSI TS 102 894-2 StationType; the GN_ADDR ST field uses the same values)
constexpr std::string_view station_type_name(uint8_t st) {
    constexpr std::string_view names[] = {
        "unknown", "pedestrian", "cyclist", "moped", "motorcycle", "passenger car", "bus",
        "light truck", "heavy truck", "trailer", "special vehicle", "tram",
        "light VRU vehicle", "animal", "agricultural", "roadside unit",
    };

    if (st < std::size(names))
        return names[st];

    return "reserved";
}

// The device type (kismet.device.base.type) an ITS station shows, by its station type
enum class device_kind : uint8_t {
    station = 0,
    vehicle = 1,
    vru = 2,
    roadside = 3,
};

constexpr size_t device_kind_count = 4;
static_assert(static_cast<size_t>(device_kind::roadside) + 1 == device_kind_count);

constexpr device_kind device_kind_of(uint8_t st) {
    switch (st) {
        // pedestrian, cyclist, light VRU vehicle, animal (the VRU profiles of TS 103 300-2)
        case 1:
        case 2:
        case 12:
        case 13:
            return device_kind::vru;
        // moped through tram, and agricultural
        case 3:
        case 4:
        case 5:
        case 6:
        case 7:
        case 8:
        case 9:
        case 10:
        case 11:
        case 14:
            return device_kind::vehicle;
        case 15:
            return device_kind::roadside;
        default:
            return device_kind::station;
    }
}

constexpr std::string_view device_kind_name(device_kind k) {
    switch (k) {
        case device_kind::vehicle:
            return "ITS Vehicle";
        case device_kind::vru:
            return "ITS VRU";
        case device_kind::roadside:
            return "ITS Roadside Unit";
        case device_kind::station:
            break;
    }

    return "ITS Station";
}

// A long position vector's position, speed and heading in the units of a gps record: degrees,
// km/h (the speed's magnitude; a negative speed is reversing) and degrees from north, or no
// heading when the station sent one out of range
struct reported_position {
    double lat = 0;
    double lon = 0;
    double speed_kmh = 0;
    std::optional<double> heading;
};

// Wire units: 1/10 micro degree, 0.01 m/s, 0.1 degree (EN 302 636-4-1 9.5.2)
constexpr double pv_degree_scale = 1e-7;
constexpr double pv_speed_kmh_scale = 0.01 * 3.6;
constexpr double pv_heading_scale = 0.1;
constexpr uint16_t pv_heading_max = 3600;
constexpr int32_t pv_lat_max = 900000000;
constexpr int32_t pv_lon_max = 1800000000;

// A position in range (which leaves out the "unavailable" values) and not exactly 0/0; the same
// units in a GN position vector and a CAM / DENM ReferencePosition
constexpr bool position_ok(int32_t lat, int32_t lon) {
    if (lat < -pv_lat_max || lat > pv_lat_max || lon < -pv_lon_max || lon > pv_lon_max)
        return false;

    return lat != 0 || lon != 0;
}

constexpr std::optional<reported_position> position_from_pv(int32_t lat, int32_t lon, int16_t speed,
        uint16_t heading) {
    if (!position_ok(lat, lon))
        return std::nullopt;

    reported_position p;
    p.lat = lat * pv_degree_scale;
    p.lon = lon * pv_degree_scale;
    p.speed_kmh = (speed < 0 ? -static_cast<int>(speed) : speed) * pv_speed_kmh_scale;

    // 3600 is north again
    if (heading < pv_heading_max)
        p.heading = heading * pv_heading_scale;
    else if (heading == pv_heading_max)
        p.heading = 0.0;

    return p;
}

// AltitudeValue in cm (TS 102 894-2): -100000 and 800000 mark out of range in v2, 800001 is
// unavailable
constexpr int32_t altitude_min_cm = -100000;
constexpr int32_t altitude_max_cm = 800000;
constexpr double altitude_m_scale = 0.01;

// A CAM reference position's altitude in metres, or none for the out-of-range and unavailable
// values
constexpr std::optional<double> altitude_from_cam(int32_t cm) {
    if (cm <= altitude_min_cm || cm >= altitude_max_cm)
        return std::nullopt;

    return cm * altitude_m_scale;
}

// its.denm.termination: 0 none (an event), 1 isCancellation, 2 isNegation
constexpr uint8_t denm_termination(bool present, uint8_t termination) {
    if (!present)
        return 0;

    return termination == 0 ? 1 : 2;
}

// What the server keeps of a decoded ITS PDU, carried on the packet in place of the whole
// decode: a CAM's station id, station type and altitude, and a DENM's shown fields
struct pdu_summary {
    // Didn't decode, or its messageId isn't its port's: a parse error
    bool error = false;

    // A CAM ignored for its position (sender_position_conflicts); the CAM fields stay unset
    bool cam_misplaced = false;

    bool cam = false;
    bool cam_basic = false;
    uint8_t cam_station_type = 0;
    int32_t cam_altitude = 0;
    uint32_t station_id = 0;

    // A DENM's ItsPduHeader decoded, and its station id; the originator (action_station_id) is
    // known unless the DENM was cut before it or has an unknown version
    bool denm_header = false;
    uint32_t denm_station_id = 0;
    bool denm_originator_valid = false;

    // Its management container decoded too; the fields below need it, but for action_station_id
    bool denm = false;
    uint8_t denm_termination = 0;
    uint8_t denm_station_type = 0;
    bool denm_cause_valid = false;
    uint8_t denm_cause = 0;
    uint8_t denm_subcause = 0;
    uint16_t action_sequence = 0;
    uint32_t action_station_id = 0;
    int32_t event_lat = 0;
    int32_t event_lon = 0;
    uint64_t detection_time = 0;
    uint64_t reference_time = 0;
    // Seconds from detection_time (its_uper::validity_duration_default when absent)
    uint32_t denm_validity = 0;
    bool denm_event_position = false;
};

constexpr pdu_summary summarize(const its_uper::result& r) {
    pdu_summary s;
    s.error = its_uper::is_error(r.st);

    if (r.header_valid && r.kind == its_uper::message::cam) {
        s.cam = true;
        s.station_id = r.hdr.station_id;
        s.cam_basic = r.cam.basic_valid;
        if (s.cam_basic) {
            s.cam_station_type = r.cam.station_type;
            s.cam_altitude = r.cam.position.altitude;
        }
    }

    if (r.header_valid && r.kind == its_uper::message::denm) {
        s.denm_header = true;
        s.denm_station_id = r.hdr.station_id;
        s.denm_originator_valid = r.denm_originator_valid;
        s.action_station_id = r.denm_originator;
    }

    const auto& d = r.denm;
    if (s.denm_header && d.management_valid) {
        s.denm = true;
        s.action_station_id = d.action_station_id;
        s.action_sequence = d.action_sequence;
        s.detection_time = d.detection_time;
        s.reference_time = d.reference_time;
        s.denm_termination = denm_termination(d.termination_present, d.termination);
        s.denm_station_type = d.station_type;
        s.denm_validity = d.validity_duration;
        s.event_lat = d.event_position.lat;
        s.event_lon = d.event_position.lon;
        s.denm_event_position = position_ok(d.event_position.lat, d.event_position.lon);
        s.denm_cause_valid = d.situation_valid;
        if (d.situation_valid) {
            s.denm_cause = d.cause;
            s.denm_subcause = d.subcause;
        }
    }

    return s;
}

// A CAM placed farther than this from its packet's own GeoNetworking sender position doesn't
// describe the sender: some stacks add bytes to the CAM, and the shifted fields can stay in range
constexpr double sender_position_max_m = 1000;

inline bool sender_position_conflicts(int32_t lat, int32_t lon, int32_t pv_lat, int32_t pv_lon) {
    return position_ok(lat, lon) && position_ok(pv_lat, pv_lon) &&
        its_hazard::distance_m(lat, lon, pv_lat, pv_lon) > sender_position_max_m;
}

// The summary of a PDU in a packet sent from pv_lat / pv_lon, with nothing kept of a CAM that
// conflicts with it.  A DENM's position is its event's, so it can't be checked this way.
inline pdu_summary summarize(const its_uper::result& r, int32_t pv_lat, int32_t pv_lon) {
    const auto s = summarize(r);

    if (!s.cam_basic || !sender_position_conflicts(r.cam.position.lat, r.cam.position.lon, pv_lat, pv_lon))
        return s;

    pdu_summary ignored;
    ignored.error = s.error;
    ignored.cam_misplaced = true;
    return ignored;
}

// Whether a DENM's sender originated it, or repeats another station's (its header station id
// isn't the actionId's originator)
constexpr bool denm_own(const pdu_summary& s) {
    return s.denm_station_id == s.action_station_id;
}

// A station's own CAM or DENM without a 1609.2 signature: plain, or in an envelope that only wraps
// unsecured data.  The ITS header is enough, whatever its version and even when the rest is cut, and
// a CAM ignored for its position still counts; a DENM whose originator isn't known counts as its
// own.  Encrypted packets have no message here.
constexpr bool unsigned_message(its_gn::security sec, const pdu_summary& s) {
    if (sec == its_gn::security::signed_data)
        return false;

    return s.cam || s.cam_misplaced || (s.denm_header && (!s.denm_originator_valid || denm_own(s)));
}

// An alert raised once per station.  mark() when it's queued; refused() when it couldn't be, or
// wasn't raised after all, so a later message tries again.  Times are the server's steady clock,
// as alert rate limits run on the server's time in a replay too.
class once_alert {
public:
    static constexpr uint64_t retry_usec = 1'000'000;

    constexpr bool due(uint64_t now_usec) const { return !marked_ && now_usec >= next_usec_; }

    constexpr void mark() { marked_ = true; }

    constexpr void refused(uint64_t now_usec) {
        marked_ = false;
        next_usec_ = now_usec + retry_usec;
    }

private:
    bool marked_ = false;
    uint64_t next_usec_ = 0;
};

static_assert(denm_termination(false, 0) == its_hazard::termination_none);
static_assert(denm_termination(true, 0) == its_hazard::termination_cancel);
static_assert(denm_termination(true, 1) == its_hazard::termination_negate);

// A DENM's management and situation fields for the hazard warning table
constexpr its_hazard::denm_in hazard_denm(const pdu_summary& s) {
    its_hazard::denm_in d;
    d.originator = s.action_station_id;
    d.sequence = s.action_sequence;
    d.termination = s.denm_termination;
    d.detection_time = s.detection_time;
    d.reference_time = s.reference_time;
    d.validity_s = s.denm_validity;
    d.cause_valid = s.denm_cause_valid;
    d.cause = s.denm_cause;
    d.subcause = s.denm_subcause;
    d.event_position_valid = s.denm_event_position;
    d.event_lat = s.event_lat;
    d.event_lon = s.event_lon;
    return d;
}

// Where a station's type came from, in rising precedence: its GN address, the management
// container of a DENM it originated, its CAM's basic container
enum class station_type_source : uint8_t {
    none = 0,
    gn = 1,
    denm = 2,
    cam = 3,
};

constexpr std::string_view station_type_source_name(station_type_source s) {
    switch (s) {
        case station_type_source::gn:
            return "gn";
        case station_type_source::denm:
            return "denm";
        case station_type_source::cam:
            return "cam";
        case station_type_source::none:
            break;
    }

    return "";
}

constexpr station_type_source station_type_source_from_name(std::string_view n) {
    constexpr station_type_source known[] = {
        station_type_source::gn, station_type_source::denm, station_type_source::cam,
    };

    for (const auto s : known) {
        if (n == station_type_source_name(s))
            return s;
    }

    return station_type_source::none;
}

struct station_type_claim {
    station_type_source source = station_type_source::none;
    uint8_t type = 0;
};

// The type a station's own packet gives it: the highest-ranked source in the packet that names a
// known type, else unknown from the highest-ranked source present.  A DENM counts only when the
// station originated it (its header station id is the actionId's originator); one repeated for
// another station carries that station's type.
constexpr station_type_claim station_type_of(const pdu_summary& pdu, uint8_t gn_type) {
    const bool own_denm = pdu.denm && denm_own(pdu);

    if (pdu.cam_basic && pdu.cam_station_type != 0)
        return {station_type_source::cam, pdu.cam_station_type};
    if (own_denm && pdu.denm_station_type != 0)
        return {station_type_source::denm, pdu.denm_station_type};
    if (gn_type != 0)
        return {station_type_source::gn, gn_type};

    if (pdu.cam_basic)
        return {station_type_source::cam, 0};
    if (own_denm)
        return {station_type_source::denm, 0};

    return {station_type_source::gn, 0};
}

// An unknown type ranks below any known one, whatever its source
constexpr uint8_t station_type_rank(station_type_claim c) {
    return c.type == 0 ? 0 : static_cast<uint8_t>(c.source);
}

// Whether a newest packet's claim replaces the stored type: a lower-ranked source never does,
// and between unknown types the higher source is kept so the label doesn't flip per packet
constexpr bool station_type_replaces(station_type_claim packet, station_type_claim stored) {
    const auto pr = station_type_rank(packet);
    const auto sr = station_type_rank(stored);
    return pr > sr || (pr == sr && (pr != 0 || packet.source >= stored.source));
}

// The stored type a newest packet's claim is held against.  A CAM's type is dropped when a newer
// CAM of the station is misplaced: it can come from a CAM heard while the station had no position
// to check it by, and a lower-ranked source would never replace it.
constexpr station_type_claim stored_type_for(const pdu_summary& pdu, station_type_claim stored) {
    if (pdu.cam_misplaced && stored.source == station_type_source::cam)
        return {};

    return stored;
}

// Capture times more than this past the server's clock don't take part in the newest-wins merge
constexpr int64_t max_future_s = 300;

// A capture time in microseconds for the newest-wins merge, or 0 for one that can't take part:
// before the epoch (pcap seconds from 2^31 on read as 1960), a bad microsecond count, or too far
// in the future, so one bad timestamp can't hold a station's values forever
constexpr uint64_t merge_usec(int64_t sec, int64_t usec, int64_t now_sec) {
    if (sec < 0 || usec < 0 || usec >= 1'000'000 || sec > now_sec + max_future_s)
        return 0;

    return static_cast<uint64_t>(sec) * 1'000'000 + static_cast<uint64_t>(usec);
}

// Whether a packet's per-station "last" values and position replace the stored ones: packets
// reorder across sources and packet threads, so only one at least as new as the newest applied
// so far does
constexpr bool newer_or_same(uint64_t packet_usec, uint64_t last_usec) {
    return packet_usec != 0 && packet_usec >= last_usec;
}

}

#endif
