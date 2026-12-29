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

#ifndef __PACKET_H__
#define __PACKET_H__

#include "config.h"

#ifdef HAVE_STDINT_H
#include <stdint.h>
#endif
#ifdef HAVE_INTTYPES_H
#include <inttypes.h>
#endif

#include <algorithm>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>
#include <map>

#include "base64.h"
#include "dot11_phy_rate.h"
#include "eventbus.h"
#include "globalregistry.h"
#include "freq_bounds.h"
#include "gps_bounds.h"
#include "json_adapter_v2.h"
#include "macaddr.h"
#include "packet_ieee80211.h"
#include "packetchain.h"
#include "trackedelement.h"
#include "trackedcomponent.h"

#include "unordered_dense.h"

#include "boost/asio/streambuf.hpp"

// This is the main switch for how big the vector is.  If something ever starts
// bumping up against this we'll need to increase it, but that'll slow down 
// generating a packet (slightly) so I'm leaving it relatively low.
#define MAX_PACKET_COMPONENTS	64

// Maximum length of a frame
#define MAX_PACKET_LEN			8192

// Same as defined in libpcap/system, but we need to know the basic dot11 DLT
// even when we don't have pcap
#define KDLT_IEEE802_11			105

class packet_component {
public:
    packet_component() { };
    virtual ~packet_component() { }

    // Is this component unique?  Unique components are preserved when aliasing duplicate
    // packets.  For instance, datasource, location, and l1 radio info should be considered
    // unique.
    virtual bool unique() { return false; }
};

enum kis_packet_basictype {
    packet_basic_unknown = 0,
    packet_basic_mgmt = 1,
    packet_basic_data = 2,
    packet_basic_phy = 3
};

enum kis_packet_direction {
    packet_direction_unknown = 0,
    packet_direction_from = 1,
    packet_direction_to = 2,
    packet_direction_carrier = 3
};


// Common info item which is aggregated into a packet under
// the packet_info_map type
class kis_common_info : public packet_component {
public:
    kis_common_info() {
        reset();
    }

    void reset() {
        common_info_ok = false;

        type = packet_basic_unknown;
        direction = packet_direction_unknown;

        phyid = -1;
        error = 0;
        datasize = 0;
        channel.assign(1, '0');
        freq_khz = 0;
        basic_crypt_set = 0;

        source = mac_addr(0);
        dest = mac_addr(0);
        network = mac_addr(0);
        transmitter = mac_addr(0);

        retry_valid = false;
        retry = false;
        link_tx = mac_addr(0);
    }

    // initialization indicator
    bool common_info_ok;

    // Source - origin of packet
    // Destination - dest of packet
    // Network - Associated network device (such as ap bssid)
    // Transmitter - Independent transmitter, if not source or network
    // (wifi wds for instance)
    mac_addr source, dest, network, transmitter;

    kis_packet_basictype type;
    kis_packet_direction direction;

    int phyid;
    // Some sort of phy-level error
    int error;
    // Data size if applicable
    int datasize;
    // Encryption if applicable
    uint32_t basic_crypt_set;
    // Phy-specific numeric channel, freq is held in l1info.  Channel is
    // represented as a string to carry whatever special attributes, ie
    // 6HT20 or 6HT40+ for wifi
    std::string channel;
    // Frequency in khz
    double freq_khz;

    // Link-layer retransmission flag, for phys whose frames carry a meaningful one (802.11
    // data and management, not control); link_tx is the frame's transmitter on the air
    bool retry_valid;
    bool retry;
    mac_addr link_tx;
};

class kis_gps_packinfo : public packet_component {
public:
    kis_gps_packinfo() {
        reset();
    }

    virtual bool unique() override { return true; }

    void set(std::shared_ptr<kis_gps_packinfo> src) {
        gps_info_ok = src->gps_info_ok;

        merge_partial = src->merge_partial;
        merge_flags = src->merge_flags;

        lat = src->lat;
        lon = src->lon;
        alt = src->alt;
        speed = src->speed;
        heading = src->heading;
        heading_valid = src->heading_valid;
        magheading = src->magheading;
        precision = src->precision;
        fix = src->fix;
        tv.tv_sec = src->tv.tv_sec;
        tv.tv_usec = src->tv.tv_usec;

        gps_id = src->gps_id;
    }

    void set(const kis_gps_packinfo& src) {
        gps_info_ok = src.gps_info_ok;

        merge_partial = src.merge_partial;
        merge_flags = src.merge_flags;

        lat = src.lat;
        lon = src.lon;
        alt = src.alt;
        speed = src.speed;
        heading = src.heading;
        heading_valid = src.heading_valid;
        magheading = src.magheading;
        precision = src.precision;
        fix = src.fix;
        tv.tv_sec = src.tv.tv_sec;
        tv.tv_usec = src.tv.tv_usec;
        gps_id = src.gps_id;
    }

    void reset() {
        gps_info_ok = false;

        merge_partial = false;
        merge_flags = 0;

        lat = lon = alt = speed = heading = magheading = 0;
        heading_valid = false;
        precision = 0;
        fix = 0;
        tv.tv_sec = 0;
        tv.tv_usec = 0;
        error_x = 0;
        error_y = 0;
        error_v = 0;

        gps_id = 0;
    }

    // A position from a web client or capture tool, which may send anything; NaN fails
    // every comparison
    static constexpr bool values_valid(double in_lat, double in_lon, double in_alt, double in_speed) {
        return gps_bounds::lat_valid(in_lat) && gps_bounds::lon_valid(in_lon) &&
            gps_bounds::alt_valid(in_alt) && gps_bounds::speed_valid(in_speed);
    }

    // A position reported by the device itself (ADS-B, AIS, Remote ID...),
    // starting clean so nothing from an earlier fix is left over.  A fix of
    // 0 means 3d if there's an altitude, else 2d.  No heading leaves it unknown.
    void set_reported(double in_lat, double in_lon, double in_alt, double in_speed,
            std::optional<double> in_heading, int in_fix, const struct timeval& in_tv) {
        reset();
        lat = in_lat;
        lon = in_lon;
        alt = in_alt;
        speed = in_speed;
        heading = in_heading.value_or(0);
        heading_valid = in_heading.has_value();
        fix = in_fix != 0 ? in_fix : (in_alt != 0 ? 3 : 2);
        tv = in_tv;
        // Altitude or speed with no position yet (adsb sends them separately)
        // isn't a location
        gps_info_ok = in_lat != 0 || in_lon != 0;
    }

    // A bare heading would always count as known: pass std::nullopt when it isn't
    template <typename H>
        requires std::is_arithmetic_v<H>
    void set_reported(double, double, double, double, H, int, const struct timeval&) = delete;

    bool gps_info_ok;

    double lat;
    double lon;
    double alt;
    double speed;
    double heading;
    double magheading;

    // Set only by sources that know the heading; when false, heading is 0 and means unknown,
    // not north
    bool heading_valid;

    std::optional<double> heading_if_valid() const {
        if (heading_valid)
            return heading;
        return std::nullopt;
    }

    // If we know it, how accurate our location is, in meters
    double precision;

    // Should handlers merge partial info (speed and alt) without
    // location info?  Used for sources like adsb which receive location
    // in multiple records
    bool merge_partial;
    uint8_t merge_flags;

    // If we know it, 2d vs 3d fix
    int fix;

    // If we know error values...
    double error_x, error_y, error_v;

    // GPS ID #
    uint64_t gps_id;

    struct timeval tv;
};

// Layer 1 radio info record for kismet
enum kis_layer1_packinfo_signal_type {
    kis_l1_signal_type_none,
    kis_l1_signal_type_dbm,
    kis_l1_signal_type_rssi
};

class kis_layer1_packinfo : public packet_component {
public:
    kis_layer1_packinfo() {
        reset();
    }

    virtual bool unique() override { return true; }

    void reset() {
        data_ok = false;
        signal_type = kis_l1_signal_type_none;
        signal_dbm = noise_dbm = 0;
        signal_rssi = noise_rssi = 0;
        carrier = carrier_unknown;
        encoding = encoding_unknown;
        datarate = 0;
        phy_rate = {};
        freq_khz = 0;
        chan_width_mhz = 0;
        accuracy = 0;
        channel.assign(1, '0');
        antenna_signal_map.clear();
        content_checkum = 0;
    }

    bool data_ok;

    // How "accurate" are we?  Higher == better.  Nothing uses this yet
    // but we might as well track it here.
    int accuracy;

    // Frequency seen on
    double freq_khz;

    // Channel width of a half (10) or quarter (5) rate channel, as 802.11p uses; 0 for any other.
    // Nothing shows it yet.
    unsigned int chan_width_mhz;

    // Logical channel
    std::string channel;

    // Connection info
    kis_layer1_packinfo_signal_type signal_type;
    int signal_dbm, signal_rssi;
    int noise_dbm, noise_rssi;

    // Per-antenna info, mapped to the antenna number
    std::map<uint8_t, int> antenna_signal_map;

    // What carrier brought us this packet?
    phy_carrier_type carrier;

    // What encoding?
    phy_encoding_type encoding;

    // What data rate?
    double datarate;

    // 802.11 MCS, streams, width and rate from the capture header
    dot11_phy_rate phy_rate;

    // Checksum, if checksumming is enabled; Only of the non-header
    // data
    uint32_t content_checkum;
};

// Combined list of signal levels collected over time for tracking signal levels of the
// same transmission over multiple datasources, collected by the content deduper phase
class kis_layer1_aggregate_packinfo : public packet_component {
public:
    kis_layer1_aggregate_packinfo() {
        reset();
    }

    // We're not unique - multiple packets can insert l1 signals into the same
    // aggregated list
    virtual bool unique() override { return false; }

    void reset() {
        source_l1_map.clear();
    }

    std::unordered_map<uuid, std::shared_ptr<kis_layer1_packinfo>> source_l1_map;
};


// Overall packet container that holds packet information
class kis_packet {
public:
    // Time of packet creation
    struct timeval ts;

    // Assignment identifier (different from hash); used to map packets to processing
    // threads.  Should be formed from the device MAC (or MACs) in a way to assign
    // packets from the same device the same identifier as consistently as possible.
    uint32_t assignment_id;

    // Unique number of this packet
    uint64_t packet_no;

    // Order the packet was queued for processing; bounds the dedupe lookback
    uint64_t arrival_no;

    // When the server queued it, steady clock microseconds; dedupe compares this rather
    // than ts, which comes from each source's own clock
    int64_t arrival_us;

    // Do we know this is in error from the capture source itself?
    int error;

    // Is the crc on this packet meaningful?  If so, checksum_valid can be used
    // instead of computing a checksum again
    int crc_ok;

    // Does packet have a valid checksum, as defined by whatever the packet
    // handling layer is?  (previously packet_comp_checksum)
    bool checksum_valid;

    // Have we been filtered for some reason?
    int filtered;

    // Are we a duplicate?
    int duplicate;

    // Set by a datasource whose packets are unique by construction -- e.g. an
    // offset-stamped slice of a byte stream -- so the packetchain never treats
    // one as a duplicate. The dedupe key is a 32-bit hash, and a false match
    // would drop the packet or overwrite its link frame with the earlier one's.
    bool dedupe_exempt;

    // The source was changing channels when this was captured
    bool chanswitch;

    // What hash has been calculated, if any?
    uint32_t hash;

    // The frame the hash covers, as it was before the chain ran.  Later stages can shorten
    // the frame components (hidedata); this stays a view into the packet's own data.
    std::string_view hash_frame;

    // if packet is based on raw data, this contains the data backing and data is a
    // view into it that other components should slice
    std::string raw_data;
    // if packet is based on network data, this contains the original network buffer
    // which must be returned as part of the reset/destructor process, and data is
    // a view into it that other components should slice
    std::shared_ptr<boost::asio::streambuf> raw_streambuf;

    // immutable data slice of packet contents
    std::string_view data;

    // Original length of capture, if truncated
    uint64_t original_len;

    // Some former dynamic packet components are now embedded in the packet itself;
    // they're highly transient so making them ALL dynamically allocated isn't
    // a great idea

    // Common multiphy info
    kis_common_info common_info;

    // Signal info
    kis_layer1_packinfo signal_info;

    // gps info: where kismet was when the packet was seen
    bool suppress_gps;
    kis_gps_packinfo gps_info;

    // Where the device itself says it is, for devices that report their own
    // position; phys fill this, never gps_info
    kis_gps_packinfo reported_gps;

    // Did this packet trigger creation of a new device?  Since a 
    // single packet can create multiple devices in some phys, maintain
    // a vector of device events to publish when all devices are done
    // processing
    std::vector<std::shared_ptr<eventbus_event>> process_complete_events;

    // pre-allocated vector of broken down packet components
    std::shared_ptr<packet_component> content_vec[MAX_PACKET_COMPONENTS];

    kis_packet();
    ~kis_packet();

    void reset();

    void set_data(const std::string& sdata) {
        raw_data = sdata;
        data = std::string_view{raw_data};
    }

    // set just the streambuf, the data can be set as views of this later
    void set_streambuf(std::shared_ptr<boost::asio::streambuf> streambuf) {
        raw_streambuf = std::move(streambuf);
        data = std::string_view{};
    }
    // take both a buffer and a subview of that buffer; packets are a sub-portion of the total
    // stream buffer of an external packet, but we need to track the total buffer as well
    void set_streambuf(std::shared_ptr<boost::asio::streambuf> streambuf, const std::string_view& view) {
        raw_streambuf = streambuf;
        data = view;
    }

    // take a raw byte range and assign it to the raw data string, then create a string view
    template<typename T>
    void set_data(const T* tdata, size_t len) {
        raw_data = std::string(tdata, len);
        data = std::string_view{raw_data};
    }

    // take a raw stringview and assign it to the data view.  either the lifecycle
    // MUST BE MANAGED EXTERNALLY, or the stringview must be into the data held
    // by the raw data string or the packet buffer associated with this packet
    void set_data(const std::string_view& view) {
        data = view;
    }

    void insert(const unsigned int index, std::shared_ptr<packet_component> data);

    std::shared_ptr<packet_component> fetch(const unsigned int index) const {
        if (index >= MAX_PACKET_COMPONENTS)
            return nullptr;

        return content_vec[index];
    }

    // Reads a component of a packet another thread may still insert into: an original,
    // after its own chain, from a duplicate's thread
    std::shared_ptr<packet_component> fetch_locked(const unsigned int index) const {
        if (index >= MAX_PACKET_COMPONENTS)
            return nullptr;

        std::lock_guard<std::mutex> lk(content_mutex);
        return content_vec[index];
    }

    template<class T>
    std::shared_ptr<T> fetch_locked(const unsigned int index) const {
        return std::static_pointer_cast<T>(fetch_locked(index));
    }

    template<class T>
    std::shared_ptr<T> fetch() const {
        return nullptr;
    }

    template<class T, typename... Pn>
    std::shared_ptr<T> fetch(const unsigned int index, const Pn& ... args) const {
        auto k = std::static_pointer_cast<T>(this->fetch(index));

        if (k != nullptr)
            return k;

        return this->fetch<T>(args...);
    }

    template<class T, typename... Pn>
    std::shared_ptr<T> fetch_or_add(const unsigned int index) {
        auto k = std::static_pointer_cast<T>(this->fetch(index));

        if (k != nullptr)
            return k;

        k = Globalreg::globalreg->packetchain->new_packet_component<T>();
        this->insert(index, k);
        return k;
    }

    void erase(const unsigned int index);

    bool has(const unsigned int index) const {
        if (index >= MAX_PACKET_COMPONENTS)
            throw std::runtime_error(fmt::format("invalid packet component index {} greater than {}",
                        index, MAX_PACKET_COMPONENTS));

        return content_vec[index] != nullptr;
    }

    // Tags applied to the packet
    ankerl::unordered_dense::map<std::string, bool> tag_map;

    // Original packet if we're a duplicate
    std::shared_ptr<kis_packet> original;

    // On an original, the sources that delivered its frame, its own first.  The same
    // frame again from one of them is a new transmission, not a duplicate.
    std::vector<const void *> dedupe_sources;

    // The source this packet came from, set before it's visible to the dedupe scan
    const void *dedupe_source;

    // Packet lock: held for the packet's whole chain, and by dedupe while it compares a
    // duplicate with it
    kis_mutex mutex;

    // Leaf lock for content_vec once other threads can reach it.  A packet's own thread reads
    // and writes its components unlocked during its chain; after the chain, its duplicates'
    // inserts and the dedupe borrow of its components take this.  Nothing is locked under it.
    mutable std::mutex content_mutex;
};


// A generic tracked packet, which allows us to save some frames in a way we
// can recall and expose via the REST interface, for instance
class kis_tracked_packet : public tracker_component {
public:
    kis_tracked_packet() :
        tracker_component() {
            register_fields();
            reserve_fields(NULL);
        }

    kis_tracked_packet(int in_id) :
        tracker_component(in_id) {
            register_fields();
            reserve_fields(NULL);
        }

    kis_tracked_packet(int in_id, std::shared_ptr<tracker_element_map> e) :
        tracker_component(in_id) {
            register_fields();
            reserve_fields(e);
        }

    kis_tracked_packet(const kis_tracked_packet *p) :
        tracker_component{p} {
            __ImportField(ts_sec, p);
            __ImportField(ts_usec, p);
            __ImportField(dlt, p);
            __ImportField(source, p);
            __ImportField(data, p);
            reserve_fields(nullptr);
        }

    virtual uint32_t get_signature() const override {
        return adler32_checksum("kis_tracked_packet");
    }

    virtual std::shared_ptr<tracker_element> clone_type() noexcept override {
        using this_t = typename std::remove_pointer<decltype(this)>::type;
        auto r = Globalreg::globalreg->entrytracker->new_from_pool<this_t>();
        r->set_id(this->get_id());
        return r;
    }

    __Proxy(ts_sec, uint64_t, time_t, time_t, ts_sec);
    __Proxy(ts_usec, uint64_t, uint64_t, uint64_t, ts_usec);
    __Proxy(dlt, uint64_t, uint64_t, uint64_t, dlt);
    __Proxy(source, uint64_t, uint64_t, uint64_t, source);

    __ProxyTrackable(data, tracker_element_byte_array, data);

    virtual void copy_packet(std::shared_ptr<kis_tracked_packet> in) {
        set_ts_sec(in->get_ts_sec());
        set_ts_usec(in->get_ts_usec());
        set_dlt(in->get_dlt());
        set_source(in->get_source());
        set_data(in->get_data());
    }

    void reset() {
        ts_sec->reset();
        ts_usec->reset();
        dlt->reset();
        source->reset();
        data->reset();
    }

protected:
    virtual void register_fields() override {
        tracker_component::register_fields();

        register_field("kismet.packet.ts_sec", "packet timestamp (second)", &ts_sec);
        register_field("kismet.packet.ts_usec", "packet timestamp (usec)", &ts_usec);
        register_field("kismet.packet.dlt", "packet DLT linktype", &dlt);
        register_field("kismet.packet.source", "packetsource id", &source);
        register_field("kismet.packet.data", "packet data", &data);
    }

    std::shared_ptr<tracker_element_uint64> ts_sec;
    std::shared_ptr<tracker_element_uint64> ts_usec;
    std::shared_ptr<tracker_element_uint64> dlt;
    std::shared_ptr<tracker_element_uint64> source;
    std::shared_ptr<tracker_element_byte_array> data;
};

// Arbitrary data chunk, decapsulated from the link headers
class kis_datachunk : public packet_component, public std::string_view {
public:
    // Underlying raw data if this isn't a subset of another chunk
    std::string raw_data_;

    int dlt = 0;
    uint16_t source_id = 0;

    virtual ~kis_datachunk() { }

    virtual void reset() {
        raw_data_.clear();
        std::string_view::operator=(raw_data_);
    }

    // set a stringview as the data block; the lifetime of the backing data of this
    // view is not managed here, and MUST BE MANAGED BY THE CALLER.  typically this
    // would be a sub-view of the encapsulating packet data.
    virtual void set_data(const std::string_view& view) {
        std::string_view::operator=(view);
    }

    virtual void set_data(std::string& data) {
        std::string_view::operator=(data);
    }

    virtual void copy_raw_data(const std::string& sdata) {
        raw_data_ = sdata;
        std::string_view::operator=(raw_data_);
    }

    template<typename T>
    void copy_raw_data(const T* rd, size_t sz) {
        raw_data_ = std::string(rd, sz);
        std::string_view::operator=(raw_data_);
    }

    std::string& raw() {
        return raw_data_;
    }
};

// Arbitrary data blob which gets logged into the DATA table in the kismet log
class packet_metablob : public packet_component {
public:
    std::string meta_type;
    std::string meta_data;

    packet_metablob(const std::string& in_type, const std::string& in_data) :
        meta_type{in_type},
        meta_data{in_data} { }

    packet_metablob() {  }

    void set_data(const std::string& in_type, const std::string& in_data) {
        meta_type = in_type;
        meta_data= in_data;
    }

    void reset() {
        meta_type.clear();
        meta_data.clear();
    }
};

class kis_packet_checksum : public kis_datachunk {
public:
    int checksum_valid;

    kis_packet_checksum() : kis_datachunk() {
        checksum_valid = 0;
    }

    void reset() {
        kis_datachunk::reset();
        checksum_valid = 0;
    }
};

// Common info
// Extracted by phy-specific dissectors, used by the common classifier
// to build phy-neutral devices and tracking records.
class kis_tracked_device_base;

// String reference
class kis_string_info : public packet_component {
public:
    kis_string_info() { }
    std::vector<std::string> extracted_strings;
};

typedef struct {
    std::string text;
    mac_addr bssid;
    mac_addr source;
    mac_addr dest;
} string_proto_info;

// some protocols we do try to track
enum kis_protocol_info_type {
    proto_unknown,
    proto_udp, 
    proto_tcp, 
    proto_arp, 
    proto_dhcp_offer,
    proto_dhcp_discover,
    proto_cdp,
    proto_turbocell,
    proto_netstumbler_probe,
    proto_lucent_probe,
    proto_iapp,
    proto_isakmp,
    proto_pptp,
    proto_eap,
    proto_dhcp_ack
};

class kis_data_packinfo : public packet_component {
public:
    kis_data_packinfo() {
        reset();
    }

    void reset() {
        proto = proto_unknown;
        ip_source_port = 0;
        ip_dest_port = 0;
        ip_source_addr.s_addr = 0;
        ip_dest_addr.s_addr = 0;
        ip_netmask_addr.s_addr = 0;
        ip_gateway_addr.s_addr = 0;
        field1 = 0;
        ivset[0] = ivset[1] = ivset[2] = 0;

        // Pooled copies come back through here; don't hand one packet's strings to the next
        cdp_dev_id.clear();
        cdp_port_id.clear();
        discover_host.clear();
        discover_vendor.clear();
        discover_name.clear();
        auxstring.clear();
        dhcp_chaddr = mac_addr();
    }

    kis_protocol_info_type proto;

    // IP info, we re-use a subset of the kis_protocol_info_type enum to fill
    // in where we got our IP data from.  A little klugey, but really no reason
    // not to do it
    int ip_source_port;
    int ip_dest_port;
    in_addr ip_source_addr;
    in_addr ip_dest_addr;
    in_addr ip_netmask_addr;
    in_addr ip_gateway_addr;
    kis_protocol_info_type ip_type;

    // The two CDP fields we really care about for anything
    std::string cdp_dev_id;
    std::string cdp_port_id;

    // DHCP Discover data; discover_name is the hostname as a device name (dhcp_name::pick),
    // empty when it isn't usable as one
    std::string discover_host, discover_vendor, discover_name;

    // DHCP Discover / Offer / ACK client hardware address; the frame may be broadcast
    mac_addr dhcp_chaddr;

    // IV
    uint8_t ivset[3];

    // An extra field that can be filled in
    int field1;

    // A string field that can be filled in
    std::string auxstring;

};

// JSON as a raw string; parsing happens in the DS code; currently supports one JSON report
// per packet, which is fine for the current design
class kis_json_packinfo : public packet_component {
public:
    kis_json_packinfo() { }

    void reset() {
        type.clear();
        json_string.clear();
    }

    std::string type;
    std::string json_string;
};

// Protobuf record as a raw string-like record; parsing happens in the DS code; currently
// supports one protobuf report per packet, which is fine for the current design.
class kis_protobuf_packinfo : public packet_component {
public:
    kis_protobuf_packinfo() { }

    void reset() {
        type.clear();
        buffer_string.clear();
    }

    std::string type;
    std::string buffer_string;
};

// Device tags added at capture time by the capture or scan engine 
class kis_devicetag_packetinfo : public packet_component { 
public: 
    kis_devicetag_packetinfo() { }

    void reset() { 
        tagmap.clear();
    }

    std::map<std::string, std::string> tagmap;
};

class kis_tracked_packet_v2 : public json_adapter_v2::jsonable {
public:
    kis_tracked_packet_v2() :
        json_adapter_v2::jsonable() {
        reset();
    }

    kis_tracked_packet_v2(const kis_tracked_packet_v2& p) {
        ts_sec_ = p.ts_sec_;
        ts_usec_ = p.ts_usec_;
        dlt_ = p.dlt_;
        source_id_ = p.source_id_;
        data_ = p.data_;
    }

    kis_tracked_packet_v2(const kis_tracked_packet_v2&& p) {
        ts_sec_ = p.ts_sec_;
        ts_usec_ = p.ts_usec_;
        dlt_ = p.dlt_;
        source_id_ = p.source_id_;
        data_ = p.data_;
    }

    kis_tracked_packet_v2& operator =(const kis_tracked_packet_v2& p) {
        ts_sec_ = p.ts_sec_;
        ts_usec_ = p.ts_usec_;
        dlt_ = p.dlt_;
        source_id_ = p.source_id_;
        data_ = p.data_;
        return *this;
    }

    void reset() {
        ts_sec_ = 0;
        ts_usec_ = 0;
        dlt_ = 0;
        source_id_ = 0;
        data_ = {};
    }

    auto ts_sec() { return ts_sec_; }
    void set_ts_sec(uint64_t time) { ts_sec_ = time; }

    auto ts_usec() { return ts_usec_; }
    void set_ts_usec(uint64_t time) { ts_usec_ = time; }

    const auto time() { return std::make_pair(ts_sec_, ts_usec_); }
    void set_time(uint64_t ts, uint64_t us) {
        ts_sec_ = ts;
        ts_usec_ = us;
    }

    auto dlt() { return dlt_; }
    void set_dlt(uint64_t dlt) { dlt_ = dlt; }

    auto source_id() { return source_id_; }
    void set_source_id(uint64_t id) { source_id_ = id; }

    const auto& data() { return data_; }
    void set_data(const std::string_view& data) { data_ = base64::encode(data); }

    virtual void as_json(std::ostream& os, json_adapter_v2::opts *opts) {
        fmt::print(os, "{{");

        auto sv_comma = opts->next_key_comma;
        opts->next_key_comma = false;

        json_adapter_v2::json_encode_keyed<uint64_t>{}(os, "kismet.packet.ts_sec", opts, ts_sec());
        json_adapter_v2::json_encode_keyed<uint64_t>{}(os, "kismet.packet.ts_usec", opts, ts_usec());
        json_adapter_v2::json_encode_keyed<uint64_t>{}(os, "kismet.packet.dlt", opts, dlt());
        json_adapter_v2::json_encode_keyed<uint64_t>{}(os, "kismet.packet.source", opts, source_id());
        json_adapter_v2::json_encode_keyed<std::string>{}(os, "kismet.packet.data", opts, data());

        opts->next_key_comma = sv_comma;
    }

    virtual void filtered_as_json(std::ostream& os, json_adapter_v2::opts *opts, const json_adapter_v2::field_group_map& fields) {
        if (fields.size() == 0) {
            return as_json(os, opts);
        }

        auto sv_comma = opts->next_key_comma;
        opts->next_key_comma = false;

        fmt::print(os, "{{");
        for (const auto& f : fields) {
            switch (json_adapter_v2::consthash(f.first)) {
                case json_adapter_v2::consthash("kismet.packet.ts_sec"):
                    json_adapter_v2::json_encode_keyed<uint64_t>{}(os, f.second.rename, opts, ts_sec());
                    break;
                case json_adapter_v2::consthash("kismet.packet.ts_usec"):
                    json_adapter_v2::json_encode_keyed<uint64_t>{}(os, f.second.rename, opts, ts_usec());
                    break;
                case json_adapter_v2::consthash("kismet.packet.dlt"):
                    json_adapter_v2::json_encode_keyed<uint64_t>{}(os, f.second.rename, opts, dlt());
                    break;
                case json_adapter_v2::consthash("kismet.packet.source"):
                    json_adapter_v2::json_encode_keyed<uint64_t>{}(os, f.second.rename, opts, source_id());
                    break;
                case json_adapter_v2::consthash("kismet.packet.data"):
                    json_adapter_v2::json_encode_keyed<std::string>{}(os, f.second.rename, opts, data());
                    break;
                default:
                    json_adapter_v2::json_encode_keyed<int>{}(os, f.second.rename, opts, 0);
            }
        }

        opts->next_key_comma = sv_comma;
    }

protected:
    uint64_t ts_sec_;
    uint64_t ts_usec_;
    uint64_t dlt_;
    uint64_t source_id_;
    std::string data_;
};

template<> struct json_adapter_v2::json_encode<kis_tracked_packet_v2> {
    void operator()(std::ostream& os, json_adapter_v2::opts *opts, kis_tracked_packet_v2& e) {
        e.as_json(os, opts);
    }

    void operator()(std::ostream& os, json_adapter_v2::opts *opts, kis_tracked_packet_v2 *e) {
        e->as_json(os, opts);
    }

    void operator()(std::ostream& os, json_adapter_v2::opts *opts, kis_tracked_packet_v2& e,
            json_adapter_v2::field_group_map& fields) {
        e.filtered_as_json(os, opts, fields);
    }

    void operator()(std::ostream& os, json_adapter_v2::opts *opts, kis_tracked_packet_v2 *e,
            json_adapter_v2::field_group_map& fields) {
        e->filtered_as_json(os, opts, fields);
    }
};

#endif

