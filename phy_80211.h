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

   CODE IN BOTH phy_80211.cc AND phy_80211_dissectors.cc
   */

#ifndef __PHY_80211_H__
#define __PHY_80211_H__

#include "config.h"

#include <stdio.h>
#include <time.h>
#include <list>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <unordered_map>
#include <vector>
#include <algorithm>
#include <array>
#include <atomic>
#include <string>
#include <string_view>
#include <cstring>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#ifdef HAVE_LIBPCRE1
#include <pcre.h>
#endif

#ifdef HAVE_LIBPCRE2
#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>
#endif

#include "boost_like_hash.h"
#include "xxhash_cpp.h"
#include "globalregistry.h"
#include "packetchain.h"
#include "timetracker.h"
#include "packet.h"
#include "gpstracker.h"
#include "uuid.h"
#include "streamtracker.h"
#include "macaddr.h"

#include "devicetracker.h"
#include "devicetracker_component.h"
#include "kis_net_beast_httpd.h"
#include "phy_80211_components.h"
#include "phy_80211_directed_beacon.h"
#include "censor.h"
#include "dot11_owe_point.h"
#include "phy_80211_associds.h"
#include "phy_80211_pending_alert.h"
#include "phy_80211_its_tracked.h"
#include "randomized_alias.h"
#include "phy_80211_ssidtracker.h"
#include "phy_80211_seqstream.h"

#include "datasource_dot11_scan.h"

#include "kaitai/kaitaistream.h"
#include "dot11_parsers/dot11_wpa_eap.h"
#include "dot11_parsers/dot11_ie_11_qbss.h"
#include "dot11_parsers/dot11_ie_33_power.h"
#include "dot11_parsers/dot11_ie_36_supported_channels.h"
#include "dot11_parsers/dot11_ie_37_csa.h"
#include "dot11_parsers/dot11_ie_48_rsn.h"
#include "dot11_parsers/dot11_ie_54_mobility.h"
#include "dot11_parsers/dot11_ie_61_ht_op.h"
#include "dot11_parsers/dot11_ie_71_mbssid.h"
#include "dot11_parsers/dot11_ie_192_vht_op.h"
#include "dot11_parsers/dot11_ie_221_dji_droneid.h"
#include "dot11_parsers/dot11_ie_221_mikrotik.h"
#include "dot11_parsers/dot11_ie_221_ubnt_airmax_ac.h"
#include "dot11_parsers/dot11_ie_221_ubnt_airmax_m.h"
#include "dot11_parsers/dot11_ie_221_wpa_transition.h"
#include "dot11_parsers/dot11_ie_221_wfa_wpa.h"
#include "dot11_parsers/dot11_ie_232_s1g_operation.h"
#include "dot11_parsers/dot11_s1g.h"

#define PHY80211_MAC_LEN	6
// Dot11 SSID max len
#define DOT11_PROTO_SSID_LEN	32

// Wep keys
#define DOT11_WEPKEY_MAX		32

// packet_ieee80211.h
struct dot11_frame_control;

class dot11_wep_key {
    public:
        mac_addr bssid;
        unsigned char key[DOT11_WEPKEY_MAX];
        unsigned int len;
        // Updated by any packet thread
        std::atomic<unsigned int> decrypted{0};
        std::atomic<unsigned int> failed{0};
};

// dot11 packet components

class dot11_packinfo_dot11d_entry {
    public:
        uint32_t startchan;
        uint32_t numchan;
        int32_t txpower;
};

// WPS state bitfield
#define DOT11_WPS_NO_WPS            0
#define DOT11_WPS_CONFIGURED        1
#define DOT11_WPS_NOT_CONFIGURED    (1 << 1)
#define DOT11_WPS_LOCKED            (1 << 2)

// A channel switch announcement carried by a frame: a CSA or ECSA element in a beacon or
// probe response, or a spectrum management / public action frame
struct dot11_chan_switch {
    enum class source : uint8_t { none, csa_ie, ecsa_ie, action_csa, action_ecsa };

    source src = source::none;
    uint8_t mode = 0;
    // ECSA only
    uint8_t op_class = 0;
    uint8_t new_channel = 0;
    uint8_t count = 0;
    // The channel a beacon or probe response advertises (DS or HT primary channel), 0 if none
    uint8_t cur_channel = 0;

    bool present() const { return src != source::none; }
};

// QBSS load (IE 11) of a beacon or probe response, read for every frame since it is left out of
// the IE checksum
struct dot11_qbss_load {
    bool present = false;
    uint16_t station_count = 0;
    uint8_t channel_utilization = 0;
};

// Packet info decoded by the dot11 phy decoder
// 
// Injected into the packet chain and processed later into the device records
class dot11_packinfo : public packet_component {
    public:
        dot11_packinfo() {
            reset();
        }

        void reset() {
            corrupt = 0;
            cut = false;
            header_offset = 0;
            type = packet_unknown;
            subtype = packet_sub_unknown;
            mgt_reason_code= 0;
            ssid = "";
            ssid_len = 0;
            ssid_blank = 0;
            source_mac = mac_addr(0);
            dest_mac = mac_addr(0);
            transmit_mac = mac_addr(0);
            receive_mac = mac_addr(0);
            bssid_mac = mac_addr(0);
            other_mac = mac_addr(0);
            distrib = distrib_unknown;
            cryptset = 0;
            decrypted = 0;
            fuzzywep = 0;
            fmsweak = 0;
            ess = 0;
            ibss = 0;
            channel = "0";
            encrypted = 0;
            qos = 0;
            timestamp = 0;
            sequence_number = 0;
            frag_number = 0;
            fragmented = 0;
            retry = 0;
            duration = 0;
            datasize = 0;
            qos = 0;

            maxrate = 0;

            // Many of these will not be available until the IE tags are parsed
            ietag_csum = 0;
            mbssid_csum = 0;
            ie_dissected = false;
            ie_dissect_result.reset();
            pending_alerts.clear();

            dot11d_country = "";

            wps_version = 0; 
            wps = DOT11_WPS_NO_WPS;
            wps_config_methods = 0;
            wps_manuf = "";
            wps_device_name = "";
            wps_model_name = "";
            wps_model_number = "";
            wps_serial_number = "";
            wps_uuid_e = "";
            broadcom_ie = false;
            wps_broadcom_uuid = false;

            mgt_reason_code = 0;

            ssid_len = 0;
            ssid_blank = 0;
            ssid_csum = 0;

            beacon_interval = 0;

            beacon_info = "";

            ccx_txpower = 0;
            cisco_client_mfp = false;

            new_device = false;
            new_adv_ssid = false;

            ietag_hash_map.clear();
            dot11d_country = "";
            ie_tags.reset();
            ie_tags_listed.clear();
            dot11d_vec.clear();

            qbss.reset();
            tx_power.reset();
            supported_channels.reset();
            chan_switch = dot11_chan_switch{};
            qbss_load = dot11_qbss_load{};
            dot11r_mobility.reset();
            dot11vht.reset();
            dot11ht.reset();
            owe_transition.reset();
            rsn.reset();
            mbssid.reset();
            droneid.reset();
            s1g.reset();
            s1g_operation.reset();
            csa.reset();

            airmax_ac.reset();
            airmax_m.reset();
            mikrotik.reset();

            basic_rates.clear();
            extended_rates.clear();
            mcs_rates.clear();

            bssid_dev.reset();
            source_dev.reset();
            dest_dev.reset();
            receive_dev.reset();
            transmit_dev.reset();

            bssid_dot11.reset();
            source_dot11.reset();
            dest_dot11.reset();
            receive_dot11.reset();
            transmit_dot11.reset();

            frame_uncut = false;
            mgmt_protected = false;
            action_parsed = false;
            action_category = 0;
            action_code = 0;
            auth_parsed = false;
            auth_alg = 0;
            auth_seq = 0;
            auth_status = 0;
            ie_walk_clean = false;
            ids_elements = {};
            ids_ssid = {};
            ids_ssid_count = 0;
            ids_unprot_ethertype.reset();
            ids_four_addr_eapol = false;
            ocb = false;
        }

        // Corrupt 802.11 frame
        int corrupt;
        // Captured shorter than it was sent; elements past the cut are unknown, not absent
        bool cut = false;

        // Offset to data components in frame
        unsigned int header_offset;

        ieee_80211_type type;
        ieee_80211_subtype subtype;

        // Reason code (disassociation, deauthentication); the algorithm number for authentication
        uint16_t mgt_reason_code;

        // Raw SSID
        std::string ssid;
        // Length of the SSID header field
        int ssid_len;
        // Is the SSID empty spaces?
        int ssid_blank;

        // Address set
        mac_addr source_mac;
        mac_addr dest_mac;
        mac_addr transmit_mac;
        mac_addr receive_mac;
        mac_addr bssid_mac;
        mac_addr other_mac;

        ieee_80211_disttype distrib;

        uint64_t cryptset;
        int decrypted; // Might as well put this in here?
        int fuzzywep;
        int fmsweak;

        // Was it flagged as ess? (ap)
        int ess;
        int ibss;

        // What channel does it report
        std::string channel;

        // Is this encrypted?
        int encrypted;
        int beacon_interval;

        uint16_t qos;

        // Some cisco APs seem to fill in this info field
        std::string beacon_info;

        uint64_t timestamp;
        int sequence_number;
        int frag_number;
        int fragmented;
        int retry;

        int duration;

        int datasize;

        uint32_t ssid_csum;
        uint32_t ietag_csum;
        // Multiple BSSID elements are left out of ietag_csum and summed here, 0 when absent
        uint32_t mbssid_csum;
        // The full IE tag dissector ran for this frame
        bool ie_dissected;
        // Its return value, for frames dissected through packet_dot11_ie_dissect_once; set
        // before a parse can fail, ie_dissected can't say whether the parsed IEs are usable
        std::optional<int> ie_dissect_result;

        // Alerts decided under device locks, raised once they're released
        dot11_pending_alert::queue pending_alerts;

        // Tupled hash map
        std::multimap<std::tuple<uint8_t, uint32_t, uint8_t>, size_t> ietag_hash_map;

        // Parsed IE tags, if we've parsed them
        dot11_ie ie_tags;

        using ie_tag_tuple = std::tuple<uint8_t, uint32_t, uint8_t>;
        std::vector<ie_tag_tuple> ie_tags_listed;

        std::string dot11d_country;
        std::vector<dot11_packinfo_dot11d_entry> dot11d_vec;

        // WPS information
        uint8_t wps_version;
        uint8_t wps;
        uint16_t wps_config_methods;
        // The field below is useful because some APs use
        // a MAC address with 'Unknown' OUI but will
        // tell their manufacturer in this field:
        std::string wps_manuf;
        // Some APs give out bogus information on these fields
        std::string wps_device_name;
        std::string wps_model_name;
        std::string wps_model_number;
        std::string wps_serial_number;
        std::string wps_uuid_e;

        // Broadcom SDK evidence for the BCMWPSMONITOR assessment: Broadcom's 9 byte
        // proprietary element, and the fixed UUID-E the SDK ships with
        bool broadcom_ie;
        bool wps_broadcom_uuid;

        // Direct kaitai structs pulled from the beacon
        dot11_ie_11_qbss qbss;
        dot11_ie_33_power tx_power;
        dot11_ie_37_csa csa;
        dot11_ie_36_supported_channels supported_channels;

        // Parsed for every frame by the dissector, unlike the IE tags above
        dot11_chan_switch chan_switch;
        dot11_qbss_load qbss_load;
        dot11_ie_54_mobility dot11r_mobility;
        dot11_ie_61_ht_op dot11ht;
        dot11_ie_192_vht_op dot11vht;
        dot11_ie_221_owe_transition owe_transition;
        dot11_ie_48_rsn rsn;
        dot11_ie_71_mbssid mbssid;

        dot11_s1g s1g;
        dot11_ie_232_s1g_operation s1g_operation;

        std::shared_ptr<dot11_ie_221_dji_droneid> droneid;

        // AirMAX payloads are only kept when they decrypt to the source MAC
        dot11_ie_221_ubnt_airmax_ac airmax_ac;
        dot11_ie_221_ubnt_airmax_m airmax_m;
        dot11_ie_221_mikrotik mikrotik;

        double maxrate;
        // 11g rates
        std::vector<std::string> basic_rates;
        std::vector<std::string> extended_rates;

        // 11n MCS rates
        std::vector<std::string> mcs_rates;

        unsigned int ccx_txpower;
        bool cisco_client_mfp;

        // Did we just create records for these?
        bool new_device;
        bool new_adv_ssid;

        std::shared_ptr<kis_tracked_device_base> source_dev;
        std::shared_ptr<kis_tracked_device_base> dest_dev;
        std::shared_ptr<kis_tracked_device_base> bssid_dev;
        std::shared_ptr<kis_tracked_device_base> receive_dev;
        std::shared_ptr<kis_tracked_device_base> transmit_dev;

        std::shared_ptr<dot11_tracked_device> source_dot11;
        std::shared_ptr<dot11_tracked_device> dest_dot11;
        std::shared_ptr<dot11_tracked_device> bssid_dot11;
        std::shared_ptr<dot11_tracked_device> receive_dot11;
        std::shared_ptr<dot11_tracked_device> transmit_dot11;

        // The frame was captured as long as it was sent
        bool frame_uncut;
        // A management frame with Protected set; its body is ciphertext and never read
        bool mgmt_protected;
        // Category and action code of an unprotected action frame
        bool action_parsed;
        uint8_t action_category;
        uint8_t action_code;
        // Algorithm, transaction sequence number and status of an unprotected authentication
        // frame, for the element walk gate, CLIENTREMOVAL and SAEOPENLOGIN
        bool auth_parsed;
        uint16_t auth_alg;
        uint16_t auth_seq;
        uint16_t auth_status;
        // The elements of the frame were walked and fill its body exactly, with no partial
        // element at the end and no parse error
        bool ie_walk_clean;
        // What the element walk of a (re)association request, beacon or probe response found
        dot11_ids::element_summary ids_elements;
        // A (re)association request's first and last SSID elements from the walk, and how many
        // there are, for ASSOCSSIDMISMATCH; a named SSID is hashed as ssid_csum is and made
        // printable.  The IE tag dissector stops at a bad element, the walk only after it
        struct ids_ssid_element {
            dot11_ids::assoc_ssid_name name = dot11_ids::assoc_ssid_name::missing;
            uint32_t csum = 0;
            std::string text;
        };
        std::array<ids_ssid_element, 2> ids_ssid;
        uint8_t ids_ssid_count;
        // The ethertype of an unprotected to-DS data frame UNPROTDATARSN looks at, when the
        // frame alone qualifies
        std::optional<uint16_t> ids_unprot_ethertype;
        // The frame alone qualifies for FOURADDREAPOL; the classifier picks its severity
        bool ids_four_addr_eapol = false;
        // Sent outside the context of a BSS (OCB, 802.11p): see dot11_its::is_ocb
        bool ocb = false;
};

class packet_filter_mac_addr;

// Addresses seen only in control frames with a known AP, waiting to be inferred as clients.
// Bounded; the least recently seen address is dropped when it's full.
class dot11_ctrl_candidates {
public:
    static constexpr size_t max_candidates = 4096;

    // Counts a frame; true once the address has enough frames over enough time, when it
    // also leaves the table so only one caller creates the device
    bool seen(const mac_addr& mac, time_t ts, unsigned int min_frames, time_t min_span) {
        std::lock_guard<std::mutex> lk(mutex);

        auto i = index.find(mac);

        if (i == index.end()) {
            if (lru.size() >= max_candidates) {
                index.erase(lru.back().mac);
                lru.pop_back();
                evicted++;
            }

            lru.push_front({mac, 0, ts, ts});
            i = index.emplace(mac, lru.begin()).first;
        } else {
            lru.splice(lru.begin(), lru, i->second);
        }

        auto& e = *i->second;
        e.count++;
        e.first = std::min(e.first, ts);
        e.last = std::max(e.last, ts);

        if (e.count < min_frames || e.last - e.first < min_span)
            return false;

        lru.erase(i->second);
        index.erase(i);
        promoted++;
        return true;
    }

    void stats(size_t& n, uint64_t& n_promoted, uint64_t& n_evicted) {
        std::lock_guard<std::mutex> lk(mutex);
        n = lru.size();
        n_promoted = promoted;
        n_evicted = evicted;
    }

private:
    struct entry {
        mac_addr mac;
        unsigned int count;
        time_t first;
        time_t last;
    };

    std::mutex mutex;
    std::list<entry> lru;
    std::unordered_map<mac_addr, std::list<entry>::iterator> index;
    uint64_t promoted = 0;
    uint64_t evicted = 0;
};

class kis_80211_phy : public kis_phy_handler, public time_tracker_event {
public:
    using ie_tag_tuple = std::tuple<uint8_t, uint32_t, uint8_t>;

    using ie48_rsn_cipher = dot11_ie_48_rsn::dot11_ie_48_rsn_rsn_cipher::rsn_cipher_type;
    using ie48_rsn_mgmt = dot11_ie_48_rsn::dot11_ie_48_rsn_rsn_management::rsn_management;
    using ie221_wfa_cipher = dot11_ie_221_wfa_wpa::wpa_v1_cipher::wfa_wpa_cipher_e;
    using ie221_wfa_mgmt = dot11_ie_221_wfa_wpa::wpa_v1_cipher::wfa_wpa_mgmt_e;

    // Stub
    ~kis_80211_phy();

    // Settings which change how much memory each device uses
    bool get_keep_ie_tags() const { return keep_ie_tags_per_bssid; }
    bool get_keep_eapol() const { return keep_eapol_packets; }
    bool get_11d_country_full() const { return process_11d_country_list; }
    bool get_view_accesspoints() const { return ap_view != nullptr; }
    bool get_fingerprint_devices() const { return fingerprint_devices; }
    bool get_ap_only_survey() const { return filter_survey_only; }
    std::shared_ptr<phy_80211_ssid_tracker> get_ssidtracker() const { return ssidtracker; }

    // Inherited functionality
    kis_80211_phy() :
        kis_phy_handler() { };

    // Build a strong version of ourselves
    virtual kis_phy_handler *create_phy_handler(int in_phyid) override {
        return new kis_80211_phy(in_phyid);
    }

    // Strong constructor
    kis_80211_phy(int in_phyid);

    using ie48_rsn_cipher_suite = dot11_ie_48_rsn::dot11_ie_48_rsn_rsn_cipher;
    using ie48_rsn_akm_suite = dot11_ie_48_rsn::dot11_ie_48_rsn_rsn_management;
    using ie221_wfa_suite = dot11_ie_221_wfa_wpa::wpa_v1_cipher;

    static uint64_t wpa_rsn_pairwise_conv(ie48_rsn_cipher cipher);
    static uint64_t wpa_rsn_group_conv(ie48_rsn_cipher cipher);
    static uint64_t wpa_rsn_auth_conv(ie48_rsn_mgmt cipher);

    static uint64_t wfa_pairwise_conv(ie221_wfa_cipher cipher);
    static uint64_t wfa_group_conv(ie221_wfa_cipher cipher);
    static uint64_t wfa_auth_conv(ie221_wfa_mgmt cipher);

    // The same for a whole suite selector, checking its OUI first
    static uint64_t wpa_rsn_pairwise_conv(const ie48_rsn_cipher_suite& suite);
    static uint64_t wpa_rsn_group_conv(const ie48_rsn_cipher_suite& suite);
    static uint64_t wpa_rsn_auth_conv(const ie48_rsn_akm_suite& suite);

    static uint64_t wfa_pairwise_conv(const ie221_wfa_suite& suite);
    static uint64_t wfa_group_conv(const ie221_wfa_suite& suite);
    static uint64_t wfa_auth_conv(const ie221_wfa_suite& suite);


    // Dot11 decoders, wep decryptors, etc
    int packet_wep_decryptor(kis_packet* in_pack);
    // Top-level dissector; decodes basic type and populates the dot11 packet
    int packet_dot11_dissector(kis_packet* in_pack);
    void hidedata_truncate(kis_packet* in_pack, const std::shared_ptr<kis_datachunk>& chunk,
            const std::shared_ptr<dot11_packinfo>& packinfo);

    // Thread assignment from the raw header, run before the packet is queued
    int packet_dot11_assign_thread(kis_packet *in_pack);
    // Expects an existing dot11 packet with the basic type intact, interprets
    // IE tags to the best of our ability
    int packet_dot11_ie_dissector(kis_packet* in_pack, dot11_packinfo* in_dot11info);
    // The IE dissector at most once per frame, keeping its result in the packinfo; running
    // it twice would raise its IE alerts twice
    int packet_dot11_ie_dissect_once(kis_packet* in_pack, dot11_packinfo* in_dot11info);

    // Collect the multiple BSSID elements of a beacon or probe response into
    // packinfo->mbssid, parsing the IE tags if needed; returns the number of truncated
    // elements
    unsigned int packet_dot11_parse_mbssid(kis_packet* in_pack, dot11_packinfo* packinfo);

    // Packet info for a hosted BSS: the transmitter's IE tags with the profile's inheritance
    // applied, addressed from the hosted BSSID; nullptr if the tags don't parse
    std::shared_ptr<dot11_packinfo> build_mbssid_packinfo(const dot11_packinfo *tx,
            const dot11_ie_71_mbssid::nontransmitted_profile& profile, const mac_addr& bssid);

    // Parse a list of IE tag tuples into a packinfo
    void packet_dot11_parse_ie_list(kis_packet* in_pack, dot11_packinfo* in_dot11info);

    // Special decoders, not called as part of a chain

    // Is packet a WPS M3 message?  Used to detect Reaver, etc
    int packet_dot11_wps_m3(const kis_packet* in_pack);

    // EAP-WSC (WPS) header of an unencrypted EAPOL data frame, for the fragment alerts
    struct wsc_frame_info {
        uint8_t eap_code = 0;
        bool wsc = false;
        uint8_t opcode = 0;
        bool more_fragments = false;
        bool has_message_length = false;
        uint16_t message_length = 0;
        size_t fragment_length = 0;
    };

    bool packet_dot11_wsc(const kis_packet* in_pack, wsc_frame_info& info);

    // Track WSC fragment reassembly per AP and station and look for attacks on it, and
    // for the zero length fragment that tells Broadcom's wps_monitor from hostapd
    void handle_wsc_fragments(kis_packet* in_pack, dot11_packinfo* dot11info);
    void handle_wsc_deauth(kis_packet* in_pack, dot11_packinfo* dot11info);
    void confirm_broadcom_wps(kis_packet* in_pack, dot11_packinfo* dot11info);

    // Is the packet a WPA handshake?  Return an eapol tracker element if so
    std::shared_ptr<dot11_tracked_eapol> packet_dot11_eapol_handshake(kis_packet* in_pack,
            dot11_tracked_device* dot11device);

    // static in case some other component wants to use it
    static std::shared_ptr<kis_datachunk> DecryptWEP(const std::shared_ptr<dot11_packinfo>& in_packinfo,
            const std::shared_ptr<kis_datachunk>& in_chunk,
            unsigned char *in_key, int in_key_len,
            unsigned char *in_id);

    // TODO - what do we do with the strings?  Can we make them phy-neutral?
    // int packet_dot11string_dissector(kis_packet *in_pack);

    // 802.11 packet classifier to common for the devicetracker layer
    static int packet_dot11_common_classifier(CHAINCALL_PARMS);

    // 802.11 virtual source scan classifier
    static int packet_dot11_scan_json_classifier(CHAINCALL_PARMS);

    // Per-device content filter, run before the loggers and streams
    static int packet_dot11_content_filter(CHAINCALL_PARMS);

    // GeoNetworking in OCB data frames (dot11.its.decode), into the ITS packet component
    static int packet_dot11_its_dissector(CHAINCALL_PARMS);

    static std::string crypt_to_string(uint64_t cryptset);
    static std::string crypt_to_simple_string(uint64_t cryptset);
    static uint64_t crypt_to_legacy_bitset(uint64_t cryptset);

    // time_tracker event handler
    virtual int timetracker_event(int eventid) override;

    // Restore stored dot11 records
    virtual void load_phy_storage(shared_tracker_element in_storage,
            shared_tracker_element in_device) override;

    // Convert a frequency in KHz to an IEEE 80211 channel name; MAY THROW AN EXCEPTION
    // if this cannot be converted or is an invalid frequency
    static std::string khz_to_channel(const double in_khz);

    const std::string dot11_wpa_handshake_event = "DOT11_WPA_HANDSHAKE";
    const std::string dot11_wpa_handshake_event_base = "DOT11_WPA_HANDSHAKE_BASEDEV";
    const std::string dot11_wpa_handshake_event_dot11 = "DOT11_WPA_HANDSHAKE_DOT11";

    const std::string dot11_new_ssid_device = "DOT11_NEW_SSID_BASEDEV";
    const std::string dot11_new_advertised_ssid = "DOT11_ADVERTISED_SSID";
    const std::string dot11_new_probed_ssid = "DOT11_PROBED_SSID";
    const std::string dot11_new_response_ssid = "DOT11_RESPONSE_SSID";

    // xxhash32 of every raw SSID byte, embedded NULs included, then the little-endian length;
    // the same value as streaming them through xx_hash_cpp, without allocating
    static size_t ssid_hash(std::string_view ssid, unsigned int ssid_len) {
        constexpr size_t max_inline = 256;

        if (ssid.length() > max_inline) {
            auto hash = xx_hash_cpp{};
            const uint32_t le_len = htole32(ssid_len);
            hash.update(ssid.data(), ssid.length());
            hash.update(&le_len, sizeof(le_len));
            return hash.hash();
        }

        uint8_t buf[max_inline + sizeof(uint32_t)];
        const uint32_t le_len = htole32(ssid_len);
        memcpy(buf, ssid.data(), ssid.length());
        memcpy(buf + ssid.length(), &le_len, sizeof(le_len));

        return htole32(XXH32(buf, ssid.length() + sizeof(le_len), 0));
    }

    // A C string stops at the first NUL; pass the whole tag
    static size_t ssid_hash(const char *ssid, unsigned int ssid_len) = delete;

    virtual bool device_is_a(const std::shared_ptr<kis_tracked_device_base>& dev) override;

    // Every 802.11 device update holds that device's lock
    virtual bool uses_device_locking() const override {
        return true;
    }

    std::shared_ptr<dot11_tracked_device> fetch_dot11_record(const std::shared_ptr<kis_tracked_device_base>& dev);

protected:
    std::shared_ptr<alert_tracker> alertracker;
    std::shared_ptr<packet_chain> packetchain;
    std::shared_ptr<time_tracker> timetracker;
    std::shared_ptr<device_tracker> devicetracker;
    std::shared_ptr<event_bus> eventbus;
    std::shared_ptr<entry_tracker> entrytracker;
    std::shared_ptr<stream_tracker> streamtracker;

    // Handle advertised SSIDs
    void handle_ssid(const std::shared_ptr<kis_tracked_device_base>& basedev,
            const std::shared_ptr<dot11_tracked_device>& dot11dev,
            const std::shared_ptr<kis_packet>& in_pack,
            const std::shared_ptr<dot11_packinfo>& dot11info);

    // A beacon or probe response naming an OCB station as its BSSID that the station didn't
    // send: the alerts on the frame's own content only, with nothing user-visible recorded on
    // the station
    void handle_named_ocb_ssid(const mac_addr& bssid, const std::shared_ptr<dot11_tracked_device>& dot11dev,
            const std::shared_ptr<kis_packet>& in_pack, const std::shared_ptr<dot11_packinfo>& dot11info);

    // Alerts on an advertised SSID's text: format strings, canaries, AirJack, APSPOOF rules
    void raise_ssid_text_alerts(const mac_addr& bssid, const std::string& ssid_s,
            const std::shared_ptr<kis_packet>& in_pack,
            const std::shared_ptr<dot11_packinfo>& dot11info);

    // A probe response from OUI 00:13:37 (the Karma tools)
    void raise_l33t_alert(const std::shared_ptr<kis_packet>& in_pack,
            const std::shared_ptr<dot11_packinfo>& dot11info);

    // A Broadcom SDK WPS identity (level 2, see handle_ssid)
    void raise_bcmwps_alert(const mac_addr& bssid, const std::string& ssid_s,
            const std::shared_ptr<kis_packet>& in_pack,
            const std::shared_ptr<dot11_packinfo>& dot11info);

    void handle_ssid_s1g(const std::shared_ptr<kis_tracked_device_base>& basedev,
            const std::shared_ptr<dot11_tracked_device>& dot11dev,
            const std::shared_ptr<kis_packet>& in_pack,
            const std::shared_ptr<dot11_packinfo>& dot11info);

    // Compare the frame's encryption with an SSID record's for the change alerts and record it
    void handle_ssid_crypt(const std::shared_ptr<kis_tracked_device_base>& basedev,
            const std::shared_ptr<dot11_advertised_ssid>& ssid,
            const std::shared_ptr<kis_packet>& in_pack,
            const std::shared_ptr<dot11_packinfo>& dot11info);

    // Karma / mana detection for a beacon or probe response handle_ssid fully parsed; called
    // under the BSSID's lock.  probe_ts is the newest directed probe for the SSID, or 0.
    void handle_karma(const std::shared_ptr<kis_tracked_device_base>& basedev,
            const std::shared_ptr<dot11_tracked_device>& dot11dev,
            const std::shared_ptr<kis_packet>& in_pack,
            const std::shared_ptr<dot11_packinfo>& dot11info,
            bool new_adv_ssid, time_t probe_ts);

    // An answer (probe response or unicast beacon) for the SSID hash, which isn't an ignored
    // SSID; also called for a probe response whose cached tags weren't parsed again
    void karma_answer(const std::shared_ptr<kis_tracked_device_base>& basedev,
            const std::shared_ptr<dot11_tracked_device>& dot11dev,
            const std::shared_ptr<kis_packet>& in_pack,
            const std::shared_ptr<dot11_packinfo>& dot11info,
            uint32_t hash, bool new_adv_ssid, time_t probe_ts);
    void raise_karma_alert(const std::shared_ptr<kis_tracked_device_base>& basedev,
            const std::shared_ptr<dot11_tracked_karma>& karma,
            const std::shared_ptr<kis_packet>& in_pack,
            const std::shared_ptr<dot11_packinfo>& dot11info,
            const dot11_karma::counts& c);

    // A broadcast beacon for the SSID: answers for it count as answered pool SSIDs while the
    // BSSID beacons a pool and are dropped otherwise, and it joins the BSSID's pool.  parsed
    // is false for a beacon whose tags weren't parsed again, which refreshes an SSID already
    // in the pool, and adds one back only when its SSID record, cached, may join a pool.
    void karma_broadcast_beacon(const std::shared_ptr<kis_tracked_device_base>& basedev,
            const std::shared_ptr<dot11_tracked_device>& dot11dev,
            const std::shared_ptr<kis_packet>& in_pack,
            const std::shared_ptr<dot11_packinfo>& dot11info,
            uint32_t ssid_hash, bool parsed, const dot11_advertised_ssid *cached = nullptr);

    // An SSID record which may join a pool at ts: broadcast-beaconed within the window, not
    // hidden or an ignored SSID
    bool karma_pool_eligible(const dot11_advertised_ssid& adv, time_t ts) const;

    // Calls fn(hash, record) for each advertised SSID of the BSSID which may join its pool at
    // ts (none for a hosted BSS), until fn returns false; the caller holds the device lock
    template<typename F>
    void karma_walk_pool_ssids(const std::shared_ptr<dot11_tracked_device>& dot11dev, time_t ts,
            F&& fn) const;

    // A BSSID without karma state beacons a pool: besides ssid_hash, three SSIDs beaconed in
    // two different seconds within the window of ts (a renamed AP has two), or 2 x min_pool
    // different SSIDs in all (a pool too big for its SSID map repeats none before they're
    // trimmed); the caller holds the device lock
    bool karma_pool_evident(const std::shared_ptr<dot11_tracked_device>& dot11dev, time_t ts,
            uint32_t ssid_hash) const;

    // Updates the counts of a BSSID's karma state and raises the alert once they're reached;
    // ts is the time the frame counts at (dot11_karma::state::frame_time), pool the state's
    // pool_count() for this frame, and evidence (an answer for an SSID it doesn't beacon, or a
    // bigger pool) moves first_time and last_time to ts
    void karma_evaluate(const std::shared_ptr<kis_tracked_device_base>& basedev,
            const std::shared_ptr<dot11_tracked_device>& dot11dev,
            const std::shared_ptr<dot11_tracked_karma>& karma,
            const std::shared_ptr<kis_packet>& in_pack,
            const std::shared_ptr<dot11_packinfo>& dot11info,
            time_t ts, dot11_karma::pool_size pool, bool evidence);

    bool karma_ignored_bssid(const mac_addr& mac) const;

    // Widens the karma state's first and last times of evidence to ts
    static void karma_mark_evidence(const std::shared_ptr<dot11_tracked_karma>& karma, time_t ts);

    // Shared sequence counter detection (DOT11KARMA reason 4): feeds a broadcast beacon's
    // sequence number to the streams; called with no device locks held
    void handle_seq_stream(const std::shared_ptr<kis_packet>& in_pack,
            const std::shared_ptr<dot11_packinfo>& dot11info);

    // Marks the BSSIDs of a report as karma suspects, one device lock at a time, tells the
    // stream tracker which devices took the report's id (frame capture time us), and raises
    // its alert with no locks held
    void seq_stream_report(const std::shared_ptr<kis_packet>& in_pack,
            const std::shared_ptr<dot11_packinfo>& dot11info, const dot11_seqstream::report& r, int64_t us);

    // Null when off.  seqstream_mutex is a leaf: never held with a device lock or while
    // taking another lock.
    std::unique_ptr<dot11_seqstream::tracker> seqstream;
    kis_mutex seqstream_mutex;

    // When the BSSID last answered probes for the SSID, if within the window of ts (a second
    // sighting of an SSID it beaconed once), or 0
    time_t karma_answered_at(const std::shared_ptr<dot11_tracked_device>& dot11dev,
            uint32_t ssid_hash, time_t ts) const;

    // Creates a BSSID's karma state, its pool seeded with the SSIDs it broadcast-beaconed
    // within the window of ts (a sane_time), other than skip_hash (the SSID of a unicast
    // beacon, which isn't broadcast).  The caller holds the device lock.
    std::shared_ptr<dot11_tracked_karma> karma_new_state(const std::shared_ptr<dot11_tracked_device>& dot11dev,
            time_t ts, std::optional<uint32_t> skip_hash = std::nullopt);

    // A DOT11DIRECTEDBEACON alert, taken under the BSSID's device lock and raised after it
    // is released
    struct directed_beacon_alert {
        mac_addr bssid, source, dest, other;
        std::string channel;
        uint16_t count = 0;
    };

    // Counts a beacon addressed to a single station; the caller holds the BSSID's device lock.
    // Returns the alert to raise once the lock is released.
    std::optional<directed_beacon_alert> directed_beacon_check(
            const std::shared_ptr<kis_tracked_device_base>& basedev,
            const std::shared_ptr<dot11_tracked_device>& dot11dev,
            const std::shared_ptr<kis_packet>& in_pack,
            const std::shared_ptr<dot11_packinfo>& dot11info);

    // Called with no device locks held; a rate limited alert is tried again on a later
    // directed beacon
    void raise_directed_beacon_alert(const std::shared_ptr<kis_tracked_device_base>& basedev,
            const std::shared_ptr<dot11_tracked_device>& dot11dev,
            const std::shared_ptr<kis_packet>& in_pack,
            const directed_beacon_alert& alert);

    // Create and update the BSSs a transmitting AP advertises in its multiple BSSID
    // elements; called with no device locks held
    void handle_mbssid(const std::shared_ptr<kis_packet>& in_pack,
            const std::shared_ptr<dot11_packinfo>& dot11info);

    // Check the channel switch announcement of a beacon, probe response or action frame
    // for floods and spoofing; called for every frame, since handle_ssid skips identical IE tags
    void handle_chan_switch(const std::shared_ptr<kis_tracked_device_base>& bssid_dev,
            const std::shared_ptr<dot11_tracked_device>& bssid_dot11,
            const std::shared_ptr<kis_packet>& in_pack,
            const std::shared_ptr<dot11_packinfo>& dot11info);

    // Handle probed SSIDs
    void handle_probed_ssid(const std::shared_ptr<kis_tracked_device_base>& basedev,
            const std::shared_ptr<dot11_tracked_device>& dot11dev,
            const std::shared_ptr<kis_packet>& in_pack,
            const std::shared_ptr<dot11_packinfo>& dot11info);

    // Adds a duplicate data frame's source to the seen-by of the existing devices its
    // original updated; called with no device locks held
    void handle_duplicate_data(const std::shared_ptr<kis_packet>& in_pack,
            const dot11_packinfo *dot11info);

    // The common update of a device from a frame its 802.11 update doesn't handle (duplicates,
    // control frames); with UCD_UPDATE_FREQUENCIES the channel follows the frequency it sets, as
    // in that update.  Called with no device locks held.
    void update_radio_device(const mac_addr& mac, const std::shared_ptr<kis_packet>& in_pack,
            unsigned int flags, const std::string& basic_type);

    // The transmitter of an OCB frame, locked by the caller: an OCB station with the frame's
    // signal, frequency, location and seen-by, and its GeoNetworking decode, unless
    // dot11_its::ocb_allowed refuses it (then the device is unchanged and the OCB spoof alert
    // is queued); view_flags is UCD_UPDATE_DEFER_VIEWS when the caller updates the views
    void handle_ocb_source(const std::shared_ptr<kis_tracked_device_base>& dev,
            const std::shared_ptr<dot11_tracked_device>& dot11,
            const std::shared_ptr<kis_packet>& in_pack, dot11_packinfo *dot11info,
            unsigned int view_flags);

    // A duplicate OCB data frame or Timing Advertisement: the same guard decides whether its
    // signal and seen-by go to the existing source device; called with no device locks held
    void handle_ocb_duplicate(const std::shared_ptr<kis_packet>& in_pack,
            const dot11_packinfo *dot11info);

    // The receiver of a unicast OCB frame, locked by the caller: an OCB station too, under the
    // same guard, without the frame's signal
    void handle_ocb_dest(const std::shared_ptr<kis_tracked_device_base>& dev,
            const std::shared_ptr<dot11_tracked_device>& dot11);

    // Count control frames on the known devices they name, and the stations an AP is
    // seen with only in control frames; a duplicate only refreshes inferred clients.
    // Called with no device locks held
    void handle_control_activity(const std::shared_ptr<kis_packet>& in_pack,
            const dot11_packinfo *dot11info);

    // Keeps an inferred client current from a control frame naming it; only the frames it
    // sent carry its signal.  Called with no device locks held.
    void refresh_inferred_client(const std::shared_ptr<kis_tracked_device_base>& dev,
            const std::shared_ptr<kis_packet>& in_pack, const mac_addr& mac, bool sent);

    // Creates a device for a station seen only in control frames with an AP, and links it to
    // the AP as a client.  Called with no device locks held.
    void promote_inferred_client(const std::shared_ptr<kis_packet>& in_pack, const mac_addr& mac,
            bool sent, const std::shared_ptr<kis_tracked_device_base>& ap_dev, const mac_addr& ap_mac);

    // Link the randomized addresses one client cycles through, by matching probe
    // requests; called with no device locks held
    void handle_randomized_alias(const std::shared_ptr<kis_tracked_device_base>& basedev,
            const std::shared_ptr<dot11_tracked_device>& dot11dev,
            const std::shared_ptr<kis_packet>& in_pack,
            const std::shared_ptr<dot11_packinfo>& dot11info);

    // Map a device as a client of an access point, fill in any data in the
    // per-client records.  With existing_only, only update a client record that
    // already exists and never create one.
    void process_client(const std::shared_ptr<kis_tracked_device_base>& bssiddev,
            const std::shared_ptr<dot11_tracked_device>& bssiddot11,
            const std::shared_ptr<kis_tracked_device_base>& clientdev,
            const std::shared_ptr<dot11_tracked_device>& clientdot11,
            const std::shared_ptr<kis_packet>& in_pack,
            const std::shared_ptr<dot11_packinfo>& dot11info,
            const std::shared_ptr<kis_data_packinfo>& pack_datainfo,
            bool existing_only = false);

    // Whether the BSS advertises MFP capable for the SSID a client asked for, from the
    // advertised or responded SSID of that name, or else a hidden SSID's last beacon.
    // The caller holds the BSSID's device lock.
    bool bss_mfp_capable(const std::shared_ptr<dot11_tracked_device>& bssiddot11, uint32_t ssid_csum);

    // Raises the alerts the packet's processing left in dot11info->pending_alerts; called
    // with no device locks held
    void raise_pending_alerts(const std::shared_ptr<kis_packet>& in_pack, dot11_packinfo* dot11info);
    void raise_client_removal(const std::shared_ptr<kis_packet>& in_pack, const dot11_packinfo *dot11info,
            const dot11_pending_alert::entry& a);
    void raise_sae_assoc_nomfp(const std::shared_ptr<kis_packet>& in_pack, const dot11_packinfo *dot11info,
            const dot11_pending_alert::entry& a);
    void raise_ocb_spoof(const std::shared_ptr<kis_packet>& in_pack, const dot11_packinfo *dot11info,
            const dot11_pending_alert::entry& a);
    void raise_its_unsigned(const std::shared_ptr<kis_packet>& in_pack, const dot11_packinfo *dot11info,
            const dot11_pending_alert::entry& a);
    void raise_sae_open_login(const std::shared_ptr<kis_packet>& in_pack, const dot11_packinfo *dot11info,
            const dot11_pending_alert::entry& a);
    void raise_assoc_ssid_mismatch(const std::shared_ptr<kis_packet>& in_pack, const dot11_packinfo *dot11info,
            const dot11_pending_alert::entry& a);
    void raise_adhoc_conflict(const std::shared_ptr<kis_packet>& in_pack, const dot11_packinfo *dot11info,
            const dot11_pending_alert::entry& a);

    // Records the role the frame showed for its BSSID and queues ADHOCCONFLICT when it changed;
    // caller holds the BSSID device
    void note_adhoc_conflict_role(dot11_packinfo *dot11info, dot11_adhoc_conflict::role seen);

    // SAEnguine single-frame checks (phy_80211_associds.h).  The dissector runs them with no
    // device lock held, on frames whose FCS isn't known to be bad.
    enum class ids_ie_frame : uint8_t { assoc_request, authentication, assoc_response };

    // body: the unprotected action frame body, from the category on
    void check_ids_action(kis_packet *in_pack, const dot11_packinfo *packinfo,
            std::string_view body, const dot11_ids::frame_lengths& frame);
    // len_fault: MTWIFIACTIONLEN's fault, named when this raises in its place
    void raise_unprot_robust_action(kis_packet *in_pack, const dot11_packinfo *packinfo,
            uint8_t category, uint8_t action, const dot11_ids::action_result& len_fault);
    // walk: the frame's elements, whose views point into the packet
    void check_ids_elements(kis_packet *in_pack, dot11_packinfo *packinfo,
            const dot11_ids::ie_walk& walk, ids_ie_frame kind);
    struct owe_point_verdict {
        uint16_t group;
        dot11_ids::owe_point_fault fault;
    };
    // OWEDHBADPOINT's verdict on up to two keys of one (re)association request (from
    // dot11_ids::scan_owe_dh): the first fault, or nothing when the keys are fine or weren't
    // checked.  The curve checks take one unit of the capture source's budget of
    // owe_point_checks requests a wall second; no device lock held
    std::optional<owe_point_verdict> owe_dh_point_verdict(const kis_packet *in_pack,
            std::span<const dot11_ids::owe_dh_key> keys);
    // The checks each source's budget skipped since the last call; pending alert timer only
    void log_owe_point_skips();
    // several: text naming the element count, when the frame carries more than one
    void raise_owe_dh_point(kis_packet *in_pack, const dot11_packinfo *packinfo, uint16_t group,
            dot11_ids::owe_point_fault fault, std::string_view frame_name, const censor::marked_string& several);
    // MULTIAKMASSOC once check_multi_akm found a several-AKM list, for the RSN element of a
    // (re)association request (owe_dh: whether it carries an OWE Diffie-Hellman element, when
    // that's known) or the key data of message 2 (m2, with its key information); takes the
    // alert tracker's lock only then
    void raise_multi_akm(kis_packet *in_pack, const dot11_packinfo *packinfo, const dot11_ids::rsn_summary& rsn,
            const dot11_ids::multi_akm_check& c, std::string_view frame_name, std::optional<bool> owe_dh,
            const dot11_ids::m2_multi_akm *m2, uint16_t m2_key_info);
    void check_ids_fragment(kis_packet *in_pack, const dot11_packinfo *packinfo,
            const dot11_ids::data_fragment& frag);
    // BADFIXLENIE for an HT Operation element that isn't 22 bytes
    void raise_bad_ht_op_len(kis_packet *in_pack, const dot11_packinfo *packinfo, uint8_t len);
    // EAPOLSTAINVALID, for an unprotected 3-address data frame to a beaconing BSSID from a
    // sender that doesn't beacon; called with no device lock held
    void check_eapol_sta_invalid(kis_packet *in_pack, const dot11_packinfo *packinfo);
    // MULTIAKMASSOC for the RSN element in an unprotected message 2 a station sends its AP, for
    // a 3-address to-DS data frame; called with no device lock held, whatever
    // EAPOLSTAINVALID does
    void check_ids_eapol_m2(kis_packet *in_pack, const dot11_packinfo *packinfo);
    // An unprotected data frame, body as captured: sets ids_four_addr_eapol for FOURADDREAPOL,
    // and with dot11.ids.unprot_data ids_unprot_ethertype for UNPROTDATARSN; no device lock held
    void check_ids_unprotected_data(dot11_packinfo *packinfo, std::string_view body,
            const dot11_frame_control& fc);
    // FOURADDREAPOL, high when address 4 is a known client of address 1; no device lock held
    void raise_four_addr_eapol(kis_packet *in_pack, const dot11_packinfo *packinfo, bool known_client);
    // UNPROTDATARSN, once the classifier found the BSS beacons RSN; no device lock held
    void raise_unprot_data_rsn(kis_packet *in_pack, const dot11_packinfo *packinfo);

    // Whether the capture validated the frame's FCS, for the text of the alerts above
    static std::string_view ids_fcs_text(const kis_packet *in_pack);

    // What the BSS advertises (bss_sec), from an uncut beacon or probe response with a clean
    // element walk; caller holds the BSSID's device lock
    void update_bss_profile(const std::shared_ptr<dot11_tracked_device>& dot11dev,
            const dot11_packinfo *dot11info);
    // CLIENTREMOVAL for a client's own authentication frame, WPSASSOCBYPASS and SAEASSOCNOMFP
    // for its (re)association request; called by process_client under the BSSID and client
    // pair lock, and queues the alerts on dot11info.  bss is the BSSID's bss_sec
    void check_ids_client_mgmt(const std::shared_ptr<dot11_tracked_device>& bssiddot11,
            dot11_packinfo *dot11info);
    void check_ids_client_auth(uint16_t bss, dot11_packinfo *dot11info);
    void check_ids_wps_assoc(uint16_t bss, dot11_packinfo *dot11info);
    void check_ids_sae_assoc(uint16_t bss, dot11_packinfo *dot11info);
    // SAEOPENLOGIN: keeps the client record's authentication and request times, on the source
    // pass (the client's frames) and the destination pass (the AP's authentication frames),
    // and queues the alert for the client's request; under the pair lock like
    // check_ids_client_mgmt
    void track_sae_login(uint16_t bss, dot11_client& client_record, const kis_packet *in_pack,
            dot11_packinfo *dot11info, bool from_client);
    // ASSOCSSIDMISMATCH for the client's (re)association request; under the pair lock.
    // other_bss: the client has records for other BSSIDs; first_frame: this request made its
    // record for this one
    void check_ids_assoc_ssid(const std::shared_ptr<dot11_tracked_device>& bssiddot11,
            dot11_packinfo *dot11info, bool other_bss, bool first_frame);
    // False when the queue was full and the alert dropped
    bool queue_pending_alert(dot11_packinfo *dot11info, const dot11_pending_alert::entry& e);

    // A broadcast DHCP offer or ACK names its client only in chaddr
    void process_broadcast_dhcp_lease(const std::shared_ptr<dot11_packinfo>& dot11info,
            const std::shared_ptr<kis_data_packinfo>& pack_datainfo);

    void process_wpa_handshake(const std::shared_ptr<kis_tracked_device_base>& bssid_dev,
            const std::shared_ptr<dot11_tracked_device>& bssid_dot11,
            const std::shared_ptr<kis_tracked_device_base>& dest_dev,
            const std::shared_ptr<dot11_tracked_device>& dest_dot11,
            const std::shared_ptr<kis_packet>& in_pack,
            const std::shared_ptr<dot11_packinfo>& dot11info);

    void generate_handshake_pcap(std::shared_ptr<kis_net_beast_httpd_connection> con,
            const std::shared_ptr<kis_tracked_device_base>& dev,
            const std::shared_ptr<dot11_tracked_device>& dot11dev,
            mac_addr target_mac, std::string mode);

    int dot11_device_entry_id;

    int load_wepkeys();

    // Packet components
    int pack_comp_80211, pack_comp_basicdata, pack_comp_mangleframe,
        pack_comp_checksum, pack_comp_linkframe,
        pack_comp_decap, pack_comp_datapayload, pack_comp_json,
        pack_comp_remoteid, pack_comp_datasrc;

    // Do we do any data dissection or do we hide it all (legal safety
    // cutout)
    int dissect_data;

    // Data frames this filter blocks (by source, destination, network or transmitter) are
    // cut to their 802.11 headers before they are logged or streamed, like dot11.hide_data does
    // for every data frame
    std::shared_ptr<packet_filter_mac_addr> content_filter;

    // SSID regex filter; like the canary map and IE fingerprint lists, filled at startup
    // and read without locking by packet threads
    std::shared_ptr<tracker_element_vector> ssid_regex_vec;
    int ssid_regex_vec_element_id;

    // AP canary rules by name, as configured
    std::shared_ptr<tracker_element_string_map> ssidcanary_map;
    int ssidcanary_map_element_id;

    // The same canary rules with each regex compiled once under the regex limits (empty
    // without PCRE); filled at startup in rule order and read without locking by packet threads
    struct ssid_canary {
        std::string name;
        std::string regex;
        std::optional<kis_regex::bounded_regex> re;
    };
    std::vector<ssid_canary> ssid_canaries;

    // Dissector alert references
    int alert_msfbcomssid_ref, alert_msfdlinkrate_ref, alert_msfnetgearbeacon_ref,
        alert_longssid_ref, alert_disconinvalid_ref, alert_deauthinvalid_ref,
        alert_wmm_ref, alert_nonce_zero_ref, 
        alert_nonce_duplicate_ref, alert_11kneighborchan_ref, alert_probechan_ref,
        alert_rtlwifi_p2p_ref, alert_deauthflood_ref, alert_noclientmfp_ref,
        alert_rtl8195_vdoo_ref, alert_vdoo_2020_27301_ref, alert_vdoo_2020_27302_ref,
        alert_dot11_csa_ch14_ref;

    // SAEnguine mt_wifi frame shape alerts
    int alert_mtwifi_actionlen_ref, alert_mtwifi_ielen_ref, alert_mtwifi_frag_ref,
        alert_eapolstainvalid_ref, alert_unprotrobustaction_ref;
    // SAEnguine association request alerts
    int alert_wpsassocbypass_ref, alert_oweassoccrash_ref, alert_saeassocnomfp_ref;
    // PiSKuit association request alerts
    int alert_multiakmassoc_ref, alert_owedhbadpoint_ref, alert_saeopenlogin_ref, alert_assocssidmismatch_ref;
    // SAEnguine authentication alert
    int alert_clientremoval_ref;
    // SAEnguine data and spectrum management alerts
    int alert_fouraddreapol_ref, alert_unprotdatarsn_ref, alert_radarreport_ref;
    // dot11.ids.unprot_data: UNPROTDATARSN, off by default
    bool ids_unprot_data = false;

    // Map of wepkeys to BSSID (or bssid masks); filled at startup and read without locking
    // by packet threads, so it must not change once packets are being processed
    std::map<mac_addr, std::unique_ptr<dot11_wep_key>> wepkeys;

    // Generated WEP identity / base
    unsigned char wep_identity[256];

    // Tracker alert references
    int alert_chan_ref, alert_bcastdcon_ref, alert_airjackssid_ref,
        alert_wepflap_ref, alert_dhcpname_ref, alert_dhcpos_ref, alert_adhoc_ref,
        alert_ssidmatch_ref, alert_ssidcanary_ref, alert_dot11d_ref, alert_beaconrate_ref,
        alert_cryptchange_ref, alert_wpsbrute_ref, 
        alert_l33t_ref, alert_tooloud_ref, alert_atheros_wmmtspec_ref,
        alert_atheros_rsnloop_ref, alert_bssts_ref, alert_qcom_extended_ref,
        alert_bad_fixlen_ie, alert_formatstring_ref, alert_dot11_csa_flood_ref,
        alert_dot11_csa_spoof_ref,
        alert_bcmwps_ref, alert_wpsfraglen_ref, alert_wpsfragprobe_ref, alert_mbssid_ref,
        alert_mbssid_excess_ref, alert_karma_ref, alert_directed_beacon_ref;

    // Entries kept from each dot11_*_ignore_bssids option
    static constexpr size_t max_ignore_bssids = 256;

    // Reads a dot11_*_ignore_bssids option, reporting bad entries
    static std::vector<mac_addr> fetch_ignore_bssids(const std::string& option);

    // Karma / mana detection; settings are fixed at startup
    bool karma_detect;
    dot11_karma::params karma_params;
    // BSSIDs (or masks) which answer for several SSIDs they don't beacon, such as old
    // multi-SSID access points
    std::vector<mac_addr> karma_ignore_bssids;
    std::shared_ptr<device_tracker_view> karma_view;

    // Directed beacon detection; settings are fixed at startup
    unsigned int directed_beacon_min = dot11_directed_beacon::default_min_count;
    std::vector<mac_addr> directed_beacon_ignore_bssids;

    // Most hosted BSSs taken from one frame; real APs host far fewer
    static constexpr size_t mbssid_max_hosted = 64;

    // EAP-WSC fragment reassembly per AP and station; only WSC frames touch it, and it is
    // bounded in size and age
    struct wsc_frag_state {
        uint16_t declared = 0;
        size_t seen = 0;
        time_t last = 0;
        // A zero length first fragment was sent and the AP hasn't answered yet
        bool probe_pending = false;
    };

    kis_mutex wsc_frag_mutex;
    std::map<std::pair<mac_addr, mac_addr>, wsc_frag_state> wsc_frag_map;

    bool link_randomized;
    std::unique_ptr<randomized_alias_linker> alias_linker;

    bool track_control;

    // dot11.dhcp_names: name non-AP devices from the hostname in their own DHCP DISCOVERs
    bool dhcp_names = true;

    // Inferring clients from control frames: off by default, and only with track_control
    bool infer_clients;
    unsigned int infer_min_frames;
    time_t infer_min_span;
    dot11_ctrl_candidates ctrl_candidates;
    device_display_type devtype_inferred_client;

    int signal_too_loud_threshold;

    // Most advertised, responded and probed SSIDs kept per device, each; the one seen longest
    // ago makes room for a new one.  0 keeps them all.
    size_t max_device_ssids;

    // An SSID seen this recently (capture time) isn't dropped for a new one; a device cycling
    // through more names than the list holds would otherwise replace one with every frame
    static constexpr time_t device_ssid_min_idle = 60;

    // Makes room in a full SSID map of a device for a new SSID seen at ts, dropping the one
    // seen longest ago if it's been idle at least min_idle; false if there's no room.  Probed
    // maps hold probed SSID records, the others advertised SSID records.  Caller holds the
    // device lock.
    bool trim_device_ssids(const std::shared_ptr<dot11_tracked_device>& dot11dev,
            const std::shared_ptr<tracker_element_hashkey_map>& ssid_map, time_t ts,
            bool probed = false, time_t min_idle = device_ssid_min_idle);

    // Do we time out components of devices?
    int device_idle_expiration;
    int device_idle_timer;
    unsigned int device_idle_min_packets;

    // Do we track non-AP devices?
    bool filter_survey_only;

    // Do we process 11d country vectors?
    bool process_11d_country_list;

    // IE fingerprinting lists
    std::vector<ie_tag_tuple> beacon_ie_fingerprint_list;
    std::vector<ie_tag_tuple> probe_ie_fingerprint_list;

    // AP view
    std::shared_ptr<device_tracker_view> ap_view;

    // SSID tracker subsystem
    std::shared_ptr<phy_80211_ssid_tracker> ssidtracker; 

    // bssts time for grouping, in usec
    uint64_t bss_ts_group_usec;

    // Do we store the last beaconed tags in the ssid record?
    bool keep_ie_tags_per_bssid;

    // Do we keep WPA packets?
    bool keep_eapol_packets;

    bool fingerprint_devices;

    // Do we only get signal from beacons?
    bool signal_from_beacon;

    // Hold the device list for the whole of each packet, as before per-device locking
    bool global_device_lock;

    // Do we associate devices by bssts?
    bool associate_by_bssts;

    device_display_type devtype_adhoc;
    device_display_type devtype_ap;
    device_display_type devtype_client;
    device_display_type devtype_wds_dev;
    device_display_type devtype_wds;
    device_display_type devtype_wds_ap;
    device_display_type devtype_bridged;
    device_display_type devtype_device;
    device_display_type devtype_ocb;

    std::shared_ptr<dot11_tracked_device> dot11_builder;

    // Per-client rate history (dot11.rate_history.enabled), off by default and with tracker.devices.rrds=false;
    // clients past the cap get none until the timer frees the least recently active ones
    static constexpr size_t rate_history_default_clients = 5000;
    static constexpr size_t rate_history_max_clients_limit = 1'000'000;
    static constexpr time_t rate_history_cap_log_s = 3600;
    // Holder list entries per client slot, about 80 bytes each with the spare buffer; above 1
    // so a full list always prunes to below its reserve
    static constexpr size_t rate_history_holders_per_client = 2;
    static_assert(rate_history_holders_per_client >= 2);

    bool rate_history = false;
    size_t rate_history_max_clients = rate_history_default_clients;
    int rate_history_timer = -1;
    // Set by the packet path, logged and reclaimed from the timer
    std::atomic<bool> rate_history_refused{false};
    std::atomic<bool> rate_history_refused_unlogged{false};
    std::atomic<bool> rate_history_refused_reclaim{false};
    time_t rate_history_last_cap_log = 0;
    std::atomic<uint64_t> rate_history_evicted{0};

    // Pending alerts dropped on a full queue, counted by the packet path and logged from
    // the timer (pending_alert_drops_logged is only touched there)
    std::atomic<uint64_t> pending_alert_drops{0};
    uint64_t pending_alert_drops_logged = 0;
    int pending_alert_timer = -1;

    // dot11.ids.owe_point_checks: requests whose OWE public keys are curve checked a wall
    // second per capture source, 0 for none; above one channel's airtime of OWE requests
    // (about 4000 a second)
    static constexpr uint32_t owe_point_checks_default = 5000;
    static constexpr uint32_t owe_point_checks_max = 100'000;
    uint32_t owe_point_checks = owe_point_checks_default;
    // OWEDHBADPOINT can fire at all (alert rates are fixed when it's activated)
    bool owe_point_alert_live = true;
    // Per-source budgets; skipped checks are counted by the packet path and logged from the
    // pending alert timer
    dot11_ids::owe_point_budgets owe_point_budgets;
    // The source each budget slot was claimed for, for the log.  Written once per slot by the
    // packet path, read by the timer; no other lock is held with it
    kis_mutex owe_point_labels_mutex;
    std::array<std::string, dot11_ids::owe_point_budgets::slot_count> owe_point_labels;

    // Clients holding a history.  Lock order: device lock -> holders mutex (update_rate_history
    // adds under the device pair lock); the reclaim never holds both.
    kis_mutex rate_history_holders_mutex;
    dot11_rate_holders<device_key> rate_history_holders;

    struct rate_history_series_ids {
        int start, step, frames, mean_kbps, max_kbps, mode, mcs, nss, bw_mhz, ru_code, gi_ns;
    };

    struct rate_history_ids {
        int server_time, uplink, downlink;
        int last_time, minute, hour, late, future, invalid, unrated;
        rate_history_series_ids series;
        int enabled, clients, max_clients, cap_reached, evicted;
    } rate_history_fields{};

    void register_rate_history();

    // Counts a data frame in the client's history; under the device pair lock of process_client
    void update_rate_history(const std::shared_ptr<kis_tracked_device_base>& bssiddev,
            const std::shared_ptr<kis_tracked_device_base>& clientdev,
            const std::shared_ptr<dot11_tracked_device>& clientdot11,
            const std::shared_ptr<kis_packet>& in_pack,
            const std::shared_ptr<dot11_packinfo>& dot11info);

    // After a client was refused a history, frees those of the least recently active clients; from the
    // timer, holding no device lock
    void reclaim_rate_history();

    std::shared_ptr<tracker_element_map> rate_history_direction(int id, const dot11_rate_history& h);
    std::shared_ptr<tracker_element> rate_history_endpoint(std::shared_ptr<kis_net_beast_httpd_connection> con);
    std::shared_ptr<tracker_element> rate_history_status();

    // ITS-G5 stations (phy_80211_its.cc)
    int pack_comp_its = -1;
    int its_device_entry_id = -1;
    std::shared_ptr<dot11_its_station> its_builder;
    // Indexed by dot11_its::device_kind
    std::array<device_display_type, dot11_its::device_kind_count> devtype_its;
    bool its_decode = false;
    bool its_reported_location = false;
    bool its_alert_unsigned = false;
    std::shared_ptr<device_tracker_view> its_view;
    int alert_ocb_spoof_ref = -1;
    int alert_its_unsigned_ref = -1;

    // OCB frames whose transmitter the OCB guard refused; packet threads count, the status
    // endpoint reads
    std::atomic<uint64_t> its_ignored_infra{0};
    // ITS stations dropped when their address later showed AP, client, WDS, ad-hoc or bridged
    // evidence
    std::atomic<uint64_t> its_revoked{0};

    struct its_status_ids {
        int status, decode, ignored_infra, revoked;
        int hazards_max, hazards_active, hazards_refused, hazards_evicted, hazards_stale, hazards_future,
            hazards_older, hazards_unmatched, hazard_events_dropped;
    } its_status_fields{};

    void register_its();

    // The GeoNetworking packet of an OCB frame from a transmitter the OCB guard allowed: its
    // its.device, ITS type and reported location, and the unsigned message alert queued; under
    // the caller's device lock
    void handle_its_source(const std::shared_ptr<kis_tracked_device_base>& dev,
            const std::shared_ptr<dot11_tracked_device>& dot11,
            const std::shared_ptr<kis_packet>& in_pack, dot11_packinfo *dot11info);

    // A DENM of the station's own into its.device.last_denm, when it's at least as new as the
    // one there; under the caller's device lock
    void update_its_denm(const std::shared_ptr<dot11_its_station>& station,
            const dot11_its::pdu_summary& d, uint64_t pkt_usec, time_t pkt_sec);

    // Queues DOT11ITSUNSIGNED for a station's own unsigned message, once per station and with
    // retries a second apart while it's rate limited; under the caller's device lock
    void check_its_unsigned(const std::shared_ptr<dot11_its_station>& station,
            const dot11_its::pdu_summary& pdu, dot11_packinfo *dot11info);

    // An OCB frame the guard refused: counted, and the spoof alert queued when the address
    // belongs to an AP, client, WDS peer or bridged device; under the caller's device lock
    void refuse_ocb_source(const std::shared_ptr<kis_tracked_device_base>& dev,
            const std::shared_ptr<dot11_tracked_device>& dot11, dot11_packinfo *dot11info);

    // An ITS station whose address has since shown a role the OCB guard refuses (its frames
    // came first, so they may have been spoofed): its ITS type, its.device and reported
    // location are dropped, its views updated and the spoof alert queued (when there's a
    // dot11info to queue it on).  Run on every device a frame touched, after its roles are
    // set, under the caller's device lock.
    void revoke_its_station(const std::shared_ptr<kis_tracked_device_base>& dev,
            const std::shared_ptr<dot11_tracked_device>& dot11, dot11_packinfo *dot11info);

    std::shared_ptr<tracker_element> its_status();

    // DENM hazard warnings by actionId (dot11.its.hazards_max; none when 0).  its_hazard_mutex is
    // a leaf: the packet path takes it under a device lock, the timer, endpoint and status alone;
    // nothing else is locked, allocated as tracked elements or published while it's held.
    kis_mutex its_hazard_mutex;
    std::unique_ptr<its_hazard::table<device_key>> its_hazards;
    int its_hazard_timer = -1;
    int its_hazard_entry_id = -1;
    std::shared_ptr<dot11_its_hazard> its_hazard_builder;
    // The table's clock when it was last moved or read (written under its_hazard_mutex): lets the
    // packets that would barely move it skip the lock
    std::atomic<uint64_t> its_clock_seen{0};
    // The timer's drain buffer, kept so draining doesn't allocate
    std::vector<its_hazard::event<device_key>> its_hazard_events;

    static constexpr const char *its_hazard_event = "DOT11_ITS_HAZARD";
    static constexpr uint64_t its_clock_step_usec = 10 * its_hazard::usec_per_ms;
    // Table entries the hazards endpoint looks at per lock
    static constexpr size_t its_hazard_chunk = 256;

    void register_its_hazards();

    // A station's own DENM into the warning table; under the caller's device lock
    void apply_its_hazard(const std::shared_ptr<kis_tracked_device_base>& dev,
            const its_gn::result& gn, const dot11_its::pdu_summary& pdu, uint64_t pkt_usec,
            uint8_t station_type);

    // Any accepted ITS packet moves the ITS clock
    void advance_its_clock(uint64_t pkt_usec);
    // The ITS clock now, corrected if wall time stepped back (each second by the timer, as the
    // packets it would stop from moving the clock skip the lock); under its_hazard_mutex
    uint64_t sync_its_clock();

    // The timer: expiry on the ITS clock, then the queued events published with no lock held
    void its_hazard_tick();

    std::shared_ptr<dot11_its_hazard> make_its_hazard(const its_hazard::hazard<device_key>& h);
    std::shared_ptr<tracker_element> its_hazards_endpoint();

    // The monotonic minute (plus 1) of the last low-severity MULTIAKMASSOC, one a minute
    std::atomic<uint64_t> multiakm_low_minute{0};

    // SSID matches against the apspoof and canary regexes that hit the regex limits, logged
    // by regex_skip_timer (-1 without rules)
    kis_regex::skip_log apspoof_skips;
    kis_regex::skip_log canary_skips;
    int regex_skip_timer = -1;
    void log_regex_skips();

    // Whether a canary rule's regex matches an SSID
    bool canary_match(const ssid_canary& c, std::string_view ssid) {
        return c.re && kis_regex::match_packet_text(*c.re, ssid, canary_skips);
    }
};

struct pcapng_phy80211_accept_ftor {
    pcapng_phy80211_accept_ftor(mac_addr in_mac) :
		mac{in_mac} {
            const auto packetchain = Globalreg::fetch_mandatory_global_as<packet_chain>();
			pack_comp_80211 = packetchain->register_packet_component("PHY80211");
        }

    bool operator()(const std::shared_ptr<kis_packet>& in_pack) {
		const auto dot11info = in_pack->fetch<dot11_packinfo>(pack_comp_80211);

		if (dot11info == nullptr)
			return false;

		if (dot11info->bssid_mac == mac)
			return true;

		return false;
    }

	int pack_comp_80211;
	mac_addr mac;
};


#endif
