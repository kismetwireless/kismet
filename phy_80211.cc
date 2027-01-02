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

#include <stdio.h>
#include <time.h>
#include <list>
#include <map>
#include <vector>
#include <algorithm>
#include <cctype>
#include <optional>
#include <random>
#include <string>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <iostream>
#include <limits.h>

#include "globalregistry.h"
#include "packetchain.h"
#include "timetracker.h"
#include "gpstracker.h"
#include "packet.h"
#include "uuid.h"
#include "alertracker.h"
#include "alert_config.h"
#include "manuf.h"
#include "configfile.h"
#include "config_definition.h"

#include "base64.h"

#include "devicetracker.h"
#include "devicetracker_component.h"
#include "phy_80211.h"
#include "phy_80211_bssid_list.h"
#include "phy_80211_crypt_change.h"
#include "phy_80211_cut_frame.h"
#include "phy_80211_its.h"
#include "packet_filter.h"

#include "kis_httpd_registry.h"

#include "boost_like_hash.h"

#include "pcapng_stream_futurebuf.h"

#include "dot11_parsers/dot11_wpa_eap.h"
#include "dot11_parsers/dot11_action.h"
#include "dot11_parsers/dot11_ie.h"
#include "dot11_parsers/dot11_ie_7_country.h"
#include "dot11_parsers/dot11_ie_11_qbss.h"
#include "dot11_parsers/dot11_ie_33_power.h"
#include "dot11_parsers/dot11_ie_35_tpc.h"
#include "dot11_parsers/dot11_ie_36_supported_channels.h"
#include "dot11_parsers/dot11_ie_45_ht_cap.h"
#include "dot11_parsers/dot11_ie_48_rsn.h"
#include "dot11_parsers/dot11_ie_52_rmm_neighbor.h"
#include "dot11_parsers/dot11_ie_54_mobility.h"
#include "dot11_parsers/dot11_ie_61_ht_op.h"
#include "dot11_parsers/dot11_ie_113_mesh_config.h"
#include "dot11_parsers/dot11_ie_133_cisco_ccx.h"
#include "dot11_parsers/dot11_ie_150_vendor.h"
#include "dot11_parsers/dot11_ie_150_cisco_powerlevel.h"
#include "dot11_parsers/dot11_ie_191_vht_cap.h"
#include "dot11_parsers/dot11_ie_192_vht_op.h"
#include "dot11_parsers/dot11_ie_221_vendor.h"
#include "dot11_parsers/dot11_ie_221_dji_droneid.h"
#include "dot11_parsers/dot11_ie_221_ms_wmm.h"
#include "dot11_parsers/dot11_ie_221_ms_wps.h"
#include "dot11_parsers/dot11_ie_221_wfa_wpa.h"
#include "dot11_parsers/dot11_ie_221_cisco_client_mfp.h"
#include "dot11_parsers/dot11_ie_221_wpa_transition.h"
#include "dot11_parsers/dot11_ie_221_rsn_pmkid.h"
#include "dot11_parsers/dot11_ie_221_wfa.h"

#include "phy_80211_components_v2.h"

#include "crc32.h"

static_assert(dot11_its::dot11_type_beacon_ap == DOT11_DEVICE_TYPE_BEACON_AP);
static_assert(dot11_its::dot11_type_adhoc == DOT11_DEVICE_TYPE_ADHOC);
static_assert(dot11_its::dot11_type_probe_ap == DOT11_DEVICE_TYPE_PROBE_AP);
static_assert(dot11_its::dot11_type_mbssid == DOT11_DEVICE_TYPE_MBSSID);
static_assert(dot11_its::dot11_type_ocb == DOT11_DEVICE_TYPE_OCB);
static_assert(dot11_its::basic_type_ap == KIS_DEVICE_BASICTYPE_AP);
static_assert(dot11_its::basic_type_client == KIS_DEVICE_BASICTYPE_CLIENT);
static_assert(dot11_its::basic_type_wired == KIS_DEVICE_BASICTYPE_WIRED);
static_assert(dot11_its::basic_type_peer == KIS_DEVICE_BASICTYPE_PEER);
static_assert(dot11_adhoc_conflict::basic_type_ap == KIS_DEVICE_BASICTYPE_AP);
static_assert(dot11_adhoc_conflict::basic_type_client == KIS_DEVICE_BASICTYPE_CLIENT);
static_assert(dot11_adhoc_conflict::basic_type_peer == KIS_DEVICE_BASICTYPE_PEER);

// static std::atomic<int> packetnum {0};

// Convert the beacon interval to # of packets per second
unsigned int Ieee80211Interval2NSecs(int in_interval) {
    double interval_per_sec;

    interval_per_sec = (double) in_interval * 1024 / 1000000;

    return (unsigned int) ceil(1.0f / interval_per_sec);
}

int phydot11_packethook_wep(CHAINCALL_PARMS) {
    return ((kis_80211_phy *) auxdata)->packet_wep_decryptor(in_pack.get());
}

int phydot11_packethook_dot11(CHAINCALL_PARMS) {
    return ((kis_80211_phy *) auxdata)->packet_dot11_dissector(in_pack.get());
}

int phydot11_packethook_assign(CHAINCALL_PARMS) {
    return ((kis_80211_phy *) auxdata)->packet_dot11_assign_thread(in_pack.get());
}

kis_80211_phy::kis_80211_phy(int in_phyid) :
    kis_phy_handler(in_phyid) {

    alertracker = Globalreg::fetch_mandatory_global_as<alert_tracker>();
    packetchain = Globalreg::fetch_mandatory_global_as<packet_chain>();
    timetracker = Globalreg::fetch_mandatory_global_as<time_tracker>();
    devicetracker = Globalreg::fetch_mandatory_global_as<device_tracker>();
    eventbus = Globalreg::fetch_mandatory_global_as<event_bus>();
    entrytracker = Globalreg::fetch_mandatory_global_as<entry_tracker>();
    streamtracker = Globalreg::fetch_mandatory_global_as<stream_tracker>();

    Globalreg::enable_pool_type<std::vector<ie_tag_tuple>>([](auto *t) { t->clear(); });

    // This is clunky but valuable
    Globalreg::enable_pool_type<dot11_action>([](auto *a) { a->reset(); });

    Globalreg::enable_pool_type<dot11_ie_150_vendor>([](auto *a) { a->reset(); });
    Globalreg::enable_pool_type<dot11_ie_221_vendor>([](auto *a) { a->reset(); });
    Globalreg::enable_pool_type<dot11_ie_11_qbss>([](auto *a) { a->reset();  });
    Globalreg::enable_pool_type<dot11_ie_33_power>([](auto *a) { a->reset(); });
    Globalreg::enable_pool_type<dot11_ie_35_tpc>([](auto *a) { a->reset(); });
    Globalreg::enable_pool_type<dot11_ie_36_supported_channels>([](auto *a) { a->reset(); });

    Globalreg::enable_pool_type<dot11_ie_45_ht_cap>([](auto *a) { a->reset(); });
    Globalreg::enable_pool_type<dot11_ie_45_ht_cap::dot11_ie_45_rx_mcs>([](auto *a) { a->reset(); });

    Globalreg::enable_pool_type<dot11_ie_48_rsn>([](auto *a) { a->reset(); });
    Globalreg::enable_pool_type<dot11_ie_48_rsn_partial>([](auto *a) { a->reset(); });

    Globalreg::enable_pool_type<dot11_ie_54_mobility>([](auto *a) { a->reset(); });
    Globalreg::enable_pool_type<dot11_ie_61_ht_op>([](auto *a) { a->reset(); });
    Globalreg::enable_pool_type<dot11_ie_113_mesh_config>([](auto *a) { a->reset(); });
    Globalreg::enable_pool_type<dot11_ie_133_cisco_ccx>([](auto *a) { a->reset(); });
    Globalreg::enable_pool_type<dot11_ie_191_vht_cap>([](auto *a) { a->reset(); });
    Globalreg::enable_pool_type<dot11_ie_150_cisco_powerlevel>([](auto *a) { a->reset(); });
    Globalreg::enable_pool_type<dot11_ie_192_vht_op>([](auto *a) { a->reset(); });

    Globalreg::enable_pool_type<dot11_ie_221_dji_droneid>([](auto *a) { a->reset(); });
    Globalreg::enable_pool_type<dot11_ie_221_dji_droneid::dji_subcommand_flight_purpose>([](auto *a) { a->reset(); });
    Globalreg::enable_pool_type<dot11_ie_221_dji_droneid::dji_subcommand_flight_reg>([](auto *a) { a->reset(); });

    Globalreg::enable_pool_type<dot11_ie_221_wfa>([](auto *a) { a->reset(); });

    Globalreg::enable_pool_type<dot11_ie_221_wfa_wpa>([](auto *a) { a->reset(); });
    Globalreg::enable_pool_type<dot11_ie_221_wfa_wpa::shared_wpa_v1_cipher_vector>([](auto *a) { a->clear(); });
    Globalreg::enable_pool_type<dot11_ie_221_wfa_wpa::wpa_v1_cipher>([](auto *a) { a->reset(); });

    Globalreg::enable_pool_type<dot11_ie_221_cisco_client_mfp>([](auto *) { });

    Globalreg::enable_pool_type<dot11_ie_221_owe_transition>([](auto *a) { a->reset(); });

    Globalreg::enable_pool_type<dot11_ie_221_ms_wps>([](auto *a) { a->reset(); });

    set_phy_name("IEEE802.11");

    dot11_device_entry_id =
        Globalreg::globalreg->entrytracker->register_field("dot11.device",
                tracker_element_factory<dot11_tracked_device>(),
                "IEEE802.11 device");
    dot11_builder = std::make_shared<dot11_tracked_device>(dot11_device_entry_id);

    // Packet classifier - makes basic records plus dot11 data
    packetchain->register_handler(&packet_dot11_common_classifier, this, CHAINPOS_CLASSIFIER, -100);
    packetchain->register_handler(&packet_dot11_scan_json_classifier, this, CHAINPOS_CLASSIFIER, -99);
    packetchain->register_handler(&phydot11_packethook_wep, this, CHAINPOS_DECRYPT, -100);
    packetchain->register_handler(&phydot11_packethook_dot11, this, CHAINPOS_LLCDISSECT, -100);
    // After the DLT decapsulation handlers, before the packet is handed to a thread
    packetchain->register_handler(&phydot11_packethook_assign, this, CHAINPOS_POSTCAP, 100,
            packet_chain::postcap_bytes::preserves_radiotap);

    // If we haven't registered packet components yet, do so.  We have to
    // co-exist with the old tracker core for some time
    pack_comp_80211 =
        packetchain->register_packet_component("PHY80211");

    pack_comp_basicdata =
        packetchain->register_packet_component("BASICDATA");

    pack_comp_remoteid =
        packetchain->register_packet_component("UAVREMOTEID");

    pack_comp_mangleframe =
        packetchain->register_packet_component("MANGLEDATA");

    pack_comp_checksum =
        packetchain->register_packet_component("CHECKSUM");

    pack_comp_linkframe =
        packetchain->register_packet_component("LINKFRAME");

    pack_comp_decap =
        packetchain->register_packet_component("DECAP");

    pack_comp_datapayload =
        packetchain->register_packet_component("DATAPAYLOAD");

    pack_comp_json =
        packetchain->register_packet_component("JSON");

    pack_comp_datasrc =
        packetchain->register_packet_component("KISDATASRC");

    // Every Wi-Fi device is of type "Wi-Fi", shown by what it does
    devtype_adhoc = devicetracker->get_cached_display_type("Wi-Fi Ad-Hoc", "Wi-Fi");
    devtype_ap = devicetracker->get_cached_display_type("Wi-Fi AP", "Wi-Fi");
    devtype_client = devicetracker->get_cached_display_type("Wi-Fi Client", "Wi-Fi");
    devtype_inferred_client = devicetracker->get_cached_display_type("Wi-Fi Client (Inferred)", "Wi-Fi");
    devtype_wds_dev = devicetracker->get_cached_display_type("Wi-Fi WDS Device", "Wi-Fi");
    devtype_wds = devicetracker->get_cached_display_type("Wi-Fi WDS", "Wi-Fi");
    devtype_wds_ap = devicetracker->get_cached_display_type("Wi-Fi WDS AP", "Wi-Fi");
    devtype_bridged = devicetracker->get_cached_display_type("Wi-Fi Bridged", "Wi-Fi");
    devtype_device = devicetracker->get_cached_display_type("Wi-Fi Device", "Wi-Fi");
    devtype_ocb = devicetracker->get_cached_display_type("Wi-Fi OCB", "Wi-Fi");
    devicetracker->get_cached_display_type("Wi-Fi Device (Inferred)", "Wi-Fi");
    devicetracker->get_cached_display_type("Wi-Fi S1G AP", "Wi-Fi");

    ssid_regex_vec =
        Globalreg::globalreg->entrytracker->register_and_get_field_as<tracker_element_vector>("phy80211.ssid_alerts",
                tracker_element_factory<tracker_element_vector>(),
                "Regex SSID alert configuration");

    ssid_regex_vec_element_id =
        Globalreg::globalreg->entrytracker->register_field("phy80211.ssid_alert",
                tracker_element_factory<dot11_tracked_ssid_alert>(),
                "ssid alert");

    ssidcanary_map =
        Globalreg::globalreg->entrytracker->register_and_get_field_as<tracker_element_string_map>("phy80211.ssid_canaries",
                tracker_element_factory<tracker_element_string_map>(),
                "SSID canary alerts");

    ssidcanary_map_element_id =
        Globalreg::globalreg->entrytracker->register_field("phy80211.canary_ssid",
                tracker_element_factory<tracker_element_string>(),
                "Canary SSID");

    // Register the dissector alerts
    alert_msfbcomssid_ref =
        alertracker->activate_configured_alert("MSFBCOMSSID",
                "EXPLOIT", kis_alert_severity::medium,
                "Old versions of the Broadcom Windows drivers (and Linux NDIS drivers) "
                "are vulnerable to overflow exploits.  The Metasploit framework "
                "can attack these vulnerabilities.  These drivers are unlikely to "
                "be found in modern systems, but seeing these malformed frames "
                "indicates an attempted attack is occurring.",
                phyid);
    alert_msfdlinkrate_ref =
        alertracker->activate_configured_alert("MSFDLINKRATE",
                "EXPLOIT", kis_alert_severity::medium,
                "Old versions of the D-Link Windows drivers are vulnerable to "
                "malformed rate fields.  The Metasploit framework can attack these "
                "vulnerabilities.  These drivers are unlikely to be found in "
                "modern systems, but seeing these malformed frames indicates an "
                "attempted attack is occurring.",
                phyid);
    alert_msfnetgearbeacon_ref =
        alertracker->activate_configured_alert("MSFNETGEARBEACON",
                "EXPLOIT", kis_alert_severity::medium,
                "Old versions of the Netgear windows drivers are vulnerable to "
                "malformed beacons.  The Metasploit framework can attack these "
                "vulnerabilities.  These drivers are unlikely to be found in "
                "modern systems, but seeing these malformed frames indicates an "
                "attempted attack is occurring.",
                phyid);
    alert_longssid_ref =
        alertracker->activate_configured_alert("LONGSSID",
                "EXPLOIT", kis_alert_severity::critical,
                "The Wi-Fi standard allows for 32 characters in a SSID. "
                "Historically, some drivers have had vulnerabilities related to "
                "invalid over-long SSID fields.  Seeing these frames indicates that "
                "significant corruption or an attempted attack is occurring.",
                phyid);
    alert_disconinvalid_ref =
        alertracker->activate_configured_alert("DISCONCODEINVALID",
                "EXPLOIT", kis_alert_severity::high,
                "The 802.11 specification defines reason codes for disconnect "
                "and deauthentication events.  Historically, various drivers "
                "have been reported to improperly handle invalid reason codes.  "
                "An invalid reason code indicates an improperly behaving device or "
                "an attempted attack.",
                phyid);
    alert_deauthinvalid_ref =
        alertracker->activate_configured_alert("DEAUTHCODEINVALID",
                "EXPLOIT", kis_alert_severity::high,
                "The 802.11 specification defines reason codes for disconnect "
                "and deauthentication events.  Historically, various drivers "
                "have been reported to improperly handle invalid reason codes.  "
                "An invalid reason code indicates an improperly behaving device or "
                "an attempted attack.",
                phyid);
    alert_wmm_ref =
        alertracker->activate_configured_alert("WMMOVERFLOW",
                "EXPLOIT", kis_alert_severity::high,
                "The Wi-Fi standard specifies 24 bytes for WMM IE tags.  Over-sized "
                "WMM fields may indicate an attempt to exploit bugs in Broadcom chipsets "
                "using the Broadpwn attack",
                phyid);
    alert_chan_ref =
        alertracker->activate_configured_alert("CHANCHANGE",
                "SPOOF", kis_alert_severity::low,
                "An access point has changed channel.  This may occur on "
                "enterprise equipment or on personal equipment with automatic "
                "channel selection, but may also indicate a spoofed or "
                "'evil twin' network.",
                phyid);
    alert_bcastdcon_ref =
        alertracker->activate_configured_alert("BCASTDISCON",
                "DENIAL", kis_alert_severity::medium,
                "A broadcast disconnect packet forces all clients on a network "
                "to disconnect.  While these may rarely occur in some environments, "
                "typically a broadcast disconnect indicates a denial of service "
                "attack or an attempt to attack the network encryption by forcing "
                "clients to reconnect.",
                phyid);
    alert_airjackssid_ref =
        alertracker->activate_configured_alert("AIRJACKSSID",
                "PROBE", kis_alert_severity::low,
                "Very old wireless tools used the SSID 'Airjack' while configuring "
                "card state.  It is very unlikely to see these tools in operation "
                "in modern environments.",
                phyid);
    alert_wepflap_ref =
        alertracker->activate_configured_alert("CRYPTODROP",
                "SPOOF", kis_alert_severity::high,
                "A previously encrypted SSID has stopped advertising encryption.  "
                "This may rarely occur when a network is reconfigured to an open "
                "state, but more likely indicates some form of network spoofing or "
                "'evil twin' attack.",
                phyid);
    alert_dhcpname_ref =
        alertracker->activate_configured_alert("DHCPNAMECHANGE",
                "SPOOF", kis_alert_severity::low,
                "The DHCP protocol allows clients to put the host name and "
                "DHCP client / vendor / operating system details in the DHCP "
                "Discovery packet.  These values should old change if the client "
                "has changed drastically (such as a dual-boot system with multiple "
                "operating systems).  Changing values can often indicate a client "
                "spoofing or MAC cloning attempt.",
                phyid);
    alert_dhcpos_ref =
        alertracker->activate_configured_alert("DHCPOSCHANGE",
                "SPOOF", kis_alert_severity::low,
                "The DHCP protocol allows clients to put the host name and "
                "DHCP client / vendor / operating system details in the DHCP "
                "Discovery packet.  These values should old change if the client "
                "has changed drastically (such as a dual-boot system with multiple "
                "operating systems).  Changing values can often indicate a client "
                "spoofing or MAC cloning attempt.",
                phyid);
    alert_adhoc_ref =
        alertracker->activate_configured_alert("ADHOCCONFLICT",
                "SPOOF", kis_alert_severity::high,
                "The same BSSID is seen as an access point and as an ad-hoc "
                "network.  This may indicate a misconfigured or misbehaving "
                "device, or could indicate an attempt at spoofing or an 'evil twin' "
                "attack.",
                phyid);
    alert_ssidcanary_ref =
        alertracker->activate_configured_alert("SSIDCANARY",
                "SPOOF", kis_alert_severity::high,
                "Kismet may be given a list of SSIDs to alert on; if any SSID in this "
                "list is seen as a probe, beacon, or response, this alert is raised.",
                phyid);
    alert_ssidmatch_ref =
        alertracker->activate_configured_alert("APSPOOF",
                "SPOOF", kis_alert_severity::high,
                "Kismet may be given a list of authorized MAC addresses for "
                "a SSID.  If a beacon or probe response is seen from a MAC address "
                "not listed in the authorized list, this alert will be raised.",
                phyid);
    alert_dot11d_ref =
        alertracker->activate_configured_alert("DOT11D",
                "SPOOF", kis_alert_severity::high,
                "Conflicting 802.11d (country code) data has been advertised by the "
                "same SSID.  It is unlikely this is a normal configuration change, "
                "and can indicate a spoofed or 'evil twin' network, or an attempt "
                "to perform a denial of service on clients by restricting their "
                "frequencies.  802.11d has been phased out and is unlikely to be "
                "seen on modern devices, but it is still supported by many systems.",
                phyid);
    alert_beaconrate_ref =
        alertracker->activate_configured_alert("BEACONRATE",
                "SPOOF", kis_alert_severity::high,
                "The advertised beacon rate of a SSID has changed.  In an "
                "enterprise or multi-SSID environment this may indicate a normal "
                "configuration change, but can also indicate a spoofed or "
                "'evil twin' network.",
                phyid);
    alert_cryptchange_ref =
        alertracker->activate_configured_alert("ADVCRYPTCHANGE",
                "SPOOF", kis_alert_severity::high,
                "A SSID has changed the advertised supported encryption standards.  "
                "This may be a normal change when reconfiguring an access point, "
                "but can also indicate a spoofed or 'evil twin' attack.",
                phyid);
    alert_wpsbrute_ref =
        alertracker->activate_configured_alert("WPSBRUTE",
                "EXPLOIT", kis_alert_severity::critical,
                "Excessive WPS events may indicate a malformed client, or an "
                "attack on the WPS system by a tool such as Reaver.",
                phyid);
    alert_bcmwps_ref =
        alertracker->activate_configured_alert("BCMWPSMONITOR",
                "EXPLOIT", kis_alert_severity::medium,
                "Access points running the WPS daemon (wps_monitor) from Broadcom's SDK may "
                "be vulnerable to memory corruption when reassembling fragmented WPS "
                "messages, which an attacker in range can send without credentials.  The AP "
                "is identified by the SDK's default WPS identity or UUID, or by how it "
                "answers a zero length WPS fragment.  See "
                "https://github.com/qkaiser/broadcom-wps",
                phyid);
    alert_wpsfraglen_ref =
        alertracker->activate_configured_alert("WPSFRAGLEN",
                "EXPLOIT", kis_alert_severity::high,
                "A station sent fragmented WPS (EAP-WSC) messages whose fragments are longer "
                "than the total message length they declare.  This is not valid WPS, and may "
                "be an attempt to exploit fragment reassembly in the access point's WPS "
                "daemon, such as Broadcom's wps_monitor.",
                phyid);
    alert_wpsfragprobe_ref =
        alertracker->activate_configured_alert("WPSFRAGPROBE",
                "PROBE", kis_alert_severity::medium,
                "A station sent a WPS (EAP-WSC) first fragment declaring a zero length "
                "message.  This is used to tell Broadcom's wps_monitor, which may be "
                "vulnerable to fragment reassembly attacks, from hostapd, and indicates "
                "scanning for vulnerable access points.",
                phyid);
    alert_l33t_ref =
        alertracker->activate_configured_alert("KARMAOUI",
                "PROBE", kis_alert_severity::medium,
                "Probe responses from MAC addresses with an OUI of 00:13:37 often "
                "indicate an Karma AP impersonation attack, such as that performed by a "
                "Wi-Fi Pineapple device",
                phyid);
    alert_karma_ref =
        alertracker->activate_configured_alert("DOT11KARMA",
                "SPOOF", kis_alert_severity::high,
                "An access point answered probe requests for several networks it never "
                "advertises in its beacons, often the networks nearby clients probed for.  "
                "This is how karma and mana attacks (such as the Wi-Fi Pineapple) lure clients "
                "into connecting to an impersonated network; it is also raised for one BSSID "
                "broadcast-beaconing many different networks (a pool of SSIDs), and for many "
                "BSSIDs beaconing with one shared sequence number counter (one radio posing as "
                "a pool of access points, as a Wi-Fi Pineapple can).  Hidden "
                "networks, Wi-Fi Direct and multiple BSSID sets are allowed for; old access "
                "points serving several hidden SSIDs from one BSSID can be listed in "
                "dot11.karma.ignore_bssids.",
                phyid);
    alert_directed_beacon_ref =
        alertracker->activate_configured_alert("DOT11DIRECTEDBEACON",
                "SPOOF", kis_alert_severity::medium,
                "An access point sent beacons addressed to a single station instead of "
                "broadcast.  Beacons are always broadcast; lure tools such as the Wi-Fi "
                "Pineapple send them to a client which just probed, for the network it asked "
                "for ('beacon response' mode), and targeted channel switch attacks send them "
                "to one client.  The BSSID of a beacon can be spoofed.  Only frames with a "
                "valid FCS count, or without an FCS, frames not addressed close to broadcast; "
                "hardware which sends unicast beacons can be listed in "
                "dot11.directed_beacon.ignore_bssids.",
                phyid);
    alert_tooloud_ref =
        alertracker->activate_configured_alert("OVERPOWERED",
                "OTHER", kis_alert_severity::high,
                "Signal levels are abnormally high, when using an external amplifier "
                "this could indicate that the gain is too high.  Over-amplified signals "
                "may miss packets entirely.",
                phyid);
    alert_nonce_zero_ref =
        alertracker->activate_configured_alert("NONCEDEGRADE",
                "EXPLOIT", kis_alert_severity::medium,
                "A WPA handshake with an empty NONCE was observed; this could indicate "
                "a WPA degradation attack such as the vanhoefm attack against BSD "
                "(https://github.com/vanhoefm/blackhat17-pocs/tree/master/openbsd), however "
                "this may also be generated during partial handshake captures",
                phyid);
    alert_nonce_duplicate_ref =
        alertracker->activate_configured_alert("NONCEREUSE",
                "EXPLOIT", kis_alert_severity::high,
                "A WPA handshake has attempted to re-use a previous nonce value; this may "
                "indicate an attack against the WPA keystream such as the vanhoefm "
                "KRACK attack (https://www.krackattacks.com/), however this may also be a "
                "normal retransmission of the handshake data packet in a busy environment.",
                phyid);
    alert_atheros_wmmtspec_ref =
        alertracker->activate_configured_alert("WMMTSPEC",
                "EXPLOIT", kis_alert_severity::high,
                "Too many WMMTSPEC options were seen in an association response; this "
                "may be triggered by CVE-2017-11013 as described at "
                "https://web.archive.org/web/20171107101629/https://pleasestopnamingvulnerabilities.com/",
                phyid);
    alert_atheros_rsnloop_ref =
        alertracker->activate_configured_alert("RSNLOOP",
                "EXPLOIT", kis_alert_severity::high,
                "Invalid RSN (802.11i) tags in beacon frames can be used to cause "
                "loops in some Atheros drivers, as described in "
                "CVE-2017-9714 and https://web.archive.org/web/20171107101629/https://pleasestopnamingvulnerabilities.com/",
                phyid);
    alert_11kneighborchan_ref =
        alertracker->activate_configured_alert("BCOM11KCHAN",
                "EXPLOIT", kis_alert_severity::high,
                "Invalid channels in 802.11k neighbor report frames "
                "can be used to exploit certain Broadcom HardMAC implementations, typically used "
                "in mobile devices, as described in "
                "https://bugs.chromium.org/p/project-zero/issues/detail?id=1289",
                phyid);
    alert_bssts_ref =
        alertracker->activate_configured_alert("BSSTIMESTAMP",
                "SPOOF", kis_alert_severity::medium,
                "Access points transmit a high-precision millisecond timestamp to "
                "coordinate power saving and other time-sensitive events.  Out-of-sequence "
                "timestamps may indicate spoofing or an 'evil twin' style attack.",
                phyid);
    alert_probechan_ref =
        alertracker->activate_configured_alert("PROBECHAN",
                "SPOOF", kis_alert_severity::medium,
                "Probe responses may include the Wi-Fi channel; this ought to be "
                "identical to the channel advertised in the beacon.  Incorrect channels "
                "in the probe response may indicate a spoofing or 'evil twin' style attack, "
                "but can also be indicative of a misbehaving access point or repeater.",
                phyid);
    alert_qcom_extended_ref =
        alertracker->activate_configured_alert("QCOMEXTENDED",
                "EXPLOIT", kis_alert_severity::high,
                "IE 127 Extended Capabilities tags should always be 8 bytes; Some versions "
                "of the Qualcomm drivers are vulnerable to a buffer overflow resulting in "
                "execution on the host, as detailed in CVE-2019-10539.",
                phyid);
    alert_bad_fixlen_ie =
        alertracker->activate_configured_alert("BADFIXLENIE",
                "EXPLOIT", kis_alert_severity::high,
                "IE tags contain nested information in beacon and other management frames. "
                "Some IE tags have constant fixed lengths; a tag advertising with the "
                "incorrect length may indicate an attempted buffer overflow attack.  "
                "Specific attacks have their own alerts; this indicates a general, but "
                "otherwise unknown, malformed tag.",
                phyid);
    alert_mtwifi_actionlen_ref =
        alertracker->activate_configured_alert("MTWIFIACTIONLEN",
                "EXPLOIT", kis_alert_severity::high,
                "Unprotected action frames shaped to reach memory-safety bugs in MediaTek's "
                "proprietary mt_wifi access point driver, as published in the SAEnguine "
                "research (https://subjective.work/blog/saenguine/en.html): oversized Fast BSS "
                "Transition frames, short WNM notification and BSS transition queries, GAS "
                "query lengths past the frame, neighbor report requests with long SSIDs under "
                "category 0x85, WNM notifications with an all-zero BSSID, and VHT group ID "
                "frames sent the wrong way or with the wrong length.  Likely an exploit attempt, "
                "not proven.",
                phyid);
    alert_unprotrobustaction_ref =
        alertracker->activate_configured_alert("UNPROTROBUSTACTION",
                "EXPLOIT", kis_alert_severity::medium,
                "A station sent its access point an unprotected action frame whose category is a "
                "robust (management frame protection) category with the error bit (bit 7) set, "
                "carrying a request or report a station sends.  Stations set the error bit on "
                "frames they return unrecognized, which copy the access point's action; an access "
                "point sends these report actions only in answer to that station's own request, "
                "which the station handles, so such a frame isn't a return.  MediaTek's "
                "proprietary mt_wifi access point driver handles action frames by the low 7 bits "
                "of the category and skips management frame protection for these, as published "
                "in the SAEnguine research (https://subjective.work/blog/saenguine/en.html).  "
                "Error-bit frames carrying actions an access point starts raise nothing, and "
                "frames MTWIFIACTIONLEN raises for are raised here only when MTWIFIACTIONLEN is "
                "disabled or rate limited.  Likely an attempt to bypass management frame "
                "protection, not proven.",
                phyid);
    alert_mtwifi_ielen_ref =
        alertracker->activate_configured_alert("MTWIFIIELEN",
                "EXPLOIT", kis_alert_severity::high,
                "Association or authentication elements shaped to reach memory-safety bugs in "
                "MediaTek's proprietary mt_wifi access point driver, as published in the "
                "SAEnguine research (https://subjective.work/blog/saenguine/en.html): RSN "
                "elements whose cipher, AKM or PMKID counts exceed the element, (re)association "
                "requests with more than one RSN element or more than one OWE Diffie-Hellman "
                "element, and OWE Diffie-Hellman elements whose key doesn't match its group.  "
                "Likely an exploit "
                "attempt, not proven.",
                phyid);
    alert_mtwifi_frag_ref =
        alertracker->activate_configured_alert("MTWIFIFRAG",
                "EXPLOIT", kis_alert_severity::high,
                "Data fragments shaped to reach memory-safety bugs in the reassembly of "
                "MediaTek's proprietary mt_wifi access point driver, as published in the "
                "SAEnguine research (https://subjective.work/blog/saenguine/en.html): first "
                "fragments over 7800 bytes, and protected fragments shorter than their "
                "encryption header.  Likely an exploit attempt, not proven.",
                phyid);
    alert_eapolstainvalid_ref =
        alertracker->activate_configured_alert("EAPOLSTAINVALID",
                "EXPLOIT", kis_alert_severity::critical,
                "A station sent its access point an EAPOL-Key frame no supplicant sends.  With "
                "Key Ack set (critical) it is the message 3 sent to the access point that crashes "
                "MediaTek's proprietary mt_wifi driver, as published in the SAEnguine research "
                "(https://subjective.work/blog/saenguine/en.html); reserved descriptor versions "
                "or key information bits, an all-zero MIC, or a request without a MIC are raised "
                "at high severity.  Likely an exploit attempt, not proven.",
                phyid);
    alert_wpsassocbypass_ref =
        alertracker->activate_configured_alert("WPSASSOCBYPASS",
                "EXPLOIT", kis_alert_severity::high,
                "A station sent an association or reassociation request with a WPS element no WPS "
                "enrollee sends, or to a network that expects no WPS enrollment.  High severity: a "
                "WPS element without the Version or Request Type attribute or with an all-zero "
                "UUID-E; WPS with an RSN element naming SAE or OWE or requiring management frame "
                "protection (except the transition-mode case below); WPS with any RSN element, or "
                "WPS alone, to a network that allows only "
                "SAE or OWE or requires management frame protection.  Medium severity: WPS with a "
                "WPA2 RSN element (some clients add one); WPS with an RSN element naming SAE, "
                "without OWE or required management frame protection, to a transition-mode network "
                "(PSK and SAE) whose beacons carry WPS (some transition-mode clients add one); WPS "
                "alone to an RSN network whose last cleanly parsed beacon carried no WPS element; "
                "WPS alone to a WPA3-only network "
                "whose beacons do carry WPS.  MediaTek's proprietary mt_wifi access point driver "
                "skips its RSN checks for requests with a WPS element and admits the station "
                "without the network's security, as published in the SAEnguine research "
                "(https://subjective.work/blog/saenguine/en.html).  Likely an exploit attempt, "
                "not proven.",
                phyid);
    alert_oweassoccrash_ref =
        alertracker->activate_configured_alert("OWEASSOCCRASH",
                "EXPLOIT", kis_alert_severity::critical,
                "A station sent an association or reassociation request selecting OWE alone "
                "without the OWE Diffie-Hellman parameter element OWE requires.  MediaTek's "
                "proprietary mt_wifi access point driver dereferences the missing key and crashes "
                "on firmware before GL.iNet 4.11.5, as published in the SAEnguine research "
                "(https://subjective.work/blog/saenguine/en.html); later builds answer without a "
                "Diffie-Hellman element, and with management frame protection capability set the "
                "access point can panic building message 1, as published in the PiSKuit research "
                "(https://subjective.work/blog/piskuit/en.html).  OWE among several AKMs raises "
                "MULTIAKMASSOC.  Likely an exploit attempt, not proven.",
                phyid);
    alert_saeassocnomfp_ref =
        alertracker->activate_configured_alert("SAEASSOCNOMFP",
                "EXPLOIT", kis_alert_severity::medium,
                "A station sent an association or reassociation request selecting SAE alone "
                "without management frame protection capability, to a network that requires "
                "management frame protection, or that allows only SAE and OWE, where WPA3 requires "
                "SAE clients to use it.  MediaTek's proprietary mt_wifi access point driver refuses "
                "such a request but keeps SAE on the station's record, the first step of the "
                "published zero-PMK attack in the SAEnguine research "
                "(https://subjective.work/blog/saenguine/en.html), which the PiSKuit research "
                "(https://subjective.work/blog/piskuit/en.html) builds on.  SAE among several AKMs "
                "raises MULTIAKMASSOC.  SAE clients without management frame protection joining "
                "such a network send it too.  Likely an attack, not proven.",
                phyid);
    alert_multiakmassoc_ref =
        alertracker->activate_configured_alert("MULTIAKMASSOC",
                "EXPLOIT", kis_alert_severity::high,
                "A station sent an association or reassociation request, or message 2 of the 4-way "
                "handshake, whose RSN element lists several AKMs, where 802.11 has a station select "
                "one.  MediaTek's proprietary mt_wifi access point driver accepts the request when "
                "any listed AKM is offered and stores them all on the station's record, as "
                "published in the PiSKuit research (https://subjective.work/blog/piskuit/en.html).  "
                "High severity when the list holds DPP or OWE (logins with an all-zero key, an OWE "
                "exchange on a password network, or an access point reboot) or SAE without "
                "management frame protection capability (the zero-PMK primer of the SAEnguine "
                "research, https://subjective.work/blog/saenguine/en.html), as an exploit attempt, "
                "not proven; low severity for any other list.",
                phyid);
    alert_owedhbadpoint_ref =
        alertracker->activate_configured_alert("OWEDHBADPOINT",
                "EXPLOIT", kis_alert_severity::high,
                "A station sent an association or reassociation request whose OWE Diffie-Hellman "
                "public key (group 19, 20 or 21) has an x coordinate with no point on the curve, or "
                "is malformed with an x coordinate not below the field prime.  For a key with no "
                "point, MediaTek's proprietary mt_wifi access point driver searches for the missing "
                "y coordinate in an endless loop: the access point stops answering but keeps "
                "beaconing, and needs a power cycle, as published in the PiSKuit research "
                "(https://subjective.work/blog/piskuit/en.html).  The first and last key in the "
                "request are checked against the curve, for at most dot11.ids.owe_point_checks "
                "requests a second per capture source; keys not below the field prime are always "
                "reported unless that option is 0, and a request with more than one key raises "
                "MTWIFIIELEN.  Likely an exploit attempt, not proven.",
                phyid);
    alert_saeopenlogin_ref =
        alertracker->activate_configured_alert("SAEOPENLOGIN",
                "EXPLOIT", kis_alert_severity::high,
                "A station authenticated to a network advertising SAE with open system "
                "authentication, then within 3 seconds sent an association or reassociation request "
                "selecting SAE alone with no PMKID, with no SAE authentication frame from the "
                "station, no successful SAE confirm from the access point and no request naming a "
                "PMKID between them.  A real SAE client authenticates with SAE, "
                "or names a cached PMKSA after open system authentication and falls back to SAE "
                "when the access point refuses it.  MediaTek's proprietary mt_wifi access point "
                "driver admits such a login with an all-zero PMK once an earlier SAE exchange left "
                "SAE on the station's record, as published in the PiSKuit research "
                "(https://subjective.work/blog/piskuit/en.html), building on the SAEnguine research "
                "(https://subjective.work/blog/saenguine/en.html).  High severity when the network "
                "requires management frame protection or allows only SAE and OWE, medium "
                "otherwise.  Missing every SAE frame of a real login while hopping channels, or "
                "capture sources with skewed clocks, can raise it falsely.  Likely a zero-PMK login "
                "attempt, not proven.",
                phyid);
    alert_assocssidmismatch_ref =
        alertracker->activate_configured_alert("ASSOCSSIDMISMATCH",
                "EXPLOIT", kis_alert_severity::medium,
                "A station sent an association or reassociation request naming an SSID its BSSID "
                "has not advertised in a beacon or named in a probe response, or an empty, all-NUL "
                "or oversized SSID or none; with several SSID elements, the first is checked, and "
                "the last when it names an SSID.  MediaTek's "
                "proprietary mt_wifi access point driver, and hostapd, remove a station named in such "
                "a request from the access point's other network it is associated with, even one "
                "using management frame protection, as published in the PiSKuit research "
                "(https://subjective.work/blog/piskuit/en.html), so a request forged with a client's "
                "address disconnects it.  Only checked for a BSSID with a cleanly parsed beacon and "
                "at least one SSID it has named, nor for an SSID dropped from its full SSID list "
                "(dot11.ssids.max_per_device).  A client with a stale profile sends these too.  "
                "Likely an attempt to remove the client, not proven.",
                phyid);
    alert_clientremoval_ref =
        alertracker->activate_configured_alert("CLIENTREMOVAL",
                "EXPLOIT", kis_alert_severity::medium,
                "A station sent its access point an authentication frame naming an algorithm the "
                "network doesn't support: an unassigned algorithm number; shared key to a network "
                "using RSN without a WEP group cipher; FT, SAE or FILS to a network whose last "
                "cleanly parsed beacon lists no AKM suite using it (for FT, and has no Mobility "
                "Domain element); or a protected authentication "
                "frame to a network using RSN without a WEP group cipher.  MediaTek's proprietary "
                "mt_wifi access point driver deletes the record of an associated station named in "
                "such a frame, even one using management frame protection, as published in the "
                "SAEnguine research (https://subjective.work/blog/saenguine/en.html), so a frame "
                "forged with a client's address disconnects it.  A client with a stale profile for "
                "the network sends these too.  Likely an attempt to remove the client, not proven.",
                phyid);
    alert_fouraddreapol_ref =
        alertracker->activate_configured_alert("FOURADDREAPOL",
                "EXPLOIT", kis_alert_severity::high,
                "A station sent an unprotected 4-address data frame carrying EAPOL, addressed to "
                "its receiver itself (address 3 is address 1), whose source address (address 4) "
                "isn't the station's own (address 2).  WDS links, 4-address clients and mesh send "
                "their own EAPOL with their own address as the source.  The SAEnguine research "
                "(https://subjective.work/blog/saenguine/en.html) sends this frame with another "
                "client's address as the source, which MediaTek's proprietary mt_wifi access point "
                "driver takes to mean that client now sits behind the sender, and removes it.  "
                "Raised at high severity when the source is a client Kismet has seen associated "
                "with the receiver, and at low severity otherwise: a Wi-Fi 7 multi-link (MLO) "
                "station naming its MLD address, or a wired 802.1X supplicant behind a 4-address "
                "bridge, sends this frame legitimately.  The protected form of the frame can't be "
                "told apart and isn't reported.  Likely an attempt to remove the client, not "
                "proven.",
                phyid);
    alert_unprotdatarsn_ref =
        alertracker->activate_configured_alert("UNPROTDATARSN",
                "EXPLOIT", kis_alert_severity::medium,
                "A station sent its access point an unencrypted data frame other than EAPOL, RSN "
                "pre-authentication or TDLS setup, on a network whose last cleanly parsed beacon "
                "advertised RSN (WPA2 or WPA3).  MediaTek's proprietary mt_wifi access point driver "
                "delivers such frames before the 4-way handshake completes, as published in the "
                "SAEnguine research (https://subjective.work/blog/saenguine/en.html, "
                "CVE-2025-20674).  Some captures report decrypted frames with the Protected bit "
                "cleared, which raises this falsely, so it's only checked with "
                "dot11.ids.unprot_data=true.  Stations that send plaintext frames around a "
                "disconnect (Framing Frames, USENIX Security 2023) and a hidden open network "
                "sharing a BSSID that beacons RSN raise it too.",
                phyid);
    alert_radarreport_ref =
        alertracker->activate_configured_alert("RADARREPORT",
                "DENIAL", kis_alert_severity::low,
                "A station sent its access point an unprotected spectrum management measurement "
                "report (category 0, action 1) carrying a basic report with the Radar bit set.  A "
                "forged report can make an access point on a DFS channel leave it and stay off it "
                "for 30 minutes, as the SAEnguine research "
                "(https://subjective.work/blog/saenguine/en.html) describes for MediaTek's "
                "proprietary mt_wifi access point driver.  802.11h stations that detect radar may "
                "send this legitimately, though few client devices do, and DFS repeaters on a "
                "network without management frame protection send their reports unprotected.",
                phyid);
    alert_mbssid_ref =
        alertracker->activate_configured_alert("MBSSIDCORRUPT",
                "EXPLOIT", kis_alert_severity::high,
                "Access points hosting several BSSs advertise them in multiple BSSID "
                "elements, which nest a profile of IE tags for each BSS.  Malformed "
                "elements or profiles, such as truncated elements, nested multiple BSSID "
                "elements, or invalid BSSID indexes, may indicate an attempt to exploit "
                "drivers which parse them, such as the Linux cfg80211 issues CVE-2022-41674 "
                "and CVE-2022-42719 through CVE-2022-42721.",
                phyid);
    alert_mbssid_excess_ref =
        alertracker->activate_configured_alert("MBSSIDEXCESSIVE",
                "DENIAL", kis_alert_severity::medium,
                "An access point advertised more BSSs in the multiple BSSID elements of one "
                "frame than Kismet tracks (64).  Real access points host far fewer; a frame "
                "advertising this many may be an attempt to flood device tracking with fake "
                "BSSs.  Only the first 64 are tracked.",
                phyid);
    alert_rtlwifi_p2p_ref =
        alertracker->activate_configured_alert("RTLWIFIP2P",
                "EXPLOIT", kis_alert_severity::high,
                "A bug in the Linux RTLWIFI P2P parsers could result in a crash "
                "or potential code execution due to malformed notification of "
                "absence records, as detailed in CVE-2019-17666",
                phyid);
    alert_deauthflood_ref =
        alertracker->activate_configured_alert("DEAUTHFLOOD",
                "DENIAL", kis_alert_severity::medium,
                "By spoofing disassociate or deauthenticate packets, an attacker "
                "may disconnect clients from a network which does not support "
                "management frame protection (MFP); This can be used to cause a "
                "denial of service or to disconnect clients in an attempt to "
                "capture handshakes for attacking WPA.",
                phyid);
    alert_noclientmfp_ref =
        alertracker->activate_configured_alert("NOCLIENTMFP",
                "SPOOF", kis_alert_severity::low,
                "Client joining a network that supports management frame protection (MFP) "
                "does not support it itself; By spoofing "
                "disassociate or deauthenticate packets, an attacker may disconnect it "
                "from a network. This can be used to cause a denial of service or to "
                "disconnect it in an attempt to capture handshakes for attacking WPA.",
                phyid);
    alert_rtl8195_vdoo_ref =
        alertracker->activate_configured_alert("RTL8195VD1406",
                "EXPLOIT", kis_alert_severity::high,
                "Realtek 8195 devices have multiple vulnerabilities in how EAPOL packets "
                "are processed, leading to code execution as the kernel on the device, as "
                "detailed in CVE-2020-9395 and VD-1406 and VD-1407",
                phyid);
    alert_vdoo_2020_27301_ref =
        alertracker->activate_configured_alert("VDOO202027301",
                "EXPLOIT", kis_alert_severity::high,
                "Realtek 8710C embedded Wi-Fi modules have multiple vulnerabilities in how "
                "EAPOL packets are processed, leading to code execution if the attacker knows "
                "the PSK of the device, as detailed in CVE-2020-27301.",
                phyid);
    alert_vdoo_2020_27302_ref =
        alertracker->activate_configured_alert("VDOO202027302",
                "EXPLOIT", kis_alert_severity::high,
                "Realtek 8710C embedded Wi-Fi modules have multiple vulnerabilities in how "
                "EAPOL packets are processed, leading to code execution if the attacker knows "
                "the PSK of the device, as detailed in CVE-2020-27302.",
                phyid);
    alert_formatstring_ref =
        alertracker->activate_configured_alert("FORMATSTRING",
                "EXPLOIT", kis_alert_severity::high,
                "Special characters like percent signs are used to format strings for "
                "printing in many language.  While legal in a SSID, some systems (historically "
                "iPhone and related deices) have issues processing them, leading to crashes "
                "or potential exploits.",
                phyid);
	alert_dot11_csa_ch14_ref =
		alertracker->activate_configured_alert("DOT11CSACH14",
				"DENIAL", kis_alert_severity::high,
				"Spoofed Channel Switch Announcements redirect clients to channel 14, "
				"which is not available in most configurations.  This can cause a denial "
				"of service for some devices, especially Linux based clients.",
				phyid);
	alert_dot11_csa_flood_ref =
		alertracker->activate_configured_alert("DOT11CSAFLOOD",
				"DENIAL", kis_alert_severity::high,
				"Spoofed Channel Switch Announcements can cause clients to disconnect "
				"from the current AP.  A CSA packet can be normal, but an excessive number "
				"of them can indicate a denial of service for some devices, "
				"especially Linux based clients", phyid);
	alert_dot11_csa_spoof_ref =
		alertracker->activate_configured_alert("DOT11CSASPOOF",
				"SPOOF", kis_alert_severity::high,
				"A Channel Switch Announcement does not fit the access point it claims to come "
				"from: it repeats the TSF of a copied beacon, its TSF is far off the AP's own "
				"beacons, its count holds or rises, or it points to a channel clients can't "
				"use.  Spoofed announcements disconnect clients even on networks with "
				"management frame protection, such as WPA3.", phyid);

    // Threshold
    signal_too_loud_threshold =
        Globalreg::globalreg->kismet_config->fetch_opt_int("dot11.max_signal", -10);

    // Do we process the whole data packet?  dot11.hide_data is on when any of its values is true
    // (the old hidedata and dontbeevil both read as it), so a stray false can't turn it off
    if (Globalreg::globalreg->kismet_config->fetch_opt_bool_any("dot11.hide_data")) {
        _MSG("dot11.hide_data set in Kismet config.  Kismet will cut data frames to their 802.11 "
                "headers (EAPOL-Key frames excepted) and will not decode or log their contents", MSGFLAG_INFO);
        dissect_data = 0;
    } else {
        dissect_data = 1;
    }

    content_filter =
        std::make_shared<packet_filter_mac_addr>("dot11_content",
                "IEEE802.11 data frame content filtering");

    auto content_filter_dfl =
        Globalreg::globalreg->kismet_config->fetch_opt_dfl("dot11.content_filter.default", "pass");

    if (content_filter_dfl == "pass" || content_filter_dfl == "false") {
        content_filter->set_filter_default(false);
    } else if (content_filter_dfl == "block" || content_filter_dfl == "true") {
        content_filter->set_filter_default(true);
    } else {
        _MSG_ERROR("Couldn't parse 'dot11.content_filter.default', expected 'pass' or 'block', filter "
                "defaulting to 'pass'.");
    }

    for (const auto& cfi : Globalreg::globalreg->kismet_config->fetch_opt_vec("dot11.content_filter.rule")) {
        // block,mac,value
        auto filter_toks = str_tokenize(cfi, ",");

        if (filter_toks.size() != 3) {
            _MSG_ERROR("Skipping invalid dot11.content_filter.rule option '{}', expected "
                    "filterblock,mac,filtertype.", cfi);
            continue;
        }

        // A lone '*' is every MAC
        const auto m = mac_filter_config_mac(filter_toks[1]);
        if (m.state.error) {
            _MSG_ERROR("Skipping invalid dot11.content_filter.rule option '{}', expected "
                    "filterblock,mac,filtertype but got error parsing '{}' as a MAC address.",
                    cfi, filter_toks[1]);
            continue;
        }

        bool filter_opt = false;
        if (filter_toks[2] == "pass" || filter_toks[2] == "false") {
            filter_opt = false;
        } else if (filter_toks[2] == "block" || filter_toks[2] == "true") {
            filter_opt = true;
        } else {
            _MSG_ERROR("Skipping invalid dot11.content_filter.rule option '{}', expected "
                    "filterblock,mac,filtertype but got an error parsing '{}' as a filter block "
                    "or pass.", cfi, filter_toks[2]);
            continue;
        }

        try {
            content_filter->set_filter(m, "IEEE802.11", filter_toks[0], filter_opt);
        } catch (const std::exception& e) {
            _MSG_ERROR("Skipping invalid dot11.content_filter.rule option '{}': {}", cfi, e.what());
        }
    }

    // Before the loggers and streams, which run at -100
    packetchain->register_handler(&packet_dot11_content_filter, this, CHAINPOS_LOGGING, -1000);

    associate_by_bssts = Globalreg::globalreg->kismet_config->fetch_opt_bool("dot11.link.bssts", false);
    if (associate_by_bssts) {
        _MSG_INFO("PHY80211 will try to associate hardware via BSS timestamp.  This can have SIGNIFICANT performance implications in some environments!");
    }

    signal_from_beacon = Globalreg::globalreg->kismet_config->fetch_opt_bool("dot11.ap_signal_from_beacon", true);

    global_device_lock = Globalreg::globalreg->kismet_config->fetch_opt_bool("dot11.global_device_lock", false);
    if (global_device_lock)
        _MSG_INFO("Processing 802.11 packets under the global device list lock (dot11.global_device_lock)");
    if (signal_from_beacon) {
        _MSG_INFO("PHY80211 will only process AP signal levels from beacons");
    }

    // Load the wep keys from the config file
    if (load_wepkeys() < 0) {
        Globalreg::globalreg->fatal_condition = 1;
        return;
    }

    // Build the wep identity
    for (unsigned int wi = 0; wi < 256; wi++)
        wep_identity[wi] = wi;

    // Set up the device timeout
    device_idle_expiration =
        Globalreg::globalreg->kismet_config->fetch_opt_int("tracker.devices.timeout", 0);

    if (device_idle_expiration != 0) {
        device_idle_min_packets =
            Globalreg::globalreg->kismet_config->fetch_opt_uint("tracker.devices.timeout_packets", 0);

        std::stringstream ss;
        ss << "Removing 802.11 device info which has been inactive for more than " <<
            device_idle_expiration << " seconds";

        if (device_idle_min_packets > 2)
            ss << " and references fewer than " << device_idle_min_packets << " packets";

        _MSG(ss.str(), MSGFLAG_INFO);

        device_idle_timer =
            timetracker->register_timer(SERVER_TIMESLICES_SEC * 60, NULL, 1, this);
    } else {
        device_idle_timer = -1;
    }

    pending_alert_timer = timetracker->register_timer(SERVER_TIMESLICES_SEC * 60, NULL, 1, this);

    ssidtracker = phy_80211_ssid_tracker::create_dot11_ssidtracker();

    // APSPOOF rules, one-line and grouped.  A group line that can't be read is fatal (reported by
    // fetch_opt_definitions); a rule with a missing or bad value is left out with an error.
    auto apspoof_rules = resolve_alert_ssid_rules("alerts.apspoof.rule",
            Globalreg::globalreg->kismet_config->fetch_opt_definitions("alerts.apspoof.rule"), true);

    for (const auto& e : apspoof_rules.errors)
        _MSG_ERROR("{}", e);

    for (auto& r : apspoof_rules.rules) {
        auto ssida =
            entrytracker->get_shared_instance_as<dot11_tracked_ssid_alert>(ssid_regex_vec_element_id);

        try {
            ssida->set_group_name(r.name);
            ssida->set_regex(r.ssid);
            ssida->set_allowed_macs(std::move(r.validmacs));
        } catch (const std::runtime_error&) {
            // The regex compiled when the rules were read, so this isn't expected
            _MSG_ERROR("Ignoring alerts.apspoof.rule ({}): the ssid isn't a valid regular expression",
                    config_locations_text({{r.file, r.line}}, 1));
            continue;
        }

        ssid_regex_vec->push_back(ssida);
    }

    // SSID canary rules, as above.  Each regex is compiled once here; the packet path only
    // matches against the compiled patterns.
    auto canary_rules = resolve_alert_ssid_rules("alerts.ssidcanary.rule",
            Globalreg::globalreg->kismet_config->fetch_opt_definitions("alerts.ssidcanary.rule"), false);

    for (const auto& e : canary_rules.errors)
        _MSG_ERROR("{}", e);

    // One rule per name, so nothing here is replaced
    for (auto& r : canary_rules.rules) {
        try {
            ssid_canaries.push_back(ssid_canary{r.name, r.ssid, kis_regex::config_regex(r.ssid)});
        } catch (const std::runtime_error&) {
            // The regex compiled when the rules were read, so this isn't expected
            _MSG_ERROR("Ignoring alerts.ssidcanary.rule ({}): the ssid isn't a valid regular expression",
                    config_locations_text({{r.file, r.line}}, 1));
            continue;
        }

        auto ssida =
            std::make_shared<tracker_element_string>(ssidcanary_map_element_id, std::move(r.ssid));

        ssidcanary_map->insert(r.name, ssida);
    }

    if (!ssid_regex_vec->empty() || !ssid_canaries.empty())
        regex_skip_timer = timetracker->register_timer(SERVER_TIMESLICES_SEC * 10, nullptr, 1,
                [this](int) -> int {
                    log_regex_skips();
                    return 1;
                });


    fingerprint_devices =
        Globalreg::globalreg->kismet_config->fetch_opt_bool("dot11.fingerprint.enabled", true);
    if (fingerprint_devices) {
        auto fingerprint_s =
            Globalreg::globalreg->kismet_config->fetch_opt_dfl("dot11.fingerprint.beacon_ies",
                    "0,1,45,48,50,61,74,127,191,195,221-00156D-00,221-0050F2-2,221-001018-2,221-506F9A-28");
        auto fingerprint_v = quote_str_tokenize(fingerprint_s, ",");

        unsigned int t1, t2, t3;

        for (const auto& i : fingerprint_v) {
            if (sscanf(i.c_str(), "%u-%x-%u", &t1, &t2, &t3) == 3) {
                auto tp = std::tuple<uint8_t, uint32_t, uint8_t>{t1, t2, t3};
                beacon_ie_fingerprint_list.push_back(tp);
            } else {
                if (sscanf(i.c_str(), "%u", &t1) == 1) {
                    if (t1 > 255) {
                        _MSG_ERROR("Invalid IE tag number (>255) in dot11.fingerprint.beacon_ies, skipping.  This "
                                "may cause errors in device fingerprinting.");
                        continue;
                    }

                    auto tp = std::tuple<uint8_t, uint32_t, uint8_t>{t1, 0, 0};
                    beacon_ie_fingerprint_list.push_back(tp);
                } else {
                    _MSG_ERROR("Invalid IE tag entry in dot11.fingerprint.beacon_ies, skipping.  This "
                            "may cause errors in device fingerprinting.");
                    continue;
                }
            }
        }

        auto pfingerprint_s =
            Globalreg::globalreg->kismet_config->fetch_opt_dfl("dot11.fingerprint.probe_ies",
                    "1,50,59,107,127,221-001018-2,221-00904c-51");
        auto pfingerprint_v = quote_str_tokenize(pfingerprint_s, ",");

        for (const auto& i : pfingerprint_v) {
            if (sscanf(i.c_str(), "%u-%x-%u", &t1, &t2, &t3) == 3) {
                auto tp = std::tuple<uint8_t, uint32_t, uint8_t>{t1, t2, t3};
                probe_ie_fingerprint_list.push_back(tp);
            } else {
                if (sscanf(i.c_str(), "%u", &t1) == 1) {
                    auto tp = std::tuple<uint8_t, uint32_t, uint8_t>{t1, 0, 0};
                    probe_ie_fingerprint_list.push_back(tp);
                } else {
                    _MSG_ERROR("Invalid IE tag entry in dot11.fingerprint.probe_ies config, skipping.  This "
                            "may cause errors in device fingerpriting.");
                    continue;
                }
            }
        }
    }

    link_randomized =
        Globalreg::globalreg->kismet_config->fetch_opt_bool("dot11.link.randomized", false);

    track_control =
        Globalreg::globalreg->kismet_config->fetch_opt_bool("dot11.track_control", true);

    dhcp_names = Globalreg::globalreg->kismet_config->fetch_opt_bool("dot11.dhcp_names", true);

    ids_unprot_data = Globalreg::globalreg->kismet_config->fetch_opt_bool("dot11.ids.unprot_data", false);

    owe_point_checks = Globalreg::globalreg->kismet_config->fetch_opt_uint("dot11.ids.owe_point_checks",
            owe_point_checks_default);

    if (owe_point_checks > owe_point_checks_max) {
        _MSG_ERROR("dot11.ids.owe_point_checks must be at most {}; using {}", owe_point_checks_max,
                owe_point_checks_max);
        owe_point_checks = owe_point_checks_max;
    }

    if (owe_point_checks == 0)
        _MSG_INFO("Not checking OWE public keys against their curve (dot11.ids.owe_point_checks=0); "
                "the OWEDHBADPOINT alert is off.");

    // Rates are fixed when the alert is activated, and nothing has been sent yet, so this only
    // fails when the alert is missing or limited to 0
    owe_point_alert_live = alertracker->potential_alert(alert_owedhbadpoint_ref) != 0;

    infer_clients = track_control &&
        Globalreg::globalreg->kismet_config->fetch_opt_bool("dot11.infer_clients.enabled", false);
    infer_min_frames = std::max(2U, static_cast<unsigned int>(
                Globalreg::globalreg->kismet_config->fetch_opt_uint("dot11.infer_clients.min_frames", 10)));
    infer_min_span = static_cast<time_t>(
            Globalreg::globalreg->kismet_config->fetch_opt_uint("dot11.infer_clients.min_seconds", 10));

    if (infer_clients)
        _MSG_INFO("Inferring Wi-Fi clients seen only in control frames with an access point, "
                "after {} frames over at least {} seconds", infer_min_frames, infer_min_span);
    if (link_randomized)
        alias_linker = std::make_unique<randomized_alias_linker>(
                randomized_alias_linker::params{60, 30, 64, "timing", 600});
    if (link_randomized)
        _MSG_INFO("Linking randomized Wi-Fi client addresses which appear to be the same device.");

    keep_ie_tags_per_bssid =
        Globalreg::globalreg->kismet_config->fetch_opt_bool("dot11.keep_ietags", false);
    if (keep_ie_tags_per_bssid)
        _MSG_INFO("Keeping a copy of advertised IE tags for each SSID; this can use more CPU and RAM.");


    keep_eapol_packets =
        Globalreg::globalreg->kismet_config->fetch_opt_bool("dot11.keep_eapol", true);
    if (keep_eapol_packets)
        _MSG_INFO("Keeping EAPOL packets in memory for easy download and WIDS functionality; this can use "
                "more RAM.");
    else
        _MSG_INFO("Not keeping EAPOL packets in memory, EAP replay WIDS and handshake downloads will not "
                "be available.");

    filter_survey_only =
        Globalreg::globalreg->kismet_config->fetch_opt_bool("dot11.ap_only_survey", false);

    process_11d_country_list =
        Globalreg::globalreg->kismet_config->fetch_opt_bool("dot11.country_ie_full", false);

    max_device_ssids =
        Globalreg::globalreg->kismet_config->fetch_opt_uint("dot11.ssids.max_per_device", 128);

    rate_history =
        Globalreg::globalreg->kismet_config->fetch_opt_bool("dot11.rate_history.enabled", false);

    if (rate_history && devicetracker->get_ram_no_rrd()) {
        _MSG_INFO("Not keeping Wi-Fi client rate history (dot11.rate_history.enabled) because device history "
                "is turned off (tracker.devices.rrds=false)");
        rate_history = false;
    }

    if (rate_history) {
        const size_t n =
            Globalreg::globalreg->kismet_config->fetch_opt_uint("dot11.rate_history.max_clients",
                    rate_history_default_clients);

        if (n < 1 || n > rate_history_max_clients_limit) {
            _MSG_ERROR("dot11.rate_history.max_clients must be between 1 and {}; using {}",
                    rate_history_max_clients_limit, rate_history_default_clients);
            rate_history_max_clients = rate_history_default_clients;
        } else {
            rate_history_max_clients = n;
        }

        // Every live holder (at most the cap) plus as many freed ones again, so a full list
        // prunes to half or less
        rate_history_holders.set_max(rate_history_max_clients * rate_history_holders_per_client);

        _MSG_INFO("Keeping a last hour and last day history of Wi-Fi data rates for up to {} clients; "
                "this uses about 5KB of RAM per client", rate_history_max_clients);
    }

    karma_detect =
        Globalreg::globalreg->kismet_config->fetch_opt_bool("dot11.karma.detect", true);

    if (karma_detect) {
        auto cfg = Globalreg::globalreg->kismet_config;

        // Large enough to hold either threshold, small enough to stay cheap per BSSID
        constexpr unsigned int max_karma_ssids = 1024;

        karma_params.min_matched =
            std::clamp(cfg->fetch_opt_uint("dot11.karma.min_matched", karma_params.min_matched),
                    1U, max_karma_ssids);
        karma_params.min_unbeaconed =
            std::clamp(cfg->fetch_opt_uint("dot11.karma.min_unbeaconed", karma_params.min_unbeaconed),
                    1U, max_karma_ssids);
        // One beaconed SSID is any AP
        karma_params.min_pool =
            std::clamp(cfg->fetch_opt_uint("dot11.karma.min_pool", karma_params.min_pool),
                    2U, max_karma_ssids);
        karma_params.window = std::max(1U, cfg->fetch_opt_uint("dot11.karma.window", 600));
        karma_params.probe_window = cfg->fetch_opt_uint("dot11.karma.probe_window", 60);

        const size_t min_karma_ssids =
            std::max({karma_params.min_matched, karma_params.min_unbeaconed, karma_params.min_pool});
        karma_params.max_ssids =
            std::clamp<size_t>(cfg->fetch_opt_uint("dot11.karma.max_ssids", 64),
                    min_karma_ssids, max_karma_ssids);

        std::random_device rd;
        karma_params.sample_seed = rd();

        karma_ignore_bssids = fetch_ignore_bssids("dot11.karma.ignore_bssids");

        if (!ssidtracker->get_tracking_enabled())
            _MSG_INFO("Wi-Fi SSID tracking (dot11.views.ssids) is off, so karma detection can't match "
                    "probe responses with the probes clients sent; only access points answering for "
                    "{} or more networks they don't advertise will raise DOT11KARMA.",
                    karma_params.min_unbeaconed);
    }

    directed_beacon_min =
        dot11_directed_beacon::clamp_min_count(Globalreg::globalreg->kismet_config->fetch_opt_uint(
                    "dot11.directed_beacon.min", dot11_directed_beacon::default_min_count));
    directed_beacon_ignore_bssids = fetch_ignore_bssids("dot11.directed_beacon.ignore_bssids");

    // access-point view
    if (Globalreg::globalreg->kismet_config->fetch_opt_bool("dot11.views.accesspoints", true)) {
        ap_view =
            std::make_shared<device_tracker_view>("phydot11_accesspoints",
                    "IEEE802.11 Access Points",
                    [this](std::shared_ptr<kis_tracked_device_base> dev) -> bool {
                    auto dot11 =
                        dev->get_sub_as<dot11_tracked_device>(dot11_device_entry_id);

                    if (dot11 == nullptr)
                        return false;

                    if (dot11->get_type_set() & (DOT11_DEVICE_TYPE_BEACON_AP | DOT11_DEVICE_TYPE_PROBE_AP |
                                DOT11_DEVICE_TYPE_ADHOC))
                        return true;

                    return false;
                    },
                    [this](std::shared_ptr<kis_tracked_device_base> dev) -> bool {
                    auto dot11 =
                        dev->get_sub_as<dot11_tracked_device>(dot11_device_entry_id);

                    if (dot11 == nullptr)
                        return false;

                    if (dot11->get_type_set() & (DOT11_DEVICE_TYPE_BEACON_AP | DOT11_DEVICE_TYPE_PROBE_AP |
                                DOT11_DEVICE_TYPE_ADHOC))
                        return true;

                    return false;
                    });
        devicetracker->add_view(ap_view);

        bss_ts_group_usec = Globalreg::globalreg->kismet_config->fetch_opt_ulong("dot11.link.bssts_window", 10'000'000);
    } else {
        _MSG_INFO("Phy80211 access point views are turned off; this will prevent matching related devices by timestamp "
                "and other features.");
    }

    // Suspected karma / mana access points; a null check per device unless one is flagged
    if (karma_detect && Globalreg::globalreg->kismet_config->fetch_opt_bool("dot11.views.karma", true)) {
        auto karma_filter = [this](std::shared_ptr<kis_tracked_device_base> dev) -> bool {
            auto dot11 = dev->get_sub_as<dot11_tracked_device>(dot11_device_entry_id);

            if (dot11 == nullptr)
                return false;

            auto karma = dot11->get_tracker_karma();

            return karma != nullptr && karma->get_suspect();
        };

        karma_view =
            std::make_shared<device_tracker_view>("phydot11_karma",
                    "IEEE802.11 suspected karma APs", karma_filter, karma_filter);
        devicetracker->add_view(karma_view);
    }

    register_its();

    // One radio beaconing as many BSSIDs, found by their shared sequence counter; about 225 KB
    // when on
    if (karma_detect && Globalreg::globalreg->kismet_config->fetch_opt_bool("dot11.karma.seq_detect", true)) {
        // Stream ids start at random, so ids of different runs (kismetdb device records)
        // rarely meet
        std::random_device rd;
        const uint64_t id_seed = (static_cast<uint64_t>(rd()) << 32) | rd();

        seqstream = std::make_unique<dot11_seqstream::tracker>(
                Globalreg::globalreg->kismet_config->fetch_opt_uint("dot11.karma.seq_min_bssids",
                    dot11_seqstream::default_min_bssids),
                dot11_seqstream::first_stream_id(id_seed));
    }

    // Register js module for UI
    std::shared_ptr<kis_httpd_registry> httpregistry =
        Globalreg::fetch_mandatory_global_as<kis_httpd_registry>();
    httpregistry->register_js_module("kismet_ui_dot11", "js/kismet.ui.dot11.js");

    auto httpd = Globalreg::fetch_mandatory_global_as<kis_net_beast_httpd>();

    httpd->register_route("/phy/phy80211/clients-of/:key/clients", {"GET", "POST"}, httpd->RO_ROLE, {},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    auto cl = std::make_shared<tracker_element_vector>();
                    auto key = string_to_n<device_key>(con->uri_params()[":key"]);

                    if (key.get_error())
                        throw kis_net_web_request_error("invalid key");

                    auto dev = devicetracker->fetch_device(key);

                    if (dev == nullptr)
                        return cl;

                    // Copy the client keys under the device lock, then look them up after
                    // releasing it; the device list is locked before devices
                    std::vector<device_key> client_keys;

                    {
                        kis_device_lock dlk(dev, true);

                        auto dot11 = dev->get_sub_as<dot11_tracked_device>(dot11_device_entry_id);

                        if (dot11 == nullptr)
                            return cl;

                        for (const auto& ci : *dot11->get_associated_client_map())
                            client_keys.push_back(static_cast<tracker_element_device_key *>(ci.second.get())->get());
                    }

                    for (const auto& k : client_keys) {
                        auto d = devicetracker->fetch_device(k);
                        if (d != nullptr)
                            cl->push_back(d);
                    }

                    return cl;
                }));

    httpd->register_route("/phy/phy80211/inferred_clients", {"GET", "POST"}, httpd->RO_ROLE, {},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    auto ret = std::make_shared<tracker_element_map>();

                    auto f_on = entrytracker->register_and_get_field_as<tracker_element_uint8>(
                            "dot11.inferred.enabled", tracker_element_factory<tracker_element_uint8>(),
                            "inferring clients from control frames is enabled");
                    auto f_n = entrytracker->register_and_get_field_as<tracker_element_uint64>(
                            "dot11.inferred.candidates", tracker_element_factory<tracker_element_uint64>(),
                            "addresses waiting to be inferred as clients");
                    auto f_max = entrytracker->register_and_get_field_as<tracker_element_uint64>(
                            "dot11.inferred.max_candidates", tracker_element_factory<tracker_element_uint64>(),
                            "most addresses kept waiting");
                    auto f_promoted = entrytracker->register_and_get_field_as<tracker_element_uint64>(
                            "dot11.inferred.promoted", tracker_element_factory<tracker_element_uint64>(),
                            "addresses that became inferred clients");
                    auto f_evicted = entrytracker->register_and_get_field_as<tracker_element_uint64>(
                            "dot11.inferred.evicted", tracker_element_factory<tracker_element_uint64>(),
                            "waiting addresses dropped because the table was full");

                    size_t n;
                    uint64_t promoted, evicted;
                    ctrl_candidates.stats(n, promoted, evicted);

                    f_on->set(infer_clients);
                    f_n->set(n);
                    f_max->set(dot11_ctrl_candidates::max_candidates);
                    f_promoted->set(promoted);
                    f_evicted->set(evicted);

                    ret->insert(f_on);
                    ret->insert(f_n);
                    ret->insert(f_max);
                    ret->insert(f_promoted);
                    ret->insert(f_evicted);

                    return ret;
                }));

    httpd->register_route("/phy/phy80211/related-to/:key/devices", {"GET", "POST"}, httpd->RO_ROLE, {},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    auto cl = std::make_shared<tracker_element_vector>();
                    auto key = string_to_n<device_key>(con->uri_params()[":key"]);

                    if (key.get_error())
                        throw kis_net_web_request_error("invalid key");

                    auto dev = devicetracker->fetch_device(key);

                    if (dev == nullptr)
                        return cl;

                    // Make a map of devices we've already looked at
                    std::map<device_key, bool> seen_nodes;

                    std::function<void (std::shared_ptr<kis_tracked_device_base>)> find_clients =
                        [&](std::shared_ptr<kis_tracked_device_base> dev) {

                        // Don't add devices we've already added
                        if (seen_nodes.find(dev->get_key()) != seen_nodes.end())
                            return;

                        // Copy the client keys under the device lock, and recurse after
                        // releasing it; the device list is locked before devices
                        std::vector<device_key> client_keys;

                        {
                            kis_device_lock dlk(dev, true);

                            // Don't add non-dot11 devices
                            auto dot11 =
                                dev->get_sub_as<dot11_tracked_device>(dot11_device_entry_id);

                            if (dot11 == nullptr)
                                return;

                            // Add this device
                            seen_nodes[dev->get_key()] = true;
                            cl->push_back(dev);

                            for (const auto& ci : *dot11->get_associated_client_map())
                                client_keys.push_back(static_cast<tracker_element_device_key *>(ci.second.get())->get());
                        }

                        // For every client, repeat, looking for associated clients and shard APs
                        for (const auto& k : client_keys) {
                            auto d = devicetracker->fetch_device(k);

                            if (d != nullptr)
                                find_clients(d);
                        }
                    };

                    find_clients(dev);

                    return cl;
                }));

    httpd->register_route("/phy/phy80211/by-key/:key/device/:device/pcap/handshake", {"GET"}, httpd->RO_ROLE, {"pcap"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    auto key = string_to_n<device_key>(con->uri_params()[":key"]);
                    auto device = string_to_n<mac_addr>(con->uri_params()[":device"]);

                    if (key.get_error())
                        throw kis_net_web_request_error("invalid key");

                    if (device.error())
                        throw kis_net_web_request_error("invalid device mac");

                    auto dev = devicetracker->fetch_device(key);

                    if (dev == nullptr)
                        throw kis_net_web_not_found_error("unknown device");

                    auto dot11 = dev->get_sub_as<dot11_tracked_device>(dot11_device_entry_id);

                    if (dot11 == nullptr)
                        throw kis_net_web_not_found_error("not an 802.11 device");

                    con->set_target_file(fmt::format("{}-{}-handshake.pcap", dev->get_macaddr(), device));

                    return generate_handshake_pcap(con, dev, dot11, device, "handshake");
                }));

    httpd->register_route("/phy/phy80211/by-key/:key/pcap/handshake-pmkid", {"GET"}, httpd->RO_ROLE, {"pcap"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    auto key = string_to_n<device_key>(con->uri_params()[":key"]);

                    if (key.get_error())
                        throw kis_net_web_request_error("invalid key");

                    auto dev = devicetracker->fetch_device(key);

                    if (dev == nullptr)
                        throw kis_net_web_not_found_error("unknown device");

                    auto dot11 = dev->get_sub_as<dot11_tracked_device>(dot11_device_entry_id);

                    if (dot11 == nullptr)
                        throw kis_net_web_not_found_error("not an 802.11 device");

                    con->set_target_file(fmt::format("{}-pmkid.pcap", dev->get_macaddr()));
                    return generate_handshake_pcap(con, dev, dot11, mac_addr(), "pmkid");
                }));

    httpd->register_route("/phy/phy80211/pcap/by-bssid/:mac/packets", {"GET"}, httpd->RO_ROLE, {"pcapng"},
            std::make_shared<kis_net_web_function_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    auto mac = string_to_n<mac_addr>(con->uri_params()[":mac"]);

                    if (mac.error())
                        throw kis_net_web_request_error("invalid mac");

                    auto pcapng =
                    std::make_shared<pcapng_stream_packetchain<pcapng_phy80211_accept_ftor, pcapng_stream_select_ftor>>(&con->response_stream(),
                            pcapng_phy80211_accept_ftor(mac), pcapng_stream_select_ftor(), (size_t) 1024*512);

                    con->clear_timeout();
                    con->set_target_file(fmt::format("kismet-80211-bssid-{}.pcapng", mac));

                    scoped_streamer stream_reg(streamtracker, pcapng, fmt::format("kismet-80211-bssid{}.pcapng", mac),
                            "pcapng", "httpd",
                            fmt::format("pcapng of packets for phy80211 bssid  {}", mac));

                    pcapng->start_stream();

                    // Once the packet handler exists to stop; runs at once if the client already left
                    con->set_closure_cb([pcapng]() { pcapng->stop_stream("http connection lost"); });

                    pcapng->block_until_stream_done();

                }));

    register_rate_history();
}

kis_80211_phy::~kis_80211_phy() {
    packetchain->remove_handler(&phydot11_packethook_wep, CHAINPOS_DECRYPT);
    packetchain->remove_handler(&phydot11_packethook_dot11, CHAINPOS_LLCDISSECT);
    packetchain->remove_handler(&phydot11_packethook_assign, CHAINPOS_POSTCAP);
    packetchain->remove_handler(&packet_dot11_common_classifier, CHAINPOS_CLASSIFIER);
    packetchain->remove_handler(&packet_dot11_content_filter, CHAINPOS_LOGGING);
    if (pack_comp_its >= 0)
        packetchain->remove_handler(&packet_dot11_its_dissector, CHAINPOS_DATADISSECT);

    timetracker->remove_timer(device_idle_timer);
    timetracker->remove_timer(rate_history_timer);
    timetracker->remove_timer(pending_alert_timer);
    timetracker->remove_timer(its_hazard_timer);
    if (regex_skip_timer >= 0)
        timetracker->remove_timer(regex_skip_timer);
}

void kis_80211_phy::log_regex_skips() {
    if (const auto n = apspoof_skips.take(); n != 0)
        _MSG_ERROR("alerts.apspoof.rule: {} SSID matches hit the regex limits in the last minute and were "
                "treated as not matching; a rule's ssid regex is too costly", n);

    if (const auto n = canary_skips.take(); n != 0)
        _MSG_ERROR("alerts.ssidcanary.rule: {} SSID matches hit the regex limits in the last minute and were "
                "treated as not matching; a rule's ssid regex is too costly", n);
}

static bool channel_named(const std::string& c) {
    return !c.empty() && c != "0";
}

// The element channel (DS Parameter Set, S1G operation) is only parsed with the other tags, in
// handle_ssid / handle_ssid_s1g, which apply it later in the same packet; the device updates
// before that have none
static const std::string no_element_channel;

// Set the device channel from this frame (dot11_channel::decide): the element channel, else the
// source's channel string the common update set, else the channel of the frame frequency when the
// device has none, or the update moved its frequency and no named channel in the band holds it.
// radio: the common update applied UCD_UPDATE_FREQUENCIES to the device for this frame;
// freq_changed: it moved the device frequency.  Caller holds the device.
static void apply_dot11_channel(kis_tracked_device_base& dev, dot11_tracked_device& dot11,
        const kis_packet& pack, const std::string& element_channel, bool radio, bool freq_changed) {
    const auto& common = pack.common_info;
    const auto& sig = pack.signal_info;

    dot11_channel::frame f;
    f.element = channel_named(element_channel);
    f.capture = radio && ((common.common_info_ok && channel_named(common.channel)) ||
            (sig.data_ok && channel_named(sig.channel)));
    // The frequency update_device_radio takes
    if (common.common_info_ok && freq_bounds::khz_valid(common.freq_khz))
        f.khz = common.freq_khz;
    else if (sig.data_ok)
        f.khz = sig.freq_khz;
    f.freq_changed = radio && freq_changed;
    f.has_channel = dev.has_channel();

    const auto d = dot11_channel::decide(dot11.get_channel_memo(), f);
    dot11.set_channel_memo(d.next);

    if (d.act == dot11_channel::action::element) {
        dev.set_channel(element_channel);
    } else if (d.act == dot11_channel::action::freq) {
        try {
            dev.set_channel(kis_80211_phy::khz_to_channel(f.khz));
        } catch (...) { }
    }
}

// Whether the caller gives the device the BSS role (AP or client) of this frame; false keeps an
// OCB station's roles when the frame only names it (dot11_its::ocb_bss_role_change).  A frame
// the OCB station sent itself (sent: it is address 2) moves it to the BSS: the role overrides
// the peer role OCB frames gave it, unless it already has a BSS role (a WDS AP), and the device keeps
// DOT11_DEVICE_TYPE_OCB as a record that it sent them.  An IBSS peer role is kept.  When the
// common update gave the device this frame's frequency (freq_applied), this frame's channel also
// replaces the OCB one, as for a device whose frequency moved, even when the OCB station sent on
// the same frequency.  A frame with no channel leaves it as it was.  Caller holds the device.
[[nodiscard]] static bool take_bss_role(const std::shared_ptr<kis_tracked_device_base>& dev,
        const std::shared_ptr<dot11_tracked_device>& dot11,
        const std::shared_ptr<kis_packet>& in_pack, bool sent, bool freq_applied) {
    const auto change = dot11_its::ocb_bss_role_change(dot11->get_type_set(), dev->get_basic_type_set(), sent);

    if (change == dot11_its::ocb_bss_role::ignore)
        return false;
    if (change == dot11_its::ocb_bss_role::apply)
        return true;

    dev->bitclear_basic_type_set(KIS_DEVICE_BASICTYPE_PEER);
    dot11->ibss_peer = false;

    if (!freq_applied)
        return true;

    // Decided as for a new device; a frame with no frequency or source channel keeps the old
    // record along with the channel
    const auto prev = dot11->get_channel_memo();
    dot11->set_channel_memo({});
    apply_dot11_channel(*dev, *dot11, *in_pack, no_element_channel, true, true);

    if (dot11->get_channel_memo().src == dot11_channel::source::none)
        dot11->set_channel_memo(prev);

    return true;
}

// An advertised IBSS role: ad-hoc, until the device's own ESS beacons show it as an AP again
// (restore_ap_role).  Caller holds the device.
static void set_ibss_role(const std::shared_ptr<kis_tracked_device_base>& dev,
        const std::shared_ptr<dot11_tracked_device>& dot11, const device_display_type& adhoc_type) {
    if (!(dev->get_basic_type_set() & KIS_DEVICE_BASICTYPE_PEER))
        dot11->ibss_peer = true;

    dev->bitset_basic_type_set(KIS_DEVICE_BASICTYPE_PEER);
    dev->set_display_type(adhoc_type);
    dot11->bitset_type_set(DOT11_DEVICE_TYPE_ADHOC);
    dot11->update_randomized_mac(*dev);
}

// The BSSID's own ESS beacon or probe response after take_bss_role: undo the peer bit an IBSS
// role added and show it as an AP again; the AP and ad-hoc history bits stay.  Caller holds the device.
static void restore_ap_role(const std::shared_ptr<kis_tracked_device_base>& dev,
        const std::shared_ptr<dot11_tracked_device>& dot11, const device_display_type& ap_type,
        const device_display_type& adhoc_type) {
    if (dot11->ibss_peer) {
        dev->bitclear_basic_type_set(KIS_DEVICE_BASICTYPE_PEER);
        dot11->ibss_peer = false;
    }

    if (dev->get_display_type() == adhoc_type)
        dev->set_display_type(ap_type);
    else
        // Don't override WDS AP flags
        dev->set_display_type_ifnot(ap_type, (KIS_DEVICE_BASICTYPE_AP | KIS_DEVICE_BASICTYPE_PEER));
}

std::string kis_80211_phy::khz_to_channel(const double in_khz) {
    // Also keeps the int conversion below in range
    if (!freq_bounds::khz_valid(in_khz))
        throw std::runtime_error("invalid freq");

    int mhz = in_khz / 1000;

    // 802.11ah in the 902-928MHz band, numbered from 902MHz in 500kHz steps for every
    // channel width; the US plan, also used in Australia and New Zealand
    if (in_khz >= 902000 && in_khz <= 928000)
        return fmt::format("{}ah", static_cast<int>(std::lround((in_khz - 902000) / 500)));

    // Other S1G bands keep their half MHz centers
    if (mhz < 1000)
        return fmt::format("{}MHz", in_khz / 1000);

    if (mhz < 2412)
        return fmt::format("{}MHz", mhz);

    if (mhz == 2484)
        return "14";
    else if (mhz == 5935)
        return "2";
    else if (mhz < 2484)
        return fmt::format("{}", (mhz - 2407) / 5);
    else if (mhz >= 4910 && mhz <= 4980)
        return fmt::format("{}", (mhz - 4000) / 5);
    else if (mhz < 5950)
        return fmt::format("{}", (mhz - 5000) / 5);
    else if (mhz <= 45000) /* DMG band lower limit */
        return fmt::format("{}W6e", (mhz - 5950) / 5);
    else if (mhz >= 58320 && mhz <= 70200)
        return fmt::format("{}", (mhz - 56160) / 2160);
    else
        return fmt::format("{}MHz", mhz);
}

int kis_80211_phy::load_wepkeys() {
    // Convert the WEP mappings to our real map
    std::vector<std::string> raw_wepmap_vec;
    raw_wepmap_vec = Globalreg::globalreg->kismet_config->fetch_opt_vec("dot11.wepkey");
    for (size_t rwvi = 0; rwvi < raw_wepmap_vec.size(); rwvi++) {
        std::string wepline = raw_wepmap_vec[rwvi];

        size_t rwsplit = wepline.find(",");
        if (rwsplit == std::string::npos) {
            _MSG_FATAL("Malformed 'dot11.wepkey' option in the config file");
            Globalreg::globalreg->fatal_condition = 1;
            return -1;
        }

        mac_addr bssid_mac = wepline.substr(0, rwsplit).c_str();

        if (bssid_mac.state.error == 1) {
            _MSG_FATAL("Malformed 'dot11.wepkey' option in the config file");
            Globalreg::globalreg->fatal_condition = 1;
            return -1;
        }

        std::string rawkey = wepline.substr(rwsplit + 1, wepline.length() - (rwsplit + 1));

        unsigned char key[WEPKEY_MAX];
        int len = hex_to_uchar((unsigned char *) rawkey.c_str(), key);

        if (len != 5 && len != 13 && len != 16) {
            _MSG_FATAL("Invalid key length {} in a dot11.wepkey= config file entry for BSSID '{}'", len, bssid_mac);
            Globalreg::globalreg->fatal_condition = 1;
            return -1;
        }

        auto keyinfo = std::make_unique<dot11_wep_key>();
        keyinfo->bssid = bssid_mac;
        keyinfo->decrypted = 0;
        keyinfo->failed = 0;
        keyinfo->len = len;
        memcpy(keyinfo->key, key, sizeof(unsigned char) * WEPKEY_MAX);

        if (!wepkeys.emplace(bssid_mac, std::move(keyinfo)).second) {
            _MSG_ERROR("Duplicate 'dot11.wepkey' for BSSID '{}', using the first one", bssid_mac);
            continue;
        }

        _MSG_INFO("Using a {} byte WEP key for BSSID '{}'", len, bssid_mac);
    }

    return 1;
}


bool kis_80211_phy::device_is_a(const std::shared_ptr<kis_tracked_device_base>& dev) {
    return (dev->get_sub_as<dot11_tracked_device>(dot11_device_entry_id) != nullptr);
}

std::shared_ptr<dot11_tracked_device> kis_80211_phy::fetch_dot11_record(
        const std::shared_ptr<kis_tracked_device_base>& dev) {
    return dev->get_sub_as<dot11_tracked_device>(dot11_device_entry_id);
}

// Common classifier responsible for generating the common devices & mapping wifi packets
// to those devices
int kis_80211_phy::packet_dot11_common_classifier(CHAINCALL_PARMS) {
    // packetnum++;

    auto *d11phy = (kis_80211_phy *) auxdata;

    // Don't process errors, blocked, or dupes;  Filter them in survey mode
    //
    // TODO - handle duplicates where we combine attributes about them
    if (in_pack->error || in_pack->filtered) {
        if (d11phy->filter_survey_only)
            in_pack->filtered = true;
        return 0;
    }

    // Get the 802.11 info
    auto dot11info = in_pack->fetch<dot11_packinfo>(d11phy->pack_comp_80211);

    if (dot11info == nullptr)
        return 0;

    // Don't handle corrupt packets, and filter them if we're in survey only
    if (dot11info->corrupt) {
        if (d11phy->filter_survey_only)
            in_pack->filtered = true;

        return 0;
    }

    // Do nothing if it's not a beacon in survey mode
    if (d11phy->filter_survey_only &&
            (dot11info->type != packet_management || dot11info->subtype != packet_sub_beacon)) {
        in_pack->filtered = true;
        return 0;
    }

    if (!in_pack->common_info.common_info_ok) {
        return 0;
    }

    if (in_pack->signal_info.data_ok &&
            in_pack->signal_info.signal_dbm > d11phy->signal_too_loud_threshold &&
            in_pack->signal_info.signal_dbm < 0 &&
            d11phy->alertracker->potential_alert(d11phy->alert_tooloud_ref)) {

        std::stringstream ss;

        ss << "Saw packet with a reported signal level of " <<
            in_pack->signal_info.signal_dbm << " which is above the threshold of " <<
            d11phy->signal_too_loud_threshold << ".  Excessively high signal levels can " <<
            "be caused by misconfigured external amplifiers and lead to lost " <<
            "packets.";

        d11phy->alertracker->raise_alert(d11phy->alert_tooloud_ref, in_pack,
                dot11info->bssid_mac, dot11info->source_mac,
                dot11info->dest_mac, dot11info->other_mac,
                dot11info->channel, ss.str());
    }

    // Do nothing if it's corrupt
    if (dot11info->type == packet_noise || dot11info->corrupt ||
            in_pack->error || dot11info->type == packet_unknown ||
            dot11info->subtype == packet_sub_unknown) {
        in_pack->error = 1;
        return 0;
    }

    // Ignore packets with invalid checksums
    if (in_pack->crc_ok && !in_pack->checksum_valid) {
        return 0;
    }

    auto pack_datainfo = in_pack->fetch<kis_data_packinfo>(d11phy->pack_comp_basicdata);

    // Handle duplicates; we update seenby, location, and signals, but that's it.  The
    // dot11 info is shared with the original and other duplicates, so it's only read.
    if (in_pack->duplicate) {
        if (dot11info->type == packet_management) {
            if (dot11info->bssid_dev != nullptr) {
                unsigned int bflags = UCD_UPDATE_SEENBY | UCD_UPDATE_EXISTING_ONLY;

                if (dot11info->source_mac == dot11info->bssid_mac) {
                    bflags |= (UCD_UPDATE_FREQUENCIES | UCD_UPDATE_LOCATION);

                    if ((d11phy->signal_from_beacon && dot11info->subtype == packet_sub_beacon) ||
                            !d11phy->signal_from_beacon)
                        bflags |= UCD_UPDATE_SIGNAL;
                }

                d11phy->update_radio_device(dot11info->bssid_mac, in_pack, bflags, "Wi-Fi Device");
            }

            if (dot11info->ocb) {
                // Timing Advertisements, as for OCB data in handle_duplicate_data
                d11phy->handle_ocb_duplicate(in_pack, dot11info.get());
            } else if (dot11info->source_mac != dot11info->bssid_mac &&
                    dot11info->source_mac != Globalreg::globalreg->empty_mac &&
                    !(dot11info->source_mac.bitwise_and(Globalreg::globalreg->multicast_mac)) ) {

                unsigned int bflags = UCD_UPDATE_SEENBY | UCD_UPDATE_EXISTING_ONLY;

                // Only update source signal info if it's TO the AP, don't inherit the AP
                // resending bridged packets
                if (dot11info->distrib == distrib_to)
                    bflags |= (UCD_UPDATE_SIGNAL | UCD_UPDATE_FREQUENCIES | UCD_UPDATE_LOCATION);

                d11phy->update_radio_device(dot11info->source_mac, in_pack, bflags, "Wi-Fi Device");
            }

            if (dot11info->dest_mac != dot11info->source_mac &&
                    dot11info->dest_mac != dot11info->bssid_mac &&
                    dot11info->dest_mac != Globalreg::globalreg->empty_mac &&
                    !(dot11info->dest_mac.bitwise_and(Globalreg::globalreg->multicast_mac)) ) {

                d11phy->devicetracker->update_common_device(dot11info->dest_mac, d11phy,
                            in_pack, (UCD_UPDATE_SEENBY | UCD_UPDATE_EXISTING_ONLY),
                            "Wi-Fi Device (Inferred)");
            }
        } else if (dot11info->type == packet_data) {
            d11phy->handle_duplicate_data(in_pack, dot11info.get());
        } else if (dot11info->type == packet_phy && d11phy->track_control) {
            d11phy->handle_control_activity(in_pack, dot11info.get());
        }

        return 1;
    }

    // Devices are locked individually as they're updated; the fallback holds the device
    // list for the whole packet as well
    kis_unique_lock<kis_mutex> list_locker(d11phy->devicetracker->get_devicelist_mutex(),
            std::defer_lock, "phy80211 common_classifier");

    if (d11phy->global_device_lock) {
        KIS_CHECK_NO_DEVICE_LOCKS("phy80211 common_classifier");
        list_locker.lock("phy80211 common_classifier");
    }

    if (dot11info->type == packet_management) {
        // Resolve the common structures of management frames; this is a lot of code
        // copy and paste, but because this happens *every single packet* we probably
        // don't want to do much more complex object creation
        in_pack->common_info.type = packet_basic_mgmt;

        // Do we have a worker we have to call later?  We must defer workers until we release the locks
        // on devices
        bool associate_bssts = false;
        bool handle_probed_ssid = false;
        std::function<void ()> handle_probed_ssid_f;

        // Each device stays locked from its common update through the 802.11 update
        // below, and is released before the next device is locked
        kis_device_lock dev_held;

        // Raised once the BSSID's lock is released
        std::optional<directed_beacon_alert> directed_beacon;

        // False when the BSSID is an OCB station the frame only names (not address 2): it takes
        // no AP, IBSS, beacon or probe response role, channel, BSS timestamp or clients from it
        bool bss_role = true;
        bool bssid_freq_changed = false;

        if (dot11info->bssid_mac != Globalreg::globalreg->empty_mac &&
                !(dot11info->bssid_mac.bitwise_and(Globalreg::globalreg->multicast_mac)) ) {

            unsigned int bflags = UCD_UPDATE_SEENBY;

            if (dot11info->source_mac == dot11info->bssid_mac) {
                bflags |= (UCD_UPDATE_FREQUENCIES | UCD_UPDATE_PACKETS |
                        UCD_UPDATE_LOCATION | UCD_UPDATE_ENCRYPTION);

                if ((d11phy->signal_from_beacon && dot11info->subtype == packet_sub_beacon) ||
                        !d11phy->signal_from_beacon)
                    bflags |= UCD_UPDATE_SIGNAL;
            }

            dot11info->bssid_dev =
                d11phy->devicetracker->update_common_device(dot11info->bssid_mac, d11phy,
                        in_pack, bflags | UCD_UPDATE_DEFER_VIEWS, "Wi-Fi Device", dev_held,
                        &bssid_freq_changed);
        }

        if (dot11info->bssid_dev != nullptr) {
            dot11info->bssid_dot11 =
                dot11info->bssid_dev->get_sub_as<dot11_tracked_device>(d11phy->dot11_device_entry_id);

            if (dot11info->bssid_dot11 == NULL) {
                _MSG_INFO("Detected new 802.11 Wi-Fi access point {}",
                        dot11info->bssid_dev->get_macaddr());

                dot11info->bssid_dot11 =
                    std::make_shared<dot11_tracked_device>(d11phy->dot11_builder.get());

                dot11_tracked_device::attach_base_parent(dot11info->bssid_dot11,
                        dot11info->bssid_dev);

                dot11info->new_device = true;
            }

            dot11info->bssid_dot11->set_last_bssid(dot11info->bssid_dev->get_macaddr());

            const bool bssid_sent = dot11info->source_mac == dot11info->bssid_mac;
            bss_role =
                dot11_its::ocb_bss_role_change(dot11info->bssid_dot11->get_type_set(),
                        dot11info->bssid_dev->get_basic_type_set(), bssid_sent) != dot11_its::ocb_bss_role::ignore;

            // An OCB station only named as the BSSID keeps its channel
            if (bss_role)
                apply_dot11_channel(*dot11info->bssid_dev, *dot11info->bssid_dot11, *in_pack,
                        no_element_channel, bssid_sent, bssid_freq_changed);

            // Look at the BSS TS & other trends
            if (bss_role && dot11info->subtype == packet_sub_beacon && dot11info->distrib != distrib_adhoc) {
                auto bsts = dot11info->bssid_dot11->get_bss_timestamp();
                dot11info->bssid_dot11->set_bss_timestamp(dot11info->timestamp);

                // If we have a new device, look for related devices; use the apview to search other APs
                if (d11phy->associate_by_bssts && (bsts == 0 || dot11info->new_device) && d11phy->ap_view != nullptr) {
                    associate_bssts = true;
                }

                uint64_t diff = 0;

                if (dot11info->timestamp < bsts) {
                    diff = bsts - dot11info->timestamp;
                } else {
                    diff = dot11info->timestamp - bsts;
                }

                uint64_t bss_ts_wobble_s = 10;

                if ((uint64_t) dot11info->bssid_dev->get_last_time() <
                        in_pack->ts.tv_sec - bss_ts_wobble_s) {
                    if (dot11info->bssid_dot11->last_bss_invalid == 0) {
                        dot11info->bssid_dot11->last_bss_invalid = Globalreg::globalreg->last_tv_sec;
                        dot11info->bssid_dot11->bss_invalid_count = 1;
                    } else if (dot11info->bssid_dot11->last_bss_invalid - Globalreg::globalreg->last_tv_sec > 5) {
                        dot11info->bssid_dot11->last_bss_invalid = Globalreg::globalreg->last_tv_sec;
                        dot11info->bssid_dot11->bss_invalid_count = 1;
                    } else {
                        dot11info->bssid_dot11->last_bss_invalid = Globalreg::globalreg->last_tv_sec;
                        dot11info->bssid_dot11->bss_invalid_count++;
                    }

                    if (diff > bss_ts_wobble_s * 1000000L &&
                            dot11info->bssid_dot11->bss_invalid_count > 5) {
                        d11phy->alertracker->raise_alert(d11phy->alert_bssts_ref,
                                in_pack,
                                dot11info->bssid_mac, dot11info->source_mac,
                                dot11info->dest_mac, dot11info->other_mac,
                                dot11info->channel,
                                censor::format("Network {} BSS timestamp fluctuating.  This may indicate "
                                    "an 'evil twin' style attack where the BSSID of a legitimate AP "
                                    "is being spoofed.", dot11info->bssid_dev->get_macaddr()));
                    }
                }
            }

            const auto bssid_role = dot11_adhoc_conflict::advertised_role(
                    dot11info->subtype == packet_sub_beacon ||
                    dot11info->subtype == packet_sub_probe_resp,
                    dot11info->ess, dot11info->ibss, bssid_sent);
            const auto bssid_type = dot11_adhoc_conflict::frame_bss_type(bssid_role, dot11info->ibss);

            // AP or ad-hoc, as the BSSID last advertised
            if (!bss_role) {
                // Only named by the frame
            } else if (bssid_type == dot11_adhoc_conflict::bss_type::adhoc) {
                set_ibss_role(dot11info->bssid_dev, dot11info->bssid_dot11, d11phy->devtype_adhoc);
            } else if (bssid_type == dot11_adhoc_conflict::bss_type::keep) {
                // The IBSS bit with no role, such as in (re)association frames
            } else if (take_bss_role(dot11info->bssid_dev, dot11info->bssid_dot11, in_pack,
                        bssid_sent, bssid_sent)) {
                dot11info->bssid_dev->bitset_basic_type_radio(KIS_DEVICE_BASICTYPE_AP);

                if (bssid_type == dot11_adhoc_conflict::bss_type::ap)
                    restore_ap_role(dot11info->bssid_dev, dot11info->bssid_dot11, d11phy->devtype_ap,
                            d11phy->devtype_adhoc);
                else
                    // Don't override WDS AP flags, or the ad-hoc role the BSSID last advertised
                    dot11info->bssid_dev->set_display_type_ifnot(d11phy->devtype_ap, (KIS_DEVICE_BASICTYPE_AP | KIS_DEVICE_BASICTYPE_PEER));
            }

            if (bss_role)
                d11phy->note_adhoc_conflict_role(dot11info.get(), bssid_role);

            // Do some maintenance on the bssid device if we're a beacon or other ssid-carrying
            // packet; the SSID alerts always run, but an OCB station only named as the BSSID
            // takes no AP type (or channel, in handle_ssid) from someone else's beacon

            if (dot11info->subtype == packet_sub_beacon) {
                // Needs only addr1, so it runs before handle_ssid skips repeated tags
                directed_beacon = d11phy->directed_beacon_check(dot11info->bssid_dev,
                        dot11info->bssid_dot11, in_pack, dot11info);

                d11phy->handle_ssid(dot11info->bssid_dev, dot11info->bssid_dot11,
						in_pack, dot11info);
                if (bss_role) {
                    dot11info->bssid_dot11->set_last_beacon_timestamp(in_pack->ts.tv_sec);
                    dot11info->bssid_dot11->bitset_type_set(DOT11_DEVICE_TYPE_BEACON_AP);
                    dot11info->bssid_dot11->update_randomized_mac(*dot11info->bssid_dev);
                }
            } else if (dot11info->subtype == packet_sub_probe_resp) {
                d11phy->handle_ssid(dot11info->bssid_dev, dot11info->bssid_dot11,
						in_pack, dot11info);
                if (bss_role) {
                    dot11info->bssid_dot11->bitset_type_set(DOT11_DEVICE_TYPE_PROBE_AP);
                    dot11info->bssid_dot11->update_randomized_mac(*dot11info->bssid_dev);
                }
            }

            if (dot11info->subtype == packet_sub_beacon ||
                    dot11info->subtype == packet_sub_probe_resp ||
                    dot11info->subtype == packet_sub_action) {
                d11phy->handle_chan_switch(dot11info->bssid_dev, dot11info->bssid_dot11,
                        in_pack, dot11info);
            }

            d11phy->devicetracker->update_packet_views(dot11info->bssid_dev);
        }

        d11phy->revoke_its_station(dot11info->bssid_dev, dot11info->bssid_dot11, dot11info.get());
        dev_held.unlock();

        if (directed_beacon)
            d11phy->raise_directed_beacon_alert(dot11info->bssid_dev, dot11info->bssid_dot11,
                    in_pack, *directed_beacon);

        // BSSs the transmitting AP advertises for others on the same radio
        d11phy->handle_mbssid(in_pack, dot11info);

        d11phy->handle_seq_stream(in_pack, dot11info);

        bool source_freq_changed = false;

        if (dot11info->source_mac != dot11info->bssid_mac &&
                dot11info->source_mac != Globalreg::globalreg->empty_mac &&
                !(dot11info->source_mac.bitwise_and(Globalreg::globalreg->multicast_mac)) ) {

            unsigned int bflags = (UCD_UPDATE_PACKETS | UCD_UPDATE_ENCRYPTION);

            // An OCB frame's signal and seen-by go to its source only once the guard passes
            if (!dot11info->ocb)
                bflags |= (UCD_UPDATE_SEENBY | UCD_UPDATE_SIGNAL | UCD_UPDATE_FREQUENCIES |
                        UCD_UPDATE_LOCATION);

            dot11info->source_dev =
                d11phy->devicetracker->update_common_device(dot11info->source_mac, d11phy,
                        in_pack, bflags | UCD_UPDATE_DEFER_VIEWS, "Wi-Fi Device", dev_held,
                        &source_freq_changed);
        }

        if (dot11info->source_dev != nullptr) {
            dot11info->source_dot11 =
                dot11info->source_dev->get_sub_as<dot11_tracked_device>(d11phy->dot11_device_entry_id);

            if (dot11info->source_dot11 == nullptr) {
                _MSG_INFO("Detected new 802.11 Wi-Fi device {}",
                        dot11info->source_dev->get_macaddr());

                dot11info->source_dot11 =
                    std::make_shared<dot11_tracked_device>(d11phy->dot11_builder.get());

                dot11_tracked_device::attach_base_parent(dot11info->source_dot11,
                        dot11info->source_dev);

                dot11info->new_device = true;
            }

            // Frames without a usable BSSID (probe requests carry the broadcast address) say
            // nothing about the association, so they leave last_bssid alone
            if (dot11info->bssid_dev != nullptr)
                dot11info->source_dot11->set_last_bssid(dot11info->bssid_mac);

            // handle_ocb_source sets an OCB station's channel once the guard passes
            if (!dot11info->ocb)
                apply_dot11_channel(*dot11info->source_dev, *dot11info->source_dot11, *in_pack,
                        no_element_channel, true, source_freq_changed);

            // Not the BSSID, so only an IBSS beacon or probe response shows its role
            const auto source_type = dot11_adhoc_conflict::frame_bss_type(
                    dot11_adhoc_conflict::advertised_role(
                        dot11info->subtype == packet_sub_beacon ||
                        dot11info->subtype == packet_sub_probe_resp,
                        dot11info->ess, dot11info->ibss, false),
                    dot11info->ibss);

            if (dot11info->ocb) {
                d11phy->handle_ocb_source(dot11info->source_dev, dot11info->source_dot11, in_pack,
                        dot11info.get(), UCD_UPDATE_DEFER_VIEWS);
            } else if (source_type == dot11_adhoc_conflict::bss_type::adhoc) {
                // An IBSS member advertising its network
                set_ibss_role(dot11info->source_dev, dot11info->source_dot11, d11phy->devtype_adhoc);
            } else if (source_type == dot11_adhoc_conflict::bss_type::keep) {
                // The IBSS bit with no role, such as in (re)association frames
            } else if (take_bss_role(dot11info->source_dev, dot11info->source_dot11, in_pack,
                        true, true)) {
                // If it's the source of a mgmt packet, it's got to be a wifi device of
                // some sort and not just bridged
                dot11info->source_dev->set_display_type_ifnotany(d11phy->devtype_client, (KIS_DEVICE_BASICTYPE_CLIENT | KIS_DEVICE_BASICTYPE_AP));
                dot11info->source_dev->bitset_basic_type_radio(KIS_DEVICE_BASICTYPE_CLIENT);
                dot11info->source_dot11->update_randomized_mac(*dot11info->source_dev);
            }

            if (dot11info->subtype == packet_sub_probe_req ||
                    dot11info->subtype == packet_sub_association_req ||
                    dot11info->subtype == packet_sub_reassociation_req) {
                in_pack->tag_map["DOT11_PROBE_REQ"] = true;
                handle_probed_ssid = true;
            }

            d11phy->devicetracker->update_packet_views(dot11info->source_dev);
        }

        d11phy->revoke_its_station(dot11info->source_dev, dot11info->source_dot11, dot11info.get());
        dev_held.unlock();

        if (dot11info->dest_mac != dot11info->source_mac &&
                dot11info->dest_mac != dot11info->bssid_mac &&
                dot11info->dest_mac != Globalreg::globalreg->empty_mac &&
                !(dot11info->dest_mac.bitwise_and(Globalreg::globalreg->multicast_mac)) ) {

            dot11info->dest_dev =
                d11phy->devicetracker->update_common_device(dot11info->dest_mac, d11phy,
                        in_pack, (UCD_UPDATE_SEENBY | UCD_UPDATE_PACKETS | UCD_UPDATE_DEFER_VIEWS),
                        "Wi-Fi Device (Inferred)", dev_held);
        }

        if (dot11info->dest_dev != nullptr) {
            dot11info->dest_dot11 =
                dot11info->dest_dev->get_sub_as<dot11_tracked_device>(d11phy->dot11_device_entry_id);

            if (dot11info->dest_dot11 == nullptr) {
                _MSG_INFO("Detected new 802.11 Wi-Fi device {}", dot11info->dest_dev->get_macaddr());

                dot11info->dest_dot11 =
                    std::make_shared<dot11_tracked_device>(d11phy->dot11_builder.get());

                dot11_tracked_device::attach_base_parent(dot11info->dest_dot11, dot11info->dest_dev);

                dot11info->new_device = true;
            }

            if (dot11info->ocb) {
                d11phy->handle_ocb_dest(dot11info->dest_dev, dot11info->dest_dot11);
            } else if (take_bss_role(dot11info->dest_dev, dot11info->dest_dot11, in_pack,
                        false, false)) {
                // If it's receiving a management packet, it must be a wifi device
                dot11info->dest_dev->set_display_type_ifnotany(d11phy->devtype_client, (KIS_DEVICE_BASICTYPE_CLIENT | KIS_DEVICE_BASICTYPE_AP));
                dot11info->dest_dev->bitset_basic_type_radio(KIS_DEVICE_BASICTYPE_CLIENT);
                dot11info->dest_dot11->update_randomized_mac(*dot11info->dest_dev);
            }

            d11phy->devicetracker->update_packet_views(dot11info->dest_dev);
        }

        d11phy->revoke_its_station(dot11info->dest_dev, dot11info->dest_dot11, dot11info.get());
        dev_held.unlock();

        // The OCB spoof alerts for a Timing Advertisement, and for a revoked ITS station when
        // there's no BSSID device to raise them below, and ADHOCCONFLICT
        if (!dot11info->pending_alerts.empty())
            d11phy->raise_pending_alerts(in_pack, dot11info.get());

        // process_client reads the client capabilities from the IE tags of (re)association
        // requests; dissect them now, with no device locked, and handle_probed_ssid reuses this
        if (dot11info->subtype == packet_sub_association_req ||
                dot11info->subtype == packet_sub_reassociation_req)
            d11phy->packet_dot11_ie_dissect_once(in_pack.get(), dot11info.get());

        // Safety check that our BSSID device exists
        if (dot11info->bssid_dev != nullptr) {
            // Perform multi-device correlation under devicelist lock

            // Now we've instantiated and mapped all the possible devices and dot11 devices; now
            // populate the per-client records for any which have mgmt communication; an OCB
            // station only named as the BSSID gets no clients from the frame

            if (bss_role && dot11info->source_dev != nullptr)
                d11phy->process_client(dot11info->bssid_dev, dot11info->bssid_dot11,
                        dot11info->source_dev, dot11info->source_dot11,
                        in_pack, dot11info, pack_datainfo);

            // An AP sends deauths, disassocs and auth responses to stations that were never
            // associated (reason 7, class 3 frame from a nonassociated STA), so a management
            // frame to an address only updates a client record created by a frame from it;
            // it never makes it a client (client map, last_bssid) on its own.  Probe responses
            // come from every AP in range while the client scans, so they don't count at all.
            if (dot11info->dest_dev != nullptr && bss_role) {
                if (dot11info->type == packet_management &&
                        dot11info->subtype == packet_sub_probe_resp) {
                    // Don't map probe respsonses as clients
                } else {
                    d11phy->process_client(dot11info->bssid_dev, dot11info->bssid_dot11,
                            dot11info->dest_dev, dot11info->dest_dot11,
                            in_pack, dot11info, pack_datainfo, true);
                }
            }

            d11phy->raise_pending_alerts(in_pack, dot11info.get());

            // Look for DEAUTH floods
            if (dot11info->bssid_dot11 != NULL && (dot11info->subtype == packet_sub_disassociation ||
                    dot11info->subtype == packet_sub_deauthentication)) {
                kis_device_lock bssid_lg(dot11info->bssid_dev, false);

                if (dot11info->subtype == packet_sub_disassociation) {
                    in_pack->tag_map["DOT11_DISASSOCIATION"] = true;

                } else if (dot11info->subtype == packet_sub_deauthentication) {
                    in_pack->tag_map["DOT11_DEAUTHENTICATION"] = true;
                }

                // if we're w/in time of the last one, update, otherwise clear
                uint64_t now = Globalreg::globalreg->last_tv_sec;

                if (now - dot11info->bssid_dot11->get_client_disconnects_last() > 1)
                    dot11info->bssid_dot11->set_client_disconnects(1);
                else
                    dot11info->bssid_dot11->inc_client_disconnects(1);

                dot11info->bssid_dot11->set_client_disconnects_last(now);

                if (dot11info->bssid_dot11->get_client_disconnects() > 10) {
                    if (d11phy->alertracker->potential_alert(d11phy->alert_deauthflood_ref)) {
                        auto al = censor::format("Deauth/Disassociate flood on {}", dot11info->bssid_mac);

                        d11phy->alertracker->raise_alert(d11phy->alert_deauthflood_ref, in_pack,
                            dot11info->bssid_mac, dot11info->source_mac,
                            dot11info->dest_mac, dot11info->other_mac,
                            dot11info->channel, al);
                    }

                    dot11info->bssid_dot11->set_client_disconnects(1);
                }
            }

            // alerts on broadcast deauths
            if  ((dot11info->subtype == packet_sub_disassociation ||
                        dot11info->subtype == packet_sub_deauthentication) &&
                    dot11info->dest_mac == Globalreg::globalreg->broadcast_mac &&
                    d11phy->alertracker->potential_alert(d11phy->alert_bcastdcon_ref)) {

                auto al = censor::format("IEEE80211 Access Point BSSID {} broadcast deauthentication "
                        "or disassociation of all clients; Either the AP is shutting down or this "
                        "is indicative of a possible denial of service attack.",
                        dot11info->bssid_dev->get_macaddr());

                d11phy->alertracker->raise_alert(d11phy->alert_bcastdcon_ref, in_pack,
                        dot11info->bssid_mac, dot11info->source_mac,
                        dot11info->dest_mac, dot11info->other_mac,
                        dot11info->channel, al);
            }

            if (dot11info->subtype == packet_sub_deauthentication)
                d11phy->handle_wsc_deauth(in_pack.get(), dot11info.get());
        }

        // BSSTS relationship worker
        if (associate_bssts) {
            auto bss_worker =
                device_tracker_view_function_worker([in_pack, dot11info, d11phy](std::shared_ptr<kis_tracked_device_base> dev) -> bool {
                        auto bssid_dot11 =
                            dev->get_sub_as<dot11_tracked_device>(d11phy->dot11_device_entry_id);

                        if (bssid_dot11 == nullptr)
                            return false;

                        if (dev->get_key() == dot11info->bssid_dev->get_key())
                            return false;

                        auto bsts = bssid_dot11->get_bss_timestamp();
                        auto last_time = dev->get_last_time();

                        // Guesstimate the time shift from the last time we saw the AP to now, at
                        // second precision
                        if (last_time < in_pack->ts.tv_sec)
                            bsts += (in_pack->ts.tv_sec - last_time) * 1'000'000;
                        else
                            bsts -= (last_time - in_pack->ts.tv_sec) * 1'000'000;

                        uint64_t diff;

                        if (dot11info->timestamp < bsts)
                            diff = bsts - dot11info->timestamp;
                        else
                            diff = dot11info->timestamp - bsts;

                        return diff < d11phy->bss_ts_group_usec;
                });

            // Each AP is locked as it's checked; no device lock may be held here
            d11phy->ap_view->do_device_work(bss_worker);

            // Link both directions together so neither side is seen without the other
            for (const auto& ri : *(bss_worker.getMatchedDevices())) {
                auto rdev = std::static_pointer_cast<kis_tracked_device_base>(ri);
                kis_device_pair_lock plk(dot11info->bssid_dev, rdev);

                dot11info->bssid_dev->add_related_device("dot11_bssts_similar", rdev->get_key());
                rdev->add_related_device("dot11_bssts_similar", dot11info->bssid_dev->get_key());
            }
        }

        // Reap the async ssid probe outside of lock
        if (handle_probed_ssid)
            d11phy->handle_probed_ssid(dot11info->source_dev, dot11info->source_dot11,
                    in_pack, dot11info);

        // Association responses carry no SSID, but their IE tags are parsed by the client
        // and can carry exploits
        if (dot11info->subtype == packet_sub_association_resp ||
                dot11info->subtype == packet_sub_reassociation_resp)
            d11phy->packet_dot11_ie_dissector(in_pack.get(), dot11info.get());

    } else if (dot11info->type == packet_phy) {
        // Control frames are so often bogus that they never create devices; even on "good"
        // cards like the ath9k that gives a flood of garbage.  They're only counted on
        // devices already known.
        in_pack->common_info.type = packet_basic_phy;

        if (d11phy->track_control)
            d11phy->handle_control_activity(in_pack, dot11info.get());
    } else if (dot11info->type == packet_data) {
        in_pack->common_info.type = packet_basic_data;

        // WPS M3 floods; the AP sends M3 as the enrollee, so this runs for the sender
        // whether it is a station or the BSSID itself
        auto wps_flood = [&](const std::shared_ptr<dot11_tracked_device>& sender) {
            if (!d11phy->packet_dot11_wps_m3(in_pack.get()))
                return;

            // if we're w/in time of the last one, update, otherwise clear
            uint64_t now = Globalreg::globalreg->last_tv_sec;

            if (now - sender->get_wps_m3_last() > (60 * 5))
                sender->set_wps_m3_count(1);
            else
                sender->inc_wps_m3_count(1);

            sender->set_wps_m3_last(now);

            if (sender->get_wps_m3_count() > 5) {
                if (d11phy->alertracker->potential_alert(d11phy->alert_wpsbrute_ref)) {
                    auto al = censor::format("IEEE80211 AP {} sending excessive number of WPS "
                        "messages which may indicate a WPS brute force attack such as Reaver",
                        dot11info->bssid_mac);

                    d11phy->alertracker->raise_alert(d11phy->alert_wpsbrute_ref,
                            in_pack,
                            dot11info->bssid_mac, dot11info->source_mac,
                            dot11info->dest_mac, dot11info->other_mac,
                            dot11info->channel, al);
                }

                sender->set_wps_m3_count(1);
            }
        };

        unsigned int update_flags = 0;

        // Don't create devices from null/qosnull packets, they seem to often be
        // corrupt and produce bogus devices
        if (dot11info->subtype == packet_sub_data_null ||
                dot11info->subtype == packet_sub_data_qos_null) {
            update_flags = UCD_UPDATE_EXISTING_ONLY;
        }

        // Each device stays locked from its common update through the 802.11 update
        // below, and is released before the next device is locked
        kis_device_lock dev_held;

        // EAPOLSTAINVALID looks at unprotected 3-address frames from a station to a BSSID;
        // whether each side beacons is read under its lock, the frame after they're released
        const bool eapol_sta_frame = dot11info->distrib == distrib_to && dot11info->cryptset == 0 &&
            (dot11info->subtype == packet_sub_data || dot11info->subtype == packet_sub_data_qos_data);
        bool eapol_bssid_beacons = false;
        bool eapol_source_beacons = false;
        // UNPROTDATARSN: the dissector set the ethertype when the frame alone qualifies; the BSS
        // profile is read under the BSSID's lock, and the alert raised after it's released
        bool unprot_data_bss = false;
        // FOURADDREAPOL: whether address 4 is a client of address 1, read under address 1's lock
        bool four_addr_known_client = false;
        // The BSSID is an OCB station the frame only names (not from-DS, nor an ad-hoc source
        // with no BSSID): it takes no channel, role or clients from the frame
        bool bssid_named_only = false;
        bool bssid_freq_changed = false;
        // The BSSID sent the frame (address 2) from-DS, or as an ad-hoc source with no BSSID
        const bool bssid_sent = dot11info->distrib == distrib_from ||
            dot11info->source_mac == dot11info->bssid_mac;

        if (dot11info->bssid_mac != Globalreg::globalreg->empty_mac &&
                !(dot11info->bssid_mac.bitwise_and(Globalreg::globalreg->multicast_mac)) ) {

            unsigned int bflags = UCD_UPDATE_SEENBY;

            if (dot11info->source_mac == dot11info->bssid_mac) {
                bflags |= (UCD_UPDATE_FREQUENCIES | UCD_UPDATE_PACKETS |
                        UCD_UPDATE_LOCATION | UCD_UPDATE_ENCRYPTION | UCD_UPDATE_SEENBY);

                if (!d11phy->signal_from_beacon)
                    bflags |= UCD_UPDATE_SIGNAL;
            } else if (bssid_sent) {
                // Bridged traffic the AP sends: its radio, not its packet counts
                bflags |= (UCD_UPDATE_FREQUENCIES | UCD_UPDATE_LOCATION);

                if (!d11phy->signal_from_beacon)
                    bflags |= UCD_UPDATE_SIGNAL;
            }

            dot11info->bssid_dev =
                d11phy->devicetracker->update_common_device(dot11info->bssid_mac, d11phy,
                        in_pack, (update_flags | bflags), "Wi-Fi Device", dev_held,
                        &bssid_freq_changed);
        }

        if (dot11info->bssid_dev != nullptr) {
            dot11info->bssid_dot11 =
                dot11info->bssid_dev->get_sub_as<dot11_tracked_device>(d11phy->dot11_device_entry_id);

            if (dot11info->bssid_dot11 == nullptr) {
                _MSG_INFO("Detected new 802.11 Wi-Fi device {}", dot11info->bssid_dev->get_macaddr());

                dot11info->bssid_dot11 =
                    std::make_shared<dot11_tracked_device>(d11phy->dot11_builder.get());

                dot11_tracked_device::attach_base_parent(dot11info->bssid_dot11, dot11info->bssid_dev);

                dot11info->new_device = true;
            }

            dot11info->bssid_dot11->set_last_bssid(dot11info->bssid_dev->get_macaddr());

            bssid_named_only =
                dot11_its::ocb_bss_role_change(dot11info->bssid_dot11->get_type_set(),
                        dot11info->bssid_dev->get_basic_type_set(), bssid_sent) ==
                dot11_its::ocb_bss_role::ignore;

            // The channel moves only with the frequency, from frames the BSSID sent; others fill
            // an empty one.  An OCB station only named keeps its channel.
            if (!bssid_named_only)
                apply_dot11_channel(*dot11info->bssid_dev, *dot11info->bssid_dot11, *in_pack,
                        no_element_channel, bssid_sent, bssid_freq_changed);

            if (bssid_named_only) {
                // Only named by the frame
            } else if (dot11info->distrib == distrib_adhoc) {
                // Otherwise, we're some sort of adhoc device, until the BSSID's own ESS beacons
                // say otherwise (restore_ap_role)
                if (!(dot11info->bssid_dev->get_basic_type_set() & KIS_DEVICE_BASICTYPE_PEER))
                    dot11info->bssid_dot11->ibss_peer = true;
                dot11info->bssid_dev->bitset_basic_type_set(KIS_DEVICE_BASICTYPE_PEER);
                dot11info->bssid_dev->set_display_type(d11phy->devtype_adhoc);
            } else if (dot11info->distrib == distrib_inter) {
                // We don't change the type of the presumed bssid device here because it's not an AP;
                // not entirely sure how to record this relationship currently
            } else if (dot11info->distrib == distrib_from &&
                    take_bss_role(dot11info->bssid_dev, dot11info->bssid_dot11, in_pack,
                        true, bssid_sent)) {
                // If we're the bssid, sending (address 2) an ess data frame, we must be an access point
                dot11info->bssid_dev->bitset_basic_type_radio(KIS_DEVICE_BASICTYPE_AP);
                dot11info->bssid_dev->set_display_type(d11phy->devtype_ap);

                d11phy->note_adhoc_conflict_role(dot11info.get(), dot11_adhoc_conflict::role::ap);
            }

            dot11info->bssid_dot11->inc_datasize(dot11info->datasize);

            if (dot11info->fragmented) {
                dot11info->bssid_dot11->inc_num_fragments(1);
            }

            if (dot11info->retry) {
                dot11info->bssid_dot11->inc_num_retries(1);
                dot11info->bssid_dot11->inc_datasize_retry(dot11info->datasize);
            }

            if (dot11info->source_mac == dot11info->bssid_mac)
                wps_flood(dot11info->bssid_dot11);

            if (eapol_sta_frame)
                eapol_bssid_beacons =
                    dot11info->bssid_dot11->bitcheck_type_set(DOT11_DEVICE_TYPE_BEACON_AP) != 0;

            if (dot11info->ids_unprot_ethertype.has_value())
                unprot_data_bss = dot11_ids::unprot_data_bss(dot11info->bssid_dot11->bss_sec);
        }

        d11phy->revoke_its_station(dot11info->bssid_dev, dot11info->bssid_dot11, dot11info.get());
        dev_held.unlock();

        bool source_freq_changed = false;

        if (dot11info->source_mac != dot11info->bssid_mac &&
                dot11info->source_mac != Globalreg::globalreg->empty_mac &&
                !(dot11info->source_mac.bitwise_and(Globalreg::globalreg->multicast_mac)) ) {

            unsigned int bflags = (UCD_UPDATE_PACKETS | UCD_UPDATE_ENCRYPTION);

            // An OCB frame's seen-by goes to its source only once the guard passes
            if (!dot11info->ocb)
                bflags |= UCD_UPDATE_SEENBY;

            // Only update source signal info if it's TO the AP, don't inherit the AP
            // resending bridged packets
            if (dot11info->distrib == distrib_to)
                bflags |= (UCD_UPDATE_SIGNAL | UCD_UPDATE_FREQUENCIES |
                        UCD_UPDATE_LOCATION);

            dot11info->source_dev =
                d11phy->devicetracker->update_common_device(dot11info->source_mac, d11phy,
                        in_pack, (update_flags | bflags), "Wi-Fi Device", dev_held,
                        &source_freq_changed);
        }

        // If we have a source device, we know it's not originating from the same radio as the AP,
        // since source != bssid
        if (dot11info->source_dev != nullptr) {
            dot11info->source_dot11 =
                dot11info->source_dev->get_sub_as<dot11_tracked_device>(d11phy->dot11_device_entry_id);

            if (dot11info->source_dot11 == NULL) {
                _MSG_INFO("Detected new 802.11 Wi-Fi device {}", dot11info->source_dev->get_macaddr());

                dot11info->source_dot11 =
                    std::make_shared<dot11_tracked_device>(d11phy->dot11_builder.get());

                dot11_tracked_device::attach_base_parent(dot11info->source_dot11,
                        dot11info->source_dev);

                dot11info->new_device = true;
            }

            if (dot11info->bssid_dev != nullptr)
                dot11info->source_dot11->set_last_bssid(dot11info->bssid_mac);

            if (dot11info->distrib == distrib_to)
                apply_dot11_channel(*dot11info->source_dev, *dot11info->source_dot11, *in_pack,
                        no_element_channel, true, source_freq_changed);

            // The source is address 2 only to-DS and outside a BSS; from-DS and WDS frames name
            // it in address 3 or 4
            const bool source_sent = dot11info->distrib == distrib_to || dot11info->distrib == distrib_adhoc;

            if (dot11info->ocb) {
                d11phy->handle_ocb_source(dot11info->source_dev, dot11info->source_dot11, in_pack,
                        dot11info.get(), update_flags & UCD_UPDATE_DEFER_VIEWS);
            } else if (dot11info->subtype == packet_sub_data_null ||
                    dot11info->subtype == packet_sub_data_qos_null) {
                // Only wireless devices can send null function data
                if (take_bss_role(dot11info->source_dev, dot11info->source_dot11, in_pack,
                            source_sent, dot11info->distrib == distrib_to)) {
                    dot11info->source_dev->set_display_type_ifnotany(d11phy->devtype_client, (KIS_DEVICE_BASICTYPE_CLIENT | KIS_DEVICE_BASICTYPE_AP));
                    dot11info->source_dev->bitset_basic_type_radio(KIS_DEVICE_BASICTYPE_CLIENT);
                    dot11info->source_dot11->update_randomized_mac(*dot11info->source_dev);
                }
            } else if (dot11info->distrib == distrib_inter) {
                // If it's from the ess, we're some sort of wired device; set the type
                // accordingly.  Address 4 only names it, so an OCB station keeps its type.
                if (dot11_its::ocb_bss_role_change(dot11info->source_dot11->get_type_set(),
                            dot11info->source_dev->get_basic_type_set(), false) != dot11_its::ocb_bss_role::ignore) {
                    dot11info->source_dev->set_display_type_ifonly(d11phy->devtype_wds, KIS_DEVICE_BASICTYPE_PEER | KIS_DEVICE_BASICTYPE_DEVICE);
                    dot11info->source_dev->bitset_basic_type_set(KIS_DEVICE_BASICTYPE_PEER);
                    dot11info->source_dot11->ibss_peer = false;
                }

            } else if (dot11info->distrib == distrib_adhoc && dot11info->ibss) {
                // We're some sort of adhoc device
                dot11info->source_dev->bitset_basic_type_set(KIS_DEVICE_BASICTYPE_PEER);
                dot11info->source_dev->set_display_type(d11phy->devtype_adhoc);
            } else if (dot11info->distrib == distrib_from) {
                dot11info->source_dev->set_display_type_ifnotany(d11phy->devtype_bridged, (KIS_DEVICE_BASICTYPE_CLIENT | KIS_DEVICE_BASICTYPE_AP));
                dot11info->source_dev->bitset_basic_type_wired();
            } else if (take_bss_role(dot11info->source_dev, dot11info->source_dot11, in_pack,
                        source_sent, dot11info->distrib == distrib_to)) {
                dot11info->source_dev->set_display_type_ifnotany(d11phy->devtype_client, (KIS_DEVICE_BASICTYPE_CLIENT | KIS_DEVICE_BASICTYPE_AP));
                dot11info->source_dev->bitset_basic_type_radio(KIS_DEVICE_BASICTYPE_CLIENT);
                dot11info->source_dot11->update_randomized_mac(*dot11info->source_dev);

            }

            dot11info->source_dot11->inc_datasize(dot11info->datasize);

            if (dot11info->fragmented) {
                dot11info->source_dot11->inc_num_fragments(1);
            }

            if (dot11info->retry) {
                dot11info->source_dot11->inc_num_retries(1);
                dot11info->source_dot11->inc_datasize_retry(dot11info->datasize);
            }

            wps_flood(dot11info->source_dot11);

            if (eapol_sta_frame)
                eapol_source_beacons =
                    dot11info->source_dot11->bitcheck_type_set(DOT11_DEVICE_TYPE_BEACON_AP) != 0;
        }

        d11phy->revoke_its_station(dot11info->source_dev, dot11info->source_dot11, dot11info.get());
        dev_held.unlock();

        if (dot11info->dest_mac != dot11info->source_mac &&
                dot11info->dest_mac != dot11info->bssid_mac &&
                dot11info->dest_mac != Globalreg::globalreg->empty_mac &&
                !(dot11info->dest_mac.bitwise_and(Globalreg::globalreg->multicast_mac)) ) {

            dot11info->dest_dev =
                d11phy->devicetracker->update_common_device(dot11info->dest_mac, d11phy,
                        in_pack, (update_flags | UCD_UPDATE_SEENBY | UCD_UPDATE_PACKETS),
                        "Wi-Fi Device (Inferred)", dev_held);
        }

        if (dot11info->dest_dev != nullptr) {
            dot11info->dest_dot11 =
                dot11info->dest_dev->get_sub_as<dot11_tracked_device>(d11phy->dot11_device_entry_id);

            if (dot11info->dest_dot11 == nullptr) {
                _MSG_INFO("Detected new 802.11 Wi-Fi device {}", dot11info->dest_dev->get_macaddr());

                dot11info->dest_dot11 =
                    std::make_shared<dot11_tracked_device>(d11phy->dot11_builder.get());

                dot11_tracked_device::attach_base_parent(dot11info->dest_dot11,
                        dot11info->dest_dev);

                dot11info->new_device = true;
            }

            // If it's from the ess, we're some sort of wired device; set the type
            // accordingly
            if (dot11info->distrib == distrib_inter) {
                // An OCB station it only names keeps its type
                if (dot11_its::ocb_bss_role_change(dot11info->dest_dot11->get_type_set(),
                            dot11info->dest_dev->get_basic_type_set(), false) != dot11_its::ocb_bss_role::ignore) {
                    dot11info->dest_dev->bitset_basic_type_set(KIS_DEVICE_BASICTYPE_PEER);
                    dot11info->dest_dot11->ibss_peer = false;

                    dot11info->dest_dev->set_display_type_ifonly(d11phy->devtype_wds, KIS_DEVICE_BASICTYPE_PEER | KIS_DEVICE_BASICTYPE_DEVICE);
                }
            } else if (dot11info->ocb) {
                // Unicast OCB frames (GeoNetworking unicast, location service replies) go to
                // another OCB station, not an ad-hoc network
                d11phy->handle_ocb_dest(dot11info->dest_dev, dot11info->dest_dot11);
            } else if (dot11info->distrib == distrib_adhoc) {
                // Otherwise, we're some sort of adhoc device; an OCB station receiving it keeps its type
                if (dot11_its::ocb_bss_role_change(dot11info->dest_dot11->get_type_set(),
                            dot11info->dest_dev->get_basic_type_set(), false) != dot11_its::ocb_bss_role::ignore) {
                    if (!(dot11info->dest_dev->get_basic_type_set() & KIS_DEVICE_BASICTYPE_PEER))
                        dot11info->dest_dot11->ibss_peer = true;
                    dot11info->dest_dev->bitset_basic_type_set(KIS_DEVICE_BASICTYPE_PEER);
                    dot11info->dest_dev->set_display_type(d11phy->devtype_adhoc);
                }
            } else {
                // We can't define the type with only a destination device; we can't
                // call it wired or wireless until it talks itself
                dot11info->dest_dev->set_display_type_ifonly(d11phy->devtype_device, KIS_DEVICE_BASICTYPE_DEVICE);
            }

            dot11info->dest_dot11->inc_datasize(dot11info->datasize);

            if (dot11info->fragmented) {
                dot11info->dest_dot11->inc_num_fragments(1);
            }

            if (dot11info->retry) {
                dot11info->dest_dot11->inc_num_retries(1);
                dot11info->dest_dot11->inc_datasize_retry(dot11info->datasize);
            }

            // FOURADDREAPOL frames have address 3 = address 1, so this is the receiver (the
            // receive device below is skipped for them)
            if (dot11info->ids_four_addr_eapol && dot11info->dest_dot11->has_associated_client_map()) {
                const auto clients = dot11info->dest_dot11->get_associated_client_map();
                four_addr_known_client = clients->find(dot11info->source_mac) != clients->end();
            }
        }

        d11phy->revoke_its_station(dot11info->dest_dev, dot11info->dest_dot11, dot11info.get());
        dev_held.unlock();

        d11phy->handle_wsc_fragments(in_pack.get(), dot11info.get());

        // WDS transmitter acts like a BSSID, update its signal and location
        bool transmit_freq_changed = false;

        if (dot11info->transmit_mac != dot11info->source_mac &&
                dot11info->transmit_mac != dot11info->dest_mac &&
                dot11info->transmit_mac != dot11info->bssid_mac &&
                dot11info->transmit_mac != Globalreg::globalreg->empty_mac &&
                !(dot11info->transmit_mac.bitwise_and(Globalreg::globalreg->multicast_mac)) ) {

            dot11info->transmit_dev =
                d11phy->devicetracker->update_common_device(dot11info->transmit_mac, d11phy,
                        in_pack,
                        (update_flags | UCD_UPDATE_FREQUENCIES | UCD_UPDATE_LOCATION |
                         UCD_UPDATE_ENCRYPTION | UCD_UPDATE_SEENBY | UCD_UPDATE_PACKETS),
                        "Wi-Fi Device", dev_held, &transmit_freq_changed);
        }

        // WDS transmitter must be a wifi device, and an AP peer
        if (dot11info->transmit_dev != nullptr) {
            dot11info->transmit_dot11 =
                dot11info->transmit_dev->get_sub_as<dot11_tracked_device>(d11phy->dot11_device_entry_id);

            if (dot11info->transmit_dot11 == NULL) {
                _MSG_INFO("Detected new 802.11 Wi-Fi device {}",
                        dot11info->transmit_dev->get_macaddr());

                dot11info->transmit_dot11 =
                    std::make_shared<dot11_tracked_device>(d11phy->dot11_builder.get());

                dot11_tracked_device::attach_base_parent(dot11info->transmit_dot11,
                        dot11info->transmit_dev);

                dot11info->new_device = true;
            }

            apply_dot11_channel(*dot11info->transmit_dev, *dot11info->transmit_dot11, *in_pack,
                    no_element_channel, true, transmit_freq_changed);

            if (take_bss_role(dot11info->transmit_dev, dot11info->transmit_dot11, in_pack,
                        true, true)) {
                dot11info->transmit_dev->bitset_basic_type_radio(KIS_DEVICE_BASICTYPE_AP |
                        KIS_DEVICE_BASICTYPE_PEER);
                // The peer bit is the WDS role's now, and an ESS beacon keeps it
                dot11info->transmit_dot11->ibss_peer = false;
                dot11info->transmit_dev->set_display_type(d11phy->devtype_wds_ap);
            }

            dot11info->transmit_dot11->inc_datasize(dot11info->datasize);

            if (dot11info->fragmented) {
                dot11info->transmit_dot11->inc_num_fragments(1);
            }

            if (dot11info->retry) {
                dot11info->transmit_dot11->inc_num_retries(1);
                dot11info->transmit_dot11->inc_datasize_retry(dot11info->datasize);
            }
        }

        d11phy->revoke_its_station(dot11info->transmit_dev, dot11info->transmit_dot11, dot11info.get());
        dev_held.unlock();

        if (dot11info->receive_mac != dot11info->source_mac &&
                dot11info->receive_mac != dot11info->dest_mac &&
                dot11info->receive_mac != dot11info->bssid_mac &&
                dot11info->receive_mac != Globalreg::globalreg->empty_mac &&
                !(dot11info->receive_mac.bitwise_and(Globalreg::globalreg->multicast_mac)) ) {

            dot11info->receive_dev =
                d11phy->devicetracker->update_common_device(dot11info->receive_mac, d11phy,
                        in_pack, (update_flags | UCD_UPDATE_SEENBY | UCD_UPDATE_PACKETS),
                        "Wi-Fi Device", dev_held);
        }

        // WDS receiver must also be a wifi device, and an AP peer
        if (dot11info->receive_dev != nullptr) {
            dot11info->receive_dot11 =
                dot11info->receive_dev->get_sub_as<dot11_tracked_device>(d11phy->dot11_device_entry_id);

            if (dot11info->receive_dot11 == nullptr) {
                _MSG_INFO("Detected new 802.11 Wi-Fi device {}",
                        dot11info->receive_dev->get_macaddr());

                dot11info->receive_dot11 =
                    std::make_shared<dot11_tracked_device>(d11phy->dot11_builder.get());

                dot11_tracked_device::attach_base_parent(dot11info->receive_dot11,
                        dot11info->receive_dev);

                dot11info->new_device = true;
            }

            // Address 1 only: an OCB station a WDS frame is addressed to keeps its role
            if (take_bss_role(dot11info->receive_dev, dot11info->receive_dot11, in_pack,
                        false, false)) {
                dot11info->receive_dev->bitset_basic_type_radio(KIS_DEVICE_BASICTYPE_AP |
                        KIS_DEVICE_BASICTYPE_PEER);
                dot11info->receive_dot11->ibss_peer = false;
                dot11info->receive_dev->set_display_type(d11phy->devtype_wds_ap);
            }

            dot11info->receive_dot11->inc_datasize(dot11info->datasize);

            if (dot11info->fragmented) {
                dot11info->receive_dot11->inc_num_fragments(1);
            }

            if (dot11info->retry) {
                dot11info->receive_dot11->inc_num_retries(1);
                dot11info->receive_dot11->inc_datasize_retry(dot11info->datasize);
            }
        }

        d11phy->revoke_its_station(dot11info->receive_dev, dot11info->receive_dot11, dot11info.get());
        dev_held.unlock();

        // The alerts decided under the device locks: OCB spoof (an OCB frame refused, or an ITS
        // station revoked by this frame), an ITS station's unsigned message and ADHOCCONFLICT;
        // nothing else is queued yet on this path
        if (!dot11info->pending_alerts.empty())
            d11phy->raise_pending_alerts(in_pack, dot11info.get());

        if (eapol_sta_frame && eapol_bssid_beacons && !eapol_source_beacons &&
                dot11info->source_dev != nullptr)
            d11phy->check_eapol_sta_invalid(in_pack.get(), dot11info.get());

        if (eapol_sta_frame)
            d11phy->check_ids_eapol_m2(in_pack.get(), dot11info.get());

        if (unprot_data_bss)
            d11phy->raise_unprot_data_rsn(in_pack.get(), dot11info.get());

        if (dot11info->ids_four_addr_eapol)
            d11phy->raise_four_addr_eapol(in_pack.get(), dot11info.get(), four_addr_known_client);

        if (dot11info->bssid_dev != nullptr && !bssid_named_only) {
            // Map clients
            if (dot11info->source_dev != nullptr) {
                d11phy->process_client(dot11info->bssid_dev, dot11info->bssid_dot11,
                        dot11info->source_dev, dot11info->source_dot11,
                        in_pack, dot11info, pack_datainfo);
                d11phy->process_wpa_handshake(dot11info->bssid_dev, dot11info->bssid_dot11,
                        dot11info->source_dev, dot11info->source_dot11,
                        in_pack, dot11info);
            }

            if (dot11info->dest_dev != nullptr) {
                d11phy->process_client(dot11info->bssid_dev, dot11info->bssid_dot11,
                        dot11info->dest_dev, dot11info->dest_dot11,
                        in_pack, dot11info, pack_datainfo);
                d11phy->process_wpa_handshake(dot11info->bssid_dev, dot11info->bssid_dot11,
                        dot11info->dest_dev, dot11info->dest_dot11,
                        in_pack, dot11info);
            }

            d11phy->process_broadcast_dhcp_lease(dot11info, pack_datainfo);
        }

        // If we're WDS, link source and dest devices as clients of the transmitting WDS AP
        if (dot11info->transmit_dev != nullptr) {
            if (dot11info->source_dev != nullptr)
                d11phy->process_client(dot11info->transmit_dev, dot11info->transmit_dot11,
                        dot11info->source_dev, dot11info->source_dot11,
                        in_pack, dot11info, pack_datainfo);
            if (dot11info->dest_dev != nullptr)
                d11phy->process_client(dot11info->transmit_dev, dot11info->transmit_dot11,
                        dot11info->dest_dev, dot11info->dest_dot11,
                        in_pack, dot11info, pack_datainfo);
        }
    } else if (dot11info->type == packet_extension) {
        in_pack->common_info.type = packet_basic_mgmt;

        if (dot11info->bssid_mac == Globalreg::globalreg->empty_mac ||
                (dot11info->bssid_mac.bitwise_and(Globalreg::globalreg->multicast_mac)) ) {
            return 1;
        }

        unsigned int bflags = UCD_UPDATE_SEENBY;

        if (dot11info->source_mac == dot11info->bssid_mac) {
            bflags |= (UCD_UPDATE_FREQUENCIES | UCD_UPDATE_PACKETS |
                    UCD_UPDATE_LOCATION | UCD_UPDATE_ENCRYPTION);

            if ((d11phy->signal_from_beacon && dot11info->subtype == packet_sub_beacon) ||
                    !d11phy->signal_from_beacon)
                bflags |= UCD_UPDATE_SIGNAL;
        }

        kis_device_lock bssid_lg;
        bool bssid_freq_changed = false;

        dot11info->bssid_dev =
            d11phy->devicetracker->update_common_device(dot11info->bssid_mac, d11phy,
                    in_pack, bflags, "Wi-Fi S1G AP", bssid_lg, &bssid_freq_changed);

        if (dot11info->bssid_dev != nullptr) {
            dot11info->bssid_dot11 =
                dot11info->bssid_dev->get_sub_as<dot11_tracked_device>(d11phy->dot11_device_entry_id);

            if (dot11info->bssid_dot11 == NULL) {
                _MSG_INFO("Detected new 802.11 Wi-Fi S1G access point {}",
                        dot11info->bssid_dev->get_macaddr());

                dot11info->bssid_dot11 =
                    std::make_shared<dot11_tracked_device>(d11phy->dot11_builder.get());

                dot11_tracked_device::attach_base_parent(dot11info->bssid_dot11,
                        dot11info->bssid_dev);

                dot11info->new_device = true;
            }

            dot11info->bssid_dot11->set_last_bssid(dot11info->bssid_dev->get_macaddr());

            apply_dot11_channel(*dot11info->bssid_dev, *dot11info->bssid_dot11, *in_pack,
                    no_element_channel, dot11info->source_mac == dot11info->bssid_mac,
                    bssid_freq_changed);

            d11phy->handle_ssid_s1g(dot11info->bssid_dev, dot11info->bssid_dot11,
					in_pack, dot11info);
            dot11info->bssid_dot11->set_last_beacon_timestamp(in_pack->ts.tv_sec);
            dot11info->bssid_dot11->bitset_type_set(DOT11_DEVICE_TYPE_BEACON_AP);
            dot11info->bssid_dot11->update_randomized_mac(*dot11info->bssid_dev);
            d11phy->revoke_its_station(dot11info->bssid_dev, dot11info->bssid_dot11, nullptr);
        }

    }

    return 1;
}

// WPS isn't encryption, and only scan reports carry it in the crypt set; only beacons
// carry the unknown suite flag.  A scan report and a beacon from the same AP must not
// look like an encryption change.
static constexpr uint64_t crypt_for_change_alert(uint64_t crypt) {
    return crypt & ~static_cast<uint64_t>(dot11_crypt_akm_wps | dot11_crypt_general_unknown_suite);
}

// Crypt bits for one Android ScanResult capabilities element (without the
// brackets), such as "WPA2-PSK-CCMP", "RSN-PSK+PSK-SHA256+SAE-CCMP" or
// "WPA-EAP-TKIP": the protocol, the '+'-joined key management list and the
// '+'-joined pairwise cipher list, separated by '-'.  Android 10 and newer
// report an RSN network twice, as "WPA2-..." (PSK and EAP only) and as
// "RSN-..." (every key management type).
//
// Key management and ciphers map onto the same bits the beacon RSN/WPA parser
// sets, so a network seen both in a beacon and in a scan report gets the same
// crypt set and does not flap the advertised encryption.  Android does not
// report the group cipher; it is taken as the weakest pairwise cipher, which
// is what mixed TKIP/CCMP networks use.
static uint64_t dot11_android_capability_crypt(std::string element) {
    auto bracket = element.find(']');
    if (bracket != std::string::npos)
        element.resize(bracket);

    auto proto_end = element.find('-');
    if (proto_end == std::string::npos)
        return 0;

    auto proto = element.substr(0, proto_end);
    uint64_t ret = 0;

    if (proto == "WPA")
        ret |= dot11_crypt_general_wpa | dot11_crypt_general_wpa1;
    else if (proto == "WPA2" || proto == "RSN")
        ret |= dot11_crypt_general_wpa | dot11_crypt_general_wpa2;
    else
        return 0;

    // The cipher list starts at the first '-' followed by a cipher name; key
    // management names can contain '-' themselves (PSK-SHA256).
    auto cipher_start = std::string::npos;
    for (auto pos = element.find('-', proto_end + 1); pos != std::string::npos;
            pos = element.find('-', pos + 1)) {
        for (const auto c : {"CCMP", "TKIP", "GCMP", "SMS4", "NONE"}) {
            if (element.compare(pos + 1, strlen(c), c) == 0) {
                cipher_start = pos;
                break;
            }
        }

        if (cipher_start != std::string::npos)
            break;
    }

    auto akms = element.substr(proto_end + 1, cipher_start == std::string::npos ?
            std::string::npos : cipher_start - proto_end - 1);
    auto ciphers = cipher_start == std::string::npos ? std::string() :
        element.substr(cipher_start + 1);

    for (const auto& a : str_tokenize(akms, "+")) {
        if (a == "PSK")
            ret |= dot11_crypt_akm_psk;
        else if (a == "EAP")
            ret |= dot11_crypt_akm_1x;
        else if (a == "FT/PSK")
            ret |= dot11_crypt_akm_psk_ft;
        else if (a == "FT/EAP")
            ret |= dot11_crypt_akm_1x_ft;
        else if (a == "PSK-SHA256")
            ret |= dot11_crypt_akm_psk_sha256;
        else if (a == "EAP-SHA256")
            ret |= dot11_crypt_akm_1x_sha256;
        else if (a == "SAE")
            ret |= dot11_crypt_general_wpa3 | dot11_crypt_akm_sae;
        else if (a == "FT/SAE")
            ret |= dot11_crypt_general_wpa3 | dot11_crypt_akm_sae_ft;
        else if (a == "SAE_EXT_KEY")
            ret |= dot11_crypt_general_wpa3 | dot11_crypt_akm_sae;
        else if (a == "FT/SAE_EXT_KEY")
            ret |= dot11_crypt_general_wpa3 | dot11_crypt_akm_sae_ft;
        else if (a == "OSEN")
            ret |= dot11_crypt_akm_1x;
        else if (a == "DPP")
            ret |= dot11_crypt_general_wpa3;
        else if (a == "OWE")
            ret |= dot11_crypt_general_wpa3 | dot11_crypt_akm_owe;
        else if (a == "EAP_SUITE_B_192")
            ret |= dot11_crypt_general_wpa3 | dot11_crypt_akm_1x_suiteb_sha384;
        else if (a == "FILS-SHA256")
            ret |= dot11_crypt_general_wpa3 | dot11_crypt_akm_fils_sha256;
        else if (a == "FILS-SHA384")
            ret |= dot11_crypt_general_wpa3 | dot11_crypt_akm_fils_sha384;
    }

    auto cipher_list = str_tokenize(ciphers, "+");
    bool tkip = false;

    for (const auto& c : cipher_list)
        if (c == "TKIP")
            tkip = true;

    if (tkip)
        ret |= dot11_crypt_group_tkip;

    for (const auto& c : cipher_list) {
        if (c == "CCMP") {
            ret |= dot11_crypt_pairwise_ccmp128;
            if (!tkip)
                ret |= dot11_crypt_group_ccmp128;
        } else if (c == "TKIP") {
            ret |= dot11_crypt_pairwise_tkip;
        } else if (c == "CCMP-256") {
            ret |= dot11_crypt_pairwise_ccmp256;
            if (!tkip)
                ret |= dot11_crypt_group_ccmp256;
        } else if (c == "GCMP-128") {
            ret |= dot11_crypt_pairwise_gcmp128;
            if (!tkip)
                ret |= dot11_crypt_group_gcmp128;
        } else if (c == "GCMP-256") {
            ret |= dot11_crypt_pairwise_gcmp256;
            if (!tkip)
                ret |= dot11_crypt_group_gcmp256;
        }
    }

    return ret;
}

int kis_80211_phy::packet_dot11_content_filter(CHAINCALL_PARMS) {
    auto *d11phy = (kis_80211_phy *) auxdata;

    // With dot11.hide_data every data frame is already cut
    if (!d11phy->dissect_data || in_pack->error)
        return 0;

    auto packinfo = in_pack->fetch<dot11_packinfo>(d11phy->pack_comp_80211);

    if (packinfo == nullptr || packinfo->type != packet_data || packinfo->corrupt)
        return 0;

    if (!d11phy->content_filter->filter_packet(in_pack.get()))
        return 0;

    auto chunk = in_pack->fetch<kis_datachunk>(d11phy->pack_comp_decap);

    if (chunk == nullptr)
        chunk = in_pack->fetch<kis_datachunk>(d11phy->pack_comp_linkframe);

    if (chunk != nullptr)
        d11phy->hidedata_truncate(in_pack.get(), chunk, packinfo);

    return 1;
}

int kis_80211_phy::packet_dot11_scan_json_classifier(CHAINCALL_PARMS) {
    auto *d11phy = (kis_80211_phy *) auxdata;

    if (in_pack->error || in_pack->filtered || in_pack->duplicate)
        return 0;

    auto pack_json =
        in_pack->fetch<kis_json_packinfo>(d11phy->pack_comp_json);

    if (pack_json == nullptr)
        return 0;

    if (pack_json->type != "DOT11SCAN")
        return 0;

    // Don't reclassify something that's already been seen
    if (in_pack->common_info.common_info_ok) {
        return 0;
    }

	if (!in_pack->signal_info.data_ok)
		return 0;

    // dot11 json fields - in addition to generic report fields translated into l1/gps/etc
    // "ssid": ssid
    // "bssid": bssid
    // "ietags": tag bytes if available
    // "chanwidth": Channel width as '20', '40', '80', '160', '80+80'
    // "capabilities": Android-style scanresult capabilities description
    // "centerfreq0": Center frequency 0
    // "centerfreq1": Center frequency 1

    try {
        std::stringstream ss(pack_json->json_string);
        nlohmann::json json;
        ss >> json;

        auto bssid_j = json["bssid"];
        auto ssid_j = json["ssid"];
        auto ietags_j = json["ietags"];
        auto chanwidth_j = json["chanwidth"];
        auto capabilities_j = json["capabilities"];
        auto centerfreq0_j = json["centerfreq0"];
        auto centerfreq1_j = json["centerfreq1"];

        if (bssid_j.is_null()) {
            _MSG_ERROR("Phy80211/Wi-Fi scan report with no BSSID, dropping.");
            in_pack->error = true;
            return 0;
        }

        auto bssid_mac = mac_addr(bssid_j.get<std::string>());
        if (bssid_mac.state.error) {
            _MSG_ERROR("Phy80211/Wi-Fi scan report with invalid BSSID, dropping.");
            in_pack->error = true;
            return 0;
        }

        auto ssid_str = std::string();

        if (!ssid_j.is_null())
            ssid_str = munge_to_printable(ssid_j);

        auto ssid_csum = ssid_hash(ssid_str, ssid_str.length());

        in_pack->common_info.common_info_ok = true;
        in_pack->common_info.type = packet_basic_mgmt;
        in_pack->common_info.direction = packet_direction_from;
        in_pack->common_info.phyid = d11phy->fetch_phy_id();

		in_pack->signal_info.data_ok = true;
        in_pack->common_info.channel = in_pack->signal_info.channel;
        in_pack->common_info.freq_khz = in_pack->signal_info.freq_khz;

        in_pack->common_info.source = bssid_mac;
        in_pack->common_info.network = bssid_mac;
        in_pack->common_info.transmitter = bssid_mac;
        in_pack->common_info.dest = Globalreg::globalreg->broadcast_mac;

        kis_device_lock bssid_lg;
        bool bssid_freq_changed = false;

        auto bssid_dev =
            d11phy->devicetracker->update_common_device(bssid_mac, d11phy,
                    in_pack,
                    (UCD_UPDATE_SIGNAL | UCD_UPDATE_FREQUENCIES |
                     UCD_UPDATE_PACKETS | UCD_UPDATE_LOCATION |
                     UCD_UPDATE_SEENBY | UCD_UPDATE_ENCRYPTION),
                    "Wi-Fi AP", bssid_lg, &bssid_freq_changed);

        auto bssid_dot11 =
            bssid_dev->get_sub_as<dot11_tracked_device>(d11phy->dot11_device_entry_id);

        if (bssid_dot11 == NULL) {
            _MSG_INFO("Detected new 802.11 Wi-Fi access point {}",
                    bssid_dev->get_macaddr());

            bssid_dot11 =
                std::make_shared<dot11_tracked_device>(d11phy->dot11_builder.get());

            dot11_tracked_device::attach_base_parent(bssid_dot11, bssid_dev);
        }

        bssid_dot11->set_last_bssid(bssid_dev->get_macaddr());

        // The report's channel is the source channel string the common update set
        apply_dot11_channel(*bssid_dev, *bssid_dot11, *in_pack, no_element_channel, true, bssid_freq_changed);

        // TODO - handle raw IE kag data once we get some examples of that coming from
        // wpasupplicant scanning mode, ought to be able to reuse the beacon processing
        // system with some modifications, but for now just handle the android capabilities

        uint64_t cryptset = 0;

        // A scan report types only a device frames haven't; it is no evidence of a role change
        const bool set_type = dot11_adhoc_conflict::scan_may_set_type(bssid_dev->get_basic_type_set());

        if (!capabilities_j.is_null()) {
            auto capabilities = capabilities_j.get<std::string>();

            if (!set_type) {
                // Typed already
            } else if (capabilities.find("IBSS") != std::string::npos) {
                // Untyped, so the peer bit is the report's, and the BSSID's own beacons undo it
                bssid_dot11->ibss_peer = true;
                bssid_dev->bitset_basic_type_set(KIS_DEVICE_BASICTYPE_PEER);
                bssid_dev->set_display_type(d11phy->devtype_adhoc);
                bssid_dot11->bitset_type_set(DOT11_DEVICE_TYPE_ADHOC);
            } else {
                bssid_dev->bitset_basic_type_radio(KIS_DEVICE_BASICTYPE_AP);
                bssid_dev->set_display_type(d11phy->devtype_ap);
            }

            if (capabilities.find("WPS") != std::string::npos) {
                cryptset |= dot11_crypt_akm_wps;
            }

            if (capabilities.find("WEP") != std::string::npos) {
                cryptset |= dot11_crypt_general_wep;
            }

            auto caps_list = str_tokenize(capabilities, "[");

            for (const auto& c : caps_list) {
                cryptset |= dot11_android_capability_crypt(c);

                if (c.find("EAP") != std::string::npos) {
                    if (c.find("PEAP") != std::string::npos)
                        cryptset |= dot11_crypt_eap_peap;

                    if (c.find("TLS") != std::string::npos)
                        cryptset |= dot11_crypt_eap_tls;

                    if (c.find("TTLS") != std::string::npos)
                        cryptset |= dot11_crypt_eap_ttls;
                }

                if (c.find("WEP40") != std::string::npos)
                    cryptset |= dot11_crypt_general_wep | dot11_crypt_group_wep40 | dot11_crypt_pairwise_wep40;

                if (c.find("WEP104") != std::string::npos)
                    cryptset |= dot11_crypt_general_wep | dot11_crypt_group_wep104 | dot11_crypt_pairwise_wep104;
            }

        } else if (set_type) {
            bssid_dev->bitset_basic_type_radio(KIS_DEVICE_BASICTYPE_AP);
            bssid_dev->set_display_type(d11phy->devtype_ap);
        }

        // We can only get beaconing APs from scan results
        bssid_dot11->bitset_type_set(DOT11_DEVICE_TYPE_BEACON_AP);

        auto adv_ssid_map = bssid_dot11->get_advertised_ssid_map();

        std::shared_ptr<dot11_advertised_ssid> ssid;

        if (adv_ssid_map == NULL) {
            fprintf(stderr, "debug - dot11phy::HandleSSID can't find the adv_ssid_map or probe_ssid_map struct, something is wrong\n");
            return 0;
        }

        // Either calculate the actual checksums from the ietags or fake one from the capabilities
        uint32_t ietag_csum = 0;

        if (!ietags_j.is_null())
            ietag_csum = adler32_checksum(ietags_j.get<std::string>());
        else if (!capabilities_j.is_null())
            ietag_csum = adler32_checksum(ssid_str + capabilities_j.get<std::string>());


        if (bssid_dot11->get_last_adv_ie_csum() == ietag_csum) {
            ssid = bssid_dot11->get_last_adv_ssid();

            if (ssid != nullptr) {
                ssid->set_if_earlier_first_time(in_pack->ts.tv_sec);
                ssid->set_if_lt_last_time(in_pack->ts.tv_sec);
            }

            return 1;
        }

        bssid_dot11->set_last_adv_ie_csum(ietag_csum);

        // We can only report advertised SSIDs from a scan report, so we only have to look
        // in the advertised map.

        auto ssid_itr = adv_ssid_map->find(ssid_csum);

        if (ssid_itr == adv_ssid_map->end()) {
            ssid = bssid_dot11->new_advertised_ssid();
            d11phy->trim_device_ssids(bssid_dot11, adv_ssid_map, in_pack->ts.tv_sec, false, 0);
            adv_ssid_map->insert(ssid_csum, ssid);

            ssid->set_ssid_hash(ssid_csum);
            ssid->set_crypt_set(cryptset);
            ssid->set_crypt_set_old(crypt_to_legacy_bitset(cryptset));
            ssid->set_first_time(in_pack->ts.tv_sec);
            ssid->set_last_time(in_pack->ts.tv_sec);

            auto crypt_s = crypt_to_simple_string(cryptset);
            ssid->set_crypt_string(crypt_s);
            bssid_dev->set_crypt_string(crypt_s);

            ssid->set_ssid(ssid_str);

            if (ssid_str.length() == 0)
                ssid->set_ssid_cloaked(true);

            ssid->set_ssid_len(ssid_str.length());

            _MSG_INFO("802.11 Wi-Fi device {} advertising SSID '{}'",
                    bssid_dev->get_macaddr(), censor::ssid(ssid_str));

            if (ssid->get_ssid() != "") {
                bssid_dev->set_devicename(ssid->get_ssid());
            } else {
                // bssid_dev->set_devicename(bssid_dev->get_macaddr().mac_to_string());
            }

            if (ssid_str.length() != 0 && d11phy->alertracker->potential_alert(d11phy->alert_ssidcanary_ref)) {
                const auto ssid_s = ssid->get_ssid();

                for (const auto& c : d11phy->ssid_canaries) {
                    if (d11phy->canary_match(c, ssid_s)) {
                        const auto al = censor::format("IEEE80211 Access Point {} advertising canary "
                                "SSID {} ({})", in_pack->common_info.source, c.name, c.regex);
                        d11phy->alertracker->raise_alert(d11phy->alert_ssidcanary_ref, in_pack,
                                in_pack->common_info.network, in_pack->common_info.source,
                                in_pack->common_info.dest, in_pack->common_info.transmitter,
                                in_pack->common_info.channel, al);
                    }
                }
            }

            // If we have a new ssid and we can consider raising an alert, do the
            // regex compares to see if we trigger apspoof
            if (ssid_str.length() != 0 &&
                    d11phy->alertracker->potential_alert(d11phy->alert_ssidmatch_ref)) {
                for (const auto& s : *d11phy->ssid_regex_vec) {
                    auto sa = static_cast<dot11_tracked_ssid_alert *>(s.get());

                    if (sa->compare_ssid(ssid_str, in_pack->common_info.source, d11phy->apspoof_skips)) {
                        auto al = censor::format("IEEE80211 Unauthorized device ({}) advertising  "
                                "for SSID '{}', matching APSPOOF rule {} which may indicate "
                                "spoofing or impersonation.", in_pack->common_info.source,
                                censor::ssid(ssid_str), sa->get_group_name());

                        d11phy->alertracker->raise_alert(d11phy->alert_ssidmatch_ref, in_pack,
                                in_pack->common_info.network,
                                in_pack->common_info.source,
                                in_pack->common_info.dest,
                                in_pack->common_info.transmitter,
                                in_pack->common_info.channel, al);
                        break;
                    }
                }
            }
        } else {
            ssid = std::static_pointer_cast<dot11_advertised_ssid>(ssid_itr->second);
            ssid->set_if_earlier_first_time(in_pack->ts.tv_sec);
            ssid->set_if_lt_last_time(in_pack->ts.tv_sec);
        }

        d11phy->ssidtracker->handle_broadcast_ssid(ssid->get_ssid(), ssid->get_ssid_len(),
                ssid_csum, ssid->get_crypt_set(), bssid_dev);

        bssid_dot11->set_last_adv_ssid(ssid);

        // Alias the last ssid snapshot
        auto lbr = bssid_dot11->get_last_beaconed_ssid_record();
        lbr->set(ssid);

        ssid->set_ietag_checksum(ietag_csum);

        if (ssid->get_crypt_set() != cryptset || ssid->crypt_unconfirmed) {
            const auto old_crypt = crypt_for_change_alert(ssid->get_crypt_set());
            const auto new_crypt = crypt_for_change_alert(cryptset);

            // A record made from a cut frame alerts only on what that frame showed and the report lacks
            const auto update = dot11_cut_frame::ssid_crypt_update(false, ssid->crypt_unconfirmed,
                    ssid->get_crypt_set(), cryptset);
            const bool alert = dot11_cut_frame::crypt_update_alerts(update, old_crypt, new_crypt);

            if (alert && old_crypt && new_crypt == 0 &&
                    d11phy->alertracker->potential_alert(d11phy->alert_wepflap_ref)) {
                in_pack->tag_map["DOT11_BEACON_SSID"] = true;

                auto al = censor::format("IEEE80211 Access Point BSSID {} SSID \"{}\" changed "
                    "advertised encryption from {} to Open which may indicate AP "
                    "spoofing/impersonation", bssid_dev->get_macaddr(),
                    censor::ssid(ssid->get_ssid()), crypt_to_string(ssid->get_crypt_set()));

                d11phy->alertracker->raise_alert(d11phy->alert_wepflap_ref, in_pack,
                        in_pack->common_info.network, in_pack->common_info.source,
                        in_pack->common_info.dest, in_pack->common_info.transmitter,
                        in_pack->common_info.channel, al);
            } else if (alert && d11phy->alertracker->potential_alert(d11phy->alert_cryptchange_ref)) {

                auto al = censor::format("IEEE80211 Access Point BSSID {} SSID \"{}\" changed advertised "
                        "encryption from {} to {} ({}) which may indicate AP spoofing/impersonation",
                        bssid_dev->get_macaddr(), censor::ssid(ssid->get_ssid()),
                        crypt_to_string(ssid->get_crypt_set()),
                        crypt_to_string(cryptset),
                        dot11_crypt_change::change_detail(old_crypt, new_crypt));

                d11phy->alertracker->raise_alert(d11phy->alert_cryptchange_ref, in_pack,
                        in_pack->common_info.network, in_pack->common_info.source,
                        in_pack->common_info.dest, in_pack->common_info.transmitter,
                        in_pack->common_info.channel, al);
            }

            ssid->crypt_unconfirmed = false;
            ssid->set_crypt_set(cryptset);
            ssid->set_crypt_set_old(crypt_to_legacy_bitset(cryptset));
            ssid->set_crypt_string(crypt_to_simple_string(cryptset));
            bssid_dev->set_crypt_string(crypt_to_simple_string(cryptset));
            // bssid_dev->set_crypt_string(crypt_to_simple_string(cryptset));
        }

        if (ssid->get_channel().length() > 0 &&
                ssid->get_channel() != in_pack->common_info.channel && in_pack->common_info.channel != "0") {

            auto al =
                censor::format("IEEE80211 Access Point BSSID {} SSID \"{}\" changed advertised "
                        "channel from {} to {}, which may indicate spoofing or impersonation.  "
                        "This may also be a normal event where the AP seeks a less congested channel.",
                        bssid_dev->get_macaddr(), censor::ssid(ssid->get_ssid()), ssid->get_channel(),
                        in_pack->common_info.channel);

            d11phy->alertracker->raise_alert(d11phy->alert_chan_ref, in_pack,
                        in_pack->common_info.network, in_pack->common_info.source,
                        in_pack->common_info.dest, in_pack->common_info.transmitter,
                        in_pack->common_info.channel, al);

            ssid->set_channel(in_pack->common_info.channel);
        }

        // A scan report has no 802.11 frame to carry the spoof alert
        d11phy->revoke_its_station(bssid_dev, bssid_dot11, nullptr);
        d11phy->devicetracker->update_packet_views(bssid_dev);

    } catch (const std::exception& e) {
        _MSG_ERROR("Invalid phy80211/Wi-Fi scan report: {}", e.what());
        in_pack->error = true;
        return 0;
    }

    return 1;
}

// Bands for channel switch checks
enum class dot11_csa_band { unknown, band_24, band_5, band_6 };

static dot11_csa_band csa_band_from_khz(double khz) {
    if (!freq_bounds::khz_valid(khz))
        return dot11_csa_band::unknown;
    if (khz >= 2400000 && khz < 2500000)
        return dot11_csa_band::band_24;
    if (khz >= 4900000 && khz < 5925000)
        return dot11_csa_band::band_5;
    if (khz >= 5925000 && khz < 7125000)
        return dot11_csa_band::band_6;
    return dot11_csa_band::unknown;
}

// Channel numbers alone are ambiguous in 6 GHz, so this only gives 2.4 and 5 GHz
static dot11_csa_band csa_band_from_channel(unsigned int channel) {
    if (channel >= 1 && channel <= 14)
        return dot11_csa_band::band_24;
    if (channel >= 32 && channel <= 196)
        return dot11_csa_band::band_5;
    return dot11_csa_band::unknown;
}

// Global operating classes, 802.11 Annex E table E-4; country classes are left unknown
static dot11_csa_band csa_band_from_op_class(unsigned int op_class) {
    if (op_class >= 81 && op_class <= 84)
        return dot11_csa_band::band_24;
    if (op_class >= 115 && op_class <= 130)
        return dot11_csa_band::band_5;
    if (op_class >= 131 && op_class <= 137)
        return dot11_csa_band::band_6;
    return dot11_csa_band::unknown;
}

static bool csa_channel_in_band(dot11_csa_band band, unsigned int channel) {
    switch (band) {
        case dot11_csa_band::band_24:
            return channel >= 1 && channel <= 14;
        case dot11_csa_band::band_5:
            return channel >= 32 && channel <= 196;
        case dot11_csa_band::band_6:
            return (channel >= 1 && channel <= 233 && channel % 4 == 1) || channel == 2;
        default:
            return true;
    }
}

static const char *csa_band_name(dot11_csa_band band) {
    switch (band) {
        case dot11_csa_band::band_24:
            return "2.4 GHz";
        case dot11_csa_band::band_5:
            return "5 GHz";
        case dot11_csa_band::band_6:
            return "6 GHz";
        default:
            return "unknown";
    }
}

static const char *csa_source_name(dot11_chan_switch::source src, ieee_80211_subtype subtype) {
    switch (src) {
        case dot11_chan_switch::source::csa_ie:
            return subtype == packet_sub_beacon ? "CSA in a beacon" : "CSA in a probe response";
        case dot11_chan_switch::source::ecsa_ie:
            return subtype == packet_sub_beacon ? "ECSA in a beacon" : "ECSA in a probe response";
        case dot11_chan_switch::source::action_csa:
            return "spectrum management CSA action frame";
        case dot11_chan_switch::source::action_ecsa:
            return "public extended CSA action frame";
        default:
            return "unknown";
    }
}

void kis_80211_phy::handle_mbssid(const std::shared_ptr<kis_packet>& in_pack,
        const std::shared_ptr<dot11_packinfo>& dot11info) {
    if (dot11info->mbssid_csum == 0 || dot11info->bssid_dev == nullptr ||
            dot11info->bssid_dot11 == nullptr || dot11info->ibss ||
            dot11info->source_mac != dot11info->bssid_mac ||
            (dot11info->subtype != packet_sub_beacon &&
             dot11info->subtype != packet_sub_probe_resp))
        return;

    // Packet info is only built when the multiple BSSID content is new to the transmitter
    struct mbssid_target {
        dot11_mbssid_hosted hosted;
        std::shared_ptr<dot11_packinfo> pi;
    };

    std::vector<mbssid_target> targets;
    const auto tx_mac = dot11info->bssid_mac;
    const auto key = crc32_fast(&dot11info->ietag_csum, sizeof(dot11info->ietag_csum),
            dot11info->mbssid_csum);

    // Alerts raised for the AP, by this frame or by the last full parse of its IE tags; the
    // hosted BSSs inherit what raised them and don't raise them again
    std::vector<std::string> suppress;

    {
        kis_device_lock lk(dot11info->bssid_dev, false);

        auto& tx_alerts = dot11info->bssid_dot11->mbssid_tx_alerts;

        if (dot11info->ie_dissected)
            tx_alerts.clear();

        for (const auto& t : in_pack->tag_map) {
            if (t.first.rfind("ALERT_", 0) != 0)
                continue;

            auto h = t.first.substr(6);
            if (std::find(tx_alerts.begin(), tx_alerts.end(), h) == tx_alerts.end())
                tx_alerts.push_back(h);
        }

        suppress = tx_alerts;

        auto& cache = dot11info->bssid_dot11->mbssid_cache();
        auto ci = std::find_if(cache.begin(), cache.end(),
                [key](const auto& e) { return e.first == key; });

        if (ci != cache.end()) {
            for (const auto& h : ci->second)
                targets.push_back(mbssid_target{h, nullptr});
        } else {
            const auto truncated = packet_dot11_parse_mbssid(in_pack.get(), dot11info.get());
            const auto& mb = dot11info->mbssid;
            const auto n = mb.max_bssid_indicator();

            // The MAC is kept in the top 48 bits
            const uint64_t tx48 = tx_mac.get_as_long() >> 16;

            unsigned int malformed = 0, invalid = 0, duplicate = 0, excess = 0;
            std::vector<dot11_mbssid_hosted> hosted;

            for (const auto& p : mb.profiles()) {
                if (p.malformed()) {
                    malformed++;
                    continue;
                }

                if (!p.valid(n)) {
                    invalid++;
                    continue;
                }

                if (std::find_if(hosted.begin(), hosted.end(),
                            [&p](const auto& h) { return h.index == p.bssid_index(); }) != hosted.end()) {
                    duplicate++;
                    continue;
                }

                if (hosted.size() >= mbssid_max_hosted) {
                    excess++;
                    continue;
                }

                const auto b48 = dot11_ie_71_mbssid::derive_bssid(tx48, n, p.bssid_index());
                uint8_t mb_bytes[6];
                for (unsigned int i = 0; i < 6; i++)
                    mb_bytes[i] = (b48 >> (40 - (i * 8))) & 0xFF;
                const auto bssid = mac_addr(mb_bytes, 6);

                auto pi = build_mbssid_packinfo(dot11info.get(), p, bssid);

                if (pi == nullptr) {
                    malformed++;
                    continue;
                }

                const auto h = dot11_mbssid_hosted{bssid, p.bssid_index(), pi->ietag_csum};
                hosted.push_back(h);
                targets.push_back(mbssid_target{h, pi});
            }

            const auto n_hosted = hosted.size();

            if (cache.size() >= dot11_tracked_device::mbssid_cache_max)
                cache.erase(cache.begin());
            cache.emplace_back(key, std::move(hosted));

            if (mb.max_bssids() != 0 && !mb.indicator_invalid())
                dot11info->bssid_dot11->set_mbssid_max_bssids(mb.max_bssids());

            std::vector<std::string> problems;

            if (truncated)
                problems.push_back(fmt::format("{} truncated element(s)", truncated));
            if (mb.indicator_invalid())
                problems.push_back(fmt::format("invalid or inconsistent max BSSID indicator {}", n));
            if (malformed)
                problems.push_back(fmt::format("{} malformed profile(s)", malformed));
            if (invalid)
                problems.push_back(fmt::format("{} profile(s) without a capability or a usable "
                            "BSSID index", invalid));
            if (duplicate)
                problems.push_back(fmt::format("{} duplicate BSSID index(es)", duplicate));

            const bool alerted = dot11info->bssid_dot11->mbssid_alerted_key == key;

            if ((!problems.empty() || excess) && !alerted)
                dot11info->bssid_dot11->mbssid_alerted_key = key;

            if (excess && !alerted && alertracker->potential_alert(alert_mbssid_excess_ref)) {
                auto al = censor::format("IEEE80211 Access Point BSSID {} advertised {} BSSs in the "
                        "multiple BSSID elements of one frame; only the first {} are tracked.  This "
                        "may be an attempt to flood device tracking with fake BSSs.",
                        tx_mac, n_hosted + excess, mbssid_max_hosted);

                alertracker->raise_alert(alert_mbssid_excess_ref, in_pack,
                        dot11info->bssid_mac, dot11info->source_mac,
                        dot11info->dest_mac, dot11info->other_mac,
                        dot11info->channel, al);
            }

            if (!problems.empty() && !alerted && alertracker->potential_alert(alert_mbssid_ref)) {
                std::string problem_str;
                for (const auto& pr : problems) {
                    if (!problem_str.empty())
                        problem_str += ", ";
                    problem_str += pr;
                }

                auto al = censor::format("IEEE80211 Access Point BSSID {} sent a malformed multiple "
                        "BSSID element ({}).  This may be an attempt to exploit drivers which parse "
                        "the nontransmitted BSSID profiles, such as the Linux cfg80211 issues "
                        "CVE-2022-41674 and CVE-2022-42719 through CVE-2022-42721, but could also be "
                        "caused by a misbehaving access point.",
                        tx_mac, problem_str);

                alertracker->raise_alert(alert_mbssid_ref, in_pack,
                        dot11info->bssid_mac, dot11info->source_mac,
                        dot11info->dest_mac, dot11info->other_mac,
                        dot11info->channel, al);
            }
        }
    }

    bool stale = false;

    unsigned int bflags = UCD_UPDATE_SEENBY | UCD_UPDATE_FREQUENCIES | UCD_UPDATE_LOCATION |
        UCD_UPDATE_DEFER_VIEWS;

    if ((signal_from_beacon && dot11info->subtype == packet_sub_beacon) || !signal_from_beacon)
        bflags |= UCD_UPDATE_SIGNAL;

    // Attached while the hosted BSSs are processed, and removed on every way out
    struct suppress_guard {
        kis_packet *pack;
        int comp;
        ~suppress_guard() {
            if (pack != nullptr)
                pack->erase(comp);
        }
    } sguard{nullptr, alertracker->get_pack_comp_alert_suppress()};

    if (!suppress.empty() && !targets.empty()) {
        auto sc = std::make_shared<kis_alert_suppress_component>();
        sc->headers = std::move(suppress);
        in_pack->insert(sguard.comp, sc);
        sguard.pack = in_pack.get();
    }

    // Each hosted BSS is locked in turn; the frame isn't its traffic, so it counts no
    // packets and takes no encryption from it
    for (const auto& t : targets) {
        std::shared_ptr<kis_tracked_device_base> dev;
        bool link = false;

        {
            kis_device_lock held;

            dev = devicetracker->update_common_device(t.hosted.bssid, this, in_pack,
                    bflags, "Wi-Fi Device", held);

            if (dev == nullptr)
                continue;

            auto dot11 = dev->get_sub_as<dot11_tracked_device>(dot11_device_entry_id);

            if (dot11 == nullptr) {
                _MSG_INFO("Detected new 802.11 Wi-Fi access point {} advertised by {}",
                        dev->get_macaddr(), tx_mac);

                dot11 = std::make_shared<dot11_tracked_device>(dot11_builder.get());
                dot11_tracked_device::attach_base_parent(dot11, dev);
            }

            if (!dot11->has_mbssid_transmitter() || dot11->get_mbssid_transmitter() != tx_mac) {
                dot11->set_mbssid_transmitter(tx_mac);
                link = true;
            }

            dot11->set_mbssid_index(t.hosted.index);

            // A BSS which beacons for itself keeps what its own beacons say, and is only linked
            if (dot11->get_last_beacon_timestamp() == 0) {
                dev->bitset_basic_type_radio(KIS_DEVICE_BASICTYPE_AP);
                dev->set_display_type_ifnot(devtype_ap, (KIS_DEVICE_BASICTYPE_AP | KIS_DEVICE_BASICTYPE_PEER));

                dot11->bitset_type_set(DOT11_DEVICE_TYPE_MBSSID |
                        (dot11info->subtype == packet_sub_beacon ?
                         DOT11_DEVICE_TYPE_BEACON_AP : DOT11_DEVICE_TYPE_PROBE_AP));
                dot11->set_last_bssid(dev->get_macaddr());

                auto pi = t.pi;

                // Cached content only refreshes a BSS whose record matches it; otherwise the
                // next frame with this content rebuilds it
                if (pi == nullptr) {
                    if ((dot11info->subtype == packet_sub_beacon ? dot11->get_last_adv_ie_csum() :
                                dot11->get_last_resp_ie_csum()) ==
                            dot11_cut_frame::cached_ie_csum(t.hosted.ietag_csum, dot11info->cut)) {
                        pi = packetchain->new_packet_component<dot11_packinfo>();
                        pi->type = dot11info->type;
                        pi->subtype = dot11info->subtype;
                        pi->channel = dot11info->channel;
                        pi->dest_mac = dot11info->dest_mac;
                        pi->transmit_mac = tx_mac;
                        pi->source_mac = t.hosted.bssid;
                        pi->bssid_mac = t.hosted.bssid;
                        pi->ietag_csum = t.hosted.ietag_csum;
                        pi->qbss_load = dot11info->qbss_load;
                        pi->cut = dot11info->cut;
                    } else {
                        stale = true;
                    }
                }

                if (pi != nullptr)
                    handle_ssid(dev, dot11, in_pack, pi);

                dot11->update_randomized_mac(*dev);
            }

            revoke_its_station(dev, dot11, dot11info.get());
            devicetracker->update_packet_views(dev);
        }

        if (link) {
            kis_device_pair_lock plk(dot11info->bssid_dev, dev);
            dot11info->bssid_dev->add_related_device("dot11_mbssid", dev->get_key());
            dev->add_related_device("dot11_mbssid", dot11info->bssid_dev->get_key());
        }
    }

    if (stale) {
        kis_device_lock lk(dot11info->bssid_dev, false);
        auto& cache = dot11info->bssid_dot11->mbssid_cache();
        cache.erase(std::remove_if(cache.begin(), cache.end(),
                    [key](const auto& e) { return e.first == key; }), cache.end());
    }
}

void kis_80211_phy::handle_chan_switch(const std::shared_ptr<kis_tracked_device_base>& bssid_dev,
        const std::shared_ptr<dot11_tracked_device>& bssid_dot11,
        const std::shared_ptr<kis_packet>& in_pack,
        const std::shared_ptr<dot11_packinfo>& dot11info) {

    if (bssid_dev == nullptr || bssid_dot11 == nullptr)
        return;

    const auto& cs = dot11info->chan_switch;
    const bool tsf_frame = dot11info->subtype == packet_sub_beacon ||
        dot11info->subtype == packet_sub_probe_resp;
    const uint64_t now_us = (uint64_t) in_pack->ts.tv_sec * 1000000 + in_pack->ts.tv_usec;

    // Ad-hoc peers share a BSSID and all send beacons, so only frames from an AP are judged
    const bool from_ap = dot11info->source_mac == dot11info->bssid_mac &&
        dot11info->distrib != distrib_adhoc && !dot11info->ibss;

    auto& ref = bssid_dot11->beacon_ref();

    if (from_ap && dot11info->subtype == packet_sub_beacon && dot11info->beacon_interval > 0)
        ref.interval = dot11info->beacon_interval;

    if (!cs.present()) {
        if (from_ap && tsf_frame && dot11info->timestamp != 0) {
            // Beacons with the same TSF and another sequence number mean the AP's TSF can't be
            // trusted; copies from several sources have the same sequence number
            if (dot11info->timestamp == ref.tsf && dot11info->sequence_number != ref.seq) {
                if (ref.tsf_repeats < dot11_beacon_ref::tsf_repeats_unreliable)
                    ref.tsf_repeats++;
                if (ref.tsf_repeats >= dot11_beacon_ref::tsf_repeats_unreliable)
                    ref.tsf_unreliable = true;
            } else if (dot11info->timestamp > ref.tsf) {
                ref.tsf_repeats = 0;
                ref.tsf_unreliable = false;
            }

            // Frames from a lagging source don't move the reference back
            if (now_us >= ref.time_us) {
                ref.tsf = dot11info->timestamp;
                ref.seq = dot11info->sequence_number;
                ref.time_us = now_us;
            }

            // A later frame without an announcement ends it, whether cancelled or switched
            auto st = bssid_dot11->csa_state_if_any();
            if (st != nullptr && st->valid && dot11info->timestamp > st->tsf)
                st->valid = false;
        }

        return;
    }

    // Real APs don't beacon faster than every 20 TU; the interval comes from the frame, so a
    // spoofer could forge a tiny one
    const int interval = std::max(ref.interval > 0 ? ref.interval : 100, 20);

    // Flood: an AP sends at most one beacon per beacon interval; alert on twice that many
    // announcements from beacons and action frames
    if (dot11info->subtype == packet_sub_beacon || dot11info->subtype == packet_sub_action) {
        const unsigned int csa_window = 2;
        auto beacons_sec = Ieee80211Interval2NSecs(interval);

        bssid_dot11->inc_csa_event(1, in_pack->ts.tv_sec, csa_window);

        if (bssid_dot11->csa_event_count() > 2 * csa_window * beacons_sec) {
            alertracker->raise_alert(alert_dot11_csa_flood_ref,
                    in_pack,
                    dot11info->bssid_mac, dot11info->source_mac,
                    dot11info->dest_mac, dot11info->other_mac,
                    dot11info->channel,
                    censor::format("BSSID {} is sending an unusual number of Channel Switch "
                        "Announcements, more than its beacon interval allows.  Channel switch "
                        "announcements are a normal part of network operation, but this many in a "
                        "short period of time may indicate a denial of service attack.",
                        bssid_dev->get_macaddr()));
        }
    }

    if (!from_ap)
        return;

    // The channel the AP is on: from the frame, else what we know of the AP (a plain number;
    // other channel strings are left alone)
    unsigned int cur_channel = cs.cur_channel;
    const auto& dev_channel = bssid_dev->get_channel();
    if (cur_channel == 0 && !dev_channel.empty() && dev_channel.length() <= 3 &&
            std::all_of(dev_channel.begin(), dev_channel.end(), [](unsigned char c) { return std::isdigit(c) != 0; }))
        cur_channel = std::stoul(dev_channel);

    // The band from the radio if we know it, else from the channel number
    auto band = csa_band_from_khz(in_pack->signal_info.freq_khz);
    if (band == dot11_csa_band::unknown)
        band = csa_band_from_khz(bssid_dev->get_frequency());
    if (band == dot11_csa_band::unknown)
        band = csa_band_from_channel(cur_channel);

    auto target_band = band;
    const auto op_band = csa_band_from_op_class(cs.op_class);
    if (op_band != dot11_csa_band::unknown)
        target_band = op_band;

    // An announcement for the channel the AP is already on is what APs keep sending right after
    // a switch
    const bool to_own_channel = target_band == band && cs.new_channel == cur_channel;

    std::string reason;

    if (to_own_channel) {
        ;
    } else if (band != dot11_csa_band::unknown && target_band != band) {
        reason = fmt::format("points to channel {} in the {} band (operating class {}) while the AP "
                "is in the {} band; clients disconnect instead of switching bands",
                cs.new_channel, csa_band_name(target_band), cs.op_class, csa_band_name(band));
    } else if (target_band != dot11_csa_band::unknown && !csa_channel_in_band(target_band, cs.new_channel)) {
        reason = fmt::format("points to channel {}, which doesn't exist in the {} band; clients "
                "disconnect", cs.new_channel, csa_band_name(target_band));
    }

    if (tsf_frame && dot11info->timestamp != 0 && !ref.tsf_unreliable) {
        auto& st = bssid_dot11->csa_state();
        const auto tsf = dot11info->timestamp;
        const auto seq = dot11info->sequence_number;

        // A copy of an earlier frame keeps its TSF; the AP's TSF never repeats, and copies of
        // one frame from several sources keep its sequence number
        if (reason.empty()) {
            for (const auto& r : st.recent) {
                if (r.first == tsf && r.second != seq) {
                    reason = fmt::format("repeats the TSF {} of an earlier announcement with another "
                            "sequence number, so the frame is a copy", tsf);
                    break;
                }
            }
        }

        st.recent[st.recent_pos] = std::make_pair(tsf, seq);
        st.recent_pos = (st.recent_pos + 1) % dot11_csa_state::recent_max;

        // The TSF of an announcement should follow the AP's own beacons; allow the same slack as
        // the BSS timestamp check, for clock differences between sources
        const int64_t tsf_slack_us = 10 * 1000000LL;
        if (reason.empty() && ref.tsf != 0 && ref.time_us != 0) {
            const int64_t since_ref = (int64_t) (now_us - ref.time_us);

            if (since_ref > -tsf_slack_us && since_ref < 60 * 1000000LL) {
                // The TSF is from the frame and can be anything, so the distance is taken in
                // unsigned arithmetic, which wraps instead of overflowing
                const uint64_t expect = ref.tsf + (uint64_t) since_ref;
                const uint64_t ahead = tsf - expect;
                const uint64_t behind = expect - tsf;

                if (std::min(ahead, behind) > (uint64_t) tsf_slack_us)
                    reason = fmt::format("has a TSF {:.1f} seconds off the AP's own beacons",
                            (ahead <= behind ? (double) ahead : -(double) behind) / 1000000.0);
            }
        }

        // The count follows the TSF: lost beacons skip it and frames from several sources arrive
        // out of order, but it never holds or rises within one countdown
        if (!to_own_channel) {
            if (st.valid && (cs.new_channel != st.new_channel || cs.op_class != st.op_class ||
                        cur_channel != st.cur_channel || tsf + 5 * 1000000ULL < st.tsf)) {
                // A different announcement, or the AP restarted and its TSF started over
                st.valid = false;
            }

            // st.tsf is the first TSF seen with st.count, so a count that holds adds up
            bool update = !st.valid;

            if (st.valid && tsf > st.tsf) {
                const uint64_t elapsed = (tsf - st.tsf) / ((uint64_t) interval * 1024);

                if (elapsed > (uint64_t) st.count + 2) {
                    // The old countdown is long over; this is a new one
                    update = true;
                } else if (cs.count < st.count) {
                    update = true;
                } else if (cs.count > st.count + 1) {
                    if (reason.empty())
                        reason = fmt::format("raises the count from {} to {} within one countdown",
                                st.count, cs.count);
                    update = true;
                } else if (elapsed >= 3 && reason.empty()) {
                    reason = fmt::format("keeps the count at {} over {} beacon intervals",
                            st.count, elapsed);
                }
            }

            if (update) {
                st.valid = true;
                st.tsf = tsf;
                st.count = cs.count;
                st.new_channel = cs.new_channel;
                st.op_class = cs.op_class;
                st.cur_channel = cur_channel;
            }
        }
    }

    if (reason.empty())
        return;

    alertracker->raise_alert(alert_dot11_csa_spoof_ref,
            in_pack,
            dot11info->bssid_mac, dot11info->source_mac,
            dot11info->dest_mac, dot11info->other_mac,
            cur_channel != 0 ? fmt::format("{}", cur_channel) : dot11info->channel,
            censor::format("IEEE80211 Access Point BSSID {} sent a channel switch announcement ({}, "
                "channel {}, count {}) that {}.  This may be a spoofed announcement to disconnect "
                "clients.", bssid_dev->get_macaddr(), csa_source_name(cs.src, dot11info->subtype),
                cs.new_channel, cs.count, reason));
}

void kis_80211_phy::handle_ssid_crypt(const std::shared_ptr<kis_tracked_device_base>& basedev,
        const std::shared_ptr<dot11_advertised_ssid>& ssid,
        const std::shared_ptr<kis_packet>& in_pack,
        const std::shared_ptr<dot11_packinfo>& dot11info) {
    const auto update = dot11_cut_frame::ssid_crypt_update(dot11info->cut, ssid->crypt_unconfirmed,
            ssid->get_crypt_set(), dot11info->cryptset);

    if (update == dot11_cut_frame::crypt_update::keep)
        return;

    const auto old_crypt = crypt_for_change_alert(ssid->get_crypt_set());
    const auto new_crypt = crypt_for_change_alert(dot11info->cryptset);

    if (dot11_cut_frame::crypt_update_alerts(update, old_crypt, new_crypt)) {
        if (old_crypt && new_crypt == 0 &&
                alertracker->potential_alert(alert_wepflap_ref)) {

            auto al = censor::format("IEEE80211 Access Point BSSID {} SSID \"{}\" changed "
                "advertised encryption from {} to Open which may indicate AP "
                "spoofing/impersonation", basedev->get_macaddr(),
                censor::ssid(ssid->get_ssid()), crypt_to_string(ssid->get_crypt_set()));

            alertracker->raise_alert(alert_wepflap_ref, in_pack,
                    dot11info->bssid_mac, dot11info->source_mac,
                    dot11info->dest_mac, dot11info->other_mac,
                    dot11info->channel, al);
        } else if (alertracker->potential_alert(alert_cryptchange_ref)) {

            auto al = censor::format("IEEE80211 Access Point BSSID {} SSID \"{}\" changed advertised "
                    "encryption from {} to {} ({}) which may indicate AP spoofing/impersonation",
                    basedev->get_macaddr(), censor::ssid(ssid->get_ssid()),
                    crypt_to_string(ssid->get_crypt_set()),
                    crypt_to_string(dot11info->cryptset),
                    dot11_crypt_change::change_detail(old_crypt, new_crypt));

            alertracker->raise_alert(alert_cryptchange_ref, in_pack,
                    dot11info->bssid_mac, dot11info->source_mac,
                    dot11info->dest_mac, dot11info->other_mac,
                    dot11info->channel, al);
        }
    }

    ssid->crypt_unconfirmed = false;

    ssid->set_crypt_set(dot11info->cryptset);
    ssid->set_crypt_set_old(crypt_to_legacy_bitset(dot11info->cryptset));

    auto crypt_s = crypt_to_simple_string(dot11info->cryptset);
    ssid->set_crypt_string(crypt_s);
    basedev->set_crypt_string(crypt_s);
}

void kis_80211_phy::handle_ssid_s1g(const std::shared_ptr<kis_tracked_device_base>& basedev,
        const std::shared_ptr<dot11_tracked_device>& dot11dev,
        const std::shared_ptr<kis_packet>& in_pack,
        const std::shared_ptr<dot11_packinfo>& dot11info) {
    std::shared_ptr<dot11_advertised_ssid> ssid;

    if (dot11info->subtype != packet_sub_s1g_beacon) {
        return;
    }

    const bool cut = dot11info->cut;
    const auto ie_csum = dot11_cut_frame::cached_ie_csum(dot11info->ietag_csum, cut);

    // If we've processed an identical set of beacon IE tags, don't waste time parsing again,
    // just update the last-seen time and the number of beacons seen this second
    if (dot11dev->get_last_adv_ie_csum() == ie_csum) {
        ssid = dot11dev->get_last_adv_ssid();

        if (ssid != nullptr) {
            ssid->set_if_earlier_first_time(in_pack->ts.tv_sec);
            ssid->set_if_lt_last_time(in_pack->ts.tv_sec);

            if (dot11info->subtype == packet_sub_s1g_beacon) {
                ssid->inc_beacons_sec();
            }

            ssidtracker->update_ssid_time(ssid->get_ssid_hash(), in_pack->ts.tv_sec);
        }

        return;
    }

    // A cut frame's checksum is cached with its SSID record, once it's known to name one
    if (!cut)
        dot11dev->set_last_adv_ie_csum(ie_csum);

    // Parse the new set of IE tags
    if (packet_dot11_ie_dissector(in_pack.get(), dot11info.get()) < 0) {
        return;
    }

    // If we're looking for the beacon, snapshot it
    if (dot11info->subtype == packet_sub_s1g_beacon && dot11dev->get_snap_next_beacon()) {

        // Grab the 80211 frame, if that doesn't exist, grab the link frame
        auto chunk = in_pack->fetch<kis_datachunk>(pack_comp_decap);

        if (chunk == nullptr)
            chunk = in_pack->fetch<kis_datachunk>(pack_comp_linkframe);

        if (chunk != nullptr) {
            auto beacon_packet = dot11dev->get_ssid_beacon_packet();

            beacon_packet->set_ts_sec(in_pack->ts.tv_sec);
            beacon_packet->set_ts_usec(in_pack->ts.tv_usec);

            beacon_packet->set_dlt(chunk->dlt);
            beacon_packet->set_source(chunk->source_id);

            beacon_packet->get_data()->set(chunk->data(), chunk->length());
        }

    }

    // The element channel; the frequency only fills an empty one here.  The classifier moves the
    // channel with the frequency before this; an MBSSID hosted BSS follows its elements only.
    apply_dot11_channel(*basedev, *dot11dev, *in_pack, dot11info->channel, false, false);

    // A frame cut before its SSID element doesn't say which SSID it's for
    if (!dot11_cut_frame::element_known(cut, dot11info->ie_tags.tags_map().count(0) != 0))
        return;

    bool new_ssid = false;

    bool new_adv_ssid = false;
    bool new_resp_ssid = false;
    // A new SSID is processed, but not kept when the device's list is full of recent ones
    bool keep_ssid = true;

    if (dot11info->subtype == packet_sub_probe_resp) {
        auto resp_ssid_map = dot11dev->get_responded_ssid_map();

        if (resp_ssid_map == nullptr) {
            fprintf(stderr, "debug - dot11phy::HandleSSID can't find the responded_ssid_map, something is wrong\n");
            return;
        }

        auto ssid_itr = resp_ssid_map->find(dot11info->ssid_csum);

        if (ssid_itr == resp_ssid_map->end()) {
            dot11info->new_adv_ssid = true;

            ssid = dot11dev->new_responded_ssid();

            in_pack->tag_map["DOT11_RESPONSE_SSID"] = true;

            new_ssid = true;
            new_resp_ssid = true;
            keep_ssid = trim_device_ssids(dot11dev, resp_ssid_map, in_pack->ts.tv_sec);
        } else {
            ssid = std::static_pointer_cast<dot11_advertised_ssid>(ssid_itr->second);
        }
    } else if (!dot11info->s1g.fc_compressed_ssid_present()) {
        // compressed ssid isn't helpful to us, ignore it

        auto adv_ssid_map = dot11dev->get_advertised_ssid_map();

        if (adv_ssid_map == nullptr) {
            fprintf(stderr, "debug - dot11phy::HandleSSID can't find the adv_ssid_map or probe_ssid_map struct, something is wrong\n");
            return;
        }

        auto ssid_itr = adv_ssid_map->find(dot11info->ssid_csum);

        if (ssid_itr == adv_ssid_map->end()) {
            dot11info->new_adv_ssid = true;

            ssid = dot11dev->new_advertised_ssid();

            in_pack->tag_map["DOT11_BEACON_SSID"] = true;

            new_ssid = true;
            new_adv_ssid = true;
            keep_ssid = trim_device_ssids(dot11dev, adv_ssid_map, in_pack->ts.tv_sec);
        } else {
            ssid = std::static_pointer_cast<dot11_advertised_ssid>(ssid_itr->second);
        }
    }

    if (new_ssid) {
        packet_dot11_parse_ie_list(in_pack.get(), dot11info.get());

        // always set the channel if we have s1g properties
        if (dot11info->s1g_operation.parsed()) {
            ssid->set_channel(fmt::format("{}ah", dot11info->s1g_operation.primary_channel()));
        }

        ssid->set_ssid_hash(dot11info->ssid_csum);

        ssid->set_crypt_set(dot11info->cryptset);
        ssid->set_crypt_set_old(crypt_to_legacy_bitset(dot11info->cryptset));
        ssid->set_first_time(in_pack->ts.tv_sec);
        ssid->set_last_time(in_pack->ts.tv_sec);

        auto crypt_s = crypt_to_simple_string(dot11info->cryptset);
        ssid->set_crypt_string(crypt_s);

        // A cut frame's encryption waits for a complete frame, and only names the device's
        // encryption when nothing else has
        ssid->crypt_unconfirmed = cut;
        if (!cut || !dot11dev->has_last_beaconed_ssid_record())
            basedev->set_crypt_string(crypt_s);

        // TODO handle loading SSID from the stored file
        ssid->set_ssid(dot11info->ssid);
        if (dot11info->ssid_len == 0 || dot11info->ssid_blank)
            ssid->set_ssid_cloaked(true);

        ssid->set_ssid_len(dot11info->ssid_len);

        // TODO: complete S1G short SSID matching against this hash
        ssid->set_ssid_crc32_hash(crc32_fast(dot11info->ssid.data(), dot11info->ssid.length()));

        auto meshid = dot11info->ie_tags.tags_map().find(114);
        if (meshid != dot11info->ie_tags.tags_map().end()) {
            ssid->set_meshid(munge_to_printable(meshid->second->tag_data()));
        }

        // Look for 221 IE tags if we don't know the manuf
        if (Globalreg::globalreg->manufdb->is_unknown_manuf(basedev->get_manuf())) {
            bool matched = false;

            // Match priority tags we know take precedence
            for (const auto& t : dot11info->ie_tags_listed) {
                if (std::get<0>(t) == 221) {
                    // Pick up the primary manuf tags with priority; ubnt, cisco, etc
                    bool priority = false;
                    switch (std::get<1>(t)) {
                        case 0x004096: // cisco
                        case 0x00156d: // ubnt
                        case 0x000b86: // aruba
                            priority = true;
                            break;
                        default:
                            break;
                    }

                    if (!priority)
                        continue;

                    auto manuf = Globalreg::globalreg->manufdb->lookup_oui(std::get<1>(t));
                    if (!Globalreg::globalreg->manufdb->is_unknown_manuf(manuf)) {
                        basedev->set_manuf(manuf);
                        matched = true;
                        break;
                    }
                }
            }

            if (!matched) {
                for (const auto& t : dot11info->ie_tags_listed) {
                    if (std::get<0>(t) == 221) {
                        // Exclude known generic 221 OUIs, and exclude anything where we don't know
                        // the manuf from the tag OUI, either.

                        bool exclude = false;

                        switch (std::get<1>(t)) {
                            case 0x0050f2: // microsoft
                            case 0x00037f: // atheros generic tag
                            case 0x001018: // broadcom generic
                            case 0x8cfdf0: // qualcomm generic
                            case 0x506f9a: // wifi alliance
                                exclude = true;
                                break;
                            default:
                                break;
                        }

                        if (exclude)
                            continue;

                        auto manuf = Globalreg::globalreg->manufdb->lookup_oui(std::get<1>(t));
                        if (!Globalreg::globalreg->manufdb->is_unknown_manuf(manuf)) {
                            basedev->set_manuf(manuf);
                            break;
                        }
                    }
                }
            }

        }

        censor::marked_string ssidstr;
        if (ssid->get_ssid_cloaked()) {
            // Use the OWE SSID if we can
            if (dot11info->owe_transition.parsed()) {
                if (dot11info->owe_transition.ssid().length() != 0)
                    ssidstr = censor::format("an OWE SSID '{}' for BSSID {}",
                            censor::ssid(munge_to_printable(dot11info->owe_transition.ssid())),
                            dot11info->owe_transition.bssid());
                else
                    ssidstr = "a cloaked SSID";
            } else {
                ssidstr = "a cloaked SSID";
            }
        } else {
            ssidstr = censor::format("SSID '{}'", censor::ssid(ssid->get_ssid()));
        }

        if (!dot11dev->ssids_trimmed)
            _MSG_INFO("802.11 Wi-Fi device {} advertising {}", basedev->get_macaddr(), ssidstr);

        if (alertracker->potential_alert(alert_formatstring_ref)) {
            auto ssidtxt = ssid->get_ssid();

            if (ssidtxt.find("%s") != std::string::npos ||
                    ssidtxt.find("%n") != std::string::npos ||
                    ssidtxt.find("%p") != std::string::npos ||
                    ssidtxt.find("%@") != std::string::npos) {

                auto al = censor::format("IEEE80211 Access Point {} broadcasting SSID \"{}\" "
                        "which contains special formatting characters which may crash some "
                        "devices", basedev->get_macaddr(), censor::ssid(ssidtxt));
                alertracker->raise_alert(alert_formatstring_ref, in_pack,
                        dot11info->bssid_mac, dot11info->source_mac,
                        dot11info->dest_mac, dot11info->other_mac,
                        dot11info->channel, al);
            }
        }

        if (dot11info->ssid_len != 0 && alertracker->potential_alert(alert_ssidcanary_ref)) {
            auto ntype =
                dot11info->subtype == packet_sub_s1g_beacon ? std::string("advertising") :
                std::string("responding for");
            const auto ssid_s = ssid->get_ssid();

            for (const auto& c : ssid_canaries) {
                if (canary_match(c, ssid_s)) {
                    const auto al = censor::format("IEEE80211 Access Point {} {} canary "
                            "SSID {} ({})", basedev->get_macaddr(), ntype, c.name, c.regex);
                    alertracker->raise_alert(alert_ssidcanary_ref, in_pack,
                            dot11info->bssid_mac, dot11info->source_mac,
                            dot11info->dest_mac, dot11info->other_mac,
                            dot11info->channel, al);
                }
            }
        }

        if (ssid->get_ssid() != "") {
            basedev->set_devicename(ssid->get_ssid());
        } else if (ssid->has_meshid() && ssid->get_meshid().length() > 0) {
            basedev->set_devicename(ssid->get_meshid());
        } else {
            // basedev->set_devicename(basedev->get_macaddr().mac_to_string());
        }

        // If we have a new ssid and we can consider raising an alert, do the
        // regex compares to see if we trigger apspoof
        if (dot11info->ssid_len != 0 && alertracker->potential_alert(alert_ssidmatch_ref)) {
            for (const auto& s : *ssid_regex_vec) {
                auto sa = static_cast<dot11_tracked_ssid_alert *>(s.get());

                if (sa->compare_ssid(dot11info->ssid, dot11info->source_mac, apspoof_skips)) {
                    std::string ntype =
                        dot11info->subtype == packet_sub_s1g_beacon ? std::string("advertising") :
                        std::string("responding for");

                    auto al = censor::format("IEEE80211 Unauthorized device ({}) {} for SSID "
                        "'{}', matching APSPOOF rule {} which may indicate spoofing or "
                        "impersonation.", dot11info->source_mac, ntype,
                        censor::ssid(dot11info->ssid), sa->get_group_name());

                    alertracker->raise_alert(alert_ssidmatch_ref, in_pack,
                            dot11info->bssid_mac,
                            dot11info->source_mac,
                            dot11info->dest_mac,
                            dot11info->other_mac,
                            dot11info->channel, al);
                    break;
                }
            }
        }
    } else if (ssid != nullptr) {
        ssid->set_if_earlier_first_time(in_pack->ts.tv_sec);
        ssid->set_if_lt_last_time(in_pack->ts.tv_sec);
    }

    if (ssid == nullptr) {
        // If we got here we probably had a compressed SSID and we don't deal
        // with those currently, so nothing to update
        return;
    }

    // The cached SSID goes with the cached tag checksum.  Copies of a cut frame carry the same
    // information, so they skip the parse too; a complete frame never matches its salted
    // checksum.  The SSID's own checksum and the snapshots come from complete frames.
    dot11dev->set_last_adv_ssid(ssid);

    if (cut)
        dot11dev->set_last_adv_ie_csum(ie_csum);
    else
        ssid->set_ietag_checksum(dot11info->ietag_csum);

    if (keep_ie_tags_per_bssid && (!cut || new_ssid)) {
        packet_dot11_parse_ie_list(in_pack.get(), dot11info.get());
        ssid->get_ie_tag_list()->clear();
        for (const auto& ti : dot11info->ie_tags_listed)
            ssid->get_ie_tag_list()->push_back(std::get<0>(ti));

        // If we snapshot the ie tags, do so
        ssid->set_ietag_content_from_packet(dot11info->ie_tags);
    }

    // Alias the last ssid snapshot
    if (!cut || !dot11dev->has_last_beaconed_ssid_record()) {
        auto lbr = dot11dev->get_last_beaconed_ssid_record();
        lbr->set(ssid);
    }

    ssid->set_if_earlier_first_time(in_pack->ts.tv_sec);
    ssid->set_if_lt_last_time(in_pack->ts.tv_sec);

    // Update MFP
    if (dot11info->rsn.parsed()) {
        ssid->set_wpa_mfp_required(dot11info->rsn.rsn_capability_mfp_required());
        ssid->set_wpa_mfp_supported(dot11info->rsn.rsn_capability_mfp_supported());
    } else if (!cut) {
        ssid->set_wpa_mfp_required(false);
        ssid->set_wpa_mfp_supported(false);
    }

    if (dot11info->subtype == packet_sub_s1g_beacon) {
        if (!cut || dot11dev->get_beacon_fingerprint() == 0) {
            auto tag_hash = xx_hash_cpp{};

            for (const auto& i : beacon_ie_fingerprint_list) {
                const auto& te = dot11info->ietag_hash_map.find(i);

                if (te == dot11info->ietag_hash_map.end())
                    continue;

                // Combine the hashes of duplicate tags
                auto t = dot11info->ietag_hash_map.equal_range(i);

                for (auto ti = t.first; ti != t.second; ++ti)
                    boost_like::hash_combine(tag_hash, (uint32_t) ti->second);

            }

            // xxhash32 says hashes are canonically represented as little-endian
            dot11dev->set_beacon_fingerprint(htole32(tag_hash.hash()));
        }

        ssid->inc_beacons_sec();

        // Set the type
        ssid->set_ssid_beacon(true);
    } else if (dot11info->subtype == packet_sub_probe_resp) {
        raise_l33t_alert(in_pack, dot11info);

        ssid->set_ssid_probe_response(true);
    }

    handle_ssid_crypt(basedev, ssid, in_pack, dot11info);

    if (ssid->get_channel().length() > 0 &&
            ssid->get_channel() != dot11info->channel && dot11info->channel != "0") {

        if (dot11info->subtype == packet_sub_s1g_beacon) {
            auto al =
                censor::format("IEEE80211 Access Point BSSID {} SSID \"{}\" changed advertised channel "
                        "from {} to {}, which may indicate spoofing or impersonation.  This may also be a "
                        "normal event where the AP seeks a less congested channel.",
                        basedev->get_macaddr(), censor::ssid(ssid->get_ssid()), ssid->get_channel(),
                        dot11info->channel);

            alertracker->raise_alert(alert_chan_ref, in_pack,
                    dot11info->bssid_mac, dot11info->source_mac,
                    dot11info->dest_mac, dot11info->other_mac,
                    dot11info->channel, al);

            ssid->set_channel(dot11info->channel);
        } else if (dot11info->subtype == packet_sub_probe_resp) {
            auto al =
                censor::format("IEEE80211 Access Point BSSID {} SSID \"{}\" sent a probe response with "
                        "channel {} while advertising channel {}.  This may indicate spoofing or "
                        "impersonation, or may indicate a misconfigured or misbehaving access "
                        "point or repeater.",
                        basedev->get_macaddr(), censor::ssid(ssid->get_ssid()), dot11info->channel,
                        ssid->get_channel());
            alertracker->raise_alert(alert_probechan_ref, in_pack,
                    dot11info->bssid_mac, dot11info->source_mac,
                    dot11info->dest_mac, dot11info->other_mac,
                    dot11info->channel, al);
        }
    }

    // Add the location data, if any
    if (in_pack->gps_info.gps_info_ok && in_pack->gps_info.fix > 1) {
        auto loc = ssid->get_location();

        if (loc->get_last_location_time() != Globalreg::globalreg->last_tv_sec) {
            loc->set_last_location_time(Globalreg::globalreg->last_tv_sec);
            loc->add_loc_with_avg(in_pack->gps_info.lat, in_pack->gps_info.lon,
                    in_pack->gps_info.alt, in_pack->gps_info.fix, in_pack->gps_info.speed,
                    in_pack->gps_info.heading_if_valid());
        } else {
            loc->add_loc(in_pack->gps_info.lat, in_pack->gps_info.lon,
                    in_pack->gps_info.alt, in_pack->gps_info.fix, in_pack->gps_info.speed,
                    in_pack->gps_info.heading_if_valid());
        }

    }

    if (!keep_ssid)
        return;

    // Finalize processing and add it to the maps
    if (dot11info->subtype == packet_sub_probe_resp) {
        dot11dev->get_responded_ssid_map()->insert(dot11info->ssid_csum, ssid);

        ssidtracker->handle_response_ssid(ssid->get_ssid(), ssid->get_ssid_len(),
                dot11info->ssid_csum, ssid->get_crypt_set(), basedev);
    } else {
        dot11dev->get_advertised_ssid_map()->insert(dot11info->ssid_csum, ssid);

        ssidtracker->handle_broadcast_ssid(ssid->get_ssid(), ssid->get_ssid_len(),
                dot11info->ssid_csum, ssid->get_crypt_set(), basedev);
    }

    if (new_adv_ssid) {
        auto evt = eventbus->get_eventbus_event(dot11_new_advertised_ssid);
        evt->get_event_content()->insert(dot11_new_ssid_device, basedev);
        evt->get_event_content()->insert(dot11_new_advertised_ssid, ssid);
        eventbus->publish(evt);
    } else if (new_resp_ssid) {
        auto evt = eventbus->get_eventbus_event(dot11_new_response_ssid);
        evt->get_event_content()->insert(dot11_new_ssid_device, basedev);
        evt->get_event_content()->insert(dot11_new_response_ssid, ssid);
        eventbus->publish(evt);
    }

}

// An AirMAX radio name names the device when it has no name or no known SSID
static void set_airmax_devicename(const std::shared_ptr<kis_tracked_device_base>& basedev,
        const std::shared_ptr<dot11_tracked_device>& dot11dev, const std::string& radioname) {
    if (radioname.length() == 0)
        return;

    // Probe responses cache their SSID apart
    const auto adv = dot11dev->get_last_adv_ssid() != nullptr ? dot11dev->get_last_adv_ssid() :
        dot11dev->get_last_resp_ssid();
    const bool ssid_known = adv != nullptr && !adv->get_ssid_cloaked() && adv->get_ssid().length() != 0;
    const auto devicename = basedev->get_devicename();

    // A DHCP name counts as no name
    if (devicename.length() != 0 && basedev->get_dhcp_name_source() == dhcp_name::source::none && ssid_known)
        return;

    if (devicename != radioname)
        basedev->set_devicename(radioname);
}

void kis_80211_phy::handle_wsc_fragments(kis_packet *in_pack, dot11_packinfo *dot11info) {
    wsc_frame_info wsc;

    if (!packet_dot11_wsc(in_pack, wsc))
        return;

    const bool from_ap = dot11info->source_mac == dot11info->bssid_mac;
    const auto& sta = from_ap ? dot11info->dest_mac : dot11info->source_mac;
    const auto key = std::make_pair(dot11info->bssid_mac, sta);
    const time_t now = Globalreg::globalreg->last_tv_sec;

    // Fragmented WSC messages are a few KB at most and finish in seconds
    constexpr time_t frag_timeout = 30;
    constexpr size_t max_tracked = 1024;

    censor::marked_string fraglen_alert, probe_alert;
    bool confirm = false;

    {
        kis_lock_guard<kis_mutex> lk(wsc_frag_mutex, "wsc_frag");

        if (from_ap) {
            // A zero length first fragment answered by EAP-Failure instead of a fragment
            // ACK is Broadcom's wps_monitor; hostapd ACKs it
            auto s = wsc_frag_map.find(key);

            if (s == wsc_frag_map.end() || !s->second.probe_pending)
                return;

            if (wsc.eap_code == 0x04)
                confirm = true;

            if (confirm || (wsc.wsc && wsc.opcode == 0x06))
                wsc_frag_map.erase(s);
        } else {
            if (!wsc.wsc || wsc.eap_code != 0x02 || wsc.opcode != 0x04)
                return;

            if (wsc.has_message_length) {
                // First fragment, or a whole message carrying its length
                if (wsc.message_length == 0 && wsc.more_fragments) {
                    probe_alert = censor::format("IEEE80211 station {} sent a zero length WPS first "
                            "fragment to Access Point BSSID {}, which may indicate scanning for "
                            "access points running Broadcom's vulnerable wps_monitor",
                            sta, dot11info->bssid_mac);
                } else if (wsc.fragment_length > wsc.message_length) {
                    fraglen_alert = censor::format("IEEE80211 station {} sent a {} byte WPS fragment "
                            "declaring a {} byte message to Access Point BSSID {}, which may be "
                            "an attempt to exploit WPS fragment reassembly",
                            sta, wsc.fragment_length, wsc.message_length, dot11info->bssid_mac);
                }

                if (wsc.more_fragments) {
                    if (wsc_frag_map.size() >= max_tracked) {
                        for (auto i = wsc_frag_map.begin(); i != wsc_frag_map.end(); ) {
                            if (now - i->second.last > frag_timeout)
                                i = wsc_frag_map.erase(i);
                            else
                                ++i;
                        }
                    }

                    if (wsc_frag_map.size() < max_tracked) {
                        auto& st = wsc_frag_map[key];
                        st.declared = wsc.message_length;
                        st.seen = wsc.fragment_length;
                        st.last = now;
                        st.probe_pending = !probe_alert.plain().empty();
                    }
                } else {
                    wsc_frag_map.erase(key);
                }
            } else {
                // Continuation of a message we saw start
                auto s = wsc_frag_map.find(key);

                if (s != wsc_frag_map.end()) {
                    if (now - s->second.last > frag_timeout) {
                        wsc_frag_map.erase(s);
                    } else {
                        s->second.seen += wsc.fragment_length;
                        s->second.last = now;

                        if (s->second.seen > s->second.declared) {
                            fraglen_alert = censor::format("IEEE80211 station {} sent WPS fragments "
                                    "totalling {} bytes for a {} byte message to Access Point "
                                    "BSSID {}, which may be an attempt to exploit WPS fragment "
                                    "reassembly",
                                    sta, s->second.seen, s->second.declared, dot11info->bssid_mac);
                            wsc_frag_map.erase(s);
                        } else if (!wsc.more_fragments) {
                            wsc_frag_map.erase(s);
                        }
                    }
                }
            }
        }
    }

    if (!probe_alert.plain().empty() && alertracker->potential_alert(alert_wpsfragprobe_ref))
        alertracker->raise_alert(alert_wpsfragprobe_ref, in_pack,
                dot11info->bssid_mac, dot11info->source_mac,
                dot11info->dest_mac, dot11info->other_mac,
                dot11info->channel, probe_alert);

    if (!fraglen_alert.plain().empty() && alertracker->potential_alert(alert_wpsfraglen_ref))
        alertracker->raise_alert(alert_wpsfraglen_ref, in_pack,
                dot11info->bssid_mac, dot11info->source_mac,
                dot11info->dest_mac, dot11info->other_mac,
                dot11info->channel, fraglen_alert);

    if (confirm)
        confirm_broadcom_wps(in_pack, dot11info);
}

void kis_80211_phy::handle_wsc_deauth(kis_packet *in_pack, dot11_packinfo *dot11info) {
    // wps_monitor may also reject the zero length fragment with reason 0 (reserved)
    if (dot11info->mgt_reason_code != 0 || dot11info->source_mac != dot11info->bssid_mac)
        return;

    {
        kis_lock_guard<kis_mutex> lk(wsc_frag_mutex, "wsc_frag");

        auto s = wsc_frag_map.find(std::make_pair(dot11info->bssid_mac, dot11info->dest_mac));

        if (s == wsc_frag_map.end() || !s->second.probe_pending)
            return;

        wsc_frag_map.erase(s);
    }

    confirm_broadcom_wps(in_pack, dot11info);
}

void kis_80211_phy::confirm_broadcom_wps(kis_packet *in_pack, dot11_packinfo *dot11info) {
    if (dot11info->bssid_dev == nullptr || dot11info->bssid_dot11 == nullptr)
        return;

    bool alert = true;

    {
        kis_device_lock lg(dot11info->bssid_dev, false);

        auto ssids = dot11info->bssid_dot11->get_advertised_ssid_map();

        for (const auto& i : *ssids) {
            auto ssid = std::static_pointer_cast<dot11_advertised_ssid>(i.second);
            ssid->set_wps_broadcom(3);
        }

        // Alert once per AP; without advertised SSIDs there's nowhere to remember it
        if (!ssids->empty()) {
            alert = false;

            for (const auto& i : *ssids)
                if (std::static_pointer_cast<dot11_advertised_ssid>(i.second)->wps_broadcom_alerted < 3)
                    alert = true;
        }

        if (alert && alertracker->potential_alert(alert_bcmwps_ref)) {
            for (const auto& i : *ssids)
                std::static_pointer_cast<dot11_advertised_ssid>(i.second)->wps_broadcom_alerted = 3;
        } else {
            alert = false;
        }
    }

    if (alert) {
        auto al = censor::format("IEEE80211 Access Point BSSID {} rejected a zero length WPS "
                "fragment the way Broadcom's wps_monitor does, and is very likely vulnerable "
                "to WPS fragment reassembly attacks", dot11info->bssid_mac);

        alertracker->raise_alert(alert_bcmwps_ref, in_pack,
                dot11info->bssid_mac, dot11info->source_mac,
                dot11info->dest_mac, dot11info->other_mac,
                dot11info->channel, al);
    }
}

// Broadcom's SDK ships WPS with a default identity which many vendors never change; two
// or more of these fields matching identify it
static bool broadcom_wps_defaults(const dot11_packinfo *dot11info) {
    const auto manuf = str_lower(dot11info->wps_manuf);
    const auto model = str_lower(dot11info->wps_model_name);
    const auto device = str_lower(dot11info->wps_device_name);

    int n = 0;

    if (manuf == "broadcom")
        n++;
    if (model == "broadcom" || model == "broadcomap")
        n++;
    if (dot11info->wps_model_number == "1234" || dot11info->wps_model_number == "123456")
        n++;
    if (device == "broadcomap")
        n++;

    return n >= 2;
}

void kis_80211_phy::raise_ssid_text_alerts(const mac_addr& bssid, const std::string& ssid_s,
        const std::shared_ptr<kis_packet>& in_pack,
        const std::shared_ptr<dot11_packinfo>& dot11info) {
    if (alertracker->potential_alert(alert_formatstring_ref)) {
        if (ssid_s.find("%s") != std::string::npos ||
                ssid_s.find("%n") != std::string::npos ||
                ssid_s.find("%p") != std::string::npos ||
                ssid_s.find("%@") != std::string::npos) {

            auto al = censor::format("IEEE80211 Access Point {} broadcasting SSID \"{}\" "
                    "which contains special formatting characters which may crash some "
                    "devices", bssid, censor::ssid(ssid_s));
            alertracker->raise_alert(alert_formatstring_ref, in_pack,
                    dot11info->bssid_mac, dot11info->source_mac,
                    dot11info->dest_mac, dot11info->other_mac,
                    dot11info->channel, al);
        }
    }

    if (dot11info->ssid_len != 0 && alertracker->potential_alert(alert_ssidcanary_ref)) {
        auto ntype =
            dot11info->subtype == packet_sub_beacon ? std::string("advertising") :
            std::string("responding for");

        for (const auto& c : ssid_canaries) {
            if (canary_match(c, ssid_s)) {
                const auto al = censor::format("IEEE80211 Access Point {} {} canary "
                        "SSID {} ({})", bssid, ntype, c.name, c.regex);
                alertracker->raise_alert(alert_ssidcanary_ref, in_pack,
                        dot11info->bssid_mac, dot11info->source_mac,
                        dot11info->dest_mac, dot11info->other_mac,
                        dot11info->channel, al);
            }
        }
    }

    if (alertracker->potential_alert(alert_airjackssid_ref) && ssid_s == "AirJack") {
        auto al = censor::format("IEEE80211 Access Point BSSID {} broadcasting SSID "
            "\"AirJack\" which implies an attempt to disrupt networks.", bssid);

        alertracker->raise_alert(alert_airjackssid_ref, in_pack,
                dot11info->bssid_mac, dot11info->source_mac,
                dot11info->dest_mac, dot11info->other_mac,
                dot11info->channel, al);
    }

    // Regex compares to see if we trigger apspoof
    if (dot11info->ssid_len != 0 && alertracker->potential_alert(alert_ssidmatch_ref)) {
        for (const auto& s : *ssid_regex_vec) {
            auto sa = static_cast<dot11_tracked_ssid_alert *>(s.get());

            if (sa->compare_ssid(dot11info->ssid, dot11info->source_mac, apspoof_skips)) {
                std::string ntype =
                    dot11info->subtype == packet_sub_beacon ? std::string("advertising") :
                    std::string("responding for");

                auto al = censor::format("IEEE80211 Unauthorized device ({}) {} for SSID "
                    "'{}', matching APSPOOF rule {} which may indicate spoofing or "
                    "impersonation.", dot11info->source_mac, ntype,
                    censor::ssid(dot11info->ssid), sa->get_group_name());

                alertracker->raise_alert(alert_ssidmatch_ref, in_pack,
                        dot11info->bssid_mac,
                        dot11info->source_mac,
                        dot11info->dest_mac,
                        dot11info->other_mac,
                        dot11info->channel, al);
                break;
            }
        }
    }
}

void kis_80211_phy::raise_l33t_alert(const std::shared_ptr<kis_packet>& in_pack,
        const std::shared_ptr<dot11_packinfo>& dot11info) {
    if (mac_addr((uint8_t *) "\x00\x13\x37\x00\x00\x00", 6, 24) != dot11info->source_mac)
        return;

    if (alertracker->potential_alert(alert_l33t_ref)) {
        std::string al = "IEEE80211 probe response from OUI 00:13:37 seen, "
            "which typically implies a Karma AP impersonation attack.";

        alertracker->raise_alert(alert_l33t_ref, in_pack,
                dot11info->bssid_mac, dot11info->source_mac,
                dot11info->dest_mac, dot11info->other_mac,
                dot11info->channel, al);
    }
}

void kis_80211_phy::raise_bcmwps_alert(const mac_addr& bssid, const std::string& ssid_s,
        const std::shared_ptr<kis_packet>& in_pack,
        const std::shared_ptr<dot11_packinfo>& dot11info) {
    auto al = censor::format("IEEE80211 Access Point BSSID {} SSID \"{}\" advertises "
            "WPS with the Broadcom SDK's default {} and likely runs Broadcom's "
            "wps_monitor, which may be vulnerable to WPS fragment reassembly attacks",
            bssid, censor::ssid(ssid_s),
            dot11info->wps_broadcom_uuid ? "UUID" : "identity");

    alertracker->raise_alert(alert_bcmwps_ref, in_pack,
            dot11info->bssid_mac, dot11info->source_mac,
            dot11info->dest_mac, dot11info->other_mac,
            dot11info->channel, al);
}

// Only the alerts that read the frame alone: the others (BEACONRATE, 802.11d, channel changes)
// compare the frame with the SSID's record, which a station that didn't send it has none of.
// Like a recorded SSID's cached tags, a frame whose tags match the last one judged is skipped;
// tags that alternate are judged each time, within the alerts' own rate limits.
void kis_80211_phy::handle_named_ocb_ssid(const mac_addr& bssid, const std::shared_ptr<dot11_tracked_device>& dot11dev,
        const std::shared_ptr<kis_packet>& in_pack, const std::shared_ptr<dot11_packinfo>& dot11info) {
    const auto ie_csum = dot11_cut_frame::cached_ie_csum(dot11info->ietag_csum, dot11info->cut);

    if (ie_csum == dot11dev->named_ocb_ie_csum)
        return;

    dot11dev->named_ocb_ie_csum = ie_csum;

    if (packet_dot11_ie_dissector(in_pack.get(), dot11info.get()) < 0)
        return;

    // A frame cut before its SSID element doesn't say which SSID it's for
    if (!dot11_cut_frame::element_known(dot11info->cut, dot11info->ie_tags.tags_map().count(0) != 0))
        return;

    raise_ssid_text_alerts(bssid, dot11info->ssid, in_pack, dot11info);

    if (dot11info->subtype == packet_sub_probe_resp)
        raise_l33t_alert(in_pack, dot11info);

    if (!dot11dev->named_ocb_bcmwps_alerted && dot11info->wps != DOT11_WPS_NO_WPS &&
            (dot11info->wps_broadcom_uuid || broadcom_wps_defaults(dot11info.get())) &&
            alertracker->potential_alert(alert_bcmwps_ref)) {
        dot11dev->named_ocb_bcmwps_alerted = true;
        raise_bcmwps_alert(bssid, dot11info->ssid, in_pack, dot11info);
    }
}

void kis_80211_phy::handle_ssid(const std::shared_ptr<kis_tracked_device_base>& basedev,
        const std::shared_ptr<dot11_tracked_device>& dot11dev,
        const std::shared_ptr<kis_packet>& in_pack,
        const std::shared_ptr<dot11_packinfo>& dot11info) {
    std::shared_ptr<dot11_advertised_ssid> ssid;

    if (dot11info->subtype != packet_sub_beacon && dot11info->subtype != packet_sub_probe_resp) {
        return;
    }

    // An OCB station only named as the BSSID of a frame someone else sent: its content is no
    // record of the station's, but still alerts
    if (dot11_its::ocb_bss_role_change(dot11dev->get_type_set(), basedev->get_basic_type_set(),
                dot11info->source_mac == basedev->get_macaddr()) == dot11_its::ocb_bss_role::ignore) {
        handle_named_ocb_ssid(basedev->get_macaddr(), dot11dev, in_pack, dot11info);
        return;
    }

    // Every frame, before repeated tags are skipped
    update_bss_profile(dot11dev, dot11info.get());

    // If we've processed an identical set of beacon IE tags, don't waste time parsing again,
    // just update the last-seen time and the number of beacons seen this second.  Beacons and
    // probe responses go in different lists, and each has its own cached tags.
    const bool beacon = dot11info->subtype == packet_sub_beacon;
    const bool cut = dot11info->cut;
    const auto ie_csum = dot11_cut_frame::cached_ie_csum(dot11info->ietag_csum, cut);

    if ((beacon ? dot11dev->get_last_adv_ie_csum() : dot11dev->get_last_resp_ie_csum()) == ie_csum) {
        ssid = beacon ? dot11dev->get_last_adv_ssid() : dot11dev->get_last_resp_ssid();

        if (ssid != nullptr) {
            ssid->set_if_earlier_first_time(in_pack->ts.tv_sec);
            ssid->set_if_lt_last_time(in_pack->ts.tv_sec);

            if (beacon) {
                ssid->inc_beacons_sec();
            }

            // The QBSS load isn't in the checksum; like the full parse, only beacons record it
            if (beacon && dot11info->qbss_load.present) {
                ssid->set_dot11e_qbss(true);
                ssid->set_dot11e_qbss_stations(dot11info->qbss_load.station_count);
                ssid->set_dot11e_qbss_channel_load(
                        dot11info->qbss_load.channel_utilization / 255.0 * 100.0);
            }

            // The same tags carry the same SSID; a broadcast beacon for one counted for karma
            // detection means the BSSID does advertise it, whichever arrived first
            if (beacon && dot11dev->has_karma() &&
                    dot11info->dest_mac.bitwise_and(Globalreg::globalreg->multicast_mac))
                karma_broadcast_beacon(basedev, dot11dev, in_pack, dot11info,
                        static_cast<uint32_t>(ssid->get_ssid_hash()), false, ssid.get());

            // A repeated probe response is still an answer, matched against the probes near it;
            // one for an SSID already counted and matched only moves its times until the next
            // refresh, unless an alert is still waiting on the rate limit
            if (!beacon && karma_detect && dot11dev->has_karma() &&
                    !dot11_karma::ignored_ssid(ssid->get_ssid_view(), ssid->get_ssid_len(), ssid->get_ssid_cloaked())) {
                const auto hash = static_cast<uint32_t>(ssid->get_ssid_hash());
                auto karma = dot11dev->get_tracker_karma();
                const bool pending = karma != nullptr && karma->get_suspect() && !karma->state.alerted;
                const time_t ts = karma != nullptr && !pending ?
                    karma->state.repeat_answer(hash, in_pack->ts.tv_sec, karma_params) : 0;

                if (ts != 0)
                    karma_mark_evidence(karma, ts);
                else
                    karma_answer(basedev, dot11dev, in_pack, dot11info, hash, false, 0);
            }

            ssidtracker->update_ssid_time(ssid->get_ssid_hash(), in_pack->ts.tv_sec);
        }

        return;
    }

    // A cut frame's checksum is cached with its SSID record, once it's known to name one
    if (!cut) {
        if (beacon)
            dot11dev->set_last_adv_ie_csum(ie_csum);
        else
            dot11dev->set_last_resp_ie_csum(ie_csum);
    }

    // Parse the new set of IE tags
    if (packet_dot11_ie_dissector(in_pack.get(), dot11info.get()) < 0) {
        return;
    }

    // If we're looking for the beacon, snapshot it
    if (dot11info->subtype == packet_sub_beacon &&
            dot11dev->get_snap_next_beacon()) {

        // Grab the 80211 frame, if that doesn't exist, grab the link frame
        auto chunk = in_pack->fetch<kis_datachunk>(pack_comp_decap);

        if (chunk == nullptr) {
            chunk = in_pack->fetch<kis_datachunk>(pack_comp_linkframe);
        } else {
            auto beacon_packet = dot11dev->get_ssid_beacon_packet();

            beacon_packet->set_ts_sec(in_pack->ts.tv_sec);
            beacon_packet->set_ts_usec(in_pack->ts.tv_usec);

            beacon_packet->set_dlt(chunk->dlt);
            beacon_packet->set_source(chunk->source_id);

            beacon_packet->get_data()->set(chunk->data(), chunk->length());
        }

    }

    // The element channel; the frequency only fills an empty one here.  The classifier moves the
    // channel with the frequency before this; an MBSSID hosted BSS follows its elements only.
    apply_dot11_channel(*basedev, *dot11dev, *in_pack, dot11info->channel, false, false);

    // A frame cut before its SSID element doesn't say which SSID it's for
    if (!dot11_cut_frame::element_known(cut, dot11info->ie_tags.tags_map().count(0) != 0))
        return;

    bool new_ssid = false;

    bool new_adv_ssid = false;
    bool new_resp_ssid = false;
    // A new SSID is processed, but not kept when the device's list is full of recent ones
    bool keep_ssid = true;

    if (dot11info->subtype == packet_sub_probe_resp) {
        auto resp_ssid_map = dot11dev->get_responded_ssid_map();

        if (resp_ssid_map == nullptr) {
            fprintf(stderr, "debug - dot11phy::HandleSSID can't find the responded_ssid_map, something is wrong\n");
            return;
        }

        auto ssid_itr = resp_ssid_map->find(dot11info->ssid_csum);

        if (ssid_itr == resp_ssid_map->end()) {
            keep_ssid = trim_device_ssids(dot11dev, resp_ssid_map, in_pack->ts.tv_sec);

            // Handled as new when it was left out of the full list; like a known SSID, it
            // isn't again
            if (!keep_ssid && dot11dev->ssid_recently_dropped(dot11info->ssid_csum)) {
                dot11dev->set_last_resp_ie_csum(0);
                if (karma_detect)
                    handle_karma(basedev, dot11dev, in_pack, dot11info, false, 0);
                return;
            }

            dot11info->new_adv_ssid = true;

            ssid = dot11dev->new_responded_ssid();

            in_pack->tag_map["DOT11_RESPONSE_SSID"] = true;

            new_ssid = true;
            new_resp_ssid = true;
        } else {
            ssid = std::static_pointer_cast<dot11_advertised_ssid>(ssid_itr->second);
        }
    } else {
        auto adv_ssid_map = dot11dev->get_advertised_ssid_map();

        if (adv_ssid_map == nullptr) {
            fprintf(stderr, "debug - dot11phy::HandleSSID can't find the adv_ssid_map or probe_ssid_map struct, something is wrong\n");
            return;
        }

        auto ssid_itr = adv_ssid_map->find(dot11info->ssid_csum);

        if (ssid_itr == adv_ssid_map->end()) {
            keep_ssid = trim_device_ssids(dot11dev, adv_ssid_map, in_pack->ts.tv_sec);

            if (!keep_ssid && dot11dev->ssid_recently_dropped(dot11info->ssid_csum)) {
                dot11dev->set_last_adv_ie_csum(0);
                if (karma_detect)
                    handle_karma(basedev, dot11dev, in_pack, dot11info, true, 0);
                return;
            }

            dot11info->new_adv_ssid = true;

            ssid = dot11dev->new_advertised_ssid();

            in_pack->tag_map["DOT11_BEACON_SSID"] = true;

            new_ssid = true;
            new_adv_ssid = true;
        } else {
            ssid = std::static_pointer_cast<dot11_advertised_ssid>(ssid_itr->second);
        }
    }

    // The channel this frame advertises, the HT primary channel if there is one, and the channel
    // the SSID advertised before this frame; the HT tags below update the SSID channel directly
    auto adv_channel = dot11info->channel;
    if (dot11info->dot11ht.parsed())
        adv_channel = n_to_string<int>(dot11info->dot11ht.primary_channel());
    auto prev_channel = ssid->get_channel();

    if (new_ssid) {
        packet_dot11_parse_ie_list(in_pack.get(), dot11info.get());

        ssid->set_ssid_hash(dot11info->ssid_csum);

        ssid->set_crypt_set(dot11info->cryptset);
        ssid->set_crypt_set_old(crypt_to_legacy_bitset(dot11info->cryptset));
        ssid->set_first_time(in_pack->ts.tv_sec);
        ssid->set_last_time(in_pack->ts.tv_sec);

        auto crypt_s = crypt_to_simple_string(dot11info->cryptset);
        ssid->set_crypt_string(crypt_s);

        // A cut frame's encryption waits for a complete frame, and only names the device's
        // encryption when nothing else has
        ssid->crypt_unconfirmed = cut;
        if (!cut || !dot11dev->has_last_beaconed_ssid_record())
            basedev->set_crypt_string(crypt_s);

        // TODO handle loading SSID from the stored file
        ssid->set_ssid(dot11info->ssid);
        if (dot11info->ssid_len == 0 || dot11info->ssid_blank)
            ssid->set_ssid_cloaked(true);

        ssid->set_ssid_len(dot11info->ssid_len);

        if (dot11info->owe_transition.parsed()) {
            ssid->set_owe_bssid(dot11info->owe_transition.bssid());
            ssid->set_owe_ssid_len(dot11info->owe_transition.ssid().length());
            // owe transition ssid is raw tag content
            ssid->set_owe_ssid(munge_to_printable(dot11info->owe_transition.ssid()));
        }

        auto meshid = dot11info->ie_tags.tags_map().find(114);
        if (meshid != dot11info->ie_tags.tags_map().end()) {
            ssid->set_meshid(munge_to_printable(meshid->second->tag_data()));
        }

        // Look for 221 IE tags if we don't know the manuf
        if (Globalreg::globalreg->manufdb->is_unknown_manuf(basedev->get_manuf())) {
            bool matched = false;

            // Match priority tags we know take precedence
            for (const auto& t : dot11info->ie_tags_listed) {
                if (std::get<0>(t) == 221) {
                    // Pick up the primary manuf tags with priority; ubnt, cisco, etc
                    bool priority = false;
                    switch (std::get<1>(t)) {
                        case 0x004096: // cisco
                        case 0x00156d: // ubnt
                        case 0x000b86: // aruba
                            priority = true;
                            break;
                        default:
                            break;
                    }

                    if (!priority)
                        continue;

                    auto manuf = Globalreg::globalreg->manufdb->lookup_oui(std::get<1>(t));
                    if (!Globalreg::globalreg->manufdb->is_unknown_manuf(manuf)) {
                        basedev->set_manuf(manuf);
                        matched = true;
                        break;
                    }
                }
            }

            if (!matched) {
                for (const auto& t : dot11info->ie_tags_listed) {
                    if (std::get<0>(t) == 221) {
                        // Exclude known generic 221 OUIs, and exclude anything where we don't know
                        // the manuf from the tag OUI, either.

                        bool exclude = false;

                        switch (std::get<1>(t)) {
                            case 0x0050f2: // microsoft
                            case 0x00037f: // atheros generic tag
                            case 0x001018: // broadcom generic
                            case 0x8cfdf0: // qualcomm generic
                            case 0x506f9a: // wifi alliance
                                exclude = true;
                                break;
                            default:
                                break;
                        }

                        if (exclude)
                            continue;

                        auto manuf = Globalreg::globalreg->manufdb->lookup_oui(std::get<1>(t));
                        if (!Globalreg::globalreg->manufdb->is_unknown_manuf(manuf)) {
                            basedev->set_manuf(manuf);
                            break;
                        }
                    }
                }
            }

        }

        censor::marked_string ssidstr;
        if (ssid->get_ssid_cloaked()) {
            // Use the OWE SSID if we can
            if (dot11info->owe_transition.parsed()) {
                if (dot11info->owe_transition.ssid().length() != 0) {

                    basedev->set_devicename(munge_to_printable(dot11info->owe_transition.ssid()));
                    ssidstr = censor::format("a new OWE SSID '{}' for BSSID {}",
                            censor::ssid(munge_to_printable(dot11info->owe_transition.ssid())),
                            dot11info->owe_transition.bssid());
                } else {
                    ssidstr = censor::format("a new cloaked OWE transition SSID for BSSID {}",
                            dot11info->owe_transition.bssid());
                }
            } else if (ssid->has_meshid() && ssid->get_meshid().length() > 0) {
                basedev->set_devicename(ssid->get_meshid());
                ssidstr = censor::format("a new mesh ID '{}'", censor::ssid(ssid->get_meshid()));
            } else {
                ssidstr = "a new cloaked SSID";
            }
        } else {
            basedev->set_devicename(ssid->get_ssid());
            ssidstr = censor::format("new SSID '{}'", censor::ssid(ssid->get_ssid()));
        }

        if (!dot11dev->ssids_trimmed)
            _MSG_INFO("802.11 Wi-Fi device {} advertising {}", basedev->get_macaddr(), ssidstr);

        raise_ssid_text_alerts(basedev->get_macaddr(), ssid->get_ssid(), in_pack, dot11info);
    } else {
        ssid->set_if_earlier_first_time(in_pack->ts.tv_sec);
        ssid->set_if_lt_last_time(in_pack->ts.tv_sec);
    }

    // The cached SSID goes with the cached tag checksum.  Copies of a cut frame carry the same
    // information, so they skip the parse too; a complete frame never matches its salted
    // checksum.  The SSID's own checksum and the snapshots come from complete frames.
    if (beacon)
        dot11dev->set_last_adv_ssid(ssid);
    else
        dot11dev->set_last_resp_ssid(ssid);

    if (cut) {
        if (beacon)
            dot11dev->set_last_adv_ie_csum(ie_csum);
        else
            dot11dev->set_last_resp_ie_csum(ie_csum);
    } else {
        ssid->set_ietag_checksum(dot11info->ietag_csum);
    }

    if (keep_ie_tags_per_bssid && (!cut || new_ssid)) {
        packet_dot11_parse_ie_list(in_pack.get(), dot11info.get());
        ssid->get_ie_tag_list()->clear();
        for (const auto& ti : dot11info->ie_tags_listed)
            ssid->get_ie_tag_list()->push_back(std::get<0>(ti));

        // If we snapshot the ie tags, do so
        ssid->set_ietag_content_from_packet(dot11info->ie_tags);
    }

    // Alias the last ssid snapshot
    if (!cut || !dot11dev->has_last_beaconed_ssid_record()) {
        auto lbr = dot11dev->get_last_beaconed_ssid_record();
        lbr->set(ssid);
    }

    ssid->set_if_earlier_first_time(in_pack->ts.tv_sec);
    ssid->set_if_lt_last_time(in_pack->ts.tv_sec);

    // Update MFP
    if (dot11info->rsn.parsed()) {
        ssid->set_wpa_mfp_required(dot11info->rsn.rsn_capability_mfp_required());
        ssid->set_wpa_mfp_supported(dot11info->rsn.rsn_capability_mfp_supported());
    } else if (!cut) {
        ssid->set_wpa_mfp_required(false);
        ssid->set_wpa_mfp_supported(false);
    }

    // Ubiquiti AirMAX and MikroTik vendor IEs
    if (dot11info->airmax_ac.payload_parsed()) {
        const auto& airmax = dot11info->airmax_ac;

        ssid->set_airmax_variant("AC");
        ssid->set_airmax_version(airmax.version());

        if (airmax.msg_type() == dot11_ie_221_ubnt_airmax_ac::airmax_msg::beacon) {
            ssid->set_airmax_radio_mac(airmax.radio_mac());
            ssid->set_airmax_cap_flags(airmax.cap_flags());
            ssid->set_airmax_mixed_mode(airmax.mixed_mode());
        }

        if (airmax.ssid().length() != 0)
            ssid->set_airmax_ssid(munge_to_printable(airmax.ssid()));

        if (airmax.radioname().length() != 0) {
            const auto radioname = munge_to_printable(airmax.radioname());
            ssid->set_airmax_radioname(radioname);
            set_airmax_devicename(basedev, dot11dev, radioname);
        }
    } else if (dot11info->airmax_m.payload_parsed()) {
        ssid->set_airmax_variant("M");
        ssid->set_airmax_version(dot11info->airmax_m.version());
    }

    if (dot11info->mikrotik.parsed())
        ssid->set_mikrotik_device_name(munge_to_printable(dot11info->mikrotik.device_name()));

    if (dot11info->subtype == packet_sub_beacon) {
        if (!cut || dot11dev->get_beacon_fingerprint() == 0) {
            auto tag_hash = xx_hash_cpp{};

            for (const auto& i : beacon_ie_fingerprint_list) {
                const auto& te = dot11info->ietag_hash_map.find(i);

                if (te == dot11info->ietag_hash_map.end())
                    continue;

                // Combine the hashes of duplicate tags
                auto t = dot11info->ietag_hash_map.equal_range(i);

                for (auto ti = t.first; ti != t.second; ++ti)
                    boost_like::hash_combine(tag_hash, (uint32_t) ti->second);

            }

            // xxhash32 says hashes are canonically represented as little-endian
            dot11dev->set_beacon_fingerprint(htole32(tag_hash.hash()));
        }

        ssid->inc_beacons_sec();

        // Set the type
        ssid->set_ssid_beacon(true);

        // Update beacon info, if any
        if (dot11info->beacon_info.length() > 0)
            ssid->set_beacon_info(dot11info->beacon_info);

        // Set the mobility
        if (dot11info->dot11r_mobility.parsed()) {
            ssid->set_dot11r_mobility(true);
            ssid->set_dot11r_mobility_domain_id(dot11info->dot11r_mobility.mobility_domain());
        }

        // Set tx power and client mfp; a cut frame may have lost the vendor tags
        if (dot11_cut_frame::element_known(cut, dot11info->ccx_txpower != 0))
            ssid->set_ccx_txpower(dot11info->ccx_txpower);

        if (dot11_cut_frame::element_known(cut, dot11info->cisco_client_mfp))
            ssid->set_cisco_client_mfp(dot11info->cisco_client_mfp);

        // Set QBSS
        if (dot11info->qbss.parsed()) {
            ssid->set_dot11e_qbss(true);
            ssid->set_dot11e_qbss_stations(dot11info->qbss.station_count());

            // Percentage is value / max (1 byte, 255)
            double chperc = (double) ((double) dot11info->qbss.channel_utilization() /
                    (double) 255.0f) * 100.0f;
            ssid->set_dot11e_qbss_channel_load(chperc);
        }

        // Set the HT and VHT info.  If we have VHT, we assume we must have HT; I've never
        // seen VHT without HT.  We handle HT only later on.
        if (dot11info->dot11vht.parsed() && dot11info->dot11ht.parsed()) {
            // Grab the primary channel from the HT data
            ssid->set_channel(n_to_string<int>(dot11info->dot11ht.primary_channel()));

            if (dot11info->dot11vht.channel_width() == dot11_ie_192_vht_op::ch_80) {
                ssid->set_ht_mode("HT80");
                ssid->set_ht_center_1(5000 + (5 * dot11info->dot11vht.center1()));
                ssid->set_ht_center_2(5000 + (5 * dot11info->dot11vht.center2()));
            } else if (dot11info->dot11vht.channel_width() == dot11_ie_192_vht_op::ch_160) {
                ssid->set_ht_mode("HT160");
                ssid->set_ht_center_1(5000 + (5 * dot11info->dot11vht.center1()));
                ssid->set_ht_center_2(0);
            } else if (dot11info->dot11vht.channel_width() == dot11_ie_192_vht_op::ch_80_80) {
                ssid->set_ht_mode("HT80+80");
                ssid->set_ht_center_1(5000 + (5 * dot11info->dot11vht.center1()));
                ssid->set_ht_center_2(5000 + (5 * dot11info->dot11vht.center2()));
            } else if (dot11info->dot11vht.channel_width() == dot11_ie_192_vht_op::ch_20_40) {
                if (dot11info->dot11ht.ht_info_chan_offset_none()) {
                    ssid->set_ht_mode("HT20");
                } else if (dot11info->dot11ht.ht_info_chan_offset_above()) {
                    ssid->set_ht_mode("HT40+");
                } else if (dot11info->dot11ht.ht_info_chan_offset_below()) {
                    ssid->set_ht_mode("HT40-");
                }

                ssid->set_ht_center_1(0);
                ssid->set_ht_center_2(0);

            }
        } else if (dot11info->dot11ht.parsed()) {
            // Only HT info no VHT
            if (dot11info->dot11ht.ht_info_chan_offset_none()) {
                ssid->set_ht_mode("HT20");
            } else if (dot11info->dot11ht.ht_info_chan_offset_above()) {
                ssid->set_ht_mode("HT40+");
            } else if (dot11info->dot11ht.ht_info_chan_offset_below()) {
                ssid->set_ht_mode("HT40-");
            }

            ssid->set_ht_center_1(0);
            ssid->set_ht_center_2(0);
            ssid->set_channel(n_to_string<int>(dot11info->dot11ht.primary_channel()));
        }

        // Update OWE
        if (dot11info->owe_transition.parsed()) {
            ssid->set_owe_bssid(dot11info->owe_transition.bssid());
            ssid->set_owe_ssid_len(dot11info->owe_transition.ssid().length());
            ssid->set_owe_ssid(munge_to_printable(dot11info->owe_transition.ssid()));
        }

        // Pull specific tags we don't pre-parse

        // Update mesh capabilities
        auto meshcap = dot11info->ie_tags.tags_map().find(113);
        if (meshcap != dot11info->ie_tags.tags_map().end()) {
            try {
                auto mc = Globalreg::new_from_pool<dot11_ie_113_mesh_config>();
                mc->parse(meshcap->second->tag_data());

                ssid->set_mesh_forwarding(mc->mesh_forwarding());
                ssid->set_mesh_peerings(mc->num_peerings());
                ssid->set_mesh_gateway(mc->connected_to_gate());
            } catch (...) {
                ;
            }
        }

        auto tpc = dot11info->ie_tags.tags_map().find(35);
        if (tpc != dot11info->ie_tags.tags_map().end()) {
            try {
                auto tpc_ie = Globalreg::new_from_pool<dot11_ie_35_tpc>();
                tpc_ie->parse(tpc->second->tag_data());

                ssid->set_adv_tx_power(tpc_ie->txpower());
            } catch (...) {
                ;
            }

        }
    } else if (dot11info->subtype == packet_sub_probe_resp) {
        raise_l33t_alert(in_pack, dot11info);

        ssid->set_ssid_probe_response(true);
    }

    handle_ssid_crypt(basedev, ssid, in_pack, dot11info);

    if (adv_channel.length() > 0 && adv_channel != "0") {
        if (dot11info->subtype == packet_sub_beacon) {
            if (prev_channel.length() > 0 && prev_channel != adv_channel) {
                auto al =
                    censor::format("IEEE80211 Access Point BSSID {} SSID \"{}\" changed advertised channel "
                            "from {} to {}, which may indicate spoofing or impersonation.  This may also be a "
                            "normal event where the AP seeks a less congested channel.",
                            basedev->get_macaddr(), censor::ssid(ssid->get_ssid()), prev_channel,
                            adv_channel);

                alertracker->raise_alert(alert_chan_ref, in_pack,
                        dot11info->bssid_mac, dot11info->source_mac,
                        dot11info->dest_mac, dot11info->other_mac,
                        dot11info->channel, al);
            }

            ssid->set_channel(adv_channel);
        } else if (dot11info->subtype == packet_sub_probe_resp) {
            // Compare with the channel the same SSID advertises in beacons
            std::shared_ptr<dot11_advertised_ssid> adv_ssid;
            auto adv_ssid_map = dot11dev->get_advertised_ssid_map();
            if (adv_ssid_map != nullptr) {
                auto adv_itr = adv_ssid_map->find(dot11info->ssid_csum);
                if (adv_itr != adv_ssid_map->end())
                    adv_ssid = std::static_pointer_cast<dot11_advertised_ssid>(adv_itr->second);
            }

            if (adv_ssid != nullptr && adv_ssid->get_channel().length() > 0 &&
                    adv_ssid->get_channel() != adv_channel) {
                auto al =
                    censor::format("IEEE80211 Access Point BSSID {} SSID \"{}\" sent a probe response with "
                            "channel {} while advertising channel {}.  This may indicate spoofing or "
                            "impersonation, or may indicate a misconfigured or misbehaving access "
                            "point or repeater.",
                            basedev->get_macaddr(), censor::ssid(ssid->get_ssid()), adv_channel,
                            adv_ssid->get_channel());
                alertracker->raise_alert(alert_probechan_ref, in_pack,
                        dot11info->bssid_mac, dot11info->source_mac,
                        dot11info->dest_mac, dot11info->other_mac,
                        dot11info->channel, al);
            }
        }
    }

    // Only process dot11d from beacons, and from cut ones only when they carry the country element
    if (dot11info->subtype == packet_sub_beacon &&
            dot11_cut_frame::element_known(cut, dot11info->ie_tags.tags_map().count(7) != 0)) {
        bool dot11dmismatch = false;

        // get_only_ doesn't create the field for APs without 802.11d
        const auto prev_country = ssid->get_only_dot11d_country();

        if (prev_country.length() > 0 && prev_country != dot11info->dot11d_country) {
            dot11dmismatch = true;
        }

        if (process_11d_country_list && ssid->has_dot11d_vec()) {
            auto dot11dvec(ssid->get_dot11d_vec());

            if (dot11dvec->size() != dot11info->dot11d_vec.size()) {
                dot11dmismatch = true;
            } else {
                for (unsigned int vc = 0;
                        vc < dot11dvec->size() && vc < dot11info->dot11d_vec.size(); vc++) {
                    auto ri = static_cast<dot11_11d_tracked_range_info *>((*(dot11dvec->begin() + vc)).get());

                    if (ri->get_startchan() != dot11info->dot11d_vec[vc].startchan ||
                            ri->get_numchan() != dot11info->dot11d_vec[vc].numchan ||
                            ri->get_txpower() != dot11info->dot11d_vec[vc].txpower) {
                        dot11dmismatch = true;
                        break;
                    }
                }
            }
        }

        if (dot11dmismatch) {
            if (alertracker->potential_alert(alert_dot11d_ref)) {

                auto al = censor::format("IEEE80211 Access Point BSSID {} SSID \"{}\" advertised "
                    "conflicting 802.11d information which may indicate AP spoofing/impersonation",
                    basedev->get_macaddr(), censor::ssid(ssid->get_ssid()));

                alertracker->raise_alert(alert_dot11d_ref, in_pack,
                        dot11info->bssid_mac, dot11info->source_mac,
                        dot11info->dest_mac, dot11info->other_mac,
                        dot11info->channel, al);

            }
        }

        if (dot11info->dot11d_country.length() > 0 || ssid->has_dot11d_country())
            ssid->set_dot11d_country(dot11info->dot11d_country);

        if (process_11d_country_list) {
            if (dot11info->dot11d_vec.size() > 0 && ssid->has_dot11d_vec())
                ssid->set_dot11d_vec(dot11info->dot11d_vec);
            else if (dot11info->dot11d_vec.size() == 0 && ssid->has_dot11d_vec())
                ssid->clear_dot11d_vec();
        }
    }

    if ((ssid->has_wps_state() || dot11info->wps != DOT11_WPS_NO_WPS) &&
            dot11_cut_frame::element_known(cut, dot11info->wps != DOT11_WPS_NO_WPS)) {
        ssid->set_wps_version(dot11info->wps_version);
        ssid->set_wps_state(dot11info->wps);
        ssid->set_wps_config_methods(dot11info->wps_config_methods);
        if (dot11info->wps_device_name != "")
            ssid->set_wps_device_name(dot11info->wps_device_name);
        if (dot11info->wps_manuf != "")
            ssid->set_wps_manuf(dot11info->wps_manuf);
        if (dot11info->wps_model_name != "") {
            ssid->set_wps_model_name(dot11info->wps_model_name);
        }
        if (dot11info->wps_model_number != "")
            ssid->set_wps_model_number(dot11info->wps_model_number);
        if (dot11info->wps_serial_number != "")
            ssid->set_wps_serial_number(dot11info->wps_serial_number);

        if (dot11info->wps_uuid_e != "")
            ssid->set_wps_uuid_e(dot11info->wps_uuid_e);

        // Broadcom SDK wps_monitor assessment; it only goes up.  The Broadcom element alone
        // is only 'possible', since Broadcom's driver adds it under hostapd as well; the
        // SDK's default identity or UUID makes it 'likely', and the zero length fragment
        // differential (handle_wsc_fragments) 'confirmed'
        uint8_t bcm_level = 0;

        if (dot11info->wps_broadcom_uuid || broadcom_wps_defaults(dot11info.get()))
            bcm_level = 2;
        else if (dot11info->broadcom_ie)
            bcm_level = 1;

        if (bcm_level > ssid->get_only_wps_broadcom())
            ssid->set_wps_broadcom(bcm_level);

        if (bcm_level >= 2 && ssid->wps_broadcom_alerted < bcm_level &&
                alertracker->potential_alert(alert_bcmwps_ref)) {
            ssid->wps_broadcom_alerted = bcm_level;
            raise_bcmwps_alert(basedev->get_macaddr(), ssid->get_ssid(), in_pack, dot11info);
        }
    }

    if (dot11info->beacon_interval && ssid->get_beaconrate() !=
            Ieee80211Interval2NSecs(dot11info->beacon_interval)) {

        if (ssid->get_beaconrate() != 0 &&
                alertracker->potential_alert(alert_beaconrate_ref)) {
            auto al = censor::format("IEEE80211 Access Point BSSID {} SSID \"{}\" changed "
                "beacon rate from {} to {} which may indicate AP spoofing/impersonation",
                basedev->get_macaddr(), censor::ssid(ssid->get_ssid()),
                n_to_string<int>(ssid->get_beaconrate()),
                n_to_string<int>(Ieee80211Interval2NSecs(dot11info->beacon_interval)));

            alertracker->raise_alert(alert_beaconrate_ref, in_pack,
                    dot11info->bssid_mac, dot11info->source_mac,
                    dot11info->dest_mac, dot11info->other_mac,
                    dot11info->channel, al);
        }

        ssid->set_beaconrate(Ieee80211Interval2NSecs(dot11info->beacon_interval));
    }

    // The rate elements may be past a cut
    if (!cut || new_ssid)
        ssid->set_maxrate(dot11info->maxrate);

    // Add the location data, if any
    if (in_pack->gps_info.gps_info_ok && in_pack->gps_info.fix > 1) {
        auto loc = ssid->get_location();

        if (loc->get_last_location_time() != Globalreg::globalreg->last_tv_sec) {
            loc->set_last_location_time(Globalreg::globalreg->last_tv_sec);
            loc->add_loc_with_avg(in_pack->gps_info.lat, in_pack->gps_info.lon,
                    in_pack->gps_info.alt, in_pack->gps_info.fix, in_pack->gps_info.speed,
                    in_pack->gps_info.heading_if_valid());
        } else {
            loc->add_loc(in_pack->gps_info.lat, in_pack->gps_info.lon,
                    in_pack->gps_info.alt, in_pack->gps_info.fix, in_pack->gps_info.speed,
                    in_pack->gps_info.heading_if_valid());
        }

    }

    // Finalize processing and add it to the maps
    if (dot11info->subtype == packet_sub_probe_resp) {
        time_t probe_ts = 0;

        if (keep_ssid) {
            dot11dev->get_responded_ssid_map()->insert(dot11info->ssid_csum, ssid);

            probe_ts = ssidtracker->handle_response_ssid(ssid->get_ssid(), ssid->get_ssid_len(),
                    dot11info->ssid_csum, ssid->get_crypt_set(), basedev);
        }

        if (karma_detect)
            handle_karma(basedev, dot11dev, in_pack, dot11info, false, probe_ts);
    } else {
        if (keep_ssid) {
            dot11dev->get_advertised_ssid_map()->insert(dot11info->ssid_csum, ssid);

            ssidtracker->handle_broadcast_ssid(ssid->get_ssid(), ssid->get_ssid_len(),
                    dot11info->ssid_csum, ssid->get_crypt_set(), basedev);
        }

        if (karma_detect)
            handle_karma(basedev, dot11dev, in_pack, dot11info, new_adv_ssid, 0);
    }

    if (!keep_ssid) {
        dot11dev->ssid_dropped(dot11info->ssid_csum);
        return;
    }

    if (new_adv_ssid) {
        auto evt = eventbus->get_eventbus_event(dot11_new_advertised_ssid);
        evt->get_event_content()->insert(dot11_new_ssid_device, basedev);
        evt->get_event_content()->insert(dot11_new_advertised_ssid, ssid);
        eventbus->publish(evt);
    } else if (new_resp_ssid) {
        auto evt = eventbus->get_eventbus_event(dot11_new_response_ssid);
        evt->get_event_content()->insert(dot11_new_ssid_device, basedev);
        evt->get_event_content()->insert(dot11_new_response_ssid, ssid);
        eventbus->publish(evt);
    }
}

bool kis_80211_phy::trim_device_ssids(const std::shared_ptr<dot11_tracked_device>& dot11dev,
        const std::shared_ptr<tracker_element_hashkey_map>& ssid_map, time_t ts, bool probed,
        time_t min_idle) {
    if (max_device_ssids == 0 || ssid_map == nullptr)
        return true;

    while (ssid_map->size() >= max_device_ssids) {
        auto oldest = ssid_map->end();
        time_t oldest_time = 0;

        for (auto i = ssid_map->begin(); i != ssid_map->end(); ++i) {
            if (i->second == nullptr) {
                oldest = i;
                break;
            }

            const time_t t = probed ?
                static_cast<dot11_probed_ssid *>(i->second.get())->get_last_time() :
                static_cast<dot11_advertised_ssid *>(i->second.get())->get_last_time();

            if (oldest == ssid_map->end() || t < oldest_time) {
                oldest = i;
                oldest_time = t;
            }
        }

        if (!probed)
            dot11dev->ssids_trimmed = true;

        if (oldest == ssid_map->end())
            return false;

        if (oldest->second != nullptr && ts - oldest_time < min_idle)
            return false;

        if (!probed && oldest->second != nullptr)
            dot11dev->forget_cached_ssid(static_cast<dot11_advertised_ssid *>(oldest->second.get()));

        // ASSOCSSIDMISMATCH skips an evicted SSID the device may still name
        if (!probed)
            dot11dev->ssid_dropped(static_cast<uint32_t>(oldest->first));

        ssid_map->erase(oldest);
    }

    return true;
}

time_t kis_80211_phy::karma_answered_at(const std::shared_ptr<dot11_tracked_device>& dot11dev,
        uint32_t ssid_hash, time_t ts) const {
    if (!dot11dev->has_responded_ssid_map())
        return 0;

    auto resp_map = dot11dev->get_responded_ssid_map();
    auto r = resp_map->find(ssid_hash);

    if (r == resp_map->end() || r->second == nullptr)
        return 0;

    const time_t last = static_cast<dot11_advertised_ssid *>(r->second.get())->get_last_time();

    if (last <= 0 || !dot11_karma::within(ts, last, karma_params.window))
        return 0;

    return last;
}

bool kis_80211_phy::karma_ignored_bssid(const mac_addr& mac) const {
    return dot11_bssid_list::listed(karma_ignore_bssids, mac);
}

std::vector<mac_addr> kis_80211_phy::fetch_ignore_bssids(const std::string& option) {
    auto r = dot11_bssid_list::parse(Globalreg::globalreg->kismet_config->fetch_opt_vec(option),
            max_ignore_bssids);

    for (const auto& i : r.invalid)
        _MSG_ERROR("Skipping invalid MAC address '{}' in {}", i, option);

    if (r.truncated)
        _MSG_ERROR("Too many {} entries, only the first {} are used", option, max_ignore_bssids);

    return std::move(r.macs);
}

std::optional<kis_80211_phy::directed_beacon_alert> kis_80211_phy::directed_beacon_check(
        const std::shared_ptr<kis_tracked_device_base>& basedev,
        const std::shared_ptr<dot11_tracked_device>& dot11dev,
        const std::shared_ptr<kis_packet>& in_pack,
        const std::shared_ptr<dot11_packinfo>& dot11info) {
    // Nearly every beacon is broadcast
    if (!dot11_directed_beacon::directed(dot11info->dest_mac))
        return std::nullopt;

    if (dot11_bssid_list::listed(directed_beacon_ignore_bssids, basedev->get_macaddr()))
        return std::nullopt;

    const auto v = dot11_directed_beacon::seen(dot11dev->directed_beacons_,
            dot11dev->directed_beacon_alerted_, dot11info->dest_mac,
            in_pack->crc_ok, in_pack->checksum_valid, dot11info->retry != 0, directed_beacon_min);

    if (v != dot11_directed_beacon::verdict::raise ||
            !alertracker->potential_alert(alert_directed_beacon_ref))
        return std::nullopt;

    dot11dev->directed_beacon_alerted_ = true;

    // A beacon with cached tags wasn't parsed again and has no channel; the device's is known
    return directed_beacon_alert{dot11info->bssid_mac, dot11info->source_mac,
        dot11info->dest_mac, dot11info->other_mac,
        dot11info->channel.empty() || dot11info->channel == "0" ?
            basedev->get_channel() : dot11info->channel,
        dot11dev->directed_beacons_};
}

void kis_80211_phy::raise_directed_beacon_alert(const std::shared_ptr<kis_tracked_device_base>& basedev,
        const std::shared_ptr<dot11_tracked_device>& dot11dev,
        const std::shared_ptr<kis_packet>& in_pack,
        const directed_beacon_alert& alert) {
    auto al = censor::format("IEEE80211 BSSID {} sent {} beacons addressed to a single station "
            "(most recently {}) instead of broadcast; lure tools such as the Wi-Fi Pineapple "
            "send these in 'beacon response' mode, and targeted channel switch attacks use them",
            alert.bssid, alert.count, alert.dest);

    if (alertracker->raise_alert(alert_directed_beacon_ref, in_pack,
                alert.bssid, alert.source, alert.dest, alert.other, alert.channel, al) == 1)
        return;

    // Rate limited since potential_alert; a later directed beacon tries again
    kis_device_lock lk(basedev, false);
    dot11dev->directed_beacon_alerted_ = false;
}

bool kis_80211_phy::karma_pool_eligible(const dot11_advertised_ssid& adv, time_t ts) const {
    return !adv.get_ssid_cloaked() && adv.get_ssid_beacon() &&
        dot11_karma::within(ts, dot11_karma::sane_time(adv.get_last_time()), karma_params.window) &&
        !dot11_karma::ignored_ssid(adv.get_ssid_view(), adv.get_ssid_len(), false);
}

template<typename F>
void kis_80211_phy::karma_walk_pool_ssids(const std::shared_ptr<dot11_tracked_device>& dot11dev,
        time_t ts, F&& fn) const {
    // A hosted BSS has its SSIDs from the transmitter's frames, which never join a pool
    if (!dot11dev->has_advertised_ssid_map() || dot11dev->has_mbssid_transmitter())
        return;

    for (const auto& a : *dot11dev->get_advertised_ssid_map()) {
        if (a.second == nullptr)
            continue;

        const auto& adv = *static_cast<dot11_advertised_ssid *>(a.second.get());

        if (karma_pool_eligible(adv, ts) && !fn(static_cast<uint32_t>(a.first), adv))
            return;
    }
}

std::shared_ptr<dot11_tracked_karma> kis_80211_phy::karma_new_state(
        const std::shared_ptr<dot11_tracked_device>& dot11dev, time_t ts,
        std::optional<uint32_t> skip_hash) {
    auto karma = dot11dev->get_karma();
    auto& st = karma->state;

    ts = st.frame_time(ts);

    // The SSIDs it broadcast-beaconed before the state existed join its pool, a broadcast
    // beacon's own with its history too.  A new SSID from a unicast beacon creates the state,
    // so earlier ones were broadcast; its own record was set by the unicast beacon.
    std::vector<dot11_karma::seed_ssid> seeds;

    if (dot11dev->has_advertised_ssid_map())
        seeds.reserve(dot11dev->get_advertised_ssid_map()->size());

    karma_walk_pool_ssids(dot11dev, ts, [&](uint32_t hash, const dot11_advertised_ssid& adv) {
            if (skip_hash && hash == *skip_hash)
                return true;
            seeds.push_back(dot11_karma::seed_ssid{hash, adv.get_first_time(), adv.get_last_time(),
                    karma_answered_at(dot11dev, hash, ts)});
            return true;
        });

    st.seed(std::move(seeds), ts, karma_params);

    return karma;
}

void kis_80211_phy::karma_broadcast_beacon(const std::shared_ptr<kis_tracked_device_base>& basedev,
        const std::shared_ptr<dot11_tracked_device>& dot11dev,
        const std::shared_ptr<kis_packet>& in_pack,
        const std::shared_ptr<dot11_packinfo>& dot11info,
        uint32_t ssid_hash, bool parsed, const dot11_advertised_ssid *cached) {
    auto karma = dot11dev->get_tracker_karma();

    // Normal APs beacon one SSID, a renamed one two, and stay a null check
    if (karma == nullptr && (!parsed || !dot11dev->has_advertised_ssid_map() ||
                dot11dev->get_advertised_ssid_map()->size() <= dot11_karma::min_pool_beaconer))
        return;

    const time_t ts = dot11_karma::sane_time(in_pack->ts.tv_sec);

    // A beacon with cached tags (which has a state, never made for an ignored BSSID) adds back an SSID a full pool dropped, when
    // the BSSID broadcast-beacons it within the window; one in the pool is refreshed either way
    const bool add = parsed ?
        !dot11_karma::ignored_ssid(dot11info->ssid, dot11info->ssid_len, dot11info->ssid_blank) &&
        // A hosted BSS of a multiple BSSID set, from the transmitter's frame
        (dot11info->transmit_mac == Globalreg::globalreg->empty_mac ||
         dot11info->transmit_mac == dot11info->bssid_mac) &&
        !karma_ignored_bssid(basedev->get_macaddr()) :
        cached != nullptr && !dot11dev->has_mbssid_transmitter() && karma_pool_eligible(*cached, ts);

    if (karma == nullptr) {
        if (!add || !karma_pool_evident(dot11dev, ts, ssid_hash))
            return;
        karma = karma_new_state(dot11dev, ts);
    }

    auto& st = karma->state;
    const auto r = st.broadcast_beacon(ssid_hash, ts, karma_params, add);

    auto pool = r.pool;

    // Nothing new: the counts are recomputed now and then, as SSIDs leave the window
    if (!r.grew && !r.changed) {
        if (!st.refresh_due())
            return;

        st.pool_expire(karma_params);
        pool = st.pool_count(karma_params);
    }

    // Probes for the SSIDs it answered may have come after the answers
    if (r.grew && pool.ssids >= karma_params.min_pool && !st.alerted && st.any_unmatched())
        ssidtracker->karma_match_probes(st, karma_params.probe_window);

    karma_evaluate(basedev, dot11dev, karma, in_pack, dot11info, ts, pool,
            r.grew && pool.ssids >= dot11_karma::min_pool_beaconer);
}

bool kis_80211_phy::karma_pool_evident(const std::shared_ptr<dot11_tracked_device>& dot11dev,
        time_t ts, uint32_t ssid_hash) const {
    unsigned int twice = 0;
    unsigned int distinct = 1;
    bool evident = false;

    karma_walk_pool_ssids(dot11dev, ts, [&](uint32_t hash, const dot11_advertised_ssid& adv) {
            if (hash == ssid_hash)
                return true;

            if (adv.get_last_time() > adv.get_first_time() || karma_answered_at(dot11dev, hash, ts) != 0)
                twice++;

            evident = twice >= dot11_karma::pool_evident_twice || ++distinct >= 2 * karma_params.min_pool;
            return !evident;
        });

    return evident;
}

void kis_80211_phy::handle_karma(const std::shared_ptr<kis_tracked_device_base>& basedev,
        const std::shared_ptr<dot11_tracked_device>& dot11dev,
        const std::shared_ptr<kis_packet>& in_pack,
        const std::shared_ptr<dot11_packinfo>& dot11info,
        bool new_adv_ssid, time_t probe_ts) {
    const bool beacon = dot11info->subtype == packet_sub_beacon;
    const uint32_t hash = dot11info->ssid_csum;

    if (beacon && dot11info->dest_mac.bitwise_and(Globalreg::globalreg->multicast_mac)) {
        karma_broadcast_beacon(basedev, dot11dev, in_pack, dot11info, hash, true);
        return;
    }

    if (dot11_karma::ignored_ssid(dot11info->ssid, dot11info->ssid_len, dot11info->ssid_blank))
        return;

    karma_answer(basedev, dot11dev, in_pack, dot11info, hash, new_adv_ssid, probe_ts);
}

void kis_80211_phy::karma_answer(const std::shared_ptr<kis_tracked_device_base>& basedev,
        const std::shared_ptr<dot11_tracked_device>& dot11dev,
        const std::shared_ptr<kis_packet>& in_pack,
        const std::shared_ptr<dot11_packinfo>& dot11info,
        uint32_t hash, bool new_adv_ssid, time_t probe_ts) {
    using dot11_karma::flag;

    if (karma_ignored_bssid(basedev->get_macaddr()))
        return;

    const bool beacon = dot11info->subtype == packet_sub_beacon;
    auto karma = dot11dev->get_tracker_karma();
    time_t ts = dot11_karma::sane_time(in_pack->ts.tv_sec);

    if (karma != nullptr)
        ts = karma->state.frame_time(ts);

    const auto listed = karma != nullptr ? karma->state.find(hash) : nullptr;
    flag f = beacon ? flag::directed_beacon : flag::none;
    bool grew = false;

    // Counted once, when first needed
    std::optional<dot11_karma::pool_size> pool;
    auto pool_now = [&]() {
        if (!pool)
            pool = karma != nullptr ? karma->state.pool_count(karma_params) : dot11_karma::pool_size{};
        return *pool;
    };

    // Unicast beacons (beacon response mode) don't count as advertising: a new SSID from one,
    // or an SSID already counted, counts.  A probe response counts unless the BSSID
    // broadcast-beacons the SSID; while it beacons a pool, it counts as an answered pool SSID,
    // refreshed once it leaves the window.  An answer for an SSID beaconed once is its second
    // sighting, and it joins the pool.
    if (beacon) {
        if (!new_adv_ssid && listed == nullptr)
            return;
    } else if (listed != nullptr) {
        if (dot11_karma::has(listed->flags, flag::beaconed)) {
            grew = karma->state.pool_answered(hash, karma_params.window) ==
                dot11_karma::pool_result::grew;

            if (!grew && (dot11_karma::in_window(karma->state.newest, listed->last, karma_params.window) ||
                        pool_now().ssids < dot11_karma::min_pool_beaconer))
                return;
        }
    } else {
        auto adv_map = dot11dev->get_tracker_advertised_ssid_map();

        if (adv_map != nullptr && adv_map->find(hash) != adv_map->end()) {
            if (karma != nullptr)
                grew = karma->state.pool_answered(hash, karma_params.window) ==
                    dot11_karma::pool_result::grew;
            if (pool_now().ssids < dot11_karma::min_pool_beaconer)
                return;
            f = flag::beaconed;
        }
    }

    // A new state is seeded with the SSIDs beaconed before it
    if (karma == nullptr) {
        karma = karma_new_state(dot11dev, ts, beacon ? std::optional<uint32_t>{hash} : std::nullopt);
        pool.reset();
    }

    auto& st = karma->state;
    auto e = st.seen_at(hash, ts, f, karma_params);

    if (dot11_karma::probe_matches(e->first, e->last, probe_ts, karma_params.probe_window))
        e->flags = e->flags | flag::matched;

    const bool evidence = grew || !dot11_karma::has(e->flags, flag::beaconed);

    // Probes may arrive after the responses to them, or from another source
    if (st.any_unmatched())
        ssidtracker->karma_match_probes(st, karma_params.probe_window);

    karma_evaluate(basedev, dot11dev, karma, in_pack, dot11info, ts, pool_now(), evidence);
}

void kis_80211_phy::karma_mark_evidence(const std::shared_ptr<dot11_tracked_karma>& karma, time_t ts) {
    if (karma->get_first_time() == 0 || ts < karma->get_first_time())
        karma->set_first_time(ts);
    if (ts > karma->get_last_time())
        karma->set_last_time(ts);
}

void kis_80211_phy::karma_evaluate(const std::shared_ptr<kis_tracked_device_base>& basedev,
        const std::shared_ptr<dot11_tracked_device>& dot11dev,
        const std::shared_ptr<dot11_tracked_karma>& karma,
        const std::shared_ptr<kis_packet>& in_pack,
        const std::shared_ptr<dot11_packinfo>& dot11info,
        time_t ts, dot11_karma::pool_size pool, bool evidence) {
    auto& st = karma->state;

    auto set_counts = [this, &karma, &st](const dot11_karma::counts& c) {
        karma->set_unbeaconed_ssids(c.unbeaconed);
        karma->set_probe_matched_ssids(c.matched);
        karma->set_directed_beacons(c.directed);
        karma->set_pool_ssids(c.pool);
        karma->set_answered_pool_ssids(c.answered_pool);
        karma->set_pool_current(c.pool >= karma_params.min_pool || c.flood > 0);
        karma->set_pool_estimated(c.estimated);
        karma->set_flood_ssids(c.flood);
        karma->set_counts_until(static_cast<uint64_t>(st.newest) + karma_params.window);
    };

    auto c = st.count(karma_params, pool);
    set_counts(c);
    st.last_eval = st.newest;

    if (evidence)
        karma_mark_evidence(karma, ts);

    if (st.alerted)
        return;

    // Already suspect, but the alert was rate limited: raise it once the limit allows
    if (karma->get_suspect()) {
        raise_karma_alert(basedev, karma, in_pack, dot11info, c);
        return;
    }

    if (!dot11_karma::should_fire(c, 0, karma_params))
        return;

    // A hidden network answers probes for the name its beacons leave out; should_fire caps
    // the allowance.  Hidden SSIDs never join a pool.
    unsigned int hidden = 0;

    if (c.pool < karma_params.min_pool && dot11dev->has_advertised_ssid_map()) {
        for (const auto& a : *dot11dev->get_advertised_ssid_map()) {
            if (a.second != nullptr &&
                    static_cast<dot11_advertised_ssid *>(a.second.get())->get_ssid_cloaked() &&
                    ++hidden >= dot11_karma::max_hidden_allowance)
                break;
        }
    }

    if (!dot11_karma::should_fire(c, hidden, karma_params))
        return;

    // Some vendors answer from a sibling BSSID of the one beaconing the network
    std::vector<device_key> related;

    for (const auto& rel : {"dot11_mbssid", "dot11_bssts_similar"}) {
        auto ri = basedev->get_related_devices_map()->find(rel);

        if (ri == basedev->get_related_devices_map()->end() || ri->second == nullptr)
            continue;

        for (const auto& k : *static_cast<tracker_element_device_key_map *>(ri->second.get()))
            related.push_back(k.first);
    }

    if (!related.empty()) {
        ssidtracker->karma_exclude_related(st, related);

        c = st.count(karma_params);
        set_counts(c);

        if (!dot11_karma::should_fire(c, hidden, karma_params))
            return;
    }

    karma->set_suspect(true);
    karma->set_reason(static_cast<uint8_t>(dot11_karma::fire_reason(c, hidden, karma_params)));

    raise_karma_alert(basedev, karma, in_pack, dot11info, c);
}

void kis_80211_phy::raise_karma_alert(const std::shared_ptr<kis_tracked_device_base>& basedev,
        const std::shared_ptr<dot11_tracked_karma>& karma,
        const std::shared_ptr<kis_packet>& in_pack,
        const std::shared_ptr<dot11_packinfo>& dot11info,
        const dot11_karma::counts& c) {
    if (!alertracker->potential_alert(alert_karma_ref))
        return;

    auto al = censor::format("IEEE80211 frames from BSSID {} {}", basedev->get_macaddr(),
            dot11_karma::alert_text(c, dot11_karma::alert_pool(c, karma->get_reason(), karma_params)));

    // A beacon with cached tags wasn't parsed again and has no channel; the device's is known
    const std::string channel = dot11info->channel.empty() || dot11info->channel == "0" ?
        basedev->get_channel() : dot11info->channel;

    // Only a raised alert counts; a rate limited one is tried again on a later frame
    if (alertracker->raise_alert(alert_karma_ref, in_pack,
                dot11info->bssid_mac, dot11info->source_mac,
                dot11info->dest_mac, dot11info->other_mac,
                channel, al) == 1)
        karma->state.alerted = true;
}

void kis_80211_phy::handle_seq_stream(const std::shared_ptr<kis_packet>& in_pack,
        const std::shared_ptr<dot11_packinfo>& dot11info) {
    // An AP's own beacons as its radio sent them: not ad-hoc peers sharing a BSSID, retries,
    // or frames with a bad FCS
    if (seqstream == nullptr || dot11info->subtype != packet_sub_beacon ||
            dot11info->bssid_dev == nullptr || dot11info->source_mac != dot11info->bssid_mac ||
            dot11info->distrib == distrib_adhoc || dot11info->ibss || dot11info->retry ||
            dot11info->frag_number != 0 || (in_pack->crc_ok && !in_pack->checksum_valid))
        return;

    if (karma_ignored_bssid(dot11info->bssid_mac))
        return;

    const auto us = dot11_seqstream::capture_us(in_pack->ts.tv_sec, in_pack->ts.tv_usec);
    const uint32_t freq = in_pack->signal_info.data_ok ?
        dot11_seqstream::freq_key(in_pack->signal_info.freq_khz) : 0;
    std::optional<dot11_seqstream::report> r;

    {
        kis_lock_guard<kis_mutex> lk(seqstream_mutex, "dot11 seqstream");
        r = seqstream->observe(dot11info->bssid_mac.longmac,
                static_cast<uint16_t>(dot11info->sequence_number), us, freq);
    }

    if (r)
        seq_stream_report(in_pack, dot11info, *r, us);
}

void kis_80211_phy::seq_stream_report(const std::shared_ptr<kis_packet>& in_pack,
        const std::shared_ptr<dot11_packinfo>& dot11info, const dot11_seqstream::report& r, int64_t us) {
    const time_t ts = dot11_karma::sane_time(in_pack->ts.tv_sec);
    std::vector<mac_addr> marked;
    // BSSIDs whose devices now carry the report's id
    std::vector<uint64_t> took;

    marked.reserve(r.macs.size());
    took.reserve(r.macs.size());

    for (const auto m : r.macs) {
        mac_addr mac;
        mac.longmac = m;

        auto dev = devicetracker->fetch_device(device_key(fetch_phyname_hash(), mac));
        if (dev == nullptr)
            continue;

        {
            kis_device_lock lk(dev, false);

            auto d11 = dev->get_sub_as<dot11_tracked_device>(dot11_device_entry_id);
            if (d11 == nullptr)
                continue;

            auto karma = d11->get_karma();
            karma->set_suspect(true);
            karma->set_reason(karma->get_reason() | static_cast<uint8_t>(dot11_karma::reason::seq_stream));
            // The largest id to flag the BSSID names it, in whatever order the reports are
            // applied, with that stream's count: new streams get larger ids, and a pool found
            // again takes back the id its BSSIDs already carry
            if (r.stream_id > karma->get_seq_stream_id()) {
                karma->set_seq_stream_id(r.stream_id);
                karma->set_seq_stream_bssids(r.bssids);
            } else if (r.stream_id == karma->get_seq_stream_id()) {
                karma->set_seq_stream_bssids(std::max(karma->get_seq_stream_bssids(), r.bssids));
            }

            if (karma->get_seq_stream_id() == r.stream_id)
                took.push_back(m);

            karma_mark_evidence(karma, ts);

            // The stream's alert covers the BSSID; karma_evaluate raises no second one
            karma->state.alerted = true;
        }

        devicetracker->update_view_device(dev);
        marked.push_back(mac);
    }

    if (!took.empty()) {
        kis_lock_guard<kis_mutex> lk(seqstream_mutex, "dot11 seqstream carried");
        seqstream->carried(r.stream_id, took, us);
    }

    // DOT11KARMA not configured: nothing to raise or retry
    if (!r.alert || alert_karma_ref < 0)
        return;

    // Rate limited: a later frame of the stream tries again, without building the text
    if (!alertracker->potential_alert(alert_karma_ref)) {
        kis_lock_guard<kis_mutex> lk(seqstream_mutex, "dot11 seqstream alert retry");
        seqstream->alert_failed(r.stream_id);
        return;
    }

    // Named after the frame's BSSID when it counts, else the first which does
    const mac_addr main_bssid = marked.empty() ||
        std::find(marked.begin(), marked.end(), dot11info->bssid_mac) != marked.end() ?
        dot11info->bssid_mac : marked.front();

    // A few of the others by name
    constexpr unsigned int max_listed = 3;
    censor::marked_string listed;
    unsigned int nlisted = 0;
    unsigned int others = 0;

    for (const auto& m : marked) {
        if (m == main_bssid)
            continue;

        others++;

        if (nlisted < max_listed) {
            listed = nlisted == 0 ? censor::format("{}", m) : censor::format("{}, {}", listed, m);
            nlisted++;
        }
    }

    if (others > nlisted)
        listed = censor::format("{} and {} more", listed, others - nlisted);

    auto al = censor::format("IEEE80211 BSSID {} and {} other BSSIDs{}{}{} beacon with one shared sequence "
            "number counter, so one radio is posing as at least {} access points; a karma tool beaconing a pool of "
            "impersonated networks from many BSSIDs, such as a Wi-Fi Pineapple, does this, and so can an "
            "access point hosting many networks on one radio", main_bssid, others,
            nlisted > 0 ? " (" : "", listed, nlisted > 0 ? ")" : "", r.bssids);

    std::string channel = dot11info->channel;

    // A beacon with cached tags wasn't parsed again and has no channel; the device's is known
    if (channel.empty() || channel == "0") {
        kis_device_lock lk(dot11info->bssid_dev, false);
        channel = dot11info->bssid_dev->get_channel();
    }

    // 1 raised, -1 no such alert: done either way
    if (alertracker->raise_alert(alert_karma_ref, in_pack,
                dot11info->bssid_mac, dot11info->source_mac,
                dot11info->dest_mac, dot11info->other_mac,
                channel, al) != 0)
        return;

    // Suppressed for this frame's source, or rate limited since the check: a later frame tries
    // again
    kis_lock_guard<kis_mutex> lk(seqstream_mutex, "dot11 seqstream alert retry");
    seqstream->alert_failed(r.stream_id);
}

void kis_80211_phy::handle_probed_ssid(const std::shared_ptr<kis_tracked_device_base>& basedev,
        const std::shared_ptr<dot11_tracked_device>& dot11dev,
        const std::shared_ptr<kis_packet>& in_pack,
        const std::shared_ptr<dot11_packinfo>& dot11info) {

    // Called with no device locks held; basedev is locked while its records are updated,
    // and released before scanning other devices

    if (dot11info == nullptr)
        throw std::runtime_error("handle_probed_ssid with null dot11dev");

    if (basedev == nullptr)
        throw std::runtime_error("handle_probed_ssid with null basedev");

    if (dot11dev == nullptr)
        throw std::runtime_error("handle_probed_ssid with null dot11dev");

    std::shared_ptr<dot11_probed_ssid> probessid;

    // Parse IE tags on probe req, assoc, reassoc; the classifier already did for (re)assoc
    if (packet_dot11_ie_dissect_once(in_pack.get(), dot11info.get()) < 0) {
        return;
    }

    bool new_probessid = false;
    bool keep_probessid = true;

    if (dot11info->subtype == packet_sub_probe_req ||
            dot11info->subtype == packet_sub_association_req ||
            dot11info->subtype == packet_sub_reassociation_req) {

        bool scan_wps_uuid = false;

        {
            kis_device_lock base_lg(basedev, false);

            auto probemap(dot11dev->get_probed_ssid_map());

            auto ssid_itr = probemap->find(dot11info->ssid_csum);

            if (ssid_itr == probemap->end() || ssid_itr->second == nullptr) {
                new_probessid = true;

                probessid = dot11dev->new_probed_ssid();

                probessid->set_ssid(dot11info->ssid);
                probessid->set_ssid_len(dot11info->ssid_len);
                probessid->set_first_time(in_pack->ts.tv_sec);

                // Processed but not kept when the list is full of recent ones
                keep_probessid = trim_device_ssids(dot11dev, probemap, in_pack->ts.tv_sec, true);

                if (keep_probessid)
                    probemap->insert(dot11info->ssid_csum, probessid);
            } else {
                probessid = std::static_pointer_cast<dot11_probed_ssid>(ssid_itr->second);
            }

            probessid->set_if_earlier_first_time(in_pack->ts.tv_sec);
            probessid->set_if_lt_last_time(in_pack->ts.tv_sec);

            // Add the location data, if any
            if (in_pack->gps_info.gps_info_ok && in_pack->gps_info.fix > 1) {
                auto loc = probessid->get_location();

                if (loc->get_last_location_time() != Globalreg::globalreg->last_tv_sec) {
                    loc->set_last_location_time(Globalreg::globalreg->last_tv_sec);
                    loc->add_loc_with_avg(in_pack->gps_info.lat, in_pack->gps_info.lon,
                            in_pack->gps_info.alt, in_pack->gps_info.fix, in_pack->gps_info.speed,
                            in_pack->gps_info.heading_if_valid());
                } else {
                    loc->add_loc(in_pack->gps_info.lat, in_pack->gps_info.lon,
                            in_pack->gps_info.alt, in_pack->gps_info.fix, in_pack->gps_info.speed,
                            in_pack->gps_info.heading_if_valid());
                }
            }

            if (dot11info->dot11r_mobility.parsed()) {
                probessid->set_dot11r_mobility(true);
                probessid->set_dot11r_mobility_domain_id(dot11info->dot11r_mobility.mobility_domain());
            }

            // Alias the last ssid snapshot
            auto lpr = dot11dev->get_last_probed_ssid_record();
            lpr->set(probessid);

            // Update MFP
            if (dot11info->rsn.parsed()) {
                probessid->set_wpa_mfp_required(dot11info->rsn.rsn_capability_mfp_required());
                probessid->set_wpa_mfp_supported(dot11info->rsn.rsn_capability_mfp_supported());
            } else {
                probessid->set_wpa_mfp_required(false);
                probessid->set_wpa_mfp_supported(false);
            }

            // Update the crypt set if any
            probessid->set_crypt_set(dot11info->cryptset);
            probessid->set_crypt_set_old(crypt_to_legacy_bitset(dot11info->cryptset));

            auto crypt_s = crypt_to_simple_string(dot11info->cryptset);
            probessid->set_crypt_string(crypt_s);

            if (probessid->has_wps_state() || dot11info->wps != DOT11_WPS_NO_WPS) {
                probessid->set_wps_version(dot11info->wps_version);
                probessid->set_wps_state(dot11info->wps);
                probessid->set_wps_config_methods(dot11info->wps_config_methods);
                if (dot11info->wps_manuf != "")
                    probessid->set_wps_manuf(dot11info->wps_manuf);
                if (dot11info->wps_model_name != "") {
                    probessid->set_wps_model_name(dot11info->wps_model_name);
                }
                if (dot11info->wps_model_number != "")
                    probessid->set_wps_model_number(dot11info->wps_model_number);
                if (dot11info->wps_serial_number != "")
                    probessid->set_wps_serial_number(dot11info->wps_serial_number);
            }

            // Ubiquiti AirMAX and MikroTik vendor IEs
            if (dot11info->airmax_ac.payload_parsed()) {
                const auto& airmax = dot11info->airmax_ac;

                probessid->set_airmax_variant("AC");
                probessid->set_airmax_version(airmax.version());

                if (airmax.msg_type() == dot11_ie_221_ubnt_airmax_ac::airmax_msg::assoc_req) {
                    probessid->set_airmax_tx_chainmask(airmax.tx_chainmask());
                    probessid->set_airmax_rx_chainmask(airmax.rx_chainmask());
                    probessid->set_airmax_cap_flags(airmax.cap_flags());
                }

                if (airmax.has_txpower())
                    probessid->set_airmax_txpower(airmax.txpower());

                if (airmax.ssid().length() != 0)
                    probessid->set_airmax_ssid(munge_to_printable(airmax.ssid()));

                if (airmax.fwname().length() != 0)
                    probessid->set_airmax_fwname(munge_to_printable(airmax.fwname()));

                if (airmax.radioname().length() != 0) {
                    const auto radioname = munge_to_printable(airmax.radioname());
                    probessid->set_airmax_radioname(radioname);
                    set_airmax_devicename(basedev, dot11dev, radioname);
                }
            } else if (dot11info->airmax_m.payload_parsed()) {
                probessid->set_airmax_variant("M");
                probessid->set_airmax_version(dot11info->airmax_m.version());
            }

            if (dot11info->mikrotik.parsed())
                probessid->set_mikrotik_device_name(munge_to_printable(dot11info->mikrotik.device_name()));

            // Update the IE listing at the device level
            if (keep_ie_tags_per_bssid) {
                packet_dot11_parse_ie_list(in_pack.get(), dot11info.get());
                probessid->get_ie_tag_list()->clear();
                for (const auto& ti : dot11info->ie_tags_listed)
                    probessid->get_ie_tag_list()->push_back(std::get<0>(ti));
            }

            auto tag_hash = xx_hash_cpp{};

            for (const auto& i : probe_ie_fingerprint_list) {
                auto te = dot11info->ietag_hash_map.find(i);

                if (te == dot11info->ietag_hash_map.end())
                    continue;

                // Combine the hashes of duplicate tags
                auto t = dot11info->ietag_hash_map.equal_range(i);

                for (auto ti = t.first; ti != t.second; ++ti)
                    boost_like::hash_combine(tag_hash, (uint32_t) ti->second);
            }

            // XXHash32 says the canonical representation of the hash is little-endian
            dot11dev->set_probe_fingerprint(htole32(tag_hash.hash()));

            // Other devices are scanned for this WPS UUID once basedev is released
            if (dot11info->wps_uuid_e != "" && probessid->get_wps_uuid_e() != dot11info->wps_uuid_e)
                scan_wps_uuid = true;

            // Enter it in the ssid tracker; only directed probe requests stamp the probe time
            // karma detection matches responses with
            ssidtracker->handle_probe_ssid(probessid->get_ssid(), probessid->get_ssid_len(),
                    dot11info->ssid_csum, probessid->get_crypt_set(), basedev,
                    dot11info->subtype == packet_sub_probe_req ? in_pack->ts.tv_sec : 0);

            if (new_probessid) {
                if (keep_probessid) {
                    auto evt = eventbus->get_eventbus_event(dot11_new_probed_ssid);
                    evt->get_event_content()->insert(dot11_new_ssid_device, basedev);
                    evt->get_event_content()->insert(dot11_new_probed_ssid, probessid);
                    eventbus->publish(evt);
                }

                if (dot11info->ssid_len != 0 && alertracker->potential_alert(alert_ssidcanary_ref)) {
                    auto ntype =
                        dot11info->subtype == packet_sub_beacon ? std::string("advertising") :
                        std::string("responding for");
                    const auto ssid_s = probessid->get_ssid();

                    for (const auto& c : ssid_canaries) {
                        if (canary_match(c, ssid_s)) {
                            const auto al = censor::format("IEEE80211 Access Point {} probing for canary "
                                    "SSID {} ({})", basedev->get_macaddr(), c.name, c.regex);
                            alertracker->raise_alert(alert_ssidcanary_ref, in_pack,
                                    dot11info->bssid_mac, dot11info->source_mac,
                                    dot11info->dest_mac, dot11info->other_mac,
                                    dot11info->channel, al);
                        }
                    }
                }
            }
        }

        if (scan_wps_uuid) {
            // Each device is locked as it's checked; no device lock may be held here
            device_tracker_view_function_worker dev_worker(
                    [this, dot11info](std::shared_ptr<kis_tracked_device_base> dev) -> bool {
                        auto bssid_dot11 =
                            dev->get_sub_as<dot11_tracked_device>(dot11_device_entry_id);

                        if (bssid_dot11 == nullptr) {
                            return false;
                        }

                        if (bssid_dot11->has_probed_ssid_map()) {
                            for (const auto& pi : *bssid_dot11->probed_ssid_map) {
                                auto ps = static_cast<dot11_probed_ssid *>(pi.second.get());

                                if (ps->get_wps_uuid_e() == dot11info->wps_uuid_e)
                                    return true;
                            }
                        }

                    return false;
                    });
            devicetracker->do_device_work(dev_worker);

            {
                kis_device_lock base_lg(basedev, false);
                probessid->set_wps_uuid_e(dot11info->wps_uuid_e);
            }

            // Set a bidirectional relationship, both sides together
            for (const auto& ri : *(dev_worker.getMatchedDevices())) {
                auto rdev = std::static_pointer_cast<kis_tracked_device_base>(ri);
                kis_device_pair_lock plk(basedev, rdev);

                basedev->add_related_device("dot11_uuid_e", rdev->get_key());
                rdev->add_related_device("dot11_uuid_e", basedev->get_key());
            }
        }

        if (link_randomized && dot11info->subtype == packet_sub_probe_req &&
                dot11dev->has_randomized_mac())
            handle_randomized_alias(basedev, dot11dev, in_pack, dot11info);
    }

}

void kis_80211_phy::update_radio_device(const mac_addr& mac, const std::shared_ptr<kis_packet>& in_pack,
        unsigned int flags, const std::string& basic_type) {
    kis_device_lock held;
    bool freq_changed = false;

    auto dev = devicetracker->update_common_device(mac, this, in_pack, flags, basic_type, held,
            &freq_changed);

    if (dev == nullptr || !(flags & UCD_UPDATE_FREQUENCIES))
        return;

    auto dot11 = dev->get_sub_as<dot11_tracked_device>(dot11_device_entry_id);

    if (dot11 != nullptr)
        apply_dot11_channel(*dev, *dot11, *in_pack, no_element_channel, true, freq_changed);
}

void kis_80211_phy::handle_duplicate_data(const std::shared_ptr<kis_packet>& in_pack,
        const dot11_packinfo *dot11info) {
    // The same devices the original data frame updates, without its counts; signal,
    // frequency and location only for the roles that take them from the original
    auto usable = [](const mac_addr& m) {
        return m != Globalreg::globalreg->empty_mac &&
            !m.bitwise_and(Globalreg::globalreg->multicast_mac);
    };

    constexpr unsigned int dupe_flags = UCD_UPDATE_SEENBY | UCD_UPDATE_EXISTING_ONLY;

    if (usable(dot11info->bssid_mac)) {
        unsigned int bflags = dupe_flags;

        // As the original: the BSSID sent it from-DS, or as the source
        if (dot11info->distrib == distrib_from || dot11info->source_mac == dot11info->bssid_mac) {
            bflags |= (UCD_UPDATE_FREQUENCIES | UCD_UPDATE_LOCATION);

            if (!signal_from_beacon)
                bflags |= UCD_UPDATE_SIGNAL;
        }

        update_radio_device(dot11info->bssid_mac, in_pack, bflags, "Wi-Fi Device");
    }

    if (dot11info->ocb) {
        handle_ocb_duplicate(in_pack, dot11info);
    } else if (dot11info->source_mac != dot11info->bssid_mac && usable(dot11info->source_mac)) {
        unsigned int bflags = dupe_flags;

        if (dot11info->distrib == distrib_to)
            bflags |= (UCD_UPDATE_SIGNAL | UCD_UPDATE_FREQUENCIES | UCD_UPDATE_LOCATION);

        update_radio_device(dot11info->source_mac, in_pack, bflags, "Wi-Fi Device");
    }

    if (dot11info->dest_mac != dot11info->source_mac &&
            dot11info->dest_mac != dot11info->bssid_mac && usable(dot11info->dest_mac))
        devicetracker->update_common_device(dot11info->dest_mac, this, in_pack, dupe_flags,
                "Wi-Fi Device (Inferred)");

    if (dot11info->transmit_mac != dot11info->source_mac &&
            dot11info->transmit_mac != dot11info->dest_mac &&
            dot11info->transmit_mac != dot11info->bssid_mac && usable(dot11info->transmit_mac))
        update_radio_device(dot11info->transmit_mac, in_pack,
                dupe_flags | UCD_UPDATE_FREQUENCIES | UCD_UPDATE_LOCATION, "Wi-Fi Device");

    if (dot11info->receive_mac != dot11info->source_mac &&
            dot11info->receive_mac != dot11info->dest_mac &&
            dot11info->receive_mac != dot11info->bssid_mac && usable(dot11info->receive_mac))
        devicetracker->update_common_device(dot11info->receive_mac, this, in_pack, dupe_flags,
                "Wi-Fi Device");
}

void kis_80211_phy::handle_ocb_source(const std::shared_ptr<kis_tracked_device_base>& dev,
        const std::shared_ptr<dot11_tracked_device>& dot11,
        const std::shared_ptr<kis_packet>& in_pack, dot11_packinfo *dot11info,
        unsigned int view_flags) {
    if (!dot11_its::ocb_allowed(dot11->get_type_set(), dev->get_basic_type_set())) {
        refuse_ocb_source(dev, dot11, dot11info);
        return;
    }

    // The station sends directly, like a client to its AP
    const bool freq_changed =
        devicetracker->update_device_radio(dev, in_pack, UCD_UPDATE_FREQUENCIES | UCD_UPDATE_LOCATION);

    apply_dot11_channel(*dev, *dot11, *in_pack, no_element_channel, true, freq_changed);

    dev->bitset_basic_type_set(KIS_DEVICE_BASICTYPE_PEER);
    // An ITS type stays once the station's own GeoNetworking packet decoded
    if (!dot11->bitcheck_type_set(DOT11_DEVICE_TYPE_ITS))
        dev->set_display_type_ifonly(devtype_ocb, KIS_DEVICE_BASICTYPE_PEER);
    dot11->bitset_type_set(DOT11_DEVICE_TYPE_OCB);

    // ITS pseudonym addresses are locally administered by design, and marked as randomized
    dot11->update_randomized_mac(*dev);

    if (pack_comp_its >= 0)
        handle_its_source(dev, dot11, in_pack, dot11info);

    // Last, so a view update sees the type
    devicetracker->update_device_seenby(dev, in_pack, UCD_UPDATE_SEENBY | view_flags);
}

void kis_80211_phy::handle_ocb_duplicate(const std::shared_ptr<kis_packet>& in_pack,
        const dot11_packinfo *dot11info) {
    if (dot11info->source_mac == Globalreg::globalreg->empty_mac ||
            dot11info->source_mac.bitwise_and(Globalreg::globalreg->multicast_mac))
        return;

    kis_device_lock held;
    auto dev = devicetracker->update_common_device(dot11info->source_mac, this, in_pack,
            UCD_UPDATE_EXISTING_ONLY, "Wi-Fi Device", held);

    if (dev == nullptr)
        return;

    auto d11 = dev->get_sub_as<dot11_tracked_device>(dot11_device_entry_id);

    if (d11 == nullptr || !dot11_its::ocb_allowed(d11->get_type_set(), dev->get_basic_type_set()))
        return;

    const bool freq_changed =
        devicetracker->update_device_radio(dev, in_pack, UCD_UPDATE_FREQUENCIES | UCD_UPDATE_LOCATION);
    apply_dot11_channel(*dev, *d11, *in_pack, no_element_channel, true, freq_changed);
    devicetracker->update_device_seenby(dev, in_pack, UCD_UPDATE_SEENBY);
}

void kis_80211_phy::handle_ocb_dest(const std::shared_ptr<kis_tracked_device_base>& dev,
        const std::shared_ptr<dot11_tracked_device>& dot11) {
    if (!dot11_its::ocb_allowed(dot11->get_type_set(), dev->get_basic_type_set()))
        return;

    dev->bitset_basic_type_set(KIS_DEVICE_BASICTYPE_PEER);
    if (!dot11->bitcheck_type_set(DOT11_DEVICE_TYPE_ITS))
        dev->set_display_type_ifonly(devtype_ocb, KIS_DEVICE_BASICTYPE_PEER);
    dot11->bitset_type_set(DOT11_DEVICE_TYPE_OCB);
}

void kis_80211_phy::handle_control_activity(const std::shared_ptr<kis_packet>& in_pack,
        const dot11_packinfo *dot11info) {
    // RTS, BAR, Block ACK, NDP announcement and PS-Poll name both sides; ACK and CTS only
    // the receiver, and their signal is the sender's, not the receiver's
    bool pair = true;

    switch (dot11info->subtype) {
        case packet_sub_rts:
        case packet_sub_block_ack_req:
        case packet_sub_block_ack:
        case packet_sub_vht_ndp:
        case packet_sub_pspoll:
            break;
        case packet_sub_ack:
        case packet_sub_cts:
            pair = false;
            break;
        default:
            return;
    }

    auto usable = [](const mac_addr& m) {
        return m != Globalreg::globalreg->empty_mac &&
            !m.bitwise_and(Globalreg::globalreg->multicast_mac);
    };

    const auto& ta = dot11info->source_mac;
    const auto& ra = dot11info->dest_mac;

    const bool ta_ok = pair && usable(ta);
    const bool ra_ok = usable(ra);

    if (pair && ta == ra)
        return;

    // A duplicate was counted with its original; it only adds its source to the inferred
    // clients the frame names
    if (in_pack->duplicate && !infer_clients)
        return;

    std::shared_ptr<kis_tracked_device_base> ta_dev, ra_dev;

    if (ta_ok)
        ta_dev = devicetracker->fetch_device(device_key(fetch_phyname_hash(), ta));
    if (ra_ok)
        ra_dev = devicetracker->fetch_device(device_key(fetch_phyname_hash(), ra));

    if (in_pack->duplicate) {
        if (ta_dev != nullptr)
            refresh_inferred_client(ta_dev, in_pack, ta, true);
        if (ra_dev != nullptr)
            refresh_inferred_client(ra_dev, in_pack, ra, false);
        return;
    }

    const time_t ts = in_pack->ts.tv_sec;

    auto count = [&](const std::shared_ptr<kis_tracked_device_base>& dev, auto&& inc) {
        kis_device_lock lk(dev, false);

        auto d11 = dev->get_sub_as<dot11_tracked_device>(dot11_device_entry_id);
        if (d11 == nullptr)
            return;

        auto ctrl = d11->get_ctrl_activity();
        if (ctrl == nullptr)
            return;

        if (ctrl->get_first_time() == 0)
            ctrl->set_first_time(ts);
        ctrl->set_last_time(ts);
        inc(*ctrl);
        ctrl->set_control_only(dev->get_data_packets() == 0);
    };

    if (ta_dev != nullptr) {
        count(ta_dev, [&](dot11_tracked_ctrl& c) {
            switch (dot11info->subtype) {
                case packet_sub_rts: c.inc_rts_sent(1); break;
                case packet_sub_block_ack_req: c.inc_bar_sent(1); break;
                case packet_sub_block_ack: c.inc_ba_sent(1); break;
                case packet_sub_vht_ndp: c.inc_ndpa_sent(1); break;
                case packet_sub_pspoll: c.inc_pspoll_sent(1); break;
                default: break;
            }
        });
    }

    if (!pair && ra_dev != nullptr) {
        count(ra_dev, [&](dot11_tracked_ctrl& c) {
            if (dot11info->subtype == packet_sub_ack)
                c.inc_ack_rx(1);
            else
                c.inc_cts_rx(1);
        });
    }

    if (infer_clients) {
        if (ta_dev != nullptr)
            refresh_inferred_client(ta_dev, in_pack, ta, true);
        if (ra_dev != nullptr)
            refresh_inferred_client(ra_dev, in_pack, ra, false);
    }

    // An AP exchanging frames with an address that isn't a known device has a station we
    // can't hear directly.  Only a verified FCS counts here; a corrupt address would
    // otherwise look like a new station.
    if (!pair || !ta_ok || !ra_ok || !in_pack->crc_ok || !in_pack->checksum_valid)
        return;

    std::shared_ptr<kis_tracked_device_base> ap_dev;
    const mac_addr *peer = nullptr;

    if (ta_dev != nullptr && ra_dev == nullptr) {
        ap_dev = ta_dev;
        peer = &ra;
    } else if (ra_dev != nullptr && ta_dev == nullptr) {
        ap_dev = ra_dev;
        peer = &ta;
    } else {
        return;
    }

    mac_addr ap_mac;

    {
        kis_device_lock lk(ap_dev, false);

        auto d11 = ap_dev->get_sub_as<dot11_tracked_device>(dot11_device_entry_id);
        if (d11 == nullptr || !(d11->get_type_set() & DOT11_DEVICE_TYPE_BEACON_AP))
            return;

        d11->ctrl_peer_seen(*peer, ts);
        ap_mac = ap_dev->get_macaddr();
    }

    // A station needs repeated frames over time, each with a verified FCS and a known AP,
    // before it becomes a device; a bit-flipped address almost never manages both
    if (infer_clients && ctrl_candidates.seen(*peer, ts, infer_min_frames, infer_min_span))
        promote_inferred_client(in_pack, *peer, peer == &ta, ap_dev, ap_mac);
}

void kis_80211_phy::refresh_inferred_client(const std::shared_ptr<kis_tracked_device_base>& dev,
        const std::shared_ptr<kis_packet>& in_pack, const mac_addr& mac, bool sent) {
    {
        kis_device_lock lk(dev, true);
        if (!(dev->get_display_type() == devtype_inferred_client))
            return;
    }

    unsigned int flags = UCD_UPDATE_EXISTING_ONLY | UCD_UPDATE_SEENBY;
    if (!in_pack->duplicate)
        flags |= UCD_UPDATE_PACKETS;
    if (sent)
        flags |= UCD_UPDATE_SIGNAL | UCD_UPDATE_FREQUENCIES | UCD_UPDATE_LOCATION;

    update_radio_device(mac, in_pack, flags, "Wi-Fi Client (Inferred)");
}

void kis_80211_phy::promote_inferred_client(const std::shared_ptr<kis_packet>& in_pack,
        const mac_addr& mac, bool sent, const std::shared_ptr<kis_tracked_device_base>& ap_dev,
        const mac_addr& ap_mac) {
    unsigned int flags = UCD_UPDATE_SEENBY | UCD_UPDATE_PACKETS | UCD_UPDATE_DEFER_VIEWS;
    if (sent)
        flags |= UCD_UPDATE_SIGNAL | UCD_UPDATE_FREQUENCIES | UCD_UPDATE_LOCATION;

    kis_device_lock held;
    bool freq_changed = false;
    auto dev = devicetracker->update_common_device(mac, this, in_pack, flags,
            "Wi-Fi Client (Inferred)", held, &freq_changed);

    if (dev == nullptr)
        return;

    // Seen directly by another thread in the meantime; it's a real device now
    if (dev->get_sub_as<dot11_tracked_device>(dot11_device_entry_id) != nullptr) {
        held.unlock();
        devicetracker->update_packet_views(dev);
        return;
    }

    _MSG_INFO("Inferred 802.11 Wi-Fi client {} from control frames with access point {}",
            mac, ap_mac);

    auto d11 = std::make_shared<dot11_tracked_device>(dot11_builder.get());
    dot11_tracked_device::attach_base_parent(d11, dev);
    d11->bitset_type_set(DOT11_DEVICE_TYPE_INFERRED_WIRELESS);
    d11->set_last_bssid(ap_mac);

    if (sent)
        apply_dot11_channel(*dev, *d11, *in_pack, no_element_channel, true, freq_changed);

    auto key = dev->get_tracker_key();
    held.unlock();
    devicetracker->update_packet_views(dev);

    kis_device_lock lk(ap_dev, false);

    auto ap_d11 = ap_dev->get_sub_as<dot11_tracked_device>(dot11_device_entry_id);
    if (ap_d11 == nullptr)
        return;

    auto clients = ap_d11->get_associated_client_map();
    if (clients->find(mac) == clients->end())
        clients->insert(mac, key);
}

void kis_80211_phy::handle_randomized_alias(const std::shared_ptr<kis_tracked_device_base>& basedev,
        const std::shared_ptr<dot11_tracked_device>& dot11dev,
        const std::shared_ptr<kis_packet>& in_pack,
        const std::shared_ptr<dot11_packinfo>& dot11info) {

    // The IEs in order, with their contents, minus the SSID and channel which change
    // between probes; rates, HT/VHT/HE capabilities, extended capabilities and vendor
    // IEs fingerprint the hardware and driver (Vanhoef et al., AsiaCCS 2016)
    std::string fp_buf;
    fp_buf.reserve(256);

    for (const auto& ie_tag : dot11info->ie_tags.tags()) {
        if (ie_tag.tag_num() == 0 || ie_tag.tag_num() == 3)
            continue;

        const auto& d = ie_tag.tag_data();
        fp_buf.push_back(static_cast<char>(ie_tag.tag_num()));
        fp_buf.push_back(static_cast<char>(d.length()));
        fp_buf.append(d);
    }

    // Too little to tell devices apart
    if (fp_buf.length() < 16)
        return;

    const uint64_t fp = XXH64(fp_buf.data(), fp_buf.length(), 0);

    std::vector<randomized_alias_linker::link> links;
    alias_linker->observe(fp, basedev->get_key(), in_pack->ts.tv_sec, dot11info->sequence_number, links);

    // No device lock is held here; each link locks the pair it changes
    for (const auto& l : links) {
        auto dev = devicetracker->fetch_device(l.key);
        if (dev == nullptr)
            continue;

        auto d11 = dev->get_sub_as<dot11_tracked_device>(dot11_device_entry_id);
        if (d11 == nullptr)
            continue;

        const auto group = l.group.as_string();

        if (l.method == nullptr) {
            kis_device_lock lg(dev, false);
            d11->set_alias_group(group);
            continue;
        }

        auto pdev = devicetracker->fetch_device(l.pred);
        if (pdev == nullptr)
            continue;

        auto pd11 = pdev->get_sub_as<dot11_tracked_device>(dot11_device_entry_id);
        if (pd11 == nullptr)
            continue;

        kis_device_pair_lock plk(dev, pdev);

        dev->add_related_device("dot11_randomized_alias", pdev->get_key());
        pdev->add_related_device("dot11_randomized_alias", dev->get_key());

        if (!pd11->has_alias_group())
            pd11->set_alias_group(group);

        d11->set_alias_group(group);
        d11->set_alias_method(l.method);
    }
}

// Leases come from the DS side: from-DS, or ad-hoc from a station other than the client named.
// A station sending an offer or ACK toward the DS is ordinary UDP, so it can't assign itself or a
// neighbour an address.
static bool dhcp_lease_from_ds(const std::shared_ptr<dot11_packinfo>& dot11info, const mac_addr& chaddr) {
    if (dot11info->distrib == distrib_from)
        return true;

    return dot11info->distrib == distrib_adhoc && dot11info->source_mac != chaddr;
}

// The leased address, and the netmask and gateway when the message carried them; the caller
// holds the client device lock.  The dissector only classifies offers and ACKs with a usable
// yiaddr.  The address comes only from an ACK, as in phy_ethernet.  An ACK for a new address
// replaces the netmask and gateway even when it lacks them, so a previous lease's values don't
// stay with the new address.  An offer for the address the client already holds only fills in
// a netmask or gateway still missing.  Both compare the address alone, since ARP and UDP/TCP
// traffic rewrite the ip type without touching the netmask or gateway.
static void apply_dhcp_lease(const std::shared_ptr<dot11_client>& client_record,
        const std::shared_ptr<kis_data_packinfo>& pack_datainfo) {
    // An offer doesn't create the ipdata record
    if (pack_datainfo->proto == proto_dhcp_offer && !client_record->has_ipdata())
        return;

    auto ipdata = client_record->get_ipdata();

    if (ipdata == nullptr)
        return;

    if (pack_datainfo->proto == proto_dhcp_offer) {
        if (ipdata->get_ip_addr() != pack_datainfo->ip_dest_addr.s_addr)
            return;
        if (ipdata->get_ip_netmask() == 0 && pack_datainfo->ip_netmask_addr.s_addr != 0)
            ipdata->set_ip_netmask(pack_datainfo->ip_netmask_addr.s_addr);
        if (ipdata->get_ip_gateway() == 0 && pack_datainfo->ip_gateway_addr.s_addr != 0)
            ipdata->set_ip_gateway(pack_datainfo->ip_gateway_addr.s_addr);
        return;
    }

    const bool new_lease = ipdata->get_ip_addr() != pack_datainfo->ip_dest_addr.s_addr;

    ipdata->set_ip_addr(pack_datainfo->ip_dest_addr.s_addr);
    if (new_lease || pack_datainfo->ip_netmask_addr.s_addr != 0)
        ipdata->set_ip_netmask(pack_datainfo->ip_netmask_addr.s_addr);
    if (new_lease || pack_datainfo->ip_gateway_addr.s_addr != 0)
        ipdata->set_ip_gateway(pack_datainfo->ip_gateway_addr.s_addr);
    ipdata->set_ip_type(ipdata_dhcp);
}

// Associate a client device and a dot11 access point
void kis_80211_phy::process_client(const std::shared_ptr<kis_tracked_device_base>& bssiddev,
        const std::shared_ptr<dot11_tracked_device>& bssiddot11,
        const std::shared_ptr<kis_tracked_device_base>& clientdev,
        const std::shared_ptr<dot11_tracked_device>& clientdot11,
        const std::shared_ptr<kis_packet>& in_pack,
        const std::shared_ptr<dot11_packinfo>& dot11info,
        const std::shared_ptr<kis_data_packinfo>& pack_datainfo,
        bool existing_only) {

    // Sanity check
    if (bssiddev == nullptr || bssiddot11 == nullptr || clientdev == nullptr || clientdot11 == nullptr)
        return;

    // The client and AP records describe the same association; update them together
    kis_device_pair_lock plk(bssiddev, clientdev);

    // Create the client-side record of association to a given bssid
    auto client_map(clientdot11->get_client_map());
    std::shared_ptr<dot11_client> client_record;

    auto cmi = client_map->find(bssiddev->get_macaddr());
    bool new_client_record = false;

    if (cmi == client_map->end()) {
        if (existing_only)
            return;

        client_record = clientdot11->new_client();
        new_client_record = true;
        client_map->insert(bssiddev->get_macaddr(), client_record);
    } else {
        client_record =
            std::static_pointer_cast<dot11_client>(cmi->second);
    }

    if (new_client_record) {
        client_record->set_bssid(bssiddev->get_macaddr());
        client_record->set_bssid_key(bssiddev->get_key());
        client_record->set_first_time(in_pack->ts.tv_sec);
    }

    client_record->set_if_earlier_first_time(in_pack->ts.tv_sec);
    client_record->set_if_lt_last_time(in_pack->ts.tv_sec);

    clientdot11->set_last_bssid(bssiddev->get_macaddr());

    if (dot11info->type == packet_management) {
        const bool from_client = dot11info->source_mac == clientdev->get_macaddr() &&
            dot11info->source_mac != bssiddev->get_macaddr();

        // Only on the source pass, so a frame addressed to its own sender is checked once
        if (!existing_only && from_client) {
            check_ids_client_mgmt(bssiddot11, dot11info.get());
            track_sae_login(bssiddot11->bss_sec, *client_record, in_pack.get(), dot11info.get(), true);

            if (dot11info->subtype == packet_sub_association_req ||
                    dot11info->subtype == packet_sub_reassociation_req)
                check_ids_assoc_ssid(bssiddot11, dot11info.get(), client_map->size() > 1, new_client_record);
        } else if (existing_only && dot11info->source_mac == bssiddev->get_macaddr() &&
                dot11info->dest_mac == clientdev->get_macaddr()) {
            // The AP's authentication frames to a client it already has a record for
            track_sae_login(bssiddot11->bss_sec, *client_record, in_pack.get(), dot11info.get(), false);
        }

        // The client's own (re)association request, its IE tags dissected by the classifier;
        // a failed dissection may have left them half parsed
        const bool client_assoc_req =
            (dot11info->subtype == packet_sub_association_req ||
             dot11info->subtype == packet_sub_reassociation_req) &&
            dot11info->source_mac == clientdev->get_macaddr() &&
            dot11info->ie_dissect_result.value_or(0) > 0;

        if (client_assoc_req) {
            if (dot11info->tx_power.parsed()) {
                clientdot11->set_min_tx_power(dot11info->tx_power.min_power());
                clientdot11->set_max_tx_power(dot11info->tx_power.max_power());
            }

            if (dot11info->supported_channels.parsed()) {
                auto clichannels = clientdot11->get_supported_channels();
                clichannels->clear();

                for (const auto& c : dot11info->supported_channels.supported_channels())
                    clichannels->push_back(c);
            }

            // A client without an RSN element, or a BSS without MFP, says nothing about MFP
            if (dot11info->rsn.parsed() && !dot11info->rsn.rsn_capability_mfp_supported() &&
                    alertracker->potential_alert(alert_noclientmfp_ref) &&
                    bss_mfp_capable(bssiddot11, dot11info->ssid_csum) &&
                    !dot11info->pending_alerts.push({dot11_pending_alert::kind::noclientmfp,
                        bssiddev->get_macaddr(), clientdev->get_macaddr()}))
                pending_alert_drops.fetch_add(1, std::memory_order_relaxed);
        }

    } else if (dot11info->type == packet_data) {
        // Handle the data records for this client association, we're not just a management link

        if (dot11info->fragmented)
            client_record->inc_num_fragments(1);

        if (dot11info->retry) {
            client_record->inc_num_retries(1);
            client_record->inc_datasize_retry(dot11info->datasize);
        }

        if (rate_history)
            update_rate_history(bssiddev, clientdev, clientdot11, in_pack, dot11info);

        if (pack_datainfo != NULL) {
            if (pack_datainfo->proto == proto_eap && pack_datainfo->auxstring != "") {
                client_record->set_eap_identity(pack_datainfo->auxstring);
            }

            if (pack_datainfo->discover_vendor != "") {
                if (client_record->get_dhcp_vendor() != "" &&
                        client_record->get_dhcp_vendor() != pack_datainfo->discover_vendor &&
                        alertracker->potential_alert(alert_dhcpos_ref)) {
                    auto al = censor::format("IEEE80211 network BSSID {} client {} changed "
                        "advertised DHCP vendor from '{}' to '{}' which may indicate client "
                        "spoofing or impersonation", client_record->get_bssid(),
                        clientdev->get_macaddr(), client_record->get_dhcp_vendor(),
                        pack_datainfo->discover_vendor);

                    alertracker->raise_alert(alert_dhcpos_ref, in_pack,
                            dot11info->bssid_mac, dot11info->source_mac,
                            dot11info->dest_mac, dot11info->other_mac,
                            dot11info->channel, al);
                }

                client_record->set_dhcp_vendor(pack_datainfo->discover_vendor);
            }

            if (pack_datainfo->discover_host != "") {
                if (client_record->get_dhcp_host() != "" &&
                        client_record->get_dhcp_host() != pack_datainfo->discover_host &&
                        alertracker->potential_alert(alert_dhcpname_ref)) {
                    auto al = censor::format("IEEE80211 network BSSID {} client {} changed "
                        "advertised DHCP hostname from '{}' to '{}' which may indicate client "
                        "spoofing or impersonation", client_record->get_bssid(),
                        clientdev->get_macaddr(), censor::name(client_record->get_dhcp_host()),
                        censor::name(pack_datainfo->discover_host));

                    alertracker->raise_alert(alert_dhcpname_ref, in_pack,
                            dot11info->bssid_mac, dot11info->source_mac,
                            dot11info->dest_mac, dot11info->other_mac,
                            dot11info->channel, al);
                }

                client_record->set_dhcp_host(pack_datainfo->discover_host);
            }

            // Only the DISCOVER's own sender, never an AP
            if (dhcp_names && !pack_datainfo->discover_name.empty() &&
                    dot11info->source_mac == clientdev->get_macaddr() &&
                    pack_datainfo->dhcp_chaddr == clientdev->get_macaddr() &&
                    !(clientdev->get_basic_type_set() & KIS_DEVICE_BASICTYPE_AP)) {
                const auto name_ts = dhcp_name::packet_time(in_pack->ts.tv_sec,
                        Globalreg::globalreg->last_tv_sec);

                if (name_ts != 0)
                    clientdev->update_dhcp_name(dhcp_name::candidate{pack_datainfo->discover_name,
                            dhcp_name::source::dhcp_hostname, name_ts});
            }

            if (pack_datainfo->cdp_dev_id != "") {
                client_record->set_cdp_device(pack_datainfo->cdp_dev_id);
            }

            if (pack_datainfo->cdp_port_id != "") {
                client_record->set_cdp_port(pack_datainfo->cdp_port_id);
            }

            switch(pack_datainfo->proto) {
                case proto_arp:
                    if (dot11info->source_mac == clientdev->get_macaddr()) {
                        client_record->get_ipdata()->set_ip_addr(pack_datainfo->ip_source_addr.s_addr);
                        client_record->get_ipdata()->set_ip_type(ipdata_arp);
                    }
                    break;
                case proto_dhcp_offer:
                case proto_dhcp_ack:
                    // A unicast offer or ACK must come from the DS side and be addressed to the
                    // client it names; broadcast ones go through process_broadcast_dhcp_lease.
                    // Otherwise it's any other UDP frame.
                    if (dot11info->dest_mac == clientdev->get_macaddr() &&
                            pack_datainfo->dhcp_chaddr == clientdev->get_macaddr() &&
                            dhcp_lease_from_ds(dot11info, pack_datainfo->dhcp_chaddr)) {
                        apply_dhcp_lease(client_record, pack_datainfo);
                        break;
                    }
                    [[fallthrough]];
                case proto_tcp:
                case proto_udp:
                    if (dot11info->source_mac == clientdev->get_macaddr())
                        client_record->get_ipdata()->set_ip_addr(pack_datainfo->ip_source_addr.s_addr);
                    if (dot11info->dest_mac == clientdev->get_macaddr())
                        client_record->get_ipdata()->set_ip_addr(pack_datainfo->ip_dest_addr.s_addr);
                    client_record->get_ipdata()->set_ip_type(ipdata_udptcp);
                    break;
                default:
                    break;
            }
        }

        // Update the GPS info
        if (in_pack->gps_info.gps_info_ok && in_pack->gps_info.fix > 1) {
            auto loc = client_record->get_location();
            if (loc->get_last_location_time() != Globalreg::globalreg->last_tv_sec) {
                loc->set_last_location_time(Globalreg::globalreg->last_tv_sec);
                loc->add_loc_with_avg(in_pack->gps_info.lat, in_pack->gps_info.lon,
                        in_pack->gps_info.alt, in_pack->gps_info.fix, in_pack->gps_info.speed,
                        in_pack->gps_info.heading_if_valid());
            } else {
                loc->add_loc(in_pack->gps_info.lat, in_pack->gps_info.lon,
                        in_pack->gps_info.alt, in_pack->gps_info.fix, in_pack->gps_info.speed,
                        in_pack->gps_info.heading_if_valid());
            }
        }

        // Update the forward map to the bssid
        client_record->set_bssid(bssiddev->get_macaddr());
        client_record->set_bssid_key(bssiddev->get_key());
    }

    // Update the backwards map to the client
    if (bssiddot11->get_associated_client_map()->find(clientdev->get_macaddr()) ==
            bssiddot11->get_associated_client_map()->end()) {
        bssiddot11->get_associated_client_map()->insert(clientdev->get_macaddr(),
                clientdev->get_tracker_key());
    }
}

bool kis_80211_phy::bss_mfp_capable(const std::shared_ptr<dot11_tracked_device>& bssiddot11,
        uint32_t ssid_csum) {
    // The has_ checks keep a client-only device from growing empty maps
    if (bssiddot11->has_advertised_ssid_map()) {
        const auto adv_map = bssiddot11->get_advertised_ssid_map();
        const auto i = adv_map->find(ssid_csum);
        if (i != adv_map->end() && i->second != nullptr)
            return std::static_pointer_cast<dot11_advertised_ssid>(i->second)->get_wpa_mfp_supported();
    }

    if (bssiddot11->has_responded_ssid_map()) {
        const auto resp_map = bssiddot11->get_responded_ssid_map();
        const auto i = resp_map->find(ssid_csum);
        if (i != resp_map->end() && i->second != nullptr)
            return std::static_pointer_cast<dot11_advertised_ssid>(i->second)->get_wpa_mfp_supported();
    }

    // A hidden BSS never names the SSID in its beacons.  The record is also set from probe
    // responses, so it only stands for the BSS when it holds a hidden beacon; otherwise it's
    // some other SSID's
    if (bssiddot11->has_last_beaconed_ssid_record()) {
        const auto last = bssiddot11->get_last_beaconed_ssid_record()->get_as<dot11_advertised_ssid>();
        if (last != nullptr && last->get_ssid_cloaked())
            return last->get_wpa_mfp_supported();
    }

    return false;
}

void kis_80211_phy::update_bss_profile(const std::shared_ptr<dot11_tracked_device>& dot11dev,
        const dot11_packinfo *dot11info) {
    dot11dev->bss_sec = dot11_ids::next_bss_profile(dot11dev->bss_sec, dot11info->ids_elements,
            dot11info->subtype == packet_sub_beacon, dot11info->frame_uncut, dot11info->ie_walk_clean);
}

// What the text of a queued WPSASSOCBYPASS or SAEASSOCNOMFP says about the request and BSS
namespace {
    constexpr uint8_t pending_reassoc = 0x01;
    constexpr uint8_t pending_hidden = 0x02;
    constexpr uint8_t pending_request_rsn = 0x04;
    constexpr uint8_t pending_bss_wps = 0x08;
    constexpr uint8_t pending_bss_mfpr = 0x10;
    // SAEOPENLOGIN: an SAE authentication within sae_login_prior_us before the open one
    constexpr uint8_t pending_sae_before = 0x20;
    // ASSOCSSIDMISMATCH: the client has records for other BSSIDs; the request created its record
    // for this BSSID
    constexpr uint8_t pending_other_bss = 0x40;
    constexpr uint8_t pending_first_frame = 0x80;
}

bool kis_80211_phy::queue_pending_alert(dot11_packinfo *dot11info, const dot11_pending_alert::entry& e) {
    if (dot11info->pending_alerts.push(e))
        return true;

    pending_alert_drops.fetch_add(1, std::memory_order_relaxed);
    return false;
}

void kis_80211_phy::check_ids_client_mgmt(const std::shared_ptr<dot11_tracked_device>& bssiddot11,
        dot11_packinfo *dot11info) {
    switch (dot11info->subtype) {
        case packet_sub_authentication:
            check_ids_client_auth(bssiddot11->bss_sec, dot11info);
            break;
        case packet_sub_association_req:
        case packet_sub_reassociation_req:
            check_ids_wps_assoc(bssiddot11->bss_sec, dot11info);
            check_ids_sae_assoc(bssiddot11->bss_sec, dot11info);
            break;
        default:
            break;
    }
}

void kis_80211_phy::check_ids_client_auth(uint16_t bss, dot11_packinfo *dot11info) {
    using dot11_ids::client_removal_fault;

    // Only a frame addressed to the BSSID reaches the AP's authentication handler
    if (dot11info->dest_mac != dot11info->bssid_mac || !alertracker->potential_alert(alert_clientremoval_ref))
        return;

    auto fault = client_removal_fault::none;

    if (dot11info->mgmt_protected)
        fault = dot11_ids::client_removal_protected(bss);
    else if (dot11info->auth_parsed)
        fault = dot11_ids::client_removal_auth(dot11info->auth_alg, bss);

    if (fault == client_removal_fault::none)
        return;

    queue_pending_alert(dot11info, {dot11_pending_alert::kind::client_removal, dot11info->bssid_mac,
            dot11info->source_mac, static_cast<uint8_t>(fault), 0, false, dot11info->auth_alg});
}

void kis_80211_phy::check_ids_sae_assoc(uint16_t bss, dot11_packinfo *dot11info) {
    using dot11_ids::sae_nomfp_fault;

    if (dot11info->dest_mac != dot11info->bssid_mac || !alertracker->potential_alert(alert_saeassocnomfp_ref))
        return;

    const auto& req = dot11info->ids_elements;
    const auto fault = dot11_ids::sae_assoc_without_mfpc(req, bss);

    if (fault == sae_nomfp_fault::none)
        return;

    const uint8_t flags =
        (dot11info->subtype == packet_sub_reassociation_req ? pending_reassoc : 0) |
        ((bss & dot11_ids::bss_flag::mfpr) ? pending_bss_mfpr : 0);

    queue_pending_alert(dot11info, {dot11_pending_alert::kind::sae_assoc_nomfp, dot11info->bssid_mac,
            dot11info->source_mac, static_cast<uint8_t>(fault), flags, false, 0});
}

void kis_80211_phy::track_sae_login(uint16_t bss, dot11_client& client_record, const kis_packet *in_pack,
        dot11_packinfo *dot11info, bool from_client) {
    using dot11_ids::sae_login_auth;

    const bool auth = dot11info->subtype == packet_sub_authentication;
    const bool request = from_client && (dot11info->subtype == packet_sub_association_req ||
            dot11info->subtype == packet_sub_reassociation_req);

    // A protected body is ciphertext
    if ((!auth && !request) || dot11info->mgmt_protected || (auth && !dot11info->auth_parsed))
        return;

    const auto t = dot11_ids::ids_packet_time_us(in_pack->ts.tv_sec, in_pack->ts.tv_usec,
            Globalreg::globalreg->last_tv_sec);

    if (!t.has_value())
        return;

    auto& times = client_record.ids_sae_login();

    if (auth) {
        const bool to_bssid = from_client && dot11info->dest_mac == dot11info->bssid_mac;
        const bool from_bssid = !from_client && dot11info->source_mac == dot11info->bssid_mac;

        switch (dot11_ids::classify_sae_login_auth(dot11info->auth_alg, dot11info->auth_seq,
                    dot11info->auth_status, to_bssid, from_bssid)) {
            case sae_login_auth::open:
                dot11_ids::note_open_auth(times, *t);
                break;
            case sae_login_auth::sae:
                dot11_ids::note_sae_auth(times, *t);
                break;
            case sae_login_auth::none:
                break;
        }

        return;
    }

    // Only a request addressed to the BSSID reaches the AP
    if (dot11info->dest_mac != dot11info->bssid_mac)
        return;

    const auto& req = dot11info->ids_elements;

    if (dot11_ids::request_names_pmkid(req)) {
        dot11_ids::note_pmkid_assoc(times, *t);
        return;
    }

    if (!dot11_ids::sae_login_request(req) || !dot11_ids::sae_login_bss(bss))
        return;

    const auto c = dot11_ids::sae_open_login(times, *t);

    if (!c.fire)
        return;

    // Retries and repeats of the request answer the same open authentication
    dot11_ids::note_login_alerted(times);

    if (!alertracker->potential_alert(alert_saeopenlogin_ref))
        return;

    constexpr uint64_t us_per_ms = 1000;
    const bool sae_before = c.sae_before_us.has_value() && *c.sae_before_us <= dot11_ids::sae_login_prior_us;

    const uint8_t flags =
        (dot11info->subtype == packet_sub_reassociation_req ? pending_reassoc : 0) |
        (sae_before ? pending_sae_before : 0);
    const auto before_s = sae_before ? static_cast<uint8_t>(*c.sae_before_us / dot11_ids::us_per_s) : uint8_t{0};
    // At most sae_login_window_us
    const auto delay_ms = static_cast<uint16_t>(c.delay_us / us_per_ms);

    queue_pending_alert(dot11info, {dot11_pending_alert::kind::sae_open_login, dot11info->bssid_mac,
            dot11info->source_mac, before_s, flags, !dot11_ids::bss_wpa3_only(bss), delay_ms});
}

void kis_80211_phy::check_ids_assoc_ssid(const std::shared_ptr<dot11_tracked_device>& bssiddot11,
        dot11_packinfo *dot11info, bool other_bss, bool first_frame) {
    using dot11_ids::assoc_ssid_name;

    if (dot11info->dest_mac != dot11info->bssid_mac || dot11info->mgmt_protected ||
            !dot11_ids::assoc_ssid_checkable(bssiddot11->bss_sec, dot11info->ids_ssid_count,
                dot11info->ie_walk_clean && dot11info->frame_uncut) ||
            !alertracker->potential_alert(alert_assocssidmismatch_ref))
        return;

    // The first SSID element, and the last when there are several and it names an SSID; an AP
    // may read either.  Zero bytes at the end of a frame read as an empty SSID element
    const size_t checked = (dot11info->ids_ssid_count > 1 &&
            dot11info->ids_ssid[1].name == assoc_ssid_name::named) ? 2 : 1;

    // An SSID left out of the BSSID's full list (dot11.ssids.max_per_device) may be its own
    for (size_t i = 0; i < checked; i++) {
        const auto& e = dot11info->ids_ssid[i];
        if (e.name == assoc_ssid_name::named && bssiddot11->ssid_recently_dropped(e.csum))
            return;
    }

    // Per element, matched; named is shared
    std::array<dot11_ids::assoc_ssid_known, 2> known;
    bool named = false;

    // Every SSID the BSSID advertised or named in a probe response counts; the maps are capped
    // at dot11.ssids.max_per_device
    const auto look = [&](const std::shared_ptr<tracker_element_hashkey_map>& ssid_map) {
        for (size_t i = 0; i < checked; i++) {
            const auto& e = dot11info->ids_ssid[i];
            if (e.name == assoc_ssid_name::named && ssid_map->find(e.csum) != ssid_map->end())
                known[i].matched = true;
        }

        if (named)
            return;

        for (const auto& entry : *ssid_map) {
            if (entry.second == nullptr)
                continue;

            const auto ssid = static_cast<const dot11_advertised_ssid *>(entry.second.get());

            if (!ssid->get_ssid_cloaked() && ssid->get_ssid_len() > 0) {
                named = true;
                return;
            }
        }
    };

    // The has_ checks keep a client-only device from growing empty maps
    if (bssiddot11->has_advertised_ssid_map())
        look(bssiddot11->get_advertised_ssid_map());

    if (bssiddot11->has_responded_ssid_map())
        look(bssiddot11->get_responded_ssid_map());

    // The first element not known, which the alert names
    std::optional<uint8_t> unknown;

    for (size_t i = 0; i < checked && !unknown.has_value(); i++) {
        known[i].named = named;
        if (dot11_ids::assoc_ssid_mismatch(known[i]))
            unknown = static_cast<uint8_t>(i);
    }

    if (!unknown.has_value())
        return;

    const uint8_t flags =
        (dot11info->subtype == packet_sub_reassociation_req ? pending_reassoc : 0) |
        (other_bss ? pending_other_bss : 0) |
        (first_frame ? pending_first_frame : 0);

    queue_pending_alert(dot11info, {dot11_pending_alert::kind::assoc_ssid_mismatch, dot11info->bssid_mac,
            dot11info->source_mac, *unknown, flags, false, dot11info->ids_ssid_count});
}

void kis_80211_phy::check_ids_wps_assoc(uint16_t bss, dot11_packinfo *dot11info) {
    using dot11_pending_alert::kind;

    if (!alertracker->potential_alert(alert_wpsassocbypass_ref))
        return;

    const auto& req = dot11info->ids_elements;
    // Missing elements and attributes only count in an uncut request; an AP that stops at the
    // first overrunning element sees just the elements before it, as the walk does
    const auto w = dot11_ids::check_wps_assoc(req, dot11info->frame_uncut, bss);

    if (w.fault == dot11_ids::wps_assoc_fault::none)
        return;

    const uint8_t flags =
        (dot11info->subtype == packet_sub_reassociation_req ? pending_reassoc : 0) |
        ((bss & dot11_ids::bss_flag::hidden) ? pending_hidden : 0) |
        (req.rsn_present ? pending_request_rsn : 0) |
        ((bss & dot11_ids::bss_flag::wps) ? pending_bss_wps : 0);

    queue_pending_alert(dot11info, {kind::wps_assoc_bypass, dot11info->bssid_mac,
            dot11info->source_mac, static_cast<uint8_t>(w.fault), flags, !w.high});
}

void kis_80211_phy::raise_pending_alerts(const std::shared_ptr<kis_packet>& in_pack,
        dot11_packinfo* dot11info) {
    for (const auto& a : dot11info->pending_alerts) {
        switch (a.what) {
            case dot11_pending_alert::kind::noclientmfp: {
                if (!alertracker->potential_alert(alert_noclientmfp_ref))
                    break;

                auto al = censor::format("IEEE80211 network BSSID {} client {} does not support "
                    "management frame protection (MFP), which the network supports; this may ease "
                    "client disassociation or deauthentication", a.bssid, a.client);

                alertracker->raise_alert(alert_noclientmfp_ref, in_pack,
                        dot11info->bssid_mac, dot11info->source_mac,
                        dot11info->dest_mac, dot11info->other_mac,
                        dot11info->channel, al);
                break;
            }

            case dot11_pending_alert::kind::wps_assoc_bypass: {
                using dot11_ids::wps_assoc_fault;

                if (!alertracker->potential_alert(alert_wpsassocbypass_ref))
                    break;

                constexpr std::string_view wpa3_bss = "The network allows only SAE or OWE, or requires "
                    "management frame protection, where WPS isn't allowed.";

                // An unclean beacon can set the WPS flag, and only a clean one clears it
                const std::string_view beacons = (a.flags & pending_bss_wps) ?
                    "  A beacon carried a WPS element anyway." :
                    "  Its last cleanly parsed beacon carried no WPS element.";

                std::string why;
                switch (static_cast<wps_assoc_fault>(a.reason)) {
                    case wps_assoc_fault::malformed_wps:
                        why = "Its WPS element is malformed: WPS enrollees carry the Version and "
                            "Request Type attributes, and none sends an all-zero UUID-E.";
                        break;
                    case wps_assoc_fault::wps_with_wpa3_rsn:
                        if (a.weaker)
                            why = "Its RSN element names SAE, and WPS doesn't go with SAE; the network allows "
                                "PSK too and advertises WPS, and some transition-mode clients add a WPS "
                                "element next to their RSN element.";
                        else
                            why = "An RSN element in it names SAE or OWE, or requires management frame "
                                "protection, and WPS goes with neither.";
                        break;
                    case wps_assoc_fault::wps_to_wpa3_bss:
                        why = fmt::format("{}{}", wpa3_bss, beacons);
                        break;
                    case wps_assoc_fault::wps_with_rsn:
                        if (a.weaker)
                            why = "WPS enrollees send no RSN element; some clients add a WPS element next to theirs.";
                        else
                            why = fmt::format("WPS enrollees send no RSN element.  {}", wpa3_bss);
                        break;
                    case wps_assoc_fault::wps_to_rsn_bss_without_wps:
                        why = "The network uses RSN and its last cleanly parsed beacon carried no WPS element.";
                        break;
                    case wps_assoc_fault::none:
                        break;
                }

                if (why.empty())
                    break;

                const std::string_view verdict = (a.flags & pending_hidden) ?
                    "The network hides its SSID, which the research reports isn't affected, so this is "
                    "an attempt, not proven to work." : "Likely an exploit attempt, not proven.";

                auto al = censor::format("Station {} sent network {} {} request with a WPS element {} "
                        "RSN element.  {}  MediaTek's mt_wifi driver skips its RSN checks for "
                        "requests with a WPS element and admits the station without the network's "
                        "security (SAEnguine, {}).  {} {}", a.client, a.bssid,
                        (a.flags & pending_reassoc) ? "a reassociation" : "an association",
                        (a.flags & pending_request_rsn) ? "and an" : "but no", why,
                        dot11_ids::saenguine_url, verdict, ids_fcs_text(in_pack.get()));

                alertracker->raise_alert(alert_wpsassocbypass_ref, in_pack.get(),
                        dot11info->bssid_mac, dot11info->source_mac,
                        dot11info->dest_mac, dot11info->other_mac,
                        dot11info->channel, al,
                        a.weaker ? kis_alert_severity::medium : kis_alert_severity::high);
                break;
            }

            case dot11_pending_alert::kind::client_removal:
                raise_client_removal(in_pack, dot11info, a);
                break;

            case dot11_pending_alert::kind::sae_assoc_nomfp:
                raise_sae_assoc_nomfp(in_pack, dot11info, a);
                break;

            case dot11_pending_alert::kind::ocb_spoof:
                raise_ocb_spoof(in_pack, dot11info, a);
                break;

            case dot11_pending_alert::kind::its_unsigned:
                raise_its_unsigned(in_pack, dot11info, a);
                break;

            case dot11_pending_alert::kind::sae_open_login:
                raise_sae_open_login(in_pack, dot11info, a);
                break;

            case dot11_pending_alert::kind::assoc_ssid_mismatch:
                raise_assoc_ssid_mismatch(in_pack, dot11info, a);
                break;

            case dot11_pending_alert::kind::adhoc_conflict:
                raise_adhoc_conflict(in_pack, dot11info, a);
                break;
        }
    }

    dot11info->pending_alerts.clear();
}

void kis_80211_phy::raise_client_removal(const std::shared_ptr<kis_packet>& in_pack,
        const dot11_packinfo *dot11info, const dot11_pending_alert::entry& a) {
    using dot11_ids::client_removal_fault;

    if (!alertracker->potential_alert(alert_clientremoval_ref))
        return;

    constexpr std::string_view rsn_no_wep = "the network uses RSN without a WEP group cipher";

    std::string why;
    switch (static_cast<client_removal_fault>(a.reason)) {
        case client_removal_fault::unassigned_alg:
            why = fmt::format("names authentication algorithm {}, an unassigned number.", a.number);
            break;
        case client_removal_fault::shared_key:
            why = fmt::format("names shared key authentication (algorithm 1), and {}.", rsn_no_wep);
            break;
        case client_removal_fault::alg_not_offered:
            why = fmt::format("names {} authentication (algorithm {}), and the network's last cleanly parsed "
                    "beacon lists no AKM suite using it{}.", dot11_ids::auth_alg_name(a.number), a.number,
                    a.number == dot11_ids::auth_alg_ft ? " and has no Mobility Domain element" : "");
            break;
        case client_removal_fault::protected_auth:
            why = fmt::format("has the Protected bit set, which only the third frame of WEP shared key "
                    "authentication uses, and {}; a driver that reads the body anyway takes the "
                    "algorithm from the encryption header.", rsn_no_wep);
            break;
        case client_removal_fault::none:
            break;
    }

    if (why.empty())
        return;

    auto al = censor::format("Authentication frame from {} to network {} {}  MediaTek's mt_wifi driver "
            "deletes the record of an associated station named in an authentication frame with an "
            "algorithm the network doesn't support, even one using management frame protection, so a "
            "frame forged with a client's address disconnects it (SAEnguine, {}).  A client with a "
            "stale profile for the network sends these too.  Likely an attempt to remove client {}, "
            "not proven. {}", a.client, a.bssid, why, dot11_ids::saenguine_url, a.client,
            ids_fcs_text(in_pack.get()));

    alertracker->raise_alert(alert_clientremoval_ref, in_pack.get(),
            dot11info->bssid_mac, dot11info->source_mac,
            dot11info->dest_mac, dot11info->other_mac,
            dot11info->channel, al);
}

void kis_80211_phy::raise_sae_assoc_nomfp(const std::shared_ptr<kis_packet>& in_pack,
        const dot11_packinfo *dot11info, const dot11_pending_alert::entry& a) {
    using dot11_ids::sae_nomfp_fault;

    if (!alertracker->potential_alert(alert_saeassocnomfp_ref))
        return;

    std::string what;
    switch (static_cast<sae_nomfp_fault>(a.reason)) {
        case sae_nomfp_fault::one_akm:
            what = fmt::format("selecting SAE without management frame protection capability (MFPC "
                    "clear), and the network's last cleanly parsed beacon says it {}.", (a.flags & pending_bss_mfpr) ?
                    "requires management frame protection, so no client may join without it" :
                    "allows only SAE and OWE, and WPA3 requires SAE clients to use management frame protection");
            break;
        case sae_nomfp_fault::none:
            break;
    }

    if (what.empty())
        return;

    auto al = censor::format("Station {} sent network {} {} request {}  A non-compliant request like "
            "this is the first step of the published zero-PMK attack: MediaTek's mt_wifi driver "
            "refuses it but keeps SAE on the station's record (SAEnguine, {}; PiSKuit, {}).  Likely "
            "an attack, not proven. {}", a.client, a.bssid,
            (a.flags & pending_reassoc) ? "a reassociation" : "an association", what,
            dot11_ids::saenguine_url, dot11_ids::piskuit_url, ids_fcs_text(in_pack.get()));

    alertracker->raise_alert(alert_saeassocnomfp_ref, in_pack.get(),
            dot11info->bssid_mac, dot11info->source_mac,
            dot11info->dest_mac, dot11info->other_mac,
            dot11info->channel, al);
}

void kis_80211_phy::raise_sae_open_login(const std::shared_ptr<kis_packet>& in_pack,
        const dot11_packinfo *dot11info, const dot11_pending_alert::entry& a) {
    if (!alertracker->potential_alert(alert_saeopenlogin_ref))
        return;

    // a.reason: whole seconds
    const std::string before = !(a.flags & pending_sae_before) ? std::string() :
        a.reason == 0 ? std::string("  An SAE authentication with the station came under 1 s before the "
                "open system authentication.") :
        fmt::format("  An SAE authentication with the station came {} s before the open system "
                "authentication.", a.reason);

    auto al = censor::format("Station {} sent network {} {} request selecting SAE alone with no PMKID "
            "{} ms after open system authentication, with no SAE authentication frame from the station, "
            "no SAE confirm from the access point and no request naming a PMKID between them; a real "
            "SAE client authenticates with SAE or names a cached PMKSA.{}  MediaTek's mt_wifi driver admits such a login with an all-zero PMK "
            "once an earlier SAE exchange left SAE on the station's record (PiSKuit, {}; SAEnguine, "
            "{}).  Likely a zero-PMK login attempt, not proven. {}", a.client, a.bssid,
            (a.flags & pending_reassoc) ? "a reassociation" : "an association", a.number, before,
            dot11_ids::piskuit_url, dot11_ids::saenguine_url, ids_fcs_text(in_pack.get()));

    alertracker->raise_alert(alert_saeopenlogin_ref, in_pack.get(),
            dot11info->bssid_mac, dot11info->source_mac,
            dot11info->dest_mac, dot11info->other_mac,
            dot11info->channel, al,
            a.weaker ? kis_alert_severity::medium : kis_alert_severity::high);
}

void kis_80211_phy::note_adhoc_conflict_role(dot11_packinfo *dot11info, dot11_adhoc_conflict::role seen) {
    const auto c = dot11_adhoc_conflict::observe(dot11info->bssid_dot11->adhoc_conflict_role, seen);

    if (c != dot11_adhoc_conflict::change::none)
        queue_pending_alert(dot11info, {dot11_pending_alert::kind::adhoc_conflict, dot11info->bssid_mac,
                dot11info->source_mac, static_cast<uint8_t>(c)});
}

void kis_80211_phy::raise_adhoc_conflict(const std::shared_ptr<kis_packet>& in_pack,
        const dot11_packinfo *dot11info, const dot11_pending_alert::entry& a) {
    if (!alertracker->potential_alert(alert_adhoc_ref))
        return;

    const bool to_ap = static_cast<dot11_adhoc_conflict::change>(a.reason) ==
        dot11_adhoc_conflict::change::adhoc_to_ap;

    auto al = censor::format("IEEE80211 network BSSID {} switched from {} to {}; a BSSID seen in "
            "both roles may indicate spoofing or an 'evil twin' attack", a.bssid,
            to_ap ? "ad-hoc" : "access point",
            to_ap ? "access point" : "ad-hoc");

    alertracker->raise_alert(alert_adhoc_ref, in_pack.get(),
            dot11info->bssid_mac, dot11info->source_mac,
            dot11info->dest_mac, dot11info->other_mac,
            dot11info->channel, al);
}

void kis_80211_phy::raise_assoc_ssid_mismatch(const std::shared_ptr<kis_packet>& in_pack,
        const dot11_packinfo *dot11info, const dot11_pending_alert::entry& a) {
    if (!alertracker->potential_alert(alert_assocssidmismatch_ref))
        return;

    const std::string_view other_bss = (a.flags & pending_other_bss) ?
        "  The station has been seen with another BSSID." : "";
    const std::string_view first_frame = (a.flags & pending_first_frame) ?
        "  Kismet had no record of the station with this BSSID before the request." : "";

    // a.reason: the element named, 0 first or 1 last; a.number: SSID elements in the request
    const auto& e = dot11info->ids_ssid[a.reason < dot11info->ids_ssid.size() ? a.reason : 0];
    const std::string_view quote = e.name == dot11_ids::assoc_ssid_name::named ? "'" : "";
    const std::string count = a.number > 1 ?
        fmt::format(" in the {} of its {} SSID elements", a.reason == 0 ? "first" : "last", a.number) :
        std::string();

    auto al = censor::format("Station {} sent network {} {} request naming SSID {}{}{}{}{}, which the "
            "network's beacons and probe responses never named.{}{}  MediaTek's mt_wifi driver, and "
            "hostapd, remove a station named in such a request from the access point's other network "
            "it is associated with, even one using management frame protection (PiSKuit, {}).  A "
            "client with a stale profile sends these too.  Likely an attempt to remove client {} "
            "from another network of this access point, not proven. {}", a.client, a.bssid,
            (a.flags & pending_reassoc) ? "a reassociation" : "an association",
            quote, censor::ssid(e.text), quote, dot11_ids::assoc_ssid_label(e.name), count, other_bss, first_frame, dot11_ids::piskuit_url, a.client,
            ids_fcs_text(in_pack.get()));

    alertracker->raise_alert(alert_assocssidmismatch_ref, in_pack.get(),
            dot11info->bssid_mac, dot11info->source_mac,
            dot11info->dest_mac, dot11info->other_mac,
            dot11info->channel, al);
}

// Lock order: device pair lock (held by process_client) -> holders mutex, taken only when a
// client gets a history; the client cap is a lock-free atomic, and the cap message and the
// reclaim run from the timer
void kis_80211_phy::update_rate_history(const std::shared_ptr<kis_tracked_device_base>& bssiddev,
        const std::shared_ptr<kis_tracked_device_base>& clientdev,
        const std::shared_ptr<dot11_tracked_device>& clientdot11,
        const std::shared_ptr<kis_packet>& in_pack,
        const std::shared_ptr<dot11_packinfo>& dot11info) {
    dot11_rate_frame f;
    f.distrib = dot11info->distrib;
    f.type = dot11info->type;
    f.subtype = dot11info->subtype;
    f.retry = dot11info->retry != 0;
    f.source = dot11info->source_mac;
    f.dest = dot11info->dest_mac;
    f.bssid = dot11info->bssid_mac;

    const auto dir = dot11_rate_direction(f, clientdev->get_macaddr(), bssiddev->get_macaddr());

    if (dir == dot11_rate_dir::none)
        return;

    const auto& rate = in_pack->signal_info.phy_rate;
    const int64_t ts = in_pack->ts.tv_sec;
    const int64_t now = Globalreg::globalreg->last_tv_sec;

    auto summary = clientdot11->rate_summary_if_any();
    auto state = summary != nullptr ? summary->get_state() : nullptr;

    if (state == nullptr) {
        // A frame add() would refuse never takes a cap slot
        if (!dot11_rate_allocates(rate) || !dot11_rate_history::time_ok(ts, now))
            return;

        auto token = dot11_rate_cap_token::acquire(dot11_rate_clients(), rate_history_max_clients);

        if (!token) {
            for (auto flag : {&rate_history_refused, &rate_history_refused_unlogged, &rate_history_refused_reclaim}) {
                if (!flag->load(std::memory_order_relaxed))
                    flag->store(true, std::memory_order_relaxed);
            }
            return;
        }

        auto new_state = std::make_unique<dot11_rate_state>(std::move(*token));

        // A full list prunes inline, at most once per cap new histories
        {
            kis_lock_guard<kis_mutex> lk(rate_history_holders_mutex, "dot11 rate history holders add");
            rate_history_holders.add(clientdev->get_key(), new_state->activity);
        }

        auto created = clientdot11->get_rate_summary();

        // The state and its slot go back if the summary can't be made; its entry is pruned
        if (created == nullptr)
            return;

        created->set_state(std::move(new_state));
        summary = created.get();
        state = summary->get_state();
    }

    if (state->add(dir, rate, ts, now) == dot11_rate_added::newest)
        summary->set_rate(dir, rate);
}

void kis_80211_phy::register_rate_history() {
    auto reg = [this](const std::string& name, auto builder, const std::string& desc) {
        return entrytracker->register_field("dot11.rate_history." + name, std::move(builder), desc);
    };

    using u8 = tracker_element_uint8;
    using u64 = tracker_element_uint64;
    using map = tracker_element_map;
    using vec = tracker_element_vector_double;

    auto& ids = rate_history_fields;

    ids.server_time = reg("server_time", tracker_element_factory<u64>(), "server time of the request");
    ids.uplink = reg("uplink", tracker_element_factory<map>(), "data frames sent by the client to its access point");
    ids.downlink = reg("downlink", tracker_element_factory<map>(), "data frames sent by the access point to the client");
    ids.last_time = reg("last_time", tracker_element_factory<u64>(), "capture time of the newest counted frame");
    ids.minute = reg("minute", tracker_element_factory<map>(),
            "the last hour, by minute; frames arriving out of order count in their own minute, but the most "
            "common rate of a minute that took frames after it closed may be approximate");
    ids.hour = reg("hour", tracker_element_factory<map>(),
            "the last day, by hour; frames arriving out of order count in their own hour, but the most "
            "common rate of an hour that took frames after it closed may be approximate");
    ids.late = reg("late", tracker_element_factory<u64>(),
            "frames dropped for a capture time in an hour before the last day of hours (about a day before "
            "the newest counted frame), such as from a sensor whose clock is that far behind another's");
    ids.future = reg("future", tracker_element_factory<u64>(),
            "frames dropped for a capture time more than 5 minutes past the server's clock");
    ids.invalid = reg("invalid", tracker_element_factory<u64>(),
            "frames dropped for a capture time at or before 2000-01-01");
    ids.unrated = reg("unrated", tracker_element_factory<u64>(),
            "frames with no computable rate (unknown or reserved MCS, more than one user)");

    auto& s = ids.series;
    s.start = reg("start", tracker_element_factory<u64>(), "capture time of the first bucket");
    s.step = reg("step", tracker_element_factory<u64>(), "seconds per bucket");
    s.frames = reg("frames", tracker_element_factory<vec>(), "frames per bucket, oldest first");
    s.mean_kbps = reg("mean_kbps", tracker_element_factory<vec>(), "mean PHY rate (kbps) per bucket");
    s.max_kbps = reg("max_kbps", tracker_element_factory<vec>(), "highest PHY rate (kbps) per bucket");
    s.mode = reg("mode", tracker_element_factory<vec>(),
            "most common PHY per bucket: 0 none, 1 legacy, 2 HT, 3 VHT, 4 HE, 5 EHT, 6 S1G");
    s.mcs = reg("mcs", tracker_element_factory<vec>(), "MCS of the most common rate per bucket");
    s.nss = reg("nss", tracker_element_factory<vec>(), "spatial streams of the most common rate per bucket");
    s.bw_mhz = reg("bw_mhz", tracker_element_factory<vec>(),
            "channel width (MHz) of the most common rate per bucket, 0 unknown");
    s.ru_code = reg("ru_code", tracker_element_factory<vec>(),
            "HE / EHT resource unit of the most common rate per bucket, 0 the whole channel");
    s.gi_ns = reg("gi_ns", tracker_element_factory<vec>(), "guard interval (ns) of the most common rate per bucket");

    ids.enabled = reg("enabled", tracker_element_factory<u8>(), "client rate history is turned on");
    ids.clients = reg("clients", tracker_element_factory<u64>(), "clients with a rate history");
    ids.max_clients = reg("max_clients", tracker_element_factory<u64>(), "most clients given a rate history");
    ids.cap_reached = reg("cap_reached", tracker_element_factory<u8>(),
            "a client was refused a rate history because the maximum was reached, since the server started");
    ids.evicted = reg("evicted", tracker_element_factory<u64>(),
            "rate histories freed from the least recently active clients to make room for new ones, "
            "since the server started");

    auto httpd = Globalreg::fetch_mandatory_global_as<kis_net_beast_httpd>();

    httpd->register_route("/phy/phy80211/by-key/:key/rate_history", {"GET", "POST"}, httpd->RO_ROLE, {},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection> con) {
                    return rate_history_endpoint(con);
                }));

    httpd->register_route("/phy/phy80211/rate_history/status", {"GET", "POST"}, httpd->RO_ROLE, {},
            std::make_shared<kis_net_web_tracked_endpoint>(
                [this](std::shared_ptr<kis_net_beast_httpd_connection>) {
                    return rate_history_status();
                }));

    if (rate_history)
        rate_history_timer = timetracker->register_timer(SERVER_TIMESLICES_SEC * 60, NULL, 1, this);
}

std::shared_ptr<tracker_element_map> kis_80211_phy::rate_history_direction(int id, const dot11_rate_history& h) {
    const auto& ids = rate_history_fields;
    const auto& s = ids.series;

    auto ret = std::make_shared<tracker_element_map>(id);

    ret->insert(std::make_shared<tracker_element_uint64>(ids.last_time, h.get_last_time()));
    ret->insert(std::make_shared<tracker_element_uint64>(ids.late, h.get_late()));
    ret->insert(std::make_shared<tracker_element_uint64>(ids.future, h.get_future()));
    ret->insert(std::make_shared<tracker_element_uint64>(ids.invalid, h.get_invalid()));
    ret->insert(std::make_shared<tracker_element_uint64>(ids.unrated, h.get_unrated()));

    const auto v = h.view();

    auto series = [&](int sid, uint64_t start, uint64_t step, const auto& buckets) {
        auto m = std::make_shared<tracker_element_map>(sid);

        m->insert(std::make_shared<tracker_element_uint64>(s.start, start));
        m->insert(std::make_shared<tracker_element_uint64>(s.step, step));

        auto frames = std::make_shared<tracker_element_vector_double>(s.frames);
        auto mean = std::make_shared<tracker_element_vector_double>(s.mean_kbps);
        auto max = std::make_shared<tracker_element_vector_double>(s.max_kbps);
        auto mode = std::make_shared<tracker_element_vector_double>(s.mode);
        auto mcs = std::make_shared<tracker_element_vector_double>(s.mcs);
        auto nss = std::make_shared<tracker_element_vector_double>(s.nss);
        auto bw = std::make_shared<tracker_element_vector_double>(s.bw_mhz);
        auto ru = std::make_shared<tracker_element_vector_double>(s.ru_code);
        auto gi = std::make_shared<tracker_element_vector_double>(s.gi_ns);

        for (auto& e : {frames, mean, max, mode, mcs, nss, bw, ru, gi})
            e->reserve(buckets.size());

        for (const auto& b : buckets) {
            // Empty buckets are all 0
            const auto r = b.frames != 0 ? dot11_rate_unkey(b.modal) : dot11_phy_rate{};

            frames->push_back(b.frames);
            mean->push_back(b.mean_kbps);
            max->push_back(b.max_kbps);
            mode->push_back(static_cast<double>(r.mode));
            mcs->push_back(r.mcs);
            nss->push_back(r.nss);
            bw->push_back(r.bw_mhz);
            ru->push_back(static_cast<double>(r.ru_code));
            gi->push_back(r.mode == dot11_phy_mode::none ? 0 : dot11_gi_ns(r.mode, r.gi_code));
        }

        for (auto& e : {frames, mean, max, mode, mcs, nss, bw, ru, gi})
            m->insert(e);

        ret->insert(m);
    };

    series(ids.minute, v.minute_start, dot11_rate_history::minute_s, v.minutes);
    series(ids.hour, v.hour_start, dot11_rate_history::hour_s, v.hours);

    return ret;
}

std::shared_ptr<tracker_element> kis_80211_phy::rate_history_endpoint(std::shared_ptr<kis_net_beast_httpd_connection> con) {
    auto ret = std::make_shared<tracker_element_map>();

    const auto key = [&con]() -> std::optional<device_key> {
        try {
            return string_to_n<device_key>(con->uri_params()[":key"]);
        } catch (const std::exception&) {
            return std::nullopt;
        }
    }();

    if (!key || key->get_error()) {
        con->set_status(400);
        return ret;
    }

    auto dev = devicetracker->fetch_device(*key);

    if (dev == nullptr) {
        con->set_status(404);
        return ret;
    }

    // Copied under the device's shared lock; the views are built after releasing it
    dot11_rate_history uplink, downlink;

    {
        kis_device_lock dlk(dev, true);

        auto dot11 = dev->get_sub_as<dot11_tracked_device>(dot11_device_entry_id);

        if (dot11 == nullptr)
            return ret;

        const auto summary = dot11->rate_summary_if_any();
        const auto state = summary != nullptr ? summary->get_state() : nullptr;

        if (state == nullptr)
            return ret;

        uplink = state->uplink;
        downlink = state->downlink;
    }

    ret->insert(std::make_shared<tracker_element_uint64>(rate_history_fields.server_time,
                static_cast<uint64_t>(Globalreg::globalreg->last_tv_sec)));
    ret->insert(rate_history_direction(rate_history_fields.uplink, uplink));
    ret->insert(rate_history_direction(rate_history_fields.downlink, downlink));

    return ret;
}

std::shared_ptr<tracker_element> kis_80211_phy::rate_history_status() {
    const auto& ids = rate_history_fields;

    auto ret = std::make_shared<tracker_element_map>();

    ret->insert(std::make_shared<tracker_element_uint8>(ids.enabled, rate_history));
    ret->insert(std::make_shared<tracker_element_uint64>(ids.clients,
                dot11_rate_clients().load(std::memory_order_relaxed)));
    ret->insert(std::make_shared<tracker_element_uint64>(ids.max_clients, rate_history ? rate_history_max_clients : 0));
    ret->insert(std::make_shared<tracker_element_uint8>(ids.cap_reached,
                rate_history_refused.load(std::memory_order_relaxed)));
    ret->insert(std::make_shared<tracker_element_uint64>(ids.evicted,
                rate_history_evicted.load(std::memory_order_relaxed)));

    return ret;
}

// Lock order: holders mutex alone, then each victim's device lock alone; fetch_device takes the
// device list lock with neither held
void kis_80211_phy::reclaim_rate_history() {
    const bool refused = rate_history_refused_reclaim.exchange(false, std::memory_order_relaxed);
    const auto cap = rate_history_max_clients;

    std::vector<dot11_rate_holders<device_key>::entry> victims;

    {
        kis_lock_guard<kis_mutex> lk(rate_history_holders_mutex, "dot11 rate history reclaim");

        rate_history_holders.prune();

        const auto n = dot11_rate_reclaim::to_free(refused, dot11_rate_clients().load(std::memory_order_relaxed), cap);

        if (n == 0)
            return;

        victims = rate_history_holders.oldest(n);
    }

    uint64_t evicted = 0;

    for (const auto& v : victims) {
        auto dev = devicetracker->fetch_device(v.key);

        if (dev == nullptr)
            continue;

        // Freed after the device lock is released
        std::unique_ptr<dot11_rate_state> freed;

        {
            kis_device_lock dlk(dev, false);

            auto dot11 = dev->get_sub_as<dot11_tracked_device>(dot11_device_entry_id);

            if (dot11 == nullptr)
                continue;

            auto summary = dot11->rate_summary_if_any();

            // Only the history this entry was made for; the key may name a newer device
            if (summary == nullptr || summary->get_state() == nullptr ||
                    summary->get_state()->activity != v.activity)
                continue;

            freed = summary->take_state();
        }

        evicted++;
    }

    if (evicted != 0)
        rate_history_evicted.fetch_add(evicted, std::memory_order_relaxed);
}

void kis_80211_phy::process_broadcast_dhcp_lease(const std::shared_ptr<dot11_packinfo>& dot11info,
        const std::shared_ptr<kis_data_packinfo>& pack_datainfo) {
    if (pack_datainfo == nullptr ||
            (pack_datainfo->proto != proto_dhcp_offer && pack_datainfo->proto != proto_dhcp_ack))
        return;

    // Unicast offers and ACKs are matched in process_client
    if (!dot11info->dest_mac.bitwise_and(Globalreg::globalreg->multicast_mac))
        return;

    const auto& chaddr = pack_datainfo->dhcp_chaddr;

    if (chaddr == Globalreg::globalreg->empty_mac ||
            chaddr.bitwise_and(Globalreg::globalreg->multicast_mac) ||
            chaddr == dot11info->source_mac || chaddr == dot11info->bssid_mac ||
            !dhcp_lease_from_ds(dot11info, chaddr))
        return;

    // Only a device that's already a client of this BSS; a forged chaddr never creates a
    // device or an association
    auto dev = devicetracker->fetch_device(device_key(fetch_phyname_hash(), chaddr));

    if (dev == nullptr)
        return;

    kis_device_lock lk(dev, false);

    auto d11 = dev->get_sub_as<dot11_tracked_device>(dot11_device_entry_id);

    if (d11 == nullptr || !d11->has_client_map())
        return;

    auto client_map = d11->get_tracker_client_map();
    auto cmi = client_map->find(dot11info->bssid_mac);

    if (cmi == client_map->end() || cmi->second == nullptr)
        return;

    apply_dhcp_lease(std::static_pointer_cast<dot11_client>(cmi->second), pack_datainfo);
}

void kis_80211_phy::process_wpa_handshake(const std::shared_ptr<kis_tracked_device_base>& bssid_dev,
        const std::shared_ptr<dot11_tracked_device>& bssid_dot11,
        const std::shared_ptr<kis_tracked_device_base>& dest_dev,
        const std::shared_ptr<dot11_tracked_device>& dest_dot11,
        const std::shared_ptr<kis_packet>& in_pack,
        const std::shared_ptr<dot11_packinfo>& dot11info) {

    std::shared_ptr<dot11_tracked_eapol> eapol =
        packet_dot11_eapol_handshake(in_pack.get(), bssid_dot11.get());

    if (eapol == NULL)
        return;

    if (!keep_eapol_packets)
        return;

    if (bssid_dev == nullptr || dest_dev == nullptr)
        return;

    // Handshake state spans the AP's key map and the client's nonces
    kis_device_pair_lock plk(bssid_dev, dest_dev);

    // We want to start looking for the next advertised ssid
    bssid_dot11->set_snap_next_beacon(true);

    auto bssid_map(bssid_dot11->get_wpa_key_map());

    // Do we have a pmkid and need one?  set the pmkid packet.
    if (bssid_dot11->get_pmkid_needed() &&
            eapol->get_rsnpmkid_bytes().length() == dot11_ie_221_rsn_pmkid::pmkid_len()) {
        auto pmkid_packet = bssid_dot11->get_pmkid_packet();
        pmkid_packet->copy_packet(eapol->get_eapol_packet());
    }

    // Start doing something smart here about eliminating
    // records - we want to do our best to keep a 1, 2, 3, 4
    // handshake sequence, so find out what duplicates we have
    // and eliminate the oldest one of them if we need to
    uint8_t keymask = 0;

    auto bssid_vec_i = bssid_map->find(dest_dev->get_macaddr());
    auto bssid_vec = std::shared_ptr<tracker_element_vector>();

    if (bssid_vec_i == bssid_map->end()) {
        bssid_vec = Globalreg::new_from_pool<tracker_element_vector>();
        bssid_map->insert(std::make_pair(dest_dev->get_macaddr(), bssid_vec));
    } else {
        bssid_vec = std::static_pointer_cast<tracker_element_vector>(bssid_vec_i->second);
    }

    if (bssid_vec->size() > 16) {
        for (tracker_element_vector::iterator kvi = bssid_vec->begin();
                kvi != bssid_vec->end(); ++kvi) {
            auto ke = static_cast<dot11_tracked_eapol *>((*kvi).get());

            uint8_t knum = (1 << ke->get_eapol_msg_num());

            // If this is a duplicate handshake number, we can get
            // rid of this one
            if ((keymask & knum) == knum) {
                bssid_vec->erase(kvi);
                break;
            }

            // Otherwise put this key in the keymask
            keymask |= knum;
        }
    }

    bssid_vec->push_back(eapol);

    // Calculate the key mask of seen handshake keys
    keymask = 0;
    for (const auto& kvi : *bssid_vec) {
        keymask |= (1 << static_cast<dot11_tracked_eapol *>(kvi.get())->get_eapol_msg_num());
    }


    auto evt = eventbus->get_eventbus_event(dot11_wpa_handshake_event);
    evt->get_event_content()->insert(dot11_wpa_handshake_event_base, bssid_dev);
    evt->get_event_content()->insert(dot11_wpa_handshake_event_dot11, bssid_dot11);
    eventbus->publish(evt);

    // Look for replays against the target (which might be the bssid, or might
    // be a client, depending on the direction); we track the EAPOL records per
    // destination in the destination device record
    bool dupe_nonce = false;
    bool new_nonce = true;

    // Look for replay attacks; only compare non-zero nonces
    if (eapol->get_eapol_msg_num() == 3 &&
            eapol->get_eapol_nonce_bytes().find_first_not_of(std::string("\x00", 1)) !=
            std::string::npos) {
        dupe_nonce = false;
        new_nonce = true;

        for (const auto& i : *(dest_dot11->get_wpa_nonce_vec())) {
            auto nonce = static_cast<dot11_tracked_nonce *>(i.get());

            // If the nonce strings match
            if (nonce->get_eapol_nonce_bytes() == eapol->get_eapol_nonce_bytes()) {
                new_nonce = false;

                if (eapol->get_eapol_replay_counter() <=
                        nonce->get_eapol_replay_counter()) {

                    // Is it an earlier (or equal) replay counter? Then we
                    // have a problem; inspect the timestamp
                    double tdif =
                        eapol->get_eapol_time() -
                        nonce->get_eapol_time();

                    // Retries should fall w/in this range
                    if (tdif > 1.0f || tdif < -1.0f)
                        dupe_nonce = true;
                } else {
                    // Otherwise increment the replay counter we record
                    // for this nonce
                    nonce->set_eapol_replay_counter(eapol->get_eapol_replay_counter());
                }
                break;
            }
        }

        if (!dupe_nonce) {
            if (new_nonce) {
                std::shared_ptr<dot11_tracked_nonce> n =
                    dest_dot11->create_tracked_nonce();

                n->set_from_eapol(eapol);

                auto ev = dest_dot11->get_wpa_nonce_vec();

                // Limit the size of stored nonces
                if (ev->size() > 128)
                    ev->erase(ev->begin());

                ev->push_back(n);
            }
        } else if (dupe_nonce && !dot11info->retry) {
            std::stringstream ss;
            std::string nonce = eapol->get_eapol_nonce_bytes();

            for (size_t b = 0; b < nonce.length(); b++) {
                ss << std::uppercase << std::setfill('0') << std::setw(2) <<
                    std::hex << (int) (nonce[b] & 0xFF);
            }

            alertracker->raise_alert(alert_nonce_duplicate_ref, in_pack,
                    dot11info->bssid_mac, dot11info->source_mac,
                    dot11info->dest_mac, dot11info->other_mac,
                    dot11info->channel,
                    "WPA EAPOL RSN frame seen with a previously used nonce; "
                    "this may indicate a KRACK-style WPA attack (nonce: " +
                    ss.str() + ")");
        }
    } else if (eapol->get_eapol_msg_num() == 1 &&
            eapol->get_eapol_nonce_bytes().find_first_not_of(std::string("\x00", 1)) != std::string::npos) {
        // Don't compare zero nonces
        auto eav = dest_dot11->get_wpa_anonce_vec();
        dupe_nonce = false;
        new_nonce = true;

        for (const auto& i : *eav) {
            auto nonce = static_cast<dot11_tracked_nonce *>(i.get());

            // If the nonce strings match
            if (nonce->get_eapol_nonce_bytes() == eapol->get_eapol_nonce_bytes()) {
                new_nonce = false;

                if (eapol->get_eapol_replay_counter() <=
                        nonce->get_eapol_replay_counter()) {
                    // Is it an earlier (or equal) replay counter? Then we
                    // have a problem; inspect the retry and timestamp
                    if (dot11info->retry) {
                        double tdif =
                            eapol->get_eapol_time() -
                            nonce->get_eapol_time();

                        // Retries should fall w/in this range
                        if (tdif > 1.0f || tdif < -1.0f)
                            dupe_nonce = true;
                    } else {
                        // Otherwise duplicate w/ out retry is immediately bad
                        dupe_nonce = true;
                    }
                } else {
                    // Otherwise increment the replay counter
                    nonce->set_eapol_replay_counter(eapol->get_eapol_replay_counter());
                }
                break;
            }
        }

        if (!dupe_nonce) {
            if (new_nonce) {
                std::shared_ptr<dot11_tracked_nonce> n =
                    dest_dot11->create_tracked_nonce();

                n->set_from_eapol(eapol);

                // Limit the size of stored nonces
                if (eav->size() > 128)
                    eav->erase(eav->begin());

                eav->push_back(n);
            }
        } else if (dupe_nonce && !dot11info->retry){
            std::stringstream ss;
            std::string nonce = eapol->get_eapol_nonce_bytes();

            for (size_t b = 0; b < nonce.length(); b++) {
                ss << std::uppercase << std::setfill('0') << std::setw(2) <<
                    std::hex << (int) (nonce[b] & 0xFF);
            }

            alertracker->raise_alert(alert_nonce_duplicate_ref, in_pack,
                    dot11info->bssid_mac, dot11info->source_mac,
                    dot11info->dest_mac, dot11info->other_mac,
                    dot11info->channel,
                    "WPA EAPOL RSN frame seen with a previously used anonce; "
                    "this may indicate a KRACK-style WPA attack (anonce: " +
                    ss.str() + ")");
        }
    }
}

uint64_t kis_80211_phy::crypt_to_legacy_bitset(uint64_t cryptset) {
    uint64_t ret = 0;

    if (cryptset == dot11_crypt_general_open)
        return crypt_none;

    if (cryptset & dot11_crypt_general_wep) {
        if ((cryptset & dot11_crypt_pairwise_wep40) || (cryptset & dot11_crypt_group_wep40))
            return crypt_wep | crypt_wep40;
        if ((cryptset & dot11_crypt_pairwise_wep104) || (cryptset & dot11_crypt_group_wep104))
            return crypt_wep | crypt_wep104;
        return crypt_wep;
    }


    std::string WPAVER = "WPA";

    if (cryptset & dot11_crypt_general_wpa1)
        ret |= crypt_wpa | crypt_version_wpa;

    if (cryptset & dot11_crypt_general_wpa2)
        ret |= crypt_wpa | crypt_version_wpa2;

    if (cryptset & dot11_crypt_general_wpa3)
        ret |= crypt_wpa | crypt_version_wpa3;

    if ((cryptset & dot11_crypt_akm_psk) || (cryptset & dot11_crypt_akm_psk_ft) ||
            (cryptset & dot11_crypt_akm_psk_sha256) || (cryptset & dot11_crypt_akm_psk_sha384) ||
            (cryptset & dot11_crypt_akm_psk_sha384_ft))
        ret |= crypt_psk;

    if ((cryptset & dot11_crypt_akm_sae) || (cryptset & dot11_crypt_akm_sae_ft))
        ret |= crypt_sae;

    if (cryptset & dot11_crypt_general_unknown_suite)
        ret |= crypt_unknown_protected;

    if ((cryptset & dot11_crypt_akm_1x) ||
            (cryptset & dot11_crypt_akm_1x_ft) ||
            (cryptset & dot11_crypt_akm_1x_suiteb_sha256) ||
            (cryptset & dot11_crypt_akm_1x_suiteb_sha384))
        ret |= crypt_eap;

    if ((cryptset & dot11_crypt_akm_owe))
        ret |= crypt_wpa_owe;

    if (cryptset & dot11_crypt_eap_peap)
        ret |= crypt_peap;
    if (cryptset & dot11_crypt_eap_leap)
        ret |= crypt_leap;
    if (cryptset & dot11_crypt_eap_ttls)
        ret |= crypt_ttls;
    if (cryptset & dot11_crypt_eap_tls)
        ret |= crypt_tls;

    if ((cryptset & dot11_crypt_pairwise_tkip) || (cryptset & dot11_crypt_group_tkip))
        ret |= crypt_tkip;
    if ((cryptset & dot11_crypt_pairwise_ocb) || (cryptset & dot11_crypt_group_ocb))
        ret |= crypt_aes_ocb;
    if ((cryptset & dot11_crypt_pairwise_ccmp128) || (cryptset & dot11_crypt_group_ccmp128))
        ret |= crypt_aes_ccm;
    if ((cryptset & dot11_crypt_pairwise_ccmp256) || (cryptset & dot11_crypt_group_ccmp256))
        ret |= crypt_aes_ccm;

    return ret;
}

std::string kis_80211_phy::crypt_to_string(uint64_t cryptset) {
    std::string ret;

    if (cryptset == dot11_crypt_general_open)
        return "Open";

    if (cryptset & dot11_crypt_general_wep) {
        if ((cryptset & dot11_crypt_pairwise_wep40) || (cryptset & dot11_crypt_group_wep40))
            return "WEP40";
        if ((cryptset & dot11_crypt_pairwise_wep104) || (cryptset & dot11_crypt_group_wep104))
            return "WEP104";
        return "WEP";

    }

    std::string WPAVER = "WPA";

    if (cryptset & dot11_crypt_general_wpa1)
        WPAVER = "WPA1";

    if (cryptset & dot11_crypt_general_wpa2)
        WPAVER = "WPA2";

    if (cryptset & dot11_crypt_general_wpa3)
        WPAVER = "WPA3";

    if (cryptset & dot11_crypt_general_wpa)
        ret = string_append(ret, WPAVER);

    if (cryptset & dot11_crypt_akm_psk)
        ret = string_append(ret, fmt::format("{}-PSK", WPAVER));

    if (cryptset & dot11_crypt_akm_psk_ft)
        ret = string_append(ret, fmt::format("{}-PSK-FT", WPAVER));

    if (cryptset & dot11_crypt_akm_psk_sha256)
        ret = string_append(ret, fmt::format("{}-PSK-SHA256", WPAVER));

    if (cryptset & dot11_crypt_akm_psk_sha384)
        ret = string_append(ret, fmt::format("{}-PSK-SHA384", WPAVER));

    if (cryptset & dot11_crypt_akm_psk_sha384_ft)
        ret = string_append(ret, fmt::format("{}-PSK-SHA384-FT", WPAVER));

    if (cryptset & dot11_crypt_akm_sae)
        ret = string_append(ret, fmt::format("{}-SAE", WPAVER));

    if (cryptset & dot11_crypt_akm_sae_ft)
        ret = string_append(ret, fmt::format("{}-SAE-FT", WPAVER));

    if (cryptset & dot11_crypt_akm_tdls)
        ret = string_append(ret, fmt::format("{}-TDLS", WPAVER));

    if (cryptset & dot11_crypt_akm_ap_peer)
        ret = string_append(ret, fmt::format("{}-AP-PEER", WPAVER));

    if (cryptset & dot11_crypt_akm_fils_sha256)
        ret = string_append(ret, fmt::format("{}-FILS-SHA256", WPAVER));

    if (cryptset & dot11_crypt_akm_fils_sha256_ft)
        ret = string_append(ret, fmt::format("{}-FILS-SHA256-FT", WPAVER));

    if (cryptset & dot11_crypt_akm_fils_sha384)
        ret = string_append(ret, fmt::format("{}-FILS-SHA384", WPAVER));

    if (cryptset & dot11_crypt_akm_fils_sha384_ft)
        ret = string_append(ret, fmt::format("{}-FILS-SHA384-FT", WPAVER));

    if (cryptset & dot11_crypt_akm_1x)
        ret = string_append(ret, "{}-EAP", WPAVER);

    if (cryptset & dot11_crypt_akm_1x_ft)
        ret = string_append(ret, "{}-EAP-FT", WPAVER);

    if (cryptset & dot11_crypt_akm_1x_suiteb_sha256)
        ret = string_append(ret, "{}-EAP-SUITEB-SHA256", WPAVER);

    if (cryptset & dot11_crypt_akm_1x_suiteb_sha384)
        ret = string_append(ret, "{}-EAP-SUITEB-SHA384", WPAVER);

    if (cryptset & dot11_crypt_akm_owe)
        ret = string_append(ret, fmt::format("{}-SAE", WPAVER));

    if (cryptset & dot11_crypt_eap_peap)
        ret = string_append(ret, fmt::format("{}-PEAP", WPAVER));
    if (cryptset & dot11_crypt_eap_leap)
        ret = string_append(ret, fmt::format("{}-LEAP", WPAVER));
    if (cryptset & dot11_crypt_eap_ttls)
        ret = string_append(ret, fmt::format("{}-TTLS", WPAVER));
    if (cryptset & dot11_crypt_eap_tls)
        ret = string_append(ret, fmt::format("{}-TLS", WPAVER));

    if ((cryptset & dot11_crypt_pairwise_tkip) || (cryptset & dot11_crypt_group_tkip))
        ret = string_append(ret, "TKIP");
    if ((cryptset & dot11_crypt_pairwise_ocb) || (cryptset & dot11_crypt_group_ocb))
        ret = string_append(ret, "AES-OCB");
    if ((cryptset & dot11_crypt_pairwise_ccmp128) || (cryptset & dot11_crypt_group_ccmp128))
        ret = string_append(ret, "AES-CCMP");
    if ((cryptset & dot11_crypt_pairwise_bip_cmac128) || (cryptset & dot11_crypt_group_bip_cmac128))
        ret = string_append(ret, "AES-BIP-CMAC128");
    if ((cryptset & dot11_crypt_pairwise_gcmp128) || (cryptset & dot11_crypt_group_gcmp128))
        ret = string_append(ret, "AES-GCMP128");
    if ((cryptset & dot11_crypt_pairwise_gcmp256) || (cryptset & dot11_crypt_group_gcmp256))
        ret = string_append(ret, "AES-GCMP256");
    if ((cryptset & dot11_crypt_pairwise_ccmp256) || (cryptset & dot11_crypt_group_ccmp256))
        ret = string_append(ret, "AES-CCMP256");
    if ((cryptset & dot11_crypt_pairwise_bip_gmac128) || (cryptset & dot11_crypt_group_bip_gmac128))
        ret = string_append(ret, "AES-BIP-GMAC128");
    if ((cryptset & dot11_crypt_pairwise_bip_gmac256) || (cryptset & dot11_crypt_group_bip_gmac256))
        ret = string_append(ret, "AES-BIP-GMAC256");
    if ((cryptset & dot11_crypt_pairwise_bip_cmac256) || (cryptset & dot11_crypt_group_bip_cmac256))
        ret = string_append(ret, "AES-BIP-CMAC256");

    if (cryptset & dot11_crypt_general_unknown_suite)
        ret = string_append(ret, "UNKNOWN-SUITE");

    return ret;
}

std::string kis_80211_phy::crypt_to_simple_string(uint64_t cryptset) {
    std::string ret;

    if (cryptset == dot11_crypt_general_open)
        return "Open";

    if (cryptset & dot11_crypt_general_wep) {
        if ((cryptset & dot11_crypt_pairwise_wep40) || (cryptset & dot11_crypt_group_wep40))
            return "WEP40";
        if ((cryptset & dot11_crypt_pairwise_wep104) || (cryptset & dot11_crypt_group_wep104))
            return "WEP104";
        return "WEP";

    }

    std::string WPAVER = "WPA";

    if (cryptset & dot11_crypt_general_wpa1)
        WPAVER = "WPA1";

    if (cryptset & dot11_crypt_general_wpa2)
        WPAVER = "WPA2";

    if (cryptset & dot11_crypt_general_wpa3)
        WPAVER = "WPA3";

    if (cryptset & dot11_crypt_general_wpa)
        ret = string_append(ret, WPAVER);

    if (cryptset & dot11_crypt_akm_psk)
        ret = string_append(ret, fmt::format("{}-PSK", WPAVER));

    if (cryptset & dot11_crypt_akm_psk_ft)
        ret = string_append(ret, fmt::format("{}-PSK", WPAVER));

    if (cryptset & dot11_crypt_akm_psk_sha256)
        ret = string_append(ret, fmt::format("{}-PSK", WPAVER));

    if (cryptset & dot11_crypt_akm_psk_sha384)
        ret = string_append(ret, fmt::format("{}-PSK", WPAVER));

    if (cryptset & dot11_crypt_akm_psk_sha384_ft)
        ret = string_append(ret, fmt::format("{}-PSK", WPAVER));

    if (cryptset & dot11_crypt_akm_sae)
        ret = string_append(ret, fmt::format("{}-SAE", WPAVER));

    if (cryptset & dot11_crypt_akm_sae_ft)
        ret = string_append(ret, fmt::format("{}-SAE", WPAVER));

    if (cryptset & dot11_crypt_akm_tdls)
        ret = string_append(ret, fmt::format("{}-TDLS", WPAVER));

    if (cryptset & dot11_crypt_akm_ap_peer)
        ret = string_append(ret, fmt::format("{}-AP-PEER", WPAVER));

    if (cryptset & dot11_crypt_akm_fils_sha256)
        ret = string_append(ret, fmt::format("{}-FILS", WPAVER));

    if (cryptset & dot11_crypt_akm_fils_sha256_ft)
        ret = string_append(ret, fmt::format("{}-FILS", WPAVER));

    if (cryptset & dot11_crypt_akm_fils_sha384)
        ret = string_append(ret, fmt::format("{}-FILS", WPAVER));

    if (cryptset & dot11_crypt_akm_fils_sha384_ft)
        ret = string_append(ret, fmt::format("{}-FILS", WPAVER));

    if (cryptset & dot11_crypt_akm_owe)
        ret = string_append(ret, fmt::format("{}-SAE", WPAVER));

    if (cryptset & dot11_crypt_akm_1x)
        ret = string_append(ret, fmt::format("{}-EAP", WPAVER));

    if (cryptset & dot11_crypt_akm_1x_ft)
        ret = string_append(ret, fmt::format("{}-EAP-FT", WPAVER));

    if (cryptset & dot11_crypt_akm_1x_suiteb_sha256)
        ret = string_append(ret, fmt::format("{}-EAP-SUITEB-SHA256", WPAVER));

    if (cryptset & dot11_crypt_akm_1x_suiteb_sha384)
        ret = string_append(ret, fmt::format("{}-EAP-SUITEB-SHA384", WPAVER));

    if (cryptset & dot11_crypt_eap_peap)
        ret = string_append(ret, fmt::format("{}-PEAP", WPAVER));
    if (cryptset & dot11_crypt_eap_leap)
        ret = string_append(ret, fmt::format("{}-LEAP", WPAVER));
    if (cryptset & dot11_crypt_eap_ttls)
        ret = string_append(ret, fmt::format("{}-TTLS", WPAVER));
    if (cryptset & dot11_crypt_eap_tls)
        ret = string_append(ret, fmt::format("{}-TLS", WPAVER));

    /*
    if (cryptset & crypt_wpa_migmode)
        ret = string_append(ret, "WPA-MIGRATION");
    */

    if ((cryptset & dot11_crypt_pairwise_tkip) || (cryptset & dot11_crypt_group_tkip))
        ret = string_append(ret, "TKIP");
    if ((cryptset & dot11_crypt_pairwise_ocb) || (cryptset & dot11_crypt_group_ocb))
        ret = string_append(ret, "AES-OCB");
    if ((cryptset & dot11_crypt_pairwise_ccmp128) || (cryptset & dot11_crypt_group_ccmp128))
        ret = string_append(ret, "AES-CCMP");
    if ((cryptset & dot11_crypt_pairwise_bip_cmac128) || (cryptset & dot11_crypt_group_bip_cmac128))
        ret = string_append(ret, "AES-BIP-CMAC128");
    if ((cryptset & dot11_crypt_pairwise_gcmp128) || (cryptset & dot11_crypt_group_gcmp128))
        ret = string_append(ret, "AES-GCMP128");
    if ((cryptset & dot11_crypt_pairwise_gcmp256) || (cryptset & dot11_crypt_group_gcmp256))
        ret = string_append(ret, "AES-GCMP256");
    if ((cryptset & dot11_crypt_pairwise_ccmp256) || (cryptset & dot11_crypt_group_ccmp256))
        ret = string_append(ret, "AES-CCMP256");
    if ((cryptset & dot11_crypt_pairwise_bip_gmac128) || (cryptset & dot11_crypt_group_bip_gmac128))
        ret = string_append(ret, "AES-BIP-GMAC128");
    if ((cryptset & dot11_crypt_pairwise_bip_gmac256) || (cryptset & dot11_crypt_group_bip_gmac256))
        ret = string_append(ret, "AES-BIP-GMAC256");
    if ((cryptset & dot11_crypt_pairwise_bip_cmac256) || (cryptset & dot11_crypt_group_bip_cmac256))
        ret = string_append(ret, "AES-BIP-CMAC256");

    return ret;
}


void kis_80211_phy::generate_handshake_pcap(std::shared_ptr<kis_net_beast_httpd_connection> con,
        const std::shared_ptr<kis_tracked_device_base>& dev,
        const std::shared_ptr<dot11_tracked_device>& dot11dev,
        mac_addr target_mac, std::string mode) {

    // Hardcode the pcap header
    struct pcap_header {
        uint32_t magic = 0xa1b2c3d4;
        uint16_t vmajor = 2;
        uint16_t vminor = 4;
        int32_t offset = 0;
        uint32_t sigfigs = 0;
        uint32_t len = 8192;
        uint32_t dlt = KDLT_IEEE802_11;
    } hdr;

    // Hardcode the pcap packet header
    struct pcap_packet_header {
        uint32_t timeval_s;
        uint32_t timeval_us;
        uint32_t len;
        uint32_t caplen;
    } pkt_hdr;

    std::ostream stream(&con->response_stream());

    stream.write((const char *) &hdr, sizeof(hdr));

    kis_device_lock dev_lg(dev, true);


    /* Write the beacon */
    if (dot11dev->get_beacon_packet_present()) {
        auto packet = dot11dev->get_ssid_beacon_packet();

        pkt_hdr.timeval_s = packet->get_ts_sec();
        pkt_hdr.timeval_us = packet->get_ts_usec();

        pkt_hdr.len = packet->get_data()->length();
        pkt_hdr.caplen = pkt_hdr.len;

        stream.write((const char *) &pkt_hdr, sizeof(pkt_hdr));
        stream.write((const char *) packet->get_data()->get().data(), pkt_hdr.len);
    }

    if (mode == "handshake") {
        // Write all the handshakes
        if (dot11dev->has_wpa_key_map()) {
            const auto hsm = dot11dev->get_wpa_key_map();
            const auto hsi = hsm->find(target_mac);

            if (hsi != hsm->end()) {
                auto hsv = static_cast<tracker_element_vector *>(hsi->second.get());
                for (const auto& i : *(hsv)) {
                    auto eapol = static_cast<dot11_tracked_eapol *>(i.get());

                    auto packet = eapol->get_eapol_packet();

                    // Make a pcap header
                    pkt_hdr.timeval_s = packet->get_ts_sec();
                    pkt_hdr.timeval_us = packet->get_ts_usec();

                    pkt_hdr.len = packet->get_data()->length();
                    pkt_hdr.caplen = pkt_hdr.len;

                    stream.write((const char *) &pkt_hdr, sizeof(pkt_hdr));
                    stream.write((const char *) packet->get_data()->get().data(), pkt_hdr.len);
                }
            }
        }
    } else if (mode == "pmkid") {
        // Write just the pmkid
        if (dot11dev->get_pmkid_present()) {
            auto packet = dot11dev->get_pmkid_packet();

            pkt_hdr.timeval_s = packet->get_ts_sec();
            pkt_hdr.timeval_us = packet->get_ts_usec();

            pkt_hdr.len = packet->get_data()->length();
            pkt_hdr.caplen = pkt_hdr.len;

            stream.write((const char *) &pkt_hdr, sizeof(pkt_hdr));
            stream.write((const char *) packet->get_data()->get().data(), pkt_hdr.len);
        }
    }
}

class phy80211_devicetracker_expire_worker : public device_tracker_view_worker {
public:
    phy80211_devicetracker_expire_worker(int in_timeout, unsigned int in_packets, int entry_id) {
        dot11_device_entry_id = entry_id;
        timeout = in_timeout;
        packets = in_packets;
        devicetracker =
            Globalreg::fetch_mandatory_global_as<device_tracker>();
    }

    virtual ~phy80211_devicetracker_expire_worker() { }

    virtual bool match_device(std::shared_ptr<kis_tracked_device_base> device) override {
        auto dot11dev =
            device->get_sub_as<dot11_tracked_device>(dot11_device_entry_id);

        if (dot11dev == NULL) {
            return false;
        }

        if (dot11dev->has_advertised_ssid_map()) {
            auto adv_ssid_map = dot11dev->get_advertised_ssid_map();
            std::shared_ptr<dot11_advertised_ssid> ssid = NULL;

            // erase() moves the last entry into the erased slot and returns it, so it isn't
            // skipped and the scan doesn't restart
            for (auto itr = adv_ssid_map->begin(); itr != adv_ssid_map->end(); ) {
                // Always leave one
                if (adv_ssid_map->size() <= 1)
                    break;

                ssid = std::static_pointer_cast<dot11_advertised_ssid>(itr->second);

                if (Globalreg::globalreg->last_tv_sec - ssid->get_last_time() > timeout && device->get_packets() < packets) {
                    dot11dev->forget_cached_ssid(ssid.get());

                    itr = adv_ssid_map->erase(itr);
                    devicetracker->update_full_refresh();
                } else {
                    ++itr;
                }
            }
        }

        if (dot11dev->has_responded_ssid_map()) {
            auto resp_ssid_map = dot11dev->get_responded_ssid_map();
            std::shared_ptr<dot11_advertised_ssid> ssid = NULL;

            for (auto itr = resp_ssid_map->begin(); itr != resp_ssid_map->end(); ) {
                // Always leave one
                if (resp_ssid_map->size() <= 1)
                    break;

                ssid = std::static_pointer_cast<dot11_advertised_ssid>(itr->second);

                if (Globalreg::globalreg->last_tv_sec - ssid->get_last_time() > timeout && device->get_packets() < packets) {
                    dot11dev->forget_cached_ssid(ssid.get());

                    itr = resp_ssid_map->erase(itr);
                    devicetracker->update_full_refresh();
                } else {
                    ++itr;
                }
            }
        }

        if (dot11dev->has_probed_ssid_map()) {
            auto probe_map = dot11dev->get_probed_ssid_map();
            std::shared_ptr<dot11_probed_ssid> pssid = NULL;

            for (auto itr = probe_map->begin(); itr != probe_map->end(); ) {
                // Always leave one
                if (probe_map->size() <= 1)
                    break;

                pssid = std::static_pointer_cast<dot11_probed_ssid>(itr->second);

                if (Globalreg::globalreg->last_tv_sec - pssid->get_last_time() > timeout && device->get_packets() < packets) {
                    itr = probe_map->erase(itr);
                    devicetracker->update_full_refresh();
                } else {
                    ++itr;
                }
            }
        }

        if (dot11dev->has_client_map()) {
            auto client_map = dot11dev->get_client_map();
            std::shared_ptr<dot11_client> client = NULL;
            tracker_element_mac_map::iterator mac_itr;

            for (mac_itr = client_map->begin(); mac_itr != client_map->end(); ) {
                // Always leave one
                if (client_map->size() <= 1)
                    break;

                client = std::static_pointer_cast<dot11_client>(mac_itr->second);

                if (Globalreg::globalreg->last_tv_sec - client->get_last_time() > timeout && device->get_packets() < packets) {
                    mac_itr = client_map->erase(mac_itr);
                    devicetracker->update_full_refresh();
                } else {
                    ++mac_itr;
                }
            }
        }

        return false;
    }

protected:
    std::shared_ptr<device_tracker> devicetracker;
    int dot11_device_entry_id;
    int timeout;
    unsigned int packets;
};

int kis_80211_phy::timetracker_event(int eventid) {
    // Spawn a worker to handle this
    if (eventid == device_idle_timer) {
        phy80211_devicetracker_expire_worker worker(device_idle_expiration,
                device_idle_min_packets, dot11_device_entry_id);
        devicetracker->do_device_work(worker);
    }

    if (eventid == rate_history_timer)
        reclaim_rate_history();

    if (eventid == its_hazard_timer)
        its_hazard_tick();

    if (eventid == rate_history_timer && rate_history_refused_unlogged.load(std::memory_order_relaxed)) {
        const auto now = static_cast<time_t>(Globalreg::globalreg->last_tv_sec);

        if (rate_history_last_cap_log == 0 || now - rate_history_last_cap_log >= rate_history_cap_log_s) {
            rate_history_refused_unlogged.store(false, std::memory_order_relaxed);
            rate_history_last_cap_log = now;
            _MSG_INFO("Wi-Fi rate history (dot11.rate_history.enabled) reached its maximum of {} clients; "
                    "expiring the histories of the least recently active clients so new clients "
                    "get one.  Raise dot11.rate_history.max_clients to keep more.", rate_history_max_clients);
        }
    }

    if (eventid == pending_alert_timer) {
        const auto drops = pending_alert_drops.load(std::memory_order_relaxed);

        if (drops != pending_alert_drops_logged) {
            _MSG_ERROR("Wi-Fi dropped {} alerts because more were decided on one packet than "
                    "its queue of {} holds.",
                    drops - pending_alert_drops_logged, dot11_pending_alert::max_entries);
            pending_alert_drops_logged = drops;
        }

        log_owe_point_skips();
    }

    // Loop
    return 1;
}

void kis_80211_phy::log_owe_point_skips() {
    if (owe_point_checks == 0 || !owe_point_alert_live)
        return;

    const auto skips = owe_point_budgets.skipped_since_last();

    if (skips.empty())
        return;

    std::vector<std::string> labels;
    labels.reserve(skips.size());

    {
        kis_lock_guard<kis_mutex> lk(owe_point_labels_mutex, "kis_80211_phy log_owe_point_skips");
        for (const auto& s : skips)
            labels.push_back(owe_point_labels[s.slot]);
    }

    for (size_t i = 0; i < skips.size(); i++)
        _MSG_ERROR("{}", dot11_ids::owe_point_skip_text(skips[i], labels[i], owe_point_checks));
}

void kis_80211_phy::load_phy_storage(shared_tracker_element in_storage, shared_tracker_element in_device) {
    if (in_storage == NULL || in_device == NULL)
        return;

    if (in_storage->get_type() != tracker_type::tracker_map)
        return;

    auto in_map = static_cast<tracker_element_map *>(in_storage.get());

    // Does the imported record have dot11?
    auto d11devi = in_map->find(dot11_device_entry_id);

    // Adopt it into a dot11
    if (d11devi != in_map->end()) {
        if (d11devi->second->get_type() != tracker_type::tracker_map)
            return;

        auto d11dev =
            std::make_shared<dot11_tracked_device>(dot11_builder.get());

        in_map->insert(d11dev);
    }

    // The ITS station record, as stored
    auto itsi = in_map->find(its_device_entry_id);

    if (itsi != in_map->end() && itsi->second->get_type() == tracker_type::tracker_map &&
            in_device->get_type() == tracker_type::tracker_map) {
        auto station =
            std::make_shared<dot11_its_station>(its_device_entry_id,
                    std::static_pointer_cast<tracker_element_map>(itsi->second));

        static_cast<tracker_element_map *>(in_device.get())->insert(station);
    }
}

