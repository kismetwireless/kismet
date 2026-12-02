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

#ifndef __DHCP_NAME_H__
#define __DHCP_NAME_H__

// Device names from the hostname a client sends in DHCP: which name in a message is used,
// whether it's fit to show as a device name, and whether it replaces the one a device has.
// Names come from the wire unchanged, so they are refused, never trimmed or rewritten.
// No Kismet state, so the tests and fuzzers build it alone (with util.cc).

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace dhcp_name {

constexpr size_t max_len = 64;

// Packets dated further past the server clock than this never name a device, so one
// future-dated frame can't pin a name
constexpr int64_t max_future_skew_s = 60;

// Where the name came from, in rank order: within one packet second the higher one wins
enum class source : uint8_t {
    none = 0,
    linked_dhcp,    // a linked Ethernet record's DHCP name (entity linking); below the device's own
    dhcpv6_fqdn,    // DHCPv6 option 39, first label
    dhcp_fqdn,      // DHCPv4 option 81, first label
    dhcp_hostname,  // DHCPv4 option 12, whole
};

struct candidate {
    std::string_view name;
    source src = source::none;
    int64_t ts = 0;
};

// 1 to max_len bytes of well-formed, printable UTF-8 that isn't only spaces: no controls,
// DEL, C1, bidi or other format characters, invisible fillers, private use or noncharacters
bool usable(std::string_view name);

// Empty or only spaces, as a hidden SSID is: not a name, so it never replaces a DHCP name
bool blank(std::string_view name);

// Text before the first '.'; all of it when there's none
std::string_view first_label(std::string_view name);

// The name a client message gives: option 12 whole, else the first label of option 81, else
// of DHCPv6 option 39, whichever is usable first.  src is none when none is.
candidate pick(std::string_view hostname, std::string_view fqdn, std::string_view v6fqdn, int64_t ts);

// Packet seconds for a name, or 0 when the packet can't name anything: not after 1970, or
// dated more than max_future_skew_s past now.  libpcap sign-extends 32-bit seconds past 2038,
// which are put back first.
int64_t packet_time(int64_t tv_sec, int64_t now);

// Equal ignoring ASCII case
bool same_name(std::string_view a, std::string_view b);

// Byte order ignoring ASCII case: negative, 0 or positive
int compare_names(std::string_view a, std::string_view b);

enum class update : uint8_t {
    none = 0,   // keep the current name, source and time
    time,       // the same name from a later message: take its time and source, keep the spelling
    name,       // replace the name, source and time
};

// What a candidate does to a device's current DHCP name, independent of packet order: the
// newest packet wins; within one second the higher-ranked source, then the smaller name
// ignoring ASCII case.  Names equal ignoring case are one name.  cur_src none means the
// device has no DHCP name.
update decide(const candidate& c, std::string_view cur_name, source cur_src, int64_t cur_ts);

// A name from the device's own DHCP messages, not one inherited over a link
constexpr bool own_source(source s) {
    return s != source::none && s != source::linked_dhcp;
}

// A device's name as inheritance sees it.  real_name: a name the device gives itself or a phy
// set (has_real_name); src, name and ts describe its DHCP name when src isn't none.
struct name_state {
    bool real_name = false;
    source src = source::none;
    std::string_view name;
    int64_t ts = 0;
};

enum class inherit : uint8_t {
    none = 0,   // leave the Wi-Fi record's name alone
    set,        // take the linked record's name and time
    clear,      // drop the inherited name
};

// What a Wi-Fi record does with the DHCP name of the Ethernet record with its MAC.  wired_present:
// that record exists; link_ok: the two are linked strongly enough to share a name.  A real name
// is never touched.  An inherited name follows the Ethernet name, goes when the link no longer
// qualifies or the Ethernet record loses its DHCP name, and stays when the Ethernet record is
// gone.  Against the device's own DHCP name the newer time wins, the own name on a tie or when
// the names are the same.
inherit decide_inherit(const name_state& wifi, bool wired_present, const name_state& wired, bool link_ok);

// The name is a MAC address (12 hex digits, alone or grouped by ':', '-' or '.' as MACs are
// written) equal to mac, any case.  mac is written the same way, usually "AA:BB:CC:DD:EE:FF".
bool is_mac_name(std::string_view name, std::string_view mac);

// The name a device is listed under (kismet.device.base.commonname): the user name, else the
// device name from any source (a phy, DHCP or a linked record), else the MAC address
constexpr std::string_view common_name(std::string_view username, std::string_view devicename,
        std::string_view mac) {
    if (!username.empty())
        return username;
    if (!devicename.empty())
        return devicename;
    return mac;
}

}

#endif
