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

#ifndef __DATASOURCE_CATALOG_H__
#define __DATASOURCE_CATALOG_H__

#include "config.h"

#include <array>
#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

// The datasource types built into the server, for tools that can't link the builders
// (kismet_list_sources).  It copies each builder's type, helper binary, description and
// list_capable, in the order datasource_builtin.cc registers them; the server compares the two
// at startup and test/datasource_catalog/builtin_test does the same without a server.
// Plugin types are not listed.

struct datasource_catalog_entry {
    std::string_view type;
    std::string_view binary;        // Empty when the source runs in the server (mqtt)
    std::string_view description;
    bool list_capable;
};

#ifdef SYS_LINUX
inline constexpr bool datasource_catalog_linux = true;
#else
inline constexpr bool datasource_catalog_linux = false;
#endif

#ifdef SYS_OPENBSD
inline constexpr bool datasource_catalog_openbsd = true;
#else
inline constexpr bool datasource_catalog_openbsd = false;
#endif

#ifdef SYS_DARWIN
inline constexpr bool datasource_catalog_darwin = true;
#else
inline constexpr bool datasource_catalog_darwin = false;
#endif

inline constexpr std::array<datasource_catalog_entry, 36> datasource_catalog {{
    { "pcapfile", "kismet_cap_pcapfile", "Pre-recorded pcap or pcapng file", false },
    { "kismetdb", "kismet_cap_kismetdb", "Kismetdb unified log file", false },
    { "linuxwifi", "kismet_cap_linux_wifi",
        "Capture from Linux Wi-Fi devices using (old) wireless extensions or (new) mac80211 controls",
        datasource_catalog_linux },
    { "linuxbluetooth", "kismet_cap_linux_bluetooth",
        "Capture from Linux Bluetooth devices using the Linux kernel drivers and Blue-Z",
        datasource_catalog_linux },
    { "openbsdwifi", "kismet_cap_openbsd_wifi", "Capture from OpenBSD Wi-Fi devices",
        datasource_catalog_openbsd },
    { "osxcorewlanwifi", "kismet_cap_osx_corewlan_wifi",
        "Capture from OSX Wi-Fi devices using the CoreWLAN framework (internal Apple Wi-Fi devices)",
        datasource_catalog_darwin },
    { "rtl433", "kismet_cap_sdr_rtl433", "rtl_433 USB SDR", true },
    { "rtladsb", "kismet_cap_sdr_rtladsb", "rtl_adsb USB SDR", true },
    { "rtlais", "kismet_cap_sdr_rtlais", "rtl-sdr AIS USB SDR", true },
    { "rtlaisadsb", "kismet_cap_sdr_rtlaisadsb", "rtl-sdr AIS and ADS-B USB SDR, hopping between the two", true },
    { "freaklabszigbee", "kismet_cap_freaklabs_zigbee", "Freaklabs Zigbee adapter", false },
    { "zigbee900sdr", "kismet_cap_sdr_zigbee900", "Legacy 900MHz IEEE 802.15.4 BPSK Zigbee via RTL-SDR", false },
    { "nrfmousejack", "kismet_cap_nrf_mousejack", "NordicRF with Bastille Mousejack firmware", true },
    { "ticc2540", "kismet_cap_ti_cc_2540", "TI CC2540 with sniffer firmware", true },
    { "nrf51822", "kismet_cap_nrf_51822", "NRF 51822 with sniffer firmware", false },
    { "ubertooth", "kismet_cap_ubertooth_one",
        "Ubertooth One Bluetooth Sniffer (BTLE, or classic piconets with mode=classic)", true },
    { "nxp_kw41z", "kismet_cap_nxp_kw41z", "NXP KW41Z with sniffer firmware", false },
    { "nrf52840", "kismet_cap_nrf_52840", "NRF 52840 with sniffer firmware", false },
    { "rzkillerbee", "kismet_cap_rz_killerbee", "RZ KILLERBEE", true },
    { "ticc2531", "kismet_cap_ti_cc_2531", "TI CC2531 with sniffer firmware", true },
    { "bladerf-wiphy", "kismet_cap_bladerf_wiphy", "Capture from bladeRF2 devices with Wiphy firmware", true },
    { "hak5wificoconut", "kismet_cap_hak5_wifi_coconut",
        "Capture from the Hak5 WiFi Coconut radio cluster via userspace libusb drivers", true },
    { "usbwifi", "kismet_cap_usbwifi",
        "Capture from USB Wi-Fi adapters using Linux drivers in userspace via libusb", true },
    { "mm8108", "kismet_cap_mm8108_halow",
        "Morse Micro MM8108 USB 802.11ah (Wi-Fi HaLow) adapters, using a userspace driver via libusb", true },
    { "mqtt", "", "MQTT listener", false },
    { "radview", "kismet_cap_serial_radview", "Radview geiger counter", false },
    { "radiacode-usb", "kismet_cap_radiacode_usb", "Radiacode geiger counter", true },
    { "antsdr-droneid", "kismet_cap_antsdr_droneid", "AntSDR DJI DroneID decoder", false },
    { "catsniffer_zigbee", "kismet_cap_catsniffer_zigbee", "CatSniffer V3 with sniffer_fw_cc1252P_7 firmware", false },
    { "sniffle_ble", "kismet_cap_sniffle_ble", "Sonoff ZBDongle-P (CC2652P) with Sniffle BLE sniffer firmware", false },
    { "wch-ble-pro", "kismet_cap_wch_ble_analyzer_pro", "WCH BLE Analyzer Pro", true },
    { "cellat", "kismet_cap_cell_at", "Cellular modem AT command survey", true },
    { "celldiag", "kismet_cap_cell_diag", "Cellular modem DIAG passive tap (per-measurement cell signal)", true },
    { "cellqmi", "kismet_cap_cell_qmi", "Cellular modem cell survey over QMI", true },
    { "lorapipe", "kismet_cap_lorapipe", "Lora microcontroller with LoraPipe sniffer-capable firmware", false },
    { "wired", "kismet_cap_wired", "Capture from Linux Ethernet interfaces", datasource_catalog_linux },
}};

// Each builder's hw_share_group, for the types that declare one; every other type has none
struct datasource_catalog_share_group {
    std::string_view type;
    std::string_view group;
};

inline constexpr std::array<datasource_catalog_share_group, 7> datasource_catalog_share_groups {{
    { "linuxwifi", "wifi" },
    { "usbwifi", "wifi" },
    { "rtl433", "rtlsdr" },
    { "rtladsb", "rtlsdr" },
    { "rtlais", "rtlsdr" },
    { "rtlaisadsb", "rtlsdr" },
    { "zigbee900sdr", "rtlsdr" },
}};

constexpr std::string_view datasource_catalog_hw_share_group(std::string_view in_type) {
    for (const auto& g : datasource_catalog_share_groups)
        if (g.type == in_type)
            return g.group;
    return {};
}

// Compile-time checks on the table: a type or binary name that could not be a plain file name or
// command-line word fails the build, not a run
namespace datasource_catalog_rules {
    // NAME_MAX on Linux, macOS and the BSDs
    inline constexpr size_t name_max = 255;
    inline constexpr size_t type_max = 64;
    inline constexpr std::string_view binary_prefix = "kismet_cap_";

    constexpr bool lower_alnum(char c) {
        return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
    }

    constexpr bool type_ok(std::string_view t) {
        if (t.empty() || t.size() > type_max)
            return false;
        for (char c : t)
            if (!lower_alnum(c) && c != '_' && c != '-')
                return false;
        return true;
    }

    constexpr bool binary_ok(std::string_view b) {
        if (b.empty())
            return true;
        if (b.size() <= binary_prefix.size() || b.size() > name_max ||
                b.substr(0, binary_prefix.size()) != binary_prefix)
            return false;
        for (char c : b.substr(binary_prefix.size()))
            if (!lower_alnum(c) && c != '_')
                return false;
        return true;
    }

    constexpr bool entries_ok() {
        for (const auto& e : datasource_catalog) {
            if (!type_ok(e.type) || !binary_ok(e.binary) || e.description.empty())
                return false;
            // Listing runs the helper
            if (e.list_capable && e.binary.empty())
                return false;
        }
        return true;
    }

    constexpr bool unique() {
        for (size_t i = 0; i < datasource_catalog.size(); i++) {
            for (size_t j = i + 1; j < datasource_catalog.size(); j++) {
                if (datasource_catalog[i].type == datasource_catalog[j].type)
                    return false;
                if (!datasource_catalog[i].binary.empty() &&
                        datasource_catalog[i].binary == datasource_catalog[j].binary)
                    return false;
            }
        }
        return true;
    }

    // Each share group names a catalog type once, with a group spelled like a type
    constexpr bool share_groups_ok() {
        for (size_t i = 0; i < datasource_catalog_share_groups.size(); i++) {
            const auto& g = datasource_catalog_share_groups[i];
            bool found = false;

            if (!type_ok(g.group))
                return false;

            for (const auto& e : datasource_catalog)
                if (e.type == g.type)
                    found = true;

            for (size_t j = i + 1; j < datasource_catalog_share_groups.size(); j++)
                if (datasource_catalog_share_groups[j].type == g.type)
                    return false;

            if (!found)
                return false;
        }
        return true;
    }
}

static_assert(datasource_catalog_rules::share_groups_ok(),
        "datasource_catalog_share_groups: unknown or repeated type, or a bad group name");

static_assert(datasource_catalog_rules::entries_ok(),
        "datasource_catalog: bad type or binary name, empty description, or a list-capable type without a binary");
static_assert(datasource_catalog_rules::unique(), "datasource_catalog: duplicate type or binary");

// What a registered builder says about itself, for comparing with the catalog
struct datasource_catalog_observed {
    std::string type;
    std::string binary;
    std::string description;
    bool list_capable = false;
    std::string hw_share_group;
};

// Every difference between the registered builders and a catalog, one line each; empty when
// they agree on the types, their order, binaries, list_capable and descriptions, and each
// builder's hw_share_group is the one datasource_catalog_share_groups gives its type.
std::vector<std::string> datasource_catalog_mismatches(const std::vector<datasource_catalog_observed>& registered,
        const datasource_catalog_entry *catalog, size_t catalog_len);

inline std::vector<std::string> datasource_catalog_mismatches(const std::vector<datasource_catalog_observed>& registered) {
    return datasource_catalog_mismatches(registered, datasource_catalog.data(), datasource_catalog.size());
}

#endif
