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

#ifdef HAVE_STDINT_H
#include <stdint.h>
#endif
#ifdef HAVE_INTTYPES_H
#include <inttypes.h>
#endif

#include <map>
#include <iomanip>
#include <sstream>
#include <iostream>

#include <algorithm>
#include <array>
#include <chrono>
#include <functional>
#include <optional>
#include <string_view>

#include "endian_magic.h"
#include "kis_datasource.h"
#include "phy_80211.h"
#include "phy_80211_cut_frame.h"
#include "phy_80211_its.h"
#include "phy_80211_packetsignatures.h"
#include "packetchain.h"
#include "alertracker.h"
#include "configfile.h"

#include "kaitai/kaitaistream.h"
#include "dot11_parsers/dot11_wpa_eap.h"
#include "dot11_parsers/dot11_action.h"
#include "dot11_parsers/dot11_ie.h"
#include "dot11_parsers/dot11_ie_7_country.h"
#include "dot11_parsers/dot11_ie_11_qbss.h"
#include "dot11_parsers/dot11_ie_33_power.h"
#include "dot11_parsers/dot11_ie_36_supported_channels.h"
#include "dot11_parsers/dot11_ie_37_csa.h"
#include "dot11_parsers/dot11_ie_45_ht_cap.h"
#include "dot11_parsers/dot11_ie_48_rsn.h"
#include "dot11_parsers/dot11_ie_52_rmm_neighbor.h"
#include "dot11_parsers/dot11_ie_54_mobility.h"
#include "dot11_parsers/dot11_ie_61_ht_op.h"
#include "dot11_parsers/dot11_ie_133_cisco_ccx.h"
#include "dot11_parsers/dot11_ie_150_vendor.h"
#include "dot11_parsers/dot11_ie_150_cisco_powerlevel.h"
#include "dot11_parsers/dot11_ie_191_vht_cap.h"
#include "dot11_parsers/dot11_ie_192_vht_op.h"
#include "dot11_parsers/dot11_ie_214_short_beacon_interval.h"
#include "dot11_parsers/dot11_ie_221_vendor.h"
#include "dot11_parsers/dot11_ie_221_dji_droneid.h"
#include "dot11_parsers/dot11_ie_221_ms_wmm.h"
#include "dot11_parsers/dot11_ie_221_ms_wps.h"
#include "dot11_parsers/dot11_ie_221_wfa_wpa.h"
#include "dot11_parsers/dot11_ie_221_cisco_client_mfp.h"
#include "dot11_parsers/dot11_ie_221_wpa_transition.h"
#include "dot11_parsers/dot11_ie_221_rsn_pmkid.h"
#include "dot11_parsers/dot11_ie_221_wfa.h"
#include "dot11_parsers/dot11_ie_221_mikrotik.h"
#include "dot11_parsers/dot11_ie_221_ubnt_airmax_ac.h"
#include "dot11_parsers/dot11_ie_221_ubnt_airmax_m.h"
#include "dot11_parsers/dot11_ubnt_airmax_crypto.h"
#include "dot11_parsers/dot11_ie_232_s1g_operation.h"
#include "dot11_parsers/dot11_p2p_ie.h"
#include "dot11_parsers/dot11_s1g.h"
#include "phy_uav_drone.h"

#include "crc32.h"

// AirMAX payloads are keyed to the destination, but identity frames use the broadcast key even
// when unicast.  A payload is only accepted if it decodes and carries the 802.11 source MAC.
template<typename T>
static bool airmax_decrypt_verify(T& ie, const mac_addr& src, const mac_addr& dst) {
    static const mac_addr broadcast((const uint8_t *) "\xff\xff\xff\xff\xff\xff", 6);

    const auto try_key = [&ie, &src](const mac_addr& key_dst) -> bool {
        std::string plaintext;

        if (!ubnt_airmax::decrypt(ie.ciphertext(), src, key_dst, plaintext))
            return false;

        try {
            ie.parse_payload(plaintext);
        } catch (...) {
            return false;
        }

        return ie.payload_parsed() && ie.src_mac() == src;
    };

    if (!dst.is_broadcast() && try_key(dst))
        return true;

    return try_key(broadcast);
}

// Supported Rates and Extended Supported Rates use the high bit to mark a basic rate.
static constexpr auto supported_rate_labels = [] {
    std::array<std::array<const char *, 2>, 128> labels{};
    labels[0x02] = {"1", "1B"};
    labels[0x03] = {"1.5", "1.5B"};
    labels[0x04] = {"2", "2B"};
    labels[0x05] = {"2.5", "2.5B"};
    labels[0x06] = {"3", "3B"};
    labels[0x09] = {"4.5", "4.5B"};
    labels[0x0b] = {"5.5", "5.5B"};
    labels[0x0c] = {"6", "6B"};
    labels[0x12] = {"9", "9B"};
    labels[0x16] = {"11", "11B"};
    labels[0x18] = {"12", "12B"};
    labels[0x1b] = {"13.5", "13.5B"};
    labels[0x24] = {"18", "18B"};
    labels[0x2c] = {"22", "22B"};
    labels[0x30] = {"24", "24B"};
    labels[0x36] = {"27", "27B"};
    labels[0x42] = {"33", "33B"};
    labels[0x48] = {"36", "36B"};
    labels[0x60] = {"48", "48B"};
    labels[0x6c] = {"54", "54B"};
    return labels;
}();

// For 802.11n MCS calculations
const int CH20GI800 = 0;
const int CH20GI400 = 1;
const int CH40GI800 = 2;
const int CH40GI400 = 3;

const double mcs_table[][4] = {
    {6.5,7.2,13.5,15},
    {13,14.4,27,30},
    {19.5,21.7,40.5,45},
    {26,28.9,54,60},
    {39,43.3,81,90},
    {52,57.8,108,120},
    {58.5,65,121.5,135},
    {65,72.2,135,150},
    {13,14.4,27,30},
    {26,28.9,54,60},
    {39,43.3,81,90},
    {52,57.8,108,120},
    {78,86.7,162,180},
    {104,115.6,216,240},
    {117,130,243,270},
    {130,144.4,270,300},
    {19.5,21.7,40.5,45},
    {39,43.3,81,90},
    {58.5,65,121.5,135},
    {78,86.7,162,180},
    {117,130,243,270},
    {156,173.3,324,360},
    {175.5,195,364.5,405},
    {195,216.7,405,450},
    {26,28.8,54,60},
    {52,57.6,108,120},
    {78,86.8,162,180},
    {104,115.6,216,240},
    {156,173.2,324,360},
    {208,231.2,432,480},
    {234,260,486,540},
    {260,288.8,540,600},
    {0, 0, 6.0, 6.7},
};
const int MCS_MAX = 32;

// Indexed by VHT MCS index; contains base rates + extended vht
// rates ordered as 0-9 per stream

const int CH80GI800 = 4;
const int CH80GI400 = 5;
const int CH160GI800 = 6;
const int CH160GI400 = 7;

const double vht_mcs_table[][8] {
    // Stream 0 0-9
    {6.5, 7.2, 13.5, 15, 29.3, 32.5, 58.5, 65},
    {13, 14.4, 27, 30, 58.5, 65, 117, 130},
    {19.5, 21.7, 40.5, 45, 87.8, 97.5, 175.5, 195},
    {26, 28.9, 54, 60, 117, 130, 234, 260},
    {39, 43.3, 81, 90, 175.5, 195, 351, 390},
    {52, 57.8, 108, 120, 234, 260, 468, 520},
    {58.5, 65, 121.5, 135, 263.3, 292.5, 526.5, 585},
    {65, 72.2, 135, 150, 292.5, 325, 585, 650},
    {78, 86.7, 162, 180, 351, 390, 702, 780},
    {0, 0, 180, 200, 390, 433.3, 780, 866.7},

    // Stream 1 0-9
    {13, 14.4, 27, 30, 58.5, 65, 117, 130},
    {26, 28.9, 54, 60, 117, 130, 234, 260},
    {39, 43.3, 81, 90, 175.5, 195, 351, 390},
    {52, 57.8, 108, 120, 234, 260, 468, 520},
    {78, 86.7, 162, 180, 351, 390, 702, 780},
    {104, 115.6, 216, 240, 468, 520, 936, 1040},
    {117, 130, 243, 270, 526.5, 585, 1053, 1170},
    {130, 144.4, 270, 300, 585, 650, 1170, 1300},
    {156, 173.3, 324, 360, 702, 780, 1404, 1560},
    {0, 0, 360, 400, 780, 866.7, 1560, 1733.3 },

    // Stream 3, 0-9
    {19.5, 21.7, 40.5, 45, 87.8, 97.5, 175.5, 195},
    {39, 43.3, 81, 90, 175.5, 195, 351, 390},
    {58.5, 65, 121.5, 135, 263.3, 292.5, 526.5, 585},
    {78, 86.7, 162, 180, 351, 390, 702, 780},
    {117, 130, 243, 270, 526.5, 585, 1053, 1170},
    {156, 173.3, 324, 360, 702, 780, 1404, 1560},
    {175.5, 195, 364.5, 405, 0, 0, 1579.5, 1755},
    {195, 216.7, 405, 450, 877.5, 975, 1755, 1950},
    {234, 260, 486, 540, 1053, 1170, 2106, 2340},
    {260, 288.9, 540, 600, 1170, 1300, 0, 0},

    // Stream 4, 0-9
    {26, 28.8, 54, 60, 117, 130, 234, 260},
    {52, 57.6, 108, 120, 234, 260, 468, 520},
    {78, 86.8, 162, 180, 351, 390, 702, 780},
    {104, 115.6, 216, 240, 468, 520, 936, 1040},
    {156, 173.2, 324, 360, 702, 780, 1404, 1560},
    {208, 231.2, 432, 480, 936, 1040, 1872, 2080},
    {234, 260, 486, 540, 1053, 1170, 2106, 2340},
    {260, 288.8, 540, 600, 1170, 1300, 2340, 2600},
    {312, 346.7, 648, 720, 1404, 1560, 2808, 3120},
    {0, 0, 720, 800, 1560, 1733.3, 3120, 3466.7}
};
const int VHT_MCS_MAX = 40;

// CRC32 index for verifying WEP - cribbed from ethereal
static const uint32_t dot11_wep_crc32_table[256] = {
    0x00000000L, 0x77073096L, 0xee0e612cL, 0x990951baL, 0x076dc419L,
    0x706af48fL, 0xe963a535L, 0x9e6495a3L, 0x0edb8832L, 0x79dcb8a4L,
    0xe0d5e91eL, 0x97d2d988L, 0x09b64c2bL, 0x7eb17cbdL, 0xe7b82d07L,
    0x90bf1d91L, 0x1db71064L, 0x6ab020f2L, 0xf3b97148L, 0x84be41deL,
    0x1adad47dL, 0x6ddde4ebL, 0xf4d4b551L, 0x83d385c7L, 0x136c9856L,
    0x646ba8c0L, 0xfd62f97aL, 0x8a65c9ecL, 0x14015c4fL, 0x63066cd9L,
    0xfa0f3d63L, 0x8d080df5L, 0x3b6e20c8L, 0x4c69105eL, 0xd56041e4L,
    0xa2677172L, 0x3c03e4d1L, 0x4b04d447L, 0xd20d85fdL, 0xa50ab56bL,
    0x35b5a8faL, 0x42b2986cL, 0xdbbbc9d6L, 0xacbcf940L, 0x32d86ce3L,
    0x45df5c75L, 0xdcd60dcfL, 0xabd13d59L, 0x26d930acL, 0x51de003aL,
    0xc8d75180L, 0xbfd06116L, 0x21b4f4b5L, 0x56b3c423L, 0xcfba9599L,
    0xb8bda50fL, 0x2802b89eL, 0x5f058808L, 0xc60cd9b2L, 0xb10be924L,
    0x2f6f7c87L, 0x58684c11L, 0xc1611dabL, 0xb6662d3dL, 0x76dc4190L,
    0x01db7106L, 0x98d220bcL, 0xefd5102aL, 0x71b18589L, 0x06b6b51fL,
    0x9fbfe4a5L, 0xe8b8d433L, 0x7807c9a2L, 0x0f00f934L, 0x9609a88eL,
    0xe10e9818L, 0x7f6a0dbbL, 0x086d3d2dL, 0x91646c97L, 0xe6635c01L,
    0x6b6b51f4L, 0x1c6c6162L, 0x856530d8L, 0xf262004eL, 0x6c0695edL,
    0x1b01a57bL, 0x8208f4c1L, 0xf50fc457L, 0x65b0d9c6L, 0x12b7e950L,
    0x8bbeb8eaL, 0xfcb9887cL, 0x62dd1ddfL, 0x15da2d49L, 0x8cd37cf3L,
    0xfbd44c65L, 0x4db26158L, 0x3ab551ceL, 0xa3bc0074L, 0xd4bb30e2L,
    0x4adfa541L, 0x3dd895d7L, 0xa4d1c46dL, 0xd3d6f4fbL, 0x4369e96aL,
    0x346ed9fcL, 0xad678846L, 0xda60b8d0L, 0x44042d73L, 0x33031de5L,
    0xaa0a4c5fL, 0xdd0d7cc9L, 0x5005713cL, 0x270241aaL, 0xbe0b1010L,
    0xc90c2086L, 0x5768b525L, 0x206f85b3L, 0xb966d409L, 0xce61e49fL,
    0x5edef90eL, 0x29d9c998L, 0xb0d09822L, 0xc7d7a8b4L, 0x59b33d17L,
    0x2eb40d81L, 0xb7bd5c3bL, 0xc0ba6cadL, 0xedb88320L, 0x9abfb3b6L,
    0x03b6e20cL, 0x74b1d29aL, 0xead54739L, 0x9dd277afL, 0x04db2615L,
    0x73dc1683L, 0xe3630b12L, 0x94643b84L, 0x0d6d6a3eL, 0x7a6a5aa8L,
    0xe40ecf0bL, 0x9309ff9dL, 0x0a00ae27L, 0x7d079eb1L, 0xf00f9344L,
    0x8708a3d2L, 0x1e01f268L, 0x6906c2feL, 0xf762575dL, 0x806567cbL,
    0x196c3671L, 0x6e6b06e7L, 0xfed41b76L, 0x89d32be0L, 0x10da7a5aL,
    0x67dd4accL, 0xf9b9df6fL, 0x8ebeeff9L, 0x17b7be43L, 0x60b08ed5L,
    0xd6d6a3e8L, 0xa1d1937eL, 0x38d8c2c4L, 0x4fdff252L, 0xd1bb67f1L,
    0xa6bc5767L, 0x3fb506ddL, 0x48b2364bL, 0xd80d2bdaL, 0xaf0a1b4cL,
    0x36034af6L, 0x41047a60L, 0xdf60efc3L, 0xa867df55L, 0x316e8eefL,
    0x4669be79L, 0xcb61b38cL, 0xbc66831aL, 0x256fd2a0L, 0x5268e236L,
    0xcc0c7795L, 0xbb0b4703L, 0x220216b9L, 0x5505262fL, 0xc5ba3bbeL,
    0xb2bd0b28L, 0x2bb45a92L, 0x5cb36a04L, 0xc2d7ffa7L, 0xb5d0cf31L,
    0x2cd99e8bL, 0x5bdeae1dL, 0x9b64c2b0L, 0xec63f226L, 0x756aa39cL,
    0x026d930aL, 0x9c0906a9L, 0xeb0e363fL, 0x72076785L, 0x05005713L,
    0x95bf4a82L, 0xe2b87a14L, 0x7bb12baeL, 0x0cb61b38L, 0x92d28e9bL,
    0xe5d5be0dL, 0x7cdcefb7L, 0x0bdbdf21L, 0x86d3d2d4L, 0xf1d4e242L,
    0x68ddb3f8L, 0x1fda836eL, 0x81be16cdL, 0xf6b9265bL, 0x6fb077e1L,
    0x18b74777L, 0x88085ae6L, 0xff0f6a70L, 0x66063bcaL, 0x11010b5cL,
    0x8f659effL, 0xf862ae69L, 0x616bffd3L, 0x166ccf45L, 0xa00ae278L,
    0xd70dd2eeL, 0x4e048354L, 0x3903b3c2L, 0xa7672661L, 0xd06016f7L,
    0x4969474dL, 0x3e6e77dbL, 0xaed16a4aL, 0xd9d65adcL, 0x40df0b66L,
    0x37d83bf0L, 0xa9bcae53L, 0xdebb9ec5L, 0x47b2cf7fL, 0x30b5ffe9L,
    0xbdbdf21cL, 0xcabac28aL, 0x53b39330L, 0x24b4a3a6L, 0xbad03605L,
    0xcdd70693L, 0x54de5729L, 0x23d967bfL, 0xb3667a2eL, 0xc4614ab8L,
    0x5d681b02L, 0x2a6f2b94L, 0xb40bbe37L, 0xc30c8ea1L, 0x5a05df1bL,
    0x2d02ef8dL
};

namespace {
    // Suite selector OUIs: IEEE 802.11 (9.4.2.24.2), Wi-Fi Alliance, and Microsoft for the
    // WPA1 vendor element
    constexpr std::string_view ieee80211_suite_oui{"\x00\x0f\xac", 3};
    constexpr std::string_view wfa_suite_oui{"\x50\x6f\x9a", 3};
    constexpr std::string_view ms_wpa_suite_oui{"\x00\x50\xf2", 3};

    // A suite in an RSN or WPA element we can't name still means WPA
    constexpr uint64_t dot11_crypt_unknown_wpa_suite =
        dot11_crypt_general_wpa | dot11_crypt_general_unknown_suite;
}

uint64_t kis_80211_phy::wpa_rsn_pairwise_conv(const ie48_rsn_cipher_suite& suite) {
    if (suite.cipher_suite_oui() != ieee80211_suite_oui)
        return dot11_crypt_unknown_wpa_suite;

    return wpa_rsn_pairwise_conv(suite.cipher_type());
}

uint64_t kis_80211_phy::wpa_rsn_group_conv(const ie48_rsn_cipher_suite& suite) {
    if (suite.cipher_suite_oui() != ieee80211_suite_oui)
        return dot11_crypt_unknown_wpa_suite;

    return wpa_rsn_group_conv(suite.cipher_type());
}

uint64_t kis_80211_phy::wpa_rsn_auth_conv(const ie48_rsn_akm_suite& suite) {
    if (suite.management_suite_oui() == ieee80211_suite_oui)
        return wpa_rsn_auth_conv(suite.management_type());

    if (suite.management_suite_oui() == wfa_suite_oui) {
        switch (static_cast<uint8_t>(suite.management_type())) {
            case ie48_rsn_akm_suite::wfa_mgmt_osen:
                // Hotspot 2.0 online sign-up, anonymous 802.1X
                return dot11_crypt_general_wpa | dot11_crypt_akm_1x;
            case ie48_rsn_akm_suite::wfa_mgmt_dpp:
                // Device Provisioning Protocol (Easy Connect) has no AKM bit of its own
                return dot11_crypt_general_wpa | dot11_crypt_general_wpa3;
            default:
                break;
        }
    }

    return dot11_crypt_unknown_wpa_suite;
}

uint64_t kis_80211_phy::wfa_pairwise_conv(const ie221_wfa_suite& suite) {
    if (suite.oui() != ms_wpa_suite_oui)
        return dot11_crypt_unknown_wpa_suite;

    return wfa_pairwise_conv(static_cast<ie221_wfa_cipher>(suite.cipher_type()));
}

uint64_t kis_80211_phy::wfa_group_conv(const ie221_wfa_suite& suite) {
    if (suite.oui() != ms_wpa_suite_oui)
        return dot11_crypt_unknown_wpa_suite;

    return wfa_group_conv(static_cast<ie221_wfa_cipher>(suite.cipher_type()));
}

uint64_t kis_80211_phy::wfa_auth_conv(const ie221_wfa_suite& suite) {
    if (suite.oui() != ms_wpa_suite_oui)
        return dot11_crypt_unknown_wpa_suite;

    return wfa_auth_conv(static_cast<ie221_wfa_mgmt>(suite.cipher_type()));
}

uint64_t kis_80211_phy::wpa_rsn_pairwise_conv(ie48_rsn_cipher cipher) {
    uint64_t ret = 0;

    switch (cipher) {
        case ie48_rsn_cipher::rsn_wep_40:
            ret |= dot11_crypt_general_wep;
            ret |= dot11_crypt_pairwise_wep40;
            break;
        case ie48_rsn_cipher::rsn_tkip:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_pairwise_tkip;
            break;
        case ie48_rsn_cipher::rsn_aes_ocb:
            ret |= dot11_crypt_general_wpa2;
            ret |= dot11_crypt_pairwise_ocb;
            break;
        case ie48_rsn_cipher::rsn_aes_ccm:
            ret |= dot11_crypt_general_wpa2;
            ret |= dot11_crypt_pairwise_ccmp128;
            break;
        case ie48_rsn_cipher::rsn_wep_104:
            ret |= dot11_crypt_general_wep;
            ret |= dot11_crypt_pairwise_wep104;
            break;
        case ie48_rsn_cipher::rsn_bip_128:
            ret |= dot11_crypt_general_wpa3;
            ret |= dot11_crypt_pairwise_bip_cmac128;
            break;
        case ie48_rsn_cipher::rsn_gcmp_128:
            ret |= dot11_crypt_general_wpa2;
            ret |= dot11_crypt_pairwise_gcmp128;
            break;
        case ie48_rsn_cipher::rsn_gcmp_256:
            ret |= dot11_crypt_general_wpa2;
            ret |= dot11_crypt_pairwise_gcmp256;
            break;
        case ie48_rsn_cipher::rsn_ccmp_256:
            ret |= dot11_crypt_general_wpa2;
            ret |= dot11_crypt_pairwise_ccmp256;
            break;
        case ie48_rsn_cipher::rsn_bip_gmac_128:
            ret |= dot11_crypt_general_wpa3;
            ret |= dot11_crypt_pairwise_bip_gmac128;
            break;
        case ie48_rsn_cipher::rsn_bip_gmac_256:
            ret |= dot11_crypt_general_wpa3;
            ret |= dot11_crypt_pairwise_bip_gmac256;
            break;
        case ie48_rsn_cipher::rsn_bip_cmac_256:
            ret |= dot11_crypt_general_wpa3;
            ret |= dot11_crypt_pairwise_bip_cmac256;
            break;
        case ie48_rsn_cipher::rsn_cipher_none:
        case ie48_rsn_cipher::rsn_no_group:
            break;
        default:
            ret |= dot11_crypt_unknown_wpa_suite;
            break;
    }

    return ret;
}

uint64_t kis_80211_phy::wpa_rsn_group_conv(ie48_rsn_cipher cipher) {
    uint64_t ret = 0;

    switch (cipher) {
        case ie48_rsn_cipher::rsn_wep_40:
            ret |= dot11_crypt_general_wep;
            ret |= dot11_crypt_group_wep40;
            break;
        case ie48_rsn_cipher::rsn_tkip:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_group_tkip;
            break;
        case ie48_rsn_cipher::rsn_aes_ocb:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_group_ocb;
            break;
        case ie48_rsn_cipher::rsn_aes_ccm:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_group_ccmp128;
            break;
        case ie48_rsn_cipher::rsn_wep_104:
            ret |= dot11_crypt_general_wep;
            ret |= dot11_crypt_group_wep104;
            break;
        case ie48_rsn_cipher::rsn_bip_128:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_group_bip_cmac128;
            break;
        case ie48_rsn_cipher::rsn_gcmp_128:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_group_gcmp128;
            break;
        case ie48_rsn_cipher::rsn_gcmp_256:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_group_gcmp256;
            break;
        case ie48_rsn_cipher::rsn_ccmp_256:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_group_ccmp256;
            break;
        case ie48_rsn_cipher::rsn_bip_gmac_128:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_group_bip_gmac128;
            break;
        case ie48_rsn_cipher::rsn_bip_gmac_256:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_group_bip_gmac256;
            break;
        case ie48_rsn_cipher::rsn_bip_cmac_256:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_group_bip_cmac256;
            break;
        case ie48_rsn_cipher::rsn_cipher_none:
        case ie48_rsn_cipher::rsn_no_group:
            break;
        default:
            ret |= dot11_crypt_unknown_wpa_suite;
            break;
    }

    return ret;
}

uint64_t kis_80211_phy::wpa_rsn_auth_conv(ie48_rsn_mgmt cipher) {
    uint64_t ret = 0;

    switch (cipher) {
        case ie48_rsn_mgmt::mgmt_1x:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_akm_1x;
            break;
        case ie48_rsn_mgmt::mgmt_psk:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_akm_psk;
            break;
        case ie48_rsn_mgmt::mgmt_ft_dot1x:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_akm_1x_ft;
            break;
        case ie48_rsn_mgmt::mgmt_ft_psk:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_akm_psk_ft;
            break;
        case ie48_rsn_mgmt::mgmt_1x_sha256:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_akm_1x_sha256;
            break;
        case ie48_rsn_mgmt::mgmt_psk_sha256:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_akm_psk_sha256;
            break;
        case ie48_rsn_mgmt::mgmt_tdls_sha256:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_akm_tdls;
            break;
        case ie48_rsn_mgmt::mgmt_sae_sha256:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_general_wpa3;
            ret |= dot11_crypt_akm_sae;
            break;
        case ie48_rsn_mgmt::mgmt_ft_sae:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_general_wpa3;
            ret |= dot11_crypt_akm_sae_ft;
            break;
        case ie48_rsn_mgmt::mgmt_ap_peerkey:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_general_wpa3;
            ret |= dot11_crypt_akm_ap_peer;
            break;
        case ie48_rsn_mgmt::mgmt_1x_sha256_suite_b:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_general_wpa3;
            ret |= dot11_crypt_akm_1x_suiteb_sha256;
            break;
        case ie48_rsn_mgmt::mgmt_1x_sha384_suite_b:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_general_wpa3;
            ret |= dot11_crypt_akm_1x_suiteb_sha384;
            break;
        case ie48_rsn_mgmt::mgmt_ft_dot1x_sha384:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_general_wpa3;
            ret |= dot11_crypt_akm_1x_ft_sha384;
            break;
        case ie48_rsn_mgmt::mgmt_fils_sha256:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_general_wpa3;
            ret |= dot11_crypt_akm_fils_sha256;
            break;
        case ie48_rsn_mgmt::mgmt_fils_sha384:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_general_wpa3;
            ret |= dot11_crypt_akm_fils_sha384;
            break;
        case ie48_rsn_mgmt::mgmt_ft_fils_sha256:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_general_wpa3;
            ret |= dot11_crypt_akm_fils_sha256_ft;
            break;
        case ie48_rsn_mgmt::mgmt_ft_fils_sha384:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_general_wpa3;
            ret |= dot11_crypt_akm_fils_sha384_ft;
            break;
        case ie48_rsn_mgmt::mgmt_owe:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_general_wpa3;
            ret |= dot11_crypt_akm_owe;
            break;
        case ie48_rsn_mgmt::mgmt_ft_psk_sha384:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_general_wpa3;
            ret |= dot11_crypt_akm_psk_sha384_ft;
            break;
        case ie48_rsn_mgmt::mgmt_psk_sha384:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_general_wpa3;
            ret |= dot11_crypt_akm_psk_sha384;
            break;
        case ie48_rsn_mgmt::mgmt_ft_dot1x_sha384_v2:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_akm_1x_ft;
            break;
        case ie48_rsn_mgmt::mgmt_dot1x_sha384:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_akm_1x;
            break;
        case ie48_rsn_mgmt::mgmt_sae_ext_key:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_general_wpa3;
            ret |= dot11_crypt_akm_sae;
            break;
        case ie48_rsn_mgmt::mgmt_ft_sae_ext_key:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_general_wpa3;
            ret |= dot11_crypt_akm_sae_ft;
            break;
        case ie48_rsn_mgmt::mgmt_pasn:
        case ie48_rsn_mgmt::mgmt_none:
            break;
        default:
            ret |= dot11_crypt_unknown_wpa_suite;
            break;
    }

    return ret;
}

uint64_t kis_80211_phy::wfa_pairwise_conv(ie221_wfa_cipher cipher) {
    uint64_t ret = 0;

    switch (cipher) {
        case ie221_wfa_cipher::wfa_wep_40:
            ret |= dot11_crypt_general_wep;
            ret |= dot11_crypt_pairwise_wep40;
            break;
        case ie221_wfa_cipher::wfa_tkip:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_pairwise_tkip;
            break;
        case ie221_wfa_cipher::wfa_aes_ocb:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_pairwise_ocb;
            break;
        case ie221_wfa_cipher::wfa_aes_ccm:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_pairwise_ccmp128;
            break;
        case ie221_wfa_cipher::wfa_wep_104:
            ret |= dot11_crypt_general_wep;
            ret |= dot11_crypt_pairwise_wep104;
            break;
        case ie221_wfa_cipher::wfa_bip:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_pairwise_bip_cmac128;
            break;
        case ie221_wfa_cipher::wfa_none:
        case ie221_wfa_cipher::wfa_no_group:
            break;
        default:
            ret |= dot11_crypt_unknown_wpa_suite;
            break;
    }

    return ret;
}

uint64_t kis_80211_phy::wfa_group_conv(ie221_wfa_cipher cipher) {
    uint64_t ret = 0;

    switch (cipher) {
        case ie221_wfa_cipher::wfa_wep_40:
            ret |= dot11_crypt_general_wep;
            ret |= dot11_crypt_group_wep40;
            break;
        case ie221_wfa_cipher::wfa_tkip:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_group_tkip;
            break;
        case ie221_wfa_cipher::wfa_aes_ocb:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_group_ocb;
            break;
        case ie221_wfa_cipher::wfa_aes_ccm:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_group_ccmp128;
            break;
        case ie221_wfa_cipher::wfa_wep_104:
            ret |= dot11_crypt_general_wep;
            ret |= dot11_crypt_group_wep104;
            break;
        case ie221_wfa_cipher::wfa_bip:
            ret |= dot11_crypt_general_wpa;
            ret |= dot11_crypt_group_bip_cmac128;
            break;
        case ie221_wfa_cipher::wfa_none:
        case ie221_wfa_cipher::wfa_no_group:
            break;
        default:
            ret |= dot11_crypt_unknown_wpa_suite;
            break;
    }

    return ret;
}

uint64_t kis_80211_phy::wfa_auth_conv(ie221_wfa_mgmt cipher) {
    uint64_t ret = 0;

    ret |= dot11_crypt_general_wpa;

    switch (cipher) {
        case ie221_wfa_mgmt::wfa_mgmt_wpa:
            ret |= dot11_crypt_akm_1x;
            break;
        case ie221_wfa_mgmt::wfa_mgmt_psk:
            ret |= dot11_crypt_akm_psk;
            break;
        case ie221_wfa_mgmt::wfa_mgmt_ft_dot1x:
            ret |= dot11_crypt_akm_1x_ft;
            break;
        case ie221_wfa_mgmt::wfa_mgmt_ft_psk:
            ret |= dot11_crypt_akm_psk_ft;
            break;
        case ie221_wfa_mgmt::wfa_mgmt_wpa_sha256:
            ret |= dot11_crypt_akm_1x_sha256;
            break;
        case ie221_wfa_mgmt::wfa_mgmt_psk_sha256:
            ret |= dot11_crypt_akm_psk_sha256;
            break;
        case ie221_wfa_mgmt::wfa_mgmt_tdls_tpk:
            ret |= dot11_crypt_akm_tdls;
            break;
        case ie221_wfa_mgmt::wfa_mgmt_none:
            break;
        default:
            ret |= dot11_crypt_unknown_wpa_suite;
            break;
    }

    return ret;
}

// This needs to be optimized and it needs to not use casting to do its magic
namespace {
    // murmur3 64-bit finalizer folded to 32 bits; never 0, which means unassigned
    constexpr uint32_t dot11_mix_assignment(uint64_t v) {
        v ^= v >> 33;
        v *= 0xff51afd7ed558ccdULL;
        v ^= v >> 33;
        v *= 0xc4ceb9fe1a85ec53ULL;
        v ^= v >> 33;

        const auto r = static_cast<uint32_t>(v ^ (v >> 32));
        return r == 0 ? 1 : r;
    }

    // A unicast, non-empty address as an integer, or 0
    uint64_t dot11_assignable_mac(const uint8_t *addr) {
        if (addr[0] & 0x01)
            return 0;

        uint64_t v = 0;
        memcpy(&v, addr, PHY80211_MAC_LEN);
        return v;
    }
}

// Packets are assigned to a processing thread before the dissector runs, so pick the
// thread from the raw header.  Frames for the same BSS go to the same thread whatever the
// client, so a busy AP isn't contended between threads and its frames (such as handshakes)
// are handled in order.  WDS frames group by the transmitting AP, and frames without a
// BSSID (such as probe requests) by the sender.  Anything else is left unassigned.
int kis_80211_phy::packet_dot11_assign_thread(kis_packet *in_pack) {
    if (in_pack->error)
        return 0;

    const auto chunk = in_pack->fetch<kis_datachunk>(pack_comp_decap, pack_comp_linkframe);

    if (chunk == nullptr || chunk->dlt != KDLT_IEEE802_11 || chunk->length() < 24)
        return 0;

    const auto data = reinterpret_cast<const uint8_t *>(chunk->data());

    const unsigned int type = (data[0] >> 2) & 0x03;
    const bool to_ds = data[1] & 0x01;
    const bool from_ds = data[1] & 0x02;

    const uint8_t *addr0 = data + 4;
    const uint8_t *addr1 = data + 10;
    const uint8_t *addr2 = data + 16;

    uint64_t key = 0;

    if (type == packet_management) {
        key = dot11_assignable_mac(addr2);

        if (key == 0)
            key = dot11_assignable_mac(addr1);
    } else if (type == packet_data) {
        if (!to_ds && !from_ds) {
            key = dot11_assignable_mac(addr2);

            if (key == 0)
                key = dot11_assignable_mac(addr1);
        } else if (from_ds && !to_ds) {
            key = dot11_assignable_mac(addr1);
        } else if (to_ds && !from_ds) {
            key = dot11_assignable_mac(addr0);
        } else {
            key = dot11_assignable_mac(addr1);
        }
    }

    if (key != 0)
        in_pack->assignment_id = dot11_mix_assignment(key);

    return 1;
}

// Walk the IE tags of a beacon or probe response for the channel switch announcement (CSA 37 or
// ECSA 60; ECSA wins over CSA since it carries the operating class), the advertised channel (DS 3,
// or the HT operation primary channel 61), and the QBSS load (11), and return the checksum the
// classifier uses to skip unchanged tags.  The checksum leaves out the contents of the TIM (5),
// which changes every beacon with the DTIM count and the buffered traffic, and of the QBSS load;
// the TIM keeps only its number, since its length follows the traffic bitmap.  Multiple BSSID
// elements (71) keep only their number too, and are summed into mbssid_csum instead.  With none
// of these present it is the CRC of the whole tag list.  p2p_attrs gets the offset of the
// attributes of the first P2P IE, found the way rtlwifi finds it (npos if none).  shape gets
// whether the tags fill the body exactly, the length of an HT operation that isn't 22 bytes, and
// what the association checks need to know about the BSS (WPS, P2P, hidden SSID, first RSN).
struct adv_ie_shape {
    bool clean = false;
    std::optional<uint8_t> bad_ht_op_len;
    dot11_ids::element_summary elements;
};

static uint32_t walk_adv_ies(const uint8_t *ies, size_t len, dot11_chan_switch& cs,
        dot11_qbss_load& qbss, uint32_t& mbssid_csum, size_t& p2p_attrs, adv_ie_shape& shape) {
    p2p_attrs = std::string_view::npos;
    uint8_t ds_channel = 0, ht_channel = 0;
    uint32_t csum = 0;
    size_t pos = 0;
    // Start of the bytes not yet in the checksum
    size_t run = 0;

    while (pos + 2 <= len) {
        const uint8_t tag = ies[pos];
        const uint8_t tag_len = ies[pos + 1];
        const uint8_t *d = ies + pos + 2;

        if (pos + 2 + tag_len > len)
            break;

        if (tag == 3 && tag_len >= 1) {
            ds_channel = d[0];
        } else if (tag == 61 && tag_len >= 1) {
            ht_channel = d[0];
        } else if (tag == 37 && tag_len >= 3 && cs.src != dot11_chan_switch::source::ecsa_ie) {
            cs.src = dot11_chan_switch::source::csa_ie;
            cs.mode = d[0];
            cs.new_channel = d[1];
            cs.count = d[2];
        } else if (tag == 60 && tag_len >= 4) {
            cs.src = dot11_chan_switch::source::ecsa_ie;
            cs.mode = d[0];
            cs.op_class = d[1];
            cs.new_channel = d[2];
            cs.count = d[3];
        } else if (p2p_attrs == std::string_view::npos && dot11_wfa_p2p_ie::is_rtlwifi_p2p_ie(tag,
                    std::string_view(reinterpret_cast<const char *>(d), tag_len))) {
            p2p_attrs = pos + 2 + dot11_wfa_p2p_ie::p2p_oui_type.size();
        }

        if (tag == dot11_ids::element_ht_operation && tag_len != dot11_ids::ht_operation_len &&
                !shape.bad_ht_op_len.has_value())
            shape.bad_ht_op_len = tag_len;

        {
            const std::string_view body(reinterpret_cast<const char *>(d), tag_len);

            dot11_ids::note_presence(shape.elements.presence, tag, body);

            if (tag == dot11_ids::element_rsn && !shape.elements.rsn_present) {
                shape.elements.rsn_present = true;
                shape.elements.rsn = dot11_ids::summarize_rsn(body);
            }
        }

        // Multiple BSSID elements (71) get their own checksum, since EMA APs rotate them
        // between beacons without anything else changing
        if (tag == 71) {
            csum = crc32_fast(ies + run, pos - run + 1, csum);
            run = pos + 2 + tag_len;
            mbssid_csum = crc32_fast(ies + pos, 2 + tag_len, mbssid_csum);
        }

        if (tag == 5 || tag == 11) {
            csum = crc32_fast(ies + run, pos - run + (tag == 5 ? 1 : 2), csum);
            run = pos + 2 + tag_len;

            // Both versions start with the station count and the channel utilization
            if (tag == 11 && (tag_len == 4 || tag_len == 5)) {
                qbss.present = true;
                qbss.station_count = d[0] | (d[1] << 8);
                qbss.channel_utilization = d[2];
            }
        }

        pos += 2 + tag_len;
    }

    shape.clean = pos == len;
    cs.cur_channel = ht_channel != 0 ? ht_channel : ds_channel;

    return crc32_fast(ies + run, len - run, csum);
}

static void raise_rtlwifi_p2p(alert_tracker& alerts, int ref, kis_packet *in_pack,
        const dot11_packinfo *packinfo, const std::string& channel) {
    alerts.raise_alert(ref, in_pack, packinfo->bssid_mac, packinfo->source_mac,
            packinfo->dest_mac, packinfo->other_mac, channel,
            "A Wi-Fi Direct P2P packet with an oversized Notice of Absence report "
            "seen.  This may indicate an attempt to exploit a bug "
            "in the Linux RTLWIFI drivers as detailed in CVE-2019-17666");
}

// hidedata: cut a data frame and the link frame it came from to the capture headers and the
// 802.11 header.  Only unencrypted EAPOL-Key frames are kept, so handshakes stay usable; every
// other EAPOL frame is cut too, since EAP-Identity responses carry user names.
void kis_80211_phy::hidedata_truncate(kis_packet* in_pack, const std::shared_ptr<kis_datachunk>& chunk,
        const std::shared_ptr<dot11_packinfo>& packinfo) {
    // LLC/SNAP for 802.1X, the EAPOL version, then the EAPOL-Key packet type
    static const uint8_t eapol_llc[] = {0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E};
    constexpr size_t eapol_type_pos = sizeof(eapol_llc) + 1;
    constexpr uint8_t eapol_type_key = 3;

    // Only what was captured; the data size can include bytes cut off by the capture
    if (chunk->length() <= packinfo->header_offset)
        return;

    const auto payload = chunk->substr(packinfo->header_offset);

    if (packinfo->cryptset == 0 && payload.length() > eapol_type_pos &&
            memcmp(payload.data(), eapol_llc, sizeof(eapol_llc)) == 0 &&
            (uint8_t) payload[eapol_type_pos] == eapol_type_key)
        return;

    auto linkchunk = in_pack->fetch<kis_datachunk>(pack_comp_linkframe);

    if (linkchunk != nullptr && linkchunk != chunk) {
        const char *link_start = linkchunk->data();

        if (chunk->data() >= link_start &&
                chunk->data() + chunk->length() <= link_start + linkchunk->length()) {
            // The decapsulated frame is a view into the link frame; keep the capture headers
            // in front of it
            linkchunk->set_data(linkchunk->substr(0,
                        (chunk->data() - link_start) + packinfo->header_offset));
        } else {
            // Not a view; log the truncated 802.11 frame instead
            linkchunk->copy_raw_data(std::string(chunk->data(), packinfo->header_offset));
            linkchunk->dlt = chunk->dlt;
        }
    }

    chunk->set_data(chunk->substr(0, packinfo->header_offset));
}

// The TA of an RTS, NDP announcement, BAR or Block ACK sets the group bit when it signals
// bandwidth; the station's address is the same without it
static mac_addr dot11_ctrl_ta(const uint8_t *addr) {
    uint8_t ta[PHY80211_MAC_LEN];
    memcpy(ta, addr, PHY80211_MAC_LEN);
    ta[0] &= 0xFE;
    return mac_addr(ta, PHY80211_MAC_LEN);
}

int kis_80211_phy::packet_dot11_dissector(kis_packet* in_pack) {
    if (in_pack->error) {
        return 0;
    }

    // Extract data, bail if it doesn't exist, make a local copy of what we're
    // inserting into the frame.
    std::shared_ptr<dot11_packinfo> packinfo;
    auto chunk = in_pack->fetch<kis_datachunk>(pack_comp_decap, pack_comp_linkframe);

    if (chunk == nullptr) {
        return 0;
    }

    // If we don't have a dot11 frame, throw it away
    if (chunk->dlt != KDLT_IEEE802_11) {
        return 0;
    }

    // Flat-out dump if it's not big enough to be 80211, don't even bother making a
    // packinfo record for it because we're completely broken
    if (chunk->length() < 10) {
        return 0;
    }

    // A duplicate borrowed the original's decoded components when it was deduplicated;
    // only the addressing lives in the packet itself and is copied.  Frequency comes
    // from the duplicate's own capture.
    if (in_pack->duplicate && in_pack->original != nullptr && in_pack->has(pack_comp_80211)) {
        const auto& oci = in_pack->original->common_info;
        auto& ci = in_pack->common_info;

        ci.common_info_ok = oci.common_info_ok;
        ci.phyid = oci.phyid;
        ci.type = oci.type;
        ci.source = oci.source;
        ci.dest = oci.dest;
        ci.network = oci.network;
        ci.transmitter = oci.transmitter;
        ci.datasize = oci.datasize;
        ci.basic_crypt_set = oci.basic_crypt_set;
        ci.retry_valid = oci.retry_valid;
        ci.retry = oci.retry;
        ci.link_tx = oci.link_tx;

        if (in_pack->signal_info.data_ok)
            ci.freq_khz = in_pack->signal_info.freq_khz;

        // The duplicate's own frame is logged too, so hidedata has to cut it as well
        auto dpackinfo = in_pack->fetch<dot11_packinfo>(pack_comp_80211);
        if (!dissect_data && dpackinfo != nullptr && dpackinfo->type == packet_data &&
                !dpackinfo->corrupt)
            hidedata_truncate(in_pack, chunk, dpackinfo);

        return 1;
    }


    in_pack->common_info.common_info_ok = true;

    in_pack->common_info.phyid = phyid;

    if (in_pack->signal_info.data_ok)
        in_pack->common_info.freq_khz = in_pack->signal_info.freq_khz;

    packinfo = packetchain->new_packet_component<dot11_packinfo>();

    const dot11_frame_control fc{reinterpret_cast<const uint8_t *>(chunk->data())};

    // Measured before hidedata cuts data frames
    const auto linkframe_chunk = in_pack->fetch<kis_datachunk>(pack_comp_linkframe);
    const auto frame_len = dot11_ids::measure_frame(chunk->length(),
            linkframe_chunk != nullptr ? linkframe_chunk->length() : chunk->length(), in_pack->original_len);
    packinfo->frame_uncut = frame_len.uncut;

    // Frames with a bad FCS prove nothing; the classifier drops them too
    const bool ids_checks = !(in_pack->crc_ok && !in_pack->checksum_valid);

    // 18 bytes of normal address ranges
    const uint8_t *addr0 = NULL;
    const uint8_t *addr1 = NULL;
    const uint8_t *addr2 = NULL;
    // And an optional 6 bytes of address range for ds=0x03 packets
    const uint8_t *addr3 = NULL;

    // We'll fill these in as we go
    packinfo->type = packet_unknown;
    packinfo->subtype = packet_sub_unknown;
    packinfo->distrib = distrib_unknown;

    {
        const auto linkframe = in_pack->fetch<kis_datachunk>(pack_comp_linkframe);
        packinfo->cut = dot11_cut_frame::frame_cut(in_pack->original_len, linkframe != nullptr,
                linkframe != nullptr ? linkframe->length() : 0);
    }

    // We always have addr0 even on phy
    addr0 = reinterpret_cast<const uint8_t *>(&chunk->data()[4]);

    // We may have addr1
    if (chunk->length() >= 16)
        addr1 = reinterpret_cast<const uint8_t *>(&chunk->data()[10]);

    if (fc.more_fragments())
        packinfo->fragmented = 1;

    if (fc.retry())
        packinfo->retry = 1;

    // Assign the distribution direction this packet is traveling
    if (fc.to_ds() == 0 && fc.from_ds() == 0)
        packinfo->distrib = distrib_adhoc;
    else if (fc.to_ds() == 0 && fc.from_ds() == 1)
        packinfo->distrib = distrib_from;
    else if (fc.to_ds() == 1 && fc.from_ds() == 0)
        packinfo->distrib = distrib_to;
    else if (fc.to_ds() == 1 && fc.from_ds() == 1)
        packinfo->distrib = distrib_inter;

    // Shortcut PHYs here because they're shorter than normal packets
    if (fc.type() == packet_phy) {
        packinfo->type = packet_phy;
        in_pack->common_info.type = packet_basic_phy;

        if (fc.subtype() == 5) {
            packinfo->subtype = packet_sub_vht_ndp;

            if (addr0 == NULL || addr1 == NULL) {
                packinfo->corrupt = 1;
                in_pack->insert(pack_comp_80211, packinfo);
                return 0;
            }

            packinfo->dest_mac = mac_addr(addr0, PHY80211_MAC_LEN);
            packinfo->source_mac = dot11_ctrl_ta(addr1);

        } else if (fc.subtype() == 8) {
            packinfo->subtype = packet_sub_block_ack_req;

            if (addr0 == NULL || addr1 == NULL) {
                packinfo->corrupt = 1;
                in_pack->insert(pack_comp_80211, packinfo);
                return 0;
            }

            packinfo->dest_mac = mac_addr(addr0, PHY80211_MAC_LEN);
            packinfo->source_mac = dot11_ctrl_ta(addr1);

        } else if (fc.subtype() == 9) {
            packinfo->subtype = packet_sub_block_ack;

            if (addr0 == NULL || addr1 == NULL) {
                packinfo->corrupt = 1;
                in_pack->insert(pack_comp_80211, packinfo);
                return 0;
            }

            packinfo->dest_mac = mac_addr(addr0, PHY80211_MAC_LEN);
            packinfo->source_mac = dot11_ctrl_ta(addr1);

        } else if (fc.subtype() == 10) {
            packinfo->subtype = packet_sub_pspoll;

            // RA is the BSSID, TA the station
            if (addr0 == NULL || addr1 == NULL) {
                packinfo->corrupt = 1;
                in_pack->insert(pack_comp_80211, packinfo);
                return 0;
            }

            packinfo->dest_mac = mac_addr(addr0, PHY80211_MAC_LEN);
            packinfo->bssid_mac = mac_addr(addr0, PHY80211_MAC_LEN);
            packinfo->source_mac = mac_addr(addr1, PHY80211_MAC_LEN);

        } else if (fc.subtype() == 11) {
            packinfo->subtype = packet_sub_rts;

            if (addr0 == NULL || addr1 == NULL) {
                packinfo->corrupt = 1;
                in_pack->insert(pack_comp_80211, packinfo);
                return 0;
            }

            packinfo->dest_mac = mac_addr(addr0, PHY80211_MAC_LEN);
            packinfo->source_mac = dot11_ctrl_ta(addr1);

        } else if (fc.subtype() == 12) {
            packinfo->subtype = packet_sub_cts;

            if (addr0 == NULL) {
                packinfo->corrupt = 1;
                in_pack->insert(pack_comp_80211, packinfo);
                return 0;
            }

            packinfo->dest_mac = mac_addr(addr0, PHY80211_MAC_LEN);
            packinfo->source_mac = mac_addr(addr0, PHY80211_MAC_LEN);

        } else if (fc.subtype() == 13) {
            packinfo->subtype = packet_sub_ack;

            if (addr0 == NULL) {
                packinfo->corrupt = 1;
                in_pack->insert(pack_comp_80211, packinfo);
                return 0;
            }

            packinfo->dest_mac = mac_addr(addr0, PHY80211_MAC_LEN);
            packinfo->source_mac = mac_addr(addr0, PHY80211_MAC_LEN);

        } else if (fc.subtype() == 14) {
            packinfo->subtype = packet_sub_cf_end;

        } else if (fc.subtype() == 15) {
            packinfo->subtype = packet_sub_cf_end_ack;

        } else {
            // fmt::print(stderr, "debug - unknown type - {} {}\n", fc.type(), fc.subtype());
            packinfo->subtype = packet_sub_unknown;
        }

        // Fill in the common addressing before we bail on a phy
        in_pack->common_info.source = packinfo->source_mac;
        in_pack->common_info.dest = packinfo->dest_mac;
        in_pack->common_info.network = packinfo->bssid_mac;
        in_pack->common_info.transmitter = packinfo->transmit_mac;

        // Nothing more to do if we get a phy
        in_pack->insert(pack_comp_80211, packinfo);
        return 1;
    }

    // Anything from this point on can't be less than 24 bytes since we need
    // a full 802.11 header, so throw it out
    if (chunk->length() < 24) {
        packinfo->corrupt = 1;
        in_pack->insert(pack_comp_80211, packinfo);
        return 0;
    }

    // We must have room for addr0..2 in 24 bytes
    addr1 = reinterpret_cast<const uint8_t *>(&chunk->data()[10]);
    addr2 = reinterpret_cast<const uint8_t *>(&chunk->data()[16]);
    const dot11_fragseq sequence{reinterpret_cast<const uint8_t *>(&chunk->data()[22])};

    // addr3 goes up to byte 30 so before we can use it, make sure we know we've got the data
    addr3 = reinterpret_cast<const uint8_t *>(&chunk->data()[24]);

    packinfo->sequence_number = sequence.sequence();
    packinfo->frag_number = sequence.frag();

    // Rip apart management frames
    if (fc.type() == packet_management) {
        packinfo->type = packet_management;
        in_pack->common_info.type = packet_basic_mgmt;

        packinfo->distrib = distrib_unknown;

        packinfo->mgmt_protected = fc.wep();

        // Throw away large management frames that don't make any sense.  512b is
        // an arbitrary number to pick, but this should keep some drivers from messing
        // with us
        // TODO: Make this a driver option
        /*
        if (chunk->length > 512) {
            packinfo->corrupt = 1;
            in_pack->insert(pack_comp_80211, packinfo);
            return 0;
        }
        */

        if (addr0 == NULL || addr1 == NULL || addr2 == NULL) {
            packinfo->corrupt = 1;
            in_pack->insert(pack_comp_80211, packinfo);
            return 0;
        }

        // Fixed fields and elements start after the HT Control field of +HTC frames; at most 28
        // bytes, in the type of header_offset
        const auto mgmt_hdr = static_cast<unsigned int>(dot11_mgmt_header::len(fc));

        if (chunk->length() < mgmt_hdr) {
            packinfo->corrupt = 1;
            in_pack->insert(pack_comp_80211, packinfo);
            return 0;
        }

        const auto mgmt_data = reinterpret_cast<const uint8_t *>(chunk->data());

        std::optional<dot11_fixed_parameters> fixparm;

        // Beacons and probe responses reach the IE dissector only when their advertised tags
        // change, so the rtlwifi P2P check runs here on every one; the alert rate limit covers
        // repeats
        auto check_rtlwifi_p2p = [&](size_t p2p_attrs) {
            if (p2p_attrs == std::string_view::npos)
                return;

            const auto tagged = chunk->substr(packinfo->header_offset);
            if (!dot11_wfa_p2p_ie::noa_exceeds_rtlwifi_max(tagged.substr(p2p_attrs)))
                return;

            const auto chan = packinfo->chan_switch.cur_channel;
            raise_rtlwifi_p2p(*alertracker, alert_rtlwifi_p2p_ref, in_pack, packinfo.get(),
                    chan != 0 ? fmt::format("{}", chan) : packinfo->channel);
        };

        // The elements of association and authentication frames, walked on every frame, unlike
        // the IE tag dissector; protected bodies are ciphertext
        auto walk_elements = [&](size_t offset, ids_ie_frame kind) {
            if (fc.wep() || offset > chunk->length())
                return;

            // FILS authentication frames carry no ciphertext; (re)association frames do
            const auto walk = dot11_ids::walk_ies(chunk->substr(offset),
                    kind == ids_ie_frame::authentication ? dot11_ids::ie_walk_end::body :
                    dot11_ids::ie_walk_end::fils_session);
            packinfo->ie_walk_clean = walk.clean;

            if (kind == ids_ie_frame::assoc_request) {
                packinfo->ids_elements = dot11_ids::summarize_elements(walk);

                const auto note_ssid = [](dot11_packinfo::ids_ssid_element& e, std::optional<std::string_view> body) {
                    e.name = dot11_ids::classify_assoc_ssid(body);
                    if (e.name != dot11_ids::assoc_ssid_name::named)
                        return;
                    e.csum = static_cast<uint32_t>(ssid_hash(*body, static_cast<unsigned int>(body->size())));
                    e.text = munge_to_printable(body->data(), body->size());
                };

                packinfo->ids_ssid_count = walk.ssid_count;
                note_ssid(packinfo->ids_ssid[0], walk.ssid);
                if (walk.ssid_count > 1)
                    note_ssid(packinfo->ids_ssid[1], walk.ssid_last);
            }

            if (ids_checks)
                check_ids_elements(in_pack, packinfo.get(), walk, kind);
        };

        // Beacons and probe responses, from walk_adv_ies; like the rtlwifi P2P check this runs
        // on every frame, and the alert rate limit covers repeats
        auto check_adv_shape = [&](const adv_ie_shape& shape) {
            if (fc.wep())
                return;

            packinfo->ie_walk_clean = shape.clean;
            packinfo->ids_elements = shape.elements;

            if (ids_checks && shape.bad_ht_op_len.has_value())
                raise_bad_ht_op_len(in_pack, packinfo.get(), *shape.bad_ht_op_len);
        };

        // Association and reassociation frames have no timestamp or beacon interval; their
        // body starts directly with the capability field
        const char *capability = nullptr;

        switch (fc.subtype()) {
            case 0:
                if (chunk->length() < mgmt_hdr + 12) {
                    packinfo->corrupt = 1;
                    in_pack->insert(pack_comp_80211, packinfo);
                    return 0;
                }

                if (chunk->data() == nullptr) {
                    return 0;
                }

                capability = &chunk->data()[mgmt_hdr];
                packinfo->header_offset = mgmt_hdr + 4;

                packinfo->subtype = packet_sub_association_req;

                packinfo->dest_mac = mac_addr(addr0, PHY80211_MAC_LEN);
                packinfo->source_mac = mac_addr(addr1, PHY80211_MAC_LEN);
                packinfo->bssid_mac = mac_addr(addr2, PHY80211_MAC_LEN);

                packinfo->ietag_csum =
                    crc32_fast(chunk->data() + packinfo->header_offset,
                            chunk->length() - packinfo->header_offset);

                walk_elements(packinfo->header_offset, ids_ie_frame::assoc_request);

                break;

            case 1:
            case 3:
                // Capability, status code, association ID; a rejected association may
                // carry no IE tags at all
                if (chunk->length() < mgmt_hdr + 6) {
                    packinfo->corrupt = 1;
                    in_pack->insert(pack_comp_80211, packinfo);
                    return 0;
                }

                if (chunk->data() == nullptr) {
                    return 0;
                }

                capability = &chunk->data()[mgmt_hdr];
                packinfo->header_offset = mgmt_hdr + 6;

                if (fc.subtype() == 1)
                    packinfo->subtype = packet_sub_association_resp;
                else
                    packinfo->subtype = packet_sub_reassociation_resp;

                packinfo->dest_mac = mac_addr(addr0, PHY80211_MAC_LEN);
                packinfo->source_mac = mac_addr(addr1, PHY80211_MAC_LEN);
                packinfo->bssid_mac = mac_addr(addr2, PHY80211_MAC_LEN);

                packinfo->ietag_csum =
                    crc32_fast(chunk->data() + packinfo->header_offset,
                            chunk->length() - packinfo->header_offset);

                walk_elements(packinfo->header_offset, ids_ie_frame::assoc_response);

                break;

            case 2:
                if (chunk->length() < mgmt_hdr + 12) {
                    packinfo->corrupt = 1;
                    in_pack->insert(pack_comp_80211, packinfo);
                    return 0;
                }

                if (chunk->data() == nullptr) {
                    return 0;
                }


                capability = &chunk->data()[mgmt_hdr];
                packinfo->header_offset = mgmt_hdr + 10;

                packinfo->subtype = packet_sub_reassociation_req;

                packinfo->dest_mac = mac_addr(addr0, PHY80211_MAC_LEN);
                packinfo->source_mac = mac_addr(addr1, PHY80211_MAC_LEN);
                packinfo->bssid_mac = mac_addr(addr2, PHY80211_MAC_LEN);

                packinfo->ietag_csum =
                    crc32_fast(chunk->data() + packinfo->header_offset,
                            chunk->length() - packinfo->header_offset);

                walk_elements(packinfo->header_offset, ids_ie_frame::assoc_request);

                break;

            case 4:
                if (chunk->data() == nullptr)
                    return 0;

                packinfo->subtype = packet_sub_probe_req;

                packinfo->distrib = distrib_to;

                packinfo->header_offset = mgmt_hdr;
                fixparm.reset();

                packinfo->dest_mac = mac_addr(addr0, PHY80211_MAC_LEN);
                packinfo->source_mac = mac_addr(addr1, PHY80211_MAC_LEN);
                packinfo->bssid_mac = mac_addr(addr2, PHY80211_MAC_LEN);

                packinfo->ietag_csum =
                    crc32_fast(chunk->data() + packinfo->header_offset,
                            chunk->length() - packinfo->header_offset);

                break;

            case 5:
                if (chunk->length() < mgmt_hdr + dot11_fixed_parameters::wire_len) {
                    packinfo->corrupt = 1;
                    in_pack->insert(pack_comp_80211, packinfo);
                    return 0;
                }

                if (chunk->data() == nullptr) {
                    return 0;
                }

                fixparm.emplace(mgmt_data + mgmt_hdr);
                packinfo->header_offset = mgmt_hdr + dot11_fixed_parameters::wire_len;

                packinfo->subtype = packet_sub_probe_resp;

                packinfo->dest_mac = mac_addr(addr0, PHY80211_MAC_LEN);
                packinfo->source_mac = mac_addr(addr1, PHY80211_MAC_LEN);
                packinfo->bssid_mac = mac_addr(addr2, PHY80211_MAC_LEN);

                {
                    size_t p2p_attrs = std::string_view::npos;
                    adv_ie_shape shape;
                    packinfo->ietag_csum =
                        walk_adv_ies(reinterpret_cast<const uint8_t *>(chunk->data()) + packinfo->header_offset,
                            chunk->length() - packinfo->header_offset, packinfo->chan_switch,
                            packinfo->qbss_load, packinfo->mbssid_csum, p2p_attrs, shape);
                    check_rtlwifi_p2p(p2p_attrs);
                    check_adv_shape(shape);
                }

                break;

            case dot11_its::mgmt_subtype_timing_advertisement:
                // Only OCB Timing Advertisements are classified; any other subtype 6 frame is
                // left unknown with no addresses, as before
                if (!dot11_its::is_ocb(fc.type(), fc.subtype(), fc.to_ds(), fc.from_ds(),
                            std::span<const uint8_t>(addr2, PHY80211_MAC_LEN))) {
                    packinfo->subtype = packet_sub_unknown;
                    break;
                }

                if (chunk->length() < mgmt_hdr + dot11_its::timing_advertisement_fixed_len) {
                    packinfo->corrupt = 1;
                    in_pack->insert(pack_comp_80211, packinfo);
                    return 0;
                }

                // The capability field isn't read: the IBSS bit would make an OCB station ad-hoc
                packinfo->header_offset = mgmt_hdr + dot11_its::timing_advertisement_fixed_len;

                packinfo->subtype = packet_sub_timing_advertisement;
                packinfo->ocb = true;

                packinfo->dest_mac = mac_addr(addr0, PHY80211_MAC_LEN);
                packinfo->source_mac = mac_addr(addr1, PHY80211_MAC_LEN);
                packinfo->bssid_mac = mac_addr(addr2, PHY80211_MAC_LEN);
                break;

            case 8:
                if (chunk->length() < mgmt_hdr + dot11_fixed_parameters::wire_len) {
                    packinfo->corrupt = 1;
                    in_pack->insert(pack_comp_80211, packinfo);
                    return 0;
                }

                if (chunk->data() == nullptr) {
                    return 0;
                }

                fixparm.emplace(mgmt_data + mgmt_hdr);
                packinfo->header_offset = mgmt_hdr + dot11_fixed_parameters::wire_len;

                packinfo->subtype = packet_sub_beacon;

                packinfo->dest_mac = mac_addr(addr0, PHY80211_MAC_LEN);
                packinfo->source_mac = mac_addr(addr1, PHY80211_MAC_LEN);
                packinfo->bssid_mac = mac_addr(addr2, PHY80211_MAC_LEN);

                // Look for MSF opcode beacons before tag decode
                if (packinfo->source_mac == msfopcode_mac) {
                    _ALERT(alert_msfbcomssid_ref, in_pack, packinfo,
                           "MSF-style poisoned beacon packet for Broadcom drivers detected");
                }

                {
                    // The poisoned option sits 1144 bytes into the elements (byte 1180 of a
                    // beacon without HT Control)
                    constexpr std::size_t msf_netgear_ie_offset = 1144;
                    constexpr std::string_view msf_netgear_option{"\x6a\x39\x58\x01", 4};
                    const auto msf_pos = packinfo->header_offset + msf_netgear_ie_offset;

                    if (chunk->length() >= msf_pos + msf_netgear_option.length() &&
                            chunk->substr(msf_pos, msf_netgear_option.length()) == msf_netgear_option)
                        _ALERT(alert_msfnetgearbeacon_ref, in_pack, packinfo,
                               "MSF-style poisoned options in over-sized beacon for Netgear "
                               "driver attack");
                }

                packinfo->beacon_interval = fixparm->beacon;

                {
                    size_t p2p_attrs = std::string_view::npos;
                    adv_ie_shape shape;
                    packinfo->ietag_csum =
                        walk_adv_ies(reinterpret_cast<const uint8_t *>(chunk->data()) + packinfo->header_offset,
                            chunk->length() - packinfo->header_offset, packinfo->chan_switch,
                            packinfo->qbss_load, packinfo->mbssid_csum, p2p_attrs, shape);
                    check_rtlwifi_p2p(p2p_attrs);
                    check_adv_shape(shape);
                }

                break;

            case 9:
                if (chunk->length() < mgmt_hdr + dot11_fixed_parameters::wire_len) {
                    packinfo->corrupt = 1;
                    in_pack->insert(pack_comp_80211, packinfo);
                    return 0;
                }

                fixparm.emplace(mgmt_data + mgmt_hdr);
                packinfo->header_offset = mgmt_hdr + dot11_fixed_parameters::wire_len;

                packinfo->subtype = packet_sub_atim;

                packinfo->dest_mac = mac_addr(addr0, PHY80211_MAC_LEN);
                packinfo->source_mac = mac_addr(addr1, PHY80211_MAC_LEN);
                packinfo->bssid_mac = mac_addr(addr2, PHY80211_MAC_LEN);

                packinfo->distrib = distrib_unknown;
                break;

            case 10:
                if (chunk->length() < mgmt_hdr + 2) {
                    packinfo->corrupt = 1;
                    in_pack->insert(pack_comp_80211, packinfo);
                    return 0;
                }

                packinfo->subtype = packet_sub_disassociation;

                packinfo->header_offset = mgmt_hdr;
                fixparm.reset();

                packinfo->dest_mac = mac_addr(addr0, PHY80211_MAC_LEN);
                packinfo->source_mac = mac_addr(addr1, PHY80211_MAC_LEN);
                packinfo->bssid_mac = mac_addr(addr2, PHY80211_MAC_LEN);

                packinfo->mgt_reason_code = kismet::load_le<uint16_t>(mgmt_data + mgmt_hdr);

                if ((packinfo->mgt_reason_code >= 25 && packinfo->mgt_reason_code <= 31) ||
                    packinfo->mgt_reason_code > 45) {

                    _ALERT(alert_disconinvalid_ref, in_pack, packinfo,
                           censor::format("Unknown disassociation code {} from network {}",
                               n_to_string<unsigned int>(packinfo->mgt_reason_code, 0, 1),
                               packinfo->bssid_mac));
                }

                break;

            case 11:
                if (chunk->length() < mgmt_hdr + 2) {
                    packinfo->corrupt = 1;
                    in_pack->insert(pack_comp_80211, packinfo);
                    return 0;
                }

                packinfo->subtype = packet_sub_authentication;

                packinfo->header_offset = mgmt_hdr;
                fixparm.reset();

                packinfo->dest_mac = mac_addr(addr0, PHY80211_MAC_LEN);
                packinfo->source_mac = mac_addr(addr1, PHY80211_MAC_LEN);
                packinfo->bssid_mac = mac_addr(addr2, PHY80211_MAC_LEN);

                packinfo->mgt_reason_code = kismet::load_le<uint16_t>(mgmt_data + mgmt_hdr);

                // Algorithm, transaction sequence number, status.  Elements follow directly only
                // for open system (0), shared key (1), FT (2) and FILS SK (4); SAE (3), FILS with
                // PFS (5) and FILS PK (6) put their own group and key fields first, and PASN (7)
                // and vendor algorithms aren't walked.  A protected body (shared key, sequence 3)
                // is encrypted and not read at all
                if (!fc.wep() && chunk->length() >= mgmt_hdr + 6) {
                    packinfo->auth_parsed = true;
                    packinfo->auth_alg = kismet::load_le<uint16_t>(mgmt_data + mgmt_hdr);
                    packinfo->auth_seq = kismet::load_le<uint16_t>(mgmt_data + mgmt_hdr + 2);
                    packinfo->auth_status = kismet::load_le<uint16_t>(mgmt_data + mgmt_hdr + 4);

                    if (packinfo->auth_alg <= dot11_ids::auth_alg_ft || packinfo->auth_alg == dot11_ids::auth_alg_fils_sk)
                        walk_elements(mgmt_hdr + 6, ids_ie_frame::authentication);
                }

                break;

            case 12:
                if (chunk->length() < mgmt_hdr + 2) {
                    packinfo->corrupt = 1;
                    in_pack->insert(pack_comp_80211, packinfo);
                    return 0;
                }

                packinfo->subtype = packet_sub_deauthentication;

                packinfo->header_offset = mgmt_hdr;
                fixparm.reset();

                packinfo->dest_mac = mac_addr(addr0, PHY80211_MAC_LEN);
                packinfo->source_mac = mac_addr(addr1, PHY80211_MAC_LEN);
                packinfo->bssid_mac = mac_addr(addr2, PHY80211_MAC_LEN);

                packinfo->mgt_reason_code = kismet::load_le<uint16_t>(mgmt_data + mgmt_hdr);

                if ((packinfo->mgt_reason_code >= 25 && packinfo->mgt_reason_code <= 31) ||
                    packinfo->mgt_reason_code > 45) {

                    _ALERT(alert_deauthinvalid_ref, in_pack, packinfo,
                           censor::format("Unknown deauthentication code {} from network {}",
                               n_to_string<unsigned int>(packinfo->mgt_reason_code, 0, 1),
                               packinfo->bssid_mac));
                }

                break;

            case 13:
                packinfo->dest_mac = mac_addr(addr0, PHY80211_MAC_LEN);
                packinfo->source_mac = mac_addr(addr1, PHY80211_MAC_LEN);
                packinfo->bssid_mac = mac_addr(addr2, PHY80211_MAC_LEN);

                // The body of a protected action frame starts with the CCMP header, never the
                // category.  Unprotected ones are judged before the length check below, which
                // drops the short WNM frames the mt_wifi checks look for.
                if (!fc.wep() && chunk->length() >= mgmt_hdr + 2) {
                    packinfo->action_parsed = true;
                    packinfo->action_category = mgmt_data[mgmt_hdr];
                    packinfo->action_code = mgmt_data[mgmt_hdr + 1];

                    if (ids_checks)
                        check_ids_action(in_pack, packinfo.get(), chunk->substr(mgmt_hdr), frame_len);
                }

                if (chunk->length() < mgmt_hdr + 6) {
                    packinfo->corrupt = 1;
                    in_pack->insert(pack_comp_80211, packinfo);
                    return 0;
                }

                packinfo->subtype = packet_sub_action;

                // Action frames have their own structure and a non-traditional
                // fixed parameters field, handle it all here; the body starts with
                // the category code after the header
                packinfo->header_offset = mgmt_hdr;
                fixparm.reset();

                // Action frames can be encrypted; we can't do anything with them if they are.

                if (!fc.wep()) {
                    membuf pack_membuf((char *) &chunk->data()[packinfo->header_offset],
                                       (char *) &(chunk->data()[chunk->length()]));
                    std::istream pack_stream(&pack_membuf);

                    dot11_action action;

                    try {
                        kaitai::kstream ks(&pack_stream);
                        action.parse(ks);
                    } catch (const std::exception& e) {
                        // fprintf(stderr, "debug - unable to parse action frame - %s\n", e.what());
                        packinfo->corrupt = 1;
                        in_pack->insert(pack_comp_80211, packinfo);
                        return 0;
                    }

                    // Channel switch announcements, action 4 of spectrum management (a CSA
                    // element follows) and public (mode, operating class, channel, count)
                    {
                        const auto act =
                            reinterpret_cast<const uint8_t *>(chunk->data()) + packinfo->header_offset;
                        const auto act_len = chunk->length() - packinfo->header_offset;
                        auto& cs = packinfo->chan_switch;

                        if (action.category_code() == dot11_action::category_code_spectrum_management &&
                                act_len >= 7 && act[1] == 4 && act[2] == 37 && act[3] >= 3) {
                            cs.src = dot11_chan_switch::source::action_csa;
                            cs.mode = act[4];
                            cs.new_channel = act[5];
                            cs.count = act[6];
                        } else if (action.category_code() == dot11_action::category_code_public &&
                                act_len >= 6 && act[1] == 4) {
                            cs.src = dot11_chan_switch::source::action_ecsa;
                            cs.mode = act[2];
                            cs.op_class = act[3];
                            cs.new_channel = act[4];
                            cs.count = act[5];
                        }
                    }

                    // NAN service discovery frames (public action, vendor specific, WFA
                    // OUI type 0x13) can carry Remote ID
                    if (action.category_code() == dot11_action::category_code_public &&
                            chunk->length() > packinfo->header_offset + 6) {
                        const auto act =
                            reinterpret_cast<const uint8_t *>(chunk->data()) + packinfo->header_offset;

                        if (act[1] == 0x09 && act[2] == 0x50 && act[3] == 0x6F && act[4] == 0x9A &&
                                act[5] == 0x13) {
                            auto rid = packetchain->new_packet_component<uav_remoteid_packinfo>();

                            if (odid::decode_nan_attributes(act + 6,
                                        chunk->length() - packinfo->header_offset - 6,
                                        rid->counter, rid->messages)) {
                                rid->transport = "Wi-Fi NAN";
                                rid->device_mac = packinfo->source_mac;
                                in_pack->insert(pack_comp_remoteid, rid);
                            }
                        }
                    }

                    // RMM for wids purposes
                    if (action.category_code() == dot11_action::category_code_radio_measurement) {
                        // Scan the action IE tags
                        dot11_ie rmm_tags;

                        try {
                            rmm_tags.parse(action.tags_data());
                        } catch (const std::exception& e) {
                            // fprintf(stderr, "debug - invalid ie rmm tags: %s\n", e.what());
                            packinfo->corrupt = 1;
                            in_pack->insert(pack_comp_80211, packinfo);
                            return 0;
                        }

                        for (const auto& t : rmm_tags.tags()) {
                            if (t.tag_num() == 52) {
                                try {
                                    dot11_ie_52_rmm ie_rmm;
                                    ie_rmm.parse(t.tag_data());

                                    if (ie_rmm.channel_number() > 0xE0) {
                                        auto al = censor::format("IEE80211 Access Point BSSID {} "
                                            "reporting an 802.11k neighbor channel of {} which is "
                                            "greater than the maximum channel, 224.  This may be an "
                                            "exploit attempt against Broadcom chipsets used in mobile "
                                            "devices.",
                                            packinfo->bssid_mac, (unsigned int) ie_rmm.channel_number());

                                        alertracker->raise_alert(alert_11kneighborchan_ref, in_pack,
                                                                 packinfo->bssid_mac, packinfo->source_mac,
                                                                 packinfo->dest_mac, packinfo->other_mac,
                                                                 packinfo->channel, al);
                                    }

                                } catch (...) { }
                            }
                        }
                    }
                }

                break;

            case 14:
                if (chunk->length() < mgmt_hdr + 6) {
                    packinfo->corrupt = 1;
                    in_pack->insert(pack_comp_80211, packinfo);
                    return 0;
                }

                packinfo->subtype = packet_sub_action_noack;

                packinfo->header_offset = mgmt_hdr;
                fixparm.reset();

                packinfo->dest_mac = mac_addr(addr0, PHY80211_MAC_LEN);
                packinfo->source_mac = mac_addr(addr1, PHY80211_MAC_LEN);
                packinfo->bssid_mac = mac_addr(addr2, PHY80211_MAC_LEN);
                break;

            default:
                packinfo->subtype = packet_sub_unknown;
                break;
        }

        if (capability != nullptr) {
            uint16_t cap;
            memcpy(&cap, capability, sizeof(cap));
            cap = kis_letoh16(cap);

            packinfo->ess = cap & 0x01;
            packinfo->ibss = (cap >> 1) & 0x01;

            if (packinfo->ess == 0 && packinfo->ibss == 1) {
                packinfo->distrib = distrib_adhoc;
            }
        }

        if (fixparm.has_value()) {
            // Set the transmitter info
            packinfo->ess = fixparm->ess();
            packinfo->ibss = fixparm->ibss();

            // Pull the fixparm ibss info
            if (fixparm->ess() == 0 && fixparm->ibss() == 1) {
                packinfo->distrib = distrib_adhoc;
            }

            // Pull the fixparm timestamp
            packinfo->timestamp = fixparm->timestamp;
        }

    } else if (fc.type() == packet_data) {
        packinfo->type = packet_data;
        in_pack->common_info.type = packet_basic_data;

        switch (fc.subtype()) {
            case 0:
                packinfo->subtype = packet_sub_data;
                break;
            case 1:
                packinfo->subtype = packet_sub_data_cf_ack;
                break;
            case 2:
                packinfo->subtype = packet_sub_data_cf_poll;
                break;
            case 3:
                packinfo->subtype = packet_sub_data_cf_ack_poll;
                break;
            case 4:
                packinfo->subtype = packet_sub_data_null;
                break;
            case 5:
                packinfo->subtype = packet_sub_cf_ack;
                break;
            case 6:
                packinfo->subtype = packet_sub_cf_ack_poll;
                break;
            case 8:
                packinfo->subtype = packet_sub_data_qos_data;
                break;
            case 9:
                packinfo->subtype = packet_sub_data_qos_data_cf_ack;
                break;
            case 10:
                packinfo->subtype = packet_sub_data_qos_data_cf_poll;
                break;
            case 11:
                packinfo->subtype = packet_sub_data_qos_data_cf_ack_poll;
                break;
            case 12:
                packinfo->subtype = packet_sub_data_qos_null;
                break;
            case 14:
                packinfo->subtype = packet_sub_data_qos_cf_poll_nod;
                break;
            case 15:
                packinfo->subtype = packet_sub_data_qos_cf_ack_poll;
                break;
            default:
                packinfo->corrupt = 1;
                packinfo->subtype = packet_sub_unknown;
                in_pack->insert(pack_comp_80211, packinfo);
                return 0;
        }

        // Extract ID's
        switch (packinfo->distrib) {
        case distrib_adhoc:

            packinfo->dest_mac = mac_addr(addr0, PHY80211_MAC_LEN);
            packinfo->source_mac = mac_addr(addr1, PHY80211_MAC_LEN);
            packinfo->bssid_mac = mac_addr(addr2, PHY80211_MAC_LEN);

            if (packinfo->bssid_mac.longmac == 0)
                packinfo->bssid_mac = packinfo->source_mac;

            packinfo->ocb = dot11_its::is_ocb(fc.type(), fc.subtype(), fc.to_ds(), fc.from_ds(),
                    std::span<const uint8_t>(addr2, PHY80211_MAC_LEN));

            break;
        case distrib_from:
            packinfo->dest_mac = mac_addr(addr0, PHY80211_MAC_LEN);
            packinfo->bssid_mac = mac_addr(addr1, PHY80211_MAC_LEN);
            packinfo->source_mac = mac_addr(addr2, PHY80211_MAC_LEN);
            break;
        case distrib_to:
            packinfo->bssid_mac = mac_addr(addr0, PHY80211_MAC_LEN);
            packinfo->source_mac = mac_addr(addr1, PHY80211_MAC_LEN);
            packinfo->dest_mac = mac_addr(addr2, PHY80211_MAC_LEN);
            break;
        case distrib_inter:
            // If we aren't long enough to hold a intra-ds packet, bail
            if (chunk->length() < 30) {
                // fprintf(stderr, "debug - distrib unknown, chunk %d\n", chunk->length);
                packinfo->corrupt = 1;
                in_pack->insert(pack_comp_80211, packinfo);
                return 0;
            }

            packinfo->receive_mac = mac_addr(addr0, PHY80211_MAC_LEN);
            packinfo->transmit_mac = mac_addr(addr1, PHY80211_MAC_LEN);
            packinfo->dest_mac = mac_addr(addr2, PHY80211_MAC_LEN);
            packinfo->source_mac = mac_addr(addr3, PHY80211_MAC_LEN);

            packinfo->distrib = distrib_inter;

            break;

        case distrib_unknown:
            // If we aren't long enough to hold a intra-ds packet, bail
            if (chunk->length() < 30) {
                packinfo->corrupt = 1;
                in_pack->insert(pack_comp_80211, packinfo);
                return 0;
            }

            packinfo->bssid_mac = mac_addr(addr0, PHY80211_MAC_LEN);
            packinfo->source_mac = mac_addr(addr3, PHY80211_MAC_LEN);
            packinfo->dest_mac = mac_addr(addr0, PHY80211_MAC_LEN);

            packinfo->distrib = distrib_inter;

            break;
        default:
            packinfo->corrupt = 1;
            in_pack->insert(pack_comp_80211, packinfo);
            return 0;
            break;
        }

        // The body starts after QoS Control and, in QoS frames with Order set, HT Control; a
        // frame captured shorter than that has no body, and every reader checks the length
        packinfo->header_offset = dot11_data_header::len(fc);

        // WEP/Protected on data frames means encrypted, not WEP, sometimes
        if (fc.wep()) {
            bool alt_crypt = false;

            // We can't really know if it's WPA1 or WPA2 from just a data frame so
            // set a generic 'wpa'
            if (packinfo->header_offset + 2 < chunk->length()) {
                if (chunk->data()[packinfo->header_offset + 2] == 0) {
                    packinfo->cryptset |= dot11_crypt_general_wpa;
                    in_pack->common_info.basic_crypt_set |= KIS_DEVICE_BASICCRYPT_ENCRYPTED;
                    alt_crypt = true;
                }  else if (chunk->data()[packinfo->header_offset + 1] & 0x20) {
                    packinfo->cryptset |= dot11_crypt_general_wpa;
                    in_pack->common_info.basic_crypt_set |= KIS_DEVICE_BASICCRYPT_ENCRYPTED;
                    alt_crypt = true;
                }
            }

            // Try setting wep if we can't determine what it is otherwise
            if (!alt_crypt) {
                packinfo->cryptset |= dot11_crypt_general_wep;
                in_pack->common_info.basic_crypt_set |= KIS_DEVICE_BASICCRYPT_ENCRYPTED;
            }
        }

        if (ids_checks && (fc.more_fragments() || packinfo->frag_number != 0)) {
            dot11_ids::data_fragment frag;
            frag.more_fragments = fc.more_fragments();
            frag.frag_number = packinfo->frag_number;
            frag.protected_frame = fc.wep();
            frag.wire_len = frame_len.wire;
            frag.body_captured = chunk->length() > packinfo->header_offset ?
                chunk->length() - packinfo->header_offset : 0;
            frag.uncut = frame_len.uncut;
            check_ids_fragment(in_pack, packinfo.get(), frag);
        }

        // Before hidedata cuts the body; only its LLC/SNAP header is read
        if (ids_checks && !fc.wep()) {
            const auto body_pos = std::min<size_t>(packinfo->header_offset, chunk->length());
            check_ids_unprotected_data(packinfo.get(), chunk->substr(body_pos), fc);
        }

        // Calculate the data size based on the original capture length, but use chunk length for
        // all other operations since that's the size of the buffer
        ssize_t datasize = chunk->length() - packinfo->header_offset;

        // A frame captured short (snap length, truncate_data) still had its full size on the
        // air; count what's missing from the capture too, which includes any FCS
        auto linkframe = in_pack->fetch<kis_datachunk>(pack_comp_linkframe);
        if (linkframe != nullptr && in_pack->original_len > linkframe->length())
            datasize += in_pack->original_len - linkframe->length();

        if (datasize > 0) {
            packinfo->datasize = datasize;
            in_pack->common_info.datasize = datasize;
        }

        // hidedata: cut data frames to the 802.11 header right after the type is known, so
        // neither later stages nor the logs and streams see their contents
        if (!dissect_data)
            hidedata_truncate(in_pack, chunk, packinfo);

        // datasize counts what the capture cut off, so a frame captured shorter than its
        // header can still have a positive size; only read a payload that's in the buffer
        if (packinfo->cryptset == 0 && dissect_data && datasize > 0 &&
                chunk->length() > packinfo->header_offset) {
            // Keep whatever datachunk we already found
            auto datachunk = in_pack->fetch<kis_datachunk>(pack_comp_datapayload);

            if (datachunk == nullptr) {
                // Don't set a DLT on the data payload, since we don't know what it is
                // but it's not 802.11.
                datachunk = packetchain->new_packet_component<kis_datachunk>();
                datachunk->set_data(chunk->substr(packinfo->header_offset,
                            chunk->length() - packinfo->header_offset));
                in_pack->insert(pack_comp_datapayload, datachunk);
            }

            // Dot1x frames
            // +1 for the version byte at header_offset + hot1x off
            // +3 for the offset past LLC_UI
            if ((LLC_UI_OFFSET + 4 + sizeof(DOT1X_PROTO)) < chunk->length() &&
                memcmp(&(chunk->data()[LLC_UI_OFFSET + 3]), DOT1X_PROTO, sizeof(DOT1X_PROTO)) == 0) {

                auto datainfo = packetchain->new_packet_component<kis_data_packinfo>();

                datainfo->proto = proto_eap;

                // printf("debug - dot1x frame?\n");
                // It's dot1x, is it LEAP?
                //
                // Make sure its an EAP socket
                unsigned int offset = DOT1X_OFFSET;

                // Dot1x bits
                uint8_t dot1x_version = chunk->data()[offset];
                uint8_t dot1x_type = chunk->data()[offset + 1];
                // uint16_t dot1x_length = kis_extract16(&(chunk->data[offset + 2]));

                offset += EAP_OFFSET;

                if (dot1x_version != 1 || dot1x_type != 0 ||
                    offset + EAP_PACKET_SIZE > chunk->length()) {
                    goto eap_end;
                }

                // Eap bits
                uint8_t eap_code = chunk->data()[offset];
                // uint8_t eap_id = chunk->data[offset + 1];
                uint16_t eap_length = kis_extractBE16(&(chunk->data()[offset + 2]));
                uint8_t eap_type = chunk->data()[offset + 4];

                unsigned int rawlen;
                char *rawid;

                if (offset + eap_length > chunk->length()) {
                    goto eap_end;
                }

                packinfo->cryptset |= crypt_eap;
                in_pack->common_info.basic_crypt_set |= KIS_DEVICE_BASICCRYPT_ENCRYPTED;
                switch (eap_type) {
                    case EAP_TYPE_LEAP:
                        datainfo->field1 = eap_code;
                        packinfo->cryptset |= dot11_crypt_eap_leap;
                        break;
                    case EAP_TYPE_TLS:
                        datainfo->field1 = eap_code;
                        packinfo->cryptset |= dot11_crypt_eap_tls;
                        break;
                    case EAP_TYPE_TTLS:
                        datainfo->field1 = eap_code;
                        packinfo->cryptset |= dot11_crypt_eap_ttls;
                        break;
                    case EAP_TYPE_PEAP:
                        // printf("debug - peap!\n");
                        datainfo->field1 = eap_code;
                        packinfo->cryptset |= dot11_crypt_eap_peap;
                        break;
                    case EAP_TYPE_IDENTITY:
                        if (eap_code == EAP_CODE_RESPONSE) {
                            if (eap_length < 5) {
                                packinfo->corrupt = 1;
                                return -1;
                            }

                            rawlen = eap_length - 5;
                            rawid = new char[rawlen + 1];
                            memcpy(rawid, &(chunk->data()[offset + 5]), rawlen);
                            rawid[rawlen] = 0;

                            datainfo->auxstring = munge_to_printable(std::string(rawid, rawlen));
                            delete[] rawid;
                        }

                        break;
                    default:
                        break;
                }

                in_pack->insert(pack_comp_basicdata, datainfo);
            }

eap_end:
            ;

        }
    } else if (fc.type() == packet_extension) {
        try {
            packinfo->s1g.parse(chunk.get());
        } catch (...) {
            packinfo->corrupt = 1;
            return -1;
        }

        packinfo->header_offset = packinfo->s1g.header_len();

        switch (packinfo->s1g.fc_subtype()) {
            case packet_sub_s1g_beacon:
                packinfo->type = packet_extension;
                packinfo->subtype = packet_sub_s1g_beacon;
                packinfo->bssid_mac = packinfo-> s1g.addr0_mac();
                packinfo->source_mac = packinfo->bssid_mac;

                packinfo->ietag_csum =
                    crc32_fast(chunk->data() + packinfo->header_offset,
                            chunk->length() - packinfo->header_offset);

                break;
        }

    }

    // Populate the common addressing
    in_pack->common_info.source = packinfo->source_mac;
    in_pack->common_info.dest = packinfo->dest_mac;
    in_pack->common_info.network = packinfo->bssid_mac;
    in_pack->common_info.transmitter = packinfo->transmit_mac;

    // Only complete data and management frames get here; A2 is always the transmitter
    if (!packinfo->corrupt && (packinfo->type == packet_management || packinfo->type == packet_data)) {
        in_pack->common_info.retry_valid = true;
        in_pack->common_info.retry = packinfo->retry != 0;
        in_pack->common_info.link_tx = mac_addr(addr1, PHY80211_MAC_LEN);
    }

    in_pack->common_info.type = packet_basic_data;

    in_pack->insert(pack_comp_80211, packinfo);

    return 1;
}

void kis_80211_phy::packet_dot11_parse_ie_list(kis_packet* in_pack, dot11_packinfo* packinfo) {
    // don't double-parse
    if (packinfo->ie_tags_listed.size()) {
        return;
    }

    if (packinfo->ie_tags.size() == 0) {
        // If we can't have IE tags at all
        if (packinfo->type != packet_management || !(
                    packinfo->subtype == packet_sub_beacon ||
                    packinfo->subtype == packet_sub_probe_req ||
                    packinfo->subtype == packet_sub_probe_resp ||
                    packinfo->subtype == packet_sub_association_req ||
                    packinfo->subtype == packet_sub_reassociation_req)) {
            return;
        }

        // If we can't grab an 802.11 chunk, grab the raw link frame
        auto chunk = in_pack->fetch<kis_datachunk>(pack_comp_decap, pack_comp_linkframe);

        if (chunk == nullptr) {
            return;
        }

        // If we don't have a dot11 frame, throw it away
        if (chunk->dlt != KDLT_IEEE802_11)
            return;

        try {
            packinfo->ie_tags.parse_bytes(chunk->substr(packinfo->header_offset));
        } catch (const std::exception& e) {
            return;
        }
    }

    for (const auto& ie_tag : packinfo->ie_tags.tags()) {
        if (ie_tag.tag_num() == 150) {
            try {
                dot11_ie_150_vendor vendor;
                vendor.parse(ie_tag.tag_data());

                packinfo->ie_tags_listed.push_back(ie_tag_tuple{150, vendor.vendor_oui_int(), vendor.vendor_oui_type()});
            } catch (const std::exception &e) {
                return;
            }
        } else if (ie_tag.tag_num() == 221) {
            try {
                dot11_ie_150_vendor vendor;
                vendor.parse(ie_tag.tag_data());

                packinfo->ie_tags_listed.push_back(ie_tag_tuple{221, vendor.vendor_oui_int(), vendor.vendor_oui_type()});
            } catch (const std::exception &e) {
                return;
            }
        } else {
            packinfo->ie_tags_listed.push_back(ie_tag_tuple{ie_tag.tag_num(), 0, 0});
        }
    }
}

unsigned int kis_80211_phy::packet_dot11_parse_mbssid(kis_packet* in_pack, dot11_packinfo* packinfo) {
    packinfo->mbssid.reset();

    if (packinfo->ie_tags.size() == 0) {
        auto chunk = in_pack->fetch<kis_datachunk>(pack_comp_decap, pack_comp_linkframe);

        if (chunk == nullptr || chunk->dlt != KDLT_IEEE802_11 ||
                packinfo->header_offset >= chunk->length())
            return 0;

        try {
            packinfo->ie_tags.parse_bytes(chunk->substr(packinfo->header_offset));
        } catch (const std::exception& e) {
            packinfo->ie_tags.reset();
            return 0;
        }
    }

    unsigned int truncated = 0;

    for (const auto& ie_tag : packinfo->ie_tags.tags()) {
        if (ie_tag.tag_num() != 71)
            continue;

        try {
            packinfo->mbssid.parse(ie_tag.tag_data());
        } catch (const std::exception& e) {
            truncated++;
        }
    }

    return truncated;
}

std::shared_ptr<dot11_packinfo> kis_80211_phy::build_mbssid_packinfo(const dot11_packinfo *tx,
        const dot11_ie_71_mbssid::nontransmitted_profile& profile, const mac_addr& bssid) {
    // Elements are matched by id, extension tags by extension id, and vendor tags by OUI
    // and type, the way the Linux cfg80211 inheritance does
    auto match_key = [](const dot11_ie::dot11_ie_tag& t) -> uint64_t {
        const auto& d = t.tag_data();

        if (t.tag_num() == 255 && d.length() >= 1)
            return (1ULL << 32) | (uint8_t) d[0];

        if (t.tag_num() == 221 && d.length() >= 4)
            return (2ULL << 32) | ((uint32_t) (uint8_t) d[0] << 24) |
                ((uint32_t) (uint8_t) d[1] << 16) | ((uint32_t) (uint8_t) d[2] << 8) |
                (uint8_t) d[3];

        return t.tag_num();
    };

    dot11_ie profile_tags;

    try {
        profile_tags.parse(profile.elements());
    } catch (const std::exception& e) {
        return nullptr;
    }

    std::vector<uint64_t> profile_keys;
    for (const auto& t : profile_tags.tags())
        profile_keys.push_back(match_key(t));

    const auto& no_ids = profile.non_inherit_ids();
    const auto& no_ext = profile.non_inherit_ext_ids();

    // Inherited tags of the transmitter, then the profile's own
    std::string merged;

    for (const auto& t : tx->ie_tags.tags()) {
        // The SSID is never inherited, and the multiple BSSID tags describe the transmitter
        if (t.tag_num() == 0 || t.tag_num() == 71)
            continue;

        if (t.tag_num() == 255) {
            if (t.tag_data().length() >= 1 &&
                    std::find(no_ext.begin(), no_ext.end(), (uint8_t) t.tag_data()[0]) != no_ext.end())
                continue;
        } else if (std::find(no_ids.begin(), no_ids.end(), t.tag_num()) != no_ids.end()) {
            continue;
        }

        if (std::find(profile_keys.begin(), profile_keys.end(), match_key(t)) != profile_keys.end())
            continue;

        merged.push_back((char) t.tag_num());
        merged.push_back((char) t.tag_len());
        merged.append(t.tag_data());
    }

    merged.append(profile.elements());

    auto pi = packetchain->new_packet_component<dot11_packinfo>();

    pi->type = tx->type;
    pi->subtype = tx->subtype;
    pi->distrib = tx->distrib;
    pi->timestamp = tx->timestamp;
    pi->beacon_interval = tx->beacon_interval;
    pi->sequence_number = tx->sequence_number;
    pi->channel = tx->channel;
    pi->dest_mac = tx->dest_mac;
    pi->transmit_mac = tx->source_mac;
    pi->source_mac = bssid;
    pi->bssid_mac = bssid;
    pi->ess = profile.capability() & 0x01;
    pi->ibss = (profile.capability() >> 1) & 0x01;
    // Inherited elements past the transmitter's cut are missing too
    pi->cut = tx->cut;

    try {
        pi->ie_tags.parse(merged);
    } catch (const std::exception& e) {
        return nullptr;
    }

    // Changes only when what the BSS advertises changes, like the transmitter's checksum
    uint32_t mbssid_csum = 0;
    size_t p2p_attrs = std::string_view::npos;
    adv_ie_shape shape;
    pi->ietag_csum = walk_adv_ies(reinterpret_cast<const uint8_t *>(merged.data()), merged.length(),
            pi->chan_switch, pi->qbss_load, mbssid_csum, p2p_attrs, shape);

    // The transmitter's HT operation was already judged on its own frame
    pi->frame_uncut = tx->frame_uncut;
    pi->ie_walk_clean = tx->ie_walk_clean && shape.clean;
    pi->ids_elements = shape.elements;

    return pi;
}

int kis_80211_phy::packet_dot11_ie_dissector(kis_packet* in_pack, dot11_packinfo* packinfo) {

    // Called opportunistically by the main dot11 processor when the checksum over all IE
    // tags has changed

    auto chunk = in_pack->fetch<kis_datachunk>(pack_comp_decap, pack_comp_linkframe);

    // If we can't grab an 802.11 chunk, grab the raw link frame
    if (chunk == nullptr) {
        return 0;
    }

    // If we don't have a dot11 frame, throw it away
    if (chunk->dlt != KDLT_IEEE802_11)
        return 0;

    packinfo->ie_dissected = true;

    // Do a first-order processing of the tags to make sure it's a valid frame
    if (packinfo->ie_tags.size() == 0) {
        // rtlwifi reads P2P attributes through the end of the tagged parameters, so judge the raw
        // bytes, even when the IE structure is corrupt (CVE-2019-17666).  Beacons and probe
        // responses are checked on every frame by the classifier instead.
        const bool advertisement = packinfo->type == packet_management &&
            (packinfo->subtype == packet_sub_beacon || packinfo->subtype == packet_sub_probe_resp);
        const bool rtlwifi_overflow = !advertisement && packinfo->header_offset < chunk->length() &&
            dot11_wfa_p2p_ie::rtlwifi_noa_overflow(chunk->substr(packinfo->header_offset));

        auto raise_rtlwifi_alert = [&](const std::string& channel) {
            raise_rtlwifi_p2p(*alertracker, alert_rtlwifi_p2p_ref, in_pack, packinfo, channel);
        };

        try {
            packinfo->ie_tags.parse_bytes(chunk->substr(packinfo->header_offset));
        } catch (const std::exception& e) {
            // fmt::print(stderr, "debug - IE tag structure corrupt\n");
            packinfo->corrupt = 1;
            packinfo->ie_walk_clean = false;
            if (rtlwifi_overflow)
                raise_rtlwifi_alert(packinfo->channel);
            return -1;
        }

        if (rtlwifi_overflow) {
            const auto ds = packinfo->ie_tags.tags_map().find(3);
            if (ds != packinfo->ie_tags.tags_map().end() && ds->second->tag_len() == 1)
                raise_rtlwifi_alert(fmt::format("{}", static_cast<uint8_t>(ds->second->tag_data()[0])));
            else
                raise_rtlwifi_alert(packinfo->channel);
        }
    }

    // Track if we've seen some of these tags already
    unsigned int wmmtspec_responses = 0;

    for (const auto& ie_tag : packinfo->ie_tags.tags()) {
        auto hash = std::hash<std::string>{};

        auto hash_vendor = [&](const auto& vendor) {
            try {
                packinfo->ietag_hash_map.emplace(ie_tag_tuple{ie_tag.tag_num(), vendor.vendor_oui_int(),
                        vendor.vendor_oui_type()}, hash(ie_tag.tag_data()));
            } catch (const std::exception&) {
                // A missing fingerprint entry must not interrupt vendor dissection.
            }
        };

        if (ie_tag.tag_num() != 150 && ie_tag.tag_num() != 221) {
            packinfo->ietag_hash_map.emplace(ie_tag_tuple{ie_tag.tag_num(), 0, 0},
                    hash(ie_tag.tag_data()));
        }

        std::vector<std::string> mcsrates;
        bool rsn_invalid = false;

        switch (ie_tag.tag_num()) {
            case 0:
                packinfo->ssid_len = ie_tag.tag_data().length();
                packinfo->ssid_csum = kis_80211_phy::ssid_hash(ie_tag.tag_data(),
                        ie_tag.tag_data().length());

                if (packinfo->ssid_len == 0) {
                    packinfo->ssid_blank = true;
                    break;
                }

                if (packinfo->ssid_len <= DOT11_PROTO_SSID_LEN) {
                    if (ie_tag.tag_data().find_first_not_of('\0') == std::string::npos) {
                        packinfo->ssid_blank = true;
                    } else {
                        packinfo->ssid = munge_to_printable(ie_tag.tag_data());
                    }
                } else {
                    _ALERT(alert_longssid_ref, in_pack, packinfo,
                            "Invalid SSID (ssid advertised as more than 32 bytes) seen, "
                            "this may indicate an exploit attempt against a Wi-Fi driver which "
                            "does not properly handle invalid packets.");
                    // Otherwise we're corrupt, set it and stop processing
                    packinfo->corrupt = 1;
                    return -1;
                }

                break;

            case 1:
            case 50:
                if (ie_tag.tag_data().find("\x75\xEB\x49") != std::string::npos) {
                    _ALERT(alert_msfdlinkrate_ref, in_pack, packinfo,
                            censor::format("MSF-style poisoned rate field in beacon for network {}, "
                                "exploit attempt against D-Link drivers", packinfo->bssid_mac));

                    packinfo->corrupt = 1;
                    return -1;
                }

                packinfo->basic_rates.clear();
                packinfo->basic_rates.reserve(ie_tag.tag_data().size());
                for (uint8_t r : ie_tag.tag_data()) {
                    const auto half_mbps = static_cast<size_t>(r & 0x7f);
                    const auto label = supported_rate_labels[half_mbps][r >> 7];
                    if (label != nullptr) {
                        packinfo->basic_rates.emplace_back(label);
                        packinfo->maxrate = std::max(packinfo->maxrate, half_mbps * 0.5);
                    } else {
                        packinfo->basic_rates.emplace_back(r == 0xff ? "HT" : "UNK");
                    }
                }
                break;
            case 3:
                if (ie_tag.tag_len() > 1) {
                    auto al = censor::format("IEEE80211 packet from {0} to {1} BSSID {2} included an IE "
                            "tag {3} entry with an invalid length; IE {3} should be {4} bytes, but was {5}. "
                            "This may be indicative of an as-yet-unknown buffer overflow attempt against "
                            "the Wi-Fi drivers or firmware, but could also be caused by a misconfigured device.",
                            packinfo->source_mac, packinfo->dest_mac, packinfo->bssid_mac,
                            3, 1, ie_tag.tag_len());

                    alertracker->raise_alert(alert_bad_fixlen_ie, in_pack,
                            packinfo->bssid_mac, packinfo->source_mac,
                            packinfo->dest_mac, packinfo->other_mac,
                            packinfo->channel, al);
                    packinfo->corrupt = 1;
                    return -1;
                }

                packinfo->channel = fmt::format("{}", (uint8_t) (ie_tag.tag_data()[0]));
                break;
            case 7:
                try {
                    dot11_ie_7_country dot11d;
                    // Allow fragmented 11d, take what we can parse
                    dot11d.set_allow_fragments(true);
                    dot11d.parse(ie_tag.tag_data());

                    packinfo->dot11d_country = munge_to_printable(dot11d.country_code());

                    if (process_11d_country_list) {
                        dot11d.parse_channels(ie_tag.tag_data());

                        for (const auto& c : *(dot11d.country_list())) {
                            dot11_packinfo_dot11d_entry ri;

                            ri.startchan = c->first_channel();
                            ri.numchan = c->num_channels();
                            ri.txpower = c->max_power();

                            packinfo->dot11d_vec.push_back(ri);
                        }
                    }
                } catch (const std::exception& e) {
                    // Corrupt dot11 isn't a fatal condition
                    // fprintf(stderr, "debug - corrupt dot11d: %s\n", e.what());
                }

                break;
            case 11:
                try {
                    packinfo->qbss.parse(ie_tag.tag_data());
                } catch (const std::exception& e) {
                    // fprintf(stderr, "debug - corrupt QBSS %s\n", e.what());
                    packinfo->corrupt = 1;
                    return -1;
                }

                break;

            case 33:
                try {
                    packinfo->tx_power.parse(ie_tag.tag_data());
                } catch (const std::exception& e) {
                    // fmt::print(stderr, "debug - corrupt IE33 power: {}\n", e.what());
                }

                break;

            case 37:
                try {
                    packinfo->csa.parse(ie_tag.tag_data());

                    if (packinfo->csa.new_channel() == 14) {
                            alertracker->raise_alert(alert_dot11_csa_ch14_ref,
                                    in_pack,
                                    packinfo->bssid_mac, packinfo->source_mac,
                                    packinfo->dest_mac, packinfo->other_mac,
                                    packinfo->channel,
                                    "802.11 channel switch announcement seen for channel 14; "
                                    "This channel is not typically available to clients and "
                                    "likely indicates an attempted denial-of-service attack.");

                    }

                } catch (...) { }

                break;

            case 45:
                mcsrates.clear();

                try {
                    dot11_ie_45_ht_cap ht;
                    ht.parse(ie_tag.tag_data());

                    std::stringstream mcsstream;

                    // See if we support 40mhz channels and aren't 40mhz intolerant
                    bool ch40 = (ht.ht_cap_40mhz_channel() && !ht.ht_cap_40mhz_intolerant());

                    bool gi20 = ht.ht_cap_20mhz_shortgi();
                    bool gi40 = ht.ht_cap_40mhz_shortgi();

                    uint8_t mcs_byte;
                    uint8_t mcs_offt = 0;

                    for (int x = 0; x < 4; x++) {
                        mcs_byte = ht.mcs().rx_mcs()[x];
                        for (int i = 0; i < 8; i++) {
                            if (mcs_byte & (1 << i)) {
                                int mcsindex = mcs_offt + i;
                                if (mcsindex < 0 || mcsindex > MCS_MAX)
                                    continue;

                                if (mcsindex == 32) {
                                    if (ch40) {
                                        mcsstream.str("");
                                        mcsstream << "MCS" << mcsindex << "(" <<
                                            "HTDUP" << ")";
                                        mcsrates.push_back(mcsstream.str());
                                    }

                                    continue;
                                }

                                double rate;

                                mcsstream.str("");
                                mcsstream << "MCS" << mcsindex;

                                if (ch40 && gi40) {
                                    rate = mcs_table[mcsindex][CH40GI400];
                                } else if (ch40) {
                                    rate = mcs_table[mcsindex][CH40GI800];
                                } else if (gi20) {
                                    rate = mcs_table[mcsindex][CH20GI400];
                                } else {
                                    rate = mcs_table[mcsindex][CH20GI800];
                                }

                                if (packinfo->maxrate < rate)
                                    packinfo->maxrate = rate;

                                mcsrates.push_back(mcsstream.str());
                            }
                        }

                        mcs_offt += 8;
                    }

                } catch (const std::exception& e) {
                    // fprintf(stderr, "debug -corrupt HT\n");
                    packinfo->corrupt = 1;
                    return -1;
                }

                packinfo->mcs_rates = mcsrates;
                break;

            case 48:
                rsn_invalid = false;

                try {
                    packinfo->rsn.parse(ie_tag.tag_data());

                    packinfo->cryptset |= wpa_rsn_group_conv(packinfo->rsn.group_cipher());

                    for (const auto& i : packinfo->rsn.pairwise_ciphers()) {
                        packinfo->cryptset |= wpa_rsn_pairwise_conv(i);
                    }

                    // Merge the authkey types
                    for (const auto& i : packinfo->rsn.akm_ciphers()) {
                        packinfo->cryptset |= dot11_crypt_general_wpa;
                        packinfo->cryptset |= wpa_rsn_auth_conv(i);
                    }

                    in_pack->common_info.basic_crypt_set |= KIS_DEVICE_BASICCRYPT_ENCRYPTED;
                } catch (const std::exception& e) {
                    rsn_invalid = true;
                    packinfo->corrupt = 1;
                }

                // Re-parse using the limited RSN object to see if we're
                // getting hit with something that looks like
                // https://web.archive.org/web/20171107101629/https://pleasestopnamingvulnerabilities.com/
                // CVE-2017-9714
                if (rsn_invalid) {
                    try {
                        dot11_ie_48_rsn_partial rsn;
                        rsn.parse(ie_tag.tag_data());

                        if (rsn.pairwise_count() > 1024) {
                            alertracker->raise_alert(alert_atheros_rsnloop_ref,
                                    in_pack,
                                    packinfo->bssid_mac, packinfo->source_mac,
                                    packinfo->dest_mac, packinfo->other_mac,
                                    packinfo->channel,
                                    "Invalid 802.11i RSN IE seen with extremely "
                                    "large number of pairwise ciphers; this could "
                                    "be an attack against Atheros drivers per "
                                    "CVE-2017-9714 and "
                                    "https://web.archive.org/web/20171107101629/https://pleasestopnamingvulnerabilities.com/ but "
                                    "may also simply be a device performing unusually.");
                        }

                    } catch (const std::exception& e) {
                        // Do nothing with the secondary error; we already know
                        // something is wrong we're just trying to extract the
                        // better errors
                    }

                    return -1;
                }

                break;

            case 54:
                try {
                    packinfo->dot11r_mobility.parse(ie_tag.tag_data());
                } catch (const std::exception& e) {
                    packinfo->corrupt = 1;
                    return -1;
                }
                break;

            case 61:
                try {
                    packinfo->dot11ht.parse(ie_tag.tag_data());
                } catch (const std::exception& e) {
                    // fprintf(stderr, "debug - unparsable HT\n");
                    // Don't consider unparsable HT a corrupt packet (for now)
                    break;
                }
                break;

            case 114:
                if (packinfo->ssid_len == 0) {
                    packinfo->ssid_csum = kis_80211_phy::ssid_hash(ie_tag.tag_data(),
                            ie_tag.tag_data().length());
                }
                break;

            case 127:
                if (ie_tag.tag_len() > 15) {
                    auto al = censor::format("IEEE80211 Access Point BSSID {} sent a beacon with "
                            "an unusual IE 127 Extended Capabilities tag; this may indicate attempts to "
                            "exploit Qualcomm drivers using the CVE-2019-10539 vulnerability.  Extended "
                            "capability tags should typically have 10-15 bytes, but saw {}.",
                            packinfo->bssid_mac, ie_tag.tag_len());

                    alertracker->raise_alert(alert_qcom_extended_ref, in_pack,
                            packinfo->bssid_mac, packinfo->source_mac,
                            packinfo->dest_mac, packinfo->other_mac,
                            packinfo->channel, al);
                }
                break;

            case 133:
                try {
                    dot11_ie_133_cisco_ccx ccx1;
                    ccx1.parse(ie_tag.tag_data());
                    packinfo->beacon_info = munge_to_printable(ccx1.ap_name());
                } catch (const std::exception& e) {
                    // fprintf(stderr, "debug - ccx error %s\n", e.what());
                }
                break;

            case 150:
                try {
                    dot11_ie_150_vendor vendor;
                    vendor.parse(ie_tag.tag_data());
                    hash_vendor(vendor);

                    if (vendor.vendor_oui_int() == dot11_ie_150_cisco_powerlevel::cisco_oui()) {
                        dot11_ie_150_cisco_powerlevel ccx_power;
                        ccx_power.parse(vendor.vendor_tag());
                        packinfo->ccx_txpower = ccx_power.cisco_ccx_txpower();
                    }
                } catch (...) { }
                break;

            case 191:
                // IE 191 VHT Capabilities TODO compbine with VHT OP to derive actual usable rate
                try {
                    dot11_ie_191_vht_cap vht;
                    vht.parse(ie_tag.tag_data());

                    bool gi80 = vht.vht_cap_80mhz_shortgi();
                    bool gi160 = vht.vht_cap_160mhz_shortgi();
                    bool supp160 = vht.vht_cap_160mhz();

                    int stream = -1;
                    unsigned int mcs = 0;
                    unsigned int gi = 0;

                    if (supp160) {
                        if (gi160) {
                            gi = CH160GI400;
                        } else {
                            gi = CH160GI800;
                        }
                    } else {
                        if (gi80) {
                            gi = CH80GI400;
                        } else {
                            gi = CH80GI800;
                        }
                    }

                    // Count back from stream 4 looking for the highest MCS setting
                    if (vht.rx_mcs_s4() == 2) {
                        stream = 3;
                        mcs = 9;
                    } else if (vht.rx_mcs_s4() == 1) {
                        stream = 3;
                        mcs = 7;
                    } else if (vht.rx_mcs_s3() == 2) {
                        stream = 2;
                        mcs = 9;
                    } else if (vht.rx_mcs_s3() == 1) {
                        stream = 2;
                        mcs = 7;
                    } else if (vht.rx_mcs_s2() == 2) {
                        stream = 1;
                        mcs = 9;
                    } else if (vht.rx_mcs_s2() == 1) {
                        stream = 1;
                        mcs = 7;
                    } else if (vht.rx_mcs_s1() == 2) {
                        stream = 0;
                        mcs = 9;
                    } else if (vht.rx_mcs_s1() == 1) {
                        stream = 0;
                        mcs = 7;
                    }

                    // What?  Invalid steam index
                    if (stream < 0 || stream > 3) {
                        break;
                    }

                    // Get the index
                    int mcsofft = (stream * 10) + mcs;
                    if (mcsofft < 0 || mcsofft > VHT_MCS_MAX) {
                        break;
                    }

                    double speed = vht_mcs_table[mcsofft][gi];

                    if (packinfo->maxrate < speed)
                        packinfo->maxrate = speed;
                } catch (const std::exception& e) {
                    fprintf(stderr, "debug - vht 191 error %s\n", e.what());
                    // Don't consider this a corrupt packet just because we didn't parse it
                }

                break;

            case 192:
                try {
                    packinfo->dot11vht.parse(ie_tag.tag_data());
                } catch (...) { }

                break;

            case 214:
                try {
                    dot11_ie_214_short_beacon_interval sbi_tag;
                    sbi_tag.parse(ie_tag.tag_data());
                    packinfo->beacon_interval = sbi_tag.interval();
                } catch (...) { }

                break;

            case 221:
                try {
                    dot11_ie_221_vendor vendor;
                    vendor.parse(ie_tag.tag_data());
                    hash_vendor(vendor);

                    // Match mis-sized WMM
                    if (packinfo->subtype == packet_sub_beacon &&
                            vendor.vendor_oui_int() == 0x0050f2 &&
                            vendor.vendor_oui_type() == 2 &&
                            ie_tag.tag_data().length() > 24) {

                        auto al = censor::format("IEEE80211 Access Point BSSID {} sent association "
                            "response with an invalid WMM length; this may "
                            "indicate attempts to exploit driver vulnerabilities "
                            "such as BroadPwn", packinfo->bssid_mac);

                        alertracker->raise_alert(alert_wmm_ref, in_pack,
                                packinfo->bssid_mac, packinfo->source_mac,
                                packinfo->dest_mac, packinfo->other_mac,
                                packinfo->channel, al);
                    }

                    // Count wmmtspec frames; per
                    // CVE-2017-11013
                    // https://web.archive.org/web/20171107101629/https://pleasestopnamingvulnerabilities.com/
                    if ((packinfo->subtype == packet_sub_association_resp ||
                                packinfo->subtype == packet_sub_reassociation_resp) &&
                            vendor.vendor_oui_int() == 0x0050f2 &&
                            vendor.vendor_oui_type() == 2) {
                        try {
                            dot11_ie_221_ms_wmm wmm;
                            wmm.parse(vendor.vendor_tag());

                            if (wmm.wme_subtype() == 0x02) {
                                wmmtspec_responses++;
                            }
                        } catch (...) { }
                    }

                    switch (vendor.vendor_oui_int()) {
                        case dot11_ie_221_dji_droneid::vendor_oui():
                            try {
                                auto droneid = Globalreg::new_from_pool<dot11_ie_221_dji_droneid>();
                                droneid->parse(vendor.vendor_tag());

                                packinfo->droneid = droneid;
                            } catch (...) { }

                            break;

                        // Remote ID beacons; Parrot used its own OUI before ASD-STAN
                        case odid::wifi_oui:
                        case 0x903AE6:
                            if (vendor.vendor_oui_type() == odid::wifi_oui_type) {
                                auto rid = packetchain->new_packet_component<uav_remoteid_packinfo>();
                                const auto& vt = vendor.vendor_tag();

                                if (odid::decode_wifi_vendor_ie((const uint8_t *) vt.data(), vt.length(),
                                            rid->counter, rid->messages)) {
                                    rid->transport = "Wi-Fi beacon";
                                    rid->device_mac = packinfo->bssid_mac;
                                    in_pack->insert(pack_comp_remoteid, rid);
                                }
                            }

                            break;

                        // Broadcom's proprietary element (9 bytes with the OUI), added by both the
                        // Broadcom SDK and Broadcom's kernel driver under hostapd
                        case 0x001018:
                            if (vendor.vendor_oui_type() == 0x02 && vendor.vendor_tag().length() == 6)
                                packinfo->broadcom_ie = true;
                            break;

                        case dot11_ie_221_wfa_wpa::ms_wps_oui():
                            try {
                                if (vendor.vendor_oui_type() == dot11_ie_221_wfa_wpa::wfa_wpa_subtype()) {
                                    // Look for MS/WFA WPA
                                    dot11_ie_221_wfa_wpa wpa;
                                    wpa.parse(vendor.vendor_tag());

                                    // Merge the group cipher
                                    packinfo->cryptset |= wfa_group_conv(*wpa.multicast_cipher());

                                    // Merge the unicast ciphers
                                    for (const auto& i : *(wpa.unicast_ciphers())) {
                                        packinfo->cryptset |= wfa_pairwise_conv(*i);
                                    }

                                    // Merge the authkey types
                                    for (const auto& i : *(wpa.akm_ciphers())) {
                                        packinfo->cryptset |= wfa_auth_conv(*i);
                                    }

                                    if (wpa.wpa_version() == 1)
                                        packinfo->cryptset |= dot11_crypt_general_wpa1;
                                    if (wpa.wpa_version() == 2)
                                        packinfo->cryptset |= dot11_crypt_general_wpa2;
                                    if (wpa.wpa_version() == 3)
                                        packinfo->cryptset |= dot11_crypt_general_wpa3;

                                    in_pack->common_info.basic_crypt_set |= KIS_DEVICE_BASICCRYPT_ENCRYPTED;
                                } else if (vendor.vendor_oui_type() == dot11_ie_221_ms_wps::ms_wps_subtype()) {
                                    // Look for WPS MS
                                    dot11_ie_221_ms_wps wps;
                                    wps.parse(vendor.vendor_tag());

                                    for (const auto& wpselem : wps.wps_elements()) {
                                        const auto& version = wpselem.sub_element_version();
                                        if (version.parsed()) {
                                            packinfo->wps_version = version.version();
                                            continue;
                                        }

                                        const auto& state = wpselem.sub_element_state();
                                        if (state.parsed()) {
                                            if (state.wps_state_configured()) {
                                                packinfo->wps |= DOT11_WPS_CONFIGURED;
                                            } else {
                                                packinfo->wps |= DOT11_WPS_NOT_CONFIGURED;
                                            }

                                            continue;
                                        }

                                        const auto& ap_setup = wpselem.sub_element_ap_setup();
                                        if (ap_setup.parsed()) {
                                            if (ap_setup.ap_setup_locked()) {
                                                packinfo->wps |= DOT11_WPS_LOCKED;
                                            }

                                            continue;
                                        }

                                        const auto& config_methods = wpselem.sub_element_config_methods();
                                        if (config_methods.parsed()) {
                                            packinfo->wps_config_methods = config_methods.wps_config_methods();
                                            continue;
                                        }

                                        const auto& device_name = wpselem.sub_element_name();
                                        if (device_name.parsed()) {
                                            packinfo->wps_device_name = munge_to_printable(device_name.str());

                                            continue;
                                        }

                                        const auto& manuf = wpselem.sub_element_manuf();
                                        if (manuf.parsed()) {
                                            packinfo->wps_manuf = munge_to_printable(manuf.str());
                                            continue;
                                        }

                                        const auto& model = wpselem.sub_element_model();
                                        if (model.parsed()) {
                                            packinfo->wps_model_name = munge_to_printable(model.str());
                                            continue;
                                        }

                                        const auto& model_num = wpselem.sub_element_model_num();
                                        if (model_num.parsed()) {
                                            packinfo->wps_model_number = munge_to_printable(model_num.str());
                                            continue;
                                        }

                                        const auto& serial_num = wpselem.sub_element_serial();
                                        if (serial_num.parsed()) {
                                            packinfo->wps_serial_number = munge_to_printable(serial_num.str());
                                            continue;
                                        }

                                        // Broadcom's SDK ships every device with the same UUID-E
                                        const auto& uuid_e = wpselem.sub_element_uuid_e();
                                        if (uuid_e.parsed()) {
                                            static const std::string bcm_uuid("\x00\x01\x02\x03\x04\x05\x06\x07"
                                                    "\x08\x09\x0a\x0b\x0c\x0d\x0e\xbb", 16);
                                            packinfo->wps_broadcom_uuid = (uuid_e.str() == bcm_uuid);
                                            continue;
                                        }

                                    }

                                }

                            } catch (...) { }

                            break;

                        case dot11_ie_221_cisco_client_mfp::cisco_oui():
                            try {
                                if (vendor.vendor_oui_type() == dot11_ie_221_cisco_client_mfp::client_mfp_subtype()) {
                                    dot11_ie_221_cisco_client_mfp mfp;
                                    mfp.parse(vendor.vendor_tag());
                                    packinfo->cisco_client_mfp = mfp.client_mfp();
                                }
                            } catch (...) { }

                            break;

                        case dot11_ie_221_wfa::wfa_oui():
                            try {
                                // look for OWE
                                if (vendor.vendor_oui_type() == dot11_ie_221_owe_transition::owe_transition_subtype()) {
                                    packinfo->owe_transition.parse(vendor.vendor_tag());
                                    packinfo->cryptset |= crypt_wpa_owe;
                                    break;
                                }
                            } catch (...) { }

                            break;

                        case dot11_ie_221_ubnt_airmax_ac::vendor_oui():
                            try {
                                dot11_ie_221_ubnt_airmax_ac airmax;
                                airmax.parse(vendor.vendor_tag());

                                if (airmax.parsed() && airmax.encrypted() &&
                                        airmax_decrypt_verify(airmax, packinfo->source_mac, packinfo->dest_mac))
                                    packinfo->airmax_ac = std::move(airmax);
                            } catch (...) { }

                            break;

                        case dot11_ie_221_ubnt_airmax_m::vendor_oui():
                            try {
                                dot11_ie_221_ubnt_airmax_m airmax;
                                airmax.parse(vendor.vendor_tag());

                                if (airmax.parsed() &&
                                        airmax_decrypt_verify(airmax, packinfo->source_mac, packinfo->dest_mac))
                                    packinfo->airmax_m = std::move(airmax);
                            } catch (...) { }

                            break;

                        case dot11_ie_221_mikrotik::vendor_oui():
                            try {
                                dot11_ie_221_mikrotik mikrotik;
                                mikrotik.parse(vendor.vendor_tag());

                                if (mikrotik.parsed() && mikrotik.device_name().length() != 0)
                                    packinfo->mikrotik = std::move(mikrotik);
                            } catch (...) { }

                            break;

                        case 0x00000b86:
                            try {
                                if (vendor.vendor_oui_type() == 1) {
                                    // Aruba/HP AP name field
                                    membuf d_membuf(vendor.vendor_tag().data(), vendor.vendor_tag().data() + vendor.vendor_tag().length());
                                    std::istream is(&d_membuf);
                                    kaitai::kstream p_io(&is);

                                    p_io.read_bytes(1);
                                    auto sub = p_io.read_u1();

                                    if (sub == 3) {
                                        p_io.read_bytes(1);
                                        auto name = p_io.read_bytes_full();
                                        packinfo->beacon_info = munge_to_printable(name);
                                    }
                                }
                            } catch (...) { }

                            break;

                        case 0x005c5b35:
                            try {
                                if (vendor.vendor_oui_type() == 1) {
                                    // Mist Systems AP name
                                    membuf d_membuf(vendor.vendor_tag().data(), vendor.vendor_tag().data() + vendor.vendor_tag().length());
                                    std::istream is(&d_membuf);
                                    kaitai::kstream p_io(&is);

                                    p_io.seek(0);
                                    p_io.read_bytes(1);
                                    auto name = p_io.read_bytes_full();
                                    packinfo->beacon_info = munge_to_printable(name);
                                }
                            } catch (...) { }

                            break;

                        case 0x00001174:
                            try {
                                if (vendor.vendor_oui_type() == 0) {
                                    // Mojo / Arista AP name
                                    membuf d_membuf(vendor.vendor_tag().data(), vendor.vendor_tag().data() + vendor.vendor_tag().length());
                                    std::istream is(&d_membuf);
                                    kaitai::kstream p_io(&is);

                                    p_io.seek(0);
                                    p_io.read_bytes(1);
                                    auto sub = p_io.read_u1();

                                    if (sub == 6) {
                                        p_io.read_bytes(1);
                                        auto name = p_io.read_bytes_full();
                                        packinfo->beacon_info = munge_to_printable(name);
                                    }
                                }
                            } catch (...) { }

                            break;

                        case 0x00001392:
                            try {
                                if (vendor.vendor_oui_type() == 3) {
                                    // Ruckus AP name
                                    membuf d_membuf(vendor.vendor_tag().data(), vendor.vendor_tag().data() + vendor.vendor_tag().length());
                                    std::istream is(&d_membuf);
                                    kaitai::kstream p_io(&is);

                                    p_io.seek(0);
                                    p_io.read_bytes(1);
                                    auto name = p_io.read_bytes_full();
                                    packinfo->beacon_info = munge_to_printable(name);
                                }
                            } catch (...) { }

                            break;

                        case 0x00001977:
                            try {
                                if (vendor.vendor_oui_type() == 33) {
                                    // Extreme / Aerohive
                                    membuf d_membuf(vendor.vendor_tag().data(), vendor.vendor_tag().data() + vendor.vendor_tag().length());
                                    std::istream is(&d_membuf);
                                    kaitai::kstream p_io(&is);

                                    p_io.seek(0);
                                    p_io.read_bytes(1);

                                    auto version = p_io.read_u1();
                                    auto subtype = p_io.read_u1();

                                    if (version == 1 && subtype == 0) {
                                        auto len = p_io.read_u1();
                                        auto name = p_io.read_bytes(len);
                                        packinfo->beacon_info = munge_to_printable(name);
                                    }
                                }
                            } catch (...) { }

                            break;
                        case 0x0000090f:
                            try {
                                if (vendor.vendor_oui_type() == 10) {
                                    // Fortinet
                                    membuf d_membuf(vendor.vendor_tag().data(), vendor.vendor_tag().data() + vendor.vendor_tag().length());
                                    std::istream is(&d_membuf);
                                    kaitai::kstream p_io(&is);

                                    p_io.seek(0);
                                    p_io.read_bytes(1);

                                    auto subtype = p_io.read_u1();
                                    auto type = p_io.read_u1();

                                    if (subtype == 10 && type == 1) {
                                        auto len = p_io.read_u1();
                                        auto name = p_io.read_bytes(len);
                                        packinfo->beacon_info = munge_to_printable(name);
                                    }
                                }
                            } catch (...) { }

                            break;

                        default:
                            break;
                    }
                } catch (const std::exception &e) {
                    // fprintf(stderr, "debug - 221 ie tag corrupt %s\n", e.what());
                    packinfo->corrupt = 1;
                    return -1;
                }


                break;

            case 232:
                try {
                    packinfo->s1g_operation.parse(ie_tag.tag_data());
                    packinfo->channel = fmt::format("{}ah", packinfo->s1g_operation.primary_channel());
                } catch (...) {
                    packinfo->corrupt = 1;
                    return -1;
                }

                break;

            default:
                break;
        }
    }

    // Overflow of responses
    if (wmmtspec_responses > 4) {
        auto al = censor::format("IEEE80211 Access Point BSSID {} sent association "
            "response with more than 4 WMM-TSPEC responses; this "
            "may be attempt to exploit embedded Atheros drivers using "
            "CVE-2017-11013", packinfo->bssid_mac);

        alertracker->raise_alert(alert_atheros_wmmtspec_ref, in_pack,
                packinfo->bssid_mac, packinfo->source_mac,
                packinfo->dest_mac, packinfo->other_mac,
                packinfo->channel, al);
    }

    return 1;
}

int kis_80211_phy::packet_dot11_ie_dissect_once(kis_packet* in_pack, dot11_packinfo* packinfo) {
    if (!packinfo->ie_dissect_result.has_value())
        packinfo->ie_dissect_result = packet_dot11_ie_dissector(in_pack, packinfo);

    return *packinfo->ie_dissect_result;
}

std::string_view kis_80211_phy::ids_fcs_text(const kis_packet *in_pack) {
    if (in_pack->crc_ok && in_pack->checksum_valid)
        return "The capture validated the frame's FCS.";

    return "The capture did not report whether the frame's FCS was valid.";
}

void kis_80211_phy::check_ids_action(kis_packet *in_pack, const dot11_packinfo *packinfo,
        std::string_view body, const dot11_ids::frame_lengths& frame) {
    using dot11_ids::action_fault;

    if (body.size() < 2 || body.size() > frame.captured)
        return;

    // The header was captured whole, so the body is the rest of the frame as sent
    dot11_ids::action_frame f;
    f.body = body;
    f.body_wire_len = frame.wire - (frame.captured - body.size());
    f.uncut = frame.uncut;
    f.to_ap = packinfo->dest_mac == packinfo->bssid_mac && packinfo->source_mac != packinfo->bssid_mac;
    f.a1_unicast = !packinfo->dest_mac.bitwise_and(Globalreg::globalreg->multicast_mac);
    f.a3_zero = packinfo->bssid_mac.longmac == 0;

    const auto category = static_cast<uint8_t>(body[0]);
    const auto action = static_cast<uint8_t>(body[1]);

    if (category == dot11_ids::category_radio_measurement && action == dot11_ids::rm_action_neighbor_request) {
        const auto ssid_len = dot11_ids::nbr_request_ssid_len(body);

        if (ssid_len.has_value() && *ssid_len > dot11_ids::ssid_len_max)
            alertracker->raise_alert(alert_longssid_ref, in_pack,
                    packinfo->bssid_mac, packinfo->source_mac, packinfo->dest_mac, packinfo->other_mac,
                    packinfo->channel,
                    censor::format("Invalid SSID ({} bytes, more than 32) in an unprotected 802.11k "
                        "neighbor report request from {} to {} (BSSID {}); this may indicate an "
                        "exploit attempt against Wi-Fi drivers which copy it without checking, such "
                        "as MediaTek's mt_wifi (SAEnguine, {}). {}",
                        *ssid_len, packinfo->source_mac, packinfo->dest_mac, packinfo->bssid_mac,
                        dot11_ids::saenguine_url, ids_fcs_text(in_pack)));
    }

    const auto checks = dot11_ids::check_action_frame(f);
    const auto& r = checks.len;

    if (checks.radar_report && alertracker->potential_alert(alert_radarreport_ref))
        alertracker->raise_alert(alert_radarreport_ref, in_pack,
                packinfo->bssid_mac, packinfo->source_mac, packinfo->dest_mac, packinfo->other_mac,
                packinfo->channel,
                censor::format("Station {} sent its access point {} an unprotected spectrum "
                    "management measurement report saying it detected radar.  A forged report can "
                    "make an access point on a DFS channel leave it and stay off it for 30 minutes, "
                    "as the SAEnguine research describes for MediaTek's mt_wifi driver ({}).  "
                    "Stations that detect radar may send this too, though few client devices do; DFS "
                    "repeaters on a network without management frame protection send their reports "
                    "unprotected. {}",
                    packinfo->source_mac, packinfo->bssid_mac, dot11_ids::saenguine_url,
                    ids_fcs_text(in_pack)));

    if (checks.unprot_robust) {
        raise_unprot_robust_action(in_pack, packinfo, category, action, r);
        return;
    }

    if (r.fault == action_fault::none)
        return;

    if (!alertracker->potential_alert(alert_mtwifi_actionlen_ref)) {
        // MTWIFIACTIONLEN is disabled or rate limited; don't leave a bit-7 frame silent too
        if (checks.unprot_robust_len_fault)
            raise_unprot_robust_action(in_pack, packinfo, category, action, r);
        return;
    }

    const auto category_hex = fmt::format("{:#04x}", category);
    censor::marked_string what;

    switch (r.fault) {
        case action_fault::ft_long:
            what = censor::format("Unprotected Fast BSS Transition action frame (category {}, "
                    "action {}) of {} bytes from {} to {} (BSSID {}); FT requests are normally "
                    "under about 400 bytes.", category_hex, action, r.value,
                    packinfo->source_mac, packinfo->dest_mac, packinfo->bssid_mac);
            break;
        case action_fault::wnm_notify_short:
            what = censor::format("Unprotected WNM notification request (category {}) of {} bytes "
                    "from {} to {} (BSSID {}); it needs at least 4 bytes for its dialog token and "
                    "type.", category_hex, r.value,
                    packinfo->source_mac, packinfo->dest_mac, packinfo->bssid_mac);
            break;
        case action_fault::btm_query_short:
            what = censor::format("Unprotected BSS transition management query (category {}) of "
                    "{} bytes from {} to {} (BSSID {}); it needs at least 4 bytes for its dialog "
                    "token and reason.", category_hex, r.value,
                    packinfo->source_mac, packinfo->dest_mac, packinfo->bssid_mac);
            break;
        case action_fault::gas_query_len:
            what = censor::format("Unprotected GAS initial request (category {}) from {} to {} "
                    "(BSSID {}) declaring a query of {} bytes, more than the frame holds or "
                    "0xff00 and above.", category_hex,
                    packinfo->source_mac, packinfo->dest_mac, packinfo->bssid_mac, r.value);
            break;
        case action_fault::nbr_ssid_long:
            what = censor::format("Unprotected neighbor report request with category {} (radio "
                    "measurement with the error bit set) from {} to {} (BSSID {}) carrying an SSID "
                    "of {} bytes; SSIDs are at most 32 bytes.", category_hex,
                    packinfo->source_mac, packinfo->dest_mac, packinfo->bssid_mac, r.value);
            break;
        case action_fault::wnm_notify_zero_a3:
            what = censor::format("Unprotected WNM notification request (category {}) from {} "
                    "to {} with address 3 (the BSSID) all zero.", category_hex,
                    packinfo->source_mac, packinfo->dest_mac);
            break;
        case action_fault::vht_gid_to_ap:
            what = censor::format("VHT group ID management frame sent by station {} to its "
                    "access point {}; only access points send it.",
                    packinfo->source_mac, packinfo->bssid_mac);
            break;
        case action_fault::vht_gid_len:
            what = censor::format("VHT group ID management frame of {} bytes from {} to {} "
                    "(BSSID {}); it is always 26 bytes.", r.value,
                    packinfo->source_mac, packinfo->dest_mac, packinfo->bssid_mac);
            break;
        case action_fault::none:
            return;
    }

    const std::string_view error_bit = dot11_ids::error_bit_robust_category(category) ?
        " The category has bit 7 set, which also takes it past management frame protection on "
        "mt_wifi." : "";

    // Another packet thread can take MTWIFIACTIONLEN's last slot after the check above
    if (alertracker->raise_alert(alert_mtwifi_actionlen_ref, in_pack,
                packinfo->bssid_mac, packinfo->source_mac, packinfo->dest_mac, packinfo->other_mac,
                packinfo->channel,
                censor::format("{} Frames like this reach memory-safety bugs in MediaTek's mt_wifi "
                    "driver (SAEnguine, {}); likely an exploit attempt, not proven.{} {}",
                    what, dot11_ids::saenguine_url, error_bit, ids_fcs_text(in_pack))) != 1 &&
            checks.unprot_robust_len_fault)
        raise_unprot_robust_action(in_pack, packinfo, category, action, r);
}

// The MTWIFIACTIONLEN fault named when UNPROTROBUSTACTION raises in its place
static std::string action_len_fault_text(const dot11_ids::action_result& r) {
    using dot11_ids::action_fault;

    switch (r.fault) {
        case action_fault::ft_long:
            return fmt::format("an FT frame of {} bytes, 1000 or more", r.value);
        case action_fault::wnm_notify_short:
            return fmt::format("a WNM notification request of {} bytes, under 4", r.value);
        case action_fault::btm_query_short:
            return fmt::format("a BSS transition management query of {} bytes, under 4", r.value);
        case action_fault::gas_query_len:
            return fmt::format("a GAS query length of {}", r.value);
        case action_fault::nbr_ssid_long:
            return fmt::format("an SSID of {} bytes, more than 32", r.value);
        case action_fault::wnm_notify_zero_a3:
            return "address 3 all zero";
        case action_fault::vht_gid_to_ap:
            return "VHT group ID management sent to an access point";
        case action_fault::vht_gid_len:
            return fmt::format("a VHT group ID management frame of {} bytes, not 26", r.value);
        case action_fault::none:
            break;
    }

    return "";
}

void kis_80211_phy::raise_unprot_robust_action(kis_packet *in_pack, const dot11_packinfo *packinfo,
        uint8_t category, uint8_t action, const dot11_ids::action_result& len_fault) {
    if (!alertracker->potential_alert(alert_unprotrobustaction_ref))
        return;

    const auto low_category = static_cast<uint8_t>(category & ~dot11_ids::category_error_bit);
    const std::string_view sa_query = low_category == dot11_ids::category_sa_query ?
        " mt_wifi's SA Query handler drops this frame on a check of its own, but the frame still "
        "probes for the bypass." : "";
    std::string fallback;

    if (len_fault.fault != dot11_ids::action_fault::none)
        fallback = fmt::format(" The frame also has a fault MTWIFIACTIONLEN reports ({}); it is "
                "raised here because MTWIFIACTIONLEN is disabled or rate limited.",
                action_len_fault_text(len_fault));

    // to_ap: the destination is the BSSID
    alertracker->raise_alert(alert_unprotrobustaction_ref, in_pack,
            packinfo->bssid_mac, packinfo->source_mac, packinfo->dest_mac, packinfo->other_mac,
            packinfo->channel,
            censor::format("Unprotected action frame from {} to its access point {} with category "
                "{:#04x}, robust category {} with the error bit (bit 7) set, and action {}. "
                "Stations set the error bit on frames they return unrecognized, but this action is "
                "a request or report a station sends, and an access point sends such reports only "
                "in answer to the station's own request, so it isn't a returned frame. MediaTek's "
                "proprietary mt_wifi access point driver handles such frames by the low 7 bits of "
                "the category without management frame protection (SAEnguine, {}); likely an "
                "attempt to bypass management frame protection, not proven.{}{} {}",
                packinfo->source_mac, packinfo->bssid_mac, category, low_category, action,
                dot11_ids::saenguine_url, sa_query, fallback, ids_fcs_text(in_pack)));
}

void kis_80211_phy::check_ids_elements(kis_packet *in_pack, dot11_packinfo *packinfo,
        const dot11_ids::ie_walk& walk, ids_ie_frame kind) {
    using dot11_ids::rsn_count_fault;
    using dot11_ids::owe_dh_fault;

    if (walk.bad_ht_op_len.has_value())
        raise_bad_ht_op_len(in_pack, packinfo, *walk.bad_ht_op_len);

    if (kind == ids_ie_frame::assoc_response)
        return;

    const std::string_view frame_name =
        kind == ids_ie_frame::authentication ? "Authentication frame" :
        packinfo->subtype == packet_sub_reassociation_req ? "Reassociation request" :
        "Association request";

    auto raise_ielen = [&](const censor::marked_string& what) {
        alertracker->raise_alert(alert_mtwifi_ielen_ref, in_pack,
                packinfo->bssid_mac, packinfo->source_mac, packinfo->dest_mac, packinfo->other_mac,
                packinfo->channel,
                censor::format("{} Elements like this reach memory-safety bugs in MediaTek's "
                    "mt_wifi driver (SAEnguine, {}); likely an exploit attempt, not proven. {}",
                    what, dot11_ids::saenguine_url, ids_fcs_text(in_pack)));
    };

    // A station sends one RSN element; the checks read the first, and an AP may act on another.
    // Whole elements only, so a cut request counts too
    const bool dup_rsn = kind == ids_ie_frame::assoc_request && walk.rsn_count > 1 &&
        alertracker->potential_alert(alert_mtwifi_ielen_ref);
    const auto dup_rsn_text = [&]() {
        return censor::format("carries {}{} RSN elements, where a station sends one.",
                static_cast<unsigned int>(walk.rsn_count),
                walk.rsn_count == UINT8_MAX ? " or more" : "");
    };
    bool dup_rsn_raised = false;

    if (walk.rsn.has_value()) {
        const auto c = dot11_ids::check_rsn_counts(*walk.rsn);

        // RSNLOOP reports the huge pairwise counts of association requests itself
        const bool rsnloop = kind == ids_ie_frame::assoc_request && dot11_ids::rsnloop_covers(c);

        if (c.fault != rsn_count_fault::none && !rsnloop) {
            const std::string_view list =
                c.fault == rsn_count_fault::pairwise ? "pairwise cipher" :
                c.fault == rsn_count_fault::akm ? "AKM suite" : "PMKID";

            raise_ielen(censor::format("{} from {} to {} (BSSID {}) has an RSN element of {} bytes "
                        "whose {} count of {} doesn't fit in the {} bytes left in it.{}{}", frame_name,
                        packinfo->source_mac, packinfo->dest_mac, packinfo->bssid_mac,
                        walk.rsn->size(), list, c.count, c.room, dup_rsn ? "  It " : "",
                        dup_rsn ? dup_rsn_text() : censor::marked_string{}));
            dup_rsn_raised = dup_rsn;
        }
    }

    if (dup_rsn && !dup_rsn_raised)
        raise_ielen(censor::format("{} from {} to {} (BSSID {}) {}", frame_name,
                    packinfo->source_mac, packinfo->dest_mac, packinfo->bssid_mac, dup_rsn_text()));

    if (kind != ids_ie_frame::assoc_request)
        return;

    const auto& req = packinfo->ids_elements;
    const auto owe_fault = dot11_ids::check_owe_assoc(req, packinfo->frame_uncut);

    if (owe_fault != dot11_ids::owe_assoc_fault::none && alertracker->potential_alert(alert_oweassoccrash_ref)) {
        const bool mfpc = req.rsn.capabilities.value_or(0) & dot11_ids::rsn_cap_mfpc;

        alertracker->raise_alert(alert_oweassoccrash_ref, in_pack,
                packinfo->bssid_mac, packinfo->source_mac, packinfo->dest_mac, packinfo->other_mac,
                packinfo->channel,
                censor::format("{} from {} to {} (BSSID {}) selects OWE but carries no OWE Diffie-Hellman "
                    "parameter element, which OWE requires.  MediaTek's mt_wifi driver dereferences the "
                    "missing OWE key and crashes on firmware before GL.iNet 4.11.5 (SAEnguine, {}); later "
                    "builds answer without a Diffie-Hellman element, and can panic building message 1 "
                    "when management frame protection capability is set, as it {} here (PiSKuit, {}).  "
                    "Likely an exploit attempt, not proven. {}", frame_name,
                    packinfo->source_mac, packinfo->dest_mac, packinfo->bssid_mac, dot11_ids::saenguine_url,
                    mfpc ? "is" : "isn't", dot11_ids::piskuit_url, ids_fcs_text(in_pack)));
    }

    const auto multi = dot11_ids::check_multi_akm(req.rsn);

    if (multi.severity != dot11_ids::multi_akm_severity::none) {
        // A cut request can't show the Diffie-Hellman element is missing
        const auto owe_dh = req.owe_dh ? std::optional<bool>(true) :
            packinfo->frame_uncut ? std::optional<bool>(false) : std::nullopt;
        raise_multi_akm(in_pack, packinfo, req.rsn, multi, frame_name, owe_dh, nullptr, 0);
    }

    if (walk.owe_dh_count == 0)
        return;

    // Every whole element, as an AP may use any of them: the first with a length fault raises
    // MTWIFIIELEN.  A station sends one, so more than one raises it too, with no curve check
    // spent; the curve check takes the first and the last key of a known group's size, for
    // one unit of the source's budget a frame
    const auto scan = dot11_ids::scan_owe_dh(walk);
    const auto& len_fault = scan.len_fault;

    const auto several = [&]() {
        if (walk.owe_dh_count < 2)
            return censor::marked_string{};
        return censor::format("  It carries {}{} OWE Diffie-Hellman parameter elements, where a station "
                "sends one.", static_cast<unsigned int>(walk.owe_dh_count),
                walk.owe_dh_count == UINT8_MAX ? " or more" : "");
    };

    const auto point = owe_dh_point_verdict(in_pack,
            std::span<const dot11_ids::owe_dh_key>(scan.keys.data(), scan.key_count));

    if (point.has_value())
        raise_owe_dh_point(in_pack, packinfo, point->group, point->fault, frame_name, several());

    if (!len_fault.has_value()) {
        if (walk.owe_dh_count > 1)
            raise_ielen(censor::format("{} from {} to {} (BSSID {}) carries {}{} OWE Diffie-Hellman "
                        "parameter elements, where a station sends one.", frame_name,
                        packinfo->source_mac, packinfo->dest_mac, packinfo->bssid_mac,
                        static_cast<unsigned int>(walk.owe_dh_count),
                        walk.owe_dh_count == UINT8_MAX ? " or more" : ""));
        return;
    }

    const auto& o = *len_fault;
    const std::string_view overflow = dot11_ids::owe_dh_overflow_range(o.element_len) ?
        " Lengths of 132 bytes and more overflow mt_wifi's copy of the key." : "";

    switch (o.fault) {
        case owe_dh_fault::too_short:
            raise_ielen(censor::format("{} from {} to {} (BSSID {}) has an OWE Diffie-Hellman "
                        "parameter element of {} bytes, too short to name a group.{}", frame_name,
                        packinfo->source_mac, packinfo->dest_mac, packinfo->bssid_mac, o.element_len,
                        several()));
            break;
        case owe_dh_fault::key_len_mismatch:
            raise_ielen(censor::format("{} from {} to {} (BSSID {}) has an OWE Diffie-Hellman "
                        "parameter element of {} bytes whose public key of {} bytes is the wrong size "
                        "for group {}.{}{}", frame_name,
                        packinfo->source_mac, packinfo->dest_mac, packinfo->bssid_mac, o.element_len,
                        o.key_len, o.group, overflow, several()));
            break;
        case owe_dh_fault::unknown_group_long:
            raise_ielen(censor::format("{} from {} to {} (BSSID {}) has an OWE Diffie-Hellman "
                        "parameter element of {} bytes for unknown group {} with a public key of {} "
                        "bytes, longer than any group uses.{}{}", frame_name,
                        packinfo->source_mac, packinfo->dest_mac, packinfo->bssid_mac, o.element_len,
                        o.group, o.key_len, overflow, several()));
            break;
        case owe_dh_fault::none:
            break;
    }
}

std::optional<kis_80211_phy::owe_point_verdict> kis_80211_phy::owe_dh_point_verdict(const kis_packet *in_pack,
        std::span<const dot11_ids::owe_dh_key> keys) {
    using dot11_ids::owe_point_fault;
    using dot11_ids::owe_dh_key;

    // No OpenSSL work once the server is shutting down: before OpenSSL 1.1.1b its atexit
    // cleanup can't be turned off and could free its state under a packet thread
    if (owe_point_checks == 0 || !owe_point_alert_live ||
            Globalreg::globalreg->spindown.load(std::memory_order_relaxed))
        return std::nullopt;

    const auto x_of = [](const owe_dh_key& k) {
        return std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(k.key.data()), k.key.size());
    };

    bool any = false;

    for (const auto& k : keys) {
        const auto curve = dot11_ids::owe_curve_for(k.group);

        if (!curve.has_value() || k.key.size() != curve->p.size())
            return std::nullopt;

        // Free to tell, so outside the budget
        if (!dot11_ids::owe_x_is_field_element(x_of(k), curve->p))
            return owe_point_verdict{k.group, owe_point_fault::x_not_field_element};

        any = true;
    }

    if (!any)
        return std::nullopt;

    uint32_t source_key = 0;
    const auto ds = in_pack->fetch<packetchain_comp_datasource>(pack_comp_datasrc);
    if (ds != nullptr && ds->ref_source != nullptr)
        source_key = ds->ref_source->get_source_key();

    const auto now = static_cast<uint32_t>(Globalreg::globalreg->last_tv_sec.load(std::memory_order_relaxed));
    const auto taken = owe_point_budgets.take(source_key, now, owe_point_checks);

    if (taken.claimed && ds != nullptr && ds->ref_source != nullptr) {
        // Once per slot, for the skip log
        auto label = fmt::format("{} ({})", ds->ref_source->get_source_name(),
                ds->ref_source->get_source_uuid().as_string());
        kis_lock_guard<kis_mutex> lk(owe_point_labels_mutex, "kis_80211_phy owe_dh_point_verdict");
        owe_point_labels[taken.slot] = std::move(label);
    }

    if (!taken.allowed)
        return std::nullopt;

    // One budget unit covers the frame; check_failed knows nothing about the key
    for (const auto& k : keys)
        if (dot11_ids::check_owe_point(k.group, x_of(k)) == owe_point_fault::not_on_curve)
            return owe_point_verdict{k.group, owe_point_fault::not_on_curve};

    return std::nullopt;
}

void kis_80211_phy::raise_owe_dh_point(kis_packet *in_pack, const dot11_packinfo *packinfo, uint16_t group,
        dot11_ids::owe_point_fault fault, std::string_view frame_name, const censor::marked_string& several) {
    if (!alertracker->potential_alert(alert_owedhbadpoint_ref))
        return;

    if (fault == dot11_ids::owe_point_fault::not_on_curve) {
        alertracker->raise_alert(alert_owedhbadpoint_ref, in_pack,
                packinfo->bssid_mac, packinfo->source_mac, packinfo->dest_mac, packinfo->other_mac,
                packinfo->channel,
                censor::format("{} from {} to {} (BSSID {}) carries an OWE Diffie-Hellman public key for "
                    "group {} whose x coordinate has no point on the curve.  MediaTek's mt_wifi driver "
                    "searches for the y coordinate in an endless loop: the access point stops answering "
                    "but keeps beaconing, and needs a power cycle (PiSKuit, {}).{}  Likely an exploit "
                    "attempt, not proven. {}",
                    frame_name, packinfo->source_mac, packinfo->dest_mac, packinfo->bssid_mac,
                    static_cast<unsigned int>(group), dot11_ids::piskuit_url, several, ids_fcs_text(in_pack)));
        return;
    }

    alertracker->raise_alert(alert_owedhbadpoint_ref, in_pack,
            packinfo->bssid_mac, packinfo->source_mac, packinfo->dest_mac, packinfo->other_mac,
            packinfo->channel,
            censor::format("{} from {} to {} (BSSID {}) carries a malformed OWE Diffie-Hellman public key "
                "for group {}: its x coordinate is not below the field prime, so it isn't a field "
                "element or a valid public key (SEC1 2.3.4 requires x below p).  The PiSKuit research "
                "({}) attacks MediaTek's mt_wifi driver with OWE public keys it can't use.{}  Likely an "
                "exploit attempt, not proven. {}",
                frame_name, packinfo->source_mac, packinfo->dest_mac, packinfo->bssid_mac,
                static_cast<unsigned int>(group), dot11_ids::piskuit_url, several, ids_fcs_text(in_pack)));
}

void kis_80211_phy::raise_bad_ht_op_len(kis_packet *in_pack, const dot11_packinfo *packinfo, uint8_t len) {
    alertracker->raise_alert(alert_bad_fixlen_ie, in_pack,
            packinfo->bssid_mac, packinfo->source_mac, packinfo->dest_mac, packinfo->other_mac,
            packinfo->channel,
            censor::format("IEEE80211 packet from {} to {} BSSID {} included an HT Operation "
                "element (IE 61) with an invalid length; it should be {} bytes, but was {}.  A "
                "longer one overflows a buffer in MediaTek's mt_wifi driver (SAEnguine, {}); this "
                "may be an exploit attempt, but could also be caused by a misconfigured device. {}",
                packinfo->source_mac, packinfo->dest_mac, packinfo->bssid_mac,
                dot11_ids::ht_operation_len, len, dot11_ids::saenguine_url, ids_fcs_text(in_pack)));
}

void kis_80211_phy::check_ids_fragment(kis_packet *in_pack, const dot11_packinfo *packinfo,
        const dot11_ids::data_fragment& frag) {
    using dot11_ids::frag_fault;

    const auto fault = dot11_ids::check_fragment(frag);

    if (fault == frag_fault::none)
        return;

    const auto what = fault == frag_fault::first_fragment_long ?
        censor::format("Data frame from {} to {} (BSSID {}) is the first fragment of a frame and "
                "{} bytes long; first fragments over 7800 bytes overflow mt_wifi's reassembly "
                "buffer.", packinfo->source_mac, packinfo->dest_mac, packinfo->bssid_mac,
                frag.wire_len) :
        censor::format("Protected data fragment {} from {} to {} (BSSID {}) has a body of {} bytes, "
                "shorter than its 8 byte CCMP/TKIP header.", frag.frag_number,
                packinfo->source_mac, packinfo->dest_mac, packinfo->bssid_mac, frag.body_captured);

    alertracker->raise_alert(alert_mtwifi_frag_ref, in_pack,
            packinfo->bssid_mac, packinfo->source_mac, packinfo->dest_mac, packinfo->other_mac,
            packinfo->channel,
            censor::format("{} Fragments like this reach memory-safety bugs in MediaTek's mt_wifi "
                "driver (SAEnguine, {}); likely an exploit attempt, not proven. {}",
                what, dot11_ids::saenguine_url, ids_fcs_text(in_pack)));
}

void kis_80211_phy::check_ids_unprotected_data(dot11_packinfo *packinfo, std::string_view body,
        const dot11_frame_control& fc) {
    const auto& multicast = Globalreg::globalreg->multicast_mac;

    dot11_ids::data_frame d;
    d.body = body;
    d.subtype = static_cast<uint8_t>(fc.subtype());
    d.frag_number = packinfo->frag_number;
    d.to_ds = fc.to_ds();
    d.from_ds = fc.from_ds();
    d.protected_frame = fc.wep();

    if (packinfo->distrib == distrib_inter) {
        // receive_mac is address 1, transmit_mac 2, dest_mac 3 and source_mac 4
        d.a1_unicast = !packinfo->receive_mac.bitwise_and(multicast);
        d.a2_is_a1 = packinfo->transmit_mac == packinfo->receive_mac;
        d.a3_is_a1 = packinfo->dest_mac == packinfo->receive_mac;
        d.a4_is_a2 = packinfo->source_mac == packinfo->transmit_mac;
        d.a4_individual = packinfo->source_mac != Globalreg::globalreg->empty_mac &&
            !packinfo->source_mac.bitwise_and(multicast);

        // Whether address 4 is a client of address 1 is read under that device's lock
        packinfo->ids_four_addr_eapol = dot11_ids::check_four_addr_eapol(d);
        return;
    }

    if (!ids_unprot_data || packinfo->distrib != distrib_to)
        return;

    // To-DS: bssid_mac is address 1, source_mac 2
    d.a1_unicast = !packinfo->bssid_mac.bitwise_and(multicast);
    d.a2_is_a1 = packinfo->source_mac == packinfo->bssid_mac;

    // UNPROTDATARSN also needs the BSS's last clean beacon, read under its device lock
    packinfo->ids_unprot_ethertype = dot11_ids::unprot_data_ethertype(d);
}

void kis_80211_phy::raise_four_addr_eapol(kis_packet *in_pack, const dot11_packinfo *packinfo,
        bool known_client) {
    if (!alertracker->potential_alert(alert_fouraddreapol_ref))
        return;

    // The transmitter is the sender; the source it names goes in the other address
    if (known_client) {
        alertracker->raise_alert(alert_fouraddreapol_ref, in_pack,
                packinfo->receive_mac, packinfo->transmit_mac, packinfo->dest_mac, packinfo->source_mac,
                packinfo->channel,
                censor::format("Station {} sent {} an unprotected 4-address EAPOL frame addressed to {} "
                    "itself, naming {} as its source address; {} is a client Kismet has seen associated "
                    "with {}.  WDS links, 4-address clients and mesh send their own EAPOL with "
                    "themselves as the source.  The SAEnguine research sends this frame to make "
                    "MediaTek's mt_wifi driver treat the named client as one behind the sender and "
                    "remove it ({}).  Likely an attempt to remove client {}, not proven. {}",
                    packinfo->transmit_mac, packinfo->receive_mac, packinfo->receive_mac,
                    packinfo->source_mac, packinfo->source_mac, packinfo->receive_mac,
                    dot11_ids::saenguine_url, packinfo->source_mac, ids_fcs_text(in_pack)));
        return;
    }

    alertracker->raise_alert(alert_fouraddreapol_ref, in_pack,
            packinfo->receive_mac, packinfo->transmit_mac, packinfo->dest_mac, packinfo->source_mac,
            packinfo->channel,
            censor::format("Station {} sent {} an unprotected 4-address EAPOL frame addressed to {} "
                "itself, naming {} as its source address, an address Kismet hasn't seen associated "
                "with {}.  A Wi-Fi 7 multi-link (MLO) station naming its MLD address while it sends "
                "on one link, or a wired 802.1X supplicant behind a 4-address bridge, sends this "
                "legitimately.  The SAEnguine research sends this frame to make MediaTek's mt_wifi "
                "driver treat a client of the access point as one behind the sender and remove it "
                "({}). {}",
                packinfo->transmit_mac, packinfo->receive_mac, packinfo->receive_mac,
                packinfo->source_mac, packinfo->receive_mac, dot11_ids::saenguine_url,
                ids_fcs_text(in_pack)),
            kis_alert_severity::low);
}

void kis_80211_phy::raise_unprot_data_rsn(kis_packet *in_pack, const dot11_packinfo *packinfo) {
    if (!packinfo->ids_unprot_ethertype.has_value() || !alertracker->potential_alert(alert_unprotdatarsn_ref))
        return;

    alertracker->raise_alert(alert_unprotdatarsn_ref, in_pack,
            packinfo->bssid_mac, packinfo->source_mac, packinfo->dest_mac, packinfo->other_mac,
            packinfo->channel,
            censor::format("Station {} sent its access point {} an unencrypted data frame (ethertype "
                "{:#06x}) on a network whose last cleanly parsed beacon advertised RSN (WPA2 or "
                "WPA3), where stations send only EAPOL, pre-authentication and TDLS setup frames "
                "unencrypted.  MediaTek's mt_wifi driver delivers such frames before the 4-way "
                "handshake completes (SAEnguine, CVE-2025-20674, {}).  A capture that reports "
                "decrypted frames with the Protected bit cleared raises this too, as do stations "
                "that send plaintext frames around a disconnect (Framing Frames, USENIX Security "
                "2023) and a hidden open network sharing a BSSID that beacons RSN. {}",
                packinfo->source_mac, packinfo->bssid_mac, *packinfo->ids_unprot_ethertype,
                dot11_ids::saenguine_url, ids_fcs_text(in_pack)));
}

void kis_80211_phy::check_eapol_sta_invalid(kis_packet *in_pack, const dot11_packinfo *packinfo) {
    using dot11_ids::eapol_sta_fault;

    const auto chunk = in_pack->fetch<kis_datachunk>(pack_comp_decap, pack_comp_linkframe);

    if (chunk == nullptr || chunk->dlt != KDLT_IEEE802_11 || packinfo->header_offset >= chunk->length())
        return;

    const auto key = dot11_ids::parse_eapol_key(chunk->substr(packinfo->header_offset));

    if (!key.has_value())
        return;

    const auto fault = dot11_ids::check_station_eapol(*key);

    if (fault == eapol_sta_fault::none)
        return;

    const auto key_info = fmt::format("{:#06x}", key->key_info);

    if (fault == eapol_sta_fault::key_ack) {
        alertracker->raise_alert(alert_eapolstainvalid_ref, in_pack,
                packinfo->bssid_mac, packinfo->source_mac, packinfo->dest_mac, packinfo->other_mac,
                packinfo->channel,
                censor::format("Station {} sent access point {} an EAPOL-Key frame with Key Ack set "
                    "(key info {}); only the access point sets it.  SAEnguine sends message 3 of the "
                    "4-way handshake to the access point this way, which crashes MediaTek's mt_wifi "
                    "driver ({}); likely an exploit attempt, not proven. {}",
                    packinfo->source_mac, packinfo->bssid_mac, key_info, dot11_ids::saenguine_url,
                    ids_fcs_text(in_pack)));
        return;
    }

    const std::string_view reason =
        fault == eapol_sta_fault::reserved_version ? "a reserved descriptor version" :
        fault == eapol_sta_fault::reserved_bits ? "reserved key information bits set" :
        fault == eapol_sta_fault::zero_mic ? "the MIC flag set and an all-zero MIC" :
        "a request without a MIC";

    alertracker->raise_alert(alert_eapolstainvalid_ref, in_pack,
            packinfo->bssid_mac, packinfo->source_mac, packinfo->dest_mac, packinfo->other_mac,
            packinfo->channel,
            censor::format("Station {} sent access point {} an EAPOL-Key frame with {} (key info {}); "
                "no supplicant sends this.  Malformed handshake frames reach the EAPOL handling of "
                "MediaTek's mt_wifi driver (SAEnguine, {}); likely an exploit attempt, not proven. {}",
                packinfo->source_mac, packinfo->bssid_mac, reason, key_info, dot11_ids::saenguine_url,
                ids_fcs_text(in_pack)),
            kis_alert_severity::high);
}

void kis_80211_phy::check_ids_eapol_m2(kis_packet *in_pack, const dot11_packinfo *packinfo) {
    // Message 2 goes to the AP itself
    if (packinfo->dest_mac != packinfo->bssid_mac || packinfo->source_mac == packinfo->bssid_mac)
        return;

    const auto chunk = in_pack->fetch<kis_datachunk>(pack_comp_decap, pack_comp_linkframe);

    if (chunk == nullptr || chunk->dlt != KDLT_IEEE802_11 || packinfo->header_offset >= chunk->length())
        return;

    // The views point into the chunk, which the packet holds
    const auto m2 = dot11_ids::eapol_key_data(chunk->substr(packinfo->header_offset));

    if (!m2.has_value())
        return;

    const auto multi = dot11_ids::check_m2_multi_akm(*m2);

    if (multi.check.severity == dot11_ids::multi_akm_severity::none)
        return;

    raise_multi_akm(in_pack, packinfo, multi.rsn, multi.check, "Message 2 of the 4-way handshake", std::nullopt,
            &multi, m2->key_info);
}

void kis_80211_phy::raise_multi_akm(kis_packet *in_pack, const dot11_packinfo *packinfo,
        const dot11_ids::rsn_summary& rsn, const dot11_ids::multi_akm_check& c, std::string_view frame_name,
        std::optional<bool> owe_dh, const dot11_ids::m2_multi_akm *m2, uint16_t m2_key_info) {
    using dot11_ids::multi_akm_severity;

    if (c.severity == multi_akm_severity::none)
        return;

    // Low severity takes one slot a minute, so harmless lists leave the alert's budget to the
    // high cases
    if (c.severity == multi_akm_severity::low) {
        const auto minute = std::chrono::duration_cast<std::chrono::minutes>(
                std::chrono::steady_clock::now().time_since_epoch()).count();
        if (!dot11_ids::claim_minute_slot(multiakm_low_minute, static_cast<uint64_t>(minute) + 1))
            return;
    }

    if (!alertracker->potential_alert(alert_multiakmassoc_ref))
        return;

    const auto subject = m2 != nullptr ?
        censor::format("{} from {} to {} (BSSID {}) carries {} in its key data{} lists {} AKM suites "
                "({}), where 802.11 has a station select one.", frame_name, packinfo->source_mac,
                packinfo->dest_mac, packinfo->bssid_mac,
                m2->rsn_elements > 1 ? fmt::format("{} RSN elements", m2->rsn_elements) :
                std::string("a copy of its RSN element"), m2->rsn_elements > 1 ? "; one" : " that",
                rsn.akm_count, dot11_ids::akm_suites_text(rsn)) :
        censor::format("{} from {} to {} (BSSID {}) has an RSN element that lists {} AKM suites ({}), where "
                "802.11 has a station select one.", frame_name, packinfo->source_mac, packinfo->dest_mac,
                packinfo->bssid_mac, rsn.akm_count, dot11_ids::akm_suites_text(rsn));
    const std::string_view stores = m2 != nullptr ?
        "Message 2 repeats the association request's list.  MediaTek's mt_wifi driver accepts a request when "
        "any listed AKM is offered and stores them all on the station's record" :
        "MediaTek's mt_wifi driver accepts the request when any listed AKM is offered and stores them all on "
        "the station's record";

    if (c.severity == multi_akm_severity::low) {
        alertracker->raise_alert(alert_multiakmassoc_ref, in_pack,
                packinfo->bssid_mac, packinfo->source_mac, packinfo->dest_mac, packinfo->other_mac,
                packinfo->channel,
                censor::format("{}  {} (PiSKuit, {}); none of these is one the published attacks use. {}",
                    subject, stores, dot11_ids::piskuit_url, ids_fcs_text(in_pack)),
                kis_alert_severity::low);
        return;
    }

    const bool mfpc = rsn.capabilities.value_or(0) & dot11_ids::rsn_cap_mfpc;
    std::string why;
    const auto add = [&why](std::string_view s) {
        if (!why.empty())
            why += "; ";
        why += s;
    };

    if (c.dpp)
        add("with DPP listed it skips the master key copy, so the station logs in with an all-zero key");

    if (c.owe && owe_dh == true)
        add("with OWE listed and a Diffie-Hellman element sent it runs an OWE exchange on a password network, "
                "so the station logs in without the password");
    else if (c.owe && owe_dh == false)
        add(mfpc ? "with OWE listed, no Diffie-Hellman element and management frame protection capability set "
                "it panics building message 1 and the access point reboots" :
                "with OWE listed and no Diffie-Hellman element it uses an all-zero key, so the station logs in "
                "without the password (older firmware crashes instead)");
    else if (c.owe)
        add("with OWE listed it runs an OWE exchange on a password network when a Diffie-Hellman element was "
                "sent, and otherwise uses an all-zero key or, with management frame protection capability set, "
                "panics building message 1");

    if (c.sae_nomfpc)
        add(fmt::format("with SAE listed and no management frame protection capability it refuses the request "
                    "but keeps SAE on the station's record, the first step of the zero-PMK attack (SAEnguine, {})",
                    dot11_ids::saenguine_url));

    // Supporting text only: the published attack sends message 2 with descriptor version 0,
    // where PSK (00-0F-AC:2) uses version 2
    const bool version0_psk = m2 != nullptr && (m2_key_info & dot11_ids::key_info_version_mask) == 0 && rsn.psk;
    const std::string_view version = version0_psk ? "  Its key descriptor version is 0, where PSK uses 2, "
        "as the published attack sends it." : "";

    alertracker->raise_alert(alert_multiakmassoc_ref, in_pack,
            packinfo->bssid_mac, packinfo->source_mac, packinfo->dest_mac, packinfo->other_mac,
            packinfo->channel,
            censor::format("{}  {} (PiSKuit, {}): {}.{}  Likely an exploit attempt, not proven. {}", subject,
                stores, dot11_ids::piskuit_url, why, version, ids_fcs_text(in_pack)));
}

std::shared_ptr<kis_datachunk> kis_80211_phy::DecryptWEP(const std::shared_ptr<dot11_packinfo>& in_packinfo,
        const std::shared_ptr<kis_datachunk>& in_chunk,
        unsigned char *in_key, int in_key_len,
        unsigned char *in_id) {

    std::shared_ptr<kis_datachunk> manglechunk;

    // printf("debug - decryptwep\n");
    if (in_packinfo->corrupt)
        return NULL;

    // printf("debug - decryptwep dlt %u want %u\n", in_chunk->dlt, KDLT_IEEE802_11);
    // If we don't have a dot11 frame, throw it away
    if (in_chunk->dlt != KDLT_IEEE802_11)
        return NULL;

    // printf("debug - decryptwep size len %u offt %u\n", in_chunk->length, in_packinfo->header_offset);
    // Bail on size check
    if (in_packinfo->header_offset < dot11_frame_control::wire_len ||
        in_chunk->length() < in_packinfo->header_offset ||
        in_chunk->length() - in_packinfo->header_offset <= 8)
        return NULL;

    // printf("debug - decryptwep data header offt %u test head %02x %02x %02x %02x offt %02x %02x %02x %02x\n", in_packinfo->header_offset, in_chunk->data[0], in_chunk->data[1], in_chunk->data[2], in_chunk->data[3], in_chunk->data[in_packinfo->header_offset], in_chunk->data[in_packinfo->header_offset+1], in_chunk->data[in_packinfo->header_offset+2], in_chunk->data[in_packinfo->header_offset+3]);

    // printf("debug - password\n");
    // Password field
    char pwd[WEPKEY_MAX + 3];
    memset(pwd, 0, WEPKEY_MAX + 3);

    // Extract the IV and add it to the key
    pwd[0] = in_chunk->data()[in_packinfo->header_offset + 0] & 0xFF;
    pwd[1] = in_chunk->data()[in_packinfo->header_offset + 1] & 0xFF;
    pwd[2] = in_chunk->data()[in_packinfo->header_offset + 2] & 0xFF;

    // Add the supplied password to the key
    memcpy(pwd + 3, in_key, WEPKEY_MAX);
    int pwdlen = 3 + in_key_len;

    // printf("debug - wep stuff\n");

    // Prepare the keyblock for the rc4 cipher
    unsigned char keyblock[256];
    memcpy(keyblock, in_id, 256);
    int kba = 0, kbb = 0;
    for (kba = 0; kba < 256; kba++) {
        kbb = (kbb + keyblock[kba] + pwd[kba % pwdlen]) & 0xFF;
        unsigned char oldkey = keyblock[kba];
        keyblock[kba] = keyblock[kbb];
        keyblock[kbb] = oldkey;
    }


    // Allocate the mangled chunk -- 4 byte IV/Key# gone, 4 byte ICV gone; the 802.11
    // header is carried over unencrypted
    std::string manglebuf(in_chunk->length() - 8, 0);
    memcpy(&manglebuf[0], in_chunk->data(), in_packinfo->header_offset);

    // Decrypt the data payload and check the CRC
    kba = kbb = 0;
    uint32_t crc = ~0;
    uint8_t c_crc[4];
    uint8_t icv[4];

    // Copy the ICV into the CRC buffer for checking
    memcpy(icv, &(in_chunk->data()[in_chunk->length() - 4]), 4);

    for (unsigned int dpos = in_packinfo->header_offset + 4;
         dpos < in_chunk->length() - 4; dpos++) {
        kba = (kba + 1) & 0xFF;
        kbb = (kbb + keyblock[kba]) & 0xFF;

        unsigned char oldkey = keyblock[kba];
        keyblock[kba] = keyblock[kbb];
        keyblock[kbb] = oldkey;

        // Decode the packet into the mangle chunk
        manglebuf[dpos - 4] =
            in_chunk->data()[dpos] ^ keyblock[(keyblock[kba] + keyblock[kbb]) & 0xFF];

        crc = dot11_wep_crc32_table[(crc ^ manglebuf[dpos - 4]) & 0xFF] ^ (crc >> 8);
    }

    // Check the CRC
    crc = ~crc;
    c_crc[0] = crc;
    c_crc[1] = crc >> 8;
    c_crc[2] = crc >> 16;
    c_crc[3] = crc >> 24;

    int crcfailure = 0;
    for (unsigned int crcpos = 0; crcpos < 4; crcpos++) {
        kba = (kba + 1) & 0xFF;
        kbb = (kbb + keyblock[kba]) & 0xFF;

        unsigned char oldkey = keyblock[kba];
        keyblock[kba] = keyblock[kbb];
        keyblock[kbb] = oldkey;

        if ((c_crc[crcpos] ^ keyblock[(keyblock[kba] +
                                       keyblock[kbb]) & 0xFF]) != icv[crcpos]) {
            crcfailure = 1;
            break;
        }
    }

    // If the CRC check failed, delete the moddata
    if (crcfailure) {
        return NULL;
    }

    // Remove the privacy flag in the mangled data
    manglebuf[1] &= ~dot11_frame_control::wep_byte1_mask;

    manglechunk = std::make_shared<kis_datachunk>();
    manglechunk->dlt = KDLT_IEEE802_11;
    manglechunk->copy_raw_data(manglebuf);


    return manglechunk;
}

int kis_80211_phy::packet_wep_decryptor(kis_packet* in_pack) {
    std::shared_ptr<kis_datachunk> manglechunk;

    // A duplicate shares the original's decode, decrypted or not
    if (in_pack->error || in_pack->duplicate)
        return 0;

    // Grab the 80211 info, compare, bail
    auto packinfo = in_pack->fetch<dot11_packinfo>(pack_comp_80211);

    if (packinfo == nullptr)
        return 0;

    if (packinfo->corrupt)
        return 0;

    if (packinfo->type != packet_data ||
        (packinfo->subtype != packet_sub_data &&
         packinfo->subtype != packet_sub_data_qos_data))
        return 0;

    // No need to look at data that's already been decoded
    if (packinfo->cryptset == 0 || packinfo->decrypted == 1)
        return 0;

    // Grab the 80211 frame, if that doesn't exist, grab the link frame
    auto chunk = in_pack->fetch<kis_datachunk>(pack_comp_decap, pack_comp_linkframe);

    if (chunk == nullptr)
        return 0;

    // If we don't have a dot11 frame, throw it away
    if (chunk->dlt != KDLT_IEEE802_11)
        return 0;

    // Bail if we can't find a key match
    auto bwmitr = wepkeys.find(packinfo->bssid_mac);
    if (bwmitr == wepkeys.end())
        return 0;

    manglechunk = DecryptWEP(packinfo, chunk, (bwmitr->second)->key, (bwmitr->second)->len, wep_identity);

    if (manglechunk == NULL) {
        (bwmitr->second)->failed++;
        return 0;
    }

    (bwmitr->second)->decrypted++;
    packinfo->decrypted = 1;

    in_pack->insert(pack_comp_mangleframe, manglechunk);

    in_pack->erase(pack_comp_datapayload);

    if (manglechunk->length() > packinfo->header_offset) {
        auto datachunk = packetchain->new_packet_component<kis_datachunk>();

        datachunk->set_data(manglechunk->substr(packinfo->header_offset, manglechunk->length() -
                                                packinfo->header_offset));

        in_pack->insert(pack_comp_datapayload, datachunk);
    }

    return 1;
}

int kis_80211_phy::packet_dot11_wps_m3(const kis_packet* in_pack) {
    if (in_pack->error) {
        return 0;
    }

    auto packinfo = in_pack->fetch<dot11_packinfo>(pack_comp_80211);
    if (packinfo == nullptr)
        return 0;

    if (packinfo->corrupt)
        return 0;

    if (packinfo->type != packet_data ||
        (packinfo->subtype != packet_sub_data &&
         packinfo->subtype != packet_sub_data_qos_data))
        return 0;

    // If it's encrypted it's not eapol
    if (packinfo->cryptset)
        return 0;

    // Grab the 80211 frame, if that doesn't exist, grab the link frame
    auto chunk = in_pack->fetch<kis_datachunk>(pack_comp_decap, pack_comp_linkframe);
    if (chunk == nullptr)
        return 0;

    // If we don't have a dot11 frame, throw it away
    if (chunk->dlt != KDLT_IEEE802_11)
        return 0;

    if (packinfo->header_offset >= chunk->length())
        return 0;

    unsigned int pos = packinfo->header_offset;

    uint8_t eapol_llc[] = { 0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8e };

    if (pos + sizeof(eapol_llc) >= chunk->length())
        return 0;

    if (memcmp(&(chunk->data()[pos]), eapol_llc, sizeof(eapol_llc)))
        return 0;

    // printf("debug - potential eapol frame, matched llc\n");

    pos += sizeof(eapol_llc);

    // Make an in-memory zero-copy stream instance to the packet contents after
    // the SNAP/LLC header
    membuf eapol_membuf((char *) &(chunk->data()[pos]), (char *) &(chunk->data()[chunk->length()]));
    std::istream eapol_stream(&eapol_membuf);

    try {
        // Make a kaitai parser and parse with our wpaeap handler
        std::shared_ptr<kaitai::kstream> ks(new kaitai::kstream(&eapol_stream));
        dot11_wpa_eap eap;
        eap.parse(ks);

        // We only care about EAPOL packets for WPS decoding
        if (eap.dot1x_type() != dot11_wpa_eap::dot1x_type_eap_packet) {
            return 0;
        }

        // Assign the eapol packet parser
        auto eapol_packet = eap.dot1x_content_eap_packet();
        eapol_packet->parse(eap.dot1x_data());

        // We only catch M3 in this test so we only care about requests
        if (eapol_packet->eapol_type() != dot11_wpa_eap::dot1x_eap_packet::eapol_type_request) {
            return 0;
        }

        // Make sure we're a WPS expanded type
        if (eapol_packet->eapol_expanded_type() !=
                dot11_wpa_eap::dot1x_eap_packet::eapol_expanded_wfa_wps) {
            return 0;
        }

        // Assign the expanded WFA WPS subframe
        auto wfa_wps = eapol_packet->eapol_content_wpa_wps();
        if (wfa_wps == nullptr)
            return 0;

        // Go through the fields until we find the MESSAGE_TYPE field
        for (const auto& i : *(wfa_wps->fields())) {
            auto msg = i->content_message_type();

            if (msg != NULL && msg->messagetype() ==
                    dot11_wpa_eap::dot1x_eap_packet::eapol_extended_wpa_wps::eapol_wpa_field::eapol_field_message_type::eapol_messagetype_m3)
                return 1;
        }

        // We got here but didn't get anything out of the packet, return false for m3
        return 0;

    } catch (const std::exception& e) {
        return 0;
    }


    return 0;
}

bool kis_80211_phy::packet_dot11_wsc(const kis_packet* in_pack, wsc_frame_info& info) {
    if (in_pack->error)
        return false;

    auto packinfo = in_pack->fetch<dot11_packinfo>(pack_comp_80211);
    if (packinfo == nullptr || packinfo->corrupt || packinfo->cryptset)
        return false;

    if (packinfo->type != packet_data ||
        (packinfo->subtype != packet_sub_data &&
         packinfo->subtype != packet_sub_data_qos_data))
        return false;

    auto chunk = in_pack->fetch<kis_datachunk>(pack_comp_decap, pack_comp_linkframe);
    if (chunk == nullptr || chunk->dlt != KDLT_IEEE802_11)
        return false;

    static const uint8_t eapol_llc[] = { 0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8e };

    unsigned int pos = packinfo->header_offset;

    if (pos >= chunk->length() || chunk->length() - pos <= sizeof(eapol_llc))
        return false;

    if (memcmp(&(chunk->data()[pos]), eapol_llc, sizeof(eapol_llc)))
        return false;

    pos += sizeof(eapol_llc);

    // Parse the headers directly: a large WSC fragment may itself be split into 802.11
    // fragments, so only the start of the EAP packet is here, and its declared EAP length
    // is what gives the WSC fragment size.
    //
    // EAPOL: version, type, length.  EAP: code, id, length, then for a request or
    // response the expanded type, vendor id 00:37:2a, vendor type 1 (WSC), opcode, flags
    // and, with the length flag, the total message length.
    const auto *d = reinterpret_cast<const uint8_t *>(chunk->data()) + pos;
    const size_t len = chunk->length() - pos;

    if (len < 8 || d[1] != 0x00)
        return false;

    const uint8_t code = d[4];
    const uint16_t eap_len = (d[6] << 8) | d[7];

    info.eap_code = code;

    // EAP-Failure ends a WPS exchange; the caller decides if it answers a probe
    if (code == 0x04)
        return true;

    if (code != 0x01 && code != 0x02)
        return false;

    static const uint8_t wsc_expanded[] = { 0xfe, 0x00, 0x37, 0x2a, 0x00, 0x00, 0x00, 0x01 };
    const size_t wsc_hdr = 4 + sizeof(wsc_expanded) + 2;

    if (len < 4 + wsc_hdr || memcmp(d + 8, wsc_expanded, sizeof(wsc_expanded)))
        return false;

    info.wsc = true;
    info.opcode = d[16];

    const uint8_t flags = d[17];
    info.more_fragments = flags & 0x01;
    info.has_message_length = flags & 0x02;

    size_t data_start = wsc_hdr;

    if (info.has_message_length) {
        if (len < 4 + wsc_hdr + 2)
            return false;

        info.message_length = (d[18] << 8) | d[19];
        data_start += 2;
    }

    info.fragment_length = eap_len > data_start ? eap_len - data_start : 0;

    return true;
}

std::shared_ptr<dot11_tracked_eapol>
kis_80211_phy::packet_dot11_eapol_handshake(kis_packet* in_pack, dot11_tracked_device* dot11dev) {
    if (in_pack->error) {
        return NULL;
    }

    auto packinfo = in_pack->fetch<dot11_packinfo>(pack_comp_80211);
    if (packinfo == nullptr)
        return NULL;

    if (packinfo->corrupt) {
        return NULL;
    }

    if (packinfo->type != packet_data ||
            (packinfo->subtype != packet_sub_data &&
             packinfo->subtype != packet_sub_data_qos_data)) {
        return NULL;
    }

    // If it's encrypted it's not eapol
    if (packinfo->cryptset) {
        return NULL;
    }

    auto chunk = in_pack->fetch<kis_datachunk>(pack_comp_decap, pack_comp_linkframe);
    if (chunk == nullptr)
        return NULL;

    if (chunk->dlt != KDLT_IEEE802_11) {
        return NULL;
    }

    if (packinfo->header_offset >= chunk->length()) {
        return NULL;
    }

    unsigned int pos = packinfo->header_offset;

    uint8_t eapol_llc[] = { 0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8e };

    if (pos + sizeof(eapol_llc) >= chunk->length()) {
        return NULL;
    }

    if (memcmp(&(chunk->data()[pos]), eapol_llc, sizeof(eapol_llc))) {
        return NULL;
    }

    pos += sizeof(eapol_llc);

    // Look for rtl8195 overflows.  Judge the length the key frame declares before parsing it: an
    // exploit frame is usually shorter than its declared length, and the parser stops there.
    constexpr uint16_t rtl8195_key_len_max = 512;
    const auto dot1x = dot11_wpa_eap::peek_header(chunk->substr(pos));

    if (dot1x && dot1x->type == dot11_wpa_eap::dot1x_type_eap_key && dot1x->len > rtl8195_key_len_max) {
        alertracker->raise_alert(alert_rtl8195_vdoo_ref, in_pack,
                packinfo->bssid_mac, packinfo->source_mac,
                packinfo->dest_mac, packinfo->other_mac,
                packinfo->channel,
                fmt::format("RSN key frame has a length of {}; lengths greater than "
                    "512 may be used to exploit RTL8195 driver implementations",
                    dot1x->len));
    }

    // Make an in-memory zero-copy stream instance to the packet contents after
    // the SNAP/LLC header
    membuf eapol_membuf((char *) &(chunk->data()[pos]),
                        (char *) &(chunk->data()[chunk->length()]));
    std::istream eapol_stream(&eapol_membuf);

    try {
        // Make a kaitai parser and parse with our wpaeap handler
        std::shared_ptr<kaitai::kstream> ks(new kaitai::kstream(&eapol_stream));
        dot11_wpa_eap eap;
        eap.parse(ks);

        // We only care about RSN keys
        if (eap.dot1x_type() != dot11_wpa_eap::dot1x_type_eap_key) {
            return nullptr;
        }

        auto dot1xkey = eap.dot1x_content_key();

        dot1xkey->parse(eap.dot1x_data());

        auto rsnkey = dot1xkey->key_content_eapolrsn();

        if (rsnkey == nullptr) {
            return nullptr;
        }

        rsnkey->parse(dot1xkey->key_content_data());

        // Set a packet tag for handshakes
        in_pack->tag_map["DOT11_WPAHANDSHAKE"] = true;

        if (!keep_eapol_packets) {
            return nullptr;
        }

        std::shared_ptr<dot11_tracked_eapol> eapol = dot11dev->create_eapol_packet();

        eapol->set_eapol_time(ts_to_double(in_pack->ts));
        eapol->set_eapol_dir(packinfo->distrib);

        std::shared_ptr<kis_tracked_packet> tp = eapol->get_eapol_packet();

        tp->set_ts_sec(in_pack->ts.tv_sec);
        tp->set_ts_usec(in_pack->ts.tv_usec);

        tp->set_dlt(chunk->dlt);
        tp->set_source(chunk->source_id);

        tp->get_data()->set(chunk->data(), chunk->length());

        if (rsnkey->key_info_key_ack() && !rsnkey->key_info_key_mic() &&
                !rsnkey->key_info_install()) {
            eapol->set_eapol_msg_num(1);
        } else if (rsnkey->key_info_key_mic() && !rsnkey->key_info_key_ack() &&
                !rsnkey->key_info_install()) {
            if (rsnkey->wpa_key_data_len()) {
                eapol->set_eapol_msg_num(2);
            } else {
                // Look for attempts to set an empty nonce; only on group keys
                if (!rsnkey->key_info_pairwise_key() &&
                        rsnkey->wpa_key_nonce().find_first_not_of(std::string("\x00", 1)) == std::string::npos) {
                    alertracker->raise_alert(alert_nonce_zero_ref, in_pack,
                            packinfo->bssid_mac, packinfo->source_mac,
                            packinfo->dest_mac, packinfo->other_mac,
                            packinfo->channel,
                            "WPA EAPOL RSN frame seen with an empty key and zero nonce; "
                            "this may indicate a WPA degradation attack such as the "
                            "vanhoefm attack against OpenBSD Wi-Fi supplicants.");
                }

                eapol->set_eapol_msg_num(4);
            }
        } else if (rsnkey->key_info_key_mic() && rsnkey->key_info_key_ack() &&
                rsnkey->key_info_key_ack()) {
            eapol->set_eapol_msg_num(3);
        }

        eapol->set_eapol_install(rsnkey->key_info_install());
        eapol->set_eapol_nonce_bytes(rsnkey->wpa_key_nonce());
        eapol->set_eapol_replay_counter(rsnkey->replay_counter());

        // Parse key data as an IE tag stream; do this in our own try/catch because we don't
        // want to discard the entire packet if something went wrong in the pmkid parsing.
        try {
            if (rsnkey->wpa_key_data_len() != 0) {

                // Look for CVE-2020-27301, a third handshake packet key > 0x101
                if (rsnkey->key_info_install() &&
                        rsnkey->key_info_key_ack() &&
                        packinfo->distrib == distrib_from) {

                    if ((rsnkey->key_info_descriptor_version() ==
                                dot11_wpa_eap::dot1x_key::eapol_key_rsn::eapol_key_descriptor_version::eapol_key_aes_sha1 ||
                                rsnkey->key_info_descriptor_version() ==
                                dot11_wpa_eap::dot1x_key::eapol_key_rsn::eapol_key_descriptor_version::eapol_key_aes_sha1) &&
                            rsnkey->wpa_key_data_len() > 0x80) {
                        auto altxt = fmt::format("Suspiciously long WPA AES key in handshake "
                                "({} bytes) which may be an attempt to exploit the CVE-2020-27302 RTL "
                                "vulnerability (however chances of seeing this in the wild are "
                                "likely very slim)", rsnkey->wpa_key_data_len());

                        alertracker->raise_alert(alert_vdoo_2020_27302_ref, in_pack,
                                packinfo->bssid_mac, packinfo->source_mac,
                                packinfo->dest_mac, packinfo->other_mac,
                                packinfo->channel, altxt);

                    } else if (rsnkey->wpa_key_data_len() > 0x101) {
                        auto altxt = fmt::format("Suspiciously long WPA key in handshake ({} bytes) "
                                "which may be an attempt to exploit the CVE-2020-27301 RTL "
                                "vulnerability (however chances of seeing this in the wild are "
                                "likely very slim)", rsnkey->wpa_key_data_len());

                        alertracker->raise_alert(alert_vdoo_2020_27301_ref, in_pack,
                                packinfo->bssid_mac, packinfo->source_mac,
                                packinfo->dest_mac, packinfo->other_mac,
                                packinfo->channel, altxt);
                    }
                }

                dot11_ie ietags;
                ietags.parse(rsnkey->wpa_key_data());

                for (const auto& tag : ietags.tags()) {
                    if (tag.tag_num() == 221) {
                        auto vendor = dot11_ie_221_vendor();
                        vendor.parse(tag.tag_data());

                        if (vendor.vendor_oui_int() == dot11_ie_221_rsn_pmkid::vendor_oui() &&
                                vendor.vendor_oui_type() == dot11_ie_221_rsn_pmkid::rsnpmkid_subtype()) {
                            dot11_ie_221_rsn_pmkid pmkid;
                            pmkid.parse(vendor.vendor_tag());

                            // A short or long PMKID would take the device's one PMKID
                            // packet slot and can't be cracked
                            if (!pmkid.pmkid_valid())
                                continue;

                            // Log the pmkid for the decoders
                            eapol->set_rsnpmkid_bytes(pmkid.pmkid());

                            // Tag the packet
                            in_pack->tag_map["DOT11_RSNPMKID"] = true;
                        }
                    }
                }
            }
        } catch (const std::exception& e) {
            // Do nothing
        }

        return eapol;
    } catch (const std::exception& e) {
        // fprintf(stderr, "debug - eap exception %s\n", e.what());
        return NULL;
    }

    return NULL;
}


