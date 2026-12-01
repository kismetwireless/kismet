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

/* DLT handler framework */

#include "config.h"

#include "globalregistry.h"
#include "util.h"
#include "endian_magic.h"
#include "messagebus.h"
#include "packet.h"
#include "packetchain.h"

#include "dot11_phy_rate.h"
#include "kis_datasource.h"

#include "kis_dlt_ppi.h"
#include "kis_ppi.h"

#include "gpstracker.h"

kis_dlt_ppi::kis_dlt_ppi() :
    kis_dlt_handler(packet_chain::postcap_bytes::preserves_radiotap) {

        dlt_name = "PPI";
        dlt = DLT_PPI;

        _MSG("Registering support for DLT_PPI packet header decoding", MSGFLAG_INFO);
    }

int kis_dlt_ppi::handle_packet(const std::shared_ptr<kis_packet>& in_pack) {
    auto decapchunk = in_pack->fetch<kis_datachunk>(pack_comp_decap);

    if (decapchunk != nullptr) {
        return 1;
    }

    auto linkchunk = in_pack->fetch<kis_datachunk>(pack_comp_linkframe);

    if (linkchunk == nullptr) {
        return 1;
    }

    if (linkchunk->dlt != dlt) {
        return 1;
    }

    auto datasrc = in_pack->fetch<packetchain_comp_datasource>(pack_comp_datasrc);

    // Everything needs a data source so we know how to checksum
    if (datasrc == NULL) {
        // printf("debug - no capsrc?\n");
        return 1;
    }

    const ppi_packet_header *ppi_ph;
    const ppi_field_header *ppi_fh;
    unsigned int ppi_fh_offt = sizeof(ppi_packet_header);
    unsigned int tuint, ph_len;
    unsigned int ppi_dlt = -1;
    int applyfcs = 0, fcsknownbad = 0;
    uint16_t common_rate = 0;

    if (linkchunk->length() < sizeof(ppi_packet_header)) {
        _MSG("pcap PPI converter got runt PPI frame", MSGFLAG_ERROR);
        return 0;
    }

    ppi_ph = reinterpret_cast<const ppi_packet_header *>(linkchunk->data());
    ph_len = kis_letoh16(ppi_ph->pph_len);
    ppi_dlt = kis_letoh32(ppi_ph->pph_dlt);
    if (ph_len < sizeof(ppi_packet_header) || ph_len > linkchunk->length()) {
        _MSG("pcap PPI converter got invalid/runt PPI frame header", MSGFLAG_ERROR);
        return 0;
    }

    // Fix broken kismet dumps where kismet logged the wrong size (always
    // size 24) - if we're size 24, we have a PPI 11n common header, and
    // we can fit it all, then we adjust the header size up
    if (ph_len == 24 && linkchunk->length() > 32) {
        ppi_fh = reinterpret_cast<const ppi_field_header *>(&linkchunk->data()[ppi_fh_offt]);
        if (kis_letoh16(ppi_fh->pfh_datatype) == PPI_FIELD_11COMMON) 
            ph_len = 32;
    }

    while (ppi_fh_offt < ph_len) {
        const unsigned int remaining = ph_len - ppi_fh_offt;
        if (remaining < sizeof(ppi_field_header)) {
            _MSG("pcap PPI converter got runt PPI field header", MSGFLAG_ERROR);
            return 0;
        }

        ppi_fh = reinterpret_cast<const ppi_field_header *>(&linkchunk->data()[ppi_fh_offt]);
        unsigned int fh_len = kis_letoh16(ppi_fh->pfh_datalen);
        unsigned int fh_type = kis_letoh16(ppi_fh->pfh_datatype);

        if (fh_len > remaining - sizeof(ppi_field_header)) {
            _MSG("pcap PPI converter got corrupt/invalid PPI field length", MSGFLAG_ERROR);
            return 0;
        }

        // The whole field, header included, inside the PPI header
        const std::span<const uint8_t> field(reinterpret_cast<const uint8_t *>(ppi_fh),
                fh_len + sizeof(ppi_field_header));

        ppi_fh_offt += fh_len + sizeof(ppi_field_header);

        if (fh_type == PPI_FIELD_11COMMON) {
            if (fh_len < sizeof(ppi_80211_common) - sizeof(ppi_field_header)) {
                _MSG("pcap PPI converter got runt 802.11 common field", MSGFLAG_ERROR);
                return 0;
            }
            // printf("debug - 80211 common\n");
            ppi_80211_common *ppic = (ppi_80211_common *) ppi_fh;

            // Common flags
            tuint = kis_letoh16(ppic->flags);
            if (tuint & PPI_80211_FLAG_PHYERROR) {
                // Junk packets that are FCS or phy compromised
                in_pack->error = true;
                return 1;
            }

            if (tuint & PPI_80211_FLAG_FCS) {
                applyfcs = 1;
            }

            if ((tuint & PPI_80211_FLAG_FCS) && (tuint & PPI_80211_FLAG_INVALFCS)) {
                applyfcs = 1;
                fcsknownbad = 1;
            }

			in_pack->signal_info.data_ok = true;

            // Channel flags
            tuint = kis_letoh16(ppic->chan_flags);
            if (tuint & PPI_80211_CHFLAG_CCK) 
                in_pack->signal_info.encoding = encoding_cck;
            if (tuint & PPI_80211_CHFLAG_OFDM) 
                in_pack->signal_info.encoding = encoding_ofdm;
            if (tuint & PPI_80211_CHFLAG_DYNAMICCCK) 
                in_pack->signal_info.encoding = encoding_dynamiccck;
            if (tuint & PPI_80211_CHFLAG_GFSK) 
                in_pack->signal_info.encoding = encoding_gfsk;
            if (tuint & PPI_80211_CHFLAG_TURBO)
                in_pack->signal_info.carrier = carrier_80211bplus;
            if ((tuint & PPI_80211_CHFLAG_OFDM) &&
                    (tuint & PPI_80211_CHFLAG_2GHZ))
                in_pack->signal_info.carrier = carrier_80211g;
            if (tuint & PPI_80211_CHFLAG_5GHZ)
                in_pack->signal_info.carrier = carrier_80211a;

            in_pack->signal_info.signal_type = kis_l1_signal_type_dbm;
            in_pack->signal_info.signal_dbm = ppic->signal_dbm;
            in_pack->signal_info.noise_dbm = ppic->noise_dbm;

            in_pack->signal_info.datarate = kis_letoh16(ppic->rate) * 5;
            common_rate = kis_letoh16(ppic->rate);

            // An 802.11n field before or after this one has the better rate
            if (in_pack->signal_info.phy_rate.mode == dot11_phy_mode::none)
                in_pack->signal_info.phy_rate = dot11_rate_legacy(common_rate);

            in_pack->signal_info.freq_khz = kis_letoh16(ppic->freq_mhz) * 1000;
        } else if (fh_type == PPI_FIELD_11NMAC) {
            if (fh_len < sizeof(ppi_11n_mac) - sizeof(ppi_field_header)) {
                _MSG("pcap PPI converter got runt 802.11n MAC field", MSGFLAG_ERROR);
                return 0;
            }
			in_pack->signal_info.data_ok = true;

            // The flags are 32 bits; HT20/40 set means HT40
            const auto flags = dot11_ppi_11n_flags(field);
            if (flags && (*flags & ppi_11n_flag_ht40))
				in_pack->signal_info.carrier = carrier_80211n40;
            else
				in_pack->signal_info.carrier = carrier_80211n20;

            // An HT frame without its MCS: not the common field's legacy rate
            if (in_pack->signal_info.phy_rate.mode == dot11_phy_mode::none ||
                    in_pack->signal_info.phy_rate.mode == dot11_phy_mode::legacy)
                in_pack->signal_info.phy_rate = dot11_rate_ppi_11n_mac(field);

        } else if (fh_type == PPI_FIELD_11NMACPHY) {
            if (fh_len < sizeof(ppi_11n_macphy) - sizeof(ppi_field_header)) {
                _MSG("pcap PPI converter got runt 802.11n MAC/PHY field", MSGFLAG_ERROR);
                return 0;
            }

			in_pack->signal_info.data_ok = true;

            const auto flags = dot11_ppi_11n_flags(field);
            if (flags && (*flags & ppi_11n_flag_ht40))
                in_pack->signal_info.carrier = carrier_80211n40;
            else
                in_pack->signal_info.carrier = carrier_80211n20;

            in_pack->signal_info.phy_rate = dot11_rate_ppi_11n(field);
        } else if (fh_type == PPI_FIELD_GPS) {
            // The outer PPI field header is not part of the inner GPS length.
            const unsigned int gps_header_len =
                sizeof(ppi_gps_hdr) - sizeof(ppi_field_header);
            if (fh_len < gps_header_len) {
                _MSG("pcap PPI converter got runt GPS field", MSGFLAG_ERROR);
                return 0;
            }

            ppi_gps_hdr *ppigps = (ppi_gps_hdr *) ppi_fh;

            // PPI-GEOLOCATION GPS tags are version 1 or 2 (the same layout), and Kismet's
            // own pcapppi logger writes 2; keep 0 for older captures
            if (ppigps->version <= 2) {
                const unsigned int declared_gps_len = kis_letoh16(ppigps->gps_len);
                if (declared_gps_len < gps_header_len || declared_gps_len > fh_len) {
                    _MSG("pcap PPI converter got invalid GPS length", MSGFLAG_ERROR);
                    return 0;
                }

                unsigned int data_offt = 0;
                uint32_t fields_present = kis_letoh32(ppigps->fields_present);
                const unsigned int gps_len = declared_gps_len - gps_header_len;

                // The GPS flags field comes before the position; skip it
                if (fields_present & PPI_GPS_FLAG_GPSFLAGS)
                    data_offt += 4;

                union block {
                    uint8_t u8;
                    uint16_t u16;
                    uint32_t u32;
                    uint64_t u64;
                } *u;

                // printf("debug - gps present, %u len %d %d %d %d\n", fields_present, gps_len, fields_present & PPI_GPS_FLAG_LAT, fields_present & PPI_GPS_FLAG_LON, fields_present & PPI_GPS_FLAG_ALT);

                if ((fields_present & PPI_GPS_FLAG_LAT) &&
                        (fields_present & PPI_GPS_FLAG_LON) &&
                        gps_len >= data_offt + 8) {

					in_pack->gps_info.gps_info_ok = true;

                    u = (block *) &(ppigps->field_data[data_offt]);
                    in_pack->gps_info.lat = fixed3_7_to_double(kis_letoh32(u->u32));
                    data_offt += 4;

                    u = (block *) &(ppigps->field_data[data_offt]);
                    in_pack->gps_info.lon = fixed3_7_to_double(kis_letoh32(u->u32));
                    data_offt += 4;

                    in_pack->gps_info.fix = 2;
                    in_pack->gps_info.alt = 0;

                    // gpsinfo->gpsname = "PPI";
                }

                //Speed is stored as a velocity in VECTOR tags..
                /*
                   if ((fields_present & PPI_GPS_FLAG_SPD) &&
                   gps_len - data_offt >= 4) {

                   u = (block *) &(ppigps->field_data[data_offt]);
                   gpsinfo->spd = fixed3_7_to_double(kis_letoh32(u->u32));
                   data_offt += 4;
                   }
                   */

                if ((fields_present & PPI_GPS_FLAG_ALT) && gps_len >= data_offt + 4) {
					in_pack->gps_info.gps_info_ok = true;
					in_pack->gps_info.fix = 3;

                    u = (block *) &(ppigps->field_data[data_offt]);
                    in_pack->gps_info.alt = fixed6_4_to_double(kis_letoh32(u->u32));
                    data_offt += 4;
                }
            }
        }
    }

    // 802.11n frames from drivers that leave the common rate 0
    if (common_rate == 0 && in_pack->signal_info.phy_rate.rate_kbps > 0)
        in_pack->signal_info.datarate = dot11_datarate_of(in_pack->signal_info.phy_rate.rate_kbps);

    // A frame captured shorter than it was (snap length, truncation) doesn't have its FCS,
    // whatever the flags say; a known bad FCS still counts
    if (applyfcs && !fcsknownbad && in_pack->original_len > linkchunk->length())
        applyfcs = 0;

    if (applyfcs)
        applyfcs = 4;

    decapchunk = packetchain->new_packet_component<kis_datachunk>();

    decapchunk->dlt = ppi_dlt;

    // Alias the decapsulated data
    auto len = kismin((linkchunk->length() - ph_len - applyfcs), (uint32_t) MAX_PACKET_LEN);
    decapchunk->set_data(linkchunk->substr(ph_len, len));

    in_pack->insert(pack_comp_decap, decapchunk);

    uint32_t fcs_data = -1;

    if (fcsknownbad) {
        in_pack->crc_ok = true;
        in_pack->checksum_valid = false;
        return 1;
    }

    if (applyfcs) {
        if (linkchunk->length() <= 4) {
            in_pack->crc_ok = true;
            in_pack->checksum_valid = false;
            return 1;
        }

        memcpy(&fcs_data, linkchunk->substr(linkchunk->length() - 4, 4).data(), 4);

        if (datasrc != nullptr && datasrc->ref_source != nullptr) {
            datasrc->ref_source->checksum_packet(in_pack, linkchunk, (uint8_t *) &fcs_data, 4);
        }

    }

    return 1;
}


