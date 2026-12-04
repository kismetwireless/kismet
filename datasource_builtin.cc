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

#include <memory>
#include <utility>

#include "datasource_builtin.h"

#include "datasource_pcapfile.h"
#include "datasource_kismetdb.h"
#include "datasource_linux_wifi.h"
#include "datasource_linux_bluetooth.h"
#include "datasource_openbsd_wifi.h"
#include "datasource_osx_corewlan_wifi.h"
#include "datasource_rtl433.h"
#include "datasource_rtladsb.h"
#include "datasource_rtlais.h"
#include "datasource_rtlaisadsb.h"
#include "datasource_freaklabs_zigbee.h"
#include "datasource_zigbee900.h"
#include "datasource_nrf_mousejack.h"
#include "datasource_ti_cc_2540.h"
#include "datasource_nrf_51822.h"
#include "datasource_nrf_52840.h"
#include "datasource_ubertooth_one.h"
#include "datasource_nxp_kw41z.h"
#include "datasource_ti_cc_2531.h"
#include "datasource_rz_killerbee.h"
#include "datasource_bladerf_wiphy.h"
#include "datasource_hak5_wifi_coconut.h"
#include "datasource_usbwifi.h"
#include "datasource_mm8108.h"
#include "datasource_mqtt.h"
#include "datasource_radview.h"
#include "datasource_radiacode.h"
#include "datasource_antsdr_droneid.h"
#include "datasource_catsniffer_zigbee.h"
#include "datasource_sniffle_ble.h"
#include "datasource_wired.h"
#include "datasource_wch_ble_analyzer_pro.h"
#include "datasource_cell_at.h"
#include "datasource_cell_diag.h"
#include "datasource_cell_qmi.h"
#include "datasource_lorapipe.h"

std::vector<shared_datasource_builder> builtin_datasource_builders() {
    return {
        std::make_shared<datasource_pcapfile_builder>(),
        std::make_shared<datasource_kismetdb_builder>(),
        std::make_shared<datasource_linux_wifi_builder>(),
        std::make_shared<datasource_linux_bluetooth_builder>(),
        std::make_shared<datasource_openbsd_wifi_builder>(),
        std::make_shared<datasource_osx_corewlan_wifi_builder>(),
        std::make_shared<datasource_rtl433_builder>(),
        std::make_shared<datasource_rtladsb_builder>(),
        std::make_shared<datasource_rtlais_builder>(),
        std::make_shared<datasource_rtlaisadsb_builder>(),
        std::make_shared<datasource_freaklabs_zigbee_builder>(),
        std::make_shared<datasource_zigbee900_builder>(),
        std::make_shared<datasource_nrf_mousejack_builder>(),
        std::make_shared<datasource_ticc2540_builder>(),
        std::make_shared<datasource_nrf51822_builder>(),
        std::make_shared<datasource_ubertooth_one_builder>(),
        std::make_shared<datasource_nxpkw41z_builder>(),
        std::make_shared<datasource_nrf52840_builder>(),
        std::make_shared<datasource_rzkillerbee_builder>(),
        std::make_shared<datasource_ticc2531_builder>(),
        std::make_shared<datasource_bladerf_wiphy_builder>(),
        std::make_shared<datasource_hak5_wifi_coconut_builder>(),
        std::make_shared<datasource_usbwifi_builder>(),
        std::make_shared<datasource_mm8108_builder>(),
        std::make_shared<datasource_mqtt_builder>(),
        std::make_shared<datasource_radview_builder>(),
        std::make_shared<datasource_radiacode_usb_builder>(),
        std::make_shared<datasource_antsdr_droneid_builder>(),
        std::make_shared<datasource_catsniffer_zigbee_builder>(),
        std::make_shared<datasource_sniffle_ble_builder>(),
        std::make_shared<datasource_wch_ble_pro_builder>(),
        std::make_shared<datasource_cell_at_builder>(),
        std::make_shared<datasource_cell_diag_builder>(),
        std::make_shared<datasource_cell_qmi_builder>(),
        std::make_shared<datasource_lorapipe_builder>(),
        std::make_shared<datasource_wired_builder>(),
    };
}

std::vector<datasource_catalog_observed> observe_datasource_builders(
        const std::vector<shared_datasource_builder>& builders) {
    std::vector<datasource_catalog_observed> r;
    r.reserve(builders.size());

    for (const auto& b : builders) {
        if (b == nullptr)
            continue;

        datasource_catalog_observed o;
        o.type = b->get_source_type();
        o.description = b->get_source_description();
        o.list_capable = b->get_list_capable();
        o.hw_share_group = b->get_hw_share_group();

        // A builder that builds nothing reports no helper, which the comparison flags
        auto ds = b->build_datasource(b);
        if (ds != nullptr)
            o.binary = ds->get_source_ipc_binary();

        r.push_back(std::move(o));
    }

    return r;
}
