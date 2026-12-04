/* The server's /datasource/list_interfaces JSON for golden_inputs.h, as test/list_sources/
 * golden_test serializes it.  Regenerate from golden_test's output if the server's records change.
 */

#ifndef __TEST_LIST_SOURCES_GOLDEN_JSON_H__
#define __TEST_LIST_SOURCES_GOLDEN_JSON_H__

namespace golden {
    constexpr const char *json = R"golden([
    {
        "kismet.datasource.probed.capture_interface": "",
        "kismet.datasource.probed.datasource_version": "fake-1.0 \"q\" <x> & \\u001b",
        "kismet.datasource.probed.hardware": "",
        "kismet.datasource.probed.hw_key": "",
        "kismet.datasource.probed.in_use_uuid": "00000000-0000-0000-0000-000000000000",
        "kismet.datasource.probed.interface": "wlan9",
        "kismet.datasource.probed.options_vec": [],
        "kismet.datasource.type_driver": {
            "kismet.datasource.driver.description": "Capture from Linux Wi-Fi devices using (old) wireless extensions or (new) mac80211 controls",
            "kismet.datasource.driver.hw_share_group": "wifi",
            "kismet.datasource.driver.list_capable": 1,
            "kismet.datasource.driver.list_ipc": 0,
            "kismet.datasource.driver.local_capable": 0,
            "kismet.datasource.driver.local_ipc": 0,
            "kismet.datasource.driver.max_hop_rate": 0,
            "kismet.datasource.driver.passive_capable": 0,
            "kismet.datasource.driver.probe_capable": 0,
            "kismet.datasource.driver.probe_ipc": 0,
            "kismet.datasource.driver.remote_capable": 0,
            "kismet.datasource.driver.tuning_capable": 0,
            "kismet.datasource.driver.type": "linuxwifi",
            "kismet.datasource_driver.hop_capable": 0
        }
    },
    {
        "kismet.datasource.probed.capture_interface": "fake0mon",
        "kismet.datasource.probed.datasource_version": "fake-1.0 \"q\" <x> & \\u001b",
        "kismet.datasource.probed.hardware": "Hw <&> \"q\" é",
        "kismet.datasource.probed.hw_key": "",
        "kismet.datasource.probed.in_use_uuid": "00000000-0000-0000-0000-000000000000",
        "kismet.datasource.probed.interface": "fake0",
        "kismet.datasource.probed.options_vec": [
            "a",
            "b"
        ],
        "kismet.datasource.type_driver": {
            "kismet.datasource.driver.description": "Capture from Linux Wi-Fi devices using (old) wireless extensions or (new) mac80211 controls",
            "kismet.datasource.driver.hw_share_group": "wifi",
            "kismet.datasource.driver.list_capable": 1,
            "kismet.datasource.driver.list_ipc": 0,
            "kismet.datasource.driver.local_capable": 0,
            "kismet.datasource.driver.local_ipc": 0,
            "kismet.datasource.driver.max_hop_rate": 0,
            "kismet.datasource.driver.passive_capable": 0,
            "kismet.datasource.driver.probe_capable": 0,
            "kismet.datasource.driver.probe_ipc": 0,
            "kismet.datasource.driver.remote_capable": 0,
            "kismet.datasource.driver.tuning_capable": 0,
            "kismet.datasource.driver.type": "linuxwifi",
            "kismet.datasource_driver.hop_capable": 0
        }
    },
    {
        "kismet.datasource.probed.capture_interface": "",
        "kismet.datasource.probed.datasource_version": "",
        "kismet.datasource.probed.hardware": "Generic",
        "kismet.datasource.probed.hw_key": "",
        "kismet.datasource.probed.in_use_uuid": "00000000-0000-0000-0000-000000000000",
        "kismet.datasource.probed.interface": "rtl433-0",
        "kismet.datasource.probed.options_vec": [],
        "kismet.datasource.type_driver": {
            "kismet.datasource.driver.description": "rtl_433 USB SDR",
            "kismet.datasource.driver.hw_share_group": "rtlsdr",
            "kismet.datasource.driver.list_capable": 1,
            "kismet.datasource.driver.list_ipc": 0,
            "kismet.datasource.driver.local_capable": 0,
            "kismet.datasource.driver.local_ipc": 0,
            "kismet.datasource.driver.max_hop_rate": 0,
            "kismet.datasource.driver.passive_capable": 0,
            "kismet.datasource.driver.probe_capable": 0,
            "kismet.datasource.driver.probe_ipc": 0,
            "kismet.datasource.driver.remote_capable": 0,
            "kismet.datasource.driver.tuning_capable": 0,
            "kismet.datasource.driver.type": "rtl433",
            "kismet.datasource_driver.hop_capable": 0
        }
    }
])golden";
}

#endif
