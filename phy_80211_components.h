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

#ifndef __PHY_80211_COMPONENTS_H__
#define __PHY_80211_COMPONENTS_H__

#include "config.h"

#include <time.h>

#include <algorithm>
#include <array>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#ifdef HAVE_LIBPCRE1
#include <pcre.h>
#endif

#ifdef HAVE_LIBPCRE2
#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>
#endif

#include "devicetracker_component.h"
#include "dot11_rate_history.h"
#include "phy_80211_adhoc_conflict.h"
#include "phy_80211_associds.h"
#include "phy_80211_karma.h"
#include "phy_80211_channel.h"
#include "entrytracker.h"
#include "globalregistry.h"
#include "trackedcomponent.h"

#include "dot11_parsers/dot11_ie.h"
#include "dot11_parsers/dot11_ie_221_vendor.h"
#include "dot11_parsers/dot11_ie_255_ext_tag.h"

class dot11_tracked_eapol : public tracker_component {
public:
    dot11_tracked_eapol() :
        tracker_component() {
        register_fields();
        reserve_fields(NULL);
    }

    dot11_tracked_eapol(int in_id) :
        tracker_component(in_id) {
            register_fields();
            reserve_fields(NULL);
        }

    dot11_tracked_eapol(int in_id, std::shared_ptr<tracker_element_map> e) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(e);
    }

    dot11_tracked_eapol(const dot11_tracked_eapol *p) :
        tracker_component{p} {

            __ImportField(eapol_time, p);
            __ImportField(eapol_dir, p);
            __ImportField(eapol_replay_counter, p);
            __ImportField(eapol_msg_num, p);
            __ImportField(eapol_install, p);
            __ImportField(eapol_nonce, p);
            __ImportField(eapol_rsn_pmkid, p);

            __ImportField(eapol_packet, p);
            __ImportId(eapol_packet_id, p);

            reserve_fields(nullptr);
        }

    virtual uint32_t get_signature() const override {
        return adler32_checksum("dot11_tracked_eapol");
    }

    virtual std::shared_ptr<tracker_element> clone_type() noexcept override {
        using this_t = typename std::remove_pointer<decltype(this)>::type;
        auto r = std::make_shared<this_t>(this);
        r->set_id(this->get_id());
        return r;
    }

    __Proxy(eapol_time, double, double, double, eapol_time);
    __Proxy(eapol_dir, uint8_t, uint8_t, uint8_t, eapol_dir);
    __Proxy(eapol_replay_counter, uint64_t, uint64_t, uint64_t, eapol_replay_counter);
    __Proxy(eapol_msg_num, uint8_t, uint8_t, uint8_t, eapol_msg_num);
    __Proxy(eapol_install, uint8_t, bool, bool, eapol_install);

    __ProxyTrackable(eapol_nonce, tracker_element_byte_array, eapol_nonce);
    void set_eapol_nonce_bytes(const std::string& in_n) { eapol_nonce->set(in_n); }
    std::string get_eapol_nonce_bytes() { return eapol_nonce->get(); }

    __ProxyTrackable(eapol_rsn_pmkid, tracker_element_byte_array, eapol_rsn_pmkid);
    void set_rsnpmkid_bytes(const std::string& in_n) { eapol_rsn_pmkid->set(in_n); }
    std::string get_rsnpmkid_bytes() { return eapol_rsn_pmkid->get(); }

    __ProxyTrackable(eapol_packet, kis_tracked_packet, eapol_packet);

protected:
    virtual void register_fields() override;

    std::shared_ptr<tracker_element_double> eapol_time;
    std::shared_ptr<tracker_element_uint8> eapol_dir;
    std::shared_ptr<tracker_element_uint64> eapol_replay_counter;
    std::shared_ptr<tracker_element_uint8> eapol_msg_num;
    std::shared_ptr<tracker_element_uint8> eapol_install;
    std::shared_ptr<tracker_element_byte_array> eapol_nonce;
    std::shared_ptr<tracker_element_byte_array> eapol_rsn_pmkid;

    std::shared_ptr<kis_tracked_packet> eapol_packet;
    uint16_t eapol_packet_id;
};

class dot11_tracked_nonce : public tracker_component {
public:
    dot11_tracked_nonce() :
        tracker_component() {
        register_fields();
        reserve_fields(NULL);
    }

    dot11_tracked_nonce(int in_id) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(NULL);
    }

    dot11_tracked_nonce(int in_id, std::shared_ptr<tracker_element_map> e) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(e);
    }

    dot11_tracked_nonce(const dot11_tracked_nonce *p) :
        tracker_component{p} {
            __ImportField(eapol_time, p);
            __ImportField(eapol_msg_num, p);
            __ImportField(eapol_install, p);
            __ImportField(eapol_nonce, p);
            __ImportField(eapol_replay_counter, p);
            reserve_fields(nullptr);
        }

    virtual uint32_t get_signature() const override {
        return adler32_checksum("dot11_tracked_nonce");
    }

    virtual std::shared_ptr<tracker_element> clone_type() noexcept override {
        using this_t = typename std::remove_pointer<decltype(this)>::type;
        auto r = std::make_shared<this_t>(this);
        r->set_id(this->get_id());
        return r;
    }

    __Proxy(eapol_time, double, double, double, eapol_time);
    __Proxy(eapol_msg_num, uint8_t, uint8_t, uint8_t, eapol_msg_num);
    __Proxy(eapol_install, uint8_t, bool, bool, eapol_install);
    __Proxy(eapol_replay_counter, uint64_t, uint64_t, uint64_t, eapol_replay_counter);

    void set_eapol_nonce_bytes(std::string in_n) {
        eapol_nonce->set(in_n);
    }

    std::string get_eapol_nonce_bytes() {
        return eapol_nonce->get();
    }

    void set_from_eapol(shared_tracker_element in_tracked_eapol);

protected:
    virtual void register_fields() override;

    std::shared_ptr<tracker_element_double> eapol_time;
    std::shared_ptr<tracker_element_uint8> eapol_msg_num;
    std::shared_ptr<tracker_element_uint8> eapol_install;
    std::shared_ptr<tracker_element_byte_array> eapol_nonce;
    std::shared_ptr<tracker_element_uint64> eapol_replay_counter;
};

class dot11_tracked_ssid_alert : public tracker_component {
public:
    dot11_tracked_ssid_alert() :
        tracker_component() {
#if defined(HAVE_LIBPCRE1)
        ssid_re = NULL;
        ssid_study = NULL;
#elif defined(HAVE_LIBPCRE2)
        ssid_re = NULL;
        ssid_match_data = NULL;
#endif

        register_fields();
        reserve_fields(NULL);
    };

    dot11_tracked_ssid_alert(int in_id) :
        tracker_component(in_id) {

#if defined(HAVE_LIBPCRE1)
            ssid_re = NULL;
            ssid_study = NULL;
#elif defined(HAVE_LIBPCRE2)
            ssid_re = NULL;
            ssid_match_data = NULL;
#endif

            register_fields();
            reserve_fields(NULL);
        }

    dot11_tracked_ssid_alert(int in_id, std::shared_ptr<tracker_element_map> e) :
        tracker_component(in_id) {
#if defined(HAVE_LIBPCRE1)
        ssid_re = NULL;
        ssid_study = NULL;
#elif defined(HAVE_LIBPCRE2)
        ssid_re = NULL;
        ssid_match_data = NULL;
#endif

        register_fields();
        reserve_fields(e);
    }

    virtual ~dot11_tracked_ssid_alert() {
#if defined(HAVE_LIBPCRE1)
        if (ssid_re != NULL)
            pcre_free(ssid_re);
        if (ssid_study != NULL)
            pcre_free_study(ssid_study);
#elif defined(HAVE_LIBPCRE2)
        if (ssid_match_data != NULL)
            pcre2_match_data_free(ssid_match_data);
        if (ssid_re != NULL)
            pcre2_code_free(ssid_re);
#endif
    }

    dot11_tracked_ssid_alert(const dot11_tracked_ssid_alert *p) :
        tracker_component{p} {
#if defined(HAVE_LIBPCRE1)
            ssid_re = NULL;
            ssid_study = NULL;
#elif defined(HAVE_LIBPCRE2)
            ssid_re = NULL;
            ssid_match_data = NULL;
#endif
            __ImportField(ssid_group_name, p);
            __ImportField(ssid_regex, p);
            __ImportField(allowed_macs_vec, p);
            __ImportId(allowed_mac_id, p);

            reserve_fields(nullptr);
        }

    virtual uint32_t get_signature() const override {
        return adler32_checksum("dot11_tracked_ssid_alert");
    }

    virtual std::shared_ptr<tracker_element> clone_type() noexcept override {
        using this_t = typename std::remove_pointer<decltype(this)>::type;
        auto r = std::make_shared<this_t>(this);
        r->set_id(this->get_id());
        return r;
    }

    __Proxy(group_name, std::string, std::string, std::string, ssid_group_name);

    // Control the regex.  MAY THROW std::runtime_error if the regex is invalid
    __ProxyGet(regex, std::string, std::string, ssid_regex);
    void set_regex(std::string s);

    __ProxyTrackable(allowed_macs_vec, tracker_element_vector, allowed_macs_vec);

    void set_allowed_macs(std::vector<mac_addr> mvec);

    bool compare_ssid(const std::string& ssid, mac_addr mac);

protected:
    kis_mutex ssid_mutex;

    virtual void register_fields() override;

    std::shared_ptr<tracker_element_string> ssid_group_name;
    std::shared_ptr<tracker_element_string> ssid_regex;
    std::shared_ptr<tracker_element_vector> allowed_macs_vec;
    uint16_t allowed_mac_id;

#if defined(HAVE_LIBPCRE1)
    pcre *ssid_re;
    pcre_extra *ssid_study;
#elif defined(HAVE_LIBPCRE2)
    pcre2_code *ssid_re;
    pcre2_match_data *ssid_match_data;
#endif
};

class dot11_11d_tracked_range_info : public tracker_component {
public:
    dot11_11d_tracked_range_info() :
        tracker_component() {
        register_fields();
        reserve_fields(NULL);
    }

    dot11_11d_tracked_range_info(int in_id) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(NULL);
        }

    dot11_11d_tracked_range_info(int in_id, std::shared_ptr<tracker_element_map> e) :
        tracker_component(in_id) {
            register_fields();
            reserve_fields(e);
        }

    dot11_11d_tracked_range_info(const dot11_11d_tracked_range_info *p) :
        tracker_component{p} {

            __ImportField(startchan, p);
            __ImportField(numchan, p);
            __ImportField(txpower, p);

            reserve_fields(nullptr);
        }

    virtual uint32_t get_signature() const override {
        return adler32_checksum("dot11_11d_tracked_range_info");
    }

    virtual std::shared_ptr<tracker_element> clone_type() noexcept override {
        using this_t = typename std::remove_pointer<decltype(this)>::type;
        auto r = std::make_shared<this_t>(this);
        r->set_id(this->get_id());
        return r;
    }

    __Proxy(startchan, uint32_t, uint32_t, uint32_t, startchan);
    __Proxy(numchan, uint32_t, unsigned int, unsigned int, numchan);
    __Proxy(txpower, int32_t, int, int, txpower);

protected:
    virtual void register_fields() override {
        register_field("dot11.11d.start_channel", "Starting channel of 11d range", &startchan);
        register_field("dot11.11d.num_channels", "Number of channels covered by range", &numchan);
        register_field("dot11.11d.tx_power", "Maximum allowed transmit power", &txpower);
    }

    std::shared_ptr<tracker_element_uint32> startchan;
    std::shared_ptr<tracker_element_uint32> numchan;
    std::shared_ptr<tracker_element_int32> txpower;
};

class dot11_tracked_ietag : public tracker_component {
public:
    dot11_tracked_ietag() :
        tracker_component() {
        register_fields();
        reserve_fields(NULL);
    }

    dot11_tracked_ietag(int in_id) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(NULL);
    }

    dot11_tracked_ietag(int in_id, std::shared_ptr<tracker_element_map> e) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(e);
    }

    dot11_tracked_ietag(const dot11_tracked_ietag *p) :
        tracker_component{p} {
        map.reserve(p->size());
        __ImportField(unique_tag_id, p);
        __ImportField(tag_number, p);
        __ImportField(tag_oui, p);
        __ImportField(tag_oui_manuf, p);
        __ImportField(tag_vendor_or_sub, p);
        __ImportField(complete_tag_data, p);

        reserve_fields(nullptr);
    }

    virtual uint32_t get_signature() const override {
        return adler32_checksum("dot11_tracked_ietag");
    }

    virtual std::shared_ptr<tracker_element> clone_type() noexcept override {
        using this_t = typename std::remove_pointer<decltype(this)>::type;
        auto r = std::make_shared<this_t>(this);
        r->set_id(this->get_id());
        return r;
    }

    __Proxy(unique_tag_id, uint32_t, uint32_t, uint32_t, unique_tag_id);
    __Proxy(tag_number, uint8_t, uint8_t, uint8_t, tag_number);
    __Proxy(tag_oui, uint32_t, uint32_t, uint32_t, tag_oui);
    __Proxy(tag_oui_manuf, std::string, std::string, std::string, tag_oui_manuf);
    __Proxy(tag_vendor_or_sub, int16_t, int16_t, int16_t, tag_vendor_or_sub);
    __Proxy(complete_tag_data, std::string, std::string, std::string, complete_tag_data);

    void set_from_tag(const dot11_ie::dot11_ie_tag& ie);

protected:
    virtual void register_fields() override;

    std::shared_ptr<tracker_element_uint32> unique_tag_id;
    std::shared_ptr<tracker_element_uint8> tag_number;
    std::shared_ptr<tracker_element_uint32> tag_oui;
    std::shared_ptr<tracker_element_string> tag_oui_manuf;
    std::shared_ptr<tracker_element_int16> tag_vendor_or_sub;
    std::shared_ptr<tracker_element_byte_array> complete_tag_data;
};

class dot11_probed_ssid : public tracker_component {
public:
    dot11_probed_ssid() :
        tracker_component() {
        register_fields();
        reserve_fields(NULL);
    }

    dot11_probed_ssid(int in_id) :
        tracker_component(in_id) {
            register_fields();
            reserve_fields(NULL);
        }

    dot11_probed_ssid(int in_id, std::shared_ptr<tracker_element_map> e) :
        tracker_component(in_id) {
            register_fields();
            reserve_fields(e);
        }

    dot11_probed_ssid(const dot11_probed_ssid *p) :
        tracker_component{p} {
            map.reserve(p->size());
            __ImportField(ssid, p);
            __ImportField(ssid_len, p);
            __ImportField(bssid, p);
            __ImportField(first_time, p);
            __ImportField(last_time, p);

            __ImportId(dot11r_mobility_id, p);
            __ImportId(dot11r_mobility_domain_id_id, p);

            __ImportId(location_id, p);

            __ImportField(crypt_set, p);
            __ImportField(crypt_set_old, p);
            __ImportField(crypt_string, p);
            __ImportField(wpa_mfp_required, p);
            __ImportField(wpa_mfp_supported, p);

            __ImportId(ie_tag_list_id, p);

            __ImportId(wps_version_id, p);
            __ImportId(wps_state_id, p);
            __ImportId(wps_config_methods_id, p);
            __ImportId(wps_manuf_id, p);
            __ImportId(wps_device_name_id, p);
            __ImportId(wps_model_name_id, p);
            __ImportId(wps_model_number_id, p);
            __ImportId(wps_serial_number_id, p);
            __ImportId(wps_uuid_e_id, p);

            __ImportId(airmax_variant_id, p);
            __ImportId(airmax_version_id, p);
            __ImportId(airmax_radioname_id, p);
            __ImportId(airmax_ssid_id, p);
            __ImportId(airmax_fwname_id, p);
            __ImportId(airmax_txpower_id, p);
            __ImportId(airmax_tx_chainmask_id, p);
            __ImportId(airmax_rx_chainmask_id, p);
            __ImportId(airmax_cap_flags_id, p);
            __ImportId(mikrotik_device_name_id, p);

            reserve_fields(nullptr);
        }

    virtual uint32_t get_signature() const override {
        return adler32_checksum("dot11_probed_ssid");
    }

    virtual std::shared_ptr<tracker_element> clone_type() noexcept override {
        using this_t = typename std::remove_pointer<decltype(this)>::type;
        auto r = std::make_shared<this_t>(this);
        r->set_id(this->get_id());
        return r;
    }

    const std::string get_ssid() const {
        if (ssid->get() == nullptr)
            return "";

        return std::string(*(ssid->get()));
    }

    void set_ssid(const std::string& string) {
        ssid->set(Globalreg::cache_string(string));
    }

    void set_ssid(const char *string) {
        ssid->set(Globalreg::cache_string(string));
    }

    __Proxy(ssid_len, uint32_t, unsigned int, unsigned int, ssid_len);
    __Proxy(bssid, mac_addr, mac_addr, mac_addr, bssid);
    __Proxy(first_time, uint64_t, time_t, time_t, first_time);
    __ProxySetIfEarlier(first_time, uint64_t, uint64_t, first_time);
    __Proxy(last_time, uint64_t, time_t, time_t, last_time);
    __ProxySetIfLess(last_time, uint64_t, uint64_t, last_time);

    __ProxyFullyDynamicTrackable(location, kis_tracked_location, location_id);

    __ProxyFullyDynamic(dot11r_mobility, uint8_t, bool, bool, tracker_element_uint8, dot11r_mobility_id);
    __ProxyFullyDynamic(dot11r_mobility_domain_id, uint16_t, uint16_t, uint16_t, tracker_element_uint16,
                        dot11r_mobility_domain_id_id);

    __Proxy(crypt_set, uint64_t, uint64_t, uint64_t, crypt_set);
    __Proxy(crypt_set_old, uint64_t, uint64_t, uint64_t, crypt_set_old);

    const std::string get_crypt_string() const {
        if (crypt_string->get() == nullptr)
            return "";

        return std::string(*(crypt_string->get()));
    }

    void set_crypt_string(const std::string& string) {
        crypt_string->set(Globalreg::cache_string(string));
    }

    void set_crypt_string(const char *string) {
        crypt_string->set(Globalreg::cache_string(string));
    }

    __Proxy(wpa_mfp_required, uint8_t, bool, bool, wpa_mfp_required);
    __Proxy(wpa_mfp_supported, uint8_t, bool, bool, wpa_mfp_supported);

    __ProxyFullyDynamicTrackable(ie_tag_list, tracker_element_vector_double, ie_tag_list_id);

    __ProxyFullyDynamic(wps_version, uint8_t, uint8_t, uint8_t, tracker_element_uint8, wps_version_id);
    __ProxyFullyDynamic(wps_state, uint32_t, uint32_t, uint32_t, tracker_element_uint32, wps_state_id);
    __ProxyFullyDynamic(wps_config_methods, uint16_t, uint16_t, uint16_t, tracker_element_uint16, wps_config_methods_id);
    __ProxyFullyDynamic(wps_manuf, std::string, std::string, std::string, tracker_element_string, wps_manuf_id);
    __ProxyFullyDynamic(wps_device_name, std::string, std::string, std::string, tracker_element_string, wps_device_name_id);
    __ProxyFullyDynamic(wps_model_name, std::string, std::string, std::string, tracker_element_string, wps_model_name_id);
    __ProxyFullyDynamic(wps_model_number, std::string, std::string, std::string, tracker_element_string, wps_model_number_id);
    __ProxyFullyDynamic(wps_serial_number, std::string, std::string, std::string, tracker_element_string, wps_serial_number_id);
    __ProxyFullyDynamic(wps_uuid_e, std::string, std::string, std::string, tracker_element_byte_array, wps_uuid_e_id);

    __ProxyFullyDynamic(airmax_variant, std::string, std::string, std::string, tracker_element_string,
            airmax_variant_id);
    __ProxyFullyDynamic(airmax_version, uint16_t, uint16_t, uint16_t, tracker_element_uint16, airmax_version_id);
    __ProxyFullyDynamic(airmax_radioname, std::string, std::string, std::string, tracker_element_string,
            airmax_radioname_id);
    __ProxyFullyDynamic(airmax_ssid, std::string, std::string, std::string, tracker_element_string, airmax_ssid_id);
    __ProxyFullyDynamic(airmax_fwname, std::string, std::string, std::string, tracker_element_string,
            airmax_fwname_id);
    __ProxyFullyDynamic(airmax_txpower, uint8_t, uint8_t, uint8_t, tracker_element_uint8, airmax_txpower_id);
    __ProxyFullyDynamic(airmax_tx_chainmask, uint8_t, uint8_t, uint8_t, tracker_element_uint8,
            airmax_tx_chainmask_id);
    __ProxyFullyDynamic(airmax_rx_chainmask, uint8_t, uint8_t, uint8_t, tracker_element_uint8,
            airmax_rx_chainmask_id);
    __ProxyFullyDynamic(airmax_cap_flags, uint32_t, uint32_t, uint32_t, tracker_element_uint32,
            airmax_cap_flags_id);
    __ProxyFullyDynamic(mikrotik_device_name, std::string, std::string, std::string, tracker_element_string,
            mikrotik_device_name_id);

protected:
    virtual void register_fields() override;

    std::shared_ptr<tracker_element_string_ptr> ssid;

    std::shared_ptr<tracker_element_uint32> ssid_len;
    std::shared_ptr<tracker_element_mac_addr> bssid;
    std::shared_ptr<tracker_element_uint64> first_time;
    std::shared_ptr<tracker_element_uint64> last_time;

    uint16_t dot11r_mobility_id;
    uint16_t dot11r_mobility_domain_id_id;

    uint16_t location_id;

    std::shared_ptr<tracker_element_uint64> crypt_set_old;
    std::shared_ptr<tracker_element_uint64> crypt_set;

    std::shared_ptr<tracker_element_string_ptr> crypt_string;

    std::shared_ptr<tracker_element_uint8> wpa_mfp_required;
    std::shared_ptr<tracker_element_uint8> wpa_mfp_supported;

    uint16_t ie_tag_list_id;

    // WPS components
    uint16_t wps_version_id;
    uint16_t wps_state_id;
    uint16_t wps_config_methods_id;
    uint16_t wps_manuf_id;
    uint16_t wps_device_name_id;
    uint16_t wps_model_name_id;
    uint16_t wps_model_number_id;
    uint16_t wps_serial_number_id;
    uint16_t wps_uuid_e_id;

    // Ubiquiti AirMAX and MikroTik vendor IEs
    uint16_t airmax_variant_id;
    uint16_t airmax_version_id;
    uint16_t airmax_radioname_id;
    uint16_t airmax_ssid_id;
    uint16_t airmax_fwname_id;
    uint16_t airmax_txpower_id;
    uint16_t airmax_tx_chainmask_id;
    uint16_t airmax_rx_chainmask_id;
    uint16_t airmax_cap_flags_id;
    uint16_t mikrotik_device_name_id;
};

/* Advertised SSID
 *
 * SSID advertised by a device via beacon or probe response
 */
class dot11_packinfo_dot11d_entry;

class dot11_advertised_ssid : public tracker_component {
public:
    dot11_advertised_ssid() :
        tracker_component() {
        register_fields();
        reserve_fields(NULL);
    }

    dot11_advertised_ssid(int in_id) :
        tracker_component(in_id) {
            register_fields();
            reserve_fields(NULL);
        }

    dot11_advertised_ssid(int in_id, std::shared_ptr<tracker_element_map> e) :
        tracker_component(in_id) {
            register_fields();
            reserve_fields(e);
        }

    dot11_advertised_ssid(const dot11_advertised_ssid *p) :
        tracker_component{p} {
            map.reserve(p->size());
            __ImportField(ssid, p);
            __ImportField(ssid_len, p);

            __ImportField(ssid_hash, p);

            __ImportId(owe_ssid_id, p);
            __ImportId(owe_ssid_len_id, p);
            __ImportId(owe_bssid_id, p);

            __ImportField(ssid_beacon, p);
            __ImportField(ssid_probe_response, p);

            __ImportField(channel, p);
            __ImportField(ht_mode, p);
            __ImportField(ht_center_1, p);
            __ImportField(ht_center_2, p);
            __ImportField(channel_width, p);

            __ImportField(first_time, p);
            __ImportField(last_time, p);

            __ImportId(beacon_info_id, p);

            __ImportField(ssid_cloaked, p);
            __ImportField(crypt_set, p);
            __ImportField(crypt_set_old, p);
            __ImportField(crypt_string, p);
            __ImportField(maxrate, p);
            __ImportField(beaconrate, p);
            __ImportField(beacons_sec, p);
            __ImportField(ietag_checksum, p);
            __ImportField(wpa_mfp_required, p);
            __ImportField(wpa_mfp_supported, p);

            __ImportId(dot11d_country_id, p);
            __ImportId(dot11d_vec_id, p);
            __ImportId(dot11d_country_entry_id, p);

            __ImportId(wps_version_id, p);
            __ImportId(wps_state_id, p);
            __ImportId(wps_config_methods_id, p);
            __ImportId(wps_manuf_id, p);
            __ImportId(wps_device_name_id, p);
            __ImportId(wps_model_name_id, p);
            __ImportId(wps_model_number_id, p);
            __ImportId(wps_serial_number_id, p);
            __ImportId(wps_uuid_e_id, p);
            __ImportId(wps_broadcom_id, p);

            __ImportId(location_id, p);

            __ImportField(dot11r_mobility, p);
            __ImportField(dot11r_mobility_domain_id, p);

            __ImportField(dot11e_qbss, p);
            __ImportField(dot11e_qbss_stations, p);
            __ImportField(dot11e_qbss_channel_load, p);

            __ImportField(ccx_txpower, p);
            __ImportField(cisco_client_mfp, p);

            // This prototype is private. Inserting it under ie_tag_content_id
            // would hide the map of captured tags.
            ie_tag_builder = tracker_element_clone_adaptor(p->ie_tag_builder);
            __ImportId(ie_tag_list_id, p);
            __ImportId(ie_tag_content_id, p);
            __ImportId(ie_tag_content_element_id, p);


            __ImportId(meshid_id, p);
            __ImportId(mesh_gateway_id, p);
            __ImportId(mesh_peerings_id, p);
            __ImportId(mesh_forwarding_id, p);

            __ImportField(adv_tx_power, p);

            __ImportId(airmax_variant_id, p);
            __ImportId(airmax_version_id, p);
            __ImportId(airmax_radioname_id, p);
            __ImportId(airmax_ssid_id, p);
            __ImportId(airmax_radio_mac_id, p);
            __ImportId(airmax_cap_flags_id, p);
            __ImportId(airmax_mixed_mode_id, p);
            __ImportId(mikrotik_device_name_id, p);

            reserve_fields(nullptr);
        }


    virtual uint32_t get_signature() const override {
        return adler32_checksum("dot11_advertised_ssid");
    }

    virtual std::shared_ptr<tracker_element> clone_type() noexcept override {
        using this_t = typename std::remove_pointer<decltype(this)>::type;
        auto r = std::make_shared<this_t>(this);
        r->set_id(this->get_id());
        return r;
    }


    const std::string get_ssid() const {
        if (ssid->get() == nullptr)
            return "";

        return std::string(*(ssid->get()));
    }

    // The SSID without a copy, from the string cache, while the caller holds the device lock
    std::string_view get_ssid_view() const {
        if (ssid->get() == nullptr)
            return {};

        return *(ssid->get());
    }

    void set_ssid(const std::string& string) {
        ssid->set(Globalreg::cache_string(string));
    }

    void set_ssid(const char *string) {
        ssid->set(Globalreg::cache_string(string));
    }

    __Proxy(ssid_len, uint32_t, unsigned int, unsigned int, ssid_len);

    __Proxy(ssid_hash, uint64_t, uint64_t, uint64_t, ssid_hash);

    // Only set for S1G SSIDs, for matching short SSIDs (not implemented yet); don't turn
    // into a full field because we probably don't need it to be one
    const uint32_t get_ssid_crc32_hash() const {
        return ssid_crc32_hash;
    }

    void set_ssid_crc32_hash(uint32_t hash) {
        ssid_crc32_hash = hash;
    }

    __ProxyFullyDynamic(owe_ssid, std::string, std::string, std::string, tracker_element_string, owe_ssid_id);
    __ProxyFullyDynamic(owe_ssid_len, uint8_t, unsigned int, unsigned int, tracker_element_uint8, owe_ssid_len_id);
    __ProxyFullyDynamic(owe_bssid, mac_addr, mac_addr, mac_addr, tracker_element_mac_addr, owe_bssid_id);

    __Proxy(ssid_beacon, uint8_t, bool, bool, ssid_beacon);
    __Proxy(ssid_probe_response, uint8_t, bool, bool, ssid_probe_response);

    __Proxy(channel, std::string, std::string, std::string, channel);
    __Proxy(ht_mode, std::string, std::string, std::string, ht_mode);
    __Proxy(ht_center_1, uint64_t, uint64_t, uint64_t, ht_center_1);
    __Proxy(ht_center_2, uint64_t, uint64_t, uint64_t, ht_center_2);
    __Proxy(channel_width, uint64_t, uint64_t, uint64_t, channel_width);

    __Proxy(first_time, uint64_t, time_t, time_t, first_time);
    __ProxySetIfEarlier(first_time, uint64_t, uint64_t, first_time);
    __Proxy(last_time, uint64_t, time_t, time_t, last_time);
    __ProxySetIfLess(last_time, uint64_t, uint64_t, last_time);

    __ProxyFullyDynamic(beacon_info, std::string, std::string, std::string, tracker_element_string, beacon_info_id);

    __Proxy(ssid_cloaked, uint8_t, bool, bool, ssid_cloaked);

    __Proxy(crypt_set, uint64_t, uint64_t, uint64_t, crypt_set);
    __Proxy(crypt_set_old, uint64_t, uint64_t, uint64_t, crypt_set_old);

    const std::string get_crypt_string() const {
        if (crypt_string->get() == nullptr)
            return "";

        return std::string(*(crypt_string->get()));
    }

    void set_crypt_string(const std::string& string) {
        crypt_string->set(Globalreg::cache_string(string));
    }

    void set_crypt_string(const char *string) {
        crypt_string->set(Globalreg::cache_string(string));
    }

    // WPA MFP
    __Proxy(wpa_mfp_required, uint8_t, bool, bool, wpa_mfp_required);
    __Proxy(wpa_mfp_supported, uint8_t, bool, bool, wpa_mfp_supported);

    __Proxy(maxrate, double, double, double, maxrate);

    __Proxy(beaconrate, uint32_t, uint32_t, uint32_t, beaconrate);
    __Proxy(beacons_sec, uint32_t, uint32_t, uint32_t, beacons_sec);
    __ProxyIncDec(beacons_sec, uint32_t, uint32_t, beacons_sec);

    __Proxy(ietag_checksum, uint32_t, uint32_t, uint32_t, ietag_checksum);

    __ProxyFullyDynamic(dot11d_country, std::string, std::string, std::string, tracker_element_string,
            dot11d_country_id);

    __ProxyFullyDynamicTrackable(dot11d_vec, tracker_element_vector, dot11d_vec_id);
    void set_dot11d_vec(std::vector<dot11_packinfo_dot11d_entry> vec);

    __ProxyFullyDynamic(wps_version, uint8_t, uint8_t, uint8_t, tracker_element_uint8, wps_version_id);
    __ProxyFullyDynamic(wps_state, uint32_t, uint32_t, uint32_t, tracker_element_uint32, wps_state_id);
    __ProxyFullyDynamic(wps_config_methods, uint16_t, uint16_t, uint16_t, tracker_element_uint16,
            wps_config_methods_id);
    __ProxyFullyDynamic(wps_manuf, std::string, std::string, std::string, tracker_element_string, wps_manuf_id);
    __ProxyFullyDynamic(wps_device_name, std::string, std::string, std::string, tracker_element_string,
            wps_device_name_id);
    __ProxyFullyDynamic(wps_model_name, std::string, std::string, std::string, tracker_element_string,
            wps_model_name_id);
    __ProxyFullyDynamic(wps_model_number, std::string, std::string, std::string, tracker_element_string,
            wps_model_number_id);
    __ProxyFullyDynamic(wps_serial_number, std::string, std::string, std::string, tracker_element_string,
            wps_serial_number_id);
    __ProxyFullyDynamic(wps_uuid_e, std::string, std::string, std::string, tracker_element_string,
            wps_uuid_e_id);
    __ProxyFullyDynamic(wps_broadcom, uint8_t, uint8_t, uint8_t, tracker_element_uint8, wps_broadcom_id);

    // Highest wps_broadcom level BCMWPSMONITOR has been raised for, so a rate limited
    // alert is retried; not serialized
    uint8_t wps_broadcom_alerted = 0;

    // Made from a cut frame, which may have lost the encryption elements: the first complete
    // frame records its encryption without a change alert; not serialized
    bool crypt_unconfirmed = false;

    __ProxyFullyDynamicTrackable(location, kis_tracked_location, location_id);

    __Proxy(dot11r_mobility, uint8_t, bool, bool, dot11r_mobility);
    __Proxy(dot11r_mobility_domain_id, uint16_t, uint16_t, uint16_t,
            dot11r_mobility_domain_id);

    __Proxy(dot11e_qbss, uint8_t, bool, bool, dot11e_qbss);
    __Proxy(dot11e_qbss_stations, uint16_t, uint16_t, uint16_t, dot11e_qbss_stations);
    __Proxy(dot11e_qbss_channel_load, double, double, double, dot11e_qbss_channel_load);

    __Proxy(ccx_txpower, uint8_t, unsigned int, unsigned int, ccx_txpower);
    __Proxy(cisco_client_mfp, uint8_t, bool, bool, cisco_client_mfp);

    __ProxyFullyDynamicTrackable(ie_tag_list, tracker_element_vector_double, ie_tag_list_id);
    __ProxyFullyDynamicTrackable(ie_tag_content, tracker_element_int_map, ie_tag_content_id);

    void set_ietag_content_from_packet(const dot11_ie& tags);

    __ProxyFullyDynamic(meshid, std::string, std::string, std::string, tracker_element_string, meshid_id);
    __ProxyFullyDynamic(mesh_gateway, uint8_t, bool, bool, tracker_element_uint8, mesh_gateway_id);
    __ProxyFullyDynamic(mesh_peerings, uint8_t, uint8_t, uint8_t, tracker_element_uint8, mesh_peerings_id);
    __ProxyFullyDynamic(mesh_forwarding, uint8_t, bool, bool, tracker_element_uint8, mesh_forwarding_id);

    __Proxy(adv_tx_power, uint8_t, uint8_t, uint8_t, adv_tx_power);

    __ProxyFullyDynamic(airmax_variant, std::string, std::string, std::string, tracker_element_string,
            airmax_variant_id);
    __ProxyFullyDynamic(airmax_version, uint16_t, uint16_t, uint16_t, tracker_element_uint16, airmax_version_id);
    __ProxyFullyDynamic(airmax_radioname, std::string, std::string, std::string, tracker_element_string,
            airmax_radioname_id);
    __ProxyFullyDynamic(airmax_ssid, std::string, std::string, std::string, tracker_element_string, airmax_ssid_id);
    __ProxyFullyDynamic(airmax_radio_mac, mac_addr, mac_addr, mac_addr, tracker_element_mac_addr,
            airmax_radio_mac_id);
    __ProxyFullyDynamic(airmax_cap_flags, uint32_t, uint32_t, uint32_t, tracker_element_uint32,
            airmax_cap_flags_id);
    __ProxyFullyDynamic(airmax_mixed_mode, uint32_t, uint32_t, uint32_t, tracker_element_uint32,
            airmax_mixed_mode_id);
    __ProxyFullyDynamic(mikrotik_device_name, std::string, std::string, std::string, tracker_element_string,
            mikrotik_device_name_id);

protected:
    virtual void register_fields() override;

    virtual void reserve_fields(std::shared_ptr<tracker_element_map> e) override {
        tracker_component::reserve_fields(e);

        if (e != NULL) {
            // If we're inheriting, it's our responsibility to kick submaps and vectors with
            // complex types as well; since they're not themselves complex objects
            if (has_dot11d_vec()) {
                auto dv = get_dot11d_vec();
                for (auto d : *dv) {
                    auto din =
                        std::make_shared<dot11_11d_tracked_range_info>(dot11d_country_entry_id,
                                std::static_pointer_cast<tracker_element_map>(d));
                    // And assign it over the same key
                    d = std::static_pointer_cast<tracker_element>(din);
                }

            }
        }
    }

    std::shared_ptr<tracker_element_string_ptr> ssid;

    std::shared_ptr<tracker_element_uint32> ssid_len;

    std::shared_ptr<tracker_element_uint64> ssid_hash;

    uint32_t ssid_crc32_hash = 0;

    uint16_t owe_ssid_id;
    uint16_t owe_ssid_len_id;
    uint16_t owe_bssid_id;

    std::shared_ptr<tracker_element_uint8> ssid_beacon;
    std::shared_ptr<tracker_element_uint8> ssid_probe_response;

    // Channel and optional HT center/second center
    std::shared_ptr<tracker_element_string> channel;
    std::shared_ptr<tracker_element_string> ht_mode;
    std::shared_ptr<tracker_element_uint64> ht_center_1;
    std::shared_ptr<tracker_element_uint64> ht_center_2;
    std::shared_ptr<tracker_element_uint64> channel_width;

    std::shared_ptr<tracker_element_uint64> first_time;
    std::shared_ptr<tracker_element_uint64> last_time;

    uint16_t beacon_info_id;

    std::shared_ptr<tracker_element_uint8> ssid_cloaked;
    std::shared_ptr<tracker_element_uint64> crypt_set_old;
    std::shared_ptr<tracker_element_uint64> crypt_set;

    std::shared_ptr<tracker_element_string_ptr> crypt_string;

    std::shared_ptr<tracker_element_uint8> wpa_mfp_required;
    std::shared_ptr<tracker_element_uint8> wpa_mfp_supported;
    std::shared_ptr<tracker_element_double> maxrate;
    std::shared_ptr<tracker_element_uint32> beaconrate;
    std::shared_ptr<tracker_element_uint32> beacons_sec;
    std::shared_ptr<tracker_element_uint32> ietag_checksum;

    // IE tag dot11d country / power restrictions from 802.11d;
    // deprecated but still in use
    uint16_t dot11d_country_id;
    uint16_t dot11d_vec_id;
    uint16_t dot11d_country_entry_id;

    // WPS components
    uint16_t wps_version_id;
    uint16_t wps_state_id;
    uint16_t wps_config_methods_id;
    uint16_t wps_manuf_id;
    uint16_t wps_device_name_id;
    uint16_t wps_model_name_id;
    uint16_t wps_model_number_id;
    uint16_t wps_serial_number_id;
    uint16_t wps_uuid_e_id;
    uint16_t wps_broadcom_id;

    uint16_t location_id;

    // 802.11r mobility/fast roaming advertisements
    std::shared_ptr<tracker_element_uint8> dot11r_mobility;
    std::shared_ptr<tracker_element_uint16> dot11r_mobility_domain_id;

    // 802.11e QBSS
    std::shared_ptr<tracker_element_uint8> dot11e_qbss;
    std::shared_ptr<tracker_element_uint16> dot11e_qbss_stations;
    std::shared_ptr<tracker_element_double> dot11e_qbss_channel_load;

    // Cisco CCX
    std::shared_ptr<tracker_element_uint8> ccx_txpower;
    // Cisco frame protection
    std::shared_ptr<tracker_element_uint8> cisco_client_mfp;

    // Builder to instantiate tags quickly
    std::shared_ptr<dot11_tracked_ietag> ie_tag_builder;

    // IE tags present, and order
    uint16_t ie_tag_list_id;

    // IE tag contents
    uint16_t ie_tag_content_id;
    uint16_t ie_tag_content_element_id;

    // Mesh ID
    uint16_t meshid_id;
    uint16_t mesh_gateway_id;
    uint16_t mesh_peerings_id;
    uint16_t mesh_forwarding_id;

    std::shared_ptr<tracker_element_uint8> adv_tx_power;

    // Ubiquiti AirMAX and MikroTik vendor IEs
    uint16_t airmax_variant_id;
    uint16_t airmax_version_id;
    uint16_t airmax_radioname_id;
    uint16_t airmax_ssid_id;
    uint16_t airmax_radio_mac_id;
    uint16_t airmax_cap_flags_id;
    uint16_t airmax_mixed_mode_id;
    uint16_t mikrotik_device_name_id;
};

/* dot11 client
 *
 * Observed behavior as a client of a bssid.  Multiple records may exist
 * if this device has behaved as a client for multiple BSSIDs
 *
 */
class dot11_client : public tracker_component {
public:
    dot11_client() :
        tracker_component() {
        register_fields();
        reserve_fields(NULL);
    }

    dot11_client(int in_id) :
        tracker_component(in_id) {
            register_fields();
            reserve_fields(NULL);
        }

    dot11_client(int in_id, std::shared_ptr<tracker_element_map> e) :
        tracker_component(in_id) {
            register_fields();
            reserve_fields(e);
        }

    dot11_client(const dot11_client *p) :
        tracker_component{p} {
            map.reserve(p->size());
            __ImportField(bssid, p);
            __ImportField(bssid_key, p);

            __ImportField(first_time, p);
            __ImportField(last_time, p);

            __ImportField(client_type, p);

            __ImportId(dhcp_host_id, p);
            __ImportId(dhcp_vendor_id, p);

            __ImportId(eap_identity_id, p);

            __ImportId(cdp_device_id, p);
            __ImportId(cdp_port_id, p);

            __ImportField(decrypted, p);

            __ImportId(ipdata_id, p);

            __ImportField(datasize, p);
            __ImportField(datasize_retry, p);
            __ImportField(num_fragments, p);
            __ImportField(num_retries, p);

            __ImportId(location_id, p);

            reserve_fields(nullptr);
        }

    virtual uint32_t get_signature() const override {
        return adler32_checksum("dot11_client");
    }

    virtual std::shared_ptr<tracker_element> clone_type() noexcept override {
        using this_t = typename std::remove_pointer<decltype(this)>::type;
        auto r = std::make_shared<this_t>(this);
        r->set_id(this->get_id());
        return r;
    }

    __Proxy(bssid, mac_addr, mac_addr, mac_addr, bssid);
    __Proxy(bssid_key, device_key, device_key, device_key, bssid_key);
    __Proxy(client_type, uint32_t, uint32_t, uint32_t, client_type);

    __Proxy(first_time, uint64_t, time_t, time_t, first_time);
    __ProxySetIfEarlier(first_time, uint64_t, uint64_t, first_time);
    __Proxy(last_time, uint64_t, time_t, time_t, last_time);
    __ProxySetIfLess(last_time, uint64_t, uint64_t, last_time);

    __ProxyFullyDynamic(dhcp_host, std::string, std::string, std::string, tracker_element_string, dhcp_host_id);
    __ProxyFullyDynamic(dhcp_vendor, std::string, std::string, std::string, tracker_element_string, dhcp_vendor_id);

    __ProxyFullyDynamic(eap_identity, std::string, std::string, std::string, tracker_element_string, eap_identity_id);

    __ProxyFullyDynamic(cdp_device, std::string, std::string, std::string, tracker_element_string, cdp_device_id);
    __ProxyFullyDynamic(cdp_port, std::string, std::string, std::string, tracker_element_string, cdp_port_id);

    __Proxy(decrypted, uint8_t, bool, bool, decrypted);

    __ProxyFullyDynamicTrackable(ipdata, kis_tracked_ip_data, ipdata_id);

    __Proxy(datasize, uint64_t, uint64_t, uint64_t, datasize);
    __ProxyIncDec(datasize, uint64_t, uint64_t, datasize);

    __Proxy(datasize_retry, uint64_t, uint64_t, uint64_t, datasize_retry);
    __ProxyIncDec(datasize_retry, uint64_t, uint64_t, datasize_retry);

    __Proxy(num_fragments, uint64_t, uint64_t, uint64_t, num_fragments);
    __ProxyIncDec(num_fragments, uint64_t, uint64_t, num_fragments);

    __Proxy(num_retries, uint64_t, uint64_t, uint64_t, num_retries);
    __ProxyIncDec(num_retries, uint64_t, uint64_t, num_retries);

    __ProxyFullyDynamicTrackable(location, kis_tracked_location, location_id);

    // SAEOPENLOGIN's authentication and request times, not tracked or exported; caller holds
    // the BSSID and client pair lock
    dot11_ids::sae_login_times& ids_sae_login() { return ids_sae_login_; }

protected:
    virtual void register_fields() override {
        register_field("dot11.client.bssid", "bssid", &bssid);
        register_field("dot11.client.bssid_key", "key of BSSID record", &bssid_key);
        register_field("dot11.client.first_time", "first time seen", &first_time);
        register_field("dot11.client.last_time", "last time seen", &last_time);
        register_field("dot11.client.type", "type of client", &client_type);

        dhcp_host_id =
            register_dynamic_field<tracker_element_string>("dot11.client.dhcp_host", "dhcp host");
        dhcp_vendor_id =
            register_dynamic_field<tracker_element_string>("dot11.client.dhcp_vendor", "dhcp vendor");

        eap_identity_id =
            register_dynamic_field<tracker_element_string>("dot11.client.eap_identity", "EAP identity");

        cdp_device_id =
            register_dynamic_field<tracker_element_string>("dot11.client.cdp_device", "CDP device");
        cdp_port_id =
            register_dynamic_field<tracker_element_string>("dot11.client.cdp_port", "CDP port");

        register_field("dot11.client.decrypted", "client decrypted", &decrypted);

        ipdata_id =
            register_dynamic_field<kis_tracked_ip_data>("dot11.client.ipdata", "IPv4 information");

        register_field("dot11.client.datasize", "data in bytes", &datasize);
        register_field("dot11.client.datasize_retry", "retry data in bytes", &datasize_retry);
        register_field("dot11.client.num_fragments", "number of fragmented packets", &num_fragments);
        register_field("dot11.client.num_retries", "number of retried packets", &num_retries);

        location_id =
            register_dynamic_field<kis_tracked_location>("dot11.client.location", "location");

    }

    std::shared_ptr<tracker_element_mac_addr> bssid;
    std::shared_ptr<tracker_element_device_key> bssid_key;

    std::shared_ptr<tracker_element_uint64> first_time;
    std::shared_ptr<tracker_element_uint64> last_time;

    std::shared_ptr<tracker_element_uint32> client_type;

    uint16_t dhcp_host_id;
    uint16_t dhcp_vendor_id;

    uint16_t eap_identity_id;

    uint16_t cdp_device_id;
    uint16_t cdp_port_id;

    std::shared_ptr<tracker_element_uint8> decrypted;

    uint16_t ipdata_id;

    std::shared_ptr<tracker_element_uint64> datasize;
    std::shared_ptr<tracker_element_uint64> datasize_retry;
    std::shared_ptr<tracker_element_uint64> num_fragments;
    std::shared_ptr<tracker_element_uint64> num_retries;

    uint16_t location_id;

    dot11_ids::sae_login_times ids_sae_login_;
};

// Control frames naming a known device; added on the first one, so devices never
// addressed by a control frame don't carry it
class dot11_tracked_ctrl : public tracker_component {
public:
    dot11_tracked_ctrl() :
        tracker_component() {
        register_fields();
        reserve_fields(NULL);
    }

    dot11_tracked_ctrl(int in_id) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(NULL);
    }

    dot11_tracked_ctrl(int in_id, std::shared_ptr<tracker_element_map> e) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(e);
    }

    dot11_tracked_ctrl(const dot11_tracked_ctrl *p) :
        tracker_component{p} {
        __ImportField(rts_sent, p);
        __ImportField(bar_sent, p);
        __ImportField(ba_sent, p);
        __ImportField(ndpa_sent, p);
        __ImportField(pspoll_sent, p);
        __ImportField(ack_rx, p);
        __ImportField(cts_rx, p);
        __ImportField(first_time, p);
        __ImportField(last_time, p);
        __ImportField(control_only, p);

        reserve_fields(nullptr);
    }

    virtual uint32_t get_signature() const override {
        return adler32_checksum("dot11_tracked_ctrl");
    }

    virtual std::shared_ptr<tracker_element> clone_type() noexcept override {
        using this_t = typename std::remove_pointer<decltype(this)>::type;
        auto r = std::make_shared<this_t>(this);
        r->set_id(this->get_id());
        return r;
    }

    __ProxyIncDec(rts_sent, uint64_t, uint64_t, rts_sent);
    __ProxyIncDec(bar_sent, uint64_t, uint64_t, bar_sent);
    __ProxyIncDec(ba_sent, uint64_t, uint64_t, ba_sent);
    __ProxyIncDec(ndpa_sent, uint64_t, uint64_t, ndpa_sent);
    __ProxyIncDec(pspoll_sent, uint64_t, uint64_t, pspoll_sent);
    __ProxyIncDec(ack_rx, uint64_t, uint64_t, ack_rx);
    __ProxyIncDec(cts_rx, uint64_t, uint64_t, cts_rx);
    __Proxy(first_time, uint64_t, time_t, time_t, first_time);
    __Proxy(last_time, uint64_t, time_t, time_t, last_time);
    __Proxy(control_only, uint8_t, bool, bool, control_only);

protected:
    virtual void register_fields() override {
        register_field("dot11.ctrl.rts_sent", "RTS frames sent", &rts_sent);
        register_field("dot11.ctrl.bar_sent", "block ACK requests sent", &bar_sent);
        register_field("dot11.ctrl.ba_sent", "block ACKs sent", &ba_sent);
        register_field("dot11.ctrl.ndpa_sent", "NDP announcements sent", &ndpa_sent);
        register_field("dot11.ctrl.pspoll_sent", "PS-Polls sent", &pspoll_sent);
        register_field("dot11.ctrl.ack_rx", "ACKs addressed to the device", &ack_rx);
        register_field("dot11.ctrl.cts_rx", "CTS frames addressed to the device", &cts_rx);
        register_field("dot11.ctrl.first_time", "first control frame naming the device", &first_time);
        register_field("dot11.ctrl.last_time", "last control frame naming the device", &last_time);
        register_field("dot11.ctrl.control_only",
                "no data frames seen from or to the device as of its last control frame; its "
                "traffic is likely at a rate or stream count the capture can't decode",
                &control_only);
    }

    std::shared_ptr<tracker_element_uint64> rts_sent;
    std::shared_ptr<tracker_element_uint64> bar_sent;
    std::shared_ptr<tracker_element_uint64> ba_sent;
    std::shared_ptr<tracker_element_uint64> ndpa_sent;
    std::shared_ptr<tracker_element_uint64> pspoll_sent;
    std::shared_ptr<tracker_element_uint64> ack_rx;
    std::shared_ptr<tracker_element_uint64> cts_rx;
    std::shared_ptr<tracker_element_uint64> first_time;
    std::shared_ptr<tracker_element_uint64> last_time;
    std::shared_ptr<tracker_element_uint8> control_only;
};

// Stations of a BSS seen only as the peer of its AP in control frames: addresses that were
// not a known device when the frame was seen.  Times are capture times, so a replayed capture
// keeps its count; the count is of stations within the window before the newest one.  Fixed
// size; the oldest entry is replaced.
struct dot11_ctrl_peers {
    static constexpr size_t max_peers = 64;
    static constexpr time_t window = 300;

    std::array<std::pair<mac_addr, time_t>, max_peers> peers{};
    size_t num = 0;
    time_t newest = 0;

    // Returns the stations within the window of the newest
    unsigned int seen(const mac_addr& mac, time_t ts) {
        newest = std::max(newest, ts);

        size_t oldest = 0;
        bool found = false;

        for (size_t i = 0; i < num; i++) {
            if (peers[i].first == mac) {
                peers[i].second = std::max(peers[i].second, ts);
                found = true;
                break;
            }

            if (peers[i].second < peers[oldest].second)
                oldest = i;
        }

        if (!found) {
            if (num < max_peers)
                peers[num++] = {mac, ts};
            else
                peers[oldest] = {mac, ts};
        }

        unsigned int n = 0;

        for (size_t i = 0; i < num; i++)
            if (newest - peers[i].second < window)
                n++;

        return n;
    }
};

// The newest counted uplink and downlink rate of a client with a rate history (by capture
// time); the history itself is served by /phy/phy80211/by-key/:key/rate_history
class dot11_tracked_rate_summary : public tracker_component {
public:
    dot11_tracked_rate_summary() :
        tracker_component() {
        register_fields();
        reserve_fields(NULL);
    }

    dot11_tracked_rate_summary(int in_id) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(NULL);
    }

    dot11_tracked_rate_summary(int in_id, std::shared_ptr<tracker_element_map> e) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(e);
    }

    dot11_tracked_rate_summary(const dot11_tracked_rate_summary *p) :
        tracker_component{p} {
        __ImportField(uplink_kbps, p);
        __ImportField(uplink_mode, p);
        __ImportField(uplink_mcs, p);
        __ImportField(uplink_nss, p);
        __ImportField(uplink_bw_mhz, p);
        __ImportField(downlink_kbps, p);
        __ImportField(downlink_mode, p);
        __ImportField(downlink_mcs, p);
        __ImportField(downlink_nss, p);
        __ImportField(downlink_bw_mhz, p);

        reserve_fields(nullptr);
    }

    virtual uint32_t get_signature() const override {
        return adler32_checksum("dot11_tracked_rate_summary");
    }

    virtual std::shared_ptr<tracker_element> clone_type() noexcept override {
        using this_t = typename std::remove_pointer<decltype(this)>::type;
        auto r = std::make_shared<this_t>(this);
        r->set_id(this->get_id());
        return r;
    }

    // Only the fields that changed, checked against a local copy so an unchanged rate doesn't
    // touch the tracked elements
    void set_rate(dot11_rate_dir dir, const dot11_phy_rate& r) {
        if (dir == dot11_rate_dir::uplink) {
            set_changed(last_uplink, r, uplink_kbps, uplink_mode, uplink_mcs, uplink_nss, uplink_bw_mhz);
        } else if (dir == dot11_rate_dir::downlink) {
            set_changed(last_downlink, r, downlink_kbps, downlink_mode, downlink_mcs, downlink_nss,
                    downlink_bw_mhz);
        }
    }

    // Not copied by clones; holds the client's cap slot until the device is removed or the
    // cap frees it (take_state), keeping the newest rates above.  Under the device lock.
    dot11_rate_state *get_state() const { return state.get(); }
    void set_state(std::unique_ptr<dot11_rate_state> s) { state = std::move(s); }
    std::unique_ptr<dot11_rate_state> take_state() { return std::move(state); }

protected:
    virtual void register_fields() override {
        constexpr auto modes = "0 none, 1 legacy, 2 HT, 3 VHT, 4 HE, 5 EHT, 6 S1G";

        register_field("dot11.rate_summary.uplink_kbps",
                "PHY rate (kbps) of the newest counted data frame sent by the client", &uplink_kbps);
        register_field("dot11.rate_summary.uplink_mode",
                fmt::format("PHY of the newest counted data frame sent by the client: {}", modes), &uplink_mode);
        register_field("dot11.rate_summary.uplink_mcs",
                "MCS of the newest counted data frame sent by the client", &uplink_mcs);
        register_field("dot11.rate_summary.uplink_nss",
                "spatial streams of the newest counted data frame sent by the client", &uplink_nss);
        register_field("dot11.rate_summary.uplink_bw_mhz",
                "channel width (MHz) of the newest counted data frame sent by the client, 0 unknown",
                &uplink_bw_mhz);
        register_field("dot11.rate_summary.downlink_kbps",
                "PHY rate (kbps) of the newest counted data frame sent to the client", &downlink_kbps);
        register_field("dot11.rate_summary.downlink_mode",
                fmt::format("PHY of the newest counted data frame sent to the client: {}", modes), &downlink_mode);
        register_field("dot11.rate_summary.downlink_mcs",
                "MCS of the newest counted data frame sent to the client", &downlink_mcs);
        register_field("dot11.rate_summary.downlink_nss",
                "spatial streams of the newest counted data frame sent to the client", &downlink_nss);
        register_field("dot11.rate_summary.downlink_bw_mhz",
                "channel width (MHz) of the newest counted data frame sent to the client, 0 unknown",
                &downlink_bw_mhz);
    }

    static void set_changed(dot11_phy_rate& last, const dot11_phy_rate& r,
            const std::shared_ptr<tracker_element_uint32>& kbps,
            const std::shared_ptr<tracker_element_uint8>& mode,
            const std::shared_ptr<tracker_element_uint8>& mcs,
            const std::shared_ptr<tracker_element_uint8>& nss,
            const std::shared_ptr<tracker_element_uint16>& bw_mhz) {
        if (r.rate_kbps != last.rate_kbps)
            kbps->set(r.rate_kbps);
        if (r.mode != last.mode)
            mode->set(static_cast<uint8_t>(r.mode));
        if (r.mcs != last.mcs)
            mcs->set(r.mcs);
        if (r.nss != last.nss)
            nss->set(r.nss);
        if (r.bw_mhz != last.bw_mhz)
            bw_mhz->set(r.bw_mhz);
        last = r;
    }

    // What the tracked fields hold; they start at 0, as an all-zero rate does
    dot11_phy_rate last_uplink{};
    dot11_phy_rate last_downlink{};
    std::unique_ptr<dot11_rate_state> state;

    std::shared_ptr<tracker_element_uint32> uplink_kbps;
    std::shared_ptr<tracker_element_uint8> uplink_mode;
    std::shared_ptr<tracker_element_uint8> uplink_mcs;
    std::shared_ptr<tracker_element_uint8> uplink_nss;
    std::shared_ptr<tracker_element_uint16> uplink_bw_mhz;
    std::shared_ptr<tracker_element_uint32> downlink_kbps;
    std::shared_ptr<tracker_element_uint8> downlink_mode;
    std::shared_ptr<tracker_element_uint8> downlink_mcs;
    std::shared_ptr<tracker_element_uint8> downlink_nss;
    std::shared_ptr<tracker_element_uint16> downlink_bw_mhz;
};

// Bitset of top-level device types for easy sorting/browsing
#define DOT11_DEVICE_TYPE_UNKNOWN           0
// This device has beaconed
#define DOT11_DEVICE_TYPE_BEACON_AP         (1 << 0)
// This device has acted like an adhoc device
#define DOT11_DEVICE_TYPE_ADHOC             (1 << 1)
// This device has acted like a client
#define DOT11_DEVICE_TYPE_CLIENT            (1 << 2)
// This device appears to be a wired device bridged to wifi
#define DOT11_DEVICE_TYPE_WIRED             (1 << 3)
// WDS distribution network
#define DOT11_DEVICE_TYPE_WDS               (1 << 4)
// Old-school turbocell
#define DOT11_DEVICE_TYPE_TURBOCELL         (1 << 5)
// We haven't seen this device directly but we're guessing it's there
// because something has talked to it over wireless (ie, cts or ack to it)
#define DOT11_DEVICE_TYPE_INFERRED_WIRELESS (1 << 6)
// We haven't seen this device directly but we've seen something talking to it
#define DOT11_DEVICE_TYPE_INFERRED_WIRED    (1 << 7)
// Device has responded to probes, looking like an AP
#define DOT11_DEVICE_TYPE_PROBE_AP          (1 << 8)
// Advertised in the multiple BSSID element of another AP's beacons or probe responses
#define DOT11_DEVICE_TYPE_MBSSID            (1 << 9)
// Sent 802.11 frames outside the context of a BSS (OCB, 802.11p / ITS-G5)
#define DOT11_DEVICE_TYPE_OCB               (1 << 10)
// Sent its own GeoNetworking packets over OCB (an ITS-G5 station; its.device)
#define DOT11_DEVICE_TYPE_ITS               (1 << 11)

// A BSS advertised in a transmitting AP's multiple BSSID element, with the checksum of
// the IE tags it ends up with
struct dot11_mbssid_hosted {
    mac_addr bssid;
    uint8_t index;
    uint32_t ietag_csum;
};

// The last beacon or probe response of a BSSID without a channel switch announcement, to
// compare the TSF of announcements with
struct dot11_beacon_ref {
    uint64_t tsf = 0;
    int seq = -1;
    uint64_t time_us = 0;
    int interval = 0;
    // The AP repeats its TSF in its own beacons, so the TSF checks don't apply.  It takes
    // several repeats in a row, and an advancing TSF clears it, so one copied beacon from a
    // spoofer can't turn the checks off.
    static constexpr unsigned int tsf_repeats_unreliable = 3;
    unsigned int tsf_repeats = 0;
    bool tsf_unreliable = false;
};

// Channel switch state of a BSSID for spotting spoofed announcements; fixed size
struct dot11_csa_state {
    // The newest announcement by TSF from a beacon or probe response
    bool valid = false;
    uint64_t tsf = 0;
    uint8_t count = 0;
    uint8_t new_channel = 0;
    uint8_t op_class = 0;
    uint8_t cur_channel = 0;

    // The last announcing frames (TSF, sequence number), for exact TSF repeats
    static constexpr size_t recent_max = 4;
    std::array<std::pair<uint64_t, int>, recent_max> recent{};
    size_t recent_pos = 0;
};

// SSIDs recently left out of a full advertised or responded list, so a device cycling through
// more names than the list holds doesn't have each frame handled as a new SSID again.  Fixed
// size, the oldest is replaced; allocated with the first SSID left out.
struct dot11_dropped_ssids {
    static constexpr size_t max_hashes = 1024;

    std::array<uint32_t, max_hashes> hashes{};
    size_t num = 0;
    size_t pos = 0;

    bool contains(uint32_t h) const {
        for (size_t i = 0; i < num; i++)
            if (hashes[i] == h)
                return true;
        return false;
    }

    void add(uint32_t h) {
        hashes[pos] = h;
        pos = (pos + 1) % max_hashes;
        if (num < max_hashes)
            num++;
    }
};

// Karma / mana detection for a BSSID; added with the first SSID it answers probes for, or
// sends only unicast beacons for, without broadcast-beaconing it, or with the second SSID it
// broadcast-beacons.  The counts are within dot11.karma.window of the newest frame counted.
class dot11_tracked_karma : public tracker_component {
public:
    dot11_tracked_karma() :
        tracker_component() {
        register_fields();
        reserve_fields(nullptr);
    }

    dot11_tracked_karma(int in_id) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(nullptr);
    }

    dot11_tracked_karma(int in_id, std::shared_ptr<tracker_element_map> e) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(e);
    }

    dot11_tracked_karma(const dot11_tracked_karma *p) :
        tracker_component{p} {
        __ImportField(unbeaconed_ssids, p);
        __ImportField(probe_matched_ssids, p);
        __ImportField(directed_beacons, p);
        __ImportField(pool_ssids, p);
        __ImportField(answered_pool_ssids, p);
        __ImportField(pool_current, p);
        __ImportField(pool_estimated, p);
        __ImportField(flood_ssids, p);
        __ImportField(counts_until, p);
        __ImportField(first_time, p);
        __ImportField(last_time, p);
        __ImportField(suspect, p);
        __ImportField(reason, p);
        __ImportField(seq_stream_bssids, p);
        __ImportField(seq_stream_id, p);

        reserve_fields(nullptr);
    }

    virtual uint32_t get_signature() const override {
        return adler32_checksum("dot11_tracked_karma");
    }

    virtual std::shared_ptr<tracker_element> clone_type() noexcept override {
        using this_t = typename std::remove_pointer<decltype(this)>::type;
        auto r = std::make_shared<this_t>(this);
        r->set_id(this->get_id());
        return r;
    }

    __Proxy(unbeaconed_ssids, uint32_t, unsigned int, unsigned int, unbeaconed_ssids);
    __Proxy(probe_matched_ssids, uint32_t, unsigned int, unsigned int, probe_matched_ssids);
    __Proxy(directed_beacons, uint32_t, unsigned int, unsigned int, directed_beacons);
    __Proxy(pool_ssids, uint32_t, unsigned int, unsigned int, pool_ssids);
    __Proxy(answered_pool_ssids, uint32_t, unsigned int, unsigned int, answered_pool_ssids);
    __Proxy(pool_current, uint8_t, bool, bool, pool_current);
    __Proxy(pool_estimated, uint8_t, bool, bool, pool_estimated);
    __Proxy(flood_ssids, uint32_t, unsigned int, unsigned int, flood_ssids);
    __Proxy(counts_until, uint64_t, uint64_t, uint64_t, counts_until);
    __Proxy(first_time, uint64_t, time_t, time_t, first_time);
    __Proxy(last_time, uint64_t, time_t, time_t, last_time);
    __Proxy(suspect, uint8_t, bool, bool, suspect);
    __Proxy(reason, uint8_t, uint8_t, uint8_t, reason);
    __Proxy(seq_stream_bssids, uint32_t, unsigned int, unsigned int, seq_stream_bssids);
    __Proxy(seq_stream_id, uint64_t, uint64_t, uint64_t, seq_stream_id);

    // Not serialized
    dot11_karma::state state;

protected:
    virtual void register_fields() override {
        register_field("dot11.karma.unbeaconed_ssids",
                "SSIDs this BSSID answered probes for, or sent only unicast beacons for, without "
                "broadcast-beaconing them", &unbeaconed_ssids);
        register_field("dot11.karma.probe_matched_ssids",
                "unbeaconed SSIDs a client probed for near the time of the response",
                &probe_matched_ssids);
        register_field("dot11.karma.directed_beacons",
                "unbeaconed SSIDs seen in unicast beacons", &directed_beacons);
        register_field("dot11.karma.pool_ssids",
                "different SSIDs this BSSID broadcast-beaconed within dot11.karma.window, once "
                "it beaconed more than one; about this many, estimated from a sample, when "
                "pool_estimated is set.  An SSID counts once beaconed twice within the window, "
                "so a slower pool (below the flood rate) isn't counted, and a pool mixed with "
                "random one-off SSIDs can stay under dot11.karma.min_pool; once the pool is "
                "sampled, a long run of one-off SSIDs below the flood rate can hide a later "
                "flood (flood_ssids); capture times aren't corrected for sensor clock skew",
                &pool_ssids);
        register_field("dot11.karma.answered_pool_ssids",
                "SSIDs this BSSID answered probes for and also broadcast-beacons, counted while "
                "it beacons more than one", &answered_pool_ssids);
        register_field("dot11.karma.pool_current",
                "the BSSID beacons a pool now: pool_ssids reaches dot11.karma.min_pool, or a "
                "beacon flood within dot11.karma.window; as of counts_until", &pool_current);
        register_field("dot11.karma.pool_estimated",
                "pool_ssids is an estimate from a sample of a pool too big for the SSID list",
                &pool_estimated);
        register_field("dot11.karma.flood_ssids",
                "the most new broadcast SSIDs within 5 seconds, estimated from a sample once the "
                "pool is sampled, while a beacon flood is within dot11.karma.window; 0 otherwise.  "
                "Estimated, it can count a stream of one-off SSIDs somewhat below the flood rate "
                "as a flood, and a long run of one-offs below the flood rate can hide a later one; "
                "heavy SSID corruption from a source without FCS checks can look like a flood",
                &flood_ssids);
        register_field("dot11.karma.counts_until",
                "capture time the counts hold until, the newest frame counted at their last "
                "update plus dot11.karma.window (a pool's are updated while it beacons); past "
                "it, the BSSID no longer has them",
                &counts_until);
        register_field("dot11.karma.first_time",
                "capture time of the first unbeaconed SSID, or of the pool growing (clamped "
                "to 1970-2100)", &first_time);
        register_field("dot11.karma.last_time",
                "capture time of the last unbeaconed SSID, or of the pool growing (clamped to "
                "1970-2100)", &last_time);
        register_field("dot11.karma.suspect",
                "the BSSID answered for enough networks it doesn't advertise, beaconed enough "
                "different networks, or beaconed with one sequence number counter shared by "
                "enough other BSSIDs, to suggest a karma or mana impersonation attack", &suspect);
        register_field("dot11.karma.reason",
                "why the BSSID is suspect, bits: 1 answers for networks it doesn't advertise, 2 "
                "a beaconed pool of networks (3 both), 4 one of many BSSIDs beaconing with one "
                "shared sequence number counter (one radio posing as a pool of access points)",
                &reason);
        register_field("dot11.karma.seq_stream_bssids",
                "BSSIDs found sharing this BSSID's sequence number counter, this one included, "
                "when it was flagged for it (reason 4) on the counter seq_stream_id names; 0 "
                "otherwise", &seq_stream_bssids);
        register_field("dot11.karma.seq_stream_id",
                "opaque id of the shared sequence number counter this BSSID was last flagged on "
                "(reason 4): BSSIDs with the same id are one radio's pool.  Unique within a "
                "server run, below 2^53, not derived from any address; a pool found again within "
                "10 minutes after its counter was lost keeps its id when most of the BSSIDs it "
                "is found with carried it (BSSIDs of another pool never come to carry it), else "
                "it gets a new id which its BSSIDs take as they are flagged again; 0 otherwise",
                &seq_stream_id);
    }

    std::shared_ptr<tracker_element_uint32> unbeaconed_ssids;
    std::shared_ptr<tracker_element_uint32> probe_matched_ssids;
    std::shared_ptr<tracker_element_uint32> directed_beacons;
    std::shared_ptr<tracker_element_uint32> pool_ssids;
    std::shared_ptr<tracker_element_uint32> answered_pool_ssids;
    std::shared_ptr<tracker_element_uint8> pool_current;
    std::shared_ptr<tracker_element_uint8> pool_estimated;
    std::shared_ptr<tracker_element_uint32> flood_ssids;
    std::shared_ptr<tracker_element_uint64> counts_until;
    std::shared_ptr<tracker_element_uint64> first_time;
    std::shared_ptr<tracker_element_uint64> last_time;
    std::shared_ptr<tracker_element_uint8> suspect;
    std::shared_ptr<tracker_element_uint8> reason;
    std::shared_ptr<tracker_element_uint32> seq_stream_bssids;
    std::shared_ptr<tracker_element_uint64> seq_stream_id;
};

// Dot11 device
//
// Device-level data, additional data stored in the client and ssid arrays
class dot11_tracked_device : public tracker_component {
    friend class kis_80211_phy;
public:
    dot11_tracked_device() :
        tracker_component() {

        last_adv_ie_csum = 0;
        last_bss_invalid = 0;
        bss_invalid_count = 0;
        snapshot_next_beacon = false;

		csa_count = 0;
		last_csa_time = 0;

        register_fields();
        reserve_fields(NULL);
    }

    dot11_tracked_device(int in_id) :
        tracker_component(in_id) {

        last_adv_ie_csum = 0;
        last_bss_invalid = 0;
        bss_invalid_count = 0;
        snapshot_next_beacon = false;

		csa_count = 0;
		last_csa_time = 0;

        register_fields();
        reserve_fields(NULL);
    }

    dot11_tracked_device(int in_id, std::shared_ptr<tracker_element_map> e) :
        tracker_component(in_id) {

        last_adv_ie_csum = 0;
        last_bss_invalid = 0;
        bss_invalid_count = 0;
        snapshot_next_beacon = false;

		csa_count = 0;
		last_csa_time = 0;

        register_fields();
        reserve_fields(e);
    }

    dot11_tracked_device(const dot11_tracked_device *p) :
        tracker_component{p} {

            last_adv_ie_csum = 0;
            last_bss_invalid = 0;
            bss_invalid_count = 0;
            snapshot_next_beacon = false;

			csa_count = 0;
			last_csa_time = 0;

            __ImportField(type_set, p);

            __ImportId(client_map_id, p);
            __ImportId(client_map_entry_id, p);
            __ImportField(num_client_aps, p);

            __ImportId(advertised_ssid_map_id, p);
            __ImportId(advertised_ssid_map_entry_id, p);
            __ImportField(num_advertised_ssids, p);

            __ImportId(responded_ssid_map_id, p);
            __ImportId(responded_ssid_map_entry_id, p);
            __ImportField(num_responded_ssids, p);

            __ImportId(probed_ssid_map_id, p);
            __ImportId(probed_ssid_map_entry_id, p);
            __ImportField(num_probed_ssids, p);

            __ImportId(associated_client_map_id, p);
            __ImportId(associated_client_map_entry_id, p);
            __ImportField(num_associated_clients, p);
            __ImportField(client_disconnects, p);
            __ImportField(client_disconnects_last, p);

            __ImportField(bss_timestamp, p);

            __ImportField(num_fragments, p);
            __ImportField(num_retries, p);

            __ImportField(datasize, p);
            __ImportField(datasize_retry, p);

            __ImportId(last_bssid_id, p);
            __ImportId(randomized_mac_id, p);
            __ImportId(alias_group_id, p);
            __ImportId(alias_method_id, p);

            __ImportId(mbssid_transmitter_id, p);
            __ImportId(mbssid_index_id, p);
            __ImportId(mbssid_max_bssids_id, p);

            __ImportField(last_beacon_timestamp, p);

            __ImportField(wps_m3_count, p);
            __ImportField(wps_m3_last, p);

            __ImportId(wpa_key_map_id, p);
            __ImportId(wpa_key_entry_id, p);
            __ImportId(wpa_nonce_vec_id, p);
            __ImportId(wpa_anonce_vec_id, p);
            __ImportId(wpa_nonce_entry_id, p);

            __ImportId(ssid_beacon_packet_id, p);
            __ImportId(pmkid_packet_id, p);

            __ImportField(min_tx_power, p);
            __ImportField(max_tx_power, p);

            __ImportId(supported_channels_id, p);

            __ImportField(link_measurement_capable, p);
            __ImportField(neighbor_report_capable, p);

            __ImportId(extended_capabilities_list_id, p);

            __ImportField(beacon_fingerprint, p);
            __ImportField(probe_fingerprint, p);
            __ImportField(response_fingerprint, p);

            __ImportId(last_beaconed_ssid_record_id, p);
            __ImportId(last_probed_ssid_record_id, p);

            __ImportId(ctrl_activity_id, p);
            __ImportId(ctrl_only_stations_id, p);
            __ImportId(ctrl_only_stations_last_id, p);

            __ImportId(karma_id, p);
            __ImportId(rate_summary_id, p);

            reserve_fields(nullptr);
        }


    virtual uint32_t get_signature() const override {
        return adler32_checksum("dot11_tracked_device");
    }

    virtual std::shared_ptr<tracker_element> clone_type() noexcept override {
        using this_t = typename std::remove_pointer<decltype(this)>::type;
        auto r = std::make_shared<this_t>(this);
        r->set_id(this->get_id());
        return r;
    }

    static void attach_base_parent(std::shared_ptr<dot11_tracked_device> self,
            std::shared_ptr<kis_tracked_device_base> parent);

    // Flags a client with a locally administered (randomized) address, and clears the
    // flag once the device acts as an AP; APs aren't flagged.  Caller holds the device lock.
    void update_randomized_mac(kis_tracked_device_base& base);

    __Proxy(type_set, uint64_t, uint64_t, uint64_t, type_set);
    __ProxyBitset(type_set, uint64_t, type_set);

    __ProxyDynamicTrackable(client_map, tracker_element_mac_map, client_map, client_map_id);

    std::shared_ptr<dot11_client> new_client() {
        // Clone the registered builder so each new client gets independent fields
        // without registering its location and IP field trees again.
        return Globalreg::globalreg->entrytracker->get_shared_instance_as<dot11_client>(client_map_entry_id);
    }
    __Proxy(num_client_aps, uint64_t, uint64_t, uint64_t, num_client_aps);

    __ProxyDynamicTrackableFunc(advertised_ssid_map, tracker_element_hashkey_map, advertised_ssid_map,
            advertised_ssid_map_id, {advertised_ssid_map->set_as_vector(true);});

    std::shared_ptr<dot11_advertised_ssid> new_advertised_ssid() {
        return Globalreg::globalreg->entrytracker->get_shared_instance_as<dot11_advertised_ssid>(
                advertised_ssid_map_entry_id);
    }

    __Proxy(num_advertised_ssids, uint64_t, uint64_t, uint64_t, num_advertised_ssids);

    __ProxyDynamicTrackableFunc(responded_ssid_map, tracker_element_hashkey_map, responded_ssid_map,
            responded_ssid_map_id, {responded_ssid_map->set_as_vector(true);});

    std::shared_ptr<dot11_advertised_ssid> new_responded_ssid() {
        return Globalreg::globalreg->entrytracker->get_shared_instance_as<dot11_advertised_ssid>(
                responded_ssid_map_entry_id);
    }

    __Proxy(num_responded_ssids, uint64_t, uint64_t, uint64_t, num_responded_ssids);

    __ProxyDynamicTrackableFunc(probed_ssid_map, tracker_element_hashkey_map, probed_ssid_map,
            probed_ssid_map_id, {probed_ssid_map->set_as_vector(true);});

    std::shared_ptr<dot11_probed_ssid> new_probed_ssid() {
        return Globalreg::globalreg->entrytracker->get_shared_instance_as<dot11_probed_ssid>(
                probed_ssid_map_entry_id);
    }

    __Proxy(num_probed_ssids, uint64_t, uint64_t, uint64_t, num_probed_ssids);

    __ProxyDynamicTrackable(associated_client_map, tracker_element_mac_map,
            associated_client_map, associated_client_map_id);

    __Proxy(num_associated_clients, uint64_t, uint64_t, uint64_t, num_associated_clients);

    __Proxy(client_disconnects, uint64_t, uint64_t, uint64_t, client_disconnects);
    __ProxyIncDec(client_disconnects, uint64_t, uint64_t, client_disconnects);

    __Proxy(client_disconnects_last, uint64_t, uint64_t, uint64_t, client_disconnects_last);

    __Proxy(bss_timestamp, uint64_t, uint64_t, uint64_t, bss_timestamp);
    time_t last_bss_invalid;
    unsigned int bss_invalid_count;

    // The role this BSSID's own frames last showed, for ADHOCCONFLICT
    dot11_adhoc_conflict::role adhoc_conflict_role = dot11_adhoc_conflict::role::none;

    __Proxy(num_fragments, uint64_t, uint64_t, uint64_t, num_fragments);
    __ProxyIncDec(num_fragments, uint64_t, uint64_t, num_fragments);

    __Proxy(num_retries, uint64_t, uint64_t, uint64_t, num_retries);
    __ProxyIncDec(num_retries, uint64_t, uint64_t, num_retries);

    __Proxy(datasize, uint64_t, uint64_t, uint64_t, datasize);
    __ProxyIncDec(datasize, uint64_t, uint64_t, datasize);

    __Proxy(datasize_retry, uint64_t, uint64_t, uint64_t, datasize_retry);
    __ProxyIncDec(datasize_retry, uint64_t, uint64_t, datasize_retry);

    __ProxyDynamic(last_bssid, mac_addr, mac_addr, mac_addr, last_bssid, last_bssid_id);

    // Only present on devices with a locally administered address
    __ProxyDynamic(randomized_mac, uint8_t, bool, bool, randomized_mac, randomized_mac_id);

    // Set when dot11.link.randomized links this address to others of the same device
    __ProxyDynamic(alias_group, std::string, std::string, std::string, alias_group, alias_group_id);
    __ProxyDynamic(alias_method, std::string, std::string, std::string, alias_method, alias_method_id);

    __Proxy(last_beacon_timestamp, uint64_t, time_t,
            time_t, last_beacon_timestamp);

    // Only present on BSSs advertised by another AP's multiple BSSID element
    __ProxyDynamic(mbssid_transmitter, mac_addr, mac_addr, mac_addr, mbssid_transmitter,
            mbssid_transmitter_id);
    __ProxyDynamic(mbssid_index, uint8_t, uint8_t, uint8_t, mbssid_index, mbssid_index_id);
    // Only present on APs advertising other BSSs
    __ProxyDynamic(mbssid_max_bssids, uint16_t, uint16_t, uint16_t, mbssid_max_bssids,
            mbssid_max_bssids_id);

    __Proxy(wps_m3_count, uint64_t, uint64_t, uint64_t, wps_m3_count);
    __ProxyIncDec(wps_m3_count, uint64_t, uint64_t, wps_m3_count);

    __Proxy(wps_m3_last, uint64_t, uint64_t, uint64_t, wps_m3_last);

    __ProxyDynamicTrackable(wpa_key_map, tracker_element_mac_map, wpa_key_map, wpa_key_map_id);
    std::shared_ptr<dot11_tracked_eapol> create_eapol_packet() {
        return std::make_shared<dot11_tracked_eapol>(wpa_key_entry_id);
    }

    __ProxyDynamicTrackable(ssid_beacon_packet, kis_tracked_packet, ssid_beacon_packet, ssid_beacon_packet_id);
    __ProxyDynamicTrackable(pmkid_packet, kis_tracked_packet, pmkid_packet, pmkid_packet_id);

    __ProxyDynamicTrackable(wpa_nonce_vec, tracker_element_vector, wpa_nonce_vec, wpa_nonce_vec_id);
    __ProxyDynamicTrackable(wpa_anonce_vec, tracker_element_vector, wpa_anonce_vec, wpa_anonce_vec_id);
    std::shared_ptr<dot11_tracked_nonce> create_tracked_nonce() {
        return std::make_shared<dot11_tracked_nonce>(wpa_nonce_entry_id);
    }

    uint32_t get_last_adv_ie_csum() { return last_adv_ie_csum; }
    void set_last_adv_ie_csum(uint32_t csum) { last_adv_ie_csum = csum; }
    dot11_beacon_ref& beacon_ref() { return beacon_ref_; }

    // Hosted BSSs of each recent multiple BSSID content (EMA APs rotate profiles across
    // beacons), keyed by a checksum of the content and the transmitter's own IE tags;
    // caller holds the device lock
    static constexpr size_t mbssid_cache_max = 8;
    std::vector<std::pair<uint32_t, std::vector<dot11_mbssid_hosted>>>& mbssid_cache() {
        return mbssid_cache_;
    }
    uint32_t mbssid_alerted_key = 0;

    // SSIDs left out of a full list or evicted from it; caller holds the device lock
    bool ssid_recently_dropped(uint32_t hash) const {
        return dropped_ssids_ != nullptr && dropped_ssids_->contains(hash);
    }
    void ssid_dropped(uint32_t hash) {
        if (dropped_ssids_ == nullptr)
            dropped_ssids_ = std::make_unique<dot11_dropped_ssids>();
        dropped_ssids_->add(hash);
    }
    // Alert headers raised for this AP by its last full IE parse, which its hosted BSSs
    // inherit and don't raise again
    std::vector<std::string> mbssid_tx_alerts;

    // Allocated with the first channel switch announcement of the BSSID
    dot11_csa_state& csa_state() {
        if (csa_state_ == nullptr)
            csa_state_ = std::make_unique<dot11_csa_state>();
        return *csa_state_;
    }
    dot11_csa_state *csa_state_if_any() { return csa_state_.get(); }

    __ProxyDynamicTrackable(ctrl_activity, dot11_tracked_ctrl, ctrl_activity, ctrl_activity_id);

    // Records a control-only peer of the BSSID and updates its count; the list is allocated
    // with the first one.  Caller holds the device lock.
    void ctrl_peer_seen(const mac_addr& mac, time_t ts) {
        if (ctrl_peers_ == nullptr)
            ctrl_peers_ = std::make_unique<dot11_ctrl_peers>();
        set_ctrl_only_stations(ctrl_peers_->seen(mac, ts));
        set_ctrl_only_stations_last(ctrl_peers_->newest);
    }
    __ProxyDynamic(ctrl_only_stations, uint32_t, unsigned int, unsigned int, ctrl_only_stations,
            ctrl_only_stations_id);
    __ProxyDynamic(ctrl_only_stations_last, uint64_t, time_t, time_t, ctrl_only_stations_last,
            ctrl_only_stations_last_id);

    // Karma detection state, allocated with the first unbeaconed SSID; caller holds the
    // device lock
    __ProxyDynamicTrackable(karma, dot11_tracked_karma, karma, karma_id);

    // Rate history of a client and its summary, allocated together with the first rated HT
    // or later data frame (dot11.rate_history.enabled=true); caller holds the device lock
    __ProxyDynamicTrackable(rate_summary, dot11_tracked_rate_summary, rate_summary, rate_summary_id);
    dot11_tracked_rate_summary *rate_summary_if_any() const { return rate_summary.get(); }

    std::shared_ptr<dot11_advertised_ssid> get_last_adv_ssid() {
        return last_adv_ssid;
    }
    void set_last_adv_ssid(std::shared_ptr<dot11_advertised_ssid> adv_ssid) {
        last_adv_ssid = adv_ssid;
    }

    // Probe responses cache their tags apart from beacons, so an AP sending both with the same
    // tags is parsed once for each
    uint32_t get_last_resp_ie_csum() { return last_resp_ie_csum; }
    void set_last_resp_ie_csum(uint32_t csum) { last_resp_ie_csum = csum; }

    // Where the device channel came from (phy_80211_channel.h); under the device lock
    const dot11_channel::memo& get_channel_memo() const { return channel_memo; }
    void set_channel_memo(const dot11_channel::memo& m) { channel_memo = m; }
    std::shared_ptr<dot11_advertised_ssid> get_last_resp_ssid() {
        return last_resp_ssid;
    }
    void set_last_resp_ssid(std::shared_ptr<dot11_advertised_ssid> resp_ssid) {
        last_resp_ssid = resp_ssid;
    }

    // Forgets the cached tags of an SSID being removed
    void forget_cached_ssid(const dot11_advertised_ssid *ssid) {
        if (last_adv_ssid.get() == ssid) {
            last_adv_ssid = nullptr;
            last_adv_ie_csum = 0;
        }

        if (last_resp_ssid.get() == ssid) {
            last_resp_ssid = nullptr;
            last_resp_ie_csum = 0;
        }
    }

    // Serializers share the device lock, so the maps can't change and concurrent serializers
    // compute the same counts; only the first one to take the stripe lock writes them
    virtual void pre_serialize() override {
        const uint64_t n_client_aps = client_map != nullptr ? client_map->size() : 0;
        const uint64_t n_adv = advertised_ssid_map != nullptr ? advertised_ssid_map->size() : 0;
        const uint64_t n_resp = responded_ssid_map != nullptr ? responded_ssid_map->size() : 0;
        const uint64_t n_probed = probed_ssid_map != nullptr ? probed_ssid_map->size() : 0;
        const uint64_t n_assoc = associated_client_map != nullptr ? associated_client_map->size() : 0;

        std::lock_guard<std::mutex> lk(serialize_count_mutex(this));

        if (get_num_client_aps() != n_client_aps)
            set_num_client_aps(n_client_aps);
        if (get_num_advertised_ssids() != n_adv)
            set_num_advertised_ssids(n_adv);
        if (get_num_responded_ssids() != n_resp)
            set_num_responded_ssids(n_resp);
        if (get_num_probed_ssids() != n_probed)
            set_num_probed_ssids(n_probed);
        if (get_num_associated_clients() != n_assoc)
            set_num_associated_clients(n_assoc);
    }

    __Proxy(min_tx_power, uint8_t, unsigned int, unsigned int, min_tx_power);
    __Proxy(max_tx_power, uint8_t, unsigned int, unsigned int, max_tx_power);
    __ProxyDynamicTrackable(supported_channels, tracker_element_vector_double,
            supported_channels, supported_channels_id);

    __Proxy(link_measurement_capable, uint8_t, bool, bool, link_measurement_capable);
    __Proxy(neighbor_report_capable, uint8_t, bool, bool, neighbor_report_capable);
    __ProxyDynamicTrackable(extended_capabilities_list, tracker_element_vector_string,
            extended_capabilities_list, extended_capabilities_list_id);

    __Proxy(beacon_fingerprint, uint32_t, uint32_t, uint32_t, beacon_fingerprint);
    __Proxy(probe_fingerprint, uint32_t, uint32_t, uint32_t, probe_fingerprint);
    __Proxy(response_fingerprint, uint32_t, uint32_t, uint32_t, response_fingerprint);

    bool get_snap_next_beacon() { return snapshot_next_beacon && ssid_beacon_packet == nullptr; }
    void set_snap_next_beacon(bool b) { snapshot_next_beacon = b; }
    bool get_beacon_packet_present() { return ssid_beacon_packet != nullptr; }

    bool get_pmkid_needed() { return pmkid_packet == nullptr; }
    bool get_pmkid_present() { return pmkid_packet != nullptr; }

    __ProxyDynamicTrackable(last_beaconed_ssid_record, tracker_element_alias,
            last_beaconed_ssid_record, last_beaconed_ssid_record_id);

    __ProxyDynamicTrackable(last_probed_ssid_record, tracker_element_alias,
            last_probed_ssid_record, last_probed_ssid_record_id);

	constexpr auto csa_event_count() const {
		return csa_count;
	}

	void inc_csa_event(uint64_t v, time_t t, unsigned int window) {
		if (t - last_csa_time < window) {
			csa_count += v;
		} else {
			csa_count = v;
			last_csa_time = t;
		}
	}

protected:
    // Striped locks for publishing the serialized counts
    static std::mutex& serialize_count_mutex(const dot11_tracked_device *dev);

    virtual void register_fields() override {
        register_field("dot11.device.typeset", "bitset of device type", &type_set);

        client_map_id =
            register_dynamic_field("dot11.device.client_map", "client behavior", &client_map);

        client_map_entry_id =
            register_field("dot11.device.client",
                    tracker_element_factory<dot11_client>(),
                    "client behavior record");

        register_field("dot11.device.num_client_aps", "number of APs connected to", &num_client_aps);

        // Advertised SSIDs keyed by ssid checksum
        advertised_ssid_map_id =
            register_dynamic_field("dot11.device.advertised_ssid_map", "advertised SSIDs", &advertised_ssid_map);

        advertised_ssid_map_entry_id =
            register_field("dot11.device.advertised_ssid",
                    tracker_element_factory<dot11_advertised_ssid>(),
                    "advertised SSID");

        register_field("dot11.device.num_advertised_ssids",
                "number of advertised SSIDs", &num_advertised_ssids);


        // Responded SSIDs keyed by ssid checksum, using the same structure as advertised
        responded_ssid_map_id =
            register_dynamic_field("dot11.device.responded_ssid_map", "responded SSIDs", &responded_ssid_map);

        responded_ssid_map_entry_id =
            register_field("dot11.device.responded_ssid",
                    tracker_element_factory<dot11_advertised_ssid>(),
                    "responded SSID");

        register_field("dot11.device.num_responded_ssids",
                "number of responded SSIDs", &num_responded_ssids);


        // Probed SSIDs keyed by int checksum
        probed_ssid_map_id =
            register_dynamic_field("dot11.device.probed_ssid_map", "probed SSIDs", &probed_ssid_map);

        probed_ssid_map_entry_id =
            register_field("dot11.device.probed_ssid",
                    tracker_element_factory<dot11_probed_ssid>(),
                    "probed ssid");

        register_field("dot11.device.num_probed_ssids", "number of probed SSIDs", &num_probed_ssids);

        associated_client_map_id =
            register_dynamic_field("dot11.device.associated_client_map", "associated clients", &associated_client_map);

        // Key of associated device, indexed by mac address
        associated_client_map_entry_id =
            register_field("dot11.device.associated_client",
                    tracker_element_factory<tracker_element_device_key>(), "associated client");

        register_field("dot11.device.num_associated_clients",
                "number of associated clients", &num_associated_clients);

        register_field("dot11.device.client_disconnects",
                "client disconnects message count",
                &client_disconnects);
        register_field("dot11.device.client_disconnects_last",
                "client disconnects last message",
                &client_disconnects_last);

        register_field("dot11.device.bss_timestamp", "last BSS timestamp", &bss_timestamp);

        register_field("dot11.device.num_fragments", "number of fragmented packets", &num_fragments);
        register_field("dot11.device.num_retries", "number of retried packets", &num_retries);

        register_field("dot11.device.datasize", "data in bytes", &datasize);
        register_field("dot11.device.datasize_retry", "retried data in bytes", &datasize_retry);

        last_bssid_id =
            register_dynamic_field("dot11.device.last_bssid", "last BSSID", &last_bssid);

        randomized_mac_id =
            register_dynamic_field("dot11.device.randomized_mac",
                    "locally administered MAC address, usually randomized for privacy", &randomized_mac);
        alias_group_id =
            register_dynamic_field("dot11.device.alias_group",
                    "key of the first device in a chain of randomized addresses linked as one device",
                    &alias_group);
        alias_method_id =
            register_dynamic_field("dot11.device.alias_method",
                    "how this address was linked to the previous one (sequence, timing)", &alias_method);

        register_field("dot11.device.last_beacon_timestamp",
                "unix timestamp of last beacon frame",
                &last_beacon_timestamp);

        mbssid_transmitter_id =
            register_dynamic_field("dot11.device.mbssid_transmitter",
                    "AP advertising this BSS in its multiple BSSID element", &mbssid_transmitter);
        mbssid_index_id =
            register_dynamic_field("dot11.device.mbssid_index",
                    "index of this BSS in the multiple BSSID set", &mbssid_index);
        mbssid_max_bssids_id =
            register_dynamic_field("dot11.device.mbssid_max_bssids",
                    "size of the multiple BSSID set this AP advertises", &mbssid_max_bssids);

        register_field("dot11.device.wps_m3_count", "WPS M3 message count", &wps_m3_count);
        register_field("dot11.device.wps_m3_last", "WPS M3 last message", &wps_m3_last);

        wpa_key_map_id =
            register_dynamic_field("dot11.device.wpa_handshake_list", "WPA handshakes per client",
                                   &wpa_key_map);

        wpa_key_entry_id =
            register_field("dot11.eapol.key",
                    tracker_element_factory<dot11_tracked_eapol>(),
                    "WPA handshake key");

        wpa_nonce_vec_id =
            register_dynamic_field("dot11.device.wpa_nonce_list", "Previous WPA Nonces", &wpa_nonce_vec);

        wpa_anonce_vec_id =
            register_dynamic_field("dot11.device.wpa_anonce_list", "Previous WPA ANonces", &wpa_anonce_vec);

        wpa_nonce_entry_id =
            register_field("dot11.device.wpa_nonce",
                    tracker_element_factory<dot11_tracked_nonce>(),
                    "WPA nonce exchange");

        ssid_beacon_packet_id =
            register_dynamic_field("dot11.device.ssid_beacon_packet",
                    "snapshotted beacon packet", &ssid_beacon_packet);

        pmkid_packet_id =
            register_dynamic_field("dot11.device.pmkid_packet",
                    "snapshotted RSN PMKID packet", &pmkid_packet);

        register_field("dot11.device.min_tx_power", "Minimum advertised TX power", &min_tx_power);
        register_field("dot11.device.max_tx_power", "Maximum advertised TX power", &max_tx_power);

        supported_channels_id =
            register_dynamic_field("dot11.device.supported_channels", "Advertised supported channels",
                &supported_channels);

        register_field("dot11.device.link_measurement_capable",
                "Advertised link measurement client capability", &link_measurement_capable);
        register_field("dot11.device.neighbor_report_capable",
                "Advertised neighbor report capability", &neighbor_report_capable);

        extended_capabilities_list_id =
            register_dynamic_field("dot11.device.extended_capabilities",
                "Advertised extended capabilities list", &extended_capabilities_list);

        register_field("dot11.device.beacon_fingerprint", "Beacon fingerprint", &beacon_fingerprint);
        register_field("dot11.device.probe_fingerprint", "Probe (Client->AP) fingerprint", &probe_fingerprint);
        register_field("dot11.device.response_fingerprint", "Response (AP->Client) fingerprint",
                &response_fingerprint);

        last_beaconed_ssid_record_id =
            register_dynamic_field("dot11.device.last_beaconed_ssid_record",
                    "last beaconed ssid, complete record", &last_beaconed_ssid_record);
        last_probed_ssid_record_id =
            register_dynamic_field("dot11.device.last_probed_ssid_record",
                    "last probed ssid, complete record", &last_probed_ssid_record);

        ctrl_activity_id =
            register_dynamic_field("dot11.device.ctrl_activity",
                    "control frames naming the device", &ctrl_activity);
        ctrl_only_stations_id =
            register_dynamic_field("dot11.device.ctrl_only_stations",
                    "stations of this BSS seen only in control frames with the AP, within 5 "
                    "minutes (capture time) of the newest one; likely clients whose own frames "
                    "the capture can't decode",
                    &ctrl_only_stations);
        ctrl_only_stations_last_id =
            register_dynamic_field("dot11.device.ctrl_only_stations_last",
                    "capture time of the newest station seen only in control frames with the AP",
                    &ctrl_only_stations_last);

        karma_id =
            register_dynamic_field("dot11.device.karma",
                    "karma / mana access point detection", &karma);

        rate_summary_id =
            register_dynamic_field("dot11.device.rate_summary",
                    "newest PHY rates of the client's data frames, with dot11.rate_history.enabled on",
                    &rate_summary);
    }

    virtual void reserve_fields(std::shared_ptr<tracker_element_map> e) override {
        tracker_component::reserve_fields(e);

        if (e != NULL) {
            // If we're inheriting, it's our responsibility to kick submap and vecs with
            // complex types as well; since they're not themselves complex objects
            for (auto as : *advertised_ssid_map) {
                auto assid =
                    std::make_shared<dot11_advertised_ssid>(advertised_ssid_map_entry_id,
                            std::static_pointer_cast<tracker_element_map>(as.second));
                as.second = assid;
            }

            if (probed_ssid_map != nullptr) {
                for (auto ps : *probed_ssid_map) {
                    auto pssid =
                        std::make_shared<dot11_probed_ssid>(probed_ssid_map_entry_id,
                                std::static_pointer_cast<tracker_element_map>(ps.second));
                    ps.second = pssid;
                }
            }

            if (client_map != nullptr) {
                for (auto ci : *client_map) {
                    auto cli =
                        std::make_shared<dot11_client>(client_map_entry_id,
                                std::static_pointer_cast<tracker_element_map>(ci.second));
                    ci.second = cli;
                }
            }

            // We don't have to deal with the client map because it's a map of
            // simplistic types

            if (wpa_key_map != nullptr) {
                for (auto v = wpa_key_map->begin(); v != wpa_key_map->end(); ++v) {
                    auto vec = std::static_pointer_cast<tracker_element_vector>(v->second);

                    for (auto k = vec->begin(); k != vec->end(); ++k) {
                        auto eap =
                            std::make_shared<dot11_tracked_eapol>(wpa_key_entry_id,
                                                                  std::static_pointer_cast<tracker_element_map>(*k));
                        *k = eap;
                    }
                }
            }

            if (wpa_nonce_vec != nullptr) {
                for (auto k = wpa_nonce_vec->begin(); k != wpa_nonce_vec->end(); ++k) {
                    auto nonce =
                        std::make_shared<dot11_tracked_nonce>(wpa_nonce_entry_id,
                                std::static_pointer_cast<tracker_element_map>(*k));
                    *k = nonce;
                }
            }

            if (wpa_anonce_vec != nullptr) {
                for (auto k = wpa_anonce_vec->begin(); k != wpa_anonce_vec->end(); ++k) {
                    auto anonce =
                        std::make_shared<dot11_tracked_nonce>(wpa_nonce_entry_id,
                                std::static_pointer_cast<tracker_element_map>(*k));
                    *k = anonce;
                }
            }
        }
    }

    // Do we need to snap the next beacon because we're trying to add a beacon
    // record to eapol or pmkid?
    std::atomic<bool> snapshot_next_beacon{false};

    std::shared_ptr<tracker_element_uint64> type_set;

    std::shared_ptr<tracker_element_mac_map> client_map;
    uint16_t client_map_id;
    uint16_t client_map_entry_id;
    std::shared_ptr<tracker_element_uint64> num_client_aps;

    std::shared_ptr<tracker_element_hashkey_map> advertised_ssid_map;
    uint16_t advertised_ssid_map_id;
    uint16_t advertised_ssid_map_entry_id;
    std::shared_ptr<tracker_element_uint64> num_advertised_ssids;

    std::shared_ptr<tracker_element_hashkey_map> responded_ssid_map;
    uint16_t responded_ssid_map_id;
    uint16_t responded_ssid_map_entry_id;
    std::shared_ptr<tracker_element_uint64> num_responded_ssids;

    std::shared_ptr<tracker_element_hashkey_map> probed_ssid_map;
    uint16_t probed_ssid_map_id;
    uint16_t probed_ssid_map_entry_id;
    std::shared_ptr<tracker_element_uint64> num_probed_ssids;

    std::shared_ptr<tracker_element_mac_map> associated_client_map;
    uint16_t associated_client_map_id;
    uint16_t associated_client_map_entry_id;
    std::shared_ptr<tracker_element_uint64> num_associated_clients;
    std::shared_ptr<tracker_element_uint64> client_disconnects;
    std::shared_ptr<tracker_element_uint64> client_disconnects_last;

	uint16_t csa_count;
    // The advertised or responded SSID list reached dot11.ssids.max_per_device and dropped an
    // SSID; new SSIDs are no longer announced, since a device cycling through more names
    // than the list holds would announce every one again
    bool ssids_trimmed = false;
    // Directed (unicast) beacons counted for this BSSID, and DOT11DIRECTEDBEACON raised;
    // here they fill padding before last_csa_time
    uint16_t directed_beacons_ = 0;
    bool directed_beacon_alerted_ = false;
    // Beacons and probe responses that name this OCB station as their BSSID but that it didn't
    // send (kis_80211_phy::handle_named_ocb_ssid): the IE checksum last judged, so a repeated
    // frame isn't parsed and alerted on again, and whether BCMWPS was raised; not exported
    bool named_ocb_bcmwps_alerted = false;
    uint32_t named_ocb_ie_csum = 0;
	time_t last_csa_time;

    dot11_beacon_ref beacon_ref_;
    std::unique_ptr<dot11_csa_state> csa_state_;
    std::unique_ptr<dot11_dropped_ssids> dropped_ssids_;

    std::vector<std::pair<uint32_t, std::vector<dot11_mbssid_hosted>>> mbssid_cache_;

    std::shared_ptr<tracker_element_uint64> bss_timestamp;

    std::shared_ptr<tracker_element_uint64> num_fragments;
    std::shared_ptr<tracker_element_uint64> num_retries;

    std::shared_ptr<tracker_element_uint64> datasize;
    std::shared_ptr<tracker_element_uint64> datasize_retry;

    std::shared_ptr<tracker_element_mac_addr> last_bssid;
    uint16_t last_bssid_id;

    std::shared_ptr<tracker_element_uint8> randomized_mac;
    uint16_t randomized_mac_id;
    std::shared_ptr<tracker_element_string> alias_group;
    uint16_t alias_group_id;
    std::shared_ptr<tracker_element_string> alias_method;
    uint16_t alias_method_id;

    std::shared_ptr<tracker_element_uint64> last_beacon_timestamp;

    std::shared_ptr<tracker_element_mac_addr> mbssid_transmitter;
    uint16_t mbssid_transmitter_id;
    std::shared_ptr<tracker_element_uint8> mbssid_index;
    uint16_t mbssid_index_id;
    std::shared_ptr<tracker_element_uint16> mbssid_max_bssids;
    uint16_t mbssid_max_bssids_id;

    std::shared_ptr<tracker_element_uint64> wps_m3_count;
    std::shared_ptr<tracker_element_uint64> wps_m3_last;

    uint16_t wpa_key_map_id;
    std::shared_ptr<tracker_element_mac_map> wpa_key_map;
    uint16_t wpa_key_entry_id;

    std::shared_ptr<tracker_element_vector> wpa_nonce_vec;
    uint16_t wpa_nonce_vec_id;

    std::shared_ptr<tracker_element_vector> wpa_anonce_vec;
    uint16_t wpa_anonce_vec_id;
    uint16_t wpa_nonce_entry_id;

    std::shared_ptr<kis_tracked_packet> ssid_beacon_packet;
    uint16_t ssid_beacon_packet_id;

    std::shared_ptr<kis_tracked_packet> pmkid_packet;
    uint16_t pmkid_packet_id;

    // Un-exposed internal tracking options
    uint32_t last_adv_ie_csum;
    uint32_t last_resp_ie_csum = 0;
    dot11_channel::memo channel_memo;
    std::shared_ptr<dot11_advertised_ssid> last_adv_ssid;
    std::shared_ptr<dot11_advertised_ssid> last_resp_ssid;

    // Advertised in association requests but device-centric
    std::shared_ptr<tracker_element_uint8> min_tx_power;
    std::shared_ptr<tracker_element_uint8> max_tx_power;

    std::shared_ptr<tracker_element_vector_double> supported_channels;
    uint16_t supported_channels_id;

    std::shared_ptr<tracker_element_uint8> link_measurement_capable;
    std::shared_ptr<tracker_element_uint8> neighbor_report_capable;

    std::shared_ptr<tracker_element_vector_string> extended_capabilities_list;
    uint16_t extended_capabilities_list_id;

    std::shared_ptr<tracker_element_uint32> beacon_fingerprint;
    std::shared_ptr<tracker_element_uint32> probe_fingerprint;
    std::shared_ptr<tracker_element_uint32> response_fingerprint;

    uint16_t last_beaconed_ssid_record_id;
    std::shared_ptr<tracker_element_alias> last_beaconed_ssid_record;

    uint16_t last_probed_ssid_record_id;
    std::shared_ptr<tracker_element_alias> last_probed_ssid_record;

    std::shared_ptr<dot11_tracked_ctrl> ctrl_activity;
    uint16_t ctrl_activity_id;

    std::unique_ptr<dot11_ctrl_peers> ctrl_peers_;
    std::shared_ptr<tracker_element_uint32> ctrl_only_stations;
    uint16_t ctrl_only_stations_id;
    std::shared_ptr<tracker_element_uint64> ctrl_only_stations_last;
    uint16_t ctrl_only_stations_last_id;
    uint16_t karma_id;
    // Next to the other ids, in their padding
    uint16_t rate_summary_id = 0;

    std::shared_ptr<dot11_tracked_karma> karma;

    std::shared_ptr<dot11_tracked_rate_summary> rate_summary;

    // What the BSS advertises (dot11_ids::bss_flag), from its last uncut beacon or probe response
    // with a clean element walk (dot11_ids::next_bss_profile); kis_80211_phy::update_bss_profile
    // sets it under the device lock
    uint16_t bss_sec = 0;
};

#endif

