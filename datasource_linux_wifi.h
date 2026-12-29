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

#ifndef __DATASOURCE_LINUXWIFI_H__
#define __DATASOURCE_LINUXWIFI_H__

#include "config.h"

#include "datasource_linux_wifi_its.h"
#include "kis_datasource.h"

class kis_datasource_linux_wifi;
typedef std::shared_ptr<kis_datasource_linux_wifi> shared_datasource_linux_wifi;

class kis_datasource_linux_wifi : public kis_datasource {
public:
    kis_datasource_linux_wifi(shared_datasource_builder in_builder) :
        kis_datasource(in_builder) {

        // Set the capture binary
        set_int_source_ipc_binary("kismet_cap_linux_wifi");

        auto opts_override = get_config_overrides("dot11.sources.option");
        for (const auto& opt : opts_override) {
            append_source_definition(opt.first, opt.second);
        }
    }

    virtual ~kis_datasource_linux_wifi() { };

    // An its= source stays on the control channel, or channel=; a channels= list is there to
    // be hopped
    virtual bool hops_by_default() override {
        return !has_definition_opt("its") || !get_definition_opt("channels").empty();
    }

    // With its=, 180, 180W10, 5900 and 5900W10 are one channel
    virtual std::string channel_key(const std::string& in_channel) const override {
        const auto its = source_definition_opts.find("its");

        if (its == source_definition_opts.end())
            return kis_datasource::channel_key(in_channel);

        return linux_wifi_its::channel_key(its->second, in_channel);
    }

    // Almost all of the logic is implemented in the capture binary and derived
    // from our prototype; all the list, probe, etc functions proxy to our binary
    // and we communicate using only standard Kismet functions so we don't need
    // to do anything else
    
};


class datasource_linux_wifi_builder : public kis_datasource_builder {
public:
    datasource_linux_wifi_builder(int in_id) :
        kis_datasource_builder(in_id) {

        register_fields();
        reserve_fields(NULL);
        initialize();
    }

    datasource_linux_wifi_builder(int in_id, std::shared_ptr<tracker_element_map> e) :
        kis_datasource_builder(in_id, e) {

        register_fields();
        reserve_fields(e);
        initialize();
    }

    datasource_linux_wifi_builder() :
        kis_datasource_builder() {

        register_fields();
        reserve_fields(NULL);
        initialize();
    }

    virtual ~datasource_linux_wifi_builder() { }

    virtual shared_datasource build_datasource(shared_datasource_builder in_sh_this) override {
        return shared_datasource_linux_wifi(new kis_datasource_linux_wifi(in_sh_this));
    }

    virtual void initialize() override {
        // Set up our basic parameters for the linux wifi driver
        
        set_source_type("linuxwifi");
        set_source_description("Capture from Linux Wi-Fi devices using (old) wireless "
                "extensions or (new) mac80211 controls");
        set_hw_share_group("wifi");

#ifdef SYS_LINUX
        // We can probe an interface
        set_probe_capable(true);

        // We can list interfaces
        set_list_capable(true);

        // We're capable of opening a source
        set_local_capable(true);
#else
        // Only remote on other platforms
        set_probe_capable(false);
        set_list_capable(false);
        set_local_capable(false);
#endif

        // We can do remote
        set_remote_capable(true);

        // We don't do passive packets over http
        set_passive_capable(false);

        // We allow tuning, sure
        set_tune_capable(true);

        set_hop_capable(true);
    }
};

#endif

