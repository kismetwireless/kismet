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

#ifndef __DATASOURCE_RTL433_H__
#define __DATASOURCE_RTL433_H__

#include "config.h"

#include "kis_datasource.h"
#include "datasource_rtl433_options.h"

class kis_datasource_rtl433;
typedef std::shared_ptr<kis_datasource_rtl433> shared_datasource_rtl433;

class kis_datasource_rtl433 : public kis_datasource {
public:
    kis_datasource_rtl433(shared_datasource_builder in_builder);
    virtual ~kis_datasource_rtl433();

    // rtl_433 is run at 1024k samples per second around the channel; a bare number is Hz,
    // as the capture tool reads channel=
    virtual bool channel_span(const std::string& in_channel, double& low_khz,
            double& high_khz) override {
        constexpr double half_khz = 1024.0 / 2;
        auto f = rtl433_options::channel_khz(in_channel);
        if (f <= 0)
            return false;
        low_khz = f - half_khz;
        high_khz = f + half_khz;
        return true;
    }

    // One entry per frequency however it is written (433.92MHz, 433.920000MHz, 433920kHz),
    // as the capture tool tunes them
    virtual std::string channel_key(const std::string& in_channel) const override {
        return rtl433_options::frequency_key(in_channel);
    }

    // Capture tools older than the channel-control advert can't retune: channel and hop
    // changes are refused for them, and until an open says otherwise, instead of erroring
    // the source.
    virtual void set_channel(std::string in_channel, unsigned int in_transaction,
            configure_callback_t in_cb) override;
    virtual void set_channel_hop(double in_rate, std::vector<std::string> in_chans,
            bool in_shuffle, unsigned int in_offt, unsigned int in_transaction,
            configure_callback_t in_cb) override;
    virtual void set_channel_hop(double in_rate,
            std::shared_ptr<tracker_element_vector_string> in_chans,
            bool in_shuffle, unsigned int in_offt, unsigned int in_transaction,
            configure_callback_t in_cb) override;

protected:
    virtual void open_interface(std::string in_definition, unsigned int in_transaction,
            open_callback_t in_cb) override;
    virtual void connect_remote(std::string in_definition, kis_datasource* in_remote,
            const uuid& in_uuid, bool in_tcp, configure_callback_t in_cb) override;

    virtual bool channel_control_needs_advert() const override { return true; }

    // Hops are a frequency per minute or so, and the capture tool sends no hop report naming one
    virtual bool channel_unknown_while_hopping() const override { return true; }

    // Hopping is opt-in: a source hops by default only with min_hop_frequencies to hop between
    virtual bool hops_by_default() override;

    virtual std::string default_hop_rate() const override {
        return rtl433_options::default_hop_rate;
    }

private:
    // Refuses a channel change the capture tool can't make; true if it did
    bool refuse_channel_change(unsigned int in_transaction, const configure_callback_t& in_cb);

    // After an open: says once that the capture tool can't hop, if the definition asked it to
    void report_no_channel_control();

    // An open or remote connect callback that reports first; it runs with the source unlocked
    struct opened_cb {
        std::weak_ptr<kis_datasource_rtl433> source;
        open_callback_t cb;

        void operator()(unsigned int in_transaction, bool in_success, std::string in_msg) const;
    };

    open_callback_t wrap_opened(open_callback_t in_cb);
};

class datasource_rtl433_builder : public kis_datasource_builder {
public:
    datasource_rtl433_builder() :
        kis_datasource_builder() {
        register_fields();
        reserve_fields(NULL);
        initialize();
    }

    datasource_rtl433_builder(int in_id) :
        kis_datasource_builder(in_id) {
        register_fields();
        reserve_fields(NULL);
        initialize();
    }

    datasource_rtl433_builder(int in_id, std::shared_ptr<tracker_element_map> e) :
        kis_datasource_builder(in_id, e) {

        register_fields();
        reserve_fields(e);
        initialize();
    }

    virtual ~datasource_rtl433_builder() { }

    virtual shared_datasource build_datasource(shared_datasource_builder in_sh_this) override {
        return shared_datasource_rtl433(new kis_datasource_rtl433(in_sh_this));
    }

    virtual void initialize() override {
        set_source_type("rtl433");
        set_source_description("rtl_433 USB SDR");
        set_hw_share_group("rtlsdr");

        set_probe_capable(true);
        set_list_capable(true);
        set_local_capable(true);
        set_remote_capable(true);
        set_passive_capable(false);

        // When the capture tool advertises channel control (kis_datasource_rtl433)
        set_tune_capable(true);
        set_hop_capable(true);
        set_max_hop_rate(rtl433_options::max_hop_rate);
    }
};

#endif


