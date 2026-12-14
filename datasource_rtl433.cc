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
#include "kis_datasource.h"
#include "datasource_rtl433.h"
#include "datasourcetracker.h"
#include "messagebus.h"

#include <utility>

namespace {
    // Also while (re)opening, before the capture tool's open report says
    constexpr const char *no_chanctl_msg =
        "the rtl433 capture tool for this source can't change frequency: it is too old, "
        "or hasn't finished opening";
}

kis_datasource_rtl433::kis_datasource_rtl433(shared_datasource_builder in_builder) :
    kis_datasource(in_builder) {

    std::string devnum = munge_to_printable(get_definition_opt("device"));
    if (devnum != "") {
        set_int_source_cap_interface("rtl433usb#" + devnum);
    } else {
        set_int_source_cap_interface("rtl433usb");
    }

    set_int_source_hardware("rtlsdr");
    set_int_source_ipc_binary("kismet_cap_sdr_rtl433");
}

kis_datasource_rtl433::~kis_datasource_rtl433() {

}

void kis_datasource_rtl433::report_no_channel_control() {
    if (channel_control_available() || !definition_wants_hop())
        return;

    // Hopping off for every source (kismet.conf channel_hop=false): nothing asked to hop
    auto datasourcetracker = Globalreg::fetch_global_as<datasource_tracker>();
    if (datasourcetracker == nullptr || datasourcetracker->get_config_defaults() == nullptr ||
            !datasourcetracker->get_config_defaults()->get_hop())
        return;

    _MSG_ERROR("Source '{}' asks to hop, but its rtl433 capture tool is too old to change "
            "frequency; it stays on {}.  Update kismet_cap_sdr_rtl433 to hop.",
            get_source_name(), get_source_channel());
}

void kis_datasource_rtl433::opened_cb::operator()(unsigned int in_transaction, bool in_success,
        std::string in_msg) const {
    auto self = source.lock();

    if (in_success && self != nullptr)
        self->report_no_channel_control();

    if (cb != nullptr)
        cb(in_transaction, in_success, std::move(in_msg));
}

kis_datasource::open_callback_t kis_datasource_rtl433::wrap_opened(open_callback_t in_cb) {
    // An open waiting on a graceful close comes back through open_interface with it
    if (in_cb != nullptr && in_cb.target<opened_cb>() != nullptr)
        return in_cb;

    return opened_cb{std::static_pointer_cast<kis_datasource_rtl433>(shared_from_this()),
        std::move(in_cb)};
}

void kis_datasource_rtl433::open_interface(std::string in_definition, unsigned int in_transaction,
        open_callback_t in_cb) {
    kis_datasource::open_interface(std::move(in_definition), in_transaction,
            wrap_opened(std::move(in_cb)));
}

void kis_datasource_rtl433::connect_remote(std::string in_definition, kis_datasource* in_remote,
        const uuid& in_uuid, bool in_tcp, configure_callback_t in_cb) {
    kis_datasource::connect_remote(std::move(in_definition), in_remote, in_uuid, in_tcp,
            wrap_opened(std::move(in_cb)));
}

bool kis_datasource_rtl433::hops_by_default() {
    const auto chans = get_source_channels_vec_copy();

    // Nothing reported yet: the tracker decides once the open reports the channels
    if (chans.empty())
        return true;

    // Frequencies the device's tuner can't lock still count: only the capture tool knows the
    // tuner.  It never tunes them, says so, and stays on what it can tune.
    return rtl433_options::distinct_frequencies(chans) >= rtl433_options::min_hop_frequencies;
}

bool kis_datasource_rtl433::refuse_channel_change(unsigned int in_transaction,
        const configure_callback_t& in_cb) {
    // Also while not open: a tune sent to a capture tool still opening may be an old one's
    if (channel_control_available())
        return false;

    if (in_cb != nullptr)
        in_cb(in_transaction, false, no_chanctl_msg);

    return true;
}

void kis_datasource_rtl433::set_channel(std::string in_channel, unsigned int in_transaction,
        configure_callback_t in_cb) {
    if (refuse_channel_change(in_transaction, in_cb))
        return;

    kis_datasource::set_channel(in_channel, in_transaction, in_cb);
}

void kis_datasource_rtl433::set_channel_hop(double in_rate, std::vector<std::string> in_chans,
        bool in_shuffle, unsigned int in_offt, unsigned int in_transaction,
        configure_callback_t in_cb) {
    if (refuse_channel_change(in_transaction, in_cb))
        return;

    kis_datasource::set_channel_hop(in_rate, in_chans, in_shuffle, in_offt, in_transaction, in_cb);
}

void kis_datasource_rtl433::set_channel_hop(double in_rate,
        std::shared_ptr<tracker_element_vector_string> in_chans,
        bool in_shuffle, unsigned int in_offt, unsigned int in_transaction,
        configure_callback_t in_cb) {
    if (refuse_channel_change(in_transaction, in_cb))
        return;

    kis_datasource::set_channel_hop(in_rate, in_chans, in_shuffle, in_offt, in_transaction, in_cb);
}



