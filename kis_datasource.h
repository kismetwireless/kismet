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

#ifndef __DATASOURCE_H__
#define __DATASOURCE_H__

#include "config.h"

#include <atomic>
#include <functional>
#include <shared_mutex>
#include <vector>
#include <optional>

#include "datasource_channel_lock.h"
#include "datasource_def_override.h"
#include "globalregistry.h"
#include "kis_mutex.h"
#include "uuid.h"
#include "gpstracker.h"
#include "packet.h"
#include "devicetracker_component.h"
#include "packetchain.h"
#include "entrytracker.h"
#include "kis_external.h"
#include "kis_external_policy.h"
#include "timetracker.h"

#ifdef HAVE_PROTOBUF_CPP
#include "protobuf_cpp/kismet.pb.h"
#include "protobuf_cpp/datasource.pb.h"
#endif

#include "mpack/mpack.h"
#include "mpack/mpack_cpp.h"

// Builder class responsible for making an instance of this datasource
class kis_datasource_builder;
typedef std::shared_ptr<kis_datasource_builder> shared_datasource_builder;

// Auto-discovered interface
class kis_datasource_interface;
typedef std::shared_ptr<kis_datasource_interface> shared_interface;

// Simple keyed object derived from the low-level C protocol
class kis_datasource_cap_keyed_object;

class datasource_tracker;
class kis_datasource;

class kis_gps;

class kis_datasource_builder : public tracker_component {
public:
    kis_datasource_builder() :
        tracker_component(0) {
        register_fields();
        reserve_fields(NULL);
        initialize();
    }

    kis_datasource_builder(int in_id) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(NULL);
        initialize();
    }

    kis_datasource_builder(int in_id, std::shared_ptr<tracker_element_map> e) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(e);
        initialize();
    }

    virtual uint32_t get_signature() const override {
        return adler32_checksum("kis_datasource_builder");
    }

    virtual std::shared_ptr<tracker_element> clone_type() noexcept override {
        using this_t = typename std::remove_pointer<decltype(this)>::type;
        auto r = std::make_shared<this_t>();
        r->set_id(this->get_id());
        return r;
    }

    virtual ~kis_datasource_builder() { };

    virtual void initialize() { };

    // Build the actual data source; when subclassing this MUST fill in the prototype!
    // Due to semantics of shared_pointers we can't simply pass a 'this' sharedptr
    // to the instantiated datasource, so we need to take a pointer to ourselves
    // in the input.
    // Typical implementation:
    // return shared_datasource(new SomeKismetDatasource(globalreg, in_shared_builder));
    virtual std::shared_ptr<kis_datasource>
        build_datasource(std::shared_ptr<kis_datasource_builder> in_shared_builder) { return nullptr; };

    __Proxy(source_type, std::string, std::string, std::string, source_type);
    __Proxy(source_description, std::string, std::string, std::string, source_description);

    __Proxy(probe_capable, uint8_t, bool, bool, probe_capable);

    __Proxy(list_capable, uint8_t, bool, bool, list_capable);

    __Proxy(local_capable, uint8_t, bool, bool, local_capable);

    __Proxy(remote_capable, uint8_t, bool, bool, remote_capable);

    __Proxy(passive_capable, uint8_t, bool, bool, passive_capable);

    __Proxy(tune_capable, uint8_t, bool, bool, tune_capable);

    __Proxy(hop_capable, uint8_t, bool, bool, hop_capable);

    // Maximum hops per second, 0 for unlimited
    __Proxy(max_hop_rate, double, double, double, max_hop_rate);

    // Types whose capture tools can drive the same hardware ("wifi", "rtlsdr"); their listed
    // interfaces and sources with the same hardware id get the same hw_key.  Empty compares a
    // type only with itself.
    __Proxy(hw_share_group, std::string, std::string, std::string, hw_share_group);

    // True the first time it's called, so bad hardware ids are reported once per type per run
    bool claim_hw_id_warning() {
        return !hw_id_warned.exchange(true);
    }

protected:
    virtual void register_fields() override {
        tracker_component::register_fields();

        register_field("kismet.datasource.driver.type", "Type", &source_type);
        register_field("kismet.datasource.driver.description", "Description", &source_description);

        register_field("kismet.datasource.driver.probe_capable",
                "Datasource can automatically probe", &probe_capable);

        register_field("kismet.datasource.driver.probe_ipc",
                "Datasource requires IPC to probe", &probe_ipc);

        register_field("kismet.datasource.driver.list_capable",
                "Datasource can list interfaces", &list_capable);

        register_field("kismet.datasource.driver.list_ipc",
                "Datasource requires IPC to list interfaces", &list_ipc);

        register_field("kismet.datasource.driver.local_capable",
                "Datasource can support local interfaces", &local_capable);

        register_field("kismet.datasource.driver.local_ipc",
                "Datasource requires IPC for local interfaces", &local_ipc);

        register_field("kismet.datasource.driver.remote_capable",
                "Datasource can support remote interfaces", &remote_capable);

        register_field("kismet.datasource.driver.passive_capable",
                "Datasource can support passive interface-less data", &passive_capable);

        register_field("kismet.datasource.driver.tuning_capable",
                "Datasource can control channels", &tune_capable);

        register_field("kismet.datasource_driver.hop_capable",
                "Datasource can channel hop", &hop_capable);

        register_field("kismet.datasource.driver.max_hop_rate",
                "Maximum channel hop rate (hops/sec), 0 for unlimited", &max_hop_rate);

        register_field("kismet.datasource.driver.hw_share_group",
                "Group of types which can drive the same hardware", &hw_share_group);
    }

    virtual void reserve_fields(std::shared_ptr<tracker_element_map> e) override {
        tracker_component::reserve_fields(e);

        tracked_id = Globalreg::globalreg->entrytracker->register_field("kismet.datasource.type_driver",
                tracker_element_factory<tracker_element_map>(),
                "datasource driver handler");
    }

    int datasource_entity_id;

    std::shared_ptr<tracker_element_string> source_type;
    std::shared_ptr<tracker_element_string> source_description;
    std::shared_ptr<tracker_element_uint8> probe_capable;
    std::shared_ptr<tracker_element_uint8> probe_ipc;
    std::shared_ptr<tracker_element_uint8> list_capable;
    std::shared_ptr<tracker_element_uint8> list_ipc;
    std::shared_ptr<tracker_element_uint8> local_capable;
    std::shared_ptr<tracker_element_uint8> local_ipc;
    std::shared_ptr<tracker_element_uint8> remote_capable;
    std::shared_ptr<tracker_element_uint8> passive_capable;
    std::shared_ptr<tracker_element_uint8> tune_capable;
    std::shared_ptr<tracker_element_uint8> hop_capable;
    std::shared_ptr<tracker_element_double> max_hop_rate;
    std::shared_ptr<tracker_element_string> hw_share_group;

    std::atomic<bool> hw_id_warned{false};
};

// Channel change timing and hop sync, from the datasource's hop reports.  Times
// other than the totals cover the switches since the previous report.
class kis_datasource_hop_timing : public tracker_component {
public:
    kis_datasource_hop_timing() :
        tracker_component(0) {
        register_fields();
        reserve_fields(NULL);
    }

    kis_datasource_hop_timing(int in_id) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(NULL);
    }

    kis_datasource_hop_timing(int in_id, std::shared_ptr<tracker_element_map> e) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(e);
    }

    virtual uint32_t get_signature() const override {
        return adler32_checksum("kis_datasource_hop_timing");
    }

    virtual std::shared_ptr<tracker_element> clone_type() noexcept override {
        using this_t = typename std::remove_pointer<decltype(this)>::type;
        auto r = std::make_shared<this_t>();
        r->set_id(this->get_id());
        return r;
    }

    __Proxy(last_report, uint64_t, uint64_t, uint64_t, last_report);

    __Proxy(chan_switch_total, uint64_t, uint64_t, uint64_t, chan_switch_total);
    __Proxy(chan_switch_mean_us, uint32_t, uint32_t, uint32_t, chan_switch_mean_us);
    __Proxy(chan_switch_min_us, uint32_t, uint32_t, uint32_t, chan_switch_min_us);
    __Proxy(chan_switch_max_us, uint32_t, uint32_t, uint32_t, chan_switch_max_us);

    __Proxy(band_switch_known, uint8_t, bool, bool, band_switch_known);
    __Proxy(band_switch_total, uint64_t, uint64_t, uint64_t, band_switch_total);
    __Proxy(band_switch_mean_us, uint32_t, uint32_t, uint32_t, band_switch_mean_us);
    __Proxy(band_switch_min_us, uint32_t, uint32_t, uint32_t, band_switch_min_us);
    __Proxy(band_switch_max_us, uint32_t, uint32_t, uint32_t, band_switch_max_us);

    __Proxy(missed_slots, uint64_t, uint64_t, uint64_t, missed_slots);
    __Proxy(failed_switches, uint64_t, uint64_t, uint64_t, failed_switches);

    __Proxy(sync_state, std::string, std::string, std::string, sync_state);
    __Proxy(sync_err_us, uint32_t, uint32_t, uint32_t, sync_err_us);
    __Proxy(sync_offset_us, int64_t, int64_t, int64_t, sync_offset_us);
    __Proxy(sync_drift_ppb, int32_t, int32_t, int32_t, sync_drift_ppb);

protected:
    virtual void register_fields() override {
        tracker_component::register_fields();

        register_field("kismet.datasource.hop_timing.last_report",
                "time of the last hop timing report", &last_report);

        register_field("kismet.datasource.hop_timing.chan_switch_total",
                "channel switches, total", &chan_switch_total);
        register_field("kismet.datasource.hop_timing.chan_switch_mean_us",
                "mean channel switch time, us", &chan_switch_mean_us);
        register_field("kismet.datasource.hop_timing.chan_switch_min_us",
                "shortest channel switch time, us", &chan_switch_min_us);
        register_field("kismet.datasource.hop_timing.chan_switch_max_us",
                "longest channel switch time, us", &chan_switch_max_us);

        register_field("kismet.datasource.hop_timing.band_switch_known",
                "source reports band switches apart from channel switches", &band_switch_known);
        register_field("kismet.datasource.hop_timing.band_switch_total",
                "band switches, total", &band_switch_total);
        register_field("kismet.datasource.hop_timing.band_switch_mean_us",
                "mean band switch time, us", &band_switch_mean_us);
        register_field("kismet.datasource.hop_timing.band_switch_min_us",
                "shortest band switch time, us", &band_switch_min_us);
        register_field("kismet.datasource.hop_timing.band_switch_max_us",
                "longest band switch time, us", &band_switch_max_us);

        register_field("kismet.datasource.hop_timing.missed_slots",
                "hop slots skipped because a switch ran late, total", &missed_slots);
        register_field("kismet.datasource.hop_timing.failed_switches",
                "channel switches which failed, total", &failed_switches);

        register_field("kismet.datasource.hop_timing.sync_state",
                "hop sync: off, local (own clock), or synced", &sync_state);
        register_field("kismet.datasource.hop_timing.sync_err_us",
                "hop sync error bound, us", &sync_err_us);
        register_field("kismet.datasource.hop_timing.sync_offset_us",
                "server clock minus datasource clock, us", &sync_offset_us);
        register_field("kismet.datasource.hop_timing.sync_drift_ppb",
                "datasource clock drift against the server, ppb", &sync_drift_ppb);
    }

    std::shared_ptr<tracker_element_uint64> last_report;

    std::shared_ptr<tracker_element_uint64> chan_switch_total;
    std::shared_ptr<tracker_element_uint32> chan_switch_mean_us;
    std::shared_ptr<tracker_element_uint32> chan_switch_min_us;
    std::shared_ptr<tracker_element_uint32> chan_switch_max_us;

    std::shared_ptr<tracker_element_uint8> band_switch_known;
    std::shared_ptr<tracker_element_uint64> band_switch_total;
    std::shared_ptr<tracker_element_uint32> band_switch_mean_us;
    std::shared_ptr<tracker_element_uint32> band_switch_min_us;
    std::shared_ptr<tracker_element_uint32> band_switch_max_us;

    std::shared_ptr<tracker_element_uint64> missed_slots;
    std::shared_ptr<tracker_element_uint64> failed_switches;

    std::shared_ptr<tracker_element_string> sync_state;
    std::shared_ptr<tracker_element_uint32> sync_err_us;
    std::shared_ptr<tracker_element_int64> sync_offset_us;
    std::shared_ptr<tracker_element_int32> sync_drift_ppb;
};


class kis_datasource : public tracker_component, public kis_external_interface {
public:
    kis_datasource(shared_datasource_builder in_builder);

    kis_datasource() :
        tracker_component(0),
        kis_external_interface() {
        error_timer_id = -1;
        ping_timer_id = -1;
        register_fields();
        reserve_fields(NULL);
        make_packet_rrds();
    }

    kis_datasource(int in_id) :
        tracker_component(in_id),
        kis_external_interface() {
        error_timer_id = -1;
        ping_timer_id = -1;
        register_fields();
        reserve_fields(NULL);
        make_packet_rrds();
    }

    kis_datasource(int in_id, std::shared_ptr<tracker_element_map> e) :
        tracker_component(in_id),
        kis_external_interface() {
        error_timer_id = -1;
        ping_timer_id = -1;
        register_fields();
        reserve_fields(e);
        sync_field_copies();
        make_packet_rrds();
    }

    virtual ~kis_datasource();

    virtual uint32_t get_signature() const override {
        return adler32_checksum("kis_datasource");
    }

    // Fetch default per-source options.  These override the global defaults,
    // but are overridden by specific commands inside the definition.
    //
    // To override a default, return a string for that option; to ignore an
    // opportunity to override, return an empty string.
    virtual std::string override_default_option(std::string in_opt __attribute__((unused))) {
        return "";
    }

    // The frequencies a channel covers, in kHz, for a source type which knows them, such
    // as an SDR taking in a wide channel.  Called with the source locked; it must not lock
    // the source or block.
    virtual bool channel_span(const std::string& in_channel __attribute__((unused)),
            double& low_khz __attribute__((unused)),
            double& high_khz __attribute__((unused))) {
        return false;
    }

    // What a channel string is compared by when the open merges the reported, channel=,
    // channels=, add_channels= and block_channels= lists: two channels with equal keys are one.
    // By default the text in any case.  Called with the source locked; it must be pure (no
    // locks, no tracker access).
    virtual std::string channel_key(const std::string& in_channel) const;

    // Whether the tracker's "could not connect remote source" line for this reason is due, and
    // how many it held back: limited once a minute across the remote's reconnects, as the
    // source's own error lines.  Never due when this connect's failure was already logged
    // (or held) by the source's own error line.  Takes ext_mutex.
    std::optional<uint64_t> remote_connect_error_due(const std::string& in_reason);

    // A channel named as a frequency, such as 433.92MHz, 1090MHz or 915000kHz, in kHz;
    // 0 if it isn't one
    static double channel_frequency_khz(const std::string& in_channel);

    // The type can change channel, and, for a type that needs it, the capture tool of the
    // last open said it takes channel changes (OPENREPORT channel control)
    bool channel_control_available() {
        auto builder = get_source_builder();

        return builder != nullptr && builder->get_tune_capable() &&
            (!channel_control_needs_advert() || helper_chanctl);
    }

    // channel_hop= when the definition sets none
    virtual bool hops_by_default() { return true; }

    // channel_hoprate= when the definition sets none; empty for the tracker's default
    virtual std::string default_hop_rate() const { return {}; }

    bool definition_wants_hop() {
        return get_definition_opt_bool("channel_hop", hops_by_default());
    }

    // Running, and channel_control_available() at the last open
    __ProxyGetM(source_channel_control, uint8_t, bool, source_channel_control, data_mutex);

    // Async command API
    // All commands to change non-local state are asynchronous.  Failure, success,
    // and state change will not be known until the command completes.
    // To marshal this, all commands take a transaction id (arbitrary number provided
    // by the caller) and a callback function.  If the function exists, it is called
    // when the command completes.

    // 'List' callback - called with caller-supplied transaction id and contents,
    // if any, of the interface list command
    typedef std::function<void (std::shared_ptr<kis_datasource> src,
            unsigned int, std::vector<shared_interface>)> list_callback_t;

    // List all interfaces this source can support
    virtual void list_interfaces(unsigned int in_transaction, list_callback_t in_cb);

    // 'Probe' callback - called with caller-supplied transaction id and success
    // or failure of the probe command and string message of any additional
    // information if there was a MESSAGE key in the PROBERESP or if there was a
    // local communications error.
    typedef std::function<void (unsigned int, bool, std::string)> probe_callback_t;

    // Probe to determine if a specific interface is supported by this source
    virtual void probe_interface(std::string in_definition, unsigned int in_transaction,
            probe_callback_t in_cb);

    // The helper's probe response named the hardware, so it found the device, even
    // if it declined it
    bool get_probe_found_hardware() { return probe_found_hardware; }

    // 'Open' callback - called with the caller-supplied transaction id,
    // success (or not) of open command, and a string message of any failure
    // data if there was a MESSAGE key in the OPENRESP or there was a
    // local communications error.
    typedef std::function<void (unsigned int, bool, std::string)> open_callback_t;

    // Open an interface defined by in_definition
    virtual void open_interface(std::string in_definition, unsigned int in_transaction,
            open_callback_t in_cb);

    // 'Configure' callback - called when a configure-related command such as
    // channel set, hop set, etc is performed.  Returns the caller-supplied
    // transaction id, success, std::string message (if any) related to a failure
    typedef std::function<void (unsigned int, bool, std::string)> configure_callback_t;

    // Lock to a specific channel and stop hopping
    virtual void set_channel(std::string in_channel, unsigned int in_transaction,
            configure_callback_t in_cb);

    // Send the hop pattern or the fixed channel the source had again.  A capture tool
    // started by a new open sits on one channel until it's told to hop, so anything that
    // re-opens a source (the open_source API, a plugin) calls this after a successful open.
    // The last channel or hop pattern the source was told and accepted comes back first.
    // Without one, a source whose hopping was never decided (its first open failed, or a hop
    // option was overridden since) gets that done now, as a first open would.
    void reapply_channel_config();

    // A copy of the last channel or hop pattern the source was told and accepted; takes
    // ext_mutex
    datasource_channel_lock::request get_channel_request();

    // Just the kind of that request; takes ext_mutex
    datasource_channel_lock::kind get_channel_request_kind();

    // A remote reconnecting restores its channel instead of being split again; takes ext_mutex
    bool restores_channel_on_reconnect();

    // Sends the saved hop pattern again as a restore (its refusals count toward dropping it),
    // at in_offset or its own offset; false, sending nothing, when there is no hop pattern to
    // restore (none saved, no channel control, or dropped now).  Takes ext_mutex.
    bool restore_hop_request(std::optional<unsigned int> in_offset);

    // Set by the tracker once it has decided hopping for this source while it ran
    void set_hop_calculated() { hop_calculated = true; }

    // Override one source-definition option, to take effect on the NEXT open.
    // Public wrapper over the protected update_source_definition()
    // so a web route can reach it.
    //
    // This does not affect a running source, and that is not a limitation to
    // work around -- it is the whole reason the option exists separately from
    // set_channel(). Options like celldiag's `mask=` are applied by a LOG_CONFIG
    // handshake to the modem at bring-up, on the same DIAG fd the capture thread
    // is blocked reading; re-issuing one at runtime from the framework's command
    // thread is what celldiag declines. The source really does go down and come
    // back.
    //
    // The correct sequence is close_source -> override -> open_source, and the
    // close is first: the route that reaches this setter refuses a running
    // source (datasourcetracker.cc), so "override -> close_source ->
    // open_source" fails on its first call.
    //
    // The override is STICKY: parse_source_definition() folds
    // source_override_opts over the parsed definition on every open, so an
    // operator's choice survives subsequent reopens (including retry reopens)
    // rather than silently reverting to the definition the source started with,
    // until update_definition's "clear" list drops it
    // (apply_source_definition_overrides).
    virtual void set_source_definition_override(const std::string& in_key,
            const std::string& in_data) {
        update_source_definition(in_key, in_data);
    }

    struct definition_override_update {
        // False when the source was running or opening: nothing changed
        bool applied = false;
        // Keys without an override are skipped, a no-op
        std::vector<datasource_def_override::cleared> cleared;
    };

    // update_definition as one step under ext_mutex (then data_mutex): refuse a running or
    // opening source, drop the overrides of in_clear's keys (lowercased; an empty list drops every
    // one; nullopt clears nothing), then set in_set's.  A cleared key reverts to its value
    // from before the override (the configured one, or the remote helper's own), or leaves the
    // definition if it had none.  The stored definition is written again; all of it takes
    // effect on the next open.  Returns what each cleared key reverted to, for the caller to
    // log after the locks are released.
    definition_override_update apply_source_definition_overrides(
            const std::optional<std::vector<std::string>>& in_clear,
            const std::map<std::string, std::string>& in_set);

    // The keys with an override, sorted
    std::vector<std::string> get_source_definition_overrides();

    // Set the channel hop rate and list of channels to hop on, using a string vector
    virtual void set_channel_hop(double in_rate, std::vector<std::string> in_chans,
            bool in_shuffle, unsigned int in_offt, unsigned int in_transaction,
            configure_callback_t in_cb);
    // Set the channel hop rate using a tracker_element vector object
    virtual void set_channel_hop(double in_rate,
            std::shared_ptr<tracker_element_vector_string> in_chans,
            bool in_shuffle, unsigned int in_offt, unsigned int in_transaction,
            configure_callback_t in_cb);
    // Set just the channel hop rate; internally this is the same as setting a
    // hop+vector but we simplify the API for callers
    virtual void set_channel_hop_rate(double in_rate, unsigned int in_transaction,
            configure_callback_t in_cb);
    // Set just the hop channels; internally this is the same as setting a
    // hop+vector but we simplify the API for callers
    virtual void set_channel_hop_list(std::vector<std::string> in_chans,
            unsigned int in_transaction, configure_callback_t in_cb);


    // Instantiate from an incoming remote; caller must then assign tcpsocket or callbacks and trigger
    // a datasource open
    virtual void connect_remote(std::string in_definition, kis_datasource* in_remote,
            const uuid& uuid, bool in_tcp, configure_callback_t in_cb);

    // close the source
    // This must be called from either our own strand async functions, or fully
    // outside of ANY strand.
    //
    // See close_source_async for closing a source safely from another strand, like
    // datasourcetracker probing
    //
    // Cancels any current activity (probe, open, pending commands) and sends a
    // terminate command to the capture binary.
    // Closing sends a failure result to any pending async commands
    // Closes an active source, and is called during the normal source shutdown
    // process in case of an error.  Closed sources may automatically re-open if
    // the retry option is configured.
    virtual void close_source();

    // Perform an adync close of a source and perform a callback when done.  This can be
    // called from another strand, it will not block & will initiate a stranded event
    // which calls the provided cb at completion.
    virtual void close_source_async(std::function<void (void)> cb);


    // Closes a source at the user's request.  The error retry is disabled, so the source
    // stays closed until re-opened; remote sources re-open when the remote reconnects.
    virtual void stop_source();

    // Disables a source
    // Closes the source, marks it in error, and disables the error retry.  Disabled sources
    // stay closed, and remote reconnects are refused, until the source is re-opened.
    virtual void disable_source();

    // A source that failed before its capture tool reported a UUID gets a time UUID, as
    // passive sources do, so two of them don't both take the zero UUID.  It is provisional:
    // the UUID the capture tool reports on the next successful open replaces it.
    void assign_provisional_uuid();

    // How long a capture tool gets to answer the first ping before the list, probe or
    // open waiting on it fails
    static constexpr unsigned int handshake_timeout_s = 15;

    // How long a capture tool gets to answer a command.  An open gets longer: firmware
    // uploads and SDR device setup can take tens of seconds.
    static constexpr unsigned int command_timeout_s = 30;
    static constexpr unsigned int open_command_timeout_s = 60;

    // An open callback's reason when a newer remote connection took the source over: not a
    // failure of the source, so the tracker doesn't log it
    static constexpr const char *open_replaced_reason = "replaced by a newer remote capture connection";

    // Graceful close.  A capture binary that advertises a close grace in
    // its OPENREPORT is closed with a CLOSEREQ instead of a plain pipe close:
    // it finishes its own teardown and exits, and anything it sends meanwhile
    // (end-of-capture records) is still processed.  Its EOF completes the close
    // cleanly; if it has not closed by the grace plus a margin, it is closed
    // the plain way.
    static constexpr unsigned int graceful_close_max_ms = 10000;
    static constexpr unsigned int graceful_close_margin_ms = 1000;

    bool get_graceful_close_pending() const { return graceful_close_pending.load(); }

    // How long a caller should wait for this source's pending graceful close
    // before giving up on it; 0 when none is pending.
    unsigned int get_graceful_close_wait_ms() const;

    // Give up on a pending graceful close and close the source the plain way.
    void abort_graceful_close(const std::string& in_reason);
    bool get_source_disabled() const {
        return source_disabled.load();
    }

    void clear_source_disabled() {
        if (source_disabled.exchange(false))
            set_int_source_error_reason("");
    }


    // Pauses a source
    // Paused sources remain open, but discard any packts
    virtual void pause_source();

    // Resumes a source
    virtual void resume_source();


    // Get an option from the definition
    virtual bool has_definition_opt(const std::string& in_opt);
    virtual std::string get_definition_opt(std::string in_opt);
    virtual bool get_definition_opt_bool(std::string in_opt, bool in_default);
    virtual double get_definition_opt_double(std::string in_opt, double in_default);


    // Kismet-only variables can be set realtime, they have no capture-binary
    // equivalents and are only used for tracking purposes in the Kismet server
    // Names come from definitions, REST clients and remote peers; stored as the API and
    // messages show them (config_definition_display).  Never a lookup key.
    __ProxyGetM(source_name, std::string, std::string, source_name, data_mutex);
    void set_source_name(const std::string& in);

    // The packet path reads the uuid for every packet (logs, phys), so it reads a copy under
    // its own lock, which is never held while the source is serialized.  Setting it also
    // sets the source key.
    uuid get_source_uuid() const {
        std::shared_lock<std::shared_mutex> lk(source_uuid_copy_mutex);
        return source_uuid_copy;
    }
    shared_tracker_element get_tracker_source_uuid() {
        kis_shared_lock<kis_recursive_shared_mutex> lk(data_mutex, __func__);
        return source_uuid;
    }
    void set_source_uuid(const uuid& in);

    // Source key is a checksum of the uuid for us to do fast indexing.  The packet path reads
    // it for every device a packet updates, so it reads a copy without data_mutex.
    uint32_t get_source_key() const {
        return source_key_value.load(std::memory_order_relaxed);
    }
    void set_source_key(uint32_t in) {
        kis_lock_guard<kis_recursive_shared_mutex> lk(data_mutex, __func__);
        set_tracker_value<uint32_t>(source_key, in);
        source_key_value.store(in, std::memory_order_relaxed);
    }

    // Prototype/driver definition
    __ProxyTrackableM(source_builder, kis_datasource_builder, source_builder, data_mutex);

    // Read-only access to the source state; this mirrors the state in the capture
    // binary. Set commands queue a command to the binary and then update as
    // they complete.
    // The full definition, secrets included, for opening the source.  The tracked
    // (exported) definition has password-like options redacted.
    std::string get_source_definition() {
        kis_shared_lock<kis_recursive_shared_mutex> lk(data_mutex, __func__);
        return source_definition_raw;
    }
    std::string get_source_definition_redacted() {
        kis_shared_lock<kis_recursive_shared_mutex> lk(data_mutex, __func__);
        return get_tracker_value<std::string>(source_definition);
    }

    static bool is_secret_definition_opt(const std::string& in_key);
    static std::string redact_source_definition(const std::string& in_definition);
    // The interface from the definition and the one the capture tool reports, as the API, logs
    // and messages show them (config_definition_display)
    __ProxyGetM(source_interface, std::string, std::string, source_interface, data_mutex);
    __ProxyGetM(source_cap_interface, std::string, std::string, source_cap_interface, data_mutex);

    // As written and as reported, for opening the source and matching listed interfaces
    std::string get_source_interface_raw() {
        kis_shared_lock<kis_recursive_shared_mutex> lk(data_mutex, __func__);
        return source_interface_raw;
    }
    std::string get_source_cap_interface_raw() {
        kis_shared_lock<kis_recursive_shared_mutex> lk(data_mutex, __func__);
        return source_cap_interface_raw;
    }

    __ProxyGetM(source_hardware, std::string, std::string, source_hardware, data_mutex);

    // The hardware key of a running local source, as on its listed interfaces; empty when the
    // capture tool sent no hardware id, while not running, and for remote sources
    __ProxyGetM(source_hw_key, std::string, std::string, source_hw_key, data_mutex);

    // The key from the last open, kept after the source stops; empty if it never had one
    std::string get_source_last_hw_key() {
        kis_shared_lock<kis_recursive_shared_mutex> lk(data_mutex, __func__);
        return source_last_hw_key;
    }

    // hopgroup= name, and how the source is hopping with the rest of its group; the
    // state is set by the datasource tracker
    __ProxyGetM(source_hop_group, std::string, std::string, source_hop_group, data_mutex);
    __ProxyM(source_hop_group_state, std::string, std::string, std::string,
            source_hop_group_state, data_mutex);

    bool get_hop_sync() const { return hop_sync; }

    // How long a helper gets to ask for the time after being told to sync; older helpers
    // never ask, and hop on their own clock
    static constexpr time_t helper_sync_timeout_s = 10;

    bool get_helper_synced() const { return helper_synced; }
    bool get_helper_not_syncing() const;

    __ProxyGetM(source_dlt, uint32_t, uint32_t, source_dlt, data_mutex);

    // Copies of the channel lists, which change under data_mutex
    std::vector<std::string> get_source_channels_vec_copy();
    std::vector<std::string> get_source_hop_vec_copy();
    std::shared_ptr<tracker_element_vector_string> get_source_hop_vec();


    // Any alert state passed from the driver we want to be able to consistently
    // report to the user
    __ProxyGetM(source_warning, std::string, std::string, source_warning, data_mutex);

    __ProxyGetM(source_hopping, uint8_t, bool, source_hopping, data_mutex);
    __ProxyGetM(source_channel, std::string, std::string, source_channel, data_mutex);
    __ProxyGetM(source_hop_rate, double, double, source_hop_rate, data_mutex);
    __ProxyGetM(source_split_hop, uint8_t, bool, source_hop_split, data_mutex);
    __ProxyGetM(source_hop_offset, uint32_t, uint32_t, source_hop_offset, data_mutex);
    __ProxyGetM(source_hop_shuffle, uint8_t, bool, source_hop_shuffle, data_mutex);
    __ProxyGetM(source_hop_shuffle_skip, uint32_t, uint32_t, source_hop_shuffle_skip, data_mutex);

    __ProxyGetM(source_running, uint8_t, bool, source_running, data_mutex);

    __ProxyGetM(source_remote, uint8_t, bool, source_remote, data_mutex);
    __ProxyGetM(source_passive, uint8_t, bool, source_passive, data_mutex);

    __ProxyM(source_num_packets, uint64_t, uint64_t, uint64_t, source_num_packets, data_mutex);
    __ProxyIncDecAtomic(source_num_packets, uint64_t, uint64_t, source_num_packets);

    __ProxyM(source_num_error_packets, uint64_t, uint64_t, uint64_t, source_num_error_packets, data_mutex);
    __ProxyIncDecAtomic(source_num_error_packets, uint64_t, uint64_t, source_num_error_packets);

    __ProxyM(source_num_chanswitch_packets, uint64_t, uint64_t, uint64_t,
            source_num_chanswitch_packets, data_mutex);
    __ProxyIncDecAtomic(source_num_chanswitch_packets, uint64_t, uint64_t,
            source_num_chanswitch_packets);

    __ProxyM(source_num_filtered_packets, uint64_t, uint64_t, uint64_t, source_num_filtered_packets, data_mutex);
    __ProxyIncDecAtomic(source_num_filtered_packets, uint64_t, uint64_t, source_num_filtered_packets);

    __ProxyM(source_num_dropped_packets, uint64_t, uint64_t, uint64_t, source_num_dropped_packets, data_mutex);
    __ProxyIncDecAtomic(source_num_dropped_packets, uint64_t, uint64_t, source_num_dropped_packets);

    __ProxyDynamicTrackableM(source_packet_rrd, kis_tracked_rrd<>,
            packet_rate_rrd, packet_rate_rrd_id, data_mutex);

    __ProxyDynamicTrackableM(source_packet_size_rrd, kis_tracked_rrd<>,
            packet_size_rrd, packet_size_rrd_id, data_mutex);

    // IPC binary name, if any
    __ProxyGetM(source_ipc_binary, std::string, std::string, source_ipc_binary, data_mutex);
    // IPC channel pid, if any
    __ProxyGetM(source_ipc_pid, int64_t, pid_t, source_ipc_pid, data_mutex);

    // datasource version
    __ProxyGetM(datasource_version, std::string, std::string, datasource_version, data_mutex);

    // Retry API - do we try to re-open when there's a problem?
    __ProxyGetM(source_error, uint8_t, bool, source_error, data_mutex);
    __ProxyM(source_retry, uint8_t, bool, bool, source_retry, data_mutex);
    __ProxyGetM(source_retry_attempts, uint32_t, uint32_t, source_retry_attempts, data_mutex);

    __Proxy(source_number, uint64_t, uint64_t, uint64_t, source_number);

    // Checked for every packet; read from a copy without data_mutex, like source_key
    bool get_source_paused() const {
        return source_paused_value.load(std::memory_order_relaxed);
    }
    void set_source_paused(bool in) {
        kis_lock_guard<kis_recursive_shared_mutex> lk(data_mutex, __func__);
        set_tracker_value<uint8_t>(source_paused, in);
        source_paused_value.store(in, std::memory_order_relaxed);
    }


    // Random metadata
    __ProxyM(source_info_antenna_type, std::string, std::string, std::string, source_info_antenna_type, data_mutex);
    __ProxyM(source_info_antenna_gain, double, double, double, source_info_antenna_gain, data_mutex);
    __ProxyM(source_info_antenna_orientation, double, double, double, source_info_antenna_orientation, data_mutex);
    __ProxyM(source_info_antenna_beamwidth, double, double, double, source_info_antenna_beamwidth, data_mutex);
    __ProxyM(source_info_amp_type, std::string, std::string, std::string, source_info_amp_type, data_mutex);
    __ProxyM(source_info_amp_gain, double, double, double, source_info_amp_gain, data_mutex);

    // Overridden linktype; checked for every packet, read from a copy like source_key
    uint32_t get_source_override_linktype() const {
        return source_override_linktype_value.load(std::memory_order_relaxed);
    }
protected:
    void set_int_source_override_linktype(unsigned int in) {
        kis_lock_guard<kis_recursive_shared_mutex> lk(data_mutex, __func__);
        set_tracker_value<uint32_t>(source_override_linktype, in);
        source_override_linktype_value.store(in, std::memory_order_relaxed);
    }
public:

    __ProxyGetM(source_error_reason, std::string, std::string, source_error_reason, data_mutex);


    // Perform a checksum on a packet after it's decapsulated; this is always
    // called; a source should override it and check flags in the source
    // definition to see if it should be checksummed
    //
    // Additional checksum data (like FCS frames) will be in the packet
    // from the DLT decoders.
    //
    // Checksum functions should flag the packet as invalid directly via some
    // method recognized by the device categorization stage
    virtual void checksum_packet(std::shared_ptr<kis_packet> in_pack __attribute__((unused)),
            std::shared_ptr<kis_datachunk> in_data __attribute__((unused)),
            uint8_t *fcs_data __attribute__((unused)),
            size_t fcs_len __attribute__((unused))) { return; }

    // Serializers read the source under data_mutex, shared, from pre_ to post_serialize; nothing
    // is changed here, since several can serialize the source at once
    virtual void pre_serialize() override {
        data_mutex.lock_shared();
    }

    virtual void post_serialize() override {
        data_mutex.unlock_shared();
    }

    static std::string event_datasource_error() { return "DATASOURCE_ERROR"; }
    static std::string event_datasource_opened() { return "DATASOURCE_OPENED"; }
    static std::string event_datasource_closed() { return "DATASOURCE_CLOSED"; }
    static std::string event_datasource_paused() { return "DATASOURCE_PAUSED"; }
    static std::string event_datasource_resumed() { return "DATASOURCE_RESUMED"; }

    // What the data layer of a report held
    enum class rx_content : uint8_t {
        frame,
        error,
        ignore,
    };

#ifdef HAVE_PROTOBUF_CPP
    // Manipulate incoming packet data before it is inserted into the base packet; Subclasses can use
    // this to modify the data before it hits the linkframe to minimize copy overhead.  When replacing
    // this function, replacements MUST implement the full timestamp, RRD update, etc found in the
    // base function.
    virtual rx_content handle_rx_datalayer_v2(std::shared_ptr<kis_packet> packet,
            const KismetDatasource::SubPacket& report);

    // Manipulate incoming packet json before it is inserted into the base packet; Subclasses can use
    // this to modify the json before it hits the jsoninfo buffer
    virtual void handle_rx_jsonlayer_v2(std::shared_ptr<kis_packet> packet,
            const KismetDatasource::SubJson& report);
#endif

    // Manipulate incoming packet data before it is inserted into the base packet; Subclasses can use
    // this to modify the data before it hits the linkframe to minimize copy overhead.  When replacing
    // this function, replacements MUST implement the full timestamp, RRD update, etc found in the
    // base function.
    virtual rx_content handle_rx_datalayer_v3(std::shared_ptr<kis_packet> packet,
            mpack_node_t& root, mpack_tree_t *tree);

    // Manipulate incoming packet json before it is inserted into the base packet; Subclasses can use
    // this to modify the json before it hits the jsoninfo buffer
    virtual void handle_rx_jsonlayer_v3(std::shared_ptr<kis_packet> packet,
            mpack_node_t& root, mpack_tree_t *tree);

    // Manipulate and insert the decapsulated data into a packet.  Return frame when the datachunk
    // holds the frame (set packet->error as well to keep a bad frame for logging), error when the
    // content is malformed and is only counted, and ignore when the content isn't a frame at all
    virtual rx_content handle_rx_data_content(kis_packet *packet,
            kis_datachunk *datachunk, const uint8_t *content, size_t content_sz);

    // Handle injecting packets into the packet chain after the data report has been received
    // and processed.  Subclasses can override this to manipulate packet content.
    virtual void handle_rx_packet(std::shared_ptr<kis_packet> packet);

    // Source error; sets error state, fails all pending function callbacks,
    // shuts down the buffer and ipc, and initiates retry if we retry errors
    virtual void handle_error(const std::string& in_reason) override;

    // Manage a specific GPS linked to this datasource (metagps, etc)
    virtual void set_device_gps(std::shared_ptr<kis_gps> in_gps);
    virtual void clear_device_gps();

    // Attach the GPS named by metagps=, or create a meta GPS of that name; two sources naming
    // the same new one at once get the same GPS.  False, attaching nothing and with the reason
    // to refuse the source in out_reason, when there is no such GPS and the name isn't a
    // kis_gps::valid_name (metagps_refused: it would go into the new GPS definition, where a
    // quoted comma adds options), or when the meta GPS can't be created.  The caller reports
    // out_reason once its locks are released.
    bool attach_meta_gps(std::string& out_reason);
    static constexpr auto metagps_refused =
        "metagps= is not a usable GPS name (letters, digits, '-', '_' and '.', at most 64)";

    // The GPS stamped on packets that carry none, copied under ext_mutex: a remote reconnect
    // replaces or clears it from another thread
    std::shared_ptr<kis_gps> get_device_gps();

    // A new connection drops the capture tool error the last one kept
    virtual void attach_io(std::shared_ptr<kis_external_io> io) override;
    virtual bool attach_tcp_socket(tcp::socket& socket) override;

    // A remote source closes on these with the one rate limited line from handle_error;
    // local helpers log as the base interface does
    virtual void handle_frame_error(kis_external_frame_error in_error, size_t in_data_sz) override;
    virtual void handle_peer_error(kis_external_peer_error in_error, std::string_view in_line,
            const std::string& in_reason) override;

protected:
    // A bad report: closes a remote source the same way; a local helper's is logged and skipped
    void handle_bad_report(const std::string& in_reason);

    std::shared_ptr<gps_tracker> gpstracker;

    // Mutex for the tracked fields: shared to read (serializers, getters), exclusive to change
    // any of them, including through the field objects themselves.  Devices serialize the
    // source through their seen-by alias while locked, so the order is device lock, then
    // data_mutex; ext_mutex and the datasource tracker's lock also come before it.  With
    // data_mutex held, never take a device, device list, ext_mutex or another source's
    // data_mutex, and never log or deliver messages.
    kis_recursive_shared_mutex data_mutex;


    // Raised by a frame of a connection, only that connection closes
    virtual void close_external() override;
    virtual void close_external_impl() override;

    virtual void close_external_if_io(const std::shared_ptr<kis_external_io>& in_io) override;

    // The source name and address, for log lines about the peer
    virtual std::string external_peer_name() override;
    std::string external_peer_address();

    // A remote source's SHUTDOWN closes it with the reason in the handle_error line alone
    virtual void handle_packet_shutdown_v3(uint32_t in_seqno, uint16_t code,
            const std::string_view& in_content) override;

    // A capture tool's ERROR: logged (gated and limited), and kept as the reason if the
    // connection ends soon after; no change to the source's state.  No ext_mutex on this path.
    virtual void handle_helper_error(const std::string& in_text) override;
    virtual std::string close_reason(const std::string& in_transport) override;

    // This connection's capture tool errors; reset per connection, before its reads start
    kis_helper_error_slot helper_errors;
#ifdef HAVE_PROTOBUF_CPP
    virtual void handle_packet_shutdown(uint32_t in_seqno, const std::string_view& in_content) override;
#endif

    // Send the CLOSEREQ if the capture binary supports it; true if a graceful
    // close is now pending (including one that already was), false if the
    // caller must close the plain way.
    bool begin_graceful_close();

    // The grace the capture binary advertised in its last OPENREPORT; 0 = none
    std::atomic<unsigned int> close_grace_ms{0};
    std::atomic<bool> graceful_close_pending{false};
    int graceful_close_timer_id{-1};
    // Bumped each time the grace timer is cancelled, so a callback already running
    // when it was cancelled leaves a newer close alone; guarded by ext_mutex
    uint64_t graceful_close_gen{0};

    // ext_mutex held.  Only cancels: remove_timer() waits for a running callback,
    // and the callback takes ext_mutex
    void cancel_graceful_close_timer();

    // With only_gen, abort only the graceful close that grace timer belongs to
    void abort_graceful_close(const std::string& in_reason, const uint64_t *only_gen);

    // With only_io, close only if that is still the connection; a close posted to
    // the strand of a failed connection must leave a newer open's connection alone
    void close_external_impl(const std::shared_ptr<kis_external_io> *only_io);

    // close_external() on the current connection, whatever thread asks
    void close_external_current();

    // ext_mutex is held through handle_error, as the ping timer and the handshake deadline do,
    // so a connection installed meanwhile (a remote taking the source over) is neither failed
    // nor closed; the callbacks handle_error fails are posted
    virtual void fail_connection(const std::shared_ptr<kis_external_io>& in_io,
            const std::string& in_reason) override;

    // An open requested while a graceful close was still finishing -- the web
    // UI's close -> open restart.  It runs once the close completes, so the old
    // capture binary's end-of-capture records are not cut off and a late event
    // from it can never land on the new one.  Called with nullopt to run the
    // open, or a reason to fail it (Kismet is shutting down, a remote took the
    // source over) -- never dropped, or its caller waits forever.
    std::function<void (std::optional<std::string>)> pending_open;

    // A local open waiting for the previous capture tool to be gone, which may still hold the
    // device after its close: the IPC tracker calls back once it is reaped, or once its kill
    // deadline has passed.  At most one waits; a newer open takes its place and the older one
    // is failed as replaced.  Run with nullopt, or failed with the reason; ext_mutex
    std::function<void (std::optional<std::string>)> exit_wait_open;
    // Bumped per wait and when the parked open is taken, so a stale callback does nothing; the
    // launch being waited for, and the last one waited out so a re-entered open launches even
    // if that one is still running; ext_mutex
    uint64_t exit_wait_gen{0};
    kis_ipc_child_id exit_wait_child;
    uint64_t exit_waited_gen{0};

    // ext_mutex held by lock.  Parks the open until the capture tool this source launched last
    // is gone; true if it was parked (lock is released then)
    bool park_open_for_helper_exit(const std::string& in_definition, unsigned int in_transaction,
            const open_callback_t& in_cb, kis_unique_lock<kis_mutex>& lock);

    // The parked open, under ext_mutex; nullptr if none
    std::function<void (std::optional<std::string>)> take_exit_wait_open();

    // From the IPC tracker: run the parked open of wait gen
    void run_exit_wait_open(uint64_t in_gen);


    // Common interface parsing to set our name/uuid/interface and interface
    // config pairs.  Once this is done it will have automatically set any
    // local variables like name, uuid, etc that needed to get set.  The options
    // replace the previous definition's; only appends and overrides persist.
    virtual bool parse_source_definition(std::string in_definition);

    // Split out local var-key pairs for the source definition
    std::map<std::string, std::string> source_definition_opts;
    std::map<std::string, std::string> source_append_opts;
    datasource_def_override::override_map source_override_opts;
    // Set by connect_remote, for the length of its parse of the helper's own definition;
    // ext_mutex
    bool parsing_remote_definition = false;

    // ext_mutex held: a changed hop option makes the next open decide hopping again
    void definition_hop_option_changed(const std::string& in_key, const std::optional<std::string>& in_before,
            const std::optional<std::string>& in_after);
    // Set one override, ext_mutex held, without writing the stored definition
    void set_one_definition_override(const std::string& in_key, const std::string& in_data);
    // After setting or clearing, ext_mutex held: the stored definition and the
    // definition_overrides field
    void rewrite_overridden_definition();

    // Mirror the override keys into the definition_overrides field; ext_mutex held
    void sync_source_definition_overrides();

    // Append a new key pair to a definition; do not replace existing values
    virtual bool append_source_definition(const std::string& in_key,
            const std::string& in_data);

    // Append or replace a key pair on a definition
    virtual void update_source_definition(const std::string& in_key,
            const std::string& in_data);

    // Options of the parsed definition whose value its redaction changed (userinfo cut short by
    // an unquoted comma, T-402), by lowercased name: the value as parsed and as redacted.  A
    // definition written from the options has lost the strays that bound that userinfo.
    std::map<std::string, std::pair<std::string, std::string>> source_definition_masked;

    // Re-synthesize an interface definition
    virtual std::string generate_source_definition();

    // generate_source_definition() for the API, logs and messages: each option still holding its
    // parsed value takes its value from source_definition_masked, then it is redacted
    std::string redacted_source_definition();
    std::string write_source_definition(bool in_masked);

    // A definition about to be opened, probed or connected, before or without a parse: as
    // redact_source_definition(), except that options still holding a value in
    // source_definition_masked (a re-open of a definition written back from the options) take
    // its redacted value, as do those its own redaction changes, in a definition written from
    // its options
    std::string redact_own_definition(const std::string& in_definition);

    // Grab overrides per key
    virtual std::map<std::string, std::string> get_config_overrides(const std::string& in_key);

    // Async command API
    // Commands have to be sent over the IPC channel or the network connection, making
    // all commands fundamentally asynchronous.
    // Any set / open / probe / list command takes an optional callback
    // which will be called on completion of the command

    // Tracker object for our map of commands which haven't finished
    class tracked_command {
    public:
        tracked_command(unsigned int in_trans, uint32_t in_seq, kis_datasource *in_src,
                unsigned int in_timeout_s = command_timeout_s) {
            transaction = in_trans;
            command_seq = in_seq;
            command_time = Globalreg::globalreg->last_tv_sec;

            timetracker =
                Globalreg::fetch_mandatory_global_as<time_tracker>();

            // The deadline may run after this command or the source is gone, so it holds
            // only a weak source and the sequence
            std::weak_ptr<kis_external_interface> src_weak = in_src->weak_from_this();
            timer_id = timetracker->register_timer(SERVER_TIMESLICES_SEC * in_timeout_s,
                    NULL, 0, [src_weak, in_seq](int) -> int {
                    auto src = std::static_pointer_cast<kis_datasource>(src_weak.lock());

                    if (src != nullptr)
                        src->expire_command(in_seq);

                    return 0;
                });

        }

        ~tracked_command() {
            // Destroyed under ext_mutex, which the timeout takes; the timeout holds only
            // the source and sequence, so it may safely finish after we're gone
            if (timer_id > -1) {
                timetracker->cancel_timer(timer_id);
                timer_id = -1;
            }
        }

        std::shared_ptr<time_tracker> timetracker;

        unsigned int transaction;
        uint32_t command_seq;
        time_t command_time;
        std::atomic<int> timer_id;

        // Callbacks
        list_callback_t list_cb;
        probe_callback_t probe_cb;
        open_callback_t open_cb;
        configure_callback_t configure_cb;

        // A channel command: the request it records once the capture tool accepts it, or the
        // generation of the request it restores
        std::optional<datasource_channel_lock::request> on_success;
        std::optional<uint64_t> restore_gen;

        // An open, and the connection it was sent on: only an answer on that connection
        // completes it, and its deadline fails only that connection
        bool open_command{false};
        std::weak_ptr<kis_external_io> sent_io;
    };

    // Tracked commands we need to ack
    std::atomic<unsigned int> next_transaction{1};
    std::map<uint32_t, std::shared_ptr<kis_datasource::tracked_command> > command_ack_map;

    // Get a command
    virtual std::shared_ptr<kis_datasource::tracked_command> get_command(uint32_t in_transaction);

    // Cancel a specific command; exposed as a function for easy callbacks
    virtual void cancel_command(uint32_t in_transaction, std::string in_reason);

    // A command's deadline passed.  An open still on its connection fails the source and
    // drops the connection; one whose connection was replaced, or is being replaced, fails
    // only its callback, with open_replaced_reason.
    void expire_command(uint32_t in_seqno);

    // Records the connection an open was sent on; with ext_mutex held
    void track_open_command(uint32_t in_seqno, unsigned int in_transaction, open_callback_t in_cb,
            const std::shared_ptr<kis_external_io>& in_io);

    // An open report that answers no pending open on this connection: one sent on another
    // connection (dropped, failing the open's callback), or one already cancelled by a close
    // or error, expired, or never sent (logged once at debug).  True when the report must be
    // ignored.  With no seqno (a report too malformed to name its open), it answers the open
    // pending on this connection, and is stale when there is none.  Runs before any check
    // that can fail the connection.  With ext_mutex held in lock; unlocks around the
    // callback and the log.
    bool drop_stale_open_report(std::optional<uint32_t> in_seqno, kis_unique_lock<kis_mutex>& lock);
    bool stale_open_report_logged = false;

    // Kill any pending commands - we're entering error state or closing, so
    // any pending callbacks get cleared out
    virtual void cancel_all_commands(std::string in_error);

    // Runs a command callback, or posts it to the io context when a caller up the stack
    // still holds ext_mutex: handle_error from an OPENREPORT, a SHUTDOWN, an invalid PONG
    // or the ping timer.  The tracker's callbacks take dst_lock and probe_lock, which
    // order before ext_mutex.
    void run_command_callback(std::function<void ()> in_cb);

    // End of a successful OPENREPORT, with its lock held.  A provisional UUID is replaced
    // by the one the capture tool reported, unless another listed source already has it:
    // then the open fails and the source is stopped, in error.  False when the open must
    // not be completed.
    bool settle_provisional_uuid(const std::optional<uuid>& in_reported, uint32_t in_seqno,
            kis_unique_lock<kis_mutex>& lock);

    // An OPENREPORT UUID that wasn't used, with the reason from kis_external_uuid; without ext_mutex
    void log_bad_reported_uuid(const std::string& in_problem);

    // common send functions that pick based on protocol version and compile time options
    virtual unsigned int send_configure_channel(const std::string& in_channel, unsigned int in_transaction,
            configure_callback_t in_cb);
    virtual unsigned int send_configure_channel_hop(double in_rate,
            std::shared_ptr<tracker_element_vector_string> in_chans,
            bool in_shuffle, unsigned int in_offt, unsigned int in_transaction,
            configure_callback_t in_cb);
    virtual unsigned int send_list_interfaces(unsigned int in_transaction, list_callback_t in_cb);
    virtual unsigned int send_open_source(const std::string& in_definition, unsigned int in_transaction,
            open_callback_t in_cb);
    virtual unsigned int send_probe_source(const std::string& in_defintion, unsigned int in_transaction,
            probe_callback_t in_cb);

    // new v3 protocol dispatch and handlers, always built

    virtual bool dispatch_rx_packet_v3(std::shared_ptr<boost::asio::streambuf> buffer,
            uint16_t command, uint16_t code, uint32_t seqno,
            const std::string_view& content) override;

    // V3 Packet handlers
    virtual void handle_configsource_report_v3_callback(uint32_t in_seqno, uint16_t code,
            kis_unique_lock<kis_mutex>& lock, const std::string& msg);
    virtual void handle_packet_configure_report_v3(uint32_t in_seqno, uint16_t code,
            const std::string_view& in_packet);
    virtual void handle_packet_data_report_v3(uint32_t in_seqno, uint16_t code,
            const std::string_view& in_packet,
            std::shared_ptr<boost::asio::streambuf> buffer);

    // Hop clock sync and channel change timing
    virtual void handle_packet_timesync_req_v3(uint32_t in_seqno, uint64_t in_rx_ns,
            const std::string_view& in_packet);
    virtual void handle_packet_hop_report_v3(uint32_t in_seqno, uint16_t code,
            const std::string_view& in_packet);

    // Sensor readings of the source hardware
    virtual void handle_packet_env_report_v3(uint32_t in_seqno, uint16_t code,
            const std::string_view& in_packet);

	virtual void handle_interfaces_report_v3_callback(uint32_t in_seqno, uint16_t code,
			kis_unique_lock<kis_mutex>& lock, std::vector<shared_interface>& interfaces);
    virtual void handle_packet_interfaces_report_v3(uint32_t in_seqno, uint16_t code,
            const std::string_view& in_packet);

    virtual void handle_opensource_report_v3_callback(uint32_t in_seqno, uint16_t code,
            kis_unique_lock<kis_mutex>& lock, const std::string& msg);
    virtual void handle_packet_opensource_report_v3(uint32_t in_seqno, uint16_t code,
            const std::string_view& in_packet);

    virtual void handle_probesource_report_v3_callback(uint32_t in_seqno, uint16_t code,
            kis_unique_lock<kis_mutex>& lock, const std::string& msg);
    virtual void handle_packet_probesource_report_v3(uint32_t in_seqno, uint16_t code,
            const std::string_view& in_packet);

    virtual unsigned int send_configure_channel_v3(const std::string& in_channel,
            unsigned int in_transaction, configure_callback_t in_cb);
    virtual unsigned int send_configure_channel_hop_v3(double in_rate,
            std::shared_ptr<tracker_element_vector_string> in_chans,
            bool in_shuffle, unsigned int in_offt, unsigned int in_transaction,
            configure_callback_t in_cb);
    virtual unsigned int send_list_interfaces_v3(unsigned int in_transaction,
            list_callback_t in_cb);
    virtual unsigned int send_open_source_v3(const std::string& in_definition,
            unsigned int in_transaction, open_callback_t in_cb);
    virtual unsigned int send_probe_source_v3(const std::string& in_defintion,
            unsigned int in_transaction, probe_callback_t in_cb);

    virtual void handle_msg_proxy(const std::string& msg, const int type) override;

    // specific decoders to break out signal and gps extraction for derivative classes; to be passed the
    // decoded packet mpack tree.  most child classes shouldn't ever need to touch this since it also
    // implies handling the whole raw packet.
    virtual bool handle_sub_gps(mpack_node_t& root,
            mpack_tree_t *tree, kis_gps_packinfo& gpsinfo);
    virtual bool handle_sub_signal(mpack_node_t& root,
            mpack_tree_t *tree, kis_layer1_packinfo& siginfo);

#ifdef HAVE_PROTOBUF_CPP
    // legacy v2 protocol handlers, to be phased out.  these are all optional, and require Kismet to be
    // compiled with protobufs support.

    // central packet dispatch override to add the datasource commands
    virtual bool dispatch_rx_packet(const std::string_view& command,
            uint32_t seqno, const std::string_view& content) override;

    virtual void handle_packet_configure_report_v2(uint32_t in_seqno, const std::string_view& in_packet);
    virtual void handle_packet_data_report_v2(uint32_t in_seqno, const std::string_view& in_packet);
    virtual void handle_packet_error_report_v2(uint32_t in_seqno, const std::string_view& in_packet);
    virtual void handle_packet_interfaces_report_v2(uint32_t in_seqno, const std::string_view& in_packet);
    virtual void handle_packet_opensource_report_v2(uint32_t in_seqno, const std::string_view& in_packet);
    virtual void handle_packet_probesource_report_v2(uint32_t in_seqno, const std::string_view& in_packet);
    virtual void handle_packet_warning_report_v2(uint32_t in_seqno, const std::string_view& in_packet);

    virtual unsigned int send_configure_channel_v2(std::string in_channel, unsigned int in_transaction,
            configure_callback_t in_cb);
    virtual unsigned int send_configure_channel_hop_v2(double in_rate,
            std::shared_ptr<tracker_element_vector_string> in_chans,
            bool in_shuffle, unsigned int in_offt, unsigned int in_transaction,
            configure_callback_t in_cb);
    virtual unsigned int send_list_interfaces_v2(unsigned int in_transaction, list_callback_t in_cb);
    virtual unsigned int send_open_source_v2(std::string in_definition, unsigned int in_transaction,
            open_callback_t in_cb);
    virtual unsigned int send_probe_source_v2(std::string in_defintion, unsigned int in_transaction,
            probe_callback_t in_cb);

    // specific decoders broken out for derivative classes to access signal and gps easily
    virtual bool handle_sub_gps(KismetDatasource::SubGps in_gps, kis_gps_packinfo& gpsinfo);
    bool handle_sub_signal(KismetDatasource::SubSignal in_signal, kis_layer1_packinfo& siginfo);
#endif


    // Launch the IPC binary
    virtual bool launch_ipc();


    // TrackerComponent API, we can't ever get instantiated from a saved element
    // so we always initialize as if we're a new object
    virtual void register_fields() override;

    // We don't build quite like a normal object so just remember what our
    // element ID is - it's a generic tracker_map which holds our serializable
    // presentation data for indexing sources
    int datasource_entity_id;

    __ProxyM(source_cmd_pending, uint8_t, uint8_t, uint8_t, source_cmd_pending, data_mutex);

    // We define internal proxies for the set_ commands because we don't present
    // a writeable trackercomponent interface - these are just mirrors of the state
    // given to us by the capture binary itself.  We use the ProxySet macros with
    // a modified function name so that we can easily set our tracker components
    // from the KV handlers
    // Redacted with the values an earlier parse redacted (redact_own_definition)
    void set_int_source_definition(const std::string& in) {
        set_int_source_definition(in, redact_own_definition(in));
    }
    // A definition written from the options, tracked as redacted_source_definition() gave it
    void set_int_source_definition(const std::string& in, const std::string& in_redacted) {
        kis_lock_guard<kis_recursive_shared_mutex> lk(data_mutex, __func__);
        source_definition_raw = in;
        set_tracker_value<std::string>(source_definition, in_redacted);
    }
    // Keep the raw text and track the displayed one
    void set_int_source_interface(const std::string& in);
    void set_int_source_cap_interface(const std::string& in);
    __ProxySetM(int_source_hardware, std::string, std::string, source_hardware, data_mutex);
    __ProxySetM(int_source_hop_group, std::string, std::string, source_hop_group, data_mutex);
    __ProxySetM(int_source_dlt, uint32_t, uint32_t, source_dlt, data_mutex);

    __ProxySetM(int_source_warning, std::string, std::string, source_warning, data_mutex);

    // The channel, hop list and supported channel list; each also refreshes the channel spans
    void set_int_source_channel(const std::string& in_channel);
    void set_int_source_hop_list(const std::vector<std::string>& in_chans);
    void set_int_source_channel_list(const std::vector<std::string>& in_chans);

    __ProxySetM(int_source_hopping, uint8_t, bool, source_hopping, data_mutex);
    __ProxySetM(int_source_hop_rate, double, double, source_hop_rate, data_mutex);
    __ProxySetM(int_source_hop_split, uint8_t, bool, source_hop_split, data_mutex);
    __ProxySetM(int_source_hop_shuffle, uint8_t, bool, source_hop_shuffle, data_mutex);
    __ProxySetM(int_source_hop_shuffle_skip, uint32_t, uint32_t, source_hop_shuffle_skip, data_mutex);
    __ProxySetM(int_source_hop_offset, uint32_t, uint32_t, source_hop_offset, data_mutex);

    // Prototype object which created us, defines our overall capabilities
    std::shared_ptr<kis_datasource_builder> source_builder;

    // command pending completion
    std::shared_ptr<tracker_element_uint8> source_cmd_pending;

    // RW fields, they're relevant only to Kismet
    std::shared_ptr<tracker_element_string> source_name;
    std::shared_ptr<tracker_element_uuid> source_uuid;
    bool local_uuid;
    // Set by assign_provisional_uuid; under ext_mutex
    bool provisional_uuid{false};
    std::shared_ptr<tracker_element_uint32> source_key;

    // Copies of fields the packet path reads, written with the tracked field under data_mutex
    mutable std::shared_mutex source_uuid_copy_mutex;
    uuid source_uuid_copy;
    std::atomic<uint32_t> source_key_value{0};

    // Load the copies from the tracked fields, for a source built from an existing map
    void sync_field_copies();

    // Read-only tracked element states

    // Definition with secrets redacted, and the full definition kept out of the tracked record
    std::shared_ptr<tracker_element_string> source_definition;
    std::string source_definition_raw;

    // Keys overridden through update_definition (source_override_opts)
    std::shared_ptr<tracker_element_vector_string> source_definition_overrides;

    // Network interface / filename, displayed, and as written
    std::shared_ptr<tracker_element_string> source_interface;
    std::string source_interface_raw;
    // Optional interface we actually capture from - ie, linux wifi VIFs or resolved USB device paths
    std::shared_ptr<tracker_element_string> source_cap_interface;
    std::string source_cap_interface_raw;
    // Optional hardware
    std::shared_ptr<tracker_element_string> source_hardware;

    std::shared_ptr<tracker_element_string> source_hop_group;
    std::shared_ptr<tracker_element_string> source_hop_group_state;

    // Interface DLT
    std::shared_ptr<tracker_element_uint32> source_dlt;

    int channel_entry_id;

    // Possible channels supported by this source
    std::shared_ptr<tracker_element_vector_string> source_channels_vec;

    // Warning to the user if something is funny in the source
    std::shared_ptr<tracker_element_string> source_warning;

    // Are we channel hopping?
    std::shared_ptr<tracker_element_uint8> source_hopping;

    // Current channel if we're not hopping
    std::shared_ptr<tracker_element_string> source_channel;

    // Current hop rate and vector of channels we hop through, if we're hopping
    std::shared_ptr<tracker_element_double> source_hop_rate;
    std::shared_ptr<tracker_element_vector_string> source_hop_vec;
    int source_hop_vec_id;

    std::shared_ptr<tracker_element_uint8> source_hop_split;
    std::shared_ptr<tracker_element_uint32> source_hop_offset;
    std::shared_ptr<tracker_element_uint8> source_hop_shuffle;
    std::shared_ptr<tracker_element_uint32> source_hop_shuffle_skip;

    std::shared_ptr<tracker_element_atomic_uint64> source_num_packets;
    std::shared_ptr<tracker_element_atomic_uint64> source_num_error_packets;
    std::shared_ptr<tracker_element_atomic_uint64> source_num_filtered_packets;
    std::shared_ptr<tracker_element_atomic_uint64> source_num_dropped_packets;
    std::shared_ptr<tracker_element_atomic_uint64> source_num_chanswitch_packets;

    // Present once the source sends a hop timing report
    int hop_timing_id;
    std::shared_ptr<kis_datasource_hop_timing> hop_timing;

    // Both made by every constructor (make_packet_rrds) and never replaced; the RRDs have their
    // own lock, so the packet path adds samples without data_mutex
    void make_packet_rrds();

    int packet_rate_rrd_id;
    std::shared_ptr<kis_tracked_rrd<>> packet_rate_rrd;

    int packet_size_rrd_id;
    std::shared_ptr<kis_tracked_rrd<>> packet_size_rrd;

    // Channel to the [low, high] kHz it covers, only for sources whose type reports spans;
    // updated with data_mutex held exclusively whenever the channel or a channel list changes
    void update_channel_spans();
    int channel_spans_id;
    int channel_span_entry_id;
    std::shared_ptr<tracker_element_string_map> channel_spans;


    // Local ID number is an increasing number assigned to each
    // unique UUID; it's used inside Kismet for fast mapping for seenby,
    // etc.  DST maps this to unique UUIDs after an Open
    std::shared_ptr<tracker_element_uint64> source_number;

    // Is the source paused?  If so, we throw out packets from it for now
    std::shared_ptr<tracker_element_uint8> source_paused;
    std::atomic<bool> source_paused_value{false};


    // Retry API
    // Try to re-open sources in error automatically

    // Are we in error state?
    __ProxySetM(int_source_error, uint8_t, bool, source_error, data_mutex);
    std::shared_ptr<tracker_element_uint8> source_error;

    // Why are we in error state?
    __ProxySetM(int_source_error_reason, std::string, std::string, source_error_reason, data_mutex);
    std::shared_ptr<tracker_element_string> source_error_reason;

    // Do we want to try to re-open automatically?
    __ProxySetM(int_source_retry, uint8_t, bool, source_retry, data_mutex);
    std::shared_ptr<tracker_element_uint8> source_retry;

    // How many consecutive errors have we had?
    __ProxySetM(int_source_retry_attempts, uint32_t, uint32_t, source_retry_attempts, data_mutex);
    __ProxyIncDecM(int_source_retry_attempts, uint32_t, uint32_t, source_retry_attempts, data_mutex);
    std::shared_ptr<tracker_element_uint32> source_retry_attempts;

    // How many total errors?
    __ProxySetM(int_source_total_retry_attempts, uint32_t, uint32_t, source_total_retry_attempts, data_mutex);
    __ProxyIncDecM(int_source_total_retry_attempts, uint32_t, uint32_t, source_total_retry_attempts, data_mutex);
    std::shared_ptr<tracker_element_uint32> source_total_retry_attempts;

    // Timer ID for trying to recover from an error
    int error_timer_id;

    // Function that gets called when we encounter an error; allows for scheduling
    // bringup, etc
    virtual void handle_source_error();

    void publish_source_opened();

    // Repeats of one error while the server keeps re-opening a source: handle_error's line
    // keyed by the error it got, and handle_source_error's line, SOURCEERROR alert and retry
    // notice keyed by the final reason (which a subclass may rewrite).  Guarded by ext_mutex.
    kis_repeat_log_gate error_line_gate;
    kis_repeat_log_gate source_error_gate;
    // A remote source's gates live in a registry, by this key (kis_remote_repeat_key), so they
    // last across its reconnects; empty for a local source, which uses the two above.  Set by
    // connect_remote.  Guarded by ext_mutex.
    std::string remote_repeat_key;
    // This remote connect's failure went through the source's own error line; cleared by
    // connect_remote.  Guarded by ext_mutex.
    bool remote_failure_logged = false;
    // An open of this object has succeeded, so it is a known source, not a failed first open.
    // Guarded by ext_mutex.
    bool source_opened_once = false;
    // This source's gate of a kind; with ext_mutex held
    std::optional<uint64_t> repeat_due(kis_repeat_gate_kind in_kind, const std::string& in_reason);
    // Whether the retry timer says it re-opens: the error that armed it was logged
    bool retry_notice{true};
    // Whether the source stayed up long enough since its last open to clear the retry count.
    // Guarded by ext_mutex.
    kis_open_window retry_open_window;

    // A successful open, under ext_mutex: the next error is logged at once, and the retry
    // count cleared, if the source stays up a minute
    void note_source_opened();

    // Arbitrary data stored about the source, entered by the user
    std::shared_ptr<tracker_element_string> source_info_antenna_type;
    std::shared_ptr<tracker_element_double> source_info_antenna_gain;
    std::shared_ptr<tracker_element_double> source_info_antenna_orientation;
    std::shared_ptr<tracker_element_double> source_info_antenna_beamwidth;

    std::shared_ptr<tracker_element_string> source_info_amp_type;
    std::shared_ptr<tracker_element_double> source_info_amp_gain;

    std::shared_ptr<tracker_element_uint32> source_override_linktype;
    std::atomic<uint32_t> source_override_linktype_value{0};


    // Do we clobber the remote timestamp?
    bool clobber_timestamp;

    // kismet.sources.retry_max_delay, copied from the tracker defaults; 0 keeps the fixed wait
    std::atomic<uint32_t> retry_max_delay_s{0};

    // Ask the source to hop on the shared slot grid, and how often to report hop timing
    std::atomic<bool> hop_sync{false};
    unsigned int hop_report_ms{0};

    // Hopping has been decided for this source (datasource_tracker::calculate_source_hopping);
    // cleared by an override that changes a hop option, so the next open decides again
    std::atomic<bool> hop_calculated{false};

    // The last channel or hop pattern the source was told and accepted, restored by a re-open
    // and a remote reconnect; its generation moves on every change.  Kept across close, retry
    // and reconnect; cleared by a changed hop option and by a restore the capture tool refuses
    // twice in a row.  All guarded by ext_mutex.
    datasource_channel_lock::request channel_request;
    uint64_t channel_request_gen = 0;
    datasource_channel_lock::restore_refusals channel_restore_refusals;

    // How the base setters mark the channel command they send: recorded on success, a
    // restore of the current request, or the reported state sent again (recorded neither
    // way).  Set by send_channel_restore around its call, under ext_mutex.
    enum class channel_send_mode : uint8_t { record, restore, resend };
    channel_send_mode channel_send = channel_send_mode::record;
    struct send_mode_scope;

    // Counts a restore about to be sent, with ext_mutex held; when the last ones of this request
    // never got an answer, drops the request and returns the line to log after unlocking
    std::optional<std::string> take_restore_attempt();

    // The request for a log line, its channel made printable; with ext_mutex held
    std::string describe_channel_request() const;

    // The hop options of the definition as last parsed (overrides folded in), without the options
    // earlier definitions left behind; a remote reconnect compares against these (D4).  Guarded
    // by ext_mutex.
    std::map<std::string, std::string> parsed_hop_opts;

    // Sends the restore plan_restore picks, with ext_mutex taken; false when the tracker has to
    // decide hopping first.  in_hop_decided: the tracker was asked and didn't hop.
    bool send_channel_restore(bool in_hop_decided);

    // Marks the channel command just sent as channel_send says; with ext_mutex held
    void attach_channel_command(uint32_t in_seqno, std::optional<datasource_channel_lock::request> in_request);

    // The capture tool answered a channel command, with ext_mutex held and before its
    // callback: records an accepted request, or counts a refused restore.  Returns the line to
    // log, after unlocking, when a refused restore dropped the request.  Shared by v2 and v3.
    std::optional<std::string> channel_command_reported(const tracked_command& in_cmd, bool in_success,
            const std::string& in_msg);

    // With ext_mutex held
    void clear_channel_request();

    // The base restores a fixed channel request on re-open; cellat restores its band lock itself
    virtual bool restores_fixed_channel() const { return true; }

    // Sensor report interval sent in the last open request, 0 if none; reports are
    // only taken after asking for them, and a malformed one is logged once
    std::atomic<uint32_t> env_report_ms{0};
    std::atomic<bool> env_report_warned{false};

    // The helper has asked for the time, and when it was first told to sync
    std::atomic<bool> helper_synced{false};
    std::atomic<time_t> hop_sync_asked{0};

    __ProxySetM(int_source_remote, uint8_t, bool, source_remote, data_mutex);
    std::shared_ptr<tracker_element_uint8> source_remote;

    __ProxySetM(int_source_passive, uint8_t, bool, source_passive, data_mutex);
    std::shared_ptr<tracker_element_uint8> source_passive;

    // Every path that stops a source comes through here, so the hardware key goes with it
    void set_int_source_running(bool in_running) {
        kis_lock_guard<kis_recursive_shared_mutex> lk(data_mutex, __func__);
        set_tracker_value<uint8_t>(source_running, in_running);
        if (!in_running && source_hw_key != nullptr && !source_hw_key->get().empty())
            source_hw_key->set("");
        if (!in_running && source_channel_control != nullptr)
            set_tracker_value<uint8_t>(source_channel_control, false);
    }
    std::shared_ptr<tracker_element_uint8> source_running;

    __ProxySetM(int_source_ipc_binary, std::string, std::string, source_ipc_binary, data_mutex);
    std::shared_ptr<tracker_element_string> source_ipc_binary;

    __ProxySetM(int_source_ipc_pid, int64_t, pid_t, source_ipc_pid, data_mutex);
    std::shared_ptr<tracker_element_int64> source_ipc_pid;

    std::shared_ptr<tracker_element_string> datasource_version;
    __ProxySetM(int_datasource_version, std::string, std::string, datasource_version, data_mutex);

    std::shared_ptr<tracker_element_string> remote_ip;
    __ProxySetM(int_source_remote_ip, std::string, std::string, remote_ip, data_mutex);

    // Interfaces we found via list
    std::vector<shared_interface> listed_interfaces;
    int listed_interface_entry_id;

    std::atomic<bool> source_disabled{false};

    // Special modes which suppress error output and retry handling
    bool mode_probing;
    bool mode_listing;

    // We've gotten our response from an operation, don't report additional errors
    bool quiet_errors;

    std::atomic<bool> probe_found_hardware{false};

    // We suppress automatically adding GPS to packets from this source
    bool suppress_gps;

    // packet_chain
    std::shared_ptr<packet_chain> packetchain;

    // gps, if a specific gps is bound to this interface
    std::shared_ptr<kis_gps> device_gps;

    // Packet components we inject
    int pack_comp_report, pack_comp_linkframe, pack_comp_l1_agg,
        pack_comp_datasrc, pack_comp_json, pack_comp_protobuf;

    virtual void handle_v2_pong_event() override;

    // The rest of a list, probe or open, run when the capture tool answers the
    // v2 probe ping, and the failure for its callback when the tool goes away
    // first or misses the deadline.  Both under ext_mutex and taken together,
    // so exactly one runs.
    std::function<void ()> deferred_event;
    std::function<void (const std::string&)> deferred_fail;

    // Deadline of the pending handshake; the generation tells a stale timer from the current one
    int handshake_timer_id{-1};
    uint64_t handshake_gen{0};

    // Arms a handshake with its deadline, failing any one it replaces
    void arm_deferred_handshake(std::function<void ()> in_event,
            std::function<void (const std::string&)> in_fail, const std::string& in_replaced_reason);

    // Clears a pending handshake and posts its failure to the io context.  Safe
    // with ext_mutex held: the callbacks take dst_lock and probe_lock, which
    // order before ext_mutex.
    void fail_deferred_handshake(const std::string& in_reason);

    void expire_deferred_handshake(uint64_t in_gen);
    void cancel_handshake_timer();

    // Hardware key of the open hardware; both under data_mutex
    std::shared_ptr<tracker_element_string> source_hw_key;
    std::string source_last_hw_key;

    // Sets the key, and the last key when it isn't empty; written only when it changes
    void set_int_source_hw_key(const std::string& in_key);

    // Reports, from the io context, other local sources using the hardware this one opened
    void post_hw_contention_check();

    // A type whose older capture tools refused channel changes: channel_control_available()
    // also needs the capture tool's advert
    virtual bool channel_control_needs_advert() const { return false; }

    // A type whose capture tool can't say where it is while hopping: an accepted hop clears
    // the current channel instead of leaving the one it opened or was last set on
    virtual bool channel_unknown_while_hopping() const { return false; }

    // The capture tool's channel-control advert in its last OPENREPORT; false for v2
    std::atomic<bool> helper_chanctl{false};

    __ProxySetM(int_source_channel_control, uint8_t, bool, source_channel_control, data_mutex);
    std::shared_ptr<tracker_element_uint8> source_channel_control;
};

typedef std::shared_ptr<kis_datasource> shared_datasource;

// kis_datasource_interface
// An automatically discovered interface, and any parameters needed to instantiate
// it; returned by the probe API

class kis_datasource_interface : public tracker_component {
public:
    kis_datasource_interface() :
        tracker_component(0) {
        register_fields();
        reserve_fields(NULL);
    }

    kis_datasource_interface(int in_id) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(NULL);
    }

    kis_datasource_interface(int in_id, std::shared_ptr<tracker_element_map> e) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(e);
    }

    virtual ~kis_datasource_interface() { };

    virtual uint32_t get_signature() const override {
        return adler32_checksum("kis_datasource_interface");
    }

    virtual std::shared_ptr<tracker_element> clone_type() noexcept override {
        using this_t = typename std::remove_pointer<decltype(this)>::type;
        auto r = std::make_shared<this_t>();
        r->set_id(this->get_id());
        return r;
    }

    __Proxy(interface, std::string, std::string, std::string, interface);
    __ProxyTrackable(options_vec, tracker_element_vector, options_vec);

    __ProxyTrackable(prototype, kis_datasource_builder, prototype);
    __Proxy(in_use_uuid, uuid, uuid, uuid, in_use_uuid);
    __Proxy(hardware, std::string, std::string, std::string, hardware);
    __Proxy(cap_interface, std::string, std::string, std::string, cap_interface);
    __Proxy(datasource_version, std::string, std::string, std::string, version);
    // Opaque: equal on rows and sources that use the same hardware, in this run only
    __Proxy(hw_key, std::string, std::string, std::string, hw_key);

    void populate(std::string in_interface, std::string in_options) {
        std::vector<std::string> optvec = str_tokenize(in_options, ",");
        populate(in_interface, optvec);
    }

    void populate(std::string in_interface, std::vector<std::string> in_options) {
        set_interface(in_interface);

        for (const auto& i : in_options) {
            if (i.empty())
                continue;
            auto o = std::make_shared<tracker_element_string>(options_entry_id, i);
            options_vec->push_back(o);
        }
    }

protected:
    virtual void register_fields() override {
        tracker_component::register_fields();

        register_field("kismet.datasource.probed.interface", "Interface name", &interface);
        register_field("kismet.datasource.probed.capture_interface", "Capture interface name", &cap_interface);
        register_field("kismet.datasource.probed.options_vec",
                "Interface options", &options_vec);

        options_entry_id =
            register_field("kismet.datasource.probed.option",
                    tracker_element_factory<tracker_element_string>(),
                    "Interface option");

        register_field("kismet.datasource.probed.in_use_uuid",
                "Active source using this interface", &in_use_uuid);

        register_field("kismet.datasource.probed.hardware",
                "Hardware / chipset", &hardware);

        register_field("kismet.datasource.probed.datasource_version",
                "datasource binary version", &version);

        register_field("kismet.datasource.probed.hw_key",
                "Hardware key, shared with other interfaces and sources on the same hardware", &hw_key);
    }

    std::shared_ptr<tracker_element_string> interface;
    std::shared_ptr<tracker_element_string> cap_interface;
    std::shared_ptr<tracker_element_vector> options_vec;

    std::shared_ptr<kis_datasource_builder> prototype;

    std::shared_ptr<tracker_element_uuid> in_use_uuid;
    std::shared_ptr<tracker_element_string> hardware;

    std::shared_ptr<tracker_element_string> version;

    std::shared_ptr<tracker_element_string> hw_key;

    int options_entry_id;
};

// Packet chain component; we need to use a raw pointer here but it only exists
// for the lifetime of the packet being processed
class packetchain_comp_datasource : public packet_component {
public:
    kis_datasource *ref_source;

    packetchain_comp_datasource() {
        ref_source = nullptr;
    }

    virtual ~packetchain_comp_datasource() { }

    virtual bool unique() override { return true; }

    void reset() {
        ref_source = nullptr;
    }
};

#endif

