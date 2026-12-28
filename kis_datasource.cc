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
#include "config_definition.h"
#include "configfile.h"
#include "datasource_channels.h"
#include "environment_report.h"
#include "datasourcetracker.h"
#include "entrytracker.h"
#include "alertracker.h"
#include "datasource_hwid.h"
#include "kis_external_listreport.h"
#include "kis_external_uuid.h"
#include "packetchain.h"
#include "timetracker.h"
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <future>
#include <optional>
#include <set>
#include <string_view>
#include <utility>

static_assert(datasource_channel_lock::channel_max_len == kis_external_interface::capture_channel_max_len);

namespace {
    // Lines a remote source causes.  A remote can connect again and again, as the same source
    // or as a new one, so each kind is limited across all remote sources; the burst keeps the
    // lines of a few remotes starting together.
    constexpr int64_t remote_source_log_interval_s = 10;
    constexpr uint64_t remote_source_log_burst = 20;
    constinit kis_log_limiter remote_source_message_log{remote_source_log_interval_s, remote_source_log_burst};
    constinit kis_log_limiter remote_source_error_log{remote_source_log_interval_s, remote_source_log_burst};
    constinit kis_log_limiter remote_source_definition_log{remote_source_log_interval_s};
    constinit kis_log_limiter remote_source_definition_warning_log{remote_source_log_interval_s, remote_source_log_burst};

    // A remote whose capture tool reports a bad UUID is a new source on every connect
    constexpr uint64_t remote_source_uuid_log_burst = 5;
    constinit kis_log_limiter remote_source_uuid_log{remote_source_log_interval_s, remote_source_uuid_log_burst};

    // SOURCEERROR alerts from remotes, after each remote's own once-a-minute gate.  A remote
    // can connect with a new UUID every time, and raise_one_shot ignores the alert's rate, so
    // this caps the critical alerts (and their lines) from all remotes together: ten a minute
    // lets a site of remotes failing at once (a capture host rebooting) each alert, the rest
    // are counted into the next one.
    constexpr int64_t remote_source_alert_interval_s = 60;
    constexpr uint64_t remote_source_alert_burst = 10;
    constinit kis_log_limiter remote_source_alert_log{remote_source_alert_interval_s, remote_source_alert_burst};

    // Remote sources' repeat gates, by kis_remote_repeat_key, shared by every source object a
    // remote connects as.  The mutex is a leaf: taken last (after ext_mutex), nothing under it.
    struct remote_repeat_gates {
        kis_mutex mutex{"remote source repeat gates"};
        kis_repeat_log_registry registry;
    };

    remote_repeat_gates& remote_gates() {
        static remote_repeat_gates gates;
        return gates;
    }

    int64_t steady_ms() {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now().time_since_epoch()).count();
    }

    // The error a remote's SHUTDOWN leaves
    std::string remote_shutdown_error(const std::optional<std::string>& in_reason) {
        if (!in_reason)
            return "remote connection triggered shutdown: no reason";

        return fmt::format("remote connection triggered shutdown: {}",
                kis_external_interface::clean_capture_text(*in_reason));
    }
}

// We never instantiate from a generic tracker component or from a stored
// record so we always re-allocate ourselves
kis_datasource::kis_datasource(shared_datasource_builder in_builder) :
    tracker_component(0),
    kis_external_interface() {

    next_transaction = 1;

    if (in_builder != nullptr)
        ext_mutex.set_name(fmt::format("kis_datasource({})", in_builder->get_source_type()));
    else
        ext_mutex.set_name(fmt::format("kis_datasource(base)"));

    data_mutex.set_name("kds_data");

    register_fields();
    reserve_fields(nullptr);

    if (in_builder != nullptr) {
        set_source_builder(in_builder);
        insert(in_builder);
    }

    timetracker =
        Globalreg::fetch_mandatory_global_as<time_tracker>("TIMETRACKER");

    packetchain =
        Globalreg::fetch_mandatory_global_as<packet_chain>("PACKETCHAIN");

    pack_comp_report = packetchain->register_packet_component("PACKETREPORT");
	pack_comp_linkframe = packetchain->register_packet_component("LINKFRAME");
    pack_comp_l1_agg = packetchain->register_packet_component("RADIODATA_AGG");
	pack_comp_datasrc = packetchain->register_packet_component("KISDATASRC");
    pack_comp_json = packetchain->register_packet_component("JSON");
    pack_comp_protobuf = packetchain->register_packet_component("PROTOBUF");

    suppress_gps = false;

    hop_sync = false;
    hop_report_ms = 0;

    error_timer_id = -1;
    ping_timer_id = -1;

    mode_probing = false;
    mode_listing = false;

    listed_interface_entry_id =
        Globalreg::globalreg->entrytracker->register_field("kismet.datasourcetracker.listed_interface",
                tracker_element_factory<kis_datasource_interface>(),
                "automatically discovered available interface");

    last_pong = (time_t) Globalreg::globalreg->last_tv_sec;

    quiet_errors = 0;

    set_int_source_running(false);

    get_source_packet_rrd()->add_sample(0, Globalreg::globalreg->last_tv_sec);
    get_source_packet_size_rrd()->add_sample(0, Globalreg::globalreg->last_tv_sec);
}

void kis_datasource::make_packet_rrds() {
    get_source_packet_rrd();
    get_source_packet_size_rrd();
}

kis_datasource::~kis_datasource() {
    // Wait out any running timer callback, they hold this; elsewhere timers are only
    // cancelled since the callbacks take ext_mutex, which those callers hold
    timetracker->remove_timer(error_timer_id);
    timetracker->remove_timer(ping_timer_id);
    timetracker->remove_timer(graceful_close_timer_id);
    timetracker->remove_timer(handshake_timer_id);

    kis_unique_lock<kis_mutex> lk(ext_mutex, "~kisdatasource");
    cancel_all_commands("source deleted");
    command_ack_map.clear();
}

void kis_datasource::sync_field_copies() {
    kis_lock_guard<kis_recursive_shared_mutex> lk(data_mutex, __func__);

    {
        std::unique_lock<std::shared_mutex> ul(source_uuid_copy_mutex);
        source_uuid_copy = source_uuid->get();
    }

    source_key_value.store(source_key->get(), std::memory_order_relaxed);
    source_paused_value.store(source_paused->get() != 0, std::memory_order_relaxed);
    source_override_linktype_value.store(source_override_linktype->get(), std::memory_order_relaxed);

    source_interface_raw = source_interface->get();
    source_cap_interface_raw = source_cap_interface->get();
}

void kis_datasource::set_source_uuid(const uuid& in) {
    kis_lock_guard<kis_recursive_shared_mutex> lk(data_mutex, __func__);

    // Devices read the tracked uuid through their seen-by records without this lock, so it
    // is only written when it changes
    const auto& cur = source_uuid->get();
    if (!(cur == in) || cur.error != in.error)
        source_uuid->set(in);

    {
        std::unique_lock<std::shared_mutex> ul(source_uuid_copy_mutex);
        source_uuid_copy = in;
    }

    set_source_key(adler32_checksum(in.uuid_to_string()));
}

void kis_datasource::set_source_name(const std::string& in) {
    auto display = config_definition_display(in);
    kis_lock_guard<kis_recursive_shared_mutex> lk(data_mutex, __func__);
    set_tracker_value<std::string>(source_name, display);
}

void kis_datasource::set_int_source_interface(const std::string& in) {
    auto display = config_definition_display(in);
    kis_lock_guard<kis_recursive_shared_mutex> lk(data_mutex, __func__);
    source_interface_raw = in;
    set_tracker_value<std::string>(source_interface, display);
}

void kis_datasource::set_int_source_cap_interface(const std::string& in) {
    auto display = config_definition_display(in);
    kis_lock_guard<kis_recursive_shared_mutex> lk(data_mutex, __func__);
    source_cap_interface_raw = in;
    set_tracker_value<std::string>(source_cap_interface, display);
}

std::vector<std::string> kis_datasource::get_source_channels_vec_copy() {
    kis_shared_lock<kis_recursive_shared_mutex> lk(data_mutex, "datasource get channel vec copy");

    return std::vector<std::string>(source_channels_vec->begin(), source_channels_vec->end());
}

std::vector<std::string> kis_datasource::get_source_hop_vec_copy() {
    kis_shared_lock<kis_recursive_shared_mutex> lk(data_mutex, "datasource get hop vec copy");

    return std::vector<std::string>(source_hop_vec->begin(), source_hop_vec->end());
}

std::shared_ptr<tracker_element_vector_string> kis_datasource::get_source_hop_vec() {
    auto ret = std::make_shared<tracker_element_vector_string>(source_hop_vec_id);

    kis_shared_lock<kis_recursive_shared_mutex> lk(data_mutex, "datasource get hop vec");

    for (const auto& c : *source_hop_vec)
        ret->push_back(c);

    return ret;
}

void kis_datasource::set_int_source_channel(const std::string& in_channel) {
    kis_lock_guard<kis_recursive_shared_mutex> lk(data_mutex, __func__);
    source_channel->set(in_channel);
    update_channel_spans();
}

void kis_datasource::set_int_source_hw_key(const std::string& in_key) {
    kis_lock_guard<kis_recursive_shared_mutex> lk(data_mutex, __func__);

    if (source_hw_key->get() != in_key)
        source_hw_key->set(in_key);

    if (!in_key.empty() && source_last_hw_key != in_key)
        source_last_hw_key = in_key;
}

void kis_datasource::post_hw_contention_check() {
    // Opens complete with ext_mutex held, and the tracker takes dst_lock, which orders before it
    std::weak_ptr<kis_datasource> weak =
        std::static_pointer_cast<kis_datasource>(shared_from_this());

    boost::asio::post(Globalreg::globalreg->io,
            [weak]() {
                auto self = weak.lock();
                auto datasourcetracker = Globalreg::fetch_global_as<datasource_tracker>();

                if (self != nullptr && datasourcetracker != nullptr)
                    datasourcetracker->report_hw_contention(self);
            });
}

void kis_datasource::set_int_source_hop_list(const std::vector<std::string>& in_chans) {
    kis_lock_guard<kis_recursive_shared_mutex> lk(data_mutex, __func__);

    source_hop_vec->clear();
    for (const auto& c : in_chans)
        source_hop_vec->push_back(c);

    update_channel_spans();
}

void kis_datasource::set_int_source_channel_list(const std::vector<std::string>& in_chans) {
    kis_lock_guard<kis_recursive_shared_mutex> lk(data_mutex, __func__);

    source_channels_vec->clear();
    for (const auto& c : in_chans)
        source_channels_vec->push_back(c);

    update_channel_spans();
}

void kis_datasource::list_interfaces(unsigned int in_transaction, list_callback_t in_cb) {
    kis_unique_lock<kis_mutex> lock(ext_mutex, "datasource list_interfaces");

    set_source_name("list");
    set_int_source_interface("n/a");

    if (in_transaction == 0)
        in_transaction = next_transaction++;

    mode_listing = true;

    // If we can't list interfaces according to our prototype, die
    // and call the cb instantly
    if (!get_source_builder()->get_list_capable()) {
        lock.unlock();

        if (in_cb != NULL) {
            in_cb(std::static_pointer_cast<kis_datasource>(shared_from_this()), in_transaction,
                    std::vector<shared_interface>());
        }

        return;
    }

    // If we don't have our local binary, die and call cb instantly
    if (!kis_external_interface::check_ipc(get_source_ipc_binary())) {
        lock.unlock();

        if (in_cb != NULL) {
            in_cb(std::static_pointer_cast<kis_datasource>(shared_from_this()), in_transaction,
                    std::vector<shared_interface>());
        }

        return;
    }

    // Quiet errors during launch since it's not a well-formed interface yet
    quiet_errors = 1;

    // Launch the IPC
    if (!launch_ipc()) {
        if (in_cb != NULL) {
            lock.unlock();
            in_cb(std::static_pointer_cast<kis_datasource>(shared_from_this()),
                    in_transaction, std::vector<shared_interface>());
        }

        return;
    }

    // The failure is posted and can run after the lister is gone; nobody waits on it then
    arm_deferred_handshake([this, in_transaction, in_cb]() {
        kis_lock_guard<kis_mutex> lg(ext_mutex, "list lambda");

        send_list_interfaces(in_transaction, in_cb);
    },
    [weak = weak_from_this(), in_transaction, in_cb](const std::string&) {
        auto self = std::static_pointer_cast<kis_datasource>(weak.lock());
        if (self != nullptr && in_cb != nullptr)
            in_cb(self, in_transaction, std::vector<shared_interface>());
    }, "replaced by a newer request");

    send_v2_probe_ping();
}

void kis_datasource::probe_interface(std::string in_definition, unsigned int in_transaction,
        probe_callback_t in_cb) {
    kis_unique_lock<kis_mutex> lock(ext_mutex, "datasource probe_interface");

    set_source_name("probe");
    set_int_source_interface("n/a");

    if (in_transaction == 0)
        in_transaction = next_transaction++;

    mode_probing = true;

    set_int_source_definition(in_definition);

    // If we can't probe interfaces according to our prototype, die
    // and call the cb instantly
    if (!get_source_builder()->get_probe_capable()) {
        lock.unlock();

        if (in_cb != NULL) {
            in_cb(in_transaction, false, "Driver not capable of probing");
        }

        return;
    }

    // If we don't have our local binary, die and call cb instantly
    if (!kis_external_interface::check_ipc(get_source_ipc_binary())) {
        lock.unlock();

        if (in_cb != NULL) {
            in_cb(in_transaction, false, "Capture tool not installed");
        }

        return;
    }

    // Populate our local info about the interface
    if (!parse_source_definition(in_definition)) {
        lock.unlock();

        if (in_cb != NULL) {
            in_cb(in_transaction, false, "Malformed source config");
        }

        return;
    }

    // Squelch errors from probe because they're not useful
    quiet_errors = true;

    // Launch the IPC
    if (launch_ipc()) {
        // queue events after a ping handshake
        arm_deferred_handshake([this, in_transaction, in_cb]() {
            kis_lock_guard<kis_mutex> lg(ext_mutex, "probe lambda");

            send_probe_source(get_source_definition(), in_transaction, in_cb);
        },
        [in_transaction, in_cb](const std::string& reason) {
            if (in_cb != nullptr)
                in_cb(in_transaction, false, reason);
        }, "replaced by a newer request");

        send_v2_probe_ping();
    } else {
        lock.unlock();

        if (in_cb != NULL) {
            in_cb(in_transaction, false, "Failed to launch IPC to probe source");
        }
    }
}

void kis_datasource::open_interface(std::string in_definition, unsigned int in_transaction,
        open_callback_t in_cb) {
    kis_unique_lock<kis_mutex> lock(ext_mutex, "datasource open_interface");

    // The previous capture binary is still finishing a graceful close.
    // Open once it has; see pending_open.  At most one open waits.
    if (graceful_close_pending) {
        if (pending_open != nullptr) {
            lock.unlock();
            if (in_cb != nullptr)
                in_cb(in_transaction, false, "Source is already re-opening");
            return;
        }

        pending_open = [this, in_definition, in_transaction, in_cb](std::optional<std::string> in_fail) {
            if (!in_fail.has_value())
                open_interface(in_definition, in_transaction, in_cb);
            else if (in_cb != nullptr)
                in_cb(in_transaction, false, *in_fail);
        };

        return;
    }

    if (in_transaction == 0)
        in_transaction = next_transaction++;

    // Unknown until this open's report
    helper_chanctl = false;

    set_int_source_definition(in_definition);
    set_int_source_hw_key("");

    // Populate our local info about the interface
    if (!parse_source_definition(in_definition)) {
        lock.unlock();

        if (in_cb != NULL) {
            in_cb(in_transaction, false, "Malformed source config");
        }

        return;
    }

    if (std::string meta_reason; has_definition_opt("metagps") && !attach_meta_gps(meta_reason)) {
        // A refused reopen doesn't keep stamping the meta GPS an earlier open attached
        clear_device_gps();
        set_int_source_running(0);
        set_int_source_error(1);
        set_int_source_error_reason(meta_reason);
        lock.unlock();

        if (in_cb != NULL) {
            in_cb(in_transaction, false, meta_reason);
        }

        return;
    }


    if (get_source_builder()->get_passive_capable()) {
        if (get_source_uuid().error && !local_uuid) {
            uuid nuuid;

            nuuid.generate_time_uuid((uint8_t *) "\x00\x00\x00\x00\x00\x00");

            set_source_uuid(nuuid);
        }

        set_int_source_retry_attempts(0);

        set_int_source_running(1);
        set_int_source_error(0);
        set_int_source_error_reason("");
        note_source_opened();

        lock.unlock();
        if (in_cb != NULL) {
            in_cb(in_transaction, true, "Source opened");
        }

        return;
    }

    // If we can't open local interfaces, die
    if (!get_source_builder()->get_local_capable()) {
        lock.unlock();

        if (in_cb != NULL) {
            in_cb(in_transaction, false, "Driver does not support direct capture");
        }

        return;
    }

    // If we don't have our local binary, die and call cb instantly
    if (!kis_external_interface::check_ipc(get_source_ipc_binary())) {
        lock.unlock();

        if (in_cb != NULL) {
            in_cb(in_transaction, false, "Capture tool not installed");
        }

        return;
    }

    // If we have an error callback that's going to try to re-open us, cancel it
    if (error_timer_id > 0)
        timetracker->cancel_timer(error_timer_id);

    // The previous capture tool may still hold the device; launch once it is gone
    if (park_open_for_helper_exit(in_definition, in_transaction, in_cb, lock))
        return;

    if (!launch_ipc()) {
        lock.unlock();

        // The capture tool of an open still waiting on its handshake is gone too
        fail_deferred_handshake("Failed to launch IPC to open source");

        if (in_cb != nullptr)
            in_cb(in_transaction, false, "Failed to launch IPC to open source");

        return;
    }

    // Store the cb, and queue sending a v2 discovery probe
    arm_deferred_handshake([this, in_transaction, in_cb]() mutable {
        kis_lock_guard<kis_mutex> lg(ext_mutex, "handle_v2_pong_event");

        set_int_source_running(true);

        last_pong = (time_t) Globalreg::globalreg->last_tv_sec;

        // If we got here we're valid; start a PING timer
        timetracker->cancel_timer(ping_timer_id);
        ping_timer_id = timetracker->register_timer(std::chrono::seconds(5), true, [this](int) -> int {
                kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource v2 ping_timer lambda");

                if (!get_source_running()) {
                    ping_timer_id = -1;
                    return 0;
                }

                send_ping();

                return 1;
            });

        // Create and send open command
        send_open_source(get_source_definition(), in_transaction, in_cb);
    },
    [in_transaction, in_cb](const std::string& reason) {
        if (in_cb != nullptr)
            in_cb(in_transaction, false, reason);
    }, "replaced by a newer open of the source");

    send_v2_probe_ping();
}

bool kis_datasource::park_open_for_helper_exit(const std::string& in_definition, unsigned int in_transaction,
        const open_callback_t& in_cb, kis_unique_lock<kis_mutex>& lock) {
    std::function<void (std::optional<std::string>)> replaced;

    if (exit_wait_open != nullptr) {
        replaced = std::move(exit_wait_open);
        exit_wait_open = nullptr;
    } else {
        const auto prev = ipc.id();

        if (prev.gen == 0 || prev.gen == exit_waited_gen)
            return false;

        const auto gen = exit_wait_gen + 1;
        std::weak_ptr<kis_external_interface> weak = shared_from_this();

        // Not live: reaped already, so nothing to wait for
        if (!ipctracker->when_gone(prev, [weak, gen]() {
                    if (auto self = std::static_pointer_cast<kis_datasource>(weak.lock()))
                        self->run_exit_wait_open(gen);
                }))
            return false;

        exit_wait_gen = gen;
        exit_wait_child = prev;

        // Closed now, as launch_ipc would; a close of it still queued then finds it gone and
        // leaves this open alone
        auto old_io = swap_io(nullptr);
        if (old_io != nullptr) {
            old_io->stop();
            old_io->close();
        }

        _MSG_DEBUG("Data source '{}' opens once its previous capture tool (PID {}) has exited",
                get_source_name(), prev.pid);
    }

    exit_wait_open = [this, in_definition, in_transaction, in_cb](std::optional<std::string> in_fail) {
        if (!in_fail.has_value())
            open_interface(in_definition, in_transaction, in_cb);
        else if (in_cb != nullptr)
            in_cb(in_transaction, false, *in_fail);
    };

    lock.unlock();

    if (replaced != nullptr)
        replaced("replaced by a newer open of the source");

    return true;
}

std::function<void (std::optional<std::string>)> kis_datasource::take_exit_wait_open() {
    kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource take_exit_wait_open");

    exit_wait_gen++;
    return std::exchange(exit_wait_open, nullptr);
}

void kis_datasource::run_exit_wait_open(uint64_t in_gen) {
    std::function<void (std::optional<std::string>)> open;

    {
        kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource run_exit_wait_open");

        if (in_gen != exit_wait_gen || exit_wait_open == nullptr)
            return;

        // Gone, or past its kill deadline: not waited for again
        exit_waited_gen = exit_wait_child.gen;
        open = take_exit_wait_open();
    }

    if (Globalreg::globalreg->spindown)
        open("Kismet is shutting down");
    else
        open(std::nullopt);
}

void kis_datasource::arm_deferred_handshake(std::function<void ()> in_event,
        std::function<void (const std::string&)> in_fail, const std::string& in_replaced_reason) {
    kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource arm_deferred_handshake");

    fail_deferred_handshake(in_replaced_reason);

    deferred_event = std::move(in_event);
    deferred_fail = std::move(in_fail);

    auto gen = ++handshake_gen;
    std::weak_ptr<kis_external_interface> weak = shared_from_this();
    handshake_timer_id = timetracker->register_timer(std::chrono::seconds(handshake_timeout_s), false,
            [weak, gen](int) -> int {
                auto self = std::static_pointer_cast<kis_datasource>(weak.lock());
                if (self != nullptr)
                    self->expire_deferred_handshake(gen);
                return 0;
            });
}

void kis_datasource::cancel_handshake_timer() {
    if (handshake_timer_id >= 0)
        timetracker->cancel_timer(handshake_timer_id);

    handshake_timer_id = -1;
}

void kis_datasource::fail_deferred_handshake(const std::string& in_reason) {
    std::function<void (const std::string&)> fail;

    {
        kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource fail_deferred_handshake");

        cancel_handshake_timer();
        deferred_event = nullptr;
        fail = std::exchange(deferred_fail, nullptr);
    }

    if (fail == nullptr)
        return;

    // Callers can hold ext_mutex (handle_error from a SHUTDOWN, an invalid PONG or the
    // ping timer), so the callback always runs from a clean stack
    boost::asio::post(Globalreg::globalreg->io,
            [fail = std::move(fail), in_reason]() {
                fail(in_reason);
            });
}

void kis_datasource::expire_deferred_handshake(uint64_t in_gen) {
    kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource expire_deferred_handshake");

    // Answered, failed or replaced since this timer was armed
    if (in_gen != handshake_gen || deferred_fail == nullptr)
        return;

    handshake_timer_id = -1;

    auto reason = fmt::format("capture tool did not answer within {} seconds", handshake_timeout_s);

    // Held through the error, as the ping timer does, so a newer open can't be armed between
    // the generation check and the error.  The close is posted to the connection's strand and
    // runs after the lock is released; it closes only this connection, not a newer one.  The
    // handshake failure is posted by handle_error, or here when the connection was already
    // cancelled.
    trigger_error(reason);
    fail_deferred_handshake(reason);
}

// Called with ext_mutex held
void kis_datasource::handle_v2_pong_event() {
    cancel_handshake_timer();
    deferred_fail = nullptr;

    // Moved out first, so it never runs from inside the std::function holding it
    auto event = std::exchange(deferred_event, nullptr);

    if (event != nullptr)
        event();
}

void kis_datasource::set_channel(std::string in_channel, unsigned int in_transaction,
        configure_callback_t in_cb) {
    kis_unique_lock<kis_mutex> lock(ext_mutex, std::defer_lock, "datasource set_channel");
    lock.lock();

    if (in_transaction == 0)
        in_transaction = next_transaction++;

    if (!get_source_builder()->get_tune_capable()) {
        if (in_cb != NULL) {
            lock.unlock();
            in_cb(in_transaction, false, "Driver not capable of changing channel");
            lock.lock();
        }
        return;
    }

    // Marked under the same hold of ext_mutex as the send, so the answer can't come first
    const auto sent_seqno = send_configure_channel(in_channel, in_transaction, in_cb);
    attach_channel_command(sent_seqno, datasource_channel_lock::fixed_request(in_channel));
}

void kis_datasource::reapply_channel_config() {
    if (send_channel_restore(false))
        return;

    // The tracker skips sources that aren't running, so one whose first open failed (or whose
    // hop options were changed since) has no hop decision to send again: let the tracker make it
    // and split the source with its peers.  If it doesn't hop, send the channel as before.
    auto datasourcetracker = Globalreg::fetch_global_as<datasource_tracker>();

    if (datasourcetracker != nullptr) {
        // The tracker takes dst_lock, which orders before ext_mutex; a caller holding
        // ext_mutex (the error retry timer, around an open that answers at once) gets
        // this from the io context instead
        if (ext_mutex.owned_by_this_thread()) {
            auto self = weak_from_this().lock();

            if (self != nullptr) {
                boost::asio::post(Globalreg::globalreg->io, [self]() {
                        std::static_pointer_cast<kis_datasource>(self)->reapply_channel_config();
                    });
                return;
            }
        } else if (datasourcetracker->calculate_source_hopping(
                    std::static_pointer_cast<kis_datasource>(shared_from_this()))) {
            return;
        }
    }

    send_channel_restore(true);
}

// Clears the send mode however the setter returns
struct kis_datasource::send_mode_scope {
    channel_send_mode& mode;

    send_mode_scope(channel_send_mode& in_mode, channel_send_mode in_set) : mode{in_mode} {
        mode = in_set;
    }

    ~send_mode_scope() {
        mode = channel_send_mode::record;
    }
};

bool kis_datasource::send_channel_restore(bool in_hop_decided) {
    using datasource_channel_lock::restore_action;

    kis_unique_lock<kis_mutex> lk(ext_mutex, "datasource send_channel_restore");

    const auto builder = get_source_builder();
    const bool chanctl = channel_control_available();
    const bool can_hop = builder != nullptr && builder->get_hop_capable() && chanctl &&
        Globalreg::fetch_global_as<datasource_tracker>() != nullptr;

    const auto plan = [&]() {
        return datasource_channel_lock::plan_restore(channel_request.k, chanctl, in_hop_decided || hop_calculated,
                can_hop, restores_fixed_channel(), get_source_hopping(), get_source_channel() != "");
    };

    auto action = plan();
    std::optional<std::string> dropped;

    // A request whose restores keep going unanswered is dropped before another attempt
    if (action == restore_action::send_fixed || action == restore_action::send_hop) {
        dropped = take_restore_attempt();

        if (dropped.has_value())
            action = plan();
    }

    // Copied: the setters below are virtual, and the request may be replaced once they return
    const auto req = channel_request;

    switch (action) {
        case restore_action::decide_hopping:
            if (dropped.has_value()) {
                lk.unlock();
                _MSG_ERROR("{}", *dropped);
            }
            return false;
        case restore_action::send_fixed: {
            // No callback: a refusal is counted where its report is handled, and a cancel or
            // timeout isn't a refusal
            send_mode_scope scope(channel_send, channel_send_mode::restore);
            set_channel(req.channel, 0, nullptr);
            break;
        }
        case restore_action::send_hop: {
            send_mode_scope scope(channel_send, channel_send_mode::restore);
            set_channel_hop(req.rate, req.hop_list, req.shuffle, req.offset, 0, nullptr);
            break;
        }
        case restore_action::resend_reported_hop: {
            send_mode_scope scope(channel_send, channel_send_mode::resend);
            set_channel_hop(get_source_hop_rate(), get_source_hop_vec(), get_source_hop_shuffle(),
                    get_source_hop_offset(), 0, nullptr);
            break;
        }
        case restore_action::resend_reported_channel: {
            send_mode_scope scope(channel_send, channel_send_mode::resend);
            set_channel(get_source_channel(), 0, nullptr);
            break;
        }
        case restore_action::none:
            break;
    }

    if (dropped.has_value()) {
        lk.unlock();
        _MSG_ERROR("{}", *dropped);
    }

    return true;
}

bool kis_datasource::restore_hop_request(std::optional<unsigned int> in_offset) {
    kis_unique_lock<kis_mutex> lk(ext_mutex, "datasource restore_hop_request");

    if (channel_request.k != datasource_channel_lock::kind::hop || !channel_control_available())
        return false;

    if (auto dropped = take_restore_attempt(); dropped.has_value()) {
        lk.unlock();
        _MSG_ERROR("{}", *dropped);
        return false;
    }

    const auto req = channel_request;

    send_mode_scope scope(channel_send, channel_send_mode::restore);
    set_channel_hop(req.rate, req.hop_list, req.shuffle, in_offset.value_or(req.offset), 0, nullptr);

    return true;
}

datasource_channel_lock::request kis_datasource::get_channel_request() {
    kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource get_channel_request");
    return channel_request;
}

datasource_channel_lock::kind kis_datasource::get_channel_request_kind() {
    kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource get_channel_request_kind");
    return channel_request.k;
}

bool kis_datasource::restores_channel_on_reconnect() {
    kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource restores_channel_on_reconnect");
    return datasource_channel_lock::remote_reconnect_restores(channel_request.k, restores_fixed_channel());
}

std::string kis_datasource::describe_channel_request() const {
    if (channel_request.k == datasource_channel_lock::kind::fixed)
        return fmt::format("channel {}", clean_capture_text(channel_request.channel));

    return "its hop pattern";
}

std::optional<std::string> kis_datasource::take_restore_attempt() {
    if (!channel_restore_refusals.attempt(channel_request_gen))
        return std::nullopt;

    const auto what = describe_channel_request();

    clear_channel_request();

    return fmt::format("Source '{}' could not go back to {} after re-opening {} times (the capture "
            "tool stopped or did not answer); it is no longer restored, and the source opens as "
            "configured", get_source_name(), what,
            datasource_channel_lock::restore_refusals::attempts_to_clear);
}

void kis_datasource::attach_channel_command(uint32_t in_seqno,
        std::optional<datasource_channel_lock::request> in_request) {
    if (in_seqno == 0)
        return;

    auto ci = command_ack_map.find(in_seqno);
    if (ci == command_ack_map.end())
        return;

    switch (channel_send) {
        case channel_send_mode::record:
            ci->second->on_success = std::move(in_request);
            break;
        case channel_send_mode::restore:
            ci->second->restore_gen = channel_request_gen;
            break;
        case channel_send_mode::resend:
            break;
    }
}

std::optional<std::string> kis_datasource::channel_command_reported(const tracked_command& in_cmd,
        bool in_success, const std::string& in_msg) {
    if (in_cmd.restore_gen.has_value()) {
        const auto gen = *in_cmd.restore_gen;

        // A newer request replaced the one restored
        if (gen != channel_request_gen)
            return std::nullopt;

        if (in_success) {
            channel_restore_refusals.accepted(gen);
            return std::nullopt;
        }

        if (!channel_restore_refusals.refused(gen))
            return std::nullopt;

        const auto what = describe_channel_request();

        clear_channel_request();

        return fmt::format("Source '{}' could not go back to {} after re-opening, twice ({}); it is "
                "no longer restored, and the source opens as configured", get_source_name(), what,
                in_msg.empty() ? "no reason given" : in_msg);
    }

    if (in_success && in_cmd.on_success.has_value()) {
        channel_request = *in_cmd.on_success;
        channel_request_gen++;
    }

    return std::nullopt;
}

void kis_datasource::clear_channel_request() {
    if (channel_request.k == datasource_channel_lock::kind::none)
        return;

    channel_request = {};
    channel_request_gen++;
}

void kis_datasource::set_channel_hop(double in_rate, std::vector<std::string> in_chans,
        bool in_shuffle, unsigned int in_offt, unsigned int in_transaction,
        configure_callback_t in_cb) {
    kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource set_channel_hop");

    if (in_transaction == 0)
        in_transaction = next_transaction++;

    if (!get_source_builder()->get_tune_capable()) {
        if (in_cb != NULL) {
            in_cb(in_transaction, false, "Driver not capable of changing channel");
        }
        return;
    }

    if (!get_source_builder()->get_hop_capable()) {
        if (in_cb != NULL) {
            in_cb(in_transaction, false, "Driver not capable of channel hopping");
        }
        return;
    }

    // Convert the std::vector to a channel vector
    auto vec = std::make_shared<tracker_element_vector_string>(source_hop_vec_id);

    for (const auto& i : in_chans) {
        vec->push_back(i);
    }

    // Call the common function that takes a sharedtrackerelement of channels
    set_channel_hop(in_rate, vec, in_shuffle, in_offt, in_transaction, in_cb);
}

void kis_datasource::set_channel_hop(double in_rate,
        std::shared_ptr<tracker_element_vector_string> in_chans,
        bool in_shuffle, unsigned int in_offt, unsigned int in_transaction,
        configure_callback_t in_cb) {
    kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource set_channel_hop");

    if (in_transaction == 0)
        in_transaction = next_transaction++;

    if (!get_source_builder()->get_tune_capable()) {
        if (in_cb != NULL) {
            in_cb(in_transaction, false, "Driver not capable of changing channel");
        }
        return;
    }

    if (!get_source_builder()->get_hop_capable()) {
        if (in_cb != NULL) {
            in_cb(in_transaction, false, "Driver not capable of channel hopping");
        }
        return;
    }

    if (!std::isfinite(in_rate) || in_rate <= 0) {
        if (in_cb != NULL) {
            in_cb(in_transaction, false, "Invalid channel hop rate");
        }
        return;
    }

    // The capture tools refuse an empty hop list as a malformed request and exit
    if (in_chans == nullptr || in_chans->size() == 0) {
        if (in_cb != NULL) {
            in_cb(in_transaction, false, "No channels to hop");
        }
        return;
    }

    auto max_rate = get_source_builder()->get_max_hop_rate();

    if (max_rate > 0 && in_rate > max_rate) {
        _MSG_INFO("Source '{}' requested channel hop rate {}/sec exceeds driver maximum, "
                "using {}/sec", get_source_name(), in_rate, max_rate);
        in_rate = max_rate;
    }

    if (hop_sync && hop_sync_asked == 0)
        hop_sync_asked = (time_t) Globalreg::globalreg->last_tv_sec;

    // Generate the command and send it, and mark it under the same hold of ext_mutex
    const auto sent_seqno = send_configure_channel_hop(in_rate, in_chans, in_shuffle, in_offt,
            in_transaction, in_cb);

    // The request is built only for a command it records
    if (sent_seqno != 0 && channel_send == channel_send_mode::record)
        attach_channel_command(sent_seqno, datasource_channel_lock::hop_request(in_rate,
                    std::vector<std::string>(in_chans->begin(), in_chans->end()), in_shuffle, in_offt));
    else
        attach_channel_command(sent_seqno, std::nullopt);
}

bool kis_datasource::get_helper_not_syncing() const {
    time_t asked = hop_sync_asked;

    return hop_sync && !helper_synced && asked != 0 &&
        (time_t) Globalreg::globalreg->last_tv_sec - asked >= helper_sync_timeout_s;
}

void kis_datasource::set_channel_hop_rate(double in_rate, unsigned int in_transaction,
        configure_callback_t in_cb) {
    // Don't bother checking if we can set channel since we're just calling a function
    // that already checks that
    set_channel_hop(in_rate, get_source_hop_vec(), get_source_hop_shuffle(),
            get_source_hop_offset(), in_transaction, in_cb);
}

void kis_datasource::set_channel_hop_list(std::vector<std::string> in_chans,
        unsigned int in_transaction, configure_callback_t in_cb) {
    // Again don't bother, we're just an API shim
    set_channel_hop(get_source_hop_rate(), in_chans, get_source_hop_shuffle(),
            get_source_hop_offset(), in_transaction, in_cb);
}

void kis_datasource::connect_remote(std::string in_definition, kis_datasource* in_remote,
        const uuid& uuid, bool in_tcp, configure_callback_t in_cb) {
    // Values with unquoted commas, which the source can't read as meant; logged once the lock
    // is released, by this remote's gate
    std::string stray_warning;

    {
        const auto def = config_definition::from_line(in_definition);
        const auto msg = config_definition_stray_message(def, config_definition_remote_quote_hint);

        if (!msg.empty())
            stray_warning = fmt::format("sent source '{}': {}", config_definition_message_name(def), msg);
    }

    std::optional<uint64_t> stray_repeat;
    std::string peer_address;

    kis_unique_lock<kis_mutex> lk(ext_mutex, "datasource connect_remote");

    // ext_mutex.debug = true;

    cancelled = false;

    // Get the remote version type immediately
    set_protocol_version(in_remote->get_prototocol_version());

    // We can't reconnect failed interfaces that are remote
    set_int_source_retry(false);

    // We're remote
    set_int_source_remote(true);

    // Kill any error handlers
    if (error_timer_id > 0)
        timetracker->cancel_timer(error_timer_id);

    // Reset the state; channel control is unknown until the open report
    helper_chanctl = false;
    set_int_source_running(true);
    set_int_source_definition(in_definition);
    set_int_source_error(false);
    set_int_source_error_reason("");
    set_int_source_hw_key("");

    set_source_uuid(uuid);
    provisional_uuid = false;
    remote_failure_logged = false;

    // The hop options the source opened with before: this remote's last connect, or a local
    // source it takes over
    const auto previous_hop_opts = parsed_hop_opts;

    // Populate our local info about the interface; a failed parse still sets the interface
    // Reset however the parse returns, a subclass's early return or an exception included
    struct remote_parse_scope {
        bool& flag;
        explicit remote_parse_scope(bool& in_flag) : flag(in_flag) { flag = true; }
        ~remote_parse_scope() { flag = false; }
        remote_parse_scope(const remote_parse_scope&) = delete;
        remote_parse_scope& operator=(const remote_parse_scope&) = delete;
    };

    bool parsed;
    {
        remote_parse_scope rps(parsing_remote_definition);
        parsed = parse_source_definition(in_definition);
    }

    {
        // Its repeat gates outlive this object, which a failed open or parse discards
        const auto peer_io = in_remote->get_io();
        const auto builder = get_source_builder();
        const bool have_uuid = !uuid.error && !(uuid == 0);

        peer_address = peer_io != nullptr ? peer_io->remote_addresss() : std::string{};
        remote_repeat_key = kis_remote_repeat_key(have_uuid ? uuid.uuid_to_string() : std::string{},
                builder != nullptr ? builder->get_source_type() : std::string{}, get_source_interface(),
                peer_address);
    }

    // A reconnect without metagps= stops stamping the meta GPS an earlier connect attached
    std::string meta_reason;
    const bool meta_refused = parsed && has_definition_opt("metagps") && !attach_meta_gps(meta_reason);

    if (!has_definition_opt("metagps"))
        clear_device_gps();

    if (!parsed || meta_refused) {
        clear_device_gps();
        set_int_source_running(false);
        set_int_source_error(true);
        set_int_source_error_reason(meta_refused ? meta_reason :
                "Unable to parse interface definition of remote source");

        // This line stands for the tracker's, by this remote's gate, then the limit across remotes
        const auto repeat = repeat_due(kis_repeat_gate_kind::connect_error, get_source_error_reason());
        remote_failure_logged = true;

        // The callback takes the tracker lock, which comes before ext_mutex
        lk.unlock();

        if (repeat) {
            if (const auto suppressed = remote_source_definition_log.due_after_held(*repeat)) {
                auto io = in_remote->get_io();
                kis_log_limited_inject(fmt::format("Remote capture connection from {}",
                            io != nullptr ? io->remote_addresss() : "an unknown peer"),
                        meta_refused ? fmt::format("sent a source definition Kismet refuses: {}.", meta_reason) :
                        std::string("sent a source definition Kismet can't parse."), *suppressed, MSGFLAG_ERROR);
            }
        }

        if (in_cb)
            in_cb(0, false, meta_refused ? meta_reason : "Unable to parse definition of remote source");

        return;
    }

    // Kept across reconnects, as the other lines a remote causes
    if (!stray_warning.empty())
        stray_repeat = repeat_due(kis_repeat_gate_kind::definition_warning, stray_warning);

    // A remote restarted with other hop options was re-specified there; it decides afresh
    if (datasource_channel_lock::hop_options_changed(previous_hop_opts, parsed_hop_opts))
        clear_channel_request();

    last_pong = (time_t) Globalreg::globalreg->last_tv_sec;

    if (ping_timer_id > 0)
        timetracker->cancel_timer(ping_timer_id);

    ping_timer_id = timetracker->register_timer(std::chrono::seconds(5), true, [this](int) -> int {
        kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource ping_timer lambda");

        if (!get_source_running()) {
            ping_timer_id = -1;
            return 0;
        }

        if (Globalreg::globalreg->last_tv_sec - last_pong > 15) {
            ping_timer_id = -1;
            trigger_error("did not get a ping response from the capture");
            return 0;
        }

        send_ping();
        return 1;
    });

    // A remote capture reconnecting replaces whatever was closing
    graceful_close_pending = false;
    cancel_graceful_close_timer();
    // Opens waiting on a close or on the old capture tool are answered, once, as replaced
    auto parked_reopen = std::exchange(pending_open, nullptr);
    auto parked_open = take_exit_wait_open();

    // ... and a local open still waiting on its capture tool's handshake.  The
    // remote is past its handshake; its first PONG must not run that open.
    fail_deferred_handshake("replaced by a remote capture connection");
    v2_probe_ack = true;

    // Detached with the state above, under ext_mutex, where a posted close of the old
    // connection checks which connection is current: one landing from here on finds it gone
    // and leaves this setup alone
    auto old_io = swap_io(nullptr);

    // Before the remote's connection is moved here and its frames reach this source
    helper_errors.reset(remote_repeat_key);

    // Unlock before attaching sockets
    lk.unlock();

    if (parked_reopen != nullptr)
        parked_reopen(open_replaced_reason);

    if (parked_open != nullptr)
        parked_open(open_replaced_reason);

    if (stray_repeat) {
        if (const auto suppressed = remote_source_definition_warning_log.due_after_held(*stray_repeat))
            kis_log_limited_inject(fmt::format("Remote capture connection from {}",
                        peer_address.empty() ? "an unknown peer" : peer_address),
                    stray_warning, *suppressed, MSGFLAG_ERROR);
    }

    // Inherit the incoming io mode and closure
    auto io = in_remote->move_io(shared_from_this());
    auto remote_closure = in_remote->move_closure_cb();

    lk.lock();
    // Anything a local open launched meanwhile is replaced too
    auto launched_io = swap_io(io);
    closure_cb = std::move(remote_closure);
    lk.unlock();

    // Closed as well as stopped: a capture tool still in its handshake is killed, and the
    // pending read holding the old io is cancelled
    for (const auto& oi : {old_io, launched_io}) {
        if (oi != nullptr) {
            oi->stop();
            oi->close();
        }
    }

    if (io == nullptr) {
        trigger_error("remote capture connection closed before it could be attached");
        return;
    }

    // Set the remote address
    set_int_source_remote_ip(io->remote_addresss());

    // Send an opensource
    send_open_source(get_source_definition(), 0, in_cb);
}

void kis_datasource::stop_source() {
    kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource stop_source");

    set_int_source_retry(false);

    if (error_timer_id > 0)
        timetracker->cancel_timer(error_timer_id);

    error_timer_id = -1;

    close_source();
}

void kis_datasource::assign_provisional_uuid() {
    kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource assign_provisional_uuid");

    if (local_uuid || get_source_uuid() != 0)
        return;

    uuid nuuid;
    nuuid.generate_time_uuid((uint8_t *) "\x00\x00\x00\x00\x00\x00");
    set_source_uuid(nuuid);
    provisional_uuid = true;
}

void kis_datasource::disable_source() {
    kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource disable_source");

    source_disabled = true;

    close_source();

    set_int_source_error(true);
    set_int_source_error_reason("Source disabled");

    set_int_source_retry(false);

    // cancel any timers
    if (error_timer_id > 0)
        timetracker->cancel_timer(error_timer_id);

    error_timer_id = -1;
}

void kis_datasource::pause_source() {
    kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource pause_source");

    if (!get_source_paused()) {
        auto evt = eventbus->get_eventbus_event(event_datasource_paused());
        evt->get_event_content()->insert(event_datasource_paused(), source_uuid);
        eventbus->publish(evt);
    }

    set_source_paused(true);
}

void kis_datasource::resume_source() {
    kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource pause_source");

    if (get_source_paused()) {
        auto evt = eventbus->get_eventbus_event(event_datasource_resumed());
        evt->get_event_content()->insert(event_datasource_resumed(), source_uuid);
        eventbus->publish(evt);
    }

    set_source_paused(false);
}

void kis_datasource::handle_error(const std::string& in_error) {
    // The capture binary closing its end is how a graceful close
    // COMPLETES -- a requested stop, not a failure: no error state, and no
    // retry.
    if (graceful_close_pending.exchange(false)) {
        {
            kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource handle_error graceful");
            cancel_graceful_close_timer();
        }

        _MSG_INFO("Data source '{} / {}' closed cleanly ({})", get_source_name(),
                get_source_interface(), in_error);

        close_external();
        return;
    }

    // A reason built from a capture tool's ERROR whose own line was logged (or counted) isn't
    // logged again here
    const bool helper_logged = helper_errors.reason_logged(in_error);

    kis_unique_lock<kis_mutex> lk(ext_mutex, "datasource handle_error");

    // A source failing the same way on every retry or reconnect logs it once a minute; the
    // remote limit across all remote sources applies after this source's own
    const bool logs_error = !quiet_errors && in_error.length() && !helper_logged;

    // This line (or its gate's count, or the ERROR's line) stands for the tracker's
    // failed-connect line, as a local source logs a failed open once
    remote_failure_logged = remote_failure_logged || ((logs_error || helper_logged) && get_source_remote());

    if (logs_error) {
        if (const auto repeat = repeat_due(kis_repeat_gate_kind::error_line, in_error)) {
            if (get_source_remote()) {
                // Lines this source held back never reached the remote limit, so the counts
                // add, and carry over to its next line if it holds this one
                if (const auto suppressed = remote_source_error_log.due_after_held(*repeat))
                    kis_log_limited_inject({}, censor::format("Data source '{} / {}' ('{}') from {} encountered an error: {}",
                                get_source_name(), redacted_source_definition(),
                                get_source_interface(), external_peer_address(), in_error),
                            *suppressed, MSGFLAG_ERROR);
            } else {
                _MSG_ERROR("Data source '{} / {}' ('{}') encountered an error: {}{}",
                        get_source_name(), redacted_source_definition(),
                        get_source_interface(), in_error, kis_log_suppressed_note(*repeat));
            }
        }
    }

    set_int_source_error(true);
    set_int_source_error_reason(in_error);

    set_int_source_running(false);
    set_int_source_hw_key("");

    auto evt = eventbus->get_eventbus_event(event_datasource_error());
    evt->get_event_content()->insert(event_datasource_error(), source_uuid);
    eventbus->publish(evt);

    lk.unlock();
    handle_source_error();
    cancel_all_commands(in_error);
    fail_deferred_handshake(in_error);
    lk.lock();

    close_external();
}

void kis_datasource::fail_connection(const std::shared_ptr<kis_external_io>& in_io,
        const std::string& in_reason) {
    kis_unique_lock<kis_mutex> lk(ext_mutex, "datasource fail_connection");

    if (in_io == nullptr || get_io() != in_io || cancelled.exchange(true))
        return;

    // Held through: nothing can install a new connection until the error state, the failed
    // commands and the close of in_io are decided
    handle_error(in_reason);

    lk.unlock();

    close_external_if_io(in_io);
}

void kis_datasource::close_source() {
	set_int_source_running(false);
    set_int_source_hw_key("");
    helper_chanctl = false;

    // Ask the capture binary to finish up and close itself; the plain
    // close follows its EOF, or the grace deadline.
    if (begin_graceful_close())
        return;

    return close_external();
}

bool kis_datasource::begin_graceful_close() {
    kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource begin_graceful_close");

    // Already closing: a second close must not cut the first one short.
    if (graceful_close_pending)
        return true;

    auto grace = close_grace_ms.load();

    auto io = get_io();

    if (grace == 0 || io == nullptr || io->stopped() || cancelled)
        return false;

    if (!Globalreg::globalreg->kismet_config->fetch_opt_bool("kismet.sources.graceful_close", true))
        return false;

    grace = std::min(grace, graceful_close_max_ms);

    if (send_packet_v3(KIS_EXTERNAL_V3_KDS_CLOSEREQ, 0, 1, "") == 0)
        return false;

    graceful_close_pending = true;

    auto wait_ms = grace + graceful_close_margin_ms;

    _MSG_DEBUG("Data source '{}' is closing; waiting up to {} ms for it to finish",
            get_source_name(), wait_ms);

    cancel_graceful_close_timer();
    auto gen = graceful_close_gen;
    // Weak, so a callback still running after a cancel can't outlive the source
    std::weak_ptr<kis_external_interface> weak = shared_from_this();
    graceful_close_timer_id =
        timetracker->register_timer(static_cast<int>((wait_ms + 99) / 100), nullptr, 0,
                [this, gen, weak](int) -> int {
                    auto self = weak.lock();
                    if (self == nullptr)
                        return 0;

                    abort_graceful_close("did not finish closing within its grace", &gen);
                    return 0;
                });

    return true;
}

void kis_datasource::cancel_graceful_close_timer() {
    graceful_close_gen++;

    if (graceful_close_timer_id >= 0)
        timetracker->cancel_timer(graceful_close_timer_id);

    graceful_close_timer_id = -1;
}

unsigned int kis_datasource::get_graceful_close_wait_ms() const {
    if (!graceful_close_pending)
        return 0;

    return std::min(close_grace_ms.load(), graceful_close_max_ms) + graceful_close_margin_ms;
}

void kis_datasource::abort_graceful_close(const std::string& in_reason) {
    abort_graceful_close(in_reason, nullptr);
}

void kis_datasource::abort_graceful_close(const std::string& in_reason,
        const uint64_t *only_gen) {
    {
        kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource abort_graceful_close");

        // A grace timer cancelled while its callback was already running
        if (only_gen != nullptr && *only_gen != graceful_close_gen)
            return;

        if (!graceful_close_pending.exchange(false))
            return;

        cancel_graceful_close_timer();
    }

    _MSG_ERROR("Data source '{} / {}' {}; closing it without the rest of its teardown",
            get_source_name(), get_source_interface(), in_reason);

    close_external();
}

void kis_datasource::close_source_async(std::function<void (void)> in_callback) {
    auto io = get_io();

    if (io == nullptr || io->strand().running_in_this_thread()) {
        close_external_impl();
        in_callback();
    } else {
        // Held until the close runs: the caller may drop its last reference right after this
        auto self = std::static_pointer_cast<kis_datasource>(shared_from_this());

        boost::asio::post(io->strand(),
                std::packaged_task<void()>([self, in_callback]() mutable {
                    self->close_external_impl();
                    in_callback();
                }));
    }

}

void kis_datasource::close_external() {
    if (auto io = conn_scope_io()) {
        close_external_if_io(io);
        return;
    }

    close_external_current();
}

void kis_datasource::close_external_current() {
    auto io = get_io();

    if (io == nullptr || io->strand().running_in_this_thread())
        close_external_impl();
    else
        close_external_if_io(io);
}

void kis_datasource::close_external_if_io(const std::shared_ptr<kis_external_io>& in_io) {
    if (in_io == nullptr)
        return;

    // The check and the close under one ext_mutex hold, through the virtual close_external_impl
    // so a subclass's close (wired) runs too
    const auto close_if = [this](const std::shared_ptr<kis_external_io>& io) {
        kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource close_external_if_io");

        if (get_io() == io)
            close_external_impl();
    };

    if (in_io->strand().running_in_this_thread()) {
        close_if(in_io);
    } else {
        // Not waited for, so it can run after a newer open has launched a new capture tool;
        // it closes only the connection it was issued for.  Holding the io holds the source.
        boost::asio::post(in_io->strand(),
                [close_if, in_io]() {
                    close_if(in_io);
                });
    }
}

void kis_datasource::close_external_impl() {
    close_external_impl(nullptr);
}

void kis_datasource::close_external_impl(const std::shared_ptr<kis_external_io> *only_io) {
    kis_unique_lock<kis_mutex> lk(ext_mutex, "datasource close_external");

    // Under ext_mutex, which open_interface holds while it launches a new capture tool
    if (only_io != nullptr && get_io() != *only_io)
        return;

    if (ping_timer_id > 0) {
        timetracker->cancel_timer(ping_timer_id);
        ping_timer_id = -1;
    }

    // Whatever closed us, nothing is pending any more
    graceful_close_pending = false;
    cancel_graceful_close_timer();

    auto reopen = std::move(pending_open);
    pending_open = nullptr;

    // An open waiting for the previous capture tool to exit is closed with the source
    auto parked = take_exit_wait_open();

    set_int_source_running(false);

    // A posted close keeps the lock until here, so a newer connection can't be installed
    // and then have its commands cancelled; the callbacks are posted, and the event queued.
    // The connection is detached only if it is still the one this close was issued for.
    if (only_io == nullptr)
        lk.unlock();

    auto evt = eventbus->get_eventbus_event(event_datasource_closed());
    evt->get_event_content()->insert(event_datasource_closed(), source_uuid);
    eventbus->publish(evt);

    cancel_all_commands("source closed");
    fail_deferred_handshake("source closed");

    if (only_io != nullptr)
        lk.unlock();

    kis_external_interface::close_external_io(only_io);

    if (parked != nullptr)
        parked(Globalreg::globalreg->spindown ? "Kismet is shutting down" : "source closed before it opened");

    // An open that waited on this close.  Posted rather than run here:
    // we may be inside the old connection's strand, and the open must start
    // from a clean stack.  Failed, not run, while Kismet is shutting down.
    if (reopen != nullptr) {
        if (Globalreg::globalreg->spindown) {
            reopen("Kismet is shutting down");
        } else {
            boost::asio::post(Globalreg::globalreg->io,
                    [weak = weak_from_this(), reopen = std::move(reopen)]() mutable {
                        auto self = weak.lock();
                        if (self != nullptr)
                            reopen(std::nullopt);
                        else
                            reopen("Kismet is shutting down");
                    });
        }
    }
}

void kis_datasource::set_device_gps(std::shared_ptr<kis_gps> in_gps) {
    kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource set_gps");
    device_gps = in_gps;
}

void kis_datasource::clear_device_gps() {
    kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource clear_gps");
    device_gps.reset();
}

bool kis_datasource::attach_meta_gps(std::string& out_reason) {
    auto metaname = get_definition_opt("metagps");

    // The member is cached on the packet path; a local here, as the open path never shares it
    auto gpst = Globalreg::fetch_mandatory_global_as<gps_tracker>();

    // Any existing GPS may be named; only a new one is built from the name
    std::shared_ptr<kis_gps> gps;
    std::string error;

    if (kis_gps::valid_name(metaname))
        gps = gpst->find_or_create_gps(metaname, fmt::format("meta:name={}", metaname), error);
    else
        gps = gpst->find_gps_by_name(metaname);

    if (gps == nullptr) {
        out_reason = kis_gps::valid_name(metaname) ?
            fmt::format("metagps= GPS '{}' could not be created: {}", metaname, error) : metagps_refused;
        return false;
    }

    set_device_gps(gps);
    return true;
}

std::shared_ptr<kis_gps> kis_datasource::get_device_gps() {
    kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource get_device_gps");
    return device_gps;
}

bool kis_datasource::has_definition_opt(const std::string& in_opt) {

    return source_definition_opts.find(str_lower(in_opt)) !=
            source_definition_opts.end();
}

std::string kis_datasource::get_definition_opt(std::string in_opt) {
    auto i = source_definition_opts.find(str_lower(in_opt));

    if (i == source_definition_opts.end())
        return override_default_option(in_opt);

    return i->second;
}

bool kis_datasource::get_definition_opt_bool(std::string in_opt, bool in_def) {
    auto i = source_definition_opts.find(str_lower(in_opt));
    std::string opt;

    if (i != source_definition_opts.end())
        opt = i->second;
    else
        opt = override_default_option(in_opt);

    return string_to_bool(opt, in_def);
}

double kis_datasource::get_definition_opt_double(std::string in_opt, double in_def) {
    auto i = source_definition_opts.find(str_lower(in_opt));
    std::string opt;

    if (i != source_definition_opts.end())
        opt = i->second;
    else
        return in_def;

    std::stringstream ss;
    ss << opt << std::endl;

    double d;
    ss >> d;

    return d;
}

using datasource_channels::definition_channel_list;

bool kis_datasource::parse_source_definition(std::string in_definition) {
    const auto def = config_definition::from_line(std::move(in_definition));

    kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource parse_interface");

    const bool remote_definition = parsing_remote_definition;

    local_uuid = false;

    set_int_source_interface(def.header());

    // This definition's options replace the last one's; lowercased names, the last of a
    // repeated option wins.  Only the server's appends and overrides outlive a reparse, so a
    // remote reconnecting with fewer options opens with only those.
    std::map<std::string, std::string> opts;
    std::map<std::string, std::pair<std::string, std::string>> masked;

    // If there's no ':' then there are no options
    if (!def.has_options()) {
        set_source_name(def.header());
    } else {
        // Blow up if we fail parsing; the previous options stay
        if (!def.options_split())
            return false;

        opts = def.last_wins_map();

        for (auto& [k, v] : config_definition_redacted_values(def))
            masked.emplace(k, std::make_pair(opts[k], std::move(v)));

        // A re-open parses the definition written back from the options, which has lost the
        // strays that bounded the userinfo: values still as parsed before keep their redaction
        for (const auto& [k, pm] : source_definition_masked) {
            if (const auto o = opts.find(k); o != opts.end() && o->second == pm.first)
                masked.try_emplace(k, pm);
        }
    }

    // Appends fill in what the definition didn't set, overrides always win
    for (const auto& o : source_append_opts)
        opts.emplace(o.first, o.second);

    // A connecting remote helper's definition is its own, so a cleared override reverts to it;
    // any other parse (a re-open, open_source on a disconnected remote) is of the definition
    // the overrides were already folded into
    if (remote_definition)
        datasource_def_override::refresh_bases(source_override_opts, opts);

    datasource_def_override::fold(opts, source_override_opts);

    source_definition_opts = std::move(opts);
    source_definition_masked = std::move(masked);
    parsed_hop_opts = datasource_channel_lock::hop_options(source_definition_opts);

    set_int_source_definition(generate_source_definition(), redacted_source_definition());

    // Set some basic options

    std::string namestr = get_definition_opt("name");

    if (namestr != "") {
        set_source_name(namestr);
    } else {
        set_source_name(get_source_interface_raw());
    }

    std::string uuidstr = get_definition_opt("uuid");

    if (uuidstr != "") {
        uuid u(uuidstr);

        // An all-zero UUID would collide with every other source given one
        if (!kis_external_uuid::usable(u)) {
            _MSG("Invalid UUID for data source " + get_source_name() + "/" +
                    get_source_interface(), MSGFLAG_ERROR);
            return false;
        }

        set_source_uuid(u);
        local_uuid = true;
        provisional_uuid = false;
    }

    auto datasourcetracker =
        Globalreg::fetch_mandatory_global_as<datasource_tracker>("DATASOURCETRACKER");

    set_int_source_retry(get_definition_opt_bool("retry",
                datasourcetracker->get_config_defaults()->get_retry_on_error()));
    retry_max_delay_s = datasourcetracker->get_config_defaults()->get_retry_max_delay();

    clobber_timestamp = get_definition_opt_bool("timestamp",
            datasourcetracker->get_config_defaults()->get_remote_cap_timestamp());

    // A hop group only stays together on the synced grid, so it turns sync on unless the
    // source says hopsync=false
    auto hop_group = get_definition_opt("hopgroup");

    if (hop_group.length() > 32 ||
            hop_group.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                "0123456789._-") != std::string::npos) {
        _MSG_ERROR("Source '{}' ignoring hopgroup=; a group name is up to 32 letters, digits, "
                "'.', '_' or '-'", get_source_name());
        hop_group = "";
    }

    set_int_source_hop_group(hop_group);
    set_source_hop_group_state("");
    helper_synced = false;
    hop_sync_asked = 0;

    hop_sync = get_definition_opt_bool("hopsync",
            hop_group.length() != 0 ||
            Globalreg::globalreg->kismet_config->fetch_opt_bool("kismet.channels.sync", false));
    hop_report_ms =
        Globalreg::globalreg->kismet_config->fetch_opt_uint("kismet.channels.report_ms", 10000);

    set_source_info_antenna_type(get_definition_opt("info_antenna_type"));
    set_source_info_antenna_gain(get_definition_opt_double("info_antenna_gain", 0.0f));
    set_source_info_antenna_orientation(get_definition_opt_double("info_antenna_orientation", 0.0f));
    set_source_info_antenna_beamwidth(get_definition_opt_double("info_antenna_beamwidth", 0.0f));
    set_source_info_amp_type(get_definition_opt("info_amp_type"));
    set_source_info_amp_gain(get_definition_opt_double("info_amp_gain", 0.0f));

    return true;
}

bool kis_datasource::append_source_definition(const std::string& in_key,
        const std::string& in_data) {
    kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource append_interface");

    source_append_opts[str_lower(in_key)] = in_data;

    return true;
}

void kis_datasource::update_source_definition(const std::string& in_key,
        const std::string& in_data) {
    kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource update_interface");

    set_one_definition_override(str_lower(in_key), in_data);
    rewrite_overridden_definition();
}

void kis_datasource::definition_hop_option_changed(const std::string& in_key,
        const std::optional<std::string>& in_before, const std::optional<std::string>& in_after) {
    // Instead of restoring the channel or hop pattern set before; any other option keeps them
    if (datasource_channel_lock::is_hop_definition_key(in_key) && in_before != in_after) {
        hop_calculated = false;
        clear_channel_request();
    }
}

void kis_datasource::set_one_definition_override(const std::string& in_key, const std::string& in_data) {
    definition_hop_option_changed(in_key, datasource_def_override::lookup(source_definition_opts, in_key), in_data);
    datasource_def_override::set(source_override_opts, source_definition_opts, in_key, in_data);
}

void kis_datasource::rewrite_overridden_definition() {
    set_int_source_definition(generate_source_definition(), redacted_source_definition());
    sync_source_definition_overrides();
}

kis_datasource::definition_override_update kis_datasource::apply_source_definition_overrides(
        const std::optional<std::vector<std::string>>& in_clear,
        const std::map<std::string, std::string>& in_set) {
    definition_override_update r;

    // A source starts under ext_mutex (connect_remote, and open_interface's handshake, which
    // sends the stored definition), so it can't start between this check and the changes
    kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource apply_source_definition_overrides");

    if (get_source_running() || deferred_event != nullptr || pending_open != nullptr || exit_wait_open != nullptr)
        return r;

    r.applied = true;

    if (in_clear.has_value() && in_clear->empty()) {
        r.cleared = datasource_def_override::clear_all(source_override_opts, source_definition_opts);
    } else if (in_clear.has_value()) {
        std::vector<std::string> keys;

        for (const auto& k : *in_clear)
            keys.push_back(str_lower(k));

        for (const auto& k : datasource_def_override::unique_keys(std::move(keys))) {
            if (auto c = datasource_def_override::clear(source_override_opts, source_definition_opts, k))
                r.cleared.push_back(std::move(*c));
        }
    }

    for (const auto& c : r.cleared)
        definition_hop_option_changed(c.key, c.previous, c.restored);

    for (const auto& [k, v] : in_set)
        set_one_definition_override(str_lower(k), v);

    if (!r.cleared.empty() || !in_set.empty())
        rewrite_overridden_definition();

    return r;
}

void kis_datasource::sync_source_definition_overrides() {
    auto k = datasource_def_override::keys(source_override_opts);

    kis_lock_guard<kis_recursive_shared_mutex> lk(data_mutex, __func__);

    if (std::equal(source_definition_overrides->begin(), source_definition_overrides->end(), k.begin(), k.end()))
        return;

    source_definition_overrides->clear();

    for (auto& s : k)
        source_definition_overrides->push_back(std::move(s));
}

std::vector<std::string> kis_datasource::get_source_definition_overrides() {
    kis_shared_lock<kis_recursive_shared_mutex> lk(data_mutex, "datasource get definition overrides");

    return std::vector<std::string>(source_definition_overrides->begin(), source_definition_overrides->end());
}

std::string kis_datasource::generate_source_definition() {
    return write_source_definition(false);
}

std::string kis_datasource::redacted_source_definition() {
    return redact_source_definition(write_source_definition(true));
}

std::string kis_datasource::redact_own_definition(const std::string& in_definition) {
    const auto def = config_definition::from_line(in_definition);

    if (!def.has_options() || !def.options_split())
        return redact_source_definition(in_definition);

    auto opts = def.last_wins_map();
    bool carried = false;

    {
        kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource redact_own_definition");

        for (auto& [k, v] : opts) {
            const auto m = source_definition_masked.find(k);

            if (m != source_definition_masked.end() && m->second.first == v) {
                v = m->second.second;
                carried = true;
            }
        }
    }

    // The line as given keeps its strays, which its own redaction needs
    if (!carried)
        return redact_source_definition(in_definition);

    for (const auto& [k, v] : config_definition_redacted_values(def))
        opts[k] = v;

    std::string r{def.header()};

    for (const auto& [k, v] : opts) {
        r += r.size() == def.header().size() ? ':' : ',';
        r += k;
        r += '=';

        if (v.find(',') != std::string::npos)
            r.append("\"").append(v).append("\"");
        else
            r += v;
    }

    return redact_source_definition(r);
}

std::string kis_datasource::write_source_definition(bool in_masked) {
    std::stringstream ss;

    kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource generate_interface");

    // The definition the source opens with, so the interface as written
    ss << get_source_interface_raw();

    if (source_definition_opts.size()) {
        ss << ":";

        bool comma = false;

        for (const auto& o : source_definition_opts) {
            if (comma)
                ss << ",";
            comma = true;

            // An override or a confined path changed the value: it is no longer the parsed one
            const auto m = in_masked ? source_definition_masked.find(o.first) : source_definition_masked.end();
            const auto& v = m != source_definition_masked.end() && m->second.first == o.second ?
                m->second.second : o.second;

            // Values with commas, such as channel lists, are quoted so the definition
            // parses the same way when the source is re-opened
            if (v.find(',') != std::string::npos)
                ss << o.first << "=\"" << v << "\"";
            else
                ss << o.first << "=" << v;
        }
    }

    return ss.str();
}


bool kis_datasource::is_secret_definition_opt(const std::string& in_key) {
    return config_definition_secret_option(in_key);
}

std::string kis_datasource::redact_source_definition(const std::string& in_definition) {
    return config_definition_redacted(in_definition);
}

std::map<std::string, std::string> kis_datasource::get_config_overrides(const std::string& in_key) {
    std::map<std::string, std::string> ret;
    auto opts = Globalreg::globalreg->kismet_config->fetch_opt_vec(in_key);

    for (const auto& o : opts) {
        auto toks = str_tokenize(o, ",");

        if (toks.size() != 2)
            continue;

        ret[toks[0]] = toks[1];
    }

    return ret;
}

std::shared_ptr<kis_datasource::tracked_command> kis_datasource::get_command(uint32_t in_transaction) {
    kis_unique_lock<kis_mutex> lk(ext_mutex, "datasource get_command");
    auto i = command_ack_map.find(in_transaction);

    if (i == command_ack_map.end())
        return NULL;

    return i->second;
}

void kis_datasource::cancel_command(uint32_t in_transaction, std::string in_error) {
    kis_unique_lock<kis_mutex> lk(ext_mutex, "datasource cancel_command");

    auto i = command_ack_map.find(in_transaction);
    if (i != command_ack_map.end()) {
        std::shared_ptr<tracked_command> cmd = i->second;

        // Cancel any timers
        if (cmd->timer_id > -1) {
            timetracker->cancel_timer(cmd->timer_id);
            cmd->timer_id = -1;
        }

        // fprintf(stderr, "debug - erasing from command ack via cancel %u\n", in_transaction);
        command_ack_map.erase(i);

        // Cancel any callbacks, zeroing them out as we call them so they
        // can't recurse through
        const auto transaction = cmd->transaction;

        if (cmd->list_cb != NULL) {
            list_callback_t cb = cmd->list_cb;
            cmd->list_cb = NULL;
            lk.unlock();
            run_command_callback([this, cb, transaction]() {
                    cb(std::static_pointer_cast<kis_datasource>(shared_from_this()),
                            transaction, std::vector<shared_interface>());
                    });
            lk.lock();
        } else if (cmd->probe_cb != NULL) {
            probe_callback_t cb = cmd->probe_cb;
            cmd->probe_cb = NULL;
            lk.unlock();
            run_command_callback([cb, transaction, in_error]() { cb(transaction, false, in_error); });
            lk.lock();
        } else if (cmd->open_cb != NULL) {
            open_callback_t cb = cmd->open_cb;
            cmd->open_cb = NULL;
            lk.unlock();
            run_command_callback([cb, transaction, in_error]() { cb(transaction, false, in_error); });
            lk.lock();
        } else if (cmd->configure_cb != NULL) {
            configure_callback_t cb = cmd->configure_cb;
            cmd->configure_cb = NULL;
            lk.unlock();
            run_command_callback([cb, transaction, in_error]() { cb(transaction, false, in_error); });
            lk.lock();
        }
    }
}

void kis_datasource::expire_command(uint32_t in_seqno) {
    kis_unique_lock<kis_mutex> lk(ext_mutex, "datasource expire_command");

    auto ci = command_ack_map.find(in_seqno);
    if (ci == command_ack_map.end())
        return;

    if (!ci->second->open_command) {
        lk.unlock();
        cancel_command(in_seqno, "Command did not complete");
        return;
    }

    // Copied out, so the command is destroyed with its entry, under the lock
    const auto cb = ci->second->open_cb;
    const auto transaction = ci->second->transaction;
    const auto sent_io = ci->second->sent_io.lock();
    command_ack_map.erase(ci);

    // No connection is current while connect_remote moves a new one in, and a connection
    // already freed can't be the current one: either way the open is replaced.  Failing is
    // decided with the erase, under one hold, so an open report can't be applied in between:
    // the handlers drop reports once cancelled is set.
    const auto current_io = get_io();
    const bool replaced = sent_io == nullptr || current_io != sent_io;
    const bool fail_now = !replaced && !cancelled.exchange(true);
    const auto reason = replaced ? std::string{open_replaced_reason} :
        fmt::format("capture tool did not answer the open within {} seconds", open_command_timeout_s);

    // The error logs the reason and stands for the tracker's failed-connect line, so it goes
    // first.  Still under the hold that decided it, as fail_connection, so a connection
    // installed after the decision is neither failed nor closed.
    if (fail_now)
        handle_error(reason);

    lk.unlock();

    if (fail_now)
        close_external_if_io(sent_io);

    if (cb != nullptr)
        run_command_callback([cb, transaction, reason]() { cb(transaction, false, reason); });
}

void kis_datasource::track_open_command(uint32_t in_seqno, unsigned int in_transaction, open_callback_t in_cb,
        const std::shared_ptr<kis_external_io>& in_io) {
    auto cmd = std::make_shared<tracked_command>(in_transaction, in_seqno, this, open_command_timeout_s);
    cmd->open_cb = std::move(in_cb);
    cmd->open_command = true;
    cmd->sent_io = in_io;
    command_ack_map.insert(std::make_pair(in_seqno, cmd));
}

bool kis_datasource::drop_stale_open_report(std::optional<uint32_t> in_seqno, kis_unique_lock<kis_mutex>& lock) {
    if (!in_seqno.has_value()) {
        // A report that can't name its open answers the open waiting on this connection, if any
        const auto io = get_io();
        for (const auto& ci : command_ack_map) {
            if (ci.second->open_command && io != nullptr && ci.second->sent_io.lock() == io)
                return false;
        }
    } else if (auto ci = command_ack_map.find(*in_seqno);
            ci != command_ack_map.end() && ci->second->open_command) {
        if (ci->second->sent_io.lock() == get_io())
            return false;

        const auto cb = ci->second->open_cb;
        const auto transaction = ci->second->transaction;
        command_ack_map.erase(ci);

        if (cb != nullptr) {
            lock.unlock();
            run_command_callback([cb, transaction]() { cb(transaction, false, open_replaced_reason); });
            lock.lock();
        }

        return true;
    }

    // A report for an open that is no longer pending (a close or error cancelled it, or it
    // expired) or was never sent answers nothing here, and must not set up the source.
    // Once per source: a remote can send these as fast as it likes
    if (!stale_open_report_logged) {
        stale_open_report_logged = true;
        const auto src_uuid = get_source_uuid();
        lock.unlock();
        if (in_seqno.has_value())
            _MSG_DEBUG("Data source {} ignored an open report for request {}, which has no pending open",
                    src_uuid, *in_seqno);
        else
            _MSG_DEBUG("Data source {} ignored an open report it could not read, with no open pending",
                    src_uuid);
        lock.lock();
    }

    return true;
}

void kis_datasource::run_command_callback(std::function<void ()> in_cb) {
    if (!ext_mutex.owned_by_this_thread()) {
        in_cb();
        return;
    }

    // Held by the source itself until the callback has run.  Expired only in the
    // destructor, which cancels with the lock held and has to run them now.
    auto self = weak_from_this().lock();
    if (self == nullptr) {
        in_cb();
        return;
    }

    boost::asio::post(Globalreg::globalreg->io,
            [keep = std::move(self), cb = std::move(in_cb)]() {
                cb();
            });
}

void kis_datasource::cancel_all_commands(std::string in_error) {
    kis_unique_lock<kis_mutex> lk(ext_mutex, "datasource cancel_all_commands");

    // fprintf(stderr, "debug - cancel all commands\n");

    while (1) {
        auto i = command_ack_map.begin();

        if (i == command_ack_map.end())
            break;

        lk.unlock();
        cancel_command(i->first, in_error);
        lk.lock();
    }

    command_ack_map.clear();
}

void kis_datasource::handle_msg_proxy(const std::string& msg, const int type) {
    // Every driver's helper sees each probed source; the one that opens it reports
    if (mode_probing || mode_listing)
        return;

    if (type & MSGFLAG_ERROR)
        helper_errors.note_error_message(msg, steady_ms());

    if (!get_source_remote()) {
        _MSG(msg, type);
        return;
    }

    if (const auto suppressed = remote_source_message_log.due())
        kis_log_limited_inject({}, censor::format("{} ({}) - {}", get_source_name(), external_peer_address(), msg),
                *suppressed, type);
}

void kis_datasource::attach_io(std::shared_ptr<kis_external_io> io) {
    helper_errors.reset({});
    kis_external_interface::attach_io(io);
}

bool kis_datasource::attach_tcp_socket(tcp::socket& socket) {
    helper_errors.reset({});
    return kis_external_interface::attach_tcp_socket(socket);
}

void kis_datasource::handle_helper_error(const std::string& in_text) {
    // Only kept while probing or listing (every driver's helper sees a probed source), and
    // during a requested close, whose INFO line gives the reason
    const bool in_log = !(mode_probing || mode_listing || graceful_close_pending || cancelled);
    const auto now_ms = steady_ms();

    // Decided under the slot's lock, logged after it
    const auto receipt = helper_errors.receive(in_text, in_log, now_ms);

    if (!receipt.due)
        return;

    const std::string text = in_text.empty() ? std::string(kis_helper_error_slot::no_text) : in_text;

    // Not the definition, which generate_source_definition builds under ext_mutex
    if (receipt.repeat_key.empty()) {
        _MSG_ERROR("Data source '{}' ('{}') reported an error: {}{}", get_source_name(),
                get_source_interface(), text, kis_log_suppressed_note(*receipt.due));
        return;
    }

    // A remote: its gate across reconnects, this source's line limit, then the limit across
    // all remote sources.  The registry's mutex is a leaf, taken alone here.
    std::optional<uint64_t> repeat;

    {
        auto& gates = remote_gates();
        kis_lock_guard<kis_mutex> lk(gates.mutex, "datasource handle_helper_error remote gates");
        repeat = gates.registry.due(receipt.repeat_key, kis_repeat_gate_kind::helper_error, text);
    }

    if (!repeat)
        return;

    const auto held = helper_errors.line_due(*repeat, now_ms / 1000);

    if (!held)
        return;

    if (const auto suppressed = remote_source_error_log.due_after_held(*held))
        kis_log_limited_inject({}, censor::format("Data source '{}' ('{}') from {} reported an error: {}",
                    get_source_name(), get_source_interface(), external_peer_address(), text),
                *suppressed, MSGFLAG_ERROR);
}

std::string kis_datasource::close_reason(const std::string& in_transport) {
    return helper_errors.close_reason(in_transport, steady_ms());
}

void kis_datasource::handle_frame_error(kis_external_frame_error in_error, size_t in_data_sz) {
    if (!get_source_remote()) {
        kis_external_interface::handle_frame_error(in_error, in_data_sz);
        return;
    }

    trigger_error(frame_error_reason(in_error));
}

void kis_datasource::handle_peer_error(kis_external_peer_error in_error, std::string_view in_line,
        const std::string& in_reason) {
    if (!get_source_remote()) {
        kis_external_interface::handle_peer_error(in_error, in_line, in_reason);
        return;
    }

    trigger_error(in_reason);
}

void kis_datasource::handle_bad_report(const std::string& in_reason) {
    if (!get_source_remote()) {
        _MSG_ERROR("Kismet datasource got {}", in_reason);
        return;
    }

    trigger_error(in_reason);
}

void kis_datasource::handle_packet_shutdown_v3(uint32_t in_seqno, uint16_t code,
        const std::string_view& in_content) {
    if (!get_source_remote()) {
        kis_external_interface::handle_packet_shutdown_v3(in_seqno, code, in_content);
        return;
    }

    std::optional<std::string> reason;
    if (!shutdown_reason_v3(in_content, reason))
        trigger_error("invalid v3 SHUTDOWN");
    else
        trigger_error(remote_shutdown_error(reason));
}

#ifdef HAVE_PROTOBUF_CPP
void kis_datasource::handle_packet_shutdown(uint32_t in_seqno, const std::string_view& in_content) {
    if (!get_source_remote()) {
        kis_external_interface::handle_packet_shutdown(in_seqno, in_content);
        return;
    }

    std::optional<std::string> reason;
    if (!shutdown_reason_v2(in_content, reason))
        trigger_error("invalid SHUTDOWN");
    else
        trigger_error(remote_shutdown_error(reason));
}
#endif

std::string kis_datasource::external_peer_address() {
    auto io = get_io();
    return io != nullptr ? io->remote_addresss() : std::string("closed connection");
}

std::string kis_datasource::external_peer_name() {
    const auto addr = external_peer_address();
    const auto name = get_source_name();

    if (name.empty())
        return fmt::format("capture connection {}", addr);

    return fmt::format("data source '{}' ({})", name, addr);
}

void kis_datasource::handle_rx_packet(std::shared_ptr<kis_packet> packet) {
    auto datasrcinfo = packetchain->new_packet_component<packetchain_comp_datasource>();
    datasrcinfo->ref_source = this;

    packet->insert(pack_comp_datasrc, datasrcinfo);

    // Counted as valid, error, filtered or dropped by the packet chain
    packet_rate_rrd->add_sample(1, Globalreg::globalreg->last_tv_sec);

    // Insert GPS data as soon as possible in the chain if there's no data
    // from the rest of the processing
    if (!packet->gps_info.gps_info_ok && !packet->suppress_gps) {
        // Virtual sources inject packets directly and never set the cached gpstracker
        if (gpstracker != nullptr)
            gpstracker->get_best_location(packet->gps_info);
        else
            Globalreg::fetch_mandatory_global_as<gps_tracker>()->get_best_location(packet->gps_info);
    }

    // Inject the packet into the packetchain if we have one
    packetchain->process_packet(packet);
}

unsigned int kis_datasource::send_configure_channel(const std::string& in_channel, unsigned int in_transaction,
        configure_callback_t in_cb) {

    if (protocol_version < 3) {
#ifdef HAVE_PROTOBUF_CPP
        return send_configure_channel_v2(in_channel, in_transaction, in_cb);
#else
        trigger_error("cannot use v2 protocol on this build");
        return 0;
#endif
    }

    if (protocol_version == 3) {
        return send_configure_channel_v3(in_channel, in_transaction, in_cb);
    }

    std::string err = fmt::format("unknown protocol version {}", protocol_version.load());
    trigger_error(err);
    return 0;
}

unsigned int kis_datasource::send_configure_channel_hop(double in_rate, std::shared_ptr<tracker_element_vector_string> in_chans,
        bool in_shuffle, unsigned int in_offt, unsigned int in_transaction,
        configure_callback_t in_cb) {

    if (protocol_version < 3) {
#ifdef HAVE_PROTOBUF_CPP
        return send_configure_channel_hop_v2(in_rate, in_chans, in_shuffle, in_offt, in_transaction, in_cb);
#else
        trigger_error("cannot use v2 protocol on this build");
        return 0;
#endif
    }

    if (protocol_version == 3) {
        return send_configure_channel_hop_v3(in_rate, in_chans, in_shuffle, in_offt, in_transaction, in_cb);
    }

    trigger_error(fmt::format("unknown protocol version {}", protocol_version.load()));
    return 0;
}

unsigned int kis_datasource::send_list_interfaces(unsigned int in_transaction, list_callback_t in_cb) {
    if (protocol_version < 3) {
#ifdef HAVE_PROTOBUF_CPP
        return send_list_interfaces_v2(in_transaction, in_cb);
#else
        trigger_error("cannot use v2 protocol on this build");
        return 0;
#endif
    }

    if (protocol_version == 3) {
        return send_list_interfaces_v3(in_transaction, in_cb);
    }

    trigger_error(fmt::format("unknown protocol version {}", protocol_version.load()));
    return 0;
}

unsigned int kis_datasource::send_open_source(const std::string& in_definition, unsigned int in_transaction,
        open_callback_t in_cb) {
    if (protocol_version < 3) {
#ifdef HAVE_PROTOBUF_CPP
        return send_open_source_v2(in_definition, in_transaction, in_cb);
#else
        trigger_error("cannot use v2 protocol on this build");
        return 0;
#endif
    }

    if (protocol_version == 3) {
        return send_open_source_v3(in_definition, in_transaction, in_cb);
    }

    trigger_error(fmt::format("unknown protocol version {}", protocol_version.load()));
    return 0;
}

unsigned int kis_datasource::send_probe_source(const std::string& in_definition, unsigned int in_transaction,
        probe_callback_t in_cb) {
    if (protocol_version < 3) {
#ifdef HAVE_PROTOBUF_CPP
        return send_probe_source_v2(in_definition, in_transaction, in_cb);
#else
        trigger_error("cannot use v2 protocol on this build");
        return 0;
#endif
    }

    if (protocol_version == 3) {
        return send_probe_source_v3(in_definition, in_transaction, in_cb);
    }

    trigger_error(fmt::format("unknown protocol version {}", protocol_version.load()));
    return 0;
}

namespace {
    uint64_t realtime_ns() {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
    }
}

bool kis_datasource::dispatch_rx_packet_v3(std::shared_ptr<boost::asio::streambuf> buffer,
        uint16_t command, uint16_t code,
        uint32_t seqno, const std::string_view& content) {

    // Arrival time for a hop sync exchange, before anything else runs
    const uint64_t rx_ns = command == KIS_EXTERNAL_V3_KDS_TIMESYNCREQ ? realtime_ns() : 0;

    if (kis_external_interface::dispatch_rx_packet_v3(buffer, command, code, seqno, content)) {
        return true;
    }

    // v3 drops explicit error/warning reports and rolls them into the return codes of the
    // packet headers itself.  The error message is sent as a message prior to the packet
    // being sent.
    switch (command) {
        case KIS_EXTERNAL_V3_KDS_CONFIGREPORT:
            handle_packet_configure_report_v3(seqno, code, content);
            return true;
        case KIS_EXTERNAL_V3_KDS_PACKET:
            handle_packet_data_report_v3(seqno, code, content, std::move(buffer));
            return true;
        case KIS_EXTERNAL_V3_KDS_LISTREPORT:
            handle_packet_interfaces_report_v3(seqno, code, content);
            return true;
        case KIS_EXTERNAL_V3_KDS_OPENREPORT:
            handle_packet_opensource_report_v3(seqno, code, content);
            return true;
        case KIS_EXTERNAL_V3_KDS_PROBEREPORT:
            handle_packet_probesource_report_v3(seqno, code, content);
            return true;
        case KIS_EXTERNAL_V3_KDS_TIMESYNCREQ:
            handle_packet_timesync_req_v3(seqno, rx_ns, content);
            return true;
        case KIS_EXTERNAL_V3_KDS_HOPREPORT:
            handle_packet_hop_report_v3(seqno, code, content);
            return true;
        case KIS_EXTERNAL_V3_KDS_ENVREPORT:
            handle_packet_env_report_v3(seqno, code, content);
            return true;
    }

    return false;
}

void kis_datasource::handle_packet_env_report_v3(uint32_t in_seqno, uint16_t code,
        const std::string_view& in_packet) {
    auto sink = Globalreg::fetch_global_as<env_report_sink>();

    if (sink == nullptr)
        return;

    // Only after asking for them; old servers drop them just the same
    if (env_report_ms == 0) {
        sink->env_source_report_dropped();
        return;
    }

    env_report report;
    std::string err;

    // Parsed without any lock held; the sink takes its own
    if (!env_report_parse(in_packet, report, err)) {
        sink->env_source_report_dropped();

        if (!env_report_warned.exchange(true))
            _MSG_ERROR("Source '{}' sent a malformed sensor report ({}); further malformed "
                    "reports are counted without logging", get_source_name(), err);
        return;
    }

    sink->env_source_report(get_source_uuid(), get_source_name(), report);
}

void kis_datasource::handle_packet_timesync_req_v3(uint32_t in_seqno, uint64_t in_rx_ns,
        const std::string_view& in_packet) {
    mpack_tree_raii tree;
    mpack_node_t root;

    mpack_tree_init_data(&tree, in_packet.data(), in_packet.length());

    if (!mpack_tree_try_parse(&tree)) {
        handle_bad_report("unparseable v3 TIMESYNCREQ");
        return;
    }

    root = mpack_tree_root(&tree);

    auto t1 = mpack_node_u64(mpack_node_map_uint(root, KIS_EXTERNAL_V3_KDS_TIMESYNCREQ_FIELD_T1));

    if (mpack_tree_error(&tree) != mpack_ok) {
        handle_bad_report("malformed v3 TIMESYNCREQ");
        return;
    }

    // A source asks only after a hop config told it to sync; it can't make us send
    // anything else, and the answer is the same size as the question
    if (!hop_sync)
        return;

    helper_synced = true;

    mpack_growable_buf buf;
    mpack_writer_t writer;

    mpack_writer_init_growable(&writer, &buf.data, &buf.size);

    mpack_build_map(&writer);
    mpack_write_u16(&writer, KIS_EXTERNAL_V3_KDS_TIMESYNCREPORT_FIELD_T1);
    mpack_write_u64(&writer, t1);
    mpack_write_u16(&writer, KIS_EXTERNAL_V3_KDS_TIMESYNCREPORT_FIELD_RX);
    mpack_write_u64(&writer, in_rx_ns);
    mpack_write_u16(&writer, KIS_EXTERNAL_V3_KDS_TIMESYNCREPORT_FIELD_TX);
    mpack_write_u64(&writer, realtime_ns());
    mpack_complete_map(&writer);

    if (mpack_writer_destroy(&writer) != mpack_ok) {
        _MSG_ERROR("Kismet datasource failed serializing v3 TIMESYNCREPORT");
        return;
    }

    send_packet_v3(KIS_EXTERNAL_V3_KDS_TIMESYNCREPORT, in_seqno, 1, buf.data, buf.size);
}

void kis_datasource::handle_packet_hop_report_v3(uint32_t in_seqno, uint16_t code,
        const std::string_view& in_packet) {
    mpack_tree_raii tree;
    mpack_node_t root;

    mpack_tree_init_data(&tree, in_packet.data(), in_packet.length());

    if (!mpack_tree_try_parse(&tree)) {
        handle_bad_report("unparseable v3 HOPREPORT");
        return;
    }

    root = mpack_tree_root(&tree);

    struct switch_stats {
        // block sent
        bool present = false;
        // times sent: the interval had switches
        bool timed = false;
        uint64_t total = 0;
        uint32_t mean_us = 0;
        uint32_t min_us = 0;
        uint32_t max_us = 0;
    };

    auto u32_opt = [&](mpack_node_t map, unsigned int field) -> uint32_t {
        auto n = mpack_node_map_uint_optional(map, field);
        return mpack_node_is_missing(n) ? 0 : mpack_node_u32(n);
    };

    auto u64_opt = [&](mpack_node_t map, unsigned int field) -> uint64_t {
        auto n = mpack_node_map_uint_optional(map, field);
        return mpack_node_is_missing(n) ? 0 : mpack_node_u64(n);
    };

    auto read_switch = [&](unsigned int field) -> switch_stats {
        switch_stats st;
        auto n = mpack_node_map_uint_optional(root, field);

        if (mpack_node_is_missing(n))
            return st;

        st.present = true;
        st.total = u64_opt(n, KIS_EXTERNAL_V3_KDS_SUB_SWITCH_FIELD_TOTAL);

        if (u32_opt(n, KIS_EXTERNAL_V3_KDS_SUB_SWITCH_FIELD_COUNT) > 0) {
            st.timed = true;
            st.mean_us = u32_opt(n, KIS_EXTERNAL_V3_KDS_SUB_SWITCH_FIELD_MEAN_US);
            st.min_us = u32_opt(n, KIS_EXTERNAL_V3_KDS_SUB_SWITCH_FIELD_MIN_US);
            st.max_us = u32_opt(n, KIS_EXTERNAL_V3_KDS_SUB_SWITCH_FIELD_MAX_US);
        }

        return st;
    };

    auto chan = read_switch(KIS_EXTERNAL_V3_KDS_HOPREPORT_FIELD_CHANSWITCH);
    auto band = read_switch(KIS_EXTERNAL_V3_KDS_HOPREPORT_FIELD_BANDSWITCH);

    auto missed = u64_opt(root, KIS_EXTERNAL_V3_KDS_HOPREPORT_FIELD_MISSED);
    auto failed = u64_opt(root, KIS_EXTERNAL_V3_KDS_HOPREPORT_FIELD_FAILED);

    uint8_t state = KIS_EXTERNAL_V3_HOPSYNC_OFF;
    auto state_n = mpack_node_map_uint_optional(root, KIS_EXTERNAL_V3_KDS_HOPREPORT_FIELD_SYNC_STATE);
    if (!mpack_node_is_missing(state_n))
        state = mpack_node_u8(state_n);

    auto sync_err_us = u32_opt(root, KIS_EXTERNAL_V3_KDS_HOPREPORT_FIELD_SYNC_ERR_US);

    int64_t offset_us = 0;
    auto offset_n = mpack_node_map_uint_optional(root, KIS_EXTERNAL_V3_KDS_HOPREPORT_FIELD_SYNC_OFFSET_US);
    if (!mpack_node_is_missing(offset_n))
        offset_us = mpack_node_i64(offset_n);

    int32_t drift_ppb = 0;
    auto drift_n = mpack_node_map_uint_optional(root, KIS_EXTERNAL_V3_KDS_HOPREPORT_FIELD_SYNC_DRIFT_PPB);
    if (!mpack_node_is_missing(drift_n))
        drift_ppb = mpack_node_i32(drift_n);

    if (mpack_tree_error(&tree) != mpack_ok) {
        handle_bad_report("malformed v3 HOPREPORT");
        return;
    }

    std::string state_s;
    switch (state) {
        case KIS_EXTERNAL_V3_HOPSYNC_LOCAL:
            state_s = "local";
            break;
        case KIS_EXTERNAL_V3_HOPSYNC_SYNCED:
            state_s = "synced";
            break;
        default:
            state_s = "off";
            break;
    }

    kis_lock_guard<kis_recursive_shared_mutex> lk(data_mutex, "datasource handle_packet_hop_report_v3");

    if (hop_timing == nullptr) {
        hop_timing =
            Globalreg::globalreg->entrytracker->get_shared_instance_as<kis_datasource_hop_timing>(hop_timing_id);
        insert(hop_timing);
    }

    hop_timing->set_last_report(Globalreg::globalreg->last_tv_sec);

    // Times keep the last interval which had switches
    hop_timing->set_chan_switch_total(chan.total);
    if (chan.timed) {
        hop_timing->set_chan_switch_mean_us(chan.mean_us);
        hop_timing->set_chan_switch_min_us(chan.min_us);
        hop_timing->set_chan_switch_max_us(chan.max_us);
    }

    hop_timing->set_band_switch_known(band.present);
    hop_timing->set_band_switch_total(band.total);
    if (band.timed) {
        hop_timing->set_band_switch_mean_us(band.mean_us);
        hop_timing->set_band_switch_min_us(band.min_us);
        hop_timing->set_band_switch_max_us(band.max_us);
    }

    hop_timing->set_missed_slots(missed);
    hop_timing->set_failed_switches(failed);

    hop_timing->set_sync_state(state_s);
    hop_timing->set_sync_err_us(sync_err_us);
    hop_timing->set_sync_offset_us(offset_us);
    hop_timing->set_sync_drift_ppb(drift_ppb);
}

void kis_datasource::handle_probesource_report_v3_callback(uint32_t in_seqno, uint16_t code,
        kis_unique_lock<kis_mutex>& lock, const std::string& msg) {

    // Get the sequence number and look up our command
    auto ci = command_ack_map.find(in_seqno);
    if (ci != command_ack_map.end()) {
        auto cb = ci->second->probe_cb;
        auto transaction = ci->second->transaction;

        command_ack_map.erase(ci);

        if (cb != nullptr) {
            lock.unlock();
            cb(transaction, code != 0, msg);
            lock.lock();
        }
    }
}

void kis_datasource::handle_packet_probesource_report_v3(uint32_t seqno, uint16_t code,
        const std::string_view& in_packet) {
    kis_unique_lock<kis_mutex> lock(ext_mutex, std::defer_lock, "datasource handle_packet_probe_report_v3");
    lock.lock();

    mpack_tree_raii tree;
    mpack_node_t root;

    mpack_tree_init_data(&tree, in_packet.data(), in_packet.length());

    if (!mpack_tree_try_parse(&tree)) {
        _MSG_ERROR("Kismet external interface got unparseable v3 PROBEREPORT");
        trigger_error("invalid v3 PROBEREPORT");
        return;
    }

    root = mpack_tree_root(&tree);

    auto report_seqno = mpack_node_u32(mpack_node_map_uint(root, KIS_EXTERNAL_V3_KDS_PROBEREPORT_FIELD_SEQNO));
    if (mpack_tree_error(&tree) != mpack_ok) {
        _MSG_ERROR("Kismet datasource got malformed v3 PROBEREPORT");
        trigger_error("invalid v3 PROBEREPORT");
        return;
    }

    std::string msg;
    auto msg_n = mpack_node_map_uint_optional(root, KIS_EXTERNAL_V3_KDS_PROBEREPORT_FIELD_MSG);
    if (!mpack_node_is_missing(msg_n)) {
        auto msg_len = mpack_node_data_len(msg_n);
        if (mpack_tree_error(&tree) != mpack_ok) {
            _MSG_ERROR("Kismet datasource got malformed v3 PROBEREPORT");
            trigger_error("invalid v3 PROBEREPORT");
            handle_probesource_report_v3_callback(report_seqno, 0, lock, "invalid v3 PROBEREPORT");
            return;
        }

        msg = clean_capture_text(mpack_node_data(msg_n), msg_len);
    }

    /* interface sub block */
    if (mpack_node_map_contains_uint(root, KIS_EXTERNAL_V3_KDS_PROBEREPORT_FIELD_INTERFACE)) {
        auto subif = mpack_node_map_uint(root, KIS_EXTERNAL_V3_KDS_PROBEREPORT_FIELD_INTERFACE);

        if (mpack_node_map_contains_uint(subif, KIS_EXTERNAL_V3_KDS_SUB_INTERFACE_FIELD_CHAN_LIST)) {
            auto chanvec = mpack_node_map_uint(subif, KIS_EXTERNAL_V3_KDS_SUB_INTERFACE_FIELD_CHAN_LIST);
            auto chans_sz = mpack_node_array_length(chanvec);
            if (mpack_tree_error(&tree) != mpack_ok) {
                _MSG_ERROR("Kismet datasource got malformed v3 PROBEREPORT");
                trigger_error("invalid v3 PROBEREPORT");
                handle_probesource_report_v3_callback(report_seqno, 0, lock, "invalid v3 PROBEREPORT");
                return;
            }

            std::vector<std::string> chans;

            for (size_t szi = 0; szi < chans_sz; szi++) {
                auto ch_n = mpack_node_array_at(chanvec, szi);
                auto ch_sz = mpack_node_data_len(ch_n);

                if (mpack_tree_error(&tree) != mpack_ok ||
                        !capture_id_ok(mpack_node_data(ch_n), ch_sz, capture_channel_max_len)) {
                    _MSG_ERROR("Kismet datasource got malformed v3 PROBEREPORT");
                    trigger_error("invalid v3 PROBEREPORT");
                    handle_probesource_report_v3_callback(report_seqno, 0, lock, "invalid v3 PROBEREPORT");
                    return;
                }

                chans.push_back(std::string(mpack_node_data(ch_n), ch_sz));
            }

            set_int_source_hop_list(chans);
        }

        if (mpack_node_map_contains_uint(subif, KIS_EXTERNAL_V3_KDS_SUB_INTERFACE_FIELD_CHANNEL)) {
            auto ch_n = mpack_node_map_uint(subif, KIS_EXTERNAL_V3_KDS_SUB_INTERFACE_FIELD_CHANNEL);
            auto ch_sz = mpack_node_data_len(ch_n);

            if (mpack_tree_error(&tree) != mpack_ok ||
                    !capture_id_ok(mpack_node_data(ch_n), ch_sz, capture_channel_max_len)) {

                _MSG_ERROR("Kismet datasource got malformed v3 PROBEREPORT");
                trigger_error("invalid v3 PROBEREPORT");
                handle_probesource_report_v3_callback(report_seqno, 0, lock, "invalid v3 PROBEREPORT");
                return;
            }

            set_int_source_channel(std::string(mpack_node_data(ch_n), ch_sz));
        }

        if (mpack_node_map_contains_uint(subif, KIS_EXTERNAL_V3_KDS_SUB_INTERFACE_FIELD_HW)) {
            auto hw_n = mpack_node_map_uint(subif, KIS_EXTERNAL_V3_KDS_SUB_INTERFACE_FIELD_HW);
            auto hw_sz = mpack_node_data_len(hw_n);

            if (mpack_tree_error(&tree) != mpack_ok) {
                _MSG_ERROR("Kismet datasource got malformed v3 PROBEREPORT");
                trigger_error("invalid v3 PROBEREPORT");
                handle_probesource_report_v3_callback(report_seqno, 0, lock, "invalid v3 PROBEREPORT");
                return;
            }

            set_int_source_hardware(clean_capture_text(mpack_node_data(hw_n), hw_sz));
            probe_found_hardware = hw_sz > 0;
        }
    }

    handle_probesource_report_v3_callback(report_seqno, code, lock, msg);
}

void kis_datasource::handle_interfaces_report_v3_callback(uint32_t in_seqno, uint16_t code,
        kis_unique_lock<kis_mutex>& lock, std::vector<shared_interface>& interfaces) {

    // Get the sequence number and look up our command
    auto ci = command_ack_map.find(in_seqno);
    if (ci != command_ack_map.end()) {
        auto cb = ci->second->list_cb;
        auto transaction = ci->second->transaction;

        command_ack_map.erase(ci);

        if (cb != nullptr) {
            lock.unlock();
            cb(std::static_pointer_cast<kis_datasource>(shared_from_this()), transaction, interfaces);
            lock.lock();
        }
    }
}

void kis_datasource::handle_packet_interfaces_report_v3(uint32_t seqno, uint16_t code,
        const std::string_view& in_packet) {

    // Pure decode of the caller's buffer; nothing shared until the lock
    const auto report = decode_listreport(in_packet, code);

    kis_unique_lock<kis_mutex> lock(ext_mutex, std::defer_lock, "datasource handle_packet_interfaces_report_v3");
    lock.lock();

    std::vector<shared_interface> ifaces;

    switch (report.status) {
        case kis_listreport_status::unparseable:
            _MSG_ERROR("Kismet external interface got unparseable v3 LISTREPORT");
            trigger_error("invalid v3 LISTREPORT");
            return;
        case kis_listreport_status::no_seqno:
            _MSG_ERROR("Kismet datasource got malformed v3 LISTREPORT");
            trigger_error("invalid v3 LISTREPORT");
            return;
        case kis_listreport_status::helper_error:
            trigger_error(report.msg);
            set_int_source_error_reason(report.msg);
            handle_interfaces_report_v3_callback(report.seqno, code, lock, ifaces);
            return;
        case kis_listreport_status::malformed:
        case kis_listreport_status::ok:
            break;
    }

    auto builder = get_source_builder();
    const auto hw_group = builder == nullptr ? std::string{} :
        datasource_hwid::key_group(builder->get_hw_share_group(), builder->get_source_type());

    // A malformed report still answers with the entries decoded before the bad field
    for (const auto& li : report.ifaces) {
        auto intf = std::make_shared<kis_datasource_interface>(listed_interface_entry_id);
        intf->set_prototype(builder);
        intf->set_datasource_version(report.version);
        intf->populate(li.iface, li.flags);

        if (li.capif)
            intf->set_cap_interface(*li.capif);

        if (li.hardware)
            intf->set_hardware(*li.hardware);

        if (li.hw_id)
            intf->set_hw_key(datasource_hwid::hw_key(hw_group, *li.hw_id));

        ifaces.push_back(intf);
    }

    const bool warn_hwid = report.n_hwid_ignored > 0 && builder != nullptr && builder->claim_hw_id_warning();

    if (report.status == kis_listreport_status::malformed) {
        _MSG_ERROR("Kismet datasource got malformed v3 LISTREPORT");
        trigger_error("invalid v3 LISTREPORT");
        handle_interfaces_report_v3_callback(report.seqno, 1, lock, ifaces);
        return;
    }

    handle_interfaces_report_v3_callback(report.seqno, code, lock, ifaces);

    const auto n_refused = report.n_refused;

    if (warn_hwid) {
        lock.unlock();
        _MSG_ERROR("The {} capture tool listed {} interface(s) with a hardware id Kismet doesn't "
                "accept; they're listed on their own.  This is reported once.",
                builder->get_source_type(), report.n_hwid_ignored);
        lock.lock();
    }

    if (n_refused > 0) {
        lock.unlock();

        if (get_source_remote()) {
            trigger_error(fmt::format("listed {} interface(s) whose name, flags or capture interface "
                        "isn't printable text", n_refused));
            return;
        }

        _MSG_ERROR("A capture tool listed {} interface(s) whose name, flags or capture interface "
                "isn't printable text; they can't be opened and aren't offered.", n_refused);
    }
}


void kis_datasource::handle_configsource_report_v3_callback(uint32_t in_seqno, uint16_t code,
        kis_unique_lock<kis_mutex>& lock, const std::string& msg) {

    // Get the sequence number and look up our command
    auto ci = command_ack_map.find(in_seqno);
    if (ci != command_ack_map.end()) {
        auto cb = ci->second->configure_cb;
        auto transaction = ci->second->transaction;

        command_ack_map.erase(ci);

        if (cb != nullptr) {
            lock.unlock();
            cb(transaction, code != 0, msg);
            lock.lock();
        }
    }
}

void kis_datasource::handle_packet_configure_report_v3(uint32_t seqno, uint16_t code,
        const std::string_view& in_packet) {
    kis_unique_lock<kis_mutex> lock(ext_mutex, std::defer_lock, "datasource handle_packet_configure_report_v3");
    lock.lock();

    mpack_tree_raii tree;
    mpack_node_t root;

    // _MSG_DEBUG("got config report {} code {}", seqno, code);

    mpack_tree_init_data(&tree, in_packet.data(), in_packet.length());

    if (!mpack_tree_try_parse(&tree)) {
        _MSG_ERROR("Kismet external interface got unparseable v3 CONFIGREPORT");
        trigger_error("invalid v3 CONFIGREPORT (unparseable)");
        return;
    }

    root = mpack_tree_root(&tree);

    auto report_seqno = mpack_node_u32(mpack_node_map_uint(root, KIS_EXTERNAL_V3_KDS_CONFIGREPORT_FIELD_SEQNO));
    if (mpack_tree_error(&tree) != mpack_ok) {
        _MSG_ERROR("Kismet datasource got malformed v3 CONFIGUREREPORT (no seqno)");
        trigger_error("invalid v3 CONFIGUREREPORT (no seqno)");
        return;
    }

    std::string msg;
    auto msg_n = mpack_node_map_uint_optional(root, KIS_EXTERNAL_V3_KDS_CONFIGREPORT_FIELD_MSG);
    if (!mpack_node_is_missing(msg_n)) {
        auto msg_sz = mpack_node_data_len(msg_n);
        auto msg_s = mpack_node_str(msg_n);

        if (mpack_tree_error(&tree) != mpack_ok) {
            _MSG_ERROR("Kismet datasource got malformed v3 CONFIGUREREPORT");
            trigger_error("invalid v3 CONFIGUREREPORT");
            handle_configsource_report_v3_callback(report_seqno, 0, lock, "invalid v3 CONFIGUREREPORT");
            return;
        }

        msg = clean_capture_text(msg_s, msg_sz);
    }

    if (code == 0) {
        // Looked up first: the error cancels every pending command
        std::optional<std::string> dropped;
        if (auto ci = command_ack_map.find(report_seqno); ci != command_ack_map.end())
            dropped = channel_command_reported(*ci->second, false, msg);

        trigger_error(msg);
        set_int_source_error_reason(msg);
        handle_configsource_report_v3_callback(report_seqno, code, lock, msg);

        if (dropped.has_value()) {
            lock.unlock();
            _MSG_ERROR("{}", *dropped);
        }

        return;
    }

    auto channel_n = mpack_node_map_uint_optional(root, KIS_EXTERNAL_V3_KDS_CONFIGREPORT_FIELD_CHANNEL);
    auto hopmap = mpack_node_map_uint_optional(root, KIS_EXTERNAL_V3_KDS_CONFIGREPORT_FIELD_CHANHOPBLOCK);

    if (!mpack_node_is_missing(channel_n)) {
        auto chan_sz = mpack_node_data_len(channel_n);
        auto chan_s = mpack_node_str(channel_n);

        if (mpack_tree_error(&tree) != mpack_ok || !capture_id_ok(chan_s, chan_sz, capture_channel_max_len)) {
            _MSG_ERROR("Kismet datasource got malformed v3 CONFIGUREREPORT");
            trigger_error("invalid v3 CONFIGUREREPORT");
            handle_configsource_report_v3_callback(report_seqno, 0, lock, "invalid v3 CONFIGUREREPORT");
            return;
        }

        set_int_source_hopping(false);
        set_int_source_channel(std::string(chan_s, chan_sz));

        // _MSG_DEBUG("got CONFIGREPORT for {}/{} seqno {} single channel {} disabling hopping", get_source_name(), get_source_uuid(), seqno, get_source_channel());
    }

    if (!mpack_node_is_missing(hopmap)) {
        if (mpack_tree_error(&tree) != mpack_ok) {
            _MSG_ERROR("Kismet datasource got malformed v3 CONFIGUREREPORT");
            trigger_error("invalid v3 CONFIGUREREPORT");
            handle_configsource_report_v3_callback(report_seqno, 0, lock, "invalid v3 CONFIGUREREPORT");
            return;
        }

        set_int_source_hopping(true);

        if (channel_unknown_while_hopping())
            set_int_source_channel("");

        auto rate_n = mpack_node_map_uint_optional(hopmap, KIS_EXTERNAL_V3_KDS_SUB_CHANHOP_FIELD_RATE);
        if (!mpack_node_is_missing(rate_n)) {
            auto rate = mpack_node_float(rate_n);
            if (mpack_tree_error(&tree) != mpack_ok) {
                _MSG_ERROR("Kismet datasource got malformed v3 CONFIGUREREPORT");
                trigger_error("invalid v3 CONFIGUREREPORT");
                handle_configsource_report_v3_callback(report_seqno, 0, lock, "invalid v3 CONFIGUREREPORT");
                return;
            }

            set_int_source_hop_rate(rate);
        } else {
            // _MSG_DEBUG("got CONFIGREPORT for {}/{} seqno {} with no CHANHOP_FIELD_RATE", get_source_name(), get_source_uuid(), seqno);
            // don't actually disable channel hopping here; this is an invalid state to be in but we
            // won't have a channel reported for our non-hopping channel
            // set_int_source_hopping(false);
        }


        auto shuffle_n = mpack_node_map_uint_optional(hopmap, KIS_EXTERNAL_V3_KDS_SUB_CHANHOP_FIELD_SHUFFLE);
        if (!mpack_node_is_missing(shuffle_n)) {
            auto shuffle = mpack_node_bool(shuffle_n);
            if (mpack_tree_error(&tree) != mpack_ok) {
                _MSG_ERROR("Kismet datasource got malformed v3 CONFIGUREREPORT");
                trigger_error("invalid v3 CONFIGUREREPORT");
                handle_configsource_report_v3_callback(report_seqno, 0, lock, "invalid v3 CONFIGUREREPORT");
                return;
            }

            set_int_source_hop_shuffle(shuffle);
        } else {
            set_int_source_hop_shuffle(false);
        }

        auto skip_n = mpack_node_map_uint_optional(hopmap, KIS_EXTERNAL_V3_KDS_SUB_CHANHOP_FIELD_SKIP);
        if (!mpack_node_is_missing(skip_n)) {
            auto skip = mpack_node_u16(skip_n);
            if (mpack_tree_error(&tree) != mpack_ok) {
                _MSG_ERROR("Kismet datasource got malformed v3 CONFIGUREREPORT");
                trigger_error("invalid v3 CONFIGUREREPORT");
                handle_configsource_report_v3_callback(report_seqno, 0, lock, "invalid v3 CONFIGUREREPORT");
                return;
            }

            set_int_source_hop_shuffle_skip(skip);
        }

        auto offset_n = mpack_node_map_uint_optional(hopmap, KIS_EXTERNAL_V3_KDS_SUB_CHANHOP_FIELD_OFFSET);
        if (!mpack_node_is_missing(offset_n)) {
            auto offset = mpack_node_u16(offset_n);
            if (mpack_tree_error(&tree) != mpack_ok) {
                _MSG_ERROR("Kismet datasource got malformed v3 CONFIGUREREPORT");
                trigger_error("invalid v3 CONFIGUREREPORT");
                handle_configsource_report_v3_callback(report_seqno, 0, lock, "invalid v3 CONFIGUREREPORT");
                return;
            }

            set_int_source_hop_offset(offset);
        }

        auto chanvec = mpack_node_map_uint_optional(hopmap, KIS_EXTERNAL_V3_KDS_SUB_CHANHOP_FIELD_CHAN_LIST);
        if (!mpack_node_is_missing(chanvec)) {
            auto chans_sz = mpack_node_array_length(chanvec);
            if (mpack_tree_error(&tree) != mpack_ok) {
                _MSG_ERROR("Kismet datasource got malformed v3 CONFIGUREREPORT");
                trigger_error("invalid v3 CONFIGUREREPORT");
                handle_configsource_report_v3_callback(report_seqno, 0, lock, "invalid v3 CONFIGUREREPORT");
                return;
            }

            std::vector<std::string> chans;

            for (size_t szi = 0; szi < chans_sz; szi++) {
                auto chan_n = mpack_node_array_at(chanvec, szi);
                auto chan_s = mpack_node_str(chan_n);
                auto chan_sz = mpack_node_data_len(chan_n);

                if (mpack_tree_error(&tree) != mpack_ok || !capture_id_ok(chan_s, chan_sz, capture_channel_max_len)) {
                    _MSG_ERROR("Kismet datasource got malformed v3 CONFIGUREREPORT");
                    trigger_error("invalid v3 CONFIGUREREPORT");
                    handle_configsource_report_v3_callback(report_seqno, 0, lock, "invalid v3 CONFIGUREREPORT");
                    return;
                }

                chans.push_back(std::string(chan_s, chan_sz));
            }

            set_int_source_hop_list(chans);
        }
    }

    // Recorded before the callback, so a caller told it worked finds it kept
    if (auto ci = command_ack_map.find(report_seqno); ci != command_ack_map.end())
        channel_command_reported(*ci->second, true, msg);

    handle_configsource_report_v3_callback(report_seqno, code, lock, msg);
}

// Every successful open, from startup, the API, or a retry after an error
void kis_datasource::publish_source_opened() {
    auto evt = eventbus->get_eventbus_event(event_datasource_opened());
    evt->get_event_content()->insert(event_datasource_opened(), source_uuid);
    eventbus->publish(evt);
}

void kis_datasource::note_source_opened() {
    source_opened_once = true;
    error_line_gate.opened();
    source_error_gate.opened();
    helper_errors.opened(steady_ms() / 1000);
    retry_open_window.opened();

    if (!remote_repeat_key.empty()) {
        auto& gates = remote_gates();
        kis_lock_guard<kis_mutex> lk(gates.mutex, "datasource note_source_opened remote gates");
        gates.registry.opened(remote_repeat_key);
    }
}

std::optional<uint64_t> kis_datasource::repeat_due(kis_repeat_gate_kind in_kind, const std::string& in_reason) {
    if (remote_repeat_key.empty()) {
        switch (in_kind) {
            case kis_repeat_gate_kind::error_line:
                return error_line_gate.due(in_reason);
            case kis_repeat_gate_kind::source_error:
                return source_error_gate.due(in_reason);
            case kis_repeat_gate_kind::connect_error:
            case kis_repeat_gate_kind::helper_error:
            case kis_repeat_gate_kind::definition_warning:
                break;
        }

        return 0;
    }

    auto& gates = remote_gates();
    kis_lock_guard<kis_mutex> lk(gates.mutex, "datasource repeat_due remote gates");
    return gates.registry.due(remote_repeat_key, in_kind, in_reason);
}

std::optional<uint64_t> kis_datasource::remote_connect_error_due(const std::string& in_reason) {
    kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource remote_connect_error_due");

    if (remote_failure_logged)
        return std::nullopt;

    return repeat_due(kis_repeat_gate_kind::connect_error, in_reason);
}

std::string kis_datasource::channel_key(const std::string& in_channel) const {
    return datasource_channels::channel_text_key(in_channel);
}

void kis_datasource::handle_opensource_report_v3_callback(uint32_t in_seqno, uint16_t code,
        kis_unique_lock<kis_mutex>& lock, const std::string& msg) {

    // Get the sequence number and look up our command
    auto ci = command_ack_map.find(in_seqno);
    if (ci != command_ack_map.end()) {
        auto cb = ci->second->open_cb;
        auto transaction = ci->second->transaction;

        command_ack_map.erase(ci);

        if (cb != nullptr) {
            lock.unlock();
            cb(transaction, code != 0, msg);
            lock.lock();
        }
    }
}

void kis_datasource::log_bad_reported_uuid(const std::string& in_problem) {
    const auto builder = get_source_builder();
    const auto type = builder != nullptr ? builder->get_source_type() : std::string{"unknown"};

    if (!get_source_remote()) {
        _MSG_ERROR("The {} capture tool reported {} for data source '{}'; Kismet uses UUID {} for it "
                "instead.  Set uuid= in the source definition to choose one.",
                type, in_problem, get_source_name(), get_source_uuid().uuid_to_string());
        return;
    }

    if (const auto suppressed = remote_source_uuid_log.due())
        kis_log_limited_inject({}, censor::format("The {} capture tool reported {} for data source '{}' from {}; "
                    "Kismet uses UUID {} for it instead.  Set uuid= in the source definition to choose one.",
                    type, in_problem, get_source_name(), external_peer_address(), get_source_uuid().uuid_to_string()),
                *suppressed, MSGFLAG_ERROR);
}

bool kis_datasource::settle_provisional_uuid(const std::optional<uuid>& in_reported, uint32_t in_seqno,
        kis_unique_lock<kis_mutex>& lock) {
    if (!provisional_uuid)
        return true;

    // Without a usable UUID from the capture tool the provisional one stays, as the time
    // UUID a first open would have made
    provisional_uuid = false;

    if (!in_reported.has_value() || in_reported->error || *in_reported == 0 ||
            *in_reported == get_source_uuid())
        return true;

    const uuid prev = get_source_uuid();
    set_source_uuid(*in_reported);

    // The tracker takes dst_lock, which orders before ext_mutex
    auto self = std::static_pointer_cast<kis_datasource>(shared_from_this());
    auto datasourcetracker = Globalreg::fetch_global_as<datasource_tracker>();

    lock.unlock();
    auto conflict = datasourcetracker == nullptr ? std::string{} :
        datasourcetracker->replace_source_uuid(self, prev);
    lock.lock();

    // Closed while unlocked: the close failed the open
    if (conflict.empty())
        return !cancelled;

    // Stays listed under its own UUID, stopped and in error: two sources must not share a
    // UUID, and a later open can take the reported one if the other source has gone
    set_source_uuid(prev);
    provisional_uuid = true;

    set_int_source_retry(false);
    if (error_timer_id > 0)
        timetracker->cancel_timer(error_timer_id);
    error_timer_id = -1;

    open_callback_t cb;
    unsigned int transaction = 0;

    auto ci = command_ack_map.find(in_seqno);
    if (ci != command_ack_map.end()) {
        if (ci->second->timer_id > -1)
            timetracker->cancel_timer(ci->second->timer_id);

        cb = ci->second->open_cb;
        transaction = ci->second->transaction;
        command_ack_map.erase(ci);
    }

    lock.unlock();

    close_external();

    lock.lock();
    set_int_source_running(false);
    set_int_source_error(true);
    set_int_source_error_reason(conflict);
    lock.unlock();

    auto evt = eventbus->get_eventbus_event(event_datasource_error());
    evt->get_event_content()->insert(event_datasource_error(), source_uuid);
    eventbus->publish(evt);

    if (cb != nullptr)
        cb(transaction, false, conflict);

    lock.lock();
    return false;
}

void kis_datasource::handle_packet_opensource_report_v3(uint32_t in_seqno, uint16_t code,
        const std::string_view& in_packet) {
    kis_unique_lock<kis_mutex> lock(ext_mutex, std::defer_lock, "datasource handle_packet_opensource_report_v3");
    lock.lock();

    // Failed or closed already, by the open's deadline among others: a late report must not
    // bring the source back
    if (cancelled)
        return;

    mpack_tree_raii tree;
    mpack_node_t root{};

    mpack_tree_init_data(&tree, in_packet.data(), in_packet.length());

    // The open this answers is found before any check that can fail the connection, so a
    // malformed report for an open sent on an earlier connection doesn't fail the one that
    // took the source over.  Every v3 capture tool puts the request's seqno in the frame
    // header as well, which stands in when the report can't be read.
    std::optional<uint32_t> body_seqno;
    if (mpack_tree_try_parse(&tree)) {
        root = mpack_tree_root(&tree);

        auto s = mpack_node_u32(mpack_node_map_uint(root, KIS_EXTERNAL_V3_KDS_OPENREPORT_FIELD_SEQNO));
        if (mpack_tree_error(&tree) == mpack_ok)
            body_seqno = s;
    }

    if (drop_stale_open_report(body_seqno.value_or(in_seqno), lock))
        return;

    if (!body_seqno.has_value()) {
        _MSG_ERROR("Kismet external interface got unparseable v3 OPENREPORT");
        trigger_error("invalid v3 OPENREPORT");
        return;
    }

    const auto report_seqno = *body_seqno;

    std::string msg;
    auto msg_n = mpack_node_map_uint_optional(root, KIS_EXTERNAL_V3_KDS_OPENREPORT_FIELD_MSG);
    if (!mpack_node_is_missing(msg_n)) {
        auto msg_s = mpack_node_str(msg_n);
        auto msg_sz = mpack_node_data_len(msg_n);

        if (mpack_tree_error(&tree) != mpack_ok) {
            _MSG_ERROR("Kismet datasource got malformed v3 OPENREPORT");
            trigger_error("invalid v3 OPENREPORT");
            return;
        }

        msg = clean_capture_text(msg_s, msg_sz);
    }

    auto version_n = mpack_node_map_uint_optional(root, KIS_EXTERNAL_V3_KDS_OPENREPORT_FIELD_VERSION);
    if (!mpack_node_is_missing(version_n)) {
        auto ver_s = mpack_node_str(version_n);
        auto ver_sz = mpack_node_data_len(version_n);

        if (mpack_tree_error(&tree) != mpack_ok) {
            _MSG_ERROR("Kismet datasource got malformed v3 OPENREPORT");
            trigger_error("invalid v3 OPENREPORT");
            return;
        }

        set_int_datasource_version(clean_capture_text(ver_s, ver_sz));
    }

    // Graceful close support, per open: a capture binary that does not
    // send it -- any older build, any other source -- keeps the plain close.
    unsigned int close_grace = 0;
    auto grace_n = mpack_node_map_uint_optional(root, KIS_EXTERNAL_V3_KDS_OPENREPORT_FIELD_CLOSEGRACE);
    if (!mpack_node_is_missing(grace_n)) {
        close_grace = mpack_node_u32(grace_n);

        if (mpack_tree_error(&tree) != mpack_ok) {
            _MSG_ERROR("Kismet datasource got malformed v3 OPENREPORT");
            trigger_error("invalid v3 OPENREPORT");
            return;
        }
    }
    close_grace_ms = close_grace;

    // Channel control, per open, as graceful close: absent from older capture tools
    bool chanctl = false;
    auto chanctl_n = mpack_node_map_uint_optional(root, KIS_EXTERNAL_V3_KDS_OPENREPORT_FIELD_CHANCTL);
    if (!mpack_node_is_missing(chanctl_n)) {
        chanctl = mpack_node_bool(chanctl_n);

        if (mpack_tree_error(&tree) != mpack_ok) {
            _MSG_ERROR("Kismet datasource got malformed v3 OPENREPORT");
            trigger_error("invalid v3 OPENREPORT");
            return;
        }
    }
    helper_chanctl = chanctl;

    if (close_grace > 0 &&
            Globalreg::globalreg->kismet_config->fetch_opt_bool("kismet.sources.graceful_close", true)) {
        auto packetchain = Globalreg::fetch_global_as<packet_chain>();
        if (packetchain != nullptr)
            packetchain->set_drain_at_shutdown();
    }

    if (code == 0) {
        set_int_source_hw_key("");
        trigger_error(msg);
        set_int_source_error_reason(msg);
        handle_opensource_report_v3_callback(report_seqno, code, lock, msg);
        return;
    }

    // Replaces a provisional UUID once the rest of the report is accepted
    std::optional<uuid> reported_uuid;

    // A malformed or all-zero UUID counts as none sent; logged once the lock is released
    std::string bad_uuid;

    auto uuid_n = mpack_node_map_uint_optional(root, KIS_EXTERNAL_V3_KDS_OPENREPORT_FIELD_UUID);
    if (!mpack_node_is_missing(uuid_n) && (get_source_uuid() == 0 || provisional_uuid)) {
        auto uuid_s = mpack_node_str(uuid_n);
        auto uuid_sz = mpack_node_data_len(uuid_n);

        if (mpack_tree_error(&tree) != mpack_ok) {
            _MSG_ERROR("Kismet datasource got malformed v3 OPENREPORT");
            trigger_error("invalid v3 OPENREPORT");
            handle_opensource_report_v3_callback(report_seqno, 0, lock, "invalid v3 OPENREPORT");
            return;
        }

        auto r = kis_external_uuid::check_reported(std::string_view(uuid_s, uuid_sz));
        bad_uuid = std::move(r.problem);
        reported_uuid = r.value;
    }

    if (reported_uuid.has_value() && !provisional_uuid) {
        set_source_uuid(*reported_uuid);
        reported_uuid.reset();
    } else if (!reported_uuid.has_value() && !local_uuid && get_source_uuid() == 0) {
        uuid u;
        u.generate_time_uuid((uint8_t *) "\x00\x00\x00\x00\x00\x00");
        set_source_uuid(u);
    }

    auto dlt_n = mpack_node_map_uint_optional(root, KIS_EXTERNAL_V3_KDS_OPENREPORT_FIELD_DLT);
    if (!mpack_node_is_missing(dlt_n)) {
        const auto dlt = mpack_node_uint(dlt_n);
        if (mpack_tree_error(&tree) != mpack_ok) {
            _MSG_ERROR("Kismet datasource got malformed v3 OPENREPORT");
            trigger_error("invalid v3 OPENREPORT");
            handle_opensource_report_v3_callback(report_seqno, 0, lock, "invalid v3 OPENREPORT");
            return;
        }

        if (get_source_dlt() == 0) {
            set_int_source_dlt(dlt);
        }
    }

    auto capif_n = mpack_node_map_uint_optional(root, KIS_EXTERNAL_V3_KDS_OPENREPORT_FIELD_CAPIF);
    if (!mpack_node_is_missing(capif_n)) {
        auto capif_s = mpack_node_str(capif_n);
        auto capif_sz = mpack_node_data_len(capif_n);

        if (mpack_tree_error(&tree) != mpack_ok || !capture_id_ok(capif_s, capif_sz, capture_text_max_len)) {
            _MSG_ERROR("Kismet datasource got malformed v3 OPENREPORT");
            trigger_error("invalid v3 OPENREPORT");
            handle_opensource_report_v3_callback(report_seqno, 0, lock, "invalid v3 OPENREPORT");
            return;
        }

        set_int_source_cap_interface(std::string(capif_s, capif_sz));
    }

    auto hw_n = mpack_node_map_uint_optional(root, KIS_EXTERNAL_V3_KDS_OPENREPORT_FIELD_HARDWARE);
    if (!mpack_node_is_missing(hw_n)) {
        auto hw_s = mpack_node_str(hw_n);
        auto hw_sz = mpack_node_data_len(hw_n);

        if (mpack_tree_error(&tree) != mpack_ok) {
            _MSG_ERROR("Kismet datasource got malformed v3 OPENREPORT");
            trigger_error("invalid v3 OPENREPORT");
            handle_opensource_report_v3_callback(report_seqno, 0, lock, "invalid v3 OPENREPORT");
            return;
        }

        set_int_source_hardware(clean_capture_text(hw_s, hw_sz));
    }

    // Only groups sources with listed interfaces, so a bad id is ignored instead of failing the
    // open; the type is checked first because a failed read leaves the whole tree in error.
    // Remote sources get no key: another host's usb:1-2 isn't this host's.
    std::string open_hw_key;
    bool bad_hw_id = false;
    auto hwid_n = mpack_node_map_uint_optional(root, KIS_EXTERNAL_V3_KDS_OPENREPORT_FIELD_HWID);
    if (mpack_tree_error(&tree) != mpack_ok) {
        _MSG_ERROR("Kismet datasource got malformed v3 OPENREPORT");
        trigger_error("invalid v3 OPENREPORT");
        handle_opensource_report_v3_callback(report_seqno, 0, lock, "invalid v3 OPENREPORT");
        return;
    }
    if (!mpack_node_is_missing(hwid_n)) {
        const auto builder = get_source_builder();

        if (mpack_node_type(hwid_n) != mpack_type_str ||
                !datasource_hwid::hw_id_ok(std::string_view(mpack_node_data(hwid_n), mpack_node_data_len(hwid_n)))) {
            bad_hw_id = builder != nullptr && builder->claim_hw_id_warning();
        } else if (!get_source_remote() && builder != nullptr) {
            open_hw_key = datasource_hwid::hw_key(
                    datasource_hwid::key_group(builder->get_hw_share_group(), builder->get_source_type()),
                    std::string_view(mpack_node_data(hwid_n), mpack_node_data_len(hwid_n)));
        }
    }

    // set the basic channel and channel hopping parameters from the remote in case we're
    // not directing them, as in the case of a remote source
    auto channel_n = mpack_node_map_uint_optional(root, KIS_EXTERNAL_V3_KDS_OPENREPORT_FIELD_CHANNEL);
    if (!mpack_node_is_missing(channel_n)) {
        auto chan_s = mpack_node_str(channel_n);
        auto chan_sz = mpack_node_data_len(channel_n);
        if (mpack_tree_error(&tree) != mpack_ok || !capture_id_ok(chan_s, chan_sz, capture_channel_max_len)) {
            _MSG_ERROR("Kismet datasource got malformed v3 OPENREPORT");
            trigger_error("invalid v3 OPENREPORT");
            handle_opensource_report_v3_callback(report_seqno, 0, lock, "invalid v3 OPENREPORT");
            return;
        }

        set_int_source_channel(std::string(chan_s, chan_sz));
    }

    auto hopmap = mpack_node_map_uint_optional(root, KIS_EXTERNAL_V3_KDS_OPENREPORT_FIELD_CHANHOPBLOCK);
    if (!mpack_node_is_missing(hopmap)) {
        auto rate_n = mpack_node_map_uint_optional(hopmap, KIS_EXTERNAL_V3_KDS_SUB_CHANHOP_FIELD_RATE);
        if (!mpack_node_is_missing(rate_n)) {
            auto rate = mpack_node_float(rate_n);
            if (mpack_tree_error(&tree) != mpack_ok) {
                _MSG_ERROR("Kismet datasource got malformed v3 OPENREPORT");
                trigger_error("invalid v3 OPENREPORT");
                handle_opensource_report_v3_callback(report_seqno, 0, lock, "invalid v3 OPENREPORT");
                return;
            }

            set_int_source_hop_rate(rate);
            set_int_source_hopping(true);

            if (channel_unknown_while_hopping())
                set_int_source_channel("");
        } else {
            set_int_source_hopping(false);
        }

        auto shuffle_n = mpack_node_map_uint_optional(hopmap, KIS_EXTERNAL_V3_KDS_SUB_CHANHOP_FIELD_SHUFFLE);
        if (!mpack_node_is_missing(shuffle_n)) {
            auto shuffle = mpack_node_bool(shuffle_n);
            if (mpack_tree_error(&tree) != mpack_ok) {
                _MSG_ERROR("Kismet datasource got malformed v3 OPENREPORT");
                trigger_error("invalid v3 OPENREPORT");
                handle_opensource_report_v3_callback(report_seqno, 0, lock, "invalid v3 OPENREPORT");
                return;
            }

            set_int_source_hop_shuffle(shuffle);
        } else {
            set_int_source_hop_shuffle(false);
        }

        auto skip_n = mpack_node_map_uint_optional(hopmap, KIS_EXTERNAL_V3_KDS_SUB_CHANHOP_FIELD_SKIP);
        if (!mpack_node_is_missing(skip_n)) {
            auto skip = mpack_node_u16(skip_n);
            if (mpack_tree_error(&tree) != mpack_ok) {
                _MSG_ERROR("Kismet datasource got malformed v3 OPENREPORT");
                trigger_error("invalid v3 OPENREPORT");
                handle_opensource_report_v3_callback(report_seqno, 0, lock, "invalid v3 OPENREPORT");
                return;
            }

            set_int_source_hop_shuffle_skip(skip);
        }

        auto offset_n = mpack_node_map_uint_optional(hopmap, KIS_EXTERNAL_V3_KDS_SUB_CHANHOP_FIELD_OFFSET);
        if (!mpack_node_is_missing(offset_n)) {
            auto offset = mpack_node_u16(offset_n);
            if (mpack_tree_error(&tree) != mpack_ok) {
                _MSG_ERROR("Kismet datasource got malformed v3 OPENREPORT");
                trigger_error("invalid v3 OPENREPORT");
                handle_opensource_report_v3_callback(report_seqno, 0, lock, "invalid v3 OPENREPORT");
                return;
            }

            set_int_source_hop_offset(offset);
        }
    }

    // populate the supplied source channels list, these are auto-detected by the datasource
    std::optional<std::vector<std::string>> reported_chans;
    auto chanvec = mpack_node_map_uint_optional(root, KIS_EXTERNAL_V3_KDS_OPENREPORT_FIELD_CHAN_LIST);
    if (!mpack_node_is_missing(chanvec)) {
        auto chans_sz = mpack_node_array_length(chanvec);
        if (mpack_tree_error(&tree) != mpack_ok) {
            _MSG_ERROR("Kismet datasource got malformed v3 OPENREPORT");
            trigger_error("invalid v3 OPENREPORT");
            handle_opensource_report_v3_callback(report_seqno, 0, lock, "invalid v3 OPENREPORT");
            return;
        }

        reported_chans.emplace();

        for (size_t szi = 0; szi < chans_sz; szi++) {
            auto chan_n = mpack_node_array_at(chanvec, szi);
            auto chan_s = mpack_node_str(chan_n);
            auto chan_sz = mpack_node_data_len(chan_n);


            if (mpack_tree_error(&tree) != mpack_ok || !capture_id_ok(chan_s, chan_sz, capture_channel_max_len)) {
                _MSG_ERROR("Kismet datasource got malformed v3 OPENREPORT");
                trigger_error("invalid v3 OPENREPORT");
                handle_opensource_report_v3_callback(report_seqno, 0, lock, "invalid v3 OPENREPORT");
                return;
            }

            reported_chans->push_back(std::string(chan_s, chan_sz));
        }
    }


    // if we have a channels= in the source definition, override the channels list,
    // merge the custom channels list and the supplied channels list.  Otherwise,
    // copy the source list to the hop list.
    //
    // if we have a 'channel=' in the source definition that isn't in the list, add it.
    //
    // if we havce an 'add_channels=' in the source, use the provided list + the
    // added list as the hop list
    //
    // if we have a 'block_channels=' in the source, mask the provided list with the
    // block list to remove any channels otherwise automatically detected.
    //
    // many of the insert patterns are not very efficient, but it's a drop in the bucket
    // compared to operational code so a simple setup is fine

    const auto def_chan_v = definition_channel_list(get_definition_opt("channel"));
    const auto def_chan = def_chan_v.empty() ? std::string{} : def_chan_v[0];

    const std::vector<std::string> def_vec = definition_channel_list(get_definition_opt("channels"));
    const std::vector<std::string> add_vec = definition_channel_list(get_definition_opt("add_channels"));
    const std::vector<std::string> block_vec = definition_channel_list(get_definition_opt("block_channels"));

    kis_unique_lock<kis_recursive_shared_mutex> data_lk(data_mutex, "datasource opensource v3 channels");

    if (reported_chans.has_value()) {
        source_channels_vec->clear();
        for (const auto& c : *reported_chans)
            source_channels_vec->push_back(c);
    }

    source_hop_vec->clear();

    // Channels compare by this source type's key; a list keeps the first spelling of each
    const auto key = [this](const std::string& c) { return channel_key(c); };

    // add the channel= to the source channels list
    if (def_chan != "")
        datasource_channels::merge_channels(std::vector<std::string>{def_chan}, *source_channels_vec, key);

    // handle the channel list merge

    if (def_vec.size() != 0) {
        // if a channels= option was given, merge it into the known possible
        // channels as reported by the source
        datasource_channels::merge_channels(def_vec, *source_channels_vec, key);

        // and apply them to the source hopping vector as the only hopping channels, using merge
        // to clean up any duplicate channels
        source_hop_vec->clear();
        datasource_channels::merge_channels(def_vec, *source_hop_vec, key);
    } else {
        // otherwise we use the reported list of supported channels on the source to hop,
        // with optional filtering of blocked channels and addition of non-auto-detected
        // channels.
        datasource_channels::filter_channels(*source_channels_vec, block_vec, key);
        datasource_channels::merge_channels(add_vec, *source_channels_vec, key);

        source_hop_vec->clear();
        datasource_channels::merge_channels(*source_channels_vec, *source_hop_vec, key);
    }

    update_channel_spans();
    data_lk.unlock();

    if (!settle_provisional_uuid(reported_uuid, report_seqno, lock))
        return;

    set_int_source_running(code != 0);
    set_int_source_channel_control(code != 0 && channel_control_available());
    set_source_paused(0);
    set_int_source_error(code == 0);
    set_int_source_hw_key(code != 0 ? open_hw_key : std::string{});
    // A successful open clears a stale reason such as "Source disabled"; the retry count
    // clears at the next error if the source stayed up (handle_source_error)
    if (code != 0) {
        set_int_source_error_reason("");
        note_source_opened();
        publish_source_opened();
    }

    handle_opensource_report_v3_callback(report_seqno, code, lock, msg);

    if (code != 0 && !open_hw_key.empty())
        post_hw_contention_check();

    if (bad_hw_id || !bad_uuid.empty())
        lock.unlock();

    if (bad_hw_id) {
        _MSG_ERROR("The {} capture tool opened '{}' with a hardware id Kismet doesn't accept; it isn't "
                "grouped with other interfaces.  This is reported once.",
                get_source_builder()->get_source_type(), get_source_name());
    }

    if (!bad_uuid.empty())
        log_bad_reported_uuid(bad_uuid);
}

bool kis_datasource::handle_sub_gps(mpack_node_t& root, mpack_tree_t *tree,
        kis_gps_packinfo& gpsinfo) {
    auto gpsmap = mpack_node_map_uint_optional(root, KIS_EXTERNAL_V3_KDS_DATAREPORT_FIELD_GPSBLOCK);

    if (mpack_node_is_missing(gpsmap)) {
        return false;
    }

    if (mpack_tree_error(tree) != mpack_ok) {
        _MSG_ERROR("Kismet datasource {} got malformed v3 DATAREPORT (gps block)", get_source_name());
        trigger_error("invalid v3 DATAREPORT");
        return false;
    }

    auto n = mpack_node_map_uint_optional(gpsmap, KIS_EXTERNAL_V3_KDS_SUB_GPS_FIELD_LAT);
    if (!mpack_node_is_missing(n)) {
        gpsinfo.lat = mpack_node_double(n);
    }

    n = mpack_node_map_uint_optional(gpsmap, KIS_EXTERNAL_V3_KDS_SUB_GPS_FIELD_LON);
    if (!mpack_node_is_missing(n)) {
        gpsinfo.lon = mpack_node_double(n);
    }

    n = mpack_node_map_uint_optional(gpsmap, KIS_EXTERNAL_V3_KDS_SUB_GPS_FIELD_ALT);
    if (!mpack_node_is_missing(n)) {
        gpsinfo.alt = mpack_node_float(n);
    }

    n = mpack_node_map_uint_optional(gpsmap, KIS_EXTERNAL_V3_KDS_SUB_GPS_FIELD_FIX);
    if (!mpack_node_is_missing(n)) {
        gpsinfo.fix = mpack_node_u8(n);
    }

    n = mpack_node_map_uint_optional(gpsmap, KIS_EXTERNAL_V3_KDS_SUB_GPS_FIELD_SPEED);
    if (!mpack_node_is_missing(n)) {
        gpsinfo.speed = mpack_node_float(n);
    }

    n = mpack_node_map_uint_optional(gpsmap, KIS_EXTERNAL_V3_KDS_SUB_GPS_FIELD_HEADING);
    if (!mpack_node_is_missing(n)) {
        const double h = mpack_node_float(n);
        gpsinfo.heading_valid = std::isfinite(h) && h >= 0 && h <= 360;
        gpsinfo.heading = gpsinfo.heading_valid ? h : 0;
    }

    n = mpack_node_map_uint_optional(gpsmap, KIS_EXTERNAL_V3_KDS_SUB_GPS_FIELD_PRECISION);
    if (!mpack_node_is_missing(n)) {
        gpsinfo.precision = mpack_node_float(n);
    }

    n = mpack_node_map_uint(gpsmap, KIS_EXTERNAL_V3_KDS_SUB_GPS_FIELD_TS_S);
    gpsinfo.tv.tv_sec = mpack_node_u64(n);

    n = mpack_node_map_uint(gpsmap, KIS_EXTERNAL_V3_KDS_SUB_GPS_FIELD_TS_US);
    gpsinfo.tv.tv_usec = mpack_node_u64(n);

    n = mpack_node_map_uint_optional(gpsmap, KIS_EXTERNAL_V3_KDS_SUB_GPS_FIELD_UUID);
    if (!mpack_node_is_missing(n)) {
        auto uuid_s = mpack_node_str(n);
        auto uuid_sz = mpack_node_data_len(n);

        uuid uuid_v;
        uuid_v.from_string(std::string(uuid_s, uuid_sz));
        auto gps = gpstracker->find_gps(uuid_v);
        if (gps != nullptr) {
            gpsinfo.gps_id = gps->get_id();
        }
    }

    if (mpack_tree_error(tree) != mpack_ok) {
        _MSG_ERROR("Kismet datasource {} got malformed v3 DATAREPORT (gps block)",
                get_source_name());
        trigger_error("invalid v3 DATAREPORT");
        return false;
    }

    if (!kis_gps_packinfo::values_valid(gpsinfo.lat, gpsinfo.lon, gpsinfo.alt, gpsinfo.speed)) {
        gpsinfo.reset();
        return false;
    }

    gpsinfo.gps_info_ok = true;

    return true;
}

bool kis_datasource::handle_sub_signal(mpack_node_t& root, mpack_tree_t *tree,
        kis_layer1_packinfo& siginfo) {
    if (!mpack_node_map_contains_uint(root, KIS_EXTERNAL_V3_KDS_DATAREPORT_FIELD_SIGNALBLOCK)) {
        return false;
    }
    auto sigmap = mpack_node_map_uint(root, KIS_EXTERNAL_V3_KDS_DATAREPORT_FIELD_SIGNALBLOCK);

    if (mpack_tree_error(tree) != mpack_ok) {
        _MSG_ERROR("Kismet datasource {} got malformed v3 DATAREPORT (signal block)", get_source_name());
        trigger_error("invalid v3 DATAREPORT");
        return false;
    }

    // auto siginfo = packetchain->new_packet_component<kis_layer1_packinfo>();

    auto s_dbm_n = mpack_node_map_uint_optional(sigmap, KIS_EXTERNAL_V3_KDS_SUB_SIGNAL_FIELD_SIGNAL_DBM);
    if (!mpack_node_is_missing(s_dbm_n)) {
        siginfo.signal_dbm = mpack_node_u32(s_dbm_n);
        siginfo.signal_type = kis_l1_signal_type_dbm;
    }

    auto n_dbm_n = mpack_node_map_uint_optional(sigmap, KIS_EXTERNAL_V3_KDS_SUB_SIGNAL_FIELD_NOISE_DBM);
    if (!mpack_node_is_missing(n_dbm_n)) {
        siginfo.noise_dbm = mpack_node_u32(n_dbm_n);
    }

    auto s_rssi_n = mpack_node_map_uint_optional(sigmap, KIS_EXTERNAL_V3_KDS_SUB_SIGNAL_FIELD_SIGNAL_RSSI);
    if (!mpack_node_is_missing(s_rssi_n)) {
        siginfo.signal_rssi = mpack_node_u32(s_rssi_n);
        siginfo.signal_type = kis_l1_signal_type_rssi;
    }

    auto n_rssi_n = mpack_node_map_uint_optional(sigmap, KIS_EXTERNAL_V3_KDS_SUB_SIGNAL_FIELD_NOISE_RSSI);
    if (!mpack_node_is_missing(n_rssi_n)) {
        siginfo.noise_rssi = mpack_node_u32(n_rssi_n);
    }

    auto freq_n = mpack_node_map_uint_optional(sigmap, KIS_EXTERNAL_V3_KDS_SUB_SIGNAL_FIELD_FREQ_KHZ);
    if (!mpack_node_is_missing(freq_n)) {
        // A helper or remote may send any value; out of range is no frequency
        const double freq_khz = mpack_node_u64(freq_n);

        if (freq_bounds::khz_valid(freq_khz))
            siginfo.freq_khz = freq_khz;
    }

    auto rate_n = mpack_node_map_uint_optional(sigmap, KIS_EXTERNAL_V3_KDS_SUB_SIGNAL_FIELD_DATARATE);
    if (!mpack_node_is_missing(rate_n)) {
        siginfo.datarate = mpack_node_u64(rate_n);
    }

    auto channel_n = mpack_node_map_uint_optional(sigmap, KIS_EXTERNAL_V3_KDS_SUB_SIGNAL_FIELD_CHANNEL);
    if (!mpack_node_is_missing(channel_n)) {
        auto channel_s = mpack_node_str(channel_n);
        auto channel_sz = mpack_node_data_len(channel_n);

        // Per packet: a channel that isn't one is dropped, without a copy or a log line
        if (capture_id_ok(channel_s, channel_sz, capture_channel_max_len))
            siginfo.channel = std::string(channel_s, channel_sz);
    }

    if (mpack_tree_error(tree) != mpack_ok) {
        _MSG_ERROR("Kismet datasource {} got malformed v3 DATAREPORT (signal block)", get_source_name());
        trigger_error("invalid v3 DATAREPORT");
        return false;
    }

    siginfo.data_ok = true;
    return true;
}

kis_datasource::rx_content kis_datasource::handle_rx_datalayer_v3(std::shared_ptr<kis_packet> packet,
        mpack_node_t& root, mpack_tree_t *tree) {

    if (!mpack_node_map_contains_uint(root, KIS_EXTERNAL_V3_KDS_DATAREPORT_FIELD_PACKETBLOCK)) {
        return rx_content::ignore;
    }

    auto datamap = mpack_node_map_uint(root, KIS_EXTERNAL_V3_KDS_DATAREPORT_FIELD_PACKETBLOCK);

    if (mpack_tree_error(tree) != mpack_ok) {
        _MSG_ERROR("Kismet datasource got malformed v3 DATAREPORT");
        trigger_error("invalid v3 DATAREPORT");
        return rx_content::error;
    }

    // A packet report with no data in it is broken
    auto content_n = mpack_node_map_uint_optional(datamap, KIS_EXTERNAL_V3_KDS_SUB_PACKET_FIELD_CONTENT);
    if (mpack_node_is_missing(content_n)) {
        return rx_content::error;
    }

    auto datachunk = packetchain->new_packet_component<kis_datachunk>();

    if (clobber_timestamp && get_source_remote()) {
        gettimeofday(&(packet->ts), NULL);
    } else {
        auto ts_s_n = mpack_node_map_uint_optional(datamap, KIS_EXTERNAL_V3_KDS_SUB_PACKET_FIELD_TS_S);
        if (!mpack_node_is_missing(ts_s_n)) {
            packet->ts.tv_sec = mpack_node_u64(ts_s_n);

            auto ts_us_n = mpack_node_map_uint_optional(datamap, KIS_EXTERNAL_V3_KDS_SUB_PACKET_FIELD_TS_US);
            if (!mpack_node_is_missing(ts_us_n)) {
                packet->ts.tv_usec = mpack_node_u64(ts_us_n);
            }
        } else {
            gettimeofday(&(packet->ts), NULL);
        }
    }

    // Override the DLT if we have one
    if (get_source_override_linktype()) {
        datachunk->dlt = get_source_override_linktype();
    } else {
        auto dlt_m = mpack_node_map_uint_optional(datamap, KIS_EXTERNAL_V3_KDS_SUB_PACKET_FIELD_DLT);
        if (!mpack_node_is_missing(dlt_m)) {
            datachunk->dlt = mpack_node_u32(dlt_m);
        }
    }

    auto olen_n = mpack_node_map_uint_optional(datamap, KIS_EXTERNAL_V3_KDS_SUB_PACKET_FIELD_LENGTH);

    auto content_sz = mpack_node_data_len(content_n);
    auto content_data = mpack_node_data(content_n);

    if (mpack_tree_error(tree) != mpack_ok) {
        _MSG_ERROR("Kismet datasource got malformed v3 DATAREPORT");
        trigger_error("invalid v3 DATAREPORT");
        return rx_content::error;
    }

    if (!mpack_node_is_missing(olen_n)) {
        packet->original_len = mpack_node_u32(olen_n);
    } else {
        packet->original_len = content_sz;
    }

    auto flags_n = mpack_node_map_uint_optional(datamap, KIS_EXTERNAL_V3_KDS_SUB_PACKET_FIELD_FLAGS);
    if (!mpack_node_is_missing(flags_n)) {
        if (mpack_node_u32(flags_n) & KIS_EXTERNAL_V3_PACKET_FLAG_CHANSWITCH) {
            packet->chanswitch = true;
            inc_source_num_chanswitch_packets(1);
        }
    }

    if (mpack_tree_error(tree) != mpack_ok) {
        _MSG_ERROR("Kismet datasource got malformed v3 DATAREPORT");
        trigger_error("invalid v3 DATAREPORT");
        return rx_content::error;
    }

    const auto r = handle_rx_data_content(packet.get(), datachunk.get(),
            (const uint8_t *) content_data, content_sz);

    if (r != rx_content::frame) {
        return r;
    }

    packet->insert(pack_comp_linkframe, datachunk);

    packet_size_rrd->add_sample(content_sz, Globalreg::globalreg->last_tv_sec);

    return rx_content::frame;
}

kis_datasource::rx_content kis_datasource::handle_rx_data_content(kis_packet *packet,
        kis_datachunk *datachunk, const uint8_t *content, size_t content_sz) {
    // basic assignment of packet data to the data chunk, sufficient for datasources returning
    // real DLTs or other already-formatted data.  The content buffer here
    // is a portion of the stream buffer associated with the packet, so
    // setting a bare view around it is safe and lifetimed to the packet
    // itself
    packet->set_data(std::string_view((const char *) content, content_sz));
    datachunk->set_data(packet->data);

    return rx_content::frame;
}

void kis_datasource::handle_rx_jsonlayer_v3(std::shared_ptr<kis_packet> packet,
        mpack_node_t& root, mpack_tree_t *tree) {

    if (!mpack_node_map_contains_uint(root, KIS_EXTERNAL_V3_KDS_DATAREPORT_FIELD_JSONBLOCK)) {
        return;
    }

    auto jsonmap = mpack_node_map_uint(root, KIS_EXTERNAL_V3_KDS_DATAREPORT_FIELD_JSONBLOCK);

    if (mpack_tree_error(tree) != mpack_ok) {
        _MSG_ERROR("Kismet datasource got malformed v3 DATAREPORT");
        trigger_error("invalid v3 DATAREPORT");
        return;
    }

    // bail if no json or type
    auto json_n = mpack_node_map_uint_optional(jsonmap, KIS_EXTERNAL_V3_KDS_SUB_JSON_FIELD_JSON);
    auto json_s = mpack_node_str(json_n);
    auto json_sz = mpack_node_data_len(json_n);
    if (mpack_node_is_missing(json_n)) {
        return;
    }

    auto type_n = mpack_node_map_uint_optional(jsonmap, KIS_EXTERNAL_V3_KDS_SUB_JSON_FIELD_TYPE);
    auto type_s = mpack_node_str(type_n);
    auto type_sz = mpack_node_data_len(type_n);
    if (mpack_node_is_missing(type_n)) {
        return;
    }

    auto jsoninfo = packetchain->new_packet_component<kis_json_packinfo>();

    if (clobber_timestamp && get_source_remote()) {
        gettimeofday(&(packet->ts), NULL);
    } else {
        auto ts_s_n = mpack_node_map_uint_optional(jsonmap, KIS_EXTERNAL_V3_KDS_SUB_JSON_FIELD_TS_S);
        if (!mpack_node_is_missing(ts_s_n)) {
            packet->ts.tv_sec = mpack_node_u64(ts_s_n);

            auto ts_us_n = mpack_node_map_uint_optional(jsonmap, KIS_EXTERNAL_V3_KDS_SUB_JSON_FIELD_TS_US);
            if (!mpack_node_is_missing(ts_us_n)) {
                packet->ts.tv_usec = mpack_node_u64(ts_us_n);
            }
        } else {
            gettimeofday(&(packet->ts), NULL);
        }
    }

    jsoninfo->type = std::string(type_s, type_sz);
    jsoninfo->json_string = std::string(json_s, json_sz);

    packet->insert(pack_comp_json, jsoninfo);
}

void kis_datasource::handle_packet_data_report_v3(uint32_t in_seqno, uint16_t code,
        const std::string_view& in_packet,
        std::shared_ptr<boost::asio::streambuf> buffer) {
    kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource handle_packet_data_report_v3");

    if (get_source_paused()) {
        return;
    }

    // Ordinary data reports fit in a small node pool, independent of the
    // captured byte count. Fall back to the growable tree for larger maps.
    mpack_node_data_t nodes[64];
    mpack_tree_raii tree;
    mpack_tree_init_pool(&tree, in_packet.data(), in_packet.length(), nodes, std::size(nodes));
    bool parsed = mpack_tree_try_parse(&tree);
    if (!parsed && mpack_tree_error(&tree) == mpack_error_too_big) {
        mpack_tree_destroy(&tree);
        mpack_tree_init_data(&tree, in_packet.data(), in_packet.length());
        parsed = mpack_tree_try_parse(&tree);
    }

    if (!parsed) {
        _MSG_ERROR("Kismet external interface got unparseable v3 DATAREPORT");
        trigger_error("invalid v3 DATAREPORT");
        inc_source_num_error_packets(1);
        return;
    }

    auto root = mpack_tree_root(&tree);

    // acquire and remember the gpstracker on the first packet, if we haven't done so
    if (gpstracker == nullptr) {
        gpstracker = Globalreg::fetch_mandatory_global_as<gps_tracker>();
    }

    auto packet = packetchain->generate_packet();

    // use the buffer alias if we can, copy the packet content if we can't
    if (buffer != nullptr) {
        packet->set_streambuf(std::move(buffer));
    } else {
        packet->set_data(std::string(in_packet));
    }

    handle_sub_gps(root, &tree, packet->gps_info);

    if (cancelled) {
        return;
    }

    if (suppress_gps && !packet->gps_info.gps_info_ok) {
        packet->suppress_gps = true;
    } else if (!packet->gps_info.gps_info_ok && device_gps != nullptr &&
            device_gps->get_location_valid()) {
        // Read under this handler's ext_mutex hold, which set and clear take.  Only a current
        // fix; a GPS that lost its fix keeps its last location
        auto gpsinfo = device_gps->get_location();

        if (gpsinfo != nullptr) {
            packet->gps_info.set(gpsinfo);
        }
    }

    handle_sub_signal(root, &tree, packet->signal_info);

    if (cancelled) {
        return;
    }

    handle_rx_jsonlayer_v3(packet, root, &tree);
    if (cancelled) {
        return;
    }

    const auto data = handle_rx_datalayer_v3(packet, root, &tree);
    if (cancelled) {
        return;
    }

    if (data == rx_content::error) {
        inc_source_num_error_packets(1);
        return;
    }

    // Reports carrying no frame and no json (or a record which isn't a frame) aren't packets
    if (data == rx_content::ignore && !packet->has(pack_comp_json)) {
        return;
    }

    handle_rx_packet(packet);
}

unsigned int kis_datasource::send_configure_channel_v3(const std::string& in_channel,
        unsigned int in_transaction, configure_callback_t in_cb) {
    kis_unique_lock<kis_mutex> lk(ext_mutex, "datasource send_configure_channel_v3");

    if (in_transaction == 0) {
        in_transaction = next_transaction++;
    }

    mpack_growable_buf buf;
    uint32_t seqno = 0;

    mpack_writer_t writer;

    mpack_writer_init_growable(&writer, &buf.data, &buf.size);

    mpack_build_map(&writer);

    mpack_write_u16(&writer, KIS_EXTERNAL_V3_KDS_CONFIGREQ_FIELD_CHANNEL);
    mpack_write_cstr(&writer, in_channel.c_str());

    mpack_write_u16(&writer, KIS_EXTERNAL_V3_KDS_CONFIGREQ_FIELD_REPORT_MS);
    mpack_write_u32(&writer, hop_report_ms);

    mpack_complete_map(&writer);

    if (mpack_writer_destroy(&writer) != mpack_ok) {
        if (in_cb != NULL) {
            lk.unlock();
            in_cb(in_transaction, false, "failed to serialize v3 CONFIGREQ");
            return 0;
        } else {
            _MSG_ERROR("Kismet datasource failed serializing v3 CONFIGREQ");
            trigger_error("failed to serialize v3 CONFIGREQ");
            return 0;
        }
    }

    seqno = send_packet_v3(KIS_EXTERNAL_V3_KDS_CONFIGREQ, 0, 1, buf.data, buf.size);

    if (seqno == 0) {
        if (in_cb != NULL) {
            lk.unlock();
            in_cb(in_transaction, false, "failed to send v3 CONFIGREQ");
            return 0;
        } else {
            _MSG_ERROR("Kismet datasource failed sending v3 CONFIGREQ");
            trigger_error("failed to send v3 CONFIGREQ");
            return 0;
        }
    }

    auto cmd = std::make_shared<tracked_command>(in_transaction, seqno, this);
    cmd->configure_cb = in_cb;
    command_ack_map.insert(std::make_pair(seqno, cmd));

    // The sequence, which set_channel marks the command by
    return seqno;
}

unsigned int kis_datasource::send_configure_channel_hop_v3(double in_rate,
            std::shared_ptr<tracker_element_vector_string> in_chans,
            bool in_shuffle, unsigned int in_offt, unsigned int in_transaction,
            configure_callback_t in_cb) {
    kis_unique_lock<kis_mutex> lk(ext_mutex, "datasource send_configure_channel_hop_v3");

    if (in_transaction == 0) {
        in_transaction = next_transaction++;
    }

    mpack_growable_buf buf;
    uint32_t seqno = 0;

    mpack_writer_t writer;

    mpack_writer_init_growable(&writer, &buf.data, &buf.size);

    mpack_build_map(&writer); // total map

    mpack_write_u16(&writer, KIS_EXTERNAL_V3_KDS_CONFIGREQ_FIELD_CHANHOPBLOCK);
    mpack_build_map(&writer);  // chanhop map

    mpack_write_u16(&writer, KIS_EXTERNAL_V3_KDS_SUB_CHANHOP_FIELD_RATE);
    mpack_write_float(&writer, in_rate);

    mpack_write_u16(&writer, KIS_EXTERNAL_V3_KDS_SUB_CHANHOP_FIELD_SHUFFLE);
    mpack_write_bool(&writer, in_shuffle);

    mpack_write_u16(&writer, KIS_EXTERNAL_V3_KDS_SUB_CHANHOP_FIELD_OFFSET);
    mpack_write_u16(&writer, in_offt);

    mpack_write_u16(&writer, KIS_EXTERNAL_V3_KDS_SUB_CHANHOP_FIELD_CHAN_LIST);
    mpack_start_array(&writer, in_chans->size()); // hop list

    for (const auto& ci : *in_chans) {
        mpack_write_cstr(&writer, ci.c_str());
    }

    mpack_finish_array(&writer); // hop list

    // Slot 0 of the shared grid is the unix epoch, so sources at the same rate hop
    // together with no coordination beyond the clock
    if (hop_sync) {
        mpack_write_u16(&writer, KIS_EXTERNAL_V3_KDS_SUB_CHANHOP_FIELD_SYNC_EPOCH);
        mpack_write_u64(&writer, 0);
    }

    mpack_complete_map(&writer); // chanhop map

    mpack_write_u16(&writer, KIS_EXTERNAL_V3_KDS_CONFIGREQ_FIELD_REPORT_MS);
    mpack_write_u32(&writer, hop_report_ms);

    mpack_complete_map(&writer); // total map

    if (mpack_writer_destroy(&writer) != mpack_ok) {
        if (in_cb != NULL) {
            lk.unlock();
            in_cb(in_transaction, false, "failed to serialize v3 CONFIGREQ");
            return 0;
        } else {
            _MSG_ERROR("Kismet datasource failed serializing v3 CONFIGREQ");
            trigger_error("failed to serialize v3 CONFIGREQ");
            return 0;
        }
    }

    seqno = send_packet_v3(KIS_EXTERNAL_V3_KDS_CONFIGREQ, 0, 1, buf.data, buf.size);

    if (seqno == 0) {
        if (in_cb != NULL) {
            lk.unlock();
            in_cb(in_transaction, false, "failed to send v3 CONFIGREQ");
            return 0;
        } else {
            _MSG_ERROR("Kismet datasource failed sending v3 CONFIGREQ");
            trigger_error("failed to send v3 CONFIGREQ");
            return 0;
        }
    }

    // _MSG_DEBUG("sent config_req {}/{}", in_transaction, seqno);

    auto cmd = std::make_shared<tracked_command>(in_transaction, seqno, this);
    cmd->configure_cb = in_cb;
    command_ack_map.insert(std::make_pair(seqno, cmd));

    return seqno;
}

unsigned int kis_datasource::send_list_interfaces_v3(unsigned int in_transaction,
        list_callback_t in_cb) {
    kis_unique_lock<kis_mutex> lk(ext_mutex, "datasource send_list_interfaces_v3");

    if (in_transaction == 0) {
        in_transaction = next_transaction++;
    }

    uint32_t seqno = 0;

    seqno = send_packet_v3(KIS_EXTERNAL_V3_KDS_LISTREQ, 0, 1, nullptr, 0);

    if (seqno == 0) {
        if (in_cb != NULL) {
            lk.unlock();
            in_cb(std::static_pointer_cast<kis_datasource>(shared_from_this()), in_transaction, {});
            return 0;
        } else {
            _MSG_ERROR("Kismet datasource failed sending v3 LISTREQ");
            trigger_error("failed to send v3 LISTREQ");
            return 0;
        }
    }

    auto cmd = std::make_shared<tracked_command>(in_transaction, seqno, this);
    cmd->list_cb = in_cb;
    command_ack_map.insert(std::make_pair(seqno, cmd));

    return 1;
}

unsigned int kis_datasource::send_open_source_v3(const std::string& in_definition,
        unsigned int in_transaction, open_callback_t in_cb) {
    kis_unique_lock<kis_mutex> lk(ext_mutex, "datasource send_open_source_v3");

    if (in_transaction == 0) {
        in_transaction = next_transaction++;
    }

    mpack_growable_buf buf;
    uint32_t seqno = 0;

    mpack_writer_t writer;

    mpack_writer_init_growable(&writer, &buf.data, &buf.size);

    mpack_build_map(&writer);

    mpack_write_u16(&writer, KIS_EXTERNAL_V3_KDS_OPENREQ_FIELD_DEFINITION);
    mpack_write_cstr(&writer, in_definition.c_str());

    // Ask for sensor reports only when the server takes them; never as 0
    auto env_sink = Globalreg::fetch_global_as<env_report_sink>();
    const uint32_t env_ms = env_sink != nullptr ? env_sink->env_source_report_ms() : 0;
    env_report_ms = env_ms;
    if (env_ms > 0) {
        mpack_write_u16(&writer, KIS_EXTERNAL_V3_KDS_OPENREQ_FIELD_ENV_REPORT_MS);
        mpack_write_u32(&writer, env_ms);
    }

    mpack_complete_map(&writer);

    if (mpack_writer_destroy(&writer) != mpack_ok) {
        if (in_cb != NULL) {
            lk.unlock();
            in_cb(in_transaction, false, "failed to serialize v3 OPENREQ");
            return 0;
        } else {
            _MSG_ERROR("Kismet datasource failed serializing v3 OPENREQ");
            trigger_error("failed to serialize v3 OPENREQ");
            return 0;
        }
    }

    const auto sent_io = get_io();
    seqno = send_packet_v3(KIS_EXTERNAL_V3_KDS_OPENREQ, 0, 1, buf.data, buf.size);

    if (seqno == 0) {
        if (in_cb != NULL) {
            lk.unlock();
            in_cb(in_transaction, false, "failed to send v3 OPENREQ");
            return 0;
        } else {
            _MSG_ERROR("Kismet datasource failed sending v3 OPENREQ");
            trigger_error("failed to send v3 OPENREQ");
            return 0;
        }
    }

    track_open_command(seqno, in_transaction, in_cb, sent_io);

    return 1;
}

unsigned int kis_datasource::send_probe_source_v3(const std::string& in_definition,
        unsigned int in_transaction, probe_callback_t in_cb) {
    kis_unique_lock<kis_mutex> lk(ext_mutex, "datasource send_probe_source_v3");

    if (in_transaction == 0) {
        in_transaction = next_transaction++;
    }

    mpack_growable_buf buf;
    uint32_t seqno = 0;

    mpack_writer_t writer;

    mpack_writer_init_growable(&writer, &buf.data, &buf.size);

    mpack_build_map(&writer);

    mpack_write_u16(&writer, KIS_EXTERNAL_V3_KDS_PROBEREQ_FIELD_DEFINITION);
    mpack_write_cstr(&writer, in_definition.c_str());

    mpack_complete_map(&writer);

    if (mpack_writer_destroy(&writer) != mpack_ok) {
        if (in_cb != NULL) {
            lk.unlock();
            in_cb(in_transaction, false, "failed to serialize v3 PROBEREQ");
            return 0;
        } else {
            _MSG_ERROR("Kismet datasource failed serializing v3 PROBEREQ");
            trigger_error("failed to serialize v3 PROBEREQ");
            return 0;
        }
    }

    seqno = send_packet_v3(KIS_EXTERNAL_V3_KDS_PROBEREQ, 0, 1, buf.data, buf.size);

    if (seqno == 0) {
        if (in_cb != NULL) {
            lk.unlock();
            in_cb(in_transaction, false, "failed to send v3 PROBEREQ");
            return 0;
        } else {
            _MSG_ERROR("Kismet datasource failed sending v3 PROBEREQ");
            trigger_error("failed to send v3 PROBEREQ");
            return 0;
        }
    }

    auto cmd = std::make_shared<tracked_command>(in_transaction, seqno, this);
    cmd->probe_cb = in_cb;
    command_ack_map.insert(std::make_pair(seqno, cmd));

    return 1;
}

#ifdef HAVE_PROTOBUF_CPP
namespace {
    // v2 channel lists (SubChannels channels, SubChanset hopping channels)
    template <class T>
    bool v2_channels_ok(const T& in_channels) {
        for (const auto& c : in_channels) {
            if (!kis_external_interface::capture_id_ok(c, kis_external_interface::capture_channel_max_len))
                return false;
        }
        return true;
    }
}

bool kis_datasource::dispatch_rx_packet(const std::string_view& command,
        uint32_t seqno, const std::string_view& content) {
    // Handle all the default options first; ping, pong, message, etc are all
    // handled for us by the overhead of the KismetExternal protocol, we only need
    // to worry about our specific ones
    if (kis_external_interface::dispatch_rx_packet(command, seqno, content))
        return true;

    // Handle all the KisDataSource sub-protocols
    if (command.compare("KDSCONFIGUREREPORT") == 0) {
        handle_packet_configure_report_v2(seqno, content);
        return true;
    } else if (command.compare("KDSDATAREPORT") == 0) {
        handle_packet_data_report_v2(seqno, content);
        return true;
    } else if (command.compare("KDSERRORREPORT") == 0) {
        handle_packet_error_report_v2(seqno, content);
        return true;
    } else if (command.compare("KDSINTERFACESREPORT") == 0) {
        quiet_errors = true;
        handle_packet_interfaces_report_v2(seqno, content);
        return true;
    } else if (command.compare("KDSOPENSOURCEREPORT") == 0) {
        handle_packet_opensource_report_v2(seqno, content);
        return true;
    } else if (command.compare("KDSPROBESOURCEREPORT") == 0) {
        quiet_errors = true;
        handle_packet_probesource_report_v2(seqno, content);
        return true;
    } else if (command.compare("KDSWARNINGREPORT") == 0) {
        handle_packet_warning_report_v2(seqno, content);
        return true;
    }

    return false;
}

void kis_datasource::handle_packet_probesource_report_v2(uint32_t in_seqno,
        const std::string_view& in_content) {
    kis_unique_lock<kis_mutex> lock(ext_mutex, std::defer_lock,
            "datasource handle_packet_probesource_report");
    lock.lock();

    KismetDatasource::ProbeSourceReport report;

    if (!report.ParseFromArray(in_content.data(), in_content.length())) {
        _MSG_ERROR("Kismet datasource driver '{}' could not parse the probe report received "
                "from the capture tool, something is wrong with the capture binary '{}'",
                source_builder->get_source_type(), source_ipc_binary->get());
        trigger_error("Invalid KDSPROBESOURCEREPORT");
        return;
    }

    if ((report.has_channels() && !v2_channels_ok(report.channels().channels())) ||
            (report.has_channel() && !capture_id_ok(report.channel().channel(), capture_channel_max_len))) {
        _MSG_ERROR("Kismet datasource driver '{}' got a probe report with an invalid channel "
                "from the capture tool", source_builder->get_source_type());
        trigger_error("Invalid KDSPROBESOURCEREPORT");
        return;
    }

    std::string msg;

    // Extract any message to send to the probe callback
    if (report.has_message()) {
        msg = clean_capture_text(report.message().msgtext());
    }

    if (report.has_channels()) {
        set_int_source_channel_list(std::vector<std::string>(report.channels().channels().begin(),
                    report.channels().channels().end()));
    }

    if (report.has_channel()) {
        set_int_source_channel(report.channel().channel());
    }

    if (report.has_hardware()) {
        set_int_source_hardware(clean_capture_text(report.hardware()));
    }

    uint32_t seq = report.success().seqno();
    auto ci = command_ack_map.find(seq);

    if (ci != command_ack_map.end()) {
        auto cb = ci->second->probe_cb;
        auto transaction = ci->second->transaction;
        command_ack_map.erase(ci);

        if (cb != nullptr) {
            lock.unlock();
            cb(transaction, report.success().success(), msg);
        }
    }

}

void kis_datasource::handle_packet_opensource_report_v2(uint32_t in_seqno,
        const std::string_view& in_content) {

    kis_unique_lock<kis_mutex> lock(ext_mutex, std::defer_lock,
            "datasource handle_packet_opensource_report");
    lock.lock();

    // Failed or closed already, as on the v3 path
    if (cancelled)
        return;

    KismetDatasource::OpenSourceReport report;

    // The open this answers is found first, as on the v3 path.  v2 capture tools number their
    // frames on their own, so a report whose seqno can't be read answers whatever open is
    // waiting on this connection.
    const bool parsed = report.ParsePartialFromArray(in_content.data(), in_content.length());
    std::optional<uint32_t> report_seqno;
    if (parsed && report.has_success() && report.success().has_seqno())
        report_seqno = report.success().seqno();

    if (drop_stale_open_report(report_seqno, lock))
        return;

    if (!parsed || !report.IsInitialized()) {
        _MSG(std::string("Kismet datasource driver ") + get_source_builder()->get_source_type() +
                std::string(" could not parse the open report, something is wrong with "
                    "the remote capture tool"), MSGFLAG_ERROR);
        trigger_error("Invalid KDSOPENSOURCEREPORT");
        return;
    }

    if ((report.has_channels() && !v2_channels_ok(report.channels().channels())) ||
            (report.has_channel() && !capture_id_ok(report.channel().channel(), capture_channel_max_len)) ||
            (report.has_capture_interface() && !capture_id_ok(report.capture_interface(), capture_text_max_len))) {
        _MSG_ERROR("Kismet datasource driver '{}' got an open report with an invalid channel or "
                "capture interface from the capture tool", get_source_builder()->get_source_type());
        trigger_error("Invalid KDSOPENSOURCEREPORT");
        return;
    }

    // v2 capture tools never advertise channel control
    helper_chanctl = false;

    std::string msg;

    // Extract any message to send to the probe callback
    if (report.has_message()) {
        msg = clean_capture_text(report.message().msgtext());
    }

    // Replaces a provisional UUID only if the open worked
    std::optional<uuid> reported_uuid;

    // A malformed or all-zero UUID counts as none sent; logged once the lock is released
    std::string bad_uuid;

    if (report.has_uuid() && (get_source_uuid() == 0 || provisional_uuid)) {
        auto r = kis_external_uuid::check_reported(report.uuid());
        bad_uuid = std::move(r.problem);
        reported_uuid = r.value;
    }

    if (reported_uuid.has_value() && !provisional_uuid) {
        // Don't clobber local UUID
        set_source_uuid(*reported_uuid);
        reported_uuid.reset();
    } else if (!reported_uuid.has_value() && !local_uuid && get_source_uuid() == 0) {
        // Only generate a new UUID if we don't already have one
        uuid nuuid;
        nuuid.generate_time_uuid((uint8_t *) "\x00\x00\x00\x00\x00\x00");
        set_source_uuid(nuuid);
    }


    if (!report.success().success()) {
        trigger_error(msg);
        set_int_source_error_reason(msg);
    }

    if (report.has_channel()) {
        set_int_source_channel(report.channel().channel());
    }

    if (report.has_hop_config()) {
        // Set the basics, if we got them we're being overridden by the remote
        // end; this might be a remote capture triggering remote-side options

        if (report.hop_config().has_rate())
            set_int_source_hop_rate(report.hop_config().rate());

        if (report.hop_config().has_shuffle())
            set_int_source_hop_shuffle(report.hop_config().shuffle());

        if (report.hop_config().has_shuffle_skip())
            set_int_source_hop_shuffle_skip(report.hop_config().shuffle_skip());

        if (report.hop_config().has_offset())
            set_int_source_hop_offset(report.hop_config().offset());
    }

    if (report.has_hardware()) {
        set_int_source_hardware(clean_capture_text(report.hardware()));
    }

    // Only override the source level dlt if it hasn't been set
    if (report.has_dlt() && get_source_dlt() == 0) {
        set_int_source_dlt(report.dlt());
    }

    if (report.has_capture_interface()) {
        set_int_source_cap_interface(report.capture_interface());
    }

    // If we have a channels= option in the definition, override the
    // channels list, merge the custom channels list and the supplied channels
    // list.  Otherwise, copy the source list to the hop list.
    //
    // If we have a 'channel=' in the source definition that isn't in the list,
    // add it.
    //
    // If we have a 'add_channels=' in the source, use the provided list + that
    // for hop,
    //
    // If we have a 'block_channels=' in the source, use the list to mask
    // out any channels we think we support that are otherwise blocked

    const auto def_chan_v = definition_channel_list(get_definition_opt("channel"));
    const auto def_chan = def_chan_v.empty() ? std::string{} : def_chan_v[0];

    std::vector<std::string> def_vec = definition_channel_list(get_definition_opt("channels"));
    std::vector<std::string> add_vec = definition_channel_list(get_definition_opt("add_channels"));
    std::vector<std::string> block_vec = definition_channel_list(get_definition_opt("block_channels"));

    kis_unique_lock<kis_recursive_shared_mutex> data_lk(data_mutex, "datasource opensource v2 channels");

    if (report.has_channels()) {
        source_channels_vec->clear();

        for (int x = 0; x < report.channels().channels_size(); x++) {
            source_channels_vec->push_back(report.channels().channels(x));
        }
    }

    source_hop_vec->clear();

    // Channels compare by this source type's key, as on the v3 path
    const auto key = [this](const std::string& c) { return channel_key(c); };

    // Add the channel= to the channels list
    if (def_chan != "")
        datasource_channels::merge_channels(std::vector<std::string>{def_chan}, *source_channels_vec, key);

    if (def_vec.size() != 0) {
        // If we override the channels, use our supplied list entirely, and we don't
        // care about the blocked channels; add the custom channels to the list of
        // channels the source supports
        datasource_channels::merge_channels(def_vec, *source_hop_vec, key);
        datasource_channels::merge_channels(def_vec, *source_channels_vec, key);
    } else if (add_vec.size() != 0) {
        // Add all our existing channels, filtering for blocked channels
        for (const auto& c : *source_channels_vec)
            source_hop_vec->push_back(c);
        datasource_channels::filter_channels(*source_hop_vec, block_vec, key);

        // Add any new channels from the add_vec, we don't filter blocked channels here
        std::set<std::string> have;
        for (const auto& c : *source_channels_vec)
            have.insert(key(c));

        for (const auto& ac : add_vec) {
            if (have.insert(key(ac)).second) {
                source_hop_vec->push_back(ac);
                source_channels_vec->push_back(ac);
            }
        }
    } else {
        // Otherwise, or hop list is our channels list, filtering for blocks
        for (const auto& c : *source_channels_vec)
            source_hop_vec->push_back(c);
        datasource_channels::filter_channels(*source_hop_vec, block_vec, key);
    }

    update_channel_spans();
    data_lk.unlock();

    if (report.success().success() &&
            !settle_provisional_uuid(reported_uuid, report.success().seqno(), lock))
        return;

    set_int_source_running(report.success().success());
    set_int_source_channel_control(report.success().success() && channel_control_available());

    set_int_source_error(!report.success().success());
    if (report.success().success()) {
        set_int_source_error_reason("");
        note_source_opened();
        publish_source_opened();
    }

    uint32_t seq = report.success().seqno();
    auto ci = command_ack_map.find(seq);
    if (ci != command_ack_map.end()) {
        auto cb = ci->second->open_cb;
        auto transaction = ci->second->transaction;
        command_ack_map.erase(ci);

        if (cb != nullptr) {
            lock.unlock();
            cb(transaction, report.success().success(), msg);
            lock.lock();
        }
    }

    if (!bad_uuid.empty()) {
        lock.unlock();
        log_bad_reported_uuid(bad_uuid);
    }
}

void kis_datasource::handle_packet_interfaces_report_v2(uint32_t in_seqno,
        const std::string_view& in_content) {
    kis_unique_lock<kis_mutex> lock(ext_mutex, std::defer_lock, "datasource handle_packet_interfaces_report");
    lock.lock();

    listed_interfaces.clear();

    KismetDatasource::InterfacesReport report;

    if (!report.ParseFromArray(in_content.data(), in_content.length())) {
        _MSG(std::string("Kismet datasource driver ") + get_source_builder()->get_source_type() +
                std::string(" could not parse the interface report, something is wrong with "
                    "the remote capture tool"), MSGFLAG_ERROR);
        lock.unlock();
        trigger_error("Invalid KDSPROBESOURCEREPORT");
        return;
    }

    std::string msg;

    if (report.has_message()) {
        msg = clean_capture_text(report.message().msgtext());
    }

    size_t n_refused = 0;

    for (auto rintf : report.interfaces()) {
        // An interface that couldn't be opened by the name it was listed under isn't offered
        if (!capture_id_ok(rintf.interface(), capture_text_max_len) ||
                !capture_id_ok(rintf.flags(), capture_text_max_len) ||
                !capture_id_ok(rintf.capinterface(), capture_text_max_len)) {
            n_refused++;
            continue;
        }

        auto intf =
            std::make_shared<kis_datasource_interface>(listed_interface_entry_id);

        intf->populate(rintf.interface(), rintf.flags());
        intf->set_prototype(get_source_builder());

        if (rintf.has_hardware())
            intf->set_hardware(clean_capture_text(rintf.hardware()));

        if (rintf.has_capinterface())
            intf->set_cap_interface(rintf.capinterface());

        listed_interfaces.push_back(intf);
    }

    // Quiet errors display for shutdown of pipe
    quiet_errors = true;

    lock.unlock();

    if (n_refused > 0)
        _MSG_ERROR("A capture tool listed {} interface(s) whose name, flags or capture interface "
                "isn't printable text; they can't be opened and aren't offered.", n_refused);

    uint32_t seq = report.success().seqno();

    auto ci = command_ack_map.find(seq);
    if (ci != command_ack_map.end()) {
        auto cb = ci->second->list_cb;
        auto transaction = ci->second->transaction;
        command_ack_map.erase(ci);

        if (cb != nullptr) {
            cb(std::static_pointer_cast<kis_datasource>(shared_from_this()),
                    transaction, listed_interfaces);
        }
    }

}

void kis_datasource::handle_packet_error_report_v2(uint32_t in_seqno,
        const std::string_view& in_content) {
    kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource handle_packet_error_report");

    KismetDatasource::ErrorReport report;

    if (!report.ParseFromArray(in_content.data(), in_content.length())) {
        _MSG(std::string("Kismet datasource driver ") + get_source_builder()->get_source_type() +
                std::string(" could not parse the error report, something is wrong with "
                    "the remote capture tool"), MSGFLAG_ERROR);
        trigger_error("Invalid KDSERRORREPORT");
        return;
    }

    if (report.has_message())
        handle_msg_proxy(clean_capture_text(report.message().msgtext()), MSGFLAG_ERROR);

    if (!report.success().success()) {
        trigger_error("Fatal error from remote source");
    }
}

void kis_datasource::handle_packet_configure_report_v2(uint32_t in_seqno,
        const std::string_view& in_content) {
    kis_unique_lock<kis_mutex> lock(ext_mutex, std::defer_lock, "datasource handle_packet_configure_report");
    lock.lock();

    KismetDatasource::ConfigureReport report;

    if (!report.ParseFromArray(in_content.data(), in_content.length())) {
        _MSG(std::string("Kismet datasource driver ") + get_source_builder()->get_source_type() +
                std::string(" could not parse the configure report, something is wrong with "
                    "the remote capture tool"), MSGFLAG_ERROR);
        trigger_error("Invalid KDSCONFIGUREREPORT");
        return;
    }

    if ((report.has_channel() && !capture_id_ok(report.channel().channel(), capture_channel_max_len)) ||
            (report.has_hopping() && !v2_channels_ok(report.hopping().channels()))) {
        _MSG_ERROR("Kismet datasource driver '{}' got a configure report with an invalid channel "
                "from the capture tool", get_source_builder()->get_source_type());
        trigger_error("Invalid KDSCONFIGUREREPORT");
        return;
    }

    std::string msg;

    if (report.has_message())
        msg = clean_capture_text(report.message().msgtext());

    if (report.has_warning())
        set_int_source_warning(clean_capture_text(report.warning()));

    if (report.has_channel()) {
        set_int_source_hopping(false);
        set_int_source_channel(report.channel().channel());
    } else if (report.has_hopping()) {
        if (report.hopping().has_rate())
            set_int_source_hopping(report.hopping().rate() != 0);
        else
            set_int_source_hopping(false);

        if (report.hopping().has_rate())
            set_int_source_hop_rate(report.hopping().rate());

        if (report.hopping().has_shuffle())
            set_int_source_hop_shuffle(report.hopping().shuffle());

        if (report.hopping().has_shuffle_skip())
            set_int_source_hop_shuffle_skip((report.hopping().shuffle_skip()));

        if (report.hopping().has_offset())
            set_int_source_hop_offset(report.hopping().offset());

        set_int_source_hop_list(std::vector<std::string>(report.hopping().channels().begin(),
                    report.hopping().channels().end()));
    }

    // Get the sequence number and look up our command
    uint32_t seq = report.success().seqno();
    std::optional<std::string> dropped;
    auto ci = command_ack_map.find(seq);
    if (ci != command_ack_map.end()) {
        auto cb = ci->second->configure_cb;
        auto transaction = ci->second->transaction;

        // Before the callback, as v3
        dropped = channel_command_reported(*ci->second, report.success().success(), msg);

        command_ack_map.erase(ci);

        if (cb != nullptr) {
            lock.unlock();
            cb(transaction, report.success().success(), msg);
            lock.lock();
        }
    }

    if (!report.success().success()) {
        trigger_error(msg);
        set_int_source_error_reason(msg);
    }

    if (dropped.has_value()) {
        lock.unlock();
        _MSG_ERROR("{}", *dropped);
    }
}

void kis_datasource::handle_packet_data_report_v2(uint32_t in_seqno,
        const std::string_view& in_content) {
    // Copied with the paused check: a remote reconnect replaces or clears it from another thread
    std::shared_ptr<kis_gps> meta_gps;

    {
        kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource handle_packet_data_report");

        // If we haven't acquired the gpstracker, do so
        if (gpstracker == nullptr)
            gpstracker = Globalreg::fetch_mandatory_global_as<gps_tracker>();


        // If we're paused, throw away this packet
        if (get_source_paused())
            return;

        meta_gps = device_gps;
    }

    auto report = std::make_shared<KismetDatasource::DataReport>();

    if (!report->ParseFromArray(in_content.data(), in_content.length())) {
        _MSG(std::string("Kismet datasource driver ") + get_source_builder()->get_source_type() +
                std::string(" could not parse the data report, something is wrong with "
                    "the remote capture tool"), MSGFLAG_ERROR);
        trigger_error("Invalid KDSDATAREPORT");
        inc_source_num_error_packets(1);
        return;
    }

    if (report->has_message())
        handle_msg_proxy(clean_capture_text(report->message().msgtext()),
                clamp_capture_msgtype(report->message().msgtype()));

    if (report->has_warning())
        set_int_source_warning(clean_capture_text(report->warning()));

    auto packet = packetchain->generate_packet();

    // Process the data chunk
    auto data = rx_content::ignore;
    if (report->has_packet()) {
        data = handle_rx_datalayer_v2(packet, report->packet());
    }

    if (data == rx_content::error) {
        inc_source_num_error_packets(1);
        return;
    }

    // Process JSON
    if (report->has_json()) {
        handle_rx_jsonlayer_v2(packet, report->json());
    }

    // Process protobufs
    if (report->has_buffer()) {
        auto bufinfo = packetchain->new_packet_component<kis_protobuf_packinfo>();

        if (clobber_timestamp && get_source_remote()) {
            gettimeofday(&(packet->ts), NULL);
        } else {
            packet->ts.tv_sec = report->buffer().time_sec();
            packet->ts.tv_usec = report->buffer().time_usec();
        }

        bufinfo->type = report->buffer().type();
        bufinfo->buffer_string = report->buffer().buffer();

        packet->insert(pack_comp_protobuf, bufinfo);
    }

    // Signal
    if (report->has_signal()) {
        handle_sub_signal(report->signal(), packet->signal_info);
    }

    // GPS
    if (report->has_gps()) {
        handle_sub_gps(report->gps(), packet->gps_info);
    } else if (suppress_gps) {
        packet->suppress_gps = true;
    } else if (meta_gps != nullptr && meta_gps->get_location_valid()) {
        auto gpsinfo = meta_gps->get_location();

        if (gpsinfo != nullptr)
            packet->gps_info.set(gpsinfo);
    }

    // TODO handle spectrum

    // Reports carrying no frame, json or buffer (such as only a message) aren't packets
    if (data == rx_content::ignore && !report->has_json() && !report->has_buffer()) {
        return;
    }

    handle_rx_packet(packet);

}

kis_datasource::rx_content kis_datasource::handle_rx_datalayer_v2(std::shared_ptr<kis_packet> packet,
        const KismetDatasource::SubPacket& report) {

    // A packet report with no data in it is broken
    if (!report.has_data())
        return rx_content::error;

    auto datachunk = packetchain->new_packet_component<kis_datachunk>();

    if (clobber_timestamp && get_source_remote()) {
        gettimeofday(&(packet->ts), NULL);
    } else {
        packet->ts.tv_sec = report.time_sec();
        packet->ts.tv_usec = report.time_usec();
    }

    // Override the DLT if we have one
    if (get_source_override_linktype()) {
        datachunk->dlt = get_source_override_linktype();
    } else {
        datachunk->dlt = report.dlt();
    }

    if (report.has_cap_size()) {
        if (report.cap_size() == 0)
            packet->original_len = report.data().length();
        else
            packet->original_len = report.cap_size();
    } else {
        packet->original_len = report.data().length();
    }

    packet->set_data(report.data());
    datachunk->set_data(packet->data);

    packet_size_rrd->add_sample(report.data().length(), Globalreg::globalreg->last_tv_sec);

    packet->insert(pack_comp_linkframe, datachunk);

    return rx_content::frame;
}

void kis_datasource::handle_rx_jsonlayer_v2(std::shared_ptr<kis_packet> packet,
        const KismetDatasource::SubJson& report) {
    auto jsoninfo = packetchain->new_packet_component<kis_json_packinfo>();

    if (clobber_timestamp && get_source_remote()) {
        gettimeofday(&(packet->ts), NULL);
    } else {
        packet->ts.tv_sec = report.time_sec();
        packet->ts.tv_usec = report.time_usec();
    }

    jsoninfo->type = report.type();
    jsoninfo->json_string = report.json();

    packet->insert(pack_comp_json, jsoninfo);
}

void kis_datasource::handle_packet_warning_report_v2(uint32_t in_seqno,
        const std::string_view& in_content) {
    kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource handle_packet_warning_report");

    KismetDatasource::WarningReport report;

    if (!report.ParseFromArray(in_content.data(), in_content.length())) {
        _MSG(std::string("Kismet datasource driver ") + get_source_builder()->get_source_type() +
                std::string(" could not parse the warning report, something is wrong with "
                    "the remote capture tool"), MSGFLAG_ERROR);
        trigger_error("Invalid KDSWARNINGREPORT");
        return;
    }

    const auto warning = clean_capture_text(report.warning());
    _MSG(warning, MSGFLAG_INFO);
    set_int_source_warning(warning);
}

bool kis_datasource::handle_sub_signal(KismetDatasource::SubSignal in_sig,
        kis_layer1_packinfo &siginfo) {
    // Extract l1 info from a KV pair so we can add it to a packet
    // auto siginfo = packetchain->new_packet_component<kis_layer1_packinfo>();

    bool has_siginfo = false;

    if (in_sig.has_signal_dbm()) {
        has_siginfo = true;
        siginfo.signal_type = kis_l1_signal_type_dbm;
        siginfo.signal_dbm = in_sig.signal_dbm();
    }

    if (in_sig.has_noise_dbm()) {
        has_siginfo = true;
        siginfo.signal_type = kis_l1_signal_type_dbm;
        siginfo.noise_dbm = in_sig.noise_dbm();
    }

    if (in_sig.has_signal_rssi()) {
        has_siginfo = true;
        siginfo.signal_type = kis_l1_signal_type_rssi;
        siginfo.signal_rssi = in_sig.signal_rssi();
    }

    if (in_sig.has_noise_rssi()) {
        has_siginfo = true;
        siginfo.signal_type = kis_l1_signal_type_rssi;
        siginfo.noise_rssi = in_sig.noise_rssi();
    }

    // A double on the wire: NaN, infinite or out of range is no frequency
    if (in_sig.has_freq_khz() && freq_bounds::khz_valid(in_sig.freq_khz())) {
        has_siginfo = true;
        siginfo.freq_khz = in_sig.freq_khz();
    }

    // Per packet: a channel that isn't one is dropped, without a copy or a log line
    if (in_sig.has_channel() && capture_id_ok(in_sig.channel(), capture_channel_max_len)) {
        has_siginfo = true;
        siginfo.channel = in_sig.channel();
    }

    if (in_sig.has_datarate()) {
        has_siginfo = true;
        siginfo.datarate = in_sig.datarate();
    }

    siginfo.data_ok = true;

    return has_siginfo;
}

bool kis_datasource::handle_sub_gps(KismetDatasource::SubGps in_gps, kis_gps_packinfo& gpsinfo) {
    // Extract a GPS record from a packet and turn it into a packinfo gps log

    if (!kis_gps_packinfo::values_valid(in_gps.lat(), in_gps.lon(), in_gps.alt(), in_gps.speed())) {
        gpsinfo.reset();
        return false;
    }

    gpsinfo.gps_info_ok = true;
    gpsinfo.lat = in_gps.lat();
    gpsinfo.lon = in_gps.lon();
    gpsinfo.alt = in_gps.alt();
    gpsinfo.speed = in_gps.speed();
    gpsinfo.heading_valid = std::isfinite(in_gps.heading()) && in_gps.heading() >= 0 &&
        in_gps.heading() <= 360;
    gpsinfo.heading = gpsinfo.heading_valid ? in_gps.heading() : 0;
    gpsinfo.precision = in_gps.precision();
    gpsinfo.fix = in_gps.fix();
    gpsinfo.tv.tv_sec = in_gps.time_sec();
    gpsinfo.tv.tv_usec = in_gps.time_usec();

    return true;
}

unsigned int kis_datasource::send_probe_source_v2(std::string in_definition,
        unsigned int in_transaction, probe_callback_t in_cb) {
    kis_unique_lock<kis_mutex> lk(ext_mutex, "datasource send_probe_source");

    if (in_transaction == 0)
        in_transaction = next_transaction++;

    std::shared_ptr<tracked_command> cmd;
    uint32_t seqno;

    KismetDatasource::ProbeSource probe;
    probe.set_definition(in_definition);

    if (protocol_version == 2) {
        seqno = send_packet_v2("KDSPROBESOURCE", 0, probe);
    } else {
        _MSG_ERROR("unhandled protocol version {}", protocol_version.load());
        seqno = 0;
    }

    if (seqno == 0) {
        if (in_cb != NULL) {
            lk.unlock();
            in_cb(in_transaction, false, "unable to generate command frame");
            lk.lock();
        }

        return 0;
    }

    cmd.reset(new tracked_command(in_transaction, seqno, this));
    cmd->probe_cb = in_cb;

    command_ack_map.insert(std::make_pair(seqno, cmd));

    return seqno;
}

unsigned int kis_datasource::send_open_source_v2(std::string in_definition,
        unsigned int in_transaction, open_callback_t in_cb) {
    kis_unique_lock<kis_mutex> lk(ext_mutex, "datasource send_open_source");

    if (in_transaction == 0)
        in_transaction = next_transaction++;

    uint32_t seqno;

    KismetDatasource::OpenSource o;
    o.set_definition(in_definition);

    const auto sent_io = get_io();

    if (protocol_version == 2) {
        seqno = send_packet_v2("KDSOPENSOURCE", 0, o);
    } else {
        _MSG_ERROR("unhandled protocol version {}", protocol_version.load());
        seqno = 0;
    }

    if (seqno == 0) {
        if (in_cb != NULL) {
            lk.unlock();
            in_cb(in_transaction, false, "unable to generate command frame");
            lk.lock();
        }

        return 0;
    }

    track_open_command(seqno, in_transaction, in_cb, sent_io);

    return seqno;
}

unsigned int kis_datasource::send_configure_channel_v2(std::string in_chan,
        unsigned int in_transaction, configure_callback_t in_cb) {
    kis_unique_lock<kis_mutex> lk(ext_mutex, "datasource send_configure_channel");

    if (in_transaction == 0)
        in_transaction = next_transaction++;

    std::shared_ptr<tracked_command> cmd;
    uint32_t seqno;

    KismetDatasource::Configure o;
    KismetDatasource::SubChanset *ch = new KismetDatasource::SubChanset();

    ch->set_channel(in_chan);
    o.set_allocated_channel(ch);

    if (protocol_version == 2) {
        seqno = send_packet_v2("KDSCONFIGURE", 0, o);
    } else {
        _MSG_ERROR("unhandled protocol version {}", protocol_version.load());
        seqno = 0;
    }

    if (seqno == 0) {
        if (in_cb != NULL) {
            lk.unlock();
            in_cb(in_transaction, false, "unable to generate command frame");
            lk.lock();
        }

        return 0;
    }

    cmd.reset(new tracked_command(in_transaction, seqno, this));
    cmd->configure_cb = in_cb;

    command_ack_map.insert(std::make_pair(seqno, cmd));

    return seqno;
}

unsigned int kis_datasource::send_configure_channel_hop_v2(double in_rate,
        std::shared_ptr<tracker_element_vector_string> in_chans,
        bool in_shuffle, unsigned int in_offt,
        unsigned int in_transaction,
        configure_callback_t in_cb) {

    kis_unique_lock<kis_mutex> lk(ext_mutex, "datasource send_configure_channel_hop");

    if (in_transaction == 0)
        in_transaction = next_transaction++;

    uint32_t seqno;

    KismetDatasource::Configure o;
    KismetDatasource::SubChanhop *ch = new KismetDatasource::SubChanhop();

    ch->set_rate(in_rate);
    ch->set_shuffle(in_shuffle);
    ch->set_offset(in_offt);

    for (const auto& chi : *in_chans)  {
        ch->add_channels(chi);
    }

    o.set_allocated_hopping(ch);

    if (protocol_version == 2) {
        seqno = send_packet_v2("KDSCONFIGURE", 0, o);
    } else {
        _MSG_ERROR("unhandled protocol version {}", protocol_version.load());
        seqno = 0;
    }

    if (seqno == 0) {
        if (in_cb != NULL) {
            lk.unlock();
            in_cb(in_transaction, false, "unable to generate command frame");
            lk.lock();
        }

        return 0;
    }

    auto cmd = std::make_shared<tracked_command>(in_transaction, seqno, this);
    cmd->configure_cb = in_cb;

    command_ack_map.insert(std::make_pair(seqno, cmd));

    return seqno;
}

unsigned int kis_datasource::send_list_interfaces_v2(unsigned int in_transaction, list_callback_t in_cb) {
    kis_unique_lock<kis_mutex> lk(ext_mutex, "datasource send_list_interfaces");

    if (in_transaction == 0)
        in_transaction = next_transaction++;

    std::shared_ptr<tracked_command> cmd;
    uint32_t seqno;

    KismetDatasource::ListInterfaces l;

    if (protocol_version == 2) {
        seqno = send_packet_v2("KDSLISTINTERFACES", 0, l);
    } else {
        _MSG_ERROR("unhandled protocol version {}", protocol_version.load());
        seqno = 0;
    }

    if (seqno == 0) {
        if (in_cb != NULL) {
            lk.unlock();
            in_cb(std::static_pointer_cast<kis_datasource>(shared_from_this()), in_transaction, std::vector<shared_interface>());
            lk.lock();
        }

        return 0;
    }

    cmd.reset(new tracked_command(in_transaction, seqno, this));
    cmd->list_cb = in_cb;

    command_ack_map.insert(std::make_pair(seqno, cmd));

    return seqno;
}
#endif


double kis_datasource::channel_frequency_khz(const std::string& in_channel) {
    return datasource_channels::channel_frequency_khz(in_channel);
}

void kis_datasource::update_channel_spans() {
    // Called with data_mutex held exclusively, by everything which changes the channel or a
    // channel list
    std::vector<std::string> seen;

    auto check = [&](const std::string& chan) {
        if (chan.empty() || std::find(seen.begin(), seen.end(), chan) != seen.end())
            return;

        double low = 0, high = 0;

        if (!channel_span(chan, low, high) || !std::isfinite(low) || !std::isfinite(high) ||
                low <= 0 || high < low)
            return;

        seen.push_back(chan);

        if (channel_spans == nullptr) {
            channel_spans =
                Globalreg::globalreg->entrytracker->get_shared_instance_as<tracker_element_string_map>(channel_spans_id);
            insert(channel_spans);
        }

        auto existing = channel_spans->find(chan);

        if (existing != channel_spans->end()) {
            auto v = std::static_pointer_cast<tracker_element_vector_double>(existing->second);
            if (v->size() == 2 && (*v)[0] == low && (*v)[1] == high)
                return;
            channel_spans->erase(existing);
        }

        auto v = std::make_shared<tracker_element_vector_double>(channel_span_entry_id);
        v->push_back(low);
        v->push_back(high);
        channel_spans->insert(chan, v);
    };

    check(source_channel->get());

    for (const auto& c : *source_hop_vec)
        check(c);

    for (const auto& c : *source_channels_vec)
        check(c);

    if (channel_spans == nullptr)
        return;

    // Forget channels the source no longer has
    for (auto i = channel_spans->begin(); i != channel_spans->end(); ) {
        if (std::find(seen.begin(), seen.end(), i->first) == seen.end())
            i = channel_spans->erase(i);
        else
            ++i;
    }

    if (channel_spans->size() == 0) {
        erase(channel_spans);
        channel_spans = nullptr;
    }
}

void kis_datasource::register_fields() {
    tracker_component::register_fields();

    register_field("kismet.datasource.source_number", "internal source number per Kismet instance",
            &source_number);
    register_field("kismet.datasource.source_key", "hashed UUID key", &source_key);

    register_field("kismet.datasource.cmd_pending", "pending command count", &source_cmd_pending);

    register_field("kismet.datasource.paused",
            "capture is paused (no packets will be processed from this source)", &source_paused);

    register_field("kismet.datasource.ipc_binary", "capture command", &source_ipc_binary);
    register_field("kismet.datasource.ipc_pid", "capture process", &source_ipc_pid);

    register_field("kismet.datasource.running", "capture is running", &source_running);

    register_field("kismet.datasource.datasource_version", "datasource binary version", &datasource_version);

    register_field("kismet.datasource.remote_ip", "IP if a remote datasource", &remote_ip);

    register_field("kismet.datasource.remote",
            "capture is connected from a remote server", &source_remote);

    register_field("kismet.datasource.passive",
            "capture is a post-able passive capture", &source_passive);

    register_field("kismet.datasource.name", "Human-readable name", &source_name);
    register_field("kismet.datasource.uuid", "UUID", &source_uuid);

    register_field("kismet.datasource.definition",
            "Source definition as opened (options merged, secrets redacted)", &source_definition);
    register_field("kismet.datasource.definition_overrides",
            "Definition options overridden through update_definition, until cleared",
            &source_definition_overrides);
    register_field("kismet.datasource.interface", "Interface", &source_interface);
    register_field("kismet.datasource.capture_interface", "Interface", &source_cap_interface);
    register_field("kismet.datasource.hardware", "Hardware / chipset", &source_hardware);
    register_field("kismet.datasource.hw_key",
            "Hardware key, shared with listed interfaces and sources on the same hardware", &source_hw_key);

    register_field("kismet.datasource.hop_group", "Hop group (hopgroup= option)",
            &source_hop_group);
    register_field("kismet.datasource.hop_group_state",
            "How the source hops with its hop group: together, only member, or alone and why",
            &source_hop_group_state);

    register_field("kismet.datasource.dlt", "DLT (link type)", &source_dlt);

    register_field("kismet.datasource.warning", "Warning or unusual interface state", &source_warning);

    channel_entry_id =
        register_field("kismet.datasource.channel_entry",
                tracker_element_factory<tracker_element_string>(),
                "Channel");

    register_field("kismet.datasource.channels", "Supported channels", &source_channels_vec);
    register_field("kismet.datasource.hopping", "Source is channel hopping", &source_hopping);
    register_field("kismet.datasource.channel", "Current channel", &source_channel);
    register_field("kismet.datasource.channel_control",
            "Running, and its capture tool takes channel and hop changes", &source_channel_control);
    register_field("kismet.datasource.hop_rate", "Hop rate if channel hopping", &source_hop_rate);
    source_hop_vec_id =
        register_field("kismet.datasource.hop_channels", "Hop pattern if hopping", &source_hop_vec);
    register_field("kismet.datasource.hop_split",
            "Split hopping among same type interfaces", &source_hop_split);
    register_field("kismet.datasource.hop_offset",
            "Offset into hopping list for multiple sources", &source_hop_offset);
    register_field("kismet.datasource.hop_shuffle",
            "Shuffle channels while hopping", &source_hop_shuffle);
    register_field("kismet.datasource.hop_shuffle_skip",
            "Number of channels skipped by source during hop shuffling",
            &source_hop_shuffle_skip);

    register_field("kismet.datasource.error", "Source is in error state", &source_error);
    register_field("kismet.datasource.error_reason",
            "Last known reason for error state", &source_error_reason);

    register_field("kismet.datasource.num_packets",
            "Number of valid packets from source processed by the packet chain", &source_num_packets);
    register_field("kismet.datasource.num_error_packets",
            "Number of invalid packets from source",
            &source_num_error_packets);
    register_field("kismet.datasource.num_filtered_packets",
            "Number of packets filtered from source", &source_num_filtered_packets);
    register_field("kismet.datasource.num_dropped_packets",
            "Number of packets from source dropped because the packet queue was full",
            &source_num_dropped_packets);
    register_field("kismet.datasource.num_chanswitch_packets",
            "Number of packets the source captured while changing channels",
            &source_num_chanswitch_packets);

    hop_timing_id =
        register_dynamic_field("kismet.datasource.hop_timing",
                "channel change timing and hop sync", &hop_timing);

    packet_rate_rrd_id =
        register_dynamic_field("kismet.datasource.packets_rrd",
                "received packet rate RRD",
                &packet_rate_rrd);

    packet_size_rrd_id =
        register_dynamic_field("kismet.datasource.packets_datasize_rrd",
                "received data RRD (in bytes)",
                &packet_size_rrd);

    channel_spans_id =
        register_dynamic_field("kismet.datasource.channel_spans",
                "frequencies each channel covers, as [low, high] kHz",
                &channel_spans);
    channel_span_entry_id =
        register_field("kismet.datasource.channel_span",
                tracker_element_factory<tracker_element_vector_double>(),
                "frequencies a channel covers, as [low, high] kHz");

    register_field("kismet.datasource.retry",
            "Source will try to re-open after failure", &source_retry);
    register_field("kismet.datasource.retry_attempts",
            "Consecutive unsuccessful retry attempts", &source_retry_attempts);
    register_field("kismet.datasource.total_retry_attempts",
            "Total unsuccessful retry attempts", &source_total_retry_attempts);

    register_field("kismet.datasource.info.antenna_type",
            "User-supplied antenna type", &source_info_antenna_type);
    register_field("kismet.datasource.info.antenna_gain",
            "User-supplied antenna gain in dB", &source_info_antenna_gain);
    register_field("kismet.datasource.info.antenna_orientation",
            "User-supplied antenna orientation", &source_info_antenna_orientation);
    register_field("kismet.datasource.info.antenna_beamwidth",
            "User-supplied antenna beamwidth", &source_info_antenna_beamwidth);
    register_field("kismet.datasource.info.amp_type",
            "User-supplied amplifier type", &source_info_amp_type);
    register_field("kismet.datasource.info.amp_gain",
            "User-supplied amplifier gain in dB", &source_info_amp_gain);

    register_field("kismet.datasource.linktype_override",
            "Overridden linktype, usually used in custom capture types.", &source_override_linktype);

}

// The re-open delay and the retry_max_delay config check share their limits
static_assert(kis_source_retry_min_delay_s == datasource_tracker_defaults::retry_min_delay_s &&
        kis_source_retry_max_delay_cap_s == datasource_tracker_defaults::retry_max_delay_cap_s);

void kis_datasource::handle_source_error() {
    kis_lock_guard<kis_mutex> lk(ext_mutex, "datasouce handle_source_error");

    // If we're probing or listing we don't do any special handling
    if (mode_listing || mode_probing)
        return;

    if (ping_timer_id > 0) {
        timetracker->cancel_timer(ping_timer_id);
        ping_timer_id = -1;
    }

    // The error line, alert and retry notice follow one gate, keyed by the final reason (a
    // subclass may have rewritten handle_error's)
    const auto raise_source_error = [](const std::string& in_alert, uint64_t in_held) {
        const auto alrt = in_alert + kis_log_suppressed_note(in_held);

        std::shared_ptr<alert_tracker> alertracker =
            Globalreg::fetch_mandatory_global_as<alert_tracker>("ALERTTRACKER");
        alertracker->raise_one_shot("SOURCEERROR", "SYSTEM", kis_alert_severity::critical, alrt, -1);

        _MSG(alrt, MSGFLAG_ERROR);
    };

    // Do nothing if we don't handle retry.  handle_error has already marked the source
    // stopped, so a remote alerts on every error, failed opens included, limited by its gate
    // across reconnects, then by the limit across all remotes.
    if (get_source_remote()) {
        if (const auto repeat = repeat_due(kis_repeat_gate_kind::source_error, get_source_error_reason())) {
            // Alerts this remote held back never reached the shared limit, so the counts add
            if (const auto suppressed = remote_source_alert_log.due_after_held(*repeat)) {
                // A source whose first open failed is discarded, not kept to resume
                if (source_opened_once)
                    raise_source_error(fmt::format("Source {} ({}) has encountered an error ({}).  "
                        "Remote sources are not locally reconnected; waiting for the remote source "
                        "to reconnect to resume capture.", get_source_name(), get_source_uuid(),
                        get_source_error_reason()), *suppressed);
                else
                    raise_source_error(fmt::format("Remote source {} ({}) could not be opened ({}) "
                        "and was not added.  It is added when the remote capture tool connects "
                        "and opens it successfully.", get_source_name(), get_source_uuid(),
                        get_source_error_reason()), *suppressed);
            }
        }

        set_int_source_running(false);
        return;
    }

    if (!get_source_retry()) {
        if (get_source_running()) {
            if (const auto repeat = source_error_gate.due(get_source_error_reason()))
                raise_source_error(fmt::format("Source {} ({}) has encountered an error ({}) but "
                    "is not configured to automatically re-try opening; it will remain "
                    "closed.", get_source_name(), get_source_uuid(), get_source_error_reason()), *repeat);
        }

        set_int_source_running(false);

        return;
    }

    set_int_source_running(false);

    // If we already have an error timer, we're thinking about restarting,
    // be quiet about things; otherwise, talk about restarting, increment the
    // count, and set a timer
    if (error_timer_id <= 0 && get_source_retry()) {

        // Increment our failures; an open clears them only if the source stayed up a minute,
        // so one that opens and fails within seconds keeps backing off
        if (retry_open_window.stayed_up())
            set_int_source_retry_attempts(0);

        inc_int_source_retry_attempts(1);
        inc_int_source_total_retry_attempts(1);

        const auto delay = kis_source_retry_delay_s(get_source_retry_attempts(), retry_max_delay_s);

        // Notify about it, unless it is the same error again within the minute; the retry
        // count and error reason still show the live state
        const auto repeat = source_error_gate.due(get_source_error_reason());
        retry_notice = repeat.has_value();

        if (repeat)
            raise_source_error(fmt::format("Source {} ({}) has encountered an error ({}) "
                "Kismet will attempt to re-open the source in {} seconds.  ({} failures)",
                get_source_name(), get_source_uuid(), get_source_error_reason(), delay,
                get_source_retry_attempts()), *repeat);

        // Set a new event to try to re-open the interface
        error_timer_id = timetracker->register_timer(std::chrono::seconds(delay), false, [this](int tid) -> int {
                kis_lock_guard<kis_mutex> lk(ext_mutex, "datasource error_timer lambda");

                if (get_source_retry() == false)
                    return 0;

                if (retry_notice)
                    _MSG("Attempting to re-open source " + get_source_name(), MSGFLAG_INFO);

                // Call open on the same sourceline, no transaction
                open_interface(generate_source_definition(), 0,
                        [this](int, bool success, std::string) {
                            if (!success)
                                return;

                            auto alrt = fmt::format("Source {} ({}) successfully re-opened",
                                    get_source_name(), get_source_uuid());

                            std::shared_ptr<alert_tracker> alertracker =
                                Globalreg::fetch_mandatory_global_as<alert_tracker>("ALERTTRACKER");
                            alertracker->raise_one_shot("SOURCEOPEN", "SYSTEM", kis_alert_severity::info, alrt, -1);

                            reapply_channel_config();

                        });

                    error_timer_id = -1;

                    return 0;
                });
    } else {
        // fprintf(stderr, "debug - source error but we think a timer is already running\n");
    }
}

bool kis_datasource::launch_ipc() {
    if (get_source_ipc_binary() == "") {
        trigger_error("missing IPC binary definition, can not launch capture tool");
        return false;
    }

    auto old_io = swap_io(nullptr);
    if (old_io != nullptr) {
        old_io->stop();
        old_io->close();
    }

    helper_errors.reset({});

    set_int_source_ipc_pid(-1);

    external_binary = get_source_ipc_binary();

    if (run_ipc()) {
        set_int_source_ipc_pid(ipc.pid);

        return true;
    }

    _MSG_ERROR("Data source '{} / {}' could not launch IPC helper", get_source_name(),
            redacted_source_definition());

    return false;
}

