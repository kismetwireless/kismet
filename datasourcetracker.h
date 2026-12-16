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

#ifndef __DATASOURCETRACKER_H__
#define __DATASOURCETRACKER_H__

#include "config.h"

#include <atomic>
#include <functional>
#include <map>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "globalregistry.h"
#include "util.h"
#include "kis_datasource.h"
#include "trackedelement.h"
#include "trackedcomponent.h"
#include "kis_net_beast_httpd.h"
#include "entrytracker.h"
#include "timetracker.h"
#include "trackedrrd.h"
#include "kis_mutex.h"
#include "eventbus.h"
#include "messagebus.h"
#include "streamtracker.h"

/* Data source tracker
 *
 * Core of the new capture management system.
 *
 * This code replaces the old packetsource tracker.
 *
 * Data sources are registered passing a builder instance which is used to
 * instantiate the final versions of the data sources.
 *
 * Data sources communicate via the protocol defined in simple_cap_proto.h
 * and may communicate packets or complete device objects.
 *
 * 'Auto' type sources (sources with type=auto or no type given) are
 * probed automatically via all the registered datasource drivers.
 * Datasource drivers may require starting a process in order to perform the
 * probe, or they may be able to perform the probe in C++ native code.
 *
 * Once a source driver is found, it is instantiated as an active source and
 * put in the list of sources.  Opening the source may result in an error,
 * but as the source is actually assigned, it will remain in the source list.
 * This is to allow defining sources that may not be plugged in yet, etc.
 *
 * Devices which encounter errors are placed in the error vector and
 * periodically re-tried
 *
 */

class datasource_tracker;
class kis_datasource;
class datasource_tracker_worker;

// Worker class used to perform work on the list of packet-sources in a thread
// safe / continuity safe context.
class datasource_tracker_worker {
public:
    datasource_tracker_worker() { };

    // Handle a data source when working on iterate_datasources
    virtual void handle_datasource(std::shared_ptr<kis_datasource> in_src __attribute__((unused))) { };

    // All data sources have been processed in iterate_datasources
    virtual void finalize() { };
};

// Probe resolution for auto type sources
//
// Scans drivers which don't need IPC for probing first and returns immediately
// if one of them is able to handle the probe without an IPC.
//
// Spawns IPC sources for all prototype sources concurrently.
// The first source to answer a probe with an affirmative wins; the rest of the
// probes are cancelled.
//
// After 5 seconds, probing is cancelled.
class datasource_tracker_source_probe : public std::enable_shared_from_this<datasource_tracker_source_probe> {
public:
    datasource_tracker_source_probe(unsigned long probeid, std::string in_definition, std::shared_ptr<tracker_element_vector> in_protovec);
    virtual ~datasource_tracker_source_probe();

    void probe_sources(std::function<void (unsigned long, shared_datasource_builder)> in_cb);

    std::string get_definition() { return definition; }

    shared_datasource_builder get_proto();

    // Complete a probe - when the last one completes we're done
    void complete_probe(bool in_success, unsigned int in_transaction, std::string in_reason);

    // Why the driver that owns this definition declined it, or ""
    std::string get_decline_reason();
    // Why a driver that found the device declined it, or ""
    std::string get_hardware_reason();

    // Cancel all pending probes, ultimately calls the callback from
    // probe_sources when complete
    void cancel();

protected:
    kis_mutex probe_lock;

    std::shared_ptr<time_tracker> timetracker;

    // Probing instances
    std::map<unsigned int, shared_datasource> ipc_probe_map;

    std::shared_ptr<tracker_element_vector> proto_vec;

    // Vector of sources which are complete and waiting for cleanup
    std::vector<shared_datasource> complete_vec;

    // Vector of timer events to make sure are dead before we destruct
    std::vector<int> cancel_timer_vec;

    // Prototype we found
    shared_datasource_builder source_builder;

    // Guarded by probe_lock
    std::string decline_reason;
    std::string hardware_reason;

    // Transaction ID
    std::atomic<unsigned int> transaction_id{0};

    // Finish cancelling a source
    void probe_cancel_complete(unsigned int sid);

    std::string definition;

    std::function<void (unsigned long, shared_datasource_builder)> probe_cb;
    std::atomic<bool> cancelled{false};

    unsigned long probe_id;
};

typedef std::shared_ptr<datasource_tracker_source_probe> shared_dst_source_probe;

// List all interface supported by a phy
//
// Handles listing interfaces supported by kismet
//
// Populated with a list transaction ID, and the prototype sources,
//
// Scans drivers which don't need IPC launching first, then launches all
// IPC sources capable of doing an interface list and sends a query.
//
// IPC sources spawned concurrently, and results aggregated.
//
// List requests end after kismet.sources.list_timeout seconds (default 10), answering
// with whatever listers have reported
class datasource_tracker_source_list : public std::enable_shared_from_this<datasource_tracker_source_list> {
public:
    datasource_tracker_source_list(std::shared_ptr<tracker_element_vector> in_protovec);
    virtual ~datasource_tracker_source_list();

    void list_sources(std::shared_ptr<datasource_tracker_source_list> ref, std::function<void (std::vector<shared_interface>)> in_cb);

    std::string get_definition() { return definition; }

    // Complete a list - when the last one completes we're done
    void complete_list(std::shared_ptr<kis_datasource> source,
            std::vector<shared_interface> interfaces, unsigned int in_transaction);

    void cancel();

protected:
    kis_mutex list_lock;
    std::shared_ptr<time_tracker> timetracker;

    // Probing instances
    std::map<unsigned int, shared_datasource> ipc_list_map;

    std::shared_ptr<tracker_element_vector> proto_vec;

    // Vector of sources we're still waiting to return from listing
    std::vector<shared_datasource> list_vec;

    // Vector of sources which are complete and waiting for cleanup
    std::vector<shared_datasource> complete_vec;

    // Transaction ID
    unsigned int transaction_id;

    // Finish completing a source
    void list_cancel_complete(unsigned int sid);

    std::string definition;

    std::function<void (std::vector<shared_interface>)> list_cb;
    std::atomic<bool> cancelled{false};

    std::atomic<int> cancel_event_id{-1};

    std::vector<shared_interface> listed_sources;

    // Set while list_sources() is launching listers; a lister whose helper is
    // missing answers inline and would otherwise end the list early
    bool launching;
};

typedef std::shared_ptr<datasource_tracker_source_list> shared_dst_source_list;

// Tracker/serializable record of default values used for all datasources
class datasource_tracker_defaults : public tracker_component {
public:
    datasource_tracker_defaults() :
        tracker_component(0) {
        register_fields();
        reserve_fields(NULL);
    }

    datasource_tracker_defaults(int in_id) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(NULL);
    }

    datasource_tracker_defaults(int in_id, std::shared_ptr<tracker_element_map> e) :
        tracker_component(in_id) {
        register_fields();
        reserve_fields(e);
    }

    virtual uint32_t get_signature() const override {
        return adler32_checksum("datasource_tracker_defaults");
    }

    virtual std::shared_ptr<tracker_element> clone_type() noexcept override {
        using this_t = typename std::remove_pointer<decltype(this)>::type;
        auto r = std::make_shared<this_t>();
        r->set_id(this->get_id());
        return r;
    }

    __Proxy(hop_rate, double, double, double, hop_rate);
    __Proxy(hop, uint8_t, bool, bool, hop);
    __Proxy(split_same_sources, uint8_t, bool, bool, split_same_sources);
    __Proxy(random_channel_order, uint8_t, bool, bool, random_channel_order);
    __Proxy(retry_on_error, uint8_t, bool, bool, retry_on_error);
    __Proxy(retry_max_delay, uint32_t, uint32_t, uint32_t, retry_max_delay);

    // kismet.sources.retry_max_delay: the first re-open wait, and the most it may be set to
    static constexpr unsigned int retry_min_delay_s = 5;
    static constexpr unsigned int retry_max_delay_cap_s = 3600;

    __Proxy(remote_cap_listen, std::string, std::string, std::string, remote_cap_listen);
    __Proxy(remote_cap_port, uint32_t, uint32_t, uint32_t, remote_cap_port);

    __Proxy(remote_cap_timestamp, uint8_t, bool, bool, remote_cap_timestamp);

protected:
    virtual void register_fields() override {
        tracker_component::register_fields();

        register_field("kismet.datasourcetracker.default.hop_rate",
                "default hop rate for sources", &hop_rate);
        register_field("kismet.datasourcetracker.default.hop",
                "do sources hop by default", &hop);
        register_field("kismet.datasourcetracker.default.split",
                "split channels among sources with the same type",
                &split_same_sources);
        register_field("kismet.datasourcetracker.default.random_order",
                "scramble channel order to maximize use of overlap",
                &random_channel_order);
        register_field("kismet.datasourcetracker.default.retry_on_error",
                "re-open sources if an error occurs", &retry_on_error);
        register_field("kismet.datasourcetracker.default.retry_max_delay",
                "longest wait between re-open attempts, in seconds", &retry_max_delay);

        register_field("kismet.datasourcetracker.default.remote_cap_listen",
                "listen address for remote capture",
                &remote_cap_listen);
        register_field("kismet.datasourcetracker.default.remote_cap_port",
                "listen port for remote capture",
                &remote_cap_port);

        register_field("kismet.datasourcetracker.default.remote_cap_timestamp",
                "overwrite remote capture timestamp with server timestamp",
                &remote_cap_timestamp);
    }

    // Double hoprate per second
    std::shared_ptr<tracker_element_double> hop_rate;

    // Boolean, do we hop at all
    std::shared_ptr<tracker_element_uint8> hop;

    // Boolean, do we try to split channels up among the same driver?
    std::shared_ptr<tracker_element_uint8> split_same_sources;

    // Boolean, do we scramble the hop pattern?
    std::shared_ptr<tracker_element_uint8> random_channel_order;

    // Boolean, do we retry on errors?
    std::shared_ptr<tracker_element_uint8> retry_on_error;
    std::shared_ptr<tracker_element_uint32> retry_max_delay;

    // Remote listen
    std::shared_ptr<tracker_element_string> remote_cap_listen;
    std::shared_ptr<tracker_element_uint32> remote_cap_port;
    std::shared_ptr<tracker_element_uint8> remote_cap_timestamp;

};

class datasource_tracker_remote_server;
class dst_incoming_remote;

class datasource_tracker : public lifetime_global, public deferred_startup {
public:
    static std::string global_name() { return "DATASOURCETRACKER"; }
    static std::shared_ptr<datasource_tracker> create_dst() {
        auto mon = std::shared_ptr<datasource_tracker>(new datasource_tracker());
        Globalreg::globalreg->register_lifetime_global(mon);
        Globalreg::globalreg->insert_global(global_name(), mon);
        Globalreg::globalreg->register_deferred_global(mon);
        mon->datasourcetracker = mon;
		Globalreg::globalreg->datasourcetracker = mon.get();
        return mon;
    }

private:
    datasource_tracker();

public:
    virtual ~datasource_tracker();

    // Start up the system once kismet is up and running; this happens just before
    // the main select loop in kismet
    virtual void trigger_deferred_startup() override;

    // Open the sources from -c or kismet.source=, once plugins are active
    void launch_configured_sources();

    size_t get_num_datasources() {
        kis_lock_guard<kis_mutex> lk(dst_lock, "datasource_tracker get_num_datasources");
        return datasource_vec->size();
    }

    // Shut down all sources, this happens as kismet is terminating
    virtual void trigger_deferred_shutdown() override;

    static std::string event_new_datasource() {
        return "NEW_DATASOURCE";
    }

    // Add a driver
    int register_datasource(shared_datasource_builder in_builder);

    // Handle everything about launching a source, given a basic source line
    //
    // If there is no type defined or the type is 'auto', attempt to find the
    // driver via local probe.
    //
    // Optional completion function will be called, asynchronously,
    // on completion.
    void open_datasource(const std::string& in_source,
            const std::function<void (bool, std::string, shared_datasource)>& in_cb);

    // Launch a source with a known prototype, given a basic source line
    // and a prototype.
    //
    // Optional completion function will be called on error or success
    void open_datasource(const std::string& in_source, shared_datasource_builder in_proto,
            const std::function<void (bool, std::string, shared_datasource)>& in_cb);

    // close a datasource - stop it if necessary, and place it into a closed state
    // without automatic reconnection.
    bool close_datasource(const uuid& in_uuid);

    // Remove a data source by UUID; stop it if necessary
    bool remove_datasource(const uuid& in_uuid);

    // Try to instantiate a remote data source
    std::shared_ptr<kis_datasource> open_remote_datasource(dst_incoming_remote *incoming,
            const std::string& in_type, const std::string& in_definition, const uuid& in_uuid,
            bool connect_tcp);

    // Find a datasource
    shared_datasource find_datasource(const uuid& in_uuid);

    // List potential sources
    //
    // Optional completion function will be called with list of possible sources.
    void list_interfaces(const std::function<void (std::vector<shared_interface>)>& in_cb);

    // Says when a source just opened uses the hardware another local source is running on, or
    // was until it failed; only one of them can capture from it.  Takes dst_lock: call it with
    // no datasource locks held.
    void report_hw_contention(const shared_datasource& in_source);

    // Operate on all data sources currently defined.  The datasource tracker is locked
    // during this operation, making it thread safe.
    void iterate_datasources(datasource_tracker_worker *in_worker);

    // Parse a rate string
    double string_to_rate(std::string in_str, double in_default);

    // The hop rate for a source: its channel_hoprate= option, else the configured default
    double definition_hop_rate(shared_datasource in_ds);

    // The rate a source hops at now, or definition_hop_rate() if it hasn't hopped
    double current_or_definition_hop_rate(shared_datasource in_ds);

    // Set the hop group state of every grouped source among the running sources
    void update_hop_groups(const std::vector<shared_datasource>& running);

    // Running sources hopping together with this one, not including it
    std::vector<shared_datasource> hop_group_peers(shared_datasource in_ds);

    // Access the defaults
    std::shared_ptr<datasource_tracker_defaults> get_config_defaults();

    // Merge a source into the source list, preserving UUID and source number.  Returns false,
    // and stops the source, if another source already has its UUID
    virtual bool merge_source(shared_datasource in_source);

    // A listed source changed from its provisional UUID to the one its capture tool reported;
    // it keeps its source number.  Returns why it can't keep the new UUID (another listed
    // source has it), or an empty string.  Takes dst_lock: never call it with ext_mutex held.
    std::string replace_source_uuid(shared_datasource in_source, const uuid& in_prev_uuid);

    // Work out channel hopping and the channel split for a running source; true when it was
    // told to hop.  Takes dst_lock: never call it with ext_mutex held.  in_resplit, for a
    // source split before, leaves it alone once it was set to a fixed channel or stopped hopping.
    bool calculate_source_hopping(shared_datasource in_ds, bool in_resplit = false);

    // Remote capture info
    bool remote_enabled() const {
        return remotecap_enabled;
    }

    unsigned int remote_port() const {
        return remotecap_port;
    }

    std::string remote_listen() const {
        return remotecap_listen;
    }

    // Log the datasources; also called by a kismetdb rotation before packets resume
    virtual void databaselog_write_datasources();

protected:
    bool remotecap_enabled;
    unsigned int remotecap_port;
    std::string remotecap_listen;

    std::shared_ptr<datasource_tracker_remote_server> remotecap_v4;

    std::shared_ptr<datasource_tracker> datasourcetracker;
    std::shared_ptr<time_tracker> timetracker;
    std::shared_ptr<event_bus> eventbus;
    std::shared_ptr<stream_tracker> streamtracker;

    kis_mutex dst_lock;

    int pack_comp_datasrc;

    // Late packetchain handler counting valid, error and filtered packets per source
    int packet_stats_handler_id;

    int proto_id;
    int source_id;

    // Available prototypes
    std::shared_ptr<tracker_element_vector> proto_vec;

    // Active data sources
    std::shared_ptr<tracker_element_vector> datasource_vec;

    // Sub-workers probing for a source definition
    std::map<unsigned int, shared_dst_source_probe> probing_map;
    std::atomic<unsigned int> next_probe_id{0};

    // Masked datasource types that won't be used for scan or autoprobing,
    // for systems where python takes so long to load it causes problems
    std::vector<std::string> auto_masked_types;

    // Masked interface names we don't return
    std::vector<std::string> masked_ifnames;

    // Sub-workers slated for being removed
    std::vector<shared_dst_source_probe> probing_complete_vec;

    // Sub-workers listing interfaces
    std::map<unsigned int, shared_dst_source_list> listing_map;
    std::atomic<unsigned int> next_list_id{0};

    // Sub-workers slated for being removed
    std::vector<shared_dst_source_list> listing_complete_vec;

    // Set by the deferred shutdown: probes it cancels fail without a log line
    std::atomic<bool> shutting_down{false};

    // Sources which could not be opened in any way and which do not have a UUID
    // assignment (mis-defined startup sources, for instance)
    std::vector<shared_datasource> broken_source_vec;

    // Cleanup task
    std::atomic<int> completion_cleanup_id{-1};
    void schedule_cleanup();

    // UUIDs to source numbers
    unsigned int next_source_num{0};
    std::map<uuid, unsigned int> uuid_source_num_map;

    std::shared_ptr<datasource_tracker_defaults> config_defaults;

    std::string hop_group_mismatch(shared_datasource leader, shared_datasource ds);

    // Datasource logging; set in deferred startup, which a fatal startup error
    // skips, and read by the destructor
    int database_log_timer{-1};
    bool database_log_enabled{false};
    // Writes the datasources into each kismetdb file as it opens
    unsigned long database_open_evt_id;
    std::atomic<bool> database_logging{false};

    // Repeats of the warning for a local definition with strays (config_definition_stray_message):
    // config sources probe again and the API can be asked again.  The mutex is a leaf, taken
    // alone, with nothing logged under it.
    kis_mutex definition_warning_mutex{"datasource_tracker definition warnings"};
    kis_repeat_log_registry definition_warning_gates;
    void warn_definition_strays(const std::string& in_definition);

    // Staggered launch groups for configured sources; stopped and joined before shutdown
    // closes the sources, and declared last so they're gone before anything they use
    std::mutex launch_threads_mutex;
    std::vector<std::jthread> launch_threads;
    bool launch_stopped = false;
    void stop_launch_threads();

    // Probes of a configured source no driver claimed, after the first
    static constexpr unsigned int config_probe_retries = 2;
    static constexpr unsigned int config_probe_retry_s = 5;
    void launch_config_source(const std::string& src, unsigned int attempt);
    void retry_config_source(const std::string& src, unsigned int attempt);

    friend class datasource_tracker_remote_server;
};

// Intermediary holder for bridging websockets and dataources so that the websockets can transition from
// an incoming remote to a full datasource
struct dst_websocket_ds_bridge {
    std::shared_ptr<kis_datasource> bridged_ds;
    // The websocket's connection, which a source keeps only until another remote takes it over
    std::weak_ptr<kis_external_io> io;
    kis_mutex mutex;
};

// Frames one websocket message may carry; a message over it is refused whole
inline constexpr size_t dst_websocket_max_frames = 256;

// Intermediary buffer handler which is responsible for parsing the incoming
// simple packet protocol enough to get a NEWSOURCE command; The resulting source
// type, definition, uuid, and rbufhandler is passed to the callback function; the cb
// is responsible for looking up the type, closing the connection if it is invalid, etc.
class dst_incoming_remote : public kis_datasource {
public:
    using callback_t = std::function<void (dst_incoming_remote *, std::string, std::string, uuid)>;

    dst_incoming_remote(callback_t in_cb);
    ~dst_incoming_remote();

#ifdef HAVE_PROTOBUF_CPP
    // Override the dispatch commands to handle the new source
    virtual bool dispatch_rx_packet(const std::string_view& command,
            uint32_t seqno, const std::string_view& content) override;
    virtual void handle_packet_newsource(uint32_t in_seqno, std::string_view in_packet);
    virtual void handle_packet_shutdown(uint32_t in_seqno, const std::string_view& in_content) override;
#endif

    virtual bool dispatch_rx_packet_v3(std::shared_ptr<boost::asio::streambuf> buffer,
            uint16_t command, uint16_t code, uint32_t seqno,
            const std::string_view& content) override;
    virtual void handle_packet_newsource_v3(uint32_t in_seqno, uint16_t in_code, std::string_view in_packet);
    virtual void handle_packet_shutdown_v3(uint32_t in_seqno, uint16_t code,
            const std::string_view& in_content) override;

    // Before NEWSOURCE anyone can connect, so every line the base interface would log about
    // what the peer sends is rate limited here across all connections, one limiter per kind,
    // and the connection is closed without a second line from handle_error
    virtual void handle_msg_proxy(const std::string& msg, const int msgtype) override;
    virtual void handle_frame_error(kis_external_frame_error in_error, size_t in_data_sz) override;
    virtual void handle_peer_error(kis_external_peer_error in_error, std::string_view in_line,
            const std::string& in_reason) override;

    virtual void kill();

    // "Remote capture connection from <address>", to start log lines about this connection;
    // the transport read the address when the connection was accepted
    std::string remote_log_prefix();

    // Log a line through its limiter with that prefix; the prefix and text are only built
    // when the line is due, so pass arguments that cost nothing to evaluate
    template <typename... A>
    void log_limited(kis_log_limiter& limiter, int flags,
            fmt::format_string<censor::detail::adapt_t<A>...> f, const A&... a) {
        if (const auto suppressed = limiter.due())
            kis_log_limited_inject(remote_log_prefix(), censor::format(f, a...), *suppressed, flags);
    }

    virtual void handshake_rb(std::thread t) {
        std::swap(handshake_thread, t);
    }

protected:
    virtual void handle_error(const std::string& error) override;

    // handle_error kills the error timer, which waits for a running callback, so it can't run
    // under ext_mutex: the base check, released before handle_error
    virtual void fail_connection(const std::shared_ptr<kis_external_io>& in_io,
            const std::string& in_reason) override {
        kis_external_interface::fail_connection(in_io, in_reason);
    }

    // kill() closes whatever this still holds, once NEWSOURCE moved the connection on too
    virtual void close_external() override {
        close_external_current();
    }

    // Where the connection came from, for log lines about it
    std::string peer_address() {
        auto io = get_io();
        auto addr = io != nullptr ? io->remote_addresss() : std::string();
        return addr.empty() ? "an unknown peer" : addr;
    }

    // Timeout for killing this connection
    int timerid;

    callback_t cb;

    std::thread handshake_thread;

    // Only the handshake may come before NEWSOURCE; anything else closes the connection
    void refuse_handshake(std::string_view v2_command);
    void refuse_handshake(uint16_t v3_command);

    // A peer asked to close before NEWSOURCE, with its reason if it gave one
    void handle_remote_shutdown(bool in_parsed, const std::optional<std::string>& in_reason);
};


// Remote capture server helper, we need to instantiate this outside of the main dst instance, and we
// may make multiple copies of it for different types of endpoint
class datasource_tracker_remote_server {
public:
    datasource_tracker_remote_server(const tcp::endpoint& endpoint) :
        stopped{false},
        acceptor{Globalreg::globalreg->io, endpoint},
        incoming_socket{Globalreg::globalreg->io} {
        acceptor.set_option(boost::asio::socket_base::reuse_address(true));
        datasourcetracker = Globalreg::fetch_mandatory_global_as<datasource_tracker>();
        start_accept();
    }

    virtual ~datasource_tracker_remote_server();

    void stop();

    void start_accept();
    void handle_accept(const boost::system::error_code& ec, tcp::socket socket);

protected:
    std::atomic<bool> stopped{false};
    tcp::acceptor acceptor;
    tcp::socket incoming_socket;
    std::shared_ptr<datasource_tracker> datasourcetracker;
};

struct pcapng_datasourcetracker_accept_ftor {
    pcapng_datasourcetracker_accept_ftor(uint64_t in_dsnum) :
		dsnum{in_dsnum} {
            auto packetchain = Globalreg::fetch_mandatory_global_as<packet_chain>();
			pack_comp_datasrc = packetchain->register_packet_component("KISDATASRC");
        }

    bool operator()(std::shared_ptr<kis_packet> in_pack) {
		const auto datasrcinfo = in_pack->fetch<packetchain_comp_datasource>(pack_comp_datasrc);

		if (datasrcinfo == nullptr) {
			return false;
		}

		if (datasrcinfo->ref_source->get_source_number() == dsnum) {
			return true;
		}

        return false;
    }

	int pack_comp_datasrc;
	uint64_t dsnum;
};


#endif

