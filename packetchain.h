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

#ifndef __PACKETCHAIN_H__
#define __PACKETCHAIN_H__

#include "config.h"
#include <mutex>

#ifdef HAVE_STDINT_H
#include <stdint.h>
#endif
#ifdef HAVE_INTTYPES_H
#include <inttypes.h>
#endif

#include <algorithm>
#include <string>
#include <string_view>
#include <vector>
#include <unordered_map>
#include <map>
#include <functional>
#include <queue>
#include <atomic>
#include <chrono>
#include <limits>
#include <thread>
#include <type_traits>
#include <unordered_set>

#include "eventbus.h"
#include "globalregistry.h"
#include "kis_mutex.h"
#include "kis_net_beast_httpd.h"
#include "objectpool.h"
#include "unordered_dense.h"
#include "timetracker.h"
#include "trackedelement.h"
#include "trackedrrd.h"

#include <condition_variable>
#include <deque>

/*
 * Packets are captured (typically from an IO thread, either for ASIO IPC and TCP or
 * boost-beast websocket io).
 *
 * Within the capturing thread, the POSTCAP chain is executed; this is responsible
 * for doing the initial decapsulation of the packet and creation of an assignment
 * hash which is used to assign the packet to a demod thread.
 *
 * Assignment hashes should attempt to be consistent for the devices contained in
 * the packet.  This necessitates dissecting the basic mac-layer information from
 * the packet, but allows kismet to assign packets modifying the same devices to
 * the same threads, minimizing device locking requirements when updating the device
 * content.
 *
 * Packet chain progression
 * GENESIS
 *
 * (arbitrary fill-in by whomever generated the packet before injection)
 *
 * POST-CAPTURE (executed in capture io thread)
 *
 * (assignment to mapped packet chain based on post-capture packet identifier
 * hash mapped to number of packet processing chains we have)
 *
 * DISSECT
 *
 * DECRYPT
 *
 * DATA-DISSECT
 *
 * CLASSIFIER
 *
 * TRACKER
 *
 * LOGGING
 *
 * DESTROY
 */

#define CHAINPOS_POSTCAP        2
#define CHAINPOS_LLCDISSECT     3
#define CHAINPOS_DECRYPT        4
#define CHAINPOS_DATADISSECT    5
#define CHAINPOS_CLASSIFIER     6
#define CHAINPOS_TRACKER		7
#define CHAINPOS_LOGGING        8

#define CHAINCALL_PARMS \
    void *auxdata __attribute__ ((unused)), \
    const std::shared_ptr<kis_packet>& in_pack

class kis_packet;
class kis_datachunk;
class packetchain_comp_datasource;

// Handoff queue to one packet thread.  Packets come out in the order they were queued,
// whichever threads queued them, so a source's packets are processed in capture order.
class packet_fifo {
public:
    // With an arrival counter, the packet is numbered and timed as it's queued, under the
    // queue lock, so each queue is in arrival order and a numbered packet is always either
    // queued or held by the consumer
    void enqueue(std::shared_ptr<kis_packet> in_pack, std::atomic<uint64_t> *arrival_counter = nullptr);

    // Move everything queued into an empty out, in order; false if nothing was queued
    bool try_dequeue_all(std::deque<std::shared_ptr<kis_packet>>& out) {
        std::lock_guard<std::mutex> lk(mutex);

        if (queue.empty())
            return false;

        std::swap(out, queue);
        hold_front(out);
        return true;
    }

    void wait_dequeue_all(std::deque<std::shared_ptr<kis_packet>>& out) {
        std::unique_lock<std::mutex> lk(mutex);

        waiting = true;
        cv.wait(lk, [this]() { return !queue.empty(); });
        waiting = false;

        std::swap(out, queue);
        hold_front(out);
    }

    // The consumer is processing this packet; it and the rest of its batch are outstanding
    void hold(const kis_packet& p);

    // The consumer finished its batch
    void release_held() {
        held_no.store(no_arrival_no, std::memory_order_release);
        held_us.store(no_arrival_us, std::memory_order_release);
    }

    // The oldest arrival queued here or held by the consumer; false if none
    bool oldest_outstanding(uint64_t& out_no, int64_t& out_us);

    // The consumer finished a dequeued packet
    void packet_done() {
        pending.fetch_sub(1, std::memory_order_relaxed);
    }

    // Packets queued or dequeued and not yet finished
    size_t size_approx() const {
        return pending.load(std::memory_order_relaxed);
    }

protected:
    static constexpr uint64_t no_arrival_no = std::numeric_limits<uint64_t>::max();
    static constexpr int64_t no_arrival_us = std::numeric_limits<int64_t>::max();

    // Under the lock, so packets are never between the queue and the consumer's hold
    void hold_front(const std::deque<std::shared_ptr<kis_packet>>& batch);

    std::mutex mutex;
    std::condition_variable cv;
    std::deque<std::shared_ptr<kis_packet>> queue;
    bool waiting = false;
    std::atomic<size_t> pending{0};
    std::atomic<uint64_t> held_no{no_arrival_no};
    std::atomic<int64_t> held_us{no_arrival_us};
};

class packet_chain : public lifetime_global {
public:
    static std::string global_name() { return "PACKETCHAIN"; }

    static std::shared_ptr<packet_chain> create_packetchain() {
        std::shared_ptr<packet_chain> mon(new packet_chain());
        Globalreg::globalreg->packetchain = mon.get();
        Globalreg::globalreg->register_lifetime_global(mon);
        Globalreg::globalreg->insert_global(global_name(), mon);
        return mon;
    }

private:
    packet_chain();

public:
    virtual ~packet_chain();

    unsigned int get_backlog_warning() const { return packet_queue_warning; }
    unsigned int get_backlog_limit() const { return packet_queue_drop; }

    // Freed packets kept for reuse; they fill to the most packets in flight at once, up to 1024
    size_t get_packet_pool_size() { return packet_pool.size(); }

    // Packets held in the duplicate windows, up to dedupe_list_sz per packet thread
    size_t get_dedupe_packets();

    size_t get_packet_threads() const { return dedupe_window_count.load(std::memory_order_acquire); }

    void start_processing();

    // When set_drain_at_shutdown() was called, finish every packet already queued,
    // then stop the packet threads.  Called at shutdown before the logs close.
    // Bounded: past `budget` the threads stop after the packet in hand and what is
    // left is reported.  Idempotent; returns how many packets were abandoned.
    size_t drain_and_stop(std::chrono::milliseconds budget);

    // The same, with the budget from `kismet.packets.drain_ms` (default 2000)
    size_t drain_and_stop();

    // A source with a graceful close is open: keep processing past spindown and
    // drain at shutdown.  Otherwise the threads stop at spindown and draining does nothing.
    void set_drain_at_shutdown() { drain_at_shutdown = true; }

    int register_packet_component(std::string in_component);
    std::string fetch_packet_component_name(int in_id);

    // Generate a packet and hand it back
    std::shared_ptr<kis_packet> generate_packet();

    // Inject a packet into the chain
    int process_packet(std::shared_ptr<kis_packet> in_pack);

    static void record_radiotap_crc(const kis_packet& packet, std::string_view frame, uint32_t crc);

    // Callback and information
    typedef int (*pc_callback)(CHAINCALL_PARMS);
    // Opt in only if the callback leaves radiotap frame bytes unchanged.
    enum class postcap_bytes : uint8_t { may_change, preserves_radiotap };
    struct pc_link {
        int priority;

		packet_chain::pc_callback callback;

        void *auxdata;
		int id;
        postcap_bytes frame_access = postcap_bytes::may_change;
    };

    // Register a callback, aux data, a chain to put it in, and the priority
    int register_handler(pc_callback in_cb, void *in_aux, int in_chain, int in_prio);
    int register_handler(pc_callback in_cb, void *in_aux, int in_chain, int in_prio,
            postcap_bytes frame_access);
    int remove_handler(pc_callback in_cb, int in_chain);
	int remove_handler(int in_id, int in_chain);

    static std::string event_packetstats() { return "PACKETCHAIN_STATS"; }

    template<typename T>
    std::shared_ptr<T> new_packet_component() {
        // These small records fit alongside the shared_ptr control block we already
        // allocate. Avoid handing them back across threads through a shared free list.
        if constexpr (std::is_same_v<T, kis_datachunk> || std::is_same_v<T, packetchain_comp_datasource>) {
            return std::make_shared<T>();
        } else {
            // Packet threads and timers can release components during static destruction.
            constexpr size_t pool_max = 1024;
            static kis_no_destroy<shared_object_pool<T>> pool{pool_max, [](T *c) { c->reset(); }};
            return pool->acquire();
        }
    }

protected:
    void packet_queue_processor(packet_fifo *packet_queue);
    static void set_frame_hash(kis_packet& packet, std::string_view frame);

    int register_int_handler(pc_callback in_cb, void *in_aux, int in_chain, int in_prio);

    int next_componentid, next_handlerid;

    std::unordered_map<std::string, int> component_str_map;
    std::map<int, std::string> component_id_map;

    // All handler chains.  A snapshot is never modified once it is published; registering or
    // removing a handler publishes a new one.  Threads running packets keep a reference to the
    // snapshot they are using, so a removed link stays valid until they are done with it.
    struct pc_chains {
        uint64_t generation = 0;
        bool preserves_radiotap = true;

        std::vector<pc_link> postcap;
        std::vector<pc_link> llcdissect;
        std::vector<pc_link> decrypt;
        std::vector<pc_link> datadissect;
        std::vector<pc_link> classifier;
        std::vector<pc_link> tracker;
        std::vector<pc_link> logging;

        void update_postcap_access();
        void run_postcap(const std::shared_ptr<kis_packet>& packet) const;
    };

    using pc_chains_ptr = std::shared_ptr<const pc_chains>;

    // Reference to a chain snapshot held by the current thread; remove_handler() does not
    // wait for snapshots held by the calling thread itself
    class pc_chains_ref {
    public:
        pc_chains_ref() = default;
        pc_chains_ref(const pc_chains_ref&) = delete;
        pc_chains_ref& operator=(const pc_chains_ref&) = delete;
        ~pc_chains_ref() { reset(); }

        void set(pc_chains_ptr in_chains);
        void reset();

        const pc_chains *get() const { return chains.get(); }
        const pc_chains *operator->() const { return chains.get(); }

    private:
        pc_chains_ptr chains;
    };

    // Current snapshot, protected by packetchain_mutex
    pc_chains_ptr chains;
    // Generation of the current snapshot, so packet threads can check it without locking
    std::atomic<uint64_t> chains_generation{0};

    pc_chains_ptr fetch_chains();
    static std::vector<pc_link> *select_chain(pc_chains *in_chains, int in_chain);

    // Publish a new snapshot; must hold packetchain_mutex
    void publish_chains(std::shared_ptr<pc_chains> in_chains);

    int remove_int_handler(const std::function<bool (const pc_link&)>& in_match, int in_chain);

    // Wait until no other thread is still running a replaced snapshot
    void wait_for_retired_chains();

    std::mutex retired_mutex;
    // Replaced snapshots which may still be in use
    std::vector<std::weak_ptr<const pc_chains>> retired_chains;
    // Snapshots held by threads currently waiting in remove_handler()
    std::unordered_multiset<const void *> waiting_chains;

    // Packet component mutex
    mutable kis_shared_mutex packetcomp_mutex;

    // Packet chain mutex
    mutable kis_shared_mutex packetchain_mutex;

    struct packet_thread {
        std::thread packet_thread;
        packet_fifo packet_queue;
        std::atomic<bool> exited{false};
    };

    std::unique_ptr<std::unique_ptr<packet_thread>[]> packet_threads;
    size_t n_packet_threads{0};

    std::atomic<bool> packetchain_shutdown{false};
    std::atomic<bool> drain_started{false};
    std::atomic<bool> drain_at_shutdown{false};

    // Warning and discard levels for packet queue being full
    unsigned int packet_queue_warning, packet_queue_drop;
    time_t last_packet_queue_user_warning, last_packet_drop_user_warning;

    std::shared_ptr<kis_tracked_rrd<kis_tracked_rrd_default_aggregator,
        kis_tracked_rrd_prev_pos_extreme_aggregator,
        kis_tracked_rrd_prev_pos_extreme_aggregator>> packet_peak_rrd;
    int packet_peak_rrd_id;

    std::shared_ptr<kis_tracked_rrd<>> packet_rate_rrd;
    int packet_rate_rrd_id;

    std::shared_ptr<kis_tracked_rrd<>> packet_error_rrd;
    int packet_error_rrd_id;

    std::shared_ptr<kis_tracked_rrd<>> packet_dupe_rrd;
    int packet_dupe_rrd_id;

    std::shared_ptr<kis_tracked_rrd<kis_tracked_rrd_extreme_aggregator>> packet_queue_rrd;
    int packet_queue_rrd_id;

    std::shared_ptr<kis_tracked_rrd<>> packet_drop_rrd;
    int packet_drop_rrd_id;

    std::shared_ptr<kis_tracked_rrd<>> packet_processed_rrd;
    int packet_processed_rrd_id;

    std::shared_ptr<tracker_element_map> packet_stats_map;

    std::shared_ptr<time_tracker> timetracker;
    int event_timer_id;
    std::shared_ptr<event_bus> eventbus;

    // Packet & data component pools
    shared_object_pool<kis_packet> packet_pool;

    // Next unique packet number
    std::atomic<uint64_t> unique_packet_no{1};

    // Next arrival number
    std::atomic<uint64_t> arrival_packet_no{1};

    // Recent unique packets per window for duplicate detection; matches are limited to
    // packets which arrived within this many packets of each other.  A packet leaves the
    // window once nothing still to be processed can match it.
    static constexpr size_t dedupe_list_sz = 1024;

    // and which reached the server within this many microseconds of each other; a frame
    // repeated later, such as an unchanging BTLE advertisement, is a new packet
    static constexpr int64_t dedupe_max_age_us = 1000000;

    // A packet goes to its assigned thread unless that thread is this far behind, then to
    // its key's alternate thread if that one is less busy
    static constexpr size_t assignment_spill_backlog = 1024;

public:
    // A packet thread is far enough behind that capture readers should pause, so a source
    // faster than processing (such as a pcap replay) is slowed down instead of dropped
    bool backlog_high() const;

    // Readers pause above this backlog per thread, or half the drop limit if lower
    static constexpr size_t reader_pause_backlog = 4096;

protected:
    // Identical frames get the same assignment id, so each assignment slot keeps its own
    // duplicate window and lock; a packet spilled to another thread still checks its slot's
    // window. A null packet marks an empty ring slot.
    struct dedupe_window {
        std::mutex mutex;

        static constexpr uint16_t no_slot = std::numeric_limits<uint16_t>::max();
        static_assert(dedupe_list_sz <= no_slot);

        struct bucket {
            uint16_t head = no_slot;
            uint16_t tail = no_slot;
            // True only when all entries have the head packet's source.
            bool one_source = true;

            // Each receiver has reported every original from its slot through tail.
            // Bound the space per bucket. Other receivers use the full scan.
            std::array<uint16_t, 4> paired{no_slot, no_slot, no_slot, no_slot};
            std::array<const void *, 4> receivers{};

            uint16_t paired_through(const void *source) const {
                for (size_t i = 0; i < receivers.size(); ++i)
                    if (receivers[i] == source)
                        return paired[i];
                return no_slot;
            }
        };

        // Each occupied ring slot occurs once in the bucket for its hash. Links in both
        // directions let expiry and ring replacement remove any slot in constant time.
        std::array<bucket, dedupe_list_sz> buckets{};
        std::array<uint16_t, dedupe_list_sz> next{}, prev{};
        uint64_t bucket_seed = 0;

        size_t bucket_for(uint32_t frame_hash) const {
            return ankerl::unordered_dense::hash<uint64_t>{}(bucket_seed ^ frame_hash) % buckets.size();
        }

        // Caller holds the window mutex. Release removed packets after dropping it.
        std::shared_ptr<kis_packet> remove_slot(size_t slot);
        std::shared_ptr<kis_packet> insert(const std::shared_ptr<kis_packet>& packet);
        void record_pair(const kis_packet& original, const void *source);
        void find_candidates(const kis_packet& packet,
                std::vector<std::shared_ptr<kis_packet>>& candidates) const;

        // Window load follows the assignment keys, so a busy window covers less time than
        // a quiet one; the arrival bound keeps the lookback the same for every window
        std::array<uint32_t, dedupe_list_sz> hash{};
        std::array<uint64_t, dedupe_list_sz> arrival_no{};
        std::array<std::shared_ptr<kis_packet>, dedupe_list_sz> pkt;

        // Next slot to fill
        uint16_t pos = 0;

        // Packets which matched a hash and are still being compared; they're visible to the
        // dedupe scan but don't occupy the window until confirmed as originals
        std::vector<std::shared_ptr<kis_packet>> pending;
    };

    std::unique_ptr<dedupe_window[]> dedupe_windows;
    // Published once the windows exist; the web server starts before packet processing
    std::atomic<size_t> dedupe_window_count{0};

    // Number the packet or alias it to an identical earlier packet
    void dedupe_packet(const std::shared_ptr<kis_packet>& packet);

    // Drop the packets no queued or later packet can match: those more than dedupe_list_sz
    // arrivals or dedupe_max_age_us older than the oldest packet not yet processed
    void dedupe_sweep();
    static constexpr time_tracker::slice dedupe_sweep_interval{3};
    int dedupe_sweep_timer_id = -1;

	int pack_comp_linkframe, pack_comp_decap, pack_comp_l1_agg, pack_comp_datasource;

};

#endif

