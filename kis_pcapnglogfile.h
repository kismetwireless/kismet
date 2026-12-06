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

#ifndef __KIS_PCAPNGLOGFILE_H__
#define __KIS_PCAPNGLOGFILE_H__

#include "config.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <memory>
#include <mutex>

#include "globalregistry.h"
#include "logtracker.h"
#include "pcapng_stream_futurebuf.h"

// Closes the file it owns; use fclose(f.release()) where the close result matters
struct pcapng_file_closer {
    void operator()(FILE *f) const noexcept { fclose(f); }
};
using pcapng_unique_file = std::unique_ptr<FILE, pcapng_file_closer>;

struct pcapng_logfile_accept_ftor {
    pcapng_logfile_accept_ftor(bool in_duplicate, bool in_data) :
        log_duplicate_packets{in_duplicate},
        log_data_packets{in_data} {
            auto packetchain = Globalreg::fetch_mandatory_global_as<packet_chain>();
        }

    bool operator()(std::shared_ptr<kis_packet> in_pack) {
        if (in_pack->filtered) {
            return false;
        }

        if (!log_duplicate_packets && in_pack->duplicate) {
            return false;
        }

        if (!log_data_packets) {
            if (in_pack->common_info.common_info_ok) {
                if (in_pack->common_info.type == packet_basic_data) {
                    return false;
                }
            }
        }

        return true;
    }

    bool log_duplicate_packets;
    bool log_data_packets;
};

struct pcapng_logfile_select_ftor {
    pcapng_logfile_select_ftor(bool truncate_duplicate_packets) :
        truncate_duplicate_packets{truncate_duplicate_packets} {
        auto packetchain = Globalreg::fetch_mandatory_global_as<packet_chain>();
        pack_comp_linkframe = packetchain->register_packet_component("LINKFRAME");
        pack_comp_l1data = packetchain->register_packet_component("L1RAW");
    }

    std::shared_ptr<kis_datachunk> operator()(std::shared_ptr<kis_packet> in_packet) {
        if (truncate_duplicate_packets && in_packet->duplicate) {
            auto l1data = in_packet->fetch<kis_datachunk>(pack_comp_l1data);
            if (l1data != nullptr) {
                return l1data;
            }
        }

        return in_packet->fetch<kis_datachunk>(pack_comp_linkframe);
    }

    bool truncate_duplicate_packets;
    int pack_comp_linkframe, pack_comp_l1data;
};


// Default logging.pcapng.buffer_mb
constexpr unsigned long PCAPNG_LOG_DEFAULT_BUFFER_MB = 16;

class kis_pcapng_logfile : public kis_logfile {
public:
    kis_pcapng_logfile(shared_log_builder in_builder);
    virtual ~kis_pcapng_logfile();

    // logging.pcapng.buffer_mb, in bytes: how far the writer may fall behind
    static size_t configured_buffer_bytes();

    virtual bool open_log(const std::string& in_temlate, const std::string& in_path) override;
    virtual void close_log() override;
    virtual bool request_rotate(std::string& err) override;

protected:
    // in_reason is what started the next file, for event_log_finished
    void rotate_log(const char *in_reason);

    // Warn about packets dropped because the writer fell behind; rate limited unless final
    void report_drops(bool final);

    // Stop logging after a write error.  Runs on the writer thread, so it can't call
    // close_log(), which joins that thread; close_log() finishes the teardown later
    void writer_failed();

    pcapng_stream_packetchain<pcapng_logfile_accept_ftor, pcapng_logfile_select_ftor> *pcapng;
    future_chainbuf *buffer;
    pcapng_unique_file pcapng_file;
    std::thread stream_t;

    bool log_duplicate_packets;
    bool truncate_duplicate_packets;
    bool log_data_packets;

    // Bytes the writer may fall behind before packets are dropped, or blocked on when
    // blocking is enabled
    size_t buffer_backlog;
    bool block_on_buffer;

    uint64_t reported_drops = 0;
    time_t last_drop_report = 0;

    // Start a new file after this long (logging.pcapng.max_seconds), 0 for no limit
    std::chrono::seconds max_duration;

    // When the current file was opened; a steady clock, so setting the time doesn't
    // stretch or cut short a file
    std::atomic<std::chrono::steady_clock::time_point> file_opened;

    bool file_due() const {
        return max_duration.count() != 0 &&
            std::chrono::steady_clock::now() - file_opened.load() >= max_duration;
    }

    // A rotate request over the API, taken up by the writer thread
    std::atomic<bool> rotate_requested{false};

    // Set by close_log() under buffer_mutex, so a rotation can't swap in a buffer
    // close_log() never cancels
    std::atomic<bool> closing{false};

    // Wakes the writer when the current file is due, so it rotates without packets
    int duration_timer_id;

    // Keeps the timer from waking a buffer rotate_log() is replacing
    std::mutex buffer_mutex;

    int pack_comp_l1data, pack_comp_linkframe;
};

class pcapng_logfile_builder : public kis_logfile_builder {
public:
    pcapng_logfile_builder() :
        kis_logfile_builder() {
        register_fields();
        reserve_fields(NULL);
        initialize();
    }

    pcapng_logfile_builder(int in_id) :
        kis_logfile_builder(in_id) {
        register_fields();
        reserve_fields(NULL);
        initialize();
    }

    pcapng_logfile_builder(int in_id, std::shared_ptr<tracker_element_map> e) :
        kis_logfile_builder(in_id, e) {
        register_fields();
        reserve_fields(e);
        initialize();
    }

    virtual ~pcapng_logfile_builder() { }

    virtual shared_logfile build_logfile(shared_log_builder builder) {
        return shared_logfile(new kis_pcapng_logfile(builder));
    }

    virtual void initialize() {
        set_log_class("pcapng");
        set_log_name("PcapNG pcap");
        set_stream(true);
        set_singleton(false);
        set_log_description("PcapNG multi-interface capture with full original per-packet "
                "metadata headers");
    }

};

#endif

