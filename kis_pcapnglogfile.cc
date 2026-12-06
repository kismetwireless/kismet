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

#include "configfile.h"
#include "kis_pcapnglogfile.h"
#include "messagebus.h"
#include "timetracker.h"

#include <algorithm>
#include <ctime>
#include <thread>

#include <unistd.h>

namespace {
// Longest logging.pcapng.max_seconds: a year
constexpr long max_log_seconds = 366L * 86400;
}

kis_pcapng_logfile::kis_pcapng_logfile(shared_log_builder in_builder) :
    kis_logfile(in_builder) {
    buffer = new future_chainbuf(4096, 1024);
    pcapng = nullptr;

    log_duplicate_packets =
        Globalreg::globalreg->kismet_config->fetch_opt_bool("logging.pcapng.duplicate_packets", true);
    truncate_duplicate_packets =
        Globalreg::globalreg->kismet_config->fetch_opt_bool("logging.pcapng.truncate_duplicate_packets", false);
    log_data_packets =
        Globalreg::globalreg->kismet_config->fetch_opt_bool("logging.pcapng.data_packets", true);

    // Max size in mb
    max_size =
        Globalreg::globalreg->kismet_config->fetch_opt_ulong("logging.pcapng.max_mb", 0L);
    max_size = max_size * 1024 * 1024;

    // Max time per file in seconds; read as text, since an unsigned read turns -1 into
    // a negative time_t and a file that's always due
    max_duration = std::chrono::seconds(0);
    auto max_seconds = Globalreg::globalreg->kismet_config->fetch_opt("logging.pcapng.max_seconds");
    if (!max_seconds.empty()) {
        if (max_seconds.size() > 8 ||
                max_seconds.find_first_not_of("0123456789") != std::string::npos ||
                std::stol(max_seconds) > max_log_seconds) {
            _MSG_ERROR("Ignoring logging.pcapng.max_seconds={}; expected seconds from 0 (no limit) "
                    "to {}", max_seconds, max_log_seconds);
        } else {
            max_duration = std::chrono::seconds(std::stol(max_seconds));
        }
    }
    file_opened = std::chrono::steady_clock::now();
    duration_timer_id = -1;
    closing = false;
    rotate_requested = false;

    // How far the writer may fall behind before packets are dropped (or wait, when
    // blocking); at least 1MB
    buffer_backlog = configured_buffer_bytes();

    block_on_buffer =
        Globalreg::globalreg->kismet_config->fetch_opt_bool("logging.pcapng.blocking", false);

    auto packetchain = Globalreg::fetch_mandatory_global_as<packet_chain>("PACKETCHAIN");
    pack_comp_l1data = packetchain->register_packet_component("L1RAW");
    pack_comp_linkframe = packetchain->register_packet_component("LINKFRAME");
}

size_t kis_pcapng_logfile::configured_buffer_bytes() {
    // At least 1MB
    auto mb = Globalreg::globalreg->kismet_config->fetch_opt_ulong("logging.pcapng.buffer_mb",
            PCAPNG_LOG_DEFAULT_BUFFER_MB);
    return std::max<size_t>(mb, 1) * 1024 * 1024;
}

kis_pcapng_logfile::~kis_pcapng_logfile() {
    close_log();
    delete buffer;
}

bool kis_pcapng_logfile::open_log(const std::string& in_template, 
        const std::string& in_path) {
    kis_lock_guard<kis_mutex> lk(log_mutex);

    set_int_log_path(in_path);
    set_int_log_template(in_template);

    pcapng_file.reset(fopen(in_path.c_str(), "w"));

    if (pcapng_file == nullptr) {
        _MSG_ERROR("Failed to open pcapng log '{}' - {}",
                in_path, kis_strerror_r(errno));
        return false;
    }

    auto l1data_selector = std::function<std::shared_ptr<kis_datachunk>(std::shared_ptr<kis_packet>)>();

    if (truncate_duplicate_packets) {
        l1data_selector = [this](std::shared_ptr<kis_packet> in_packet) -> std::shared_ptr<kis_datachunk> {
            if (in_packet->duplicate) {
                auto target_datachunk = in_packet->fetch<kis_datachunk>(pack_comp_l1data);
                if (target_datachunk == nullptr) {
                    auto target_datachunk = in_packet->fetch<kis_datachunk>(pack_comp_linkframe);
                }

                return target_datachunk;
            }

            return in_packet->fetch<kis_datachunk>(pack_comp_linkframe);
        };
    } else {
        l1data_selector = nullptr;
    }

    pcapng = new pcapng_stream_packetchain(buffer, 
            pcapng_logfile_accept_ftor(log_duplicate_packets, log_data_packets),
            pcapng_logfile_select_ftor(truncate_duplicate_packets), buffer_backlog,
            block_on_buffer);

    _MSG_INFO("Opened pcapng log file '{}'", in_path);

    closing = false;
    file_opened = std::chrono::steady_clock::now();

    set_int_log_open(true);

    auto thread_p = std::promise<void>();
    auto thread_f = thread_p.get_future();

    stream_t = std::thread([this, thread_p = std::move(thread_p)]() mutable {
            thread_p.set_value();

            while (pcapng_file != nullptr && (buffer->running() || buffer->size() > 0)) {
                buffer->wait();

                char *data;

                auto sz = buffer->get(&data);

                if (sz > 0) {
                    if (fwrite(data, sz, 1, pcapng_file.get()) == 0) {
                        _MSG_ERROR("Error writing to pcapng log '{}' - {}", get_log_path(),
                                kis_strerror_r(errno));
                        writer_failed();
                        return;
                    }
                }

                buffer->consume(sz);

                log_size += sz;

                report_drops(false);

                // Flush the buffer, close the log, and make a new one; rotate_log() checks
                // for close_log() again under buffer_mutex before it swaps.  The timer below,
                // and a rotate request, wake the writer when a file is due, even without packets.
                if (!closing && buffer->running()) {
                    const char *reason = nullptr;

                    if (rotate_requested.exchange(false))
                        reason = "api";
                    else if (log_size >= max_size && max_size != 0)
                        reason = "size";
                    else if (file_due())
                        reason = "duration";

                    if (reason != nullptr) {
                        log_size = 0;
                        rotate_log(reason);
                    }
                }
            }

        });

    thread_f.wait();
    pcapng->start_stream();

    if (max_duration.count() != 0) {
        auto timetracker = Globalreg::fetch_mandatory_global_as<time_tracker>();

        duration_timer_id =
            timetracker->register_timer(std::chrono::seconds(1), 1,
                    [this](int) -> int {
                        if (file_due()) {
                            std::lock_guard<std::mutex> lk(buffer_mutex);
                            buffer->sync();
                        }

                        return 1;
                    });
    }

    return true;
}

void kis_pcapng_logfile::rotate_log(const char *in_reason) {
    // Runs on the writer thread; errors must not call close_log(), which joins this thread

    auto logtracker = 
        Globalreg::fetch_mandatory_global_as<log_tracker>();

    auto logpath =
        logtracker->expand_template(get_log_template(), builder->get_log_class());

    // Open the new file before swapping anything, so a failure leaves the current log
    // running instead of losing packets; rotation is retried after another max_size
    auto new_file = pcapng_unique_file(fopen(logpath.c_str(), "w"));

    if (new_file == nullptr) {
        _MSG_ERROR("Failed to open new pcapng log '{}' - {}; continuing to log to '{}'",
                logpath, kis_strerror_r(errno), get_log_path());
        // Retry after another max_duration too, instead of every second
        file_opened = std::chrono::steady_clock::now();
        return;
    }

    // Move the old buffer and file, replace with new
    auto old_buffer = buffer;
    auto old_path = get_log_path();

    // Reset the buffer and pcap log; this will make a new SHB in the new buffer
    // immediately, and leave the remnants of the old packets in the old buffer
    auto new_buffer = new future_chainbuf(4096, 1024);

    while (true) {
        {
            std::lock_guard<std::mutex> lk(buffer_mutex);

            // close_log() has cancelled the current buffer; a new one would never be
            // cancelled, so drop the empty file this rotation made
            if (closing) {
                delete new_buffer;
                new_file.reset();
                unlink(logpath.c_str());
                return;
            }

            if (pcapng->try_restart_stream(new_buffer)) {
                buffer = new_buffer;
                break;
            }
        }

        // A packet thread blocked on a full buffer (logging.pcapng.blocking) holds the stream
        // until there's room, so keep writing the old file until it lets go
        char *data;
        auto sz = old_buffer->get(&data);

        if (sz == 0) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
            continue;
        }

        if (fwrite(data, sz, 1, pcapng_file.get()) == 0) {
            _MSG_ERROR("Error writing to pcapng log '{}' - {}", old_path, kis_strerror_r(errno));
            delete new_buffer;
            new_file.reset();
            unlink(logpath.c_str());
            writer_failed();
            return;
        }

        old_buffer->consume(sz);
    }

    _MSG_INFO("Rotating to new pcapng log {}", logpath);

    auto old_pcapng_file = std::exchange(pcapng_file, std::move(new_file));
    set_int_log_path(logpath);
    file_opened = std::chrono::steady_clock::now();

    // Flush out the contents of the old buffer direct to the old file; the buffer will
    // empty because the stream has the new buffer assigned already
    while (old_buffer->size() > 0) {
        char *data;

        auto sz = old_buffer->get(&data);

        if (sz > 0) {
            if (fwrite(data, sz, 1, old_pcapng_file.get()) == 0) {
                _MSG_ERROR("Error writing to pcapng log '{}' - {}", old_path,
                        kis_strerror_r(errno));
                old_pcapng_file.reset();
                delete old_buffer;
                writer_failed();
                return;
            }
        }

        old_buffer->consume(sz);
    }

    // Close the old file and remove the old buffer
    if (fclose(old_pcapng_file.release()) != 0)
        _MSG_ERROR("Error closing pcapng log '{}' - {}", old_path, kis_strerror_r(errno));
    else
        publish_log_finished(get_log_uuid(), old_path, in_reason);
    delete old_buffer;

    // Return to the packet handling loop thread and let it start processing packets again
}

void kis_pcapng_logfile::report_drops(bool final) {
    if (pcapng == nullptr)
        return;

    const auto dropped = pcapng->get_dropped_packets();

    if (dropped == reported_drops)
        return;

    const auto now = time(nullptr);

    if (!final && now - last_drop_report < 10)
        return;

    const auto msg = fmt::format("pcapng log '{}' dropped {} packets ({} total) because writing "
            "the log could not keep up; increase logging.pcapng.buffer_mb, or set "
            "logging.pcapng.blocking=true to log every packet", get_log_path(),
            dropped - reported_drops, dropped);

    // Logs are closed after the message bus stops printing during shutdown
    if (Globalreg::globalreg->spindown)
        fmt::print(stderr, "ERROR: {}\n", msg);
    else
        _MSG_ERROR("{}", msg);

    reported_drops = dropped;
    last_drop_report = now;
}

void kis_pcapng_logfile::writer_failed() {
    set_int_log_open(false);

    // Skip the per-packet work until close_log() removes the stream
    if (pcapng != nullptr)
        pcapng->pause_stream();

    buffer->cancel();

    pcapng_file.reset();
}

void kis_pcapng_logfile::close_log() {
    kis_lock_guard<kis_mutex> lk(log_mutex);

    set_int_log_open(false);

    // Waits for a running callback, which only takes buffer_mutex
    if (duration_timer_id >= 0) {
        auto timetracker = Globalreg::fetch_global_as<time_tracker>();
        if (timetracker != nullptr)
            timetracker->remove_timer(duration_timer_id);
        duration_timer_id = -1;
    }

    // Stop the writer first; it uses the stream, so the stream is removed only after.
    // Under buffer_mutex, so a rotation either swaps before this and its new buffer is
    // the one cancelled, or sees closing and doesn't swap.
    {
        std::lock_guard<std::mutex> blk(buffer_mutex);
        closing = true;
        buffer->cancel();
    }

    if (stream_t.joinable())
        stream_t.join();

    report_drops(true);

    // Deleting the stream removes its packet handler, which waits for any packet thread
    // still running it
    if (pcapng != nullptr) {
        delete pcapng;
        pcapng = nullptr;
    }

    // A file the writer gave up on (writer_failed()) is already gone
    if (pcapng_file != nullptr) {
        if (fclose(pcapng_file.release()) != 0)
            _MSG_ERROR("Error closing pcapng log '{}' - {}", get_log_path(),
                    kis_strerror_r(errno));
        else
            publish_log_finished(get_log_uuid(), get_log_path(), "close");
    }
}

bool kis_pcapng_logfile::request_rotate(std::string& err) {
    if (!get_log_open() || closing) {
        err = "the pcapng log is not open";
        return false;
    }

    if (!template_numbers_files(get_log_template())) {
        err = "the logging.template has no %i to number another pcapng file";
        return false;
    }

    rotate_requested = true;

    // Wake the writer, as the duration timer does
    std::lock_guard<std::mutex> lk(buffer_mutex);
    buffer->sync();

    return true;
}

