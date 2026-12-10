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

#ifndef __PACKETCHAIN_THREADS_H__
#define __PACKETCHAIN_THREADS_H__

#include <stdint.h>

#include <algorithm>

// The number of packet threads, from kismet.packets.threads and the core count
namespace packet_thread_config {

// 0 picks a quarter of the cores, but at least this many
inline constexpr unsigned int min_auto_threads = 4;

// Each thread queues up to kismet.packets.backlog_limit packets (8192 by default) before
// dropping, and every thread contends for the same device locks; past this, more threads
// add queued memory and lock traffic, not throughput.  The dedupe sweep and the readers'
// backlog check also walk every thread.
inline constexpr unsigned int max_threads = 64;

enum class choice : uint8_t {
    // 0: from the core count
    automatic,
    configured,
    // Above max_threads; reduced to it
    clamped,
    // Below 0; treated as 0
    negative,
};

struct thread_count {
    unsigned int threads;
    choice how;
};

constexpr unsigned int auto_threads(unsigned int cores) {
    return std::clamp(cores / 4, min_auto_threads, max_threads);
}

constexpr thread_count choose_threads(int64_t configured, unsigned int cores) {
    if (configured < 0)
        return {auto_threads(cores), choice::negative};

    if (configured == 0)
        return {auto_threads(cores), choice::automatic};

    if (configured > static_cast<int64_t>(max_threads))
        return {max_threads, choice::clamped};

    return {static_cast<unsigned int>(configured), choice::configured};
}

}

#endif
