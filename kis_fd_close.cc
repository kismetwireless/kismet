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

// First, so the SYS_LINUX guard below sees configure's platform define; without
// it <sys/syscall.h> was never included, SYS_close_range was never defined, and
// every helper launch closed fds one at a time up to RLIMIT_NOFILE
#include "config.h"

#include <array>
#include <climits>
#include <unistd.h>

#ifdef SYS_LINUX
#include <sys/syscall.h>
#endif

#include "kis_fd_close.h"

namespace {
    // Closes [first, last]
    void close_fd_range(int first, int last) {
        if (first > last)
            return;

#if defined(SYS_LINUX) && defined(SYS_close_range)
        if (syscall(SYS_close_range, static_cast<unsigned int>(first), static_cast<unsigned int>(last), 0) == 0)
            return;
#endif

        long maxfd = sysconf(_SC_OPEN_MAX);
        if (maxfd < 0 || maxfd > INT_MAX)
            maxfd = 65536;

        for (int fd = first; fd <= last && fd < maxfd; fd++)
            ::close(fd);
    }
}

bool close_fds_except(const int *keep, size_t n_keep) {
    if (n_keep > kis_fd_close_max_keep || (n_keep > 0 && keep == nullptr))
        return false;

    // Insertion sort into a fixed array: a handful of entries, nothing allocated
    std::array<int, kis_fd_close_max_keep> sorted{};
    size_t n_sorted = 0;

    for (size_t i = 0; i < n_keep; i++) {
        if (keep[i] <= STDERR_FILENO)
            continue;

        size_t pos = n_sorted;
        while (pos > 0 && sorted[pos - 1] > keep[i]) {
            sorted[pos] = sorted[pos - 1];
            pos--;
        }

        sorted[pos] = keep[i];
        n_sorted++;
    }

    // Close the gaps between kept descriptors, then everything past the last; a duplicate
    // makes an empty gap
    int next = STDERR_FILENO + 1;

    for (size_t i = 0; i < n_sorted; i++) {
        close_fd_range(next, sorted[i] - 1);

        // Nothing above INT_MAX to close, and next can't pass it
        if (sorted[i] == INT_MAX)
            return true;

        next = sorted[i] + 1;
    }

    close_fd_range(next, INT_MAX);

    return true;
}
