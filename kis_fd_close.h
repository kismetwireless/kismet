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

#ifndef __KIS_FD_CLOSE_H__
#define __KIS_FD_CLOSE_H__

#include "config.h"

#include <cstddef>

// Most descriptors close_fds_except keeps besides stdio
constexpr size_t kis_fd_close_max_keep = 8;

// For a forked child before exec: closes every descriptor above stderr except those in
// keep (any order; duplicates, stdio and negative values are ignored).  Async-signal-safe:
// no allocation and no locks.  Closes nothing and returns false when keep holds more than
// kis_fd_close_max_keep entries, or is null with n_keep > 0.
[[nodiscard]] bool close_fds_except(const int *keep, size_t n_keep);

#endif
