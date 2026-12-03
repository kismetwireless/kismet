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

// Minimal wrapper around libbackward from
// https://github.com/bombela/backward-cpp

#ifndef __BACKWARD_WRAPPER_H__
#define __BACKWARD_WRAPPER_H__

#include "config.h"

#ifndef DISABLE_BACKWARD
#include "backward.h"

// Install the crash signal handlers once, for the life of the process.  They run on the
// handler object's alternate signal stack, so the object is never destroyed: freeing it
// would leave aborts and faults on the main thread (LSan's exit check, a crash in static
// destruction) running on freed memory.
inline void kis_install_crash_signals() {
    static const auto *handler = new backward::SignalHandling;
    (void) handler;
}
#endif

#endif
