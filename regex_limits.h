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

#ifndef __REGEX_LIMITS_H__
#define __REGEX_LIMITS_H__

// Limits shared by the REST regex filters and the device rules regexes

#include "config.h"

#include <stddef.h>
#include <stdint.h>

#include <chrono>

#ifdef HAVE_LIBPCRE2
#ifndef PCRE2_CODE_UNIT_WIDTH
#define PCRE2_CODE_UNIT_WIDTH 8
#endif
#include <pcre2.h>
#endif

namespace kis_regex {

// Backtracking steps and recursion depth for one match
constexpr uint32_t match_limit = 100000;
constexpr uint32_t depth_limit = 100000;

// Heap one PCRE2 match may use; PCRE2 keeps its backtracking frames on the heap
constexpr uint32_t heap_limit_kib = 16 * 1024;

// PCRE1 recurses on the machine stack for each backtracking frame; its recursion limit is
// sized so the frames fit in this much stack (glibc threads get 8 MiB by default)
constexpr size_t pcre1_stack_budget = 1024 * 1024;

// Compiling nested groups recurses on the machine stack in both libraries; a 4 KB
// pattern can nest deep enough to overflow a small thread stack
constexpr uint32_t max_nesting = 32;

// REST filter request caps
constexpr size_t max_pattern_len = 4096;
constexpr size_t max_filter_pairs = 32;
constexpr size_t max_field_path_len = 1024;
constexpr std::chrono::seconds max_filter_time{10};

// Matching one device runs under its lock, which for phys without device locking is the
// device list lock; 32 pairs just under the match limit took about 200 ms on one name
constexpr std::chrono::milliseconds max_device_match_time{50};

// Devices a filter skips on a limit hit are logged at most this often
constexpr std::chrono::seconds skip_log_interval{60};

#ifdef HAVE_LIBPCRE2
// The interpreter honors all three match limits.  The JIT honors only the match limit; it
// keeps its frames on its own fixed stack, so the depth and heap limits don't apply to it.
// Returns nullptr when out of memory; the caller frees the context.
inline pcre2_match_context *new_match_context() {
    auto mctx = pcre2_match_context_create(nullptr);
    if (mctx == nullptr)
        return nullptr;
    pcre2_set_match_limit(mctx, match_limit);
    pcre2_set_depth_limit(mctx, depth_limit);
    pcre2_set_heap_limit(mctx, heap_limit_kib);
    return mctx;
}

// Returns nullptr when out of memory; the caller frees the context.
inline pcre2_compile_context *new_compile_context() {
    auto cctx = pcre2_compile_context_create(nullptr);
    if (cctx == nullptr)
        return nullptr;
    pcre2_set_parens_nest_limit(cctx, max_nesting);
    return cctx;
}
#endif

}

#endif
