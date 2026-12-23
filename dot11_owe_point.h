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

#ifndef __DOT11_OWE_POINT_H__
#define __DOT11_OWE_POINT_H__

// Whether the x-only public key of an OWE Diffie-Hellman element (RFC 8110 4.4) names a point
// on its curve, for OWEDHBADPOINT: MediaTek's mt_wifi searches for y forever when there is none
// (PiSKuit).  Groups 19, 20 and 21 (P-256, P-384, P-521), all with a = -3.

#include "config.h"

#include <array>
#include <atomic>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace dot11_ids {

enum class owe_point_fault : uint8_t {
    none,
    // x >= p; SEC1 2.3.4 requires x < p
    x_not_field_element,
    // x^3 - 3x + b is a quadratic non-residue mod p, so no point has this x
    not_on_curve,
    // An unknown group, a key of the wrong size or an OpenSSL failure: nothing is known
    check_failed,
};

namespace detail {

// FIPS 186-4 D.1.2.3-5, big endian
inline constexpr std::array<uint8_t, 32> p256_p = {
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
};
inline constexpr std::array<uint8_t, 32> p256_b = {
    0x5a, 0xc6, 0x35, 0xd8, 0xaa, 0x3a, 0x93, 0xe7, 0xb3, 0xeb, 0xbd, 0x55,
    0x76, 0x98, 0x86, 0xbc, 0x65, 0x1d, 0x06, 0xb0, 0xcc, 0x53, 0xb0, 0xf6,
    0x3b, 0xce, 0x3c, 0x3e, 0x27, 0xd2, 0x60, 0x4b,
};
inline constexpr std::array<uint8_t, 48> p384_p = {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xff,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
};
inline constexpr std::array<uint8_t, 48> p384_b = {
    0xb3, 0x31, 0x2f, 0xa7, 0xe2, 0x3e, 0xe7, 0xe4, 0x98, 0x8e, 0x05, 0x6b,
    0xe3, 0xf8, 0x2d, 0x19, 0x18, 0x1d, 0x9c, 0x6e, 0xfe, 0x81, 0x41, 0x12,
    0x03, 0x14, 0x08, 0x8f, 0x50, 0x13, 0x87, 0x5a, 0xc6, 0x56, 0x39, 0x8d,
    0x8a, 0x2e, 0xd1, 0x9d, 0x2a, 0x85, 0xc8, 0xed, 0xd3, 0xec, 0x2a, 0xef,
};
// 2^521 - 1
inline constexpr std::array<uint8_t, 66> p521_p = {
    0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
};
inline constexpr std::array<uint8_t, 66> p521_b = {
    0x00, 0x51, 0x95, 0x3e, 0xb9, 0x61, 0x8e, 0x1c, 0x9a, 0x1f, 0x92, 0x9a,
    0x21, 0xa0, 0xb6, 0x85, 0x40, 0xee, 0xa2, 0xda, 0x72, 0x5b, 0x99, 0xb3,
    0x15, 0xf3, 0xb8, 0xb4, 0x89, 0x91, 0x8e, 0xf1, 0x09, 0xe1, 0x56, 0x19,
    0x39, 0x51, 0xec, 0x7e, 0x93, 0x7b, 0x16, 0x52, 0xc0, 0xbd, 0x3b, 0xb1,
    0xbf, 0x07, 0x35, 0x73, 0xdf, 0x88, 0x3d, 0x2c, 0x34, 0xf1, 0xef, 0x45,
    0x1f, 0xd4, 0x6b, 0x50, 0x3f, 0x00,
};

} // namespace detail

// A curve's prime and b coefficient, big endian, each the size of an x coordinate
struct owe_curve {
    std::span<const uint8_t> p;
    std::span<const uint8_t> b;
};

constexpr std::optional<owe_curve> owe_curve_for(uint16_t group) {
    switch (group) {
        case 19: return owe_curve{detail::p256_p, detail::p256_b};
        case 20: return owe_curve{detail::p384_p, detail::p384_b};
        case 21: return owe_curve{detail::p521_p, detail::p521_b};
        default: return std::nullopt;
    }
}

// x < p, both big endian of the same size
constexpr bool owe_x_is_field_element(std::span<const uint8_t> x, std::span<const uint8_t> p) {
    if (x.size() != p.size())
        return false;

    for (size_t i = 0; i < x.size(); i++) {
        if (x[i] != p[i])
            return x[i] < p[i];
    }

    return false;
}

// x: the big-endian x coordinate, the size of the group's prime.  x >= p is reported before
// any OpenSSL call; otherwise one Jacobi symbol and a few modular multiplies with a BN_CTX of
// its own, so it's safe from any thread and leaves nothing on the OpenSSL error queue
owe_point_fault check_owe_point(uint16_t group, std::span<const uint8_t> x);

// The curve check budget: one word holding a wall second (high 32 bits) and the checks taken
// in it (low 32 bits)
struct owe_point_budget_step {
    uint64_t word = 0;
    bool allowed = false;
};

// A thread that read the clock before another moved the word on to the next second counts
// against the newer second; a second further back than this means the wall clock was set back
inline constexpr uint32_t owe_point_budget_lag_s = 2;

// The word after one more check at now_s, if limit (above 0) allows it
constexpr owe_point_budget_step owe_point_budget_take(uint64_t word, uint32_t now_s, uint32_t limit) {
    const auto second = static_cast<uint32_t>(word >> 32);
    const auto count = static_cast<uint32_t>(word);

    if (limit == 0)
        return {word, false};

    if (now_s > second || second - now_s > owe_point_budget_lag_s)
        return {(static_cast<uint64_t>(now_s) << 32) | 1, true};

    if (count >= limit)
        return {word, false};

    return {word + 1, true};
}

// Takes one check from the budget without a lock; the word orders nothing else, so relaxed
inline bool owe_point_budget_try(std::atomic<uint64_t>& budget, uint32_t now_s, uint32_t limit) {
    auto word = budget.load(std::memory_order_relaxed);

    while (true) {
        const auto step = owe_point_budget_take(word, now_s, limit);

        if (!step.allowed)
            return false;

        if (budget.compare_exchange_weak(word, step.word, std::memory_order_relaxed))
            return true;
    }
}

// The curve check budgets of each capture source, so a flood on one channel can't use up
// another's.  A fixed table: a source claims the first free slot from its key on, without a
// lock, and keeps it; once every slot is claimed, further sources share one overflow slot, so
// sources that come and go can't grow it.  Source keys come from source UUIDs, not from frames.
class owe_point_budgets {
public:
    static constexpr size_t source_slots = 64;
    // The source slots and the shared overflow slot
    static constexpr size_t slot_count = source_slots + 1;
    static constexpr size_t overflow_slot = source_slots;

    struct take_result {
        size_t slot = 0;
        bool allowed = false;
        // This call claimed the slot for the source
        bool claimed = false;
    };

    // One check for source_key at now_s, if its slot's limit allows; a refused check is counted
    // as skipped
    take_result take(uint32_t source_key, uint32_t now_s, uint32_t limit);

    struct skips {
        size_t slot = 0;
        // The source that claimed the slot; none for the overflow slot
        std::optional<uint32_t> source_key;
        uint64_t count = 0;
    };

    // The checks each slot skipped since the last call, slots with none left out; one caller
    // at a time (the timer)
    std::vector<skips> skipped_since_last();

private:
    struct slot {
        // source key + 1, 0 while free
        std::atomic<uint64_t> owner{0};
        // owe_point_budget_take's word
        std::atomic<uint64_t> budget{0};
        std::atomic<uint64_t> skipped{0};
        // skipped as of the last skipped_since_last
        uint64_t logged = 0;
    };

    std::array<slot, slot_count> slots_;

    size_t find_slot(uint32_t source_key, bool& claimed);
};

// The log line for the checks one slot skipped; label: the source's name and UUID, or empty
// when unknown
std::string owe_point_skip_text(const owe_point_budgets::skips& s, std::string_view label, uint32_t limit);

} // namespace dot11_ids

#endif
