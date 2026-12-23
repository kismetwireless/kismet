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

#include "dot11_owe_point.h"

#include <memory>

#include <openssl/bn.h>
#include <openssl/err.h>

namespace dot11_ids {

namespace {

struct bn_ctx_free {
    void operator()(BN_CTX *ctx) const { BN_CTX_free(ctx); }
};

// BN_CTX_start to BN_CTX_end
class bn_ctx_frame {
public:
    explicit bn_ctx_frame(BN_CTX *ctx) : ctx_{ctx} { BN_CTX_start(ctx_); }
    ~bn_ctx_frame() { BN_CTX_end(ctx_); }
    bn_ctx_frame(const bn_ctx_frame&) = delete;
    bn_ctx_frame& operator=(const bn_ctx_frame&) = delete;

private:
    BN_CTX *ctx_;
};

// Errors queued from here on are dropped when it goes, so none stay on the thread's queue
class err_mark {
public:
    err_mark() { ERR_set_mark(); }
    ~err_mark() { ERR_pop_to_mark(); }
    err_mark(const err_mark&) = delete;
    err_mark& operator=(const err_mark&) = delete;
};

}

owe_point_fault check_owe_point(uint16_t group, std::span<const uint8_t> x) {
    const auto curve = owe_curve_for(group);

    if (!curve.has_value() || x.size() != curve->p.size())
        return owe_point_fault::check_failed;

    if (!owe_x_is_field_element(x, curve->p))
        return owe_point_fault::x_not_field_element;

    // Destroyed in reverse: the frame ends before the context is freed, then the mark pops
    const err_mark mark;
    const std::unique_ptr<BN_CTX, bn_ctx_free> ctx(BN_CTX_new());

    if (ctx == nullptr)
        return owe_point_fault::check_failed;

    const bn_ctx_frame frame(ctx.get());

    BIGNUM *bx = BN_CTX_get(ctx.get());
    BIGNUM *bp = BN_CTX_get(ctx.get());
    BIGNUM *bb = BN_CTX_get(ctx.get());
    BIGNUM *rhs = BN_CTX_get(ctx.get());
    // Once one BN_CTX_get fails, every later one does
    BIGNUM *t = BN_CTX_get(ctx.get());

    if (t == nullptr)
        return owe_point_fault::check_failed;

    // Sizes are at most 66 bytes, the size of the curve's prime
    const auto len = static_cast<int>(curve->p.size());

    if (BN_bin2bn(x.data(), len, bx) == nullptr ||
            BN_bin2bn(curve->p.data(), len, bp) == nullptr ||
            BN_bin2bn(curve->b.data(), len, bb) == nullptr)
        return owe_point_fault::check_failed;

    // rhs = x^3 - 3x + b mod p; x < p, so every operand is reduced
    if (BN_mod_sqr(t, bx, bp, ctx.get()) != 1 ||
            BN_mod_mul(rhs, t, bx, bp, ctx.get()) != 1 ||
            BN_mod_lshift1(t, bx, bp, ctx.get()) != 1 ||
            BN_mod_add(t, t, bx, bp, ctx.get()) != 1 ||
            BN_mod_sub(rhs, rhs, t, bp, ctx.get()) != 1 ||
            BN_mod_add(rhs, rhs, bb, bp, ctx.get()) != 1)
        return owe_point_fault::check_failed;

    // p is an odd prime, so this is the Legendre symbol: -1 for a non-residue, 0 for y = 0
    switch (BN_kronecker(rhs, bp, ctx.get())) {
        case -1:
            return owe_point_fault::not_on_curve;
        case 0:
        case 1:
            return owe_point_fault::none;
        default:
            return owe_point_fault::check_failed;
    }
}

size_t owe_point_budgets::find_slot(uint32_t source_key, bool& claimed) {
    const uint64_t want = static_cast<uint64_t>(source_key) + 1;
    const size_t start = source_key % source_slots;

    claimed = false;

    for (size_t i = 0; i < source_slots; i++) {
        const size_t n = (start + i) % source_slots;
        auto owner = slots_[n].owner.load(std::memory_order_relaxed);

        if (owner == 0 && slots_[n].owner.compare_exchange_strong(owner, want, std::memory_order_relaxed)) {
            claimed = true;
            return n;
        }

        // A failed claim leaves the slot's owner in owner
        if (owner == want)
            return n;
    }

    return overflow_slot;
}

owe_point_budgets::take_result owe_point_budgets::take(uint32_t source_key, uint32_t now_s, uint32_t limit) {
    take_result r;

    r.slot = find_slot(source_key, r.claimed);
    r.allowed = owe_point_budget_try(slots_[r.slot].budget, now_s, limit);

    if (!r.allowed)
        slots_[r.slot].skipped.fetch_add(1, std::memory_order_relaxed);

    return r;
}

std::vector<owe_point_budgets::skips> owe_point_budgets::skipped_since_last() {
    std::vector<skips> r;

    for (size_t n = 0; n < slot_count; n++) {
        auto& s = slots_[n];
        const auto count = s.skipped.load(std::memory_order_relaxed);

        if (count == s.logged)
            continue;

        skips k;
        k.slot = n;
        k.count = count - s.logged;

        const auto owner = s.owner.load(std::memory_order_relaxed);
        if (n != overflow_slot && owner != 0)
            k.source_key = static_cast<uint32_t>(owner - 1);

        r.push_back(k);
        s.logged = count;
    }

    return r;
}

std::string owe_point_skip_text(const owe_point_budgets::skips& s, std::string_view label, uint32_t limit) {
    std::string source;

    if (s.slot == owe_point_budgets::overflow_slot) {
        source = "capture sources past the first " + std::to_string(owe_point_budgets::source_slots);
    } else if (!label.empty()) {
        source = "capture source ";
        source += label;
    } else {
        source = "capture source with key " + std::to_string(s.source_key.value_or(0));
    }

    return "Wi-Fi skipped the OWE public key curve check of " + std::to_string(s.count) + " requests from " +
        source + ", over its limit of " + std::to_string(limit) + " a second "
        "(dot11.ids.owe_point_checks); OWEDHBADPOINT can't report those.";
}

} // namespace dot11_ids
