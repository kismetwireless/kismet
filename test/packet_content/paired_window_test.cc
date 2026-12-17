/* Already-paired transmissions must still match a third receiver. */

#include "config.h"
#include "packet.h"

#include <cstdio>
#include <memory>
#include <vector>

struct test_chain : packet_chain {
    using packet_chain::dedupe_list_sz;
    using packet_chain::dedupe_window;
};

int main() {
    test_chain::dedupe_window window;
    int a = 1, b = 2, c = 3;
    kis_packet query;
    std::vector<std::shared_ptr<kis_packet>> candidates;
    auto count = [&](const void *source) {
        query.dedupe_source = source;
        candidates.clear();
        window.find_candidates(query, candidates);
        return candidates.size();
    };
    auto insert = [&](const void *source) {
        auto p = std::make_shared<kis_packet>();
        p->dedupe_source = source;
        window.insert(p);
        return p;
    };

    // A later packet can finish matching first. Never skip the gap.
    auto oldest = insert(&a);
    auto newer = insert(&a);
    window.record_pair(*newer, &b);
    if (count(&b) != 2)
        return 1;
    window.record_pair(*oldest, &b);
    if (count(&b) != 1 || candidates.front() != newer || count(&c) != 2)
        return 1;

    // Expire both, then finish a comparison against the evicted original.
    window.remove_slot(0);
    window.remove_slot(1);
    auto third = insert(&c);
    window.record_pair(*oldest, &b);
    window.record_pair(*third, nullptr);
    if (count(&b) != 1 || count(&a) != 1)
        return 1;
    window.remove_slot(2);

    // Alternate which receiver heard the transmission first, past two ring wraps.
    constexpr auto capacity = test_chain::dedupe_list_sz;
    for (size_t i = 0; i < 2 * capacity; ++i) {
        auto first = i % 2 ? &a : &b;
        auto second = i % 2 ? &b : &a;
        auto p = insert(first);
        if (count(first) != 0 || count(second) != 1 || candidates.front() != p)
            return 1;
        window.record_pair(*p, second);
        if (count(second) != 0)
            return 1;
    }
    if (count(&c) != capacity || count(nullptr) != capacity)
        return 1;

    // Remove the newest, an interior slot and the oldest, then change receivers.
    window.remove_slot(2);
    window.remove_slot(100);
    window.remove_slot(3);
    auto other = insert(&c);
    window.record_pair(*other, &a);
    if (count(&b) != 1 || candidates.front() != other || count(&c) != capacity - 3)
        return 1;
    // A third and fourth receiver advance independently, including when the
    // original rotates. A fifth still sees every possible match.
    test_chain::dedupe_window many;
    int receivers[5]{};
    auto matches = [&](size_t i) {
        query.dedupe_source = &receivers[i];
        candidates.clear();
        many.find_candidates(query, candidates);
        return candidates.size();
    };
    for (size_t n = 0; n < 2 * capacity; ++n) {
        auto p = std::make_shared<kis_packet>();
        const size_t first = n % 4;
        p->dedupe_source = &receivers[first];
        many.insert(p);
        for (size_t i = 0; i < 4; ++i) {
            if (i == first)
                continue;
            if (matches(i) != 1 || candidates.front() != p)
                return 1;
            many.record_pair(*p, &receivers[i]);
            if (matches(i) != 0)
                return 1;
        }
        many.record_pair(*p, &receivers[4]);
    }
    if (matches(4) != capacity)
        return 1;

    // One receiver misses a transmission. Only the others can skip it.
    auto missed = std::make_shared<kis_packet>();
    missed->dedupe_source = &receivers[0];
    many.insert(missed);
    many.record_pair(*missed, &receivers[1]);
    auto later = std::make_shared<kis_packet>();
    later->dedupe_source = &receivers[0];
    many.insert(later);
    many.record_pair(*later, &receivers[1]);
    many.record_pair(*later, &receivers[2]);
    if (matches(1) != 0 || matches(2) != 2 || candidates.back() != missed)
        return 1;
    many.remove_slot(1);
    if (matches(1) != 0 || matches(2) != 1 || candidates.front() != missed)
        return 1;

    std::puts("paired window passed");
}
