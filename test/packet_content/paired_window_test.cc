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
    std::puts("paired window passed");
}
