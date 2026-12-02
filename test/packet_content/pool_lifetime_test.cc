/* Per-type component pools live for the whole process (objectpool.h kis_no_destroy, packetchain.h
 * new_packet_component).  Packet threads and timers can still release components while exit()
 * runs static destructors; a pool destroyed there is recycled into after its stack, mutex and
 * resetter are gone.
 *
 *   tools/unit.sh <tree> test/packet_content/pool_lifetime_test.cc --flavor tsan
 *   tools/unit.sh <tree> test/packet_content/pool_lifetime_test.cc --flavor asan
 *
 * -DPOOL_CONTROL uses the earlier function-local shared_ptr pool, which TSan or ASan must report.
 */

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <thread>
#include <type_traits>
#include <vector>

#include "objectpool.h"

namespace {

struct component {
    unsigned int value = 0;
    void reset() { value = 0; }
};

// A no-destroy holder registers no destructor at exit
static_assert(std::is_trivially_destructible_v<kis_no_destroy<shared_object_pool<component>>>);

constexpr size_t pool_max = 1024;
constexpr unsigned long warm_cycles = 100000;

shared_object_pool<component>& component_pool() {
#ifdef POOL_CONTROL
    static const auto pool = [] {
        auto p = std::make_shared<shared_object_pool<component>>();
        p->set_max(pool_max);
        p->set_reset([](component *c) { c->reset(); });
        return p;
    }();
    return *pool;
#else
    static kis_no_destroy<shared_object_pool<component>> pool{pool_max, [](component *c) { c->reset(); }};
    return pool.get();
#endif
}

std::atomic<unsigned long> cycles{0};

void release_forever() {
    for (;;) {
        auto c = component_pool().acquire();
        c->value++;
        cycles.fetch_add(1, std::memory_order_relaxed);
    }
}

}

int main() {
    int failures = 0;

    // Recycled objects come back reset
    {
        auto c = component_pool().acquire();
        c->value = 7;
    }
    if (component_pool().size() != 1 || component_pool().acquire()->value != 0) {
        fprintf(stderr, "FAIL: object not reset and returned to the pool\n");
        failures++;
    }

    // Fill the pool so its destructor has work while the thread keeps recycling
    {
        std::vector<shared_object_pool<component>::ptr_type> held;
        for (size_t i = 0; i < pool_max; i++)
            held.push_back(component_pool().acquire());
    }
    if (component_pool().size() != pool_max) {
        fprintf(stderr, "FAIL: pool holds %zu, expected %zu\n", component_pool().size(), pool_max);
        failures++;
    }

    std::thread(release_forever).detach();

    while (cycles.load(std::memory_order_relaxed) < warm_cycles)
        std::this_thread::yield();

    printf("pool_lifetime_test: 2 checks, %d failures; exiting with the releasing thread running\n", failures);
    fflush(stdout);

    // Static destructors run here while the thread still recycles into the pool
    exit(failures == 0 ? 0 : 1);
}
