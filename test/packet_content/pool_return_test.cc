/* Return pooled packet components concurrently, including while the owner goes away. */

#include "config.h"
#include "objectpool.h"

#include <atomic>
#include <cstdio>
#include <memory>
#include <thread>
#include <vector>

namespace {

struct component {
    static inline std::atomic<int> live{0};
    component() { ++live; }
    ~component() { --live; }
    int value = 0;
};

using pool = shared_object_pool<component>;

bool concurrent_returns() {
    constexpr size_t limit = 16;
    pool p(limit, [](component *c) { c->value = 0; });
    std::atomic<bool> clean{true};
    std::vector<std::thread> workers;
    for (int i = 0; i < 4; ++i) {
        workers.emplace_back([&]() {
            std::vector<std::shared_ptr<component>> batch;
            for (int j = 0; j < 500; ++j) {
                for (size_t k = 0; k <= limit; ++k) {
                    std::shared_ptr<component> c = p.acquire();
                    if (c->value != 0)
                        clean = false;
                    c->value = 1;
                    batch.push_back(std::move(c));
                }
                batch.clear();
            }
        });
    }
    for (auto& worker : workers)
        worker.join();
    if (!clean || p.size() != limit || component::live != static_cast<int>(limit))
        return false;
    p.reduce(1);
    p.set_reset([](component *) { throw 1; });
    p.acquire().reset();
    return p.empty() && component::live == 0;
}

bool owner_exit() {
    std::atomic<bool> resetting{false}, finish{false};
    auto owner = std::make_unique<pool>(1, [&](component *) {
        resetting.store(true, std::memory_order_release);
        while (!finish.load(std::memory_order_acquire))
            std::this_thread::yield();
    });
    auto late = owner->acquire();
    std::thread worker([c = owner->acquire()]() mutable { c.reset(); });
    while (!resetting.load(std::memory_order_acquire))
        std::this_thread::yield();
    owner.reset();
    finish.store(true, std::memory_order_release);
    worker.join();
    late.reset();
    return component::live == 0;
}

}

int main() {
    if (!concurrent_returns() || !owner_exit())
        return 1;
    std::puts("pool returns passed");
}
