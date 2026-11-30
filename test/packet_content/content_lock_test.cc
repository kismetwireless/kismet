/* Tests for the packet component lock (packet.cc, packet.h): a duplicate's insert also goes
 * into its original under the original's content lock, never the chain mutex, so a
 * duplicate inserting under a device lock doesn't invert the original's chain order (chain
 * mutex, then device lock); concurrent duplicates of one original and a locked reader;
 * the replaced component is released after the lock; bounds.
 *
 *   tools/unit.sh <tree> test/packet_content/content_lock_test.cc packet.cc --flavor tsan
 *   tools/unit.sh <tree> test/packet_content/content_lock_test.cc packet.cc --flavor asan
 *
 * -DCONTENT_LOCK_BASE builds only the lock order case, for a tree without the content lock.
 */

#include <atomic>
#include <cstdio>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "packet.h"

namespace {

int failures = 0;
int checks = 0;
std::string current_case;

#define CHECK(cond) do { \
    checks++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s [%s]\n", __FILE__, __LINE__, #cond, current_case.c_str()); \
        failures++; \
    } \
} while (0)

struct test_component : public packet_component {
    explicit test_component(int v) : value{v} { }
    int value = 0;
};

constexpr unsigned int comp_a = 3;
constexpr unsigned int comp_b = 7;

std::shared_ptr<kis_packet> make_duplicate(const std::shared_ptr<kis_packet>& orig) {
    auto dup = std::make_shared<kis_packet>();
    dup->duplicate = 1;
    dup->original = orig;
    return dup;
}

// The original's chain holds its mutex and takes a device lock; later a duplicate takes the
// same device lock and inserts.  TSan reports an inversion if the insert takes the chain mutex.
void test_lock_order() {
    current_case = "lock order";

    auto orig = std::make_shared<kis_packet>();
    auto dup = make_duplicate(orig);
    std::mutex device_mutex;

    std::thread chain([&]() {
        std::lock_guard<kis_mutex> plk(orig->mutex);
        std::lock_guard<std::mutex> dlk(device_mutex);
        orig->insert(comp_a, std::make_shared<test_component>(1));
    });
    chain.join();

    std::thread dup_chain([&]() {
        std::lock_guard<kis_mutex> plk(dup->mutex);
        std::lock_guard<std::mutex> dlk(device_mutex);
        dup->insert(comp_b, std::make_shared<test_component>(2));
    });
    dup_chain.join();

    auto b = std::static_pointer_cast<test_component>(orig->fetch(comp_b));
    CHECK(b != nullptr && b->value == 2);
    CHECK(dup->fetch(comp_b) == orig->fetch(comp_b));
}

#ifndef CONTENT_LOCK_BASE

void test_insert_targets() {
    current_case = "insert targets";

    auto orig = std::make_shared<kis_packet>();
    auto c1 = std::make_shared<test_component>(1);
    orig->insert(comp_a, c1);
    CHECK(orig->fetch(comp_a) == c1);
    CHECK(orig->fetch_locked(comp_a) == c1);
    CHECK(orig->fetch_locked<test_component>(comp_a)->value == 1);

    auto dup = make_duplicate(orig);
    auto c2 = std::make_shared<test_component>(2);
    dup->insert(comp_a, c2);
    CHECK(dup->fetch(comp_a) == c2);
    CHECK(orig->fetch(comp_a) == c2);
    CHECK(c1.use_count() == 1);

    // The duplicate's own components aren't touched by inserts into the original
    auto c3 = std::make_shared<test_component>(3);
    orig->insert(comp_b, c3);
    CHECK(dup->fetch(comp_b) == nullptr);
}

void test_bounds() {
    current_case = "bounds";

    auto orig = std::make_shared<kis_packet>();
    auto dup = make_duplicate(orig);

    CHECK(orig->fetch_locked(MAX_PACKET_COMPONENTS) == nullptr);
    CHECK(orig->fetch_locked<test_component>(MAX_PACKET_COMPONENTS + 100) == nullptr);

    bool threw = false;
    try {
        dup->insert(MAX_PACKET_COMPONENTS, std::make_shared<test_component>(1));
    } catch (const std::runtime_error&) {
        threw = true;
    }
    CHECK(threw);
    for (unsigned int i = 0; i < MAX_PACKET_COMPONENTS; i++)
        CHECK(orig->fetch(i) == nullptr);
}

// A component the insert replaces is destroyed after the content lock is released, so its
// destructor may take other locks
struct probe_component : public packet_component {
    explicit probe_component(const kis_packet *p, std::atomic<int> *r) : pkt{p}, result{r} { }

    ~probe_component() override {
        if (pkt == nullptr)
            return;

        std::thread t([this]() {
            const bool got = pkt->content_mutex.try_lock();
            if (got)
                pkt->content_mutex.unlock();
            result->store(got ? 1 : 2);
        });
        t.join();
    }

    const kis_packet *pkt = nullptr;
    std::atomic<int> *result = nullptr;
};

void test_release_outside_lock() {
    current_case = "release outside lock";

    std::atomic<int> result{0};
    auto orig = std::make_shared<kis_packet>();
    auto dup = make_duplicate(orig);

    {
        auto old = std::make_shared<probe_component>(orig.get(), &result);
        orig->insert(comp_a, old);
    }

    dup->insert(comp_a, std::make_shared<test_component>(5));
    CHECK(result.load() == 1);
}

// Several duplicates of one original insert into it at once while a reader on another thread
// fetches the original's components, as dedupe and the ethernet classifier do
void test_concurrent_duplicates() {
    current_case = "concurrent duplicates";

    constexpr int n_dups = 4;
    constexpr int rounds = 5000;

    auto orig = std::make_shared<kis_packet>();
    orig->insert(comp_a, std::make_shared<test_component>(-1));

    std::vector<std::shared_ptr<kis_packet>> dups;
    for (int i = 0; i < n_dups; i++)
        dups.push_back(make_duplicate(orig));

    std::atomic<bool> stop{false};
    std::atomic<int> bad_reads{0};

    std::thread reader([&]() {
        while (!stop.load()) {
            auto c = orig->fetch_locked<test_component>(comp_a);
            if (c == nullptr || c->value < -1 || c->value >= n_dups * rounds)
                bad_reads++;
        }
    });

    std::vector<std::thread> writers;
    for (int d = 0; d < n_dups; d++) {
        writers.emplace_back([&, d]() {
            for (int r = 0; r < rounds; r++) {
                dups[d]->insert(comp_a, std::make_shared<test_component>(d * rounds + r));
                dups[d]->insert(comp_b, std::make_shared<test_component>(d * rounds + r));
            }
        });
    }

    for (auto& w : writers)
        w.join();
    stop.store(true);
    reader.join();

    CHECK(bad_reads.load() == 0);

    auto a = orig->fetch<test_component>(comp_a);
    bool from_last = false;
    for (int d = 0; d < n_dups; d++)
        if (a != nullptr && a->value == d * rounds + rounds - 1)
            from_last = true;
    CHECK(from_last);
}

#endif

}

int main() {
    test_lock_order();
#ifndef CONTENT_LOCK_BASE
    test_insert_targets();
    test_bounds();
    test_release_outside_lock();
    test_concurrent_duplicates();
#endif

    fprintf(stderr, "%d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
