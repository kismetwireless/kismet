/* Pooled packet locks under TSan (packet.cc, kis_mutex.h): dedupe holds a later packet's
 * mutex while it locks an earlier one, so each packet's mutex is only taken after the mutexes
 * of packets which arrived after it.  The packet pool reuses objects, and with them the mutex
 * addresses, so the next packets in those objects lock in the opposite address order.  A
 * recycled packet's mutex must be a new lock to TSan or it reports a lock order cycle that
 * no two live packets can form.
 *
 *   tools/unit.sh <tree> test/packet_content/recycle_lock_test.cc packet.cc --flavor tsan
 *
 * -DRECYCLE_CONTROL skips the recycle between the two passes: a real inversion on the same
 * two packets, which TSan must still report.
 */

#include <cstdio>
#include <memory>
#include <mutex>
#include <thread>

#include "objectpool.h"
#include "packet.h"

namespace {

// One dedupe pass: the later packet's chain holds its own mutex and locks the earlier one
void lock_later_then_earlier(kis_packet *later, kis_packet *earlier) {
    std::thread t([later, earlier]() {
        std::lock_guard<kis_mutex> plk(later->mutex);
        std::lock_guard<kis_mutex> clk(earlier->mutex);
    });
    t.join();
}

}

int main() {
    shared_object_pool<kis_packet> pool;
    pool.set_max(16);
    pool.set_reset([](kis_packet *p) { p->reset(); });

    kis_packet *lo = nullptr;
    kis_packet *hi = nullptr;

    {
        auto a = pool.acquire();
        auto b = pool.acquire();
        lo = std::min(a.get(), b.get());
        hi = std::max(a.get(), b.get());

        lock_later_then_earlier(hi, lo);

#ifdef RECYCLE_CONTROL
        lock_later_then_earlier(lo, hi);
        printf("recycle_lock_test: control pass done (TSan must report an inversion)\n");
        return 0;
#endif
    }

    // Both objects are back in the pool; new packets get them and arrive the other way round
    auto c = pool.acquire();
    auto d = pool.acquire();

    if (std::min(c.get(), d.get()) != lo || std::max(c.get(), d.get()) != hi) {
        fprintf(stderr, "FAIL: pool did not reuse both packets\n");
        return 1;
    }

    lock_later_then_earlier(lo, hi);

    printf("recycle_lock_test: 1 check, 0 failures\n");
    return 0;
}
