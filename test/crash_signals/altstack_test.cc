/* Tests that the crash signal handlers keep their alternate signal stack for the life of
 * the process.  The handlers run on it; if it is freed after they are installed, an abort
 * or fault on the main thread (LSan's exit check under ASan, a crash during shutdown) runs
 * on freed or unmapped memory and the process dies with SIGSEGV instead of a stack trace.
 *
 *   make test/crash_signals/altstack_test && test/crash_signals/altstack_test
 */

#include "config.h"

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <vector>

#include <signal.h>
#include <sys/mman.h>
#include <unistd.h>

#include "backward_wrapper.h"

#if defined(__has_feature)
#if __has_feature(address_sanitizer)
#define ALTSTACK_TEST_ASAN 1
#endif
#endif
#if defined(__SANITIZE_ADDRESS__)
#define ALTSTACK_TEST_ASAN 1
#endif

#ifdef ALTSTACK_TEST_ASAN
#include <sanitizer/asan_interface.h>
#endif

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

// Every page of [p, p + len) is mapped
static bool region_mapped(void *p, size_t len) {
    const auto page = static_cast<uintptr_t>(sysconf(_SC_PAGESIZE));
    const auto start = reinterpret_cast<uintptr_t>(p) & ~(page - 1);
    const auto end = reinterpret_cast<uintptr_t>(p) + len;
    // Linux takes unsigned char, macOS and the BSDs char
#ifdef __linux__
    std::vector<unsigned char> vec((end - start + page - 1) / page);
#else
    std::vector<char> vec((end - start + page - 1) / page);
#endif

    return mincore(reinterpret_cast<void *>(start), end - start, vec.data()) == 0;
}

static void *handler_local = nullptr;

// The frame address, not a local's: ASan's use-after-return check moves locals to the heap
static void usr1_handler(int) {
    handler_local = __builtin_frame_address(0);
}

int main() {
#ifdef DISABLE_BACKWARD
    printf("altstack_test: backward disabled in this build, nothing to test\n");
    return 0;
#else
    kis_install_crash_signals();

    // A freed stack shows up as unmapped (glibc returns a block this large to the system
    // at once) or, under ASan, as poisoned
    stack_t ss{};
    CHECK(sigaltstack(nullptr, &ss) == 0);
    CHECK((ss.ss_flags & SS_DISABLE) == 0);
    CHECK(ss.ss_sp != nullptr);
    CHECK(ss.ss_size > 0);

    if (ss.ss_sp != nullptr && ss.ss_size > 0) {
        CHECK(region_mapped(ss.ss_sp, ss.ss_size));
#ifdef ALTSTACK_TEST_ASAN
        CHECK(__asan_region_is_poisoned(ss.ss_sp, ss.ss_size) == nullptr);
#endif

        // A handler that asks for the alternate stack runs inside that region
        struct sigaction sa{};
        sa.sa_handler = usr1_handler;
        sa.sa_flags = SA_ONSTACK;
        sigemptyset(&sa.sa_mask);
        CHECK(sigaction(SIGUSR1, &sa, nullptr) == 0);

        if (region_mapped(ss.ss_sp, ss.ss_size)) {
            raise(SIGUSR1);
            const auto lo = reinterpret_cast<uintptr_t>(ss.ss_sp);
            const auto at = reinterpret_cast<uintptr_t>(handler_local);
            CHECK(at >= lo && at < lo + ss.ss_size);
        }
    }

    // Installing twice keeps the one stack
    kis_install_crash_signals();
    stack_t ss2{};
    CHECK(sigaltstack(nullptr, &ss2) == 0);
    CHECK(ss2.ss_sp == ss.ss_sp);

    if (failures) {
        fprintf(stderr, "altstack_test: %d failure(s)\n", failures);
        return 1;
    }

    printf("altstack_test: all checks passed\n");
    return 0;
#endif
}
