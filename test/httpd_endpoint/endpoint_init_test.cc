/* Tests that every http endpoint constructor sets whether the endpoint takes its mutex,
 * instead of leaving it to whatever was in memory: each endpoint is built over storage
 * filled with a non-zero pattern and its flag is read back.
 *
 *   make test/httpd_endpoint/endpoint_init_test && test/httpd_endpoint/endpoint_init_test
 */

#include "config.h"

#include <cstdio>
#include <cstring>
#include <memory>
#include <new>
#include <utility>

#include "kis_net_beast_httpd.h"

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

// The request handlers live in the server; these tests only construct endpoints
void kis_net_web_tracked_endpoint::handle_request(std::shared_ptr<kis_net_beast_httpd_connection>) { }
void kis_net_web_function_endpoint::handle_request(std::shared_ptr<kis_net_beast_httpd_connection>) { }
void kis_net_web_jsonable_endpoint::handle_request(std::shared_ptr<kis_net_beast_httpd_connection>) { }

class tracked_probe : public kis_net_web_tracked_endpoint {
public:
    using kis_net_web_tracked_endpoint::kis_net_web_tracked_endpoint;
    const bool *flag() const { return &use_mutex; }
    const kis_mutex *lock() const { return &mutex; }
    const kis_mutex *own_lock() const { return &dfl_mutex; }
};

class function_probe : public kis_net_web_function_endpoint {
public:
    using kis_net_web_function_endpoint::kis_net_web_function_endpoint;
    const bool *flag() const { return &use_mutex; }
};

class jsonable_probe : public kis_net_web_jsonable_endpoint {
public:
    using kis_net_web_jsonable_endpoint::kis_net_web_jsonable_endpoint;
    const bool *flag() const { return &use_mutex; }
};

static constexpr unsigned char fill_pattern = 0xA5;

// The flag's stored byte, read without loading an indeterminate bool
template<typename T>
static unsigned char flag_byte(const T& ep) {
    unsigned char b;
    memcpy(&b, ep.flag(), 1);
    return b;
}

// Builds T over pattern-filled storage, hands it to check, and destroys it
template<typename T, typename C, typename... A>
static void with_dirty(C check, A&&... args) {
    alignas(T) unsigned char buf[sizeof(T)];
    memset(buf, fill_pattern, sizeof(buf));
    // gcc drops stores made before an object's lifetime starts unless they're forced out
    asm volatile("" : : "r"(buf) : "memory");
    auto ep = new (buf) T(std::forward<A>(args)...);
    check(*ep);
    ep->~T();
}

int main() {
    kis_mutex shared_mutex;
    std::shared_ptr<tracker_element> content;
    auto gen = [](std::shared_ptr<kis_net_beast_httpd_connection>) { return std::shared_ptr<tracker_element>(); };
    auto fn = [](std::shared_ptr<kis_net_beast_httpd_connection>) { };

    // Content shared without a mutex (the packetchain stats); takes no lock
    with_dirty<tracked_probe>([](const tracked_probe& ep) {
            CHECK(flag_byte(ep) == 0);
            CHECK(ep.lock() == ep.own_lock());
        }, content);

    with_dirty<tracked_probe>([&](const tracked_probe& ep) {
            CHECK(flag_byte(ep) == 1);
            CHECK(ep.lock() == &shared_mutex);
        }, content, shared_mutex);

    // A generator with no mutex is serialized on the endpoint's own mutex
    with_dirty<tracked_probe>([](const tracked_probe& ep) {
            CHECK(flag_byte(ep) == 1);
            CHECK(ep.lock() == ep.own_lock());
        }, kis_net_web_tracked_endpoint::gen_func_t{gen});

    with_dirty<tracked_probe>([&](const tracked_probe& ep) {
            CHECK(flag_byte(ep) == 1);
            CHECK(ep.lock() == &shared_mutex);
        }, kis_net_web_tracked_endpoint::gen_func_t{gen}, shared_mutex);

    with_dirty<function_probe>([](const function_probe& ep) {
            CHECK(flag_byte(ep) == 0);
        }, kis_net_web_function_endpoint::function_t{fn});

    with_dirty<function_probe>([](const function_probe& ep) {
            CHECK(flag_byte(ep) == 1);
        }, kis_net_web_function_endpoint::function_t{fn}, shared_mutex);

    with_dirty<jsonable_probe>([](const jsonable_probe& ep) {
            CHECK(flag_byte(ep) == 0);
        }, static_cast<json_adapter_v2::jsonable *>(nullptr));

    with_dirty<jsonable_probe>([](const jsonable_probe& ep) {
            CHECK(flag_byte(ep) == 0);
        }, std::unique_ptr<json_adapter_v2::jsonable>{});

    with_dirty<jsonable_probe>([](const jsonable_probe& ep) {
            CHECK(flag_byte(ep) == 1);
        }, static_cast<json_adapter_v2::jsonable *>(nullptr), shared_mutex);

    with_dirty<jsonable_probe>([](const jsonable_probe& ep) {
            CHECK(flag_byte(ep) == 1);
        }, std::unique_ptr<json_adapter_v2::jsonable>{}, shared_mutex);

    if (failures) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }

    printf("endpoint_init_test: all checks passed\n");
    return 0;
}
