/* A source probe frees itself and its probing sources once it has finished (T-422):
 *
 *  - a probe one driver claims at once while another is still probing: the found type opens,
 *    and the other's late answer is ignored;
 *  - a probe no driver claims: both decline, the open fails;
 *  - a probe still running when Kismet shuts down: the open fails as shutting down, and a late
 *    answer is ignored.
 *
 * Each time, once the tracker's cleanup has run, no probing source is left; only the opened
 * one.  Probes used to hold themselves through their completion callback, keeping every
 * probing source until exit.
 *
 *   make test/datasource_probe_free/probe_free_test && test/datasource_probe_free/probe_free_test
 */

#include "config.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "alertracker.h"
#include "configfile.h"
#include "datasourcetracker.h"
#include "dlttracker.h"
#include "entrytracker.h"
#include "eventbus.h"
#include "globalregistry.h"
#include "gpstracker.h"
#include "ipctracker_v2.h"
#include "json_adapter.h"
#include "kis_datasource.h"
#include "kis_httpd_registry.h"
#include "kis_net_beast_httpd.h"
#include "messagebus.h"
#include "packetchain.h"
#include "streamtracker.h"
#include "timetracker.h"

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

// Live sources of each test type
static std::atomic<int> live_now{0};
static std::atomic<int> live_late{0};

// Probes the late driver has not answered yet, with the source that holds each
static std::mutex pending_mutex;
static std::vector<std::pair<std::shared_ptr<kis_datasource>, kis_datasource::probe_callback_t>> pending;

// Claims "pfnow*" at once and declines anything else; opens without a helper
class pf_now_datasource : public kis_datasource {
public:
    pf_now_datasource(shared_datasource_builder in_builder) :
        kis_datasource(in_builder) {
        ++live_now;
    }

    virtual ~pf_now_datasource() {
        --live_now;
    }

    virtual void probe_interface(std::string in_definition, unsigned int in_transaction,
            probe_callback_t in_cb) override {
        const bool mine = in_definition.rfind("pfnow", 0) == 0;
        in_cb(in_transaction, mine, mine ? "" : "not mine");
    }

    virtual void open_interface(std::string in_definition, unsigned int in_transaction,
            open_callback_t in_cb) override {
        const bool ok = parse_source_definition(in_definition);

        if (ok)
            set_source_uuid(uuid(fmt::format("EEEEEEEE-0000-0000-0000-{:012X}", ++next_uuid)));

        in_cb(in_transaction, ok, ok ? "" : "definition not parsed");
    }

    static unsigned int next_uuid;
};

unsigned int pf_now_datasource::next_uuid = 0;

// Answers only when the test says so, as a capture tool that is slow to reply
class pf_late_datasource : public kis_datasource {
public:
    pf_late_datasource(shared_datasource_builder in_builder) :
        kis_datasource(in_builder) {
        ++live_late;
    }

    virtual ~pf_late_datasource() {
        --live_late;
    }

    virtual void probe_interface(std::string in_definition, unsigned int in_transaction,
            probe_callback_t in_cb) override {
        std::lock_guard<std::mutex> lk(pending_mutex);
        pending.emplace_back(std::static_pointer_cast<kis_datasource>(shared_from_this()),
                [in_transaction, in_cb](unsigned int, bool success, std::string reason) {
                    in_cb(in_transaction, success, reason);
                });
    }
};

template <class DS>
class pf_builder : public kis_datasource_builder {
public:
    pf_builder(const std::string& in_type) :
        kis_datasource_builder(),
        type{in_type} {
        register_fields();
        reserve_fields(nullptr);
        initialize();
    }

    virtual ~pf_builder() { }

    virtual shared_datasource build_datasource(shared_datasource_builder in_sh_this) override {
        return std::make_shared<DS>(in_sh_this);
    }

    virtual void initialize() override {
        set_source_type(type);
        set_source_description("Probe lifetime test source");
        set_probe_capable(true);
        set_list_capable(false);
        set_local_capable(true);
        set_remote_capable(false);
        set_passive_capable(false);
        set_tune_capable(false);
    }

private:
    std::string type;
};

struct open_result {
    std::atomic<int> answers{0};
    bool success = false;
    std::string reason;
};

static std::shared_ptr<open_result> open_source(const std::shared_ptr<datasource_tracker>& dst,
        const std::string& in_def) {
    auto r = std::make_shared<open_result>();

    dst->open_datasource(in_def, [r](bool success, std::string reason, shared_datasource) {
            r->success = success;
            r->reason = reason;
            ++r->answers;
        });

    return r;
}

// The late driver's answer to every probe waiting on it
static void answer_late(bool in_success) {
    decltype(pending) answering;

    {
        std::lock_guard<std::mutex> lk(pending_mutex);
        answering.swap(pending);
    }

    for (auto& p : answering)
        p.second(0, in_success, in_success ? "" : "late decline");
}

static size_t pending_count() {
    std::lock_guard<std::mutex> lk(pending_mutex);
    return pending.size();
}

// The tracker drops finished probes on a timer; wait for the counts to settle
static bool wait_live(int in_now, int in_late) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);

    while (std::chrono::steady_clock::now() < deadline) {
        if (live_now == in_now && live_late == in_late)
            return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }

    fprintf(stderr, "  live sources: now=%d (want %d) late=%d (want %d)\n",
            live_now.load(), in_now, live_late.load(), in_late);
    return false;
}

// Claimed by one driver while the other is still probing; the found type opens and stays
static void test_claimed(const std::shared_ptr<datasource_tracker>& dst) {
    auto r = open_source(dst, "pfnow0");

    CHECK(r->answers == 1);
    CHECK(r->success);
    CHECK(pending_count() == 1);

    // The late driver answers after the probe finished: ignored, nothing opens twice
    answer_late(true);
    CHECK(r->answers == 1);

    CHECK(wait_live(1, 0));
}

// Declined by every driver
static void test_declined(const std::shared_ptr<datasource_tracker>& dst) {
    auto r = open_source(dst, "pfnone0");

    CHECK(r->answers == 0);
    CHECK(pending_count() == 1);

    answer_late(false);
    CHECK(r->answers == 1);
    CHECK(!r->success);

    CHECK(wait_live(1, 0));
}

// Still probing when Kismet shuts down; the deferred shutdown cancels it
static void test_shutdown(const std::shared_ptr<datasource_tracker>& dst) {
    auto r = open_source(dst, "pfshut0");

    CHECK(r->answers == 0);
    CHECK(pending_count() == 1);

    dst->trigger_deferred_shutdown();
    CHECK(r->answers == 1);
    CHECK(!r->success);
    CHECK(r->reason == "Kismet is shutting down");

    answer_late(true);
    CHECK(r->answers == 1);

    CHECK(wait_live(1, 0));
}

int main() {
    Globalreg::globalreg = new global_registry;
    Globalreg::globalreg->kismet_config = new config_file;

    // No listeners, logs or remote capture in a test
    Globalreg::globalreg->kismet_config->set_opt("kismet.remote_capture.enabled", "false", 0);
    Globalreg::globalreg->kismet_config->set_opt("logging.kismetdb.datasources", "false", 0);

    auto entrytracker = entry_tracker::create_entrytracker();
    auto timetracker = time_tracker::create_timetracker();
    auto eventbus = event_bus::create_eventbus();
    Globalreg::globalreg->messagebus = message_bus::create_messagebus();
    auto httpd = kis_net_beast_httpd::create_httpd();
    auto httpregistry = kis_httpd_registry::create_http_registry();
    auto ipctracker = ipc_tracker_v2::create_ipctracker();
    auto packetchain = packet_chain::create_packetchain();
    auto dlttracker = dlt_tracker::create_dltt();
    auto streamtracker = stream_tracker::create_streamtracker();
    auto alertracker = alert_tracker::create_alertracker();

    if (httpd == nullptr || packetchain == nullptr) {
        fprintf(stderr, "could not create the server components the tracker needs\n");
        return 1;
    }

    entrytracker->register_serializer("json", std::make_shared<json_adapter::serializer>());

    auto dst = datasource_tracker::create_dst();
    dst->register_datasource(std::make_shared<pf_builder<pf_late_datasource>>("pflate"));
    dst->register_datasource(std::make_shared<pf_builder<pf_now_datasource>>("pfnow"));

    auto gpstracker = gps_tracker::create_gpsmanager();

    Globalreg::globalreg->start_deferred();
    timetracker->spawn_timetracker_thread();

    test_claimed(dst);
    test_declined(dst);
    test_shutdown(dst);

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    fprintf(stderr, "probe lifetime tests passed\n");
    return 0;
}
