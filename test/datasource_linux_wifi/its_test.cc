/* The server's half of the Linux Wi-Fi its= option, with the server's own objects: whether a
 * definition hops (kis_datasource_linux_wifi::hops_by_default), and the 10 and 5 MHz channel
 * width of a radiotap packet in its layer 1 info (kis_dlt_radiotap).  The capture tool's half is
 * in test/linuxwifi_channels.
 *
 *   make test/datasource_linux_wifi/its_test && test/datasource_linux_wifi/its_test
 */

#include "config.h"

#include <cstdio>
#include <cstring>
#include <iterator>
#include <memory>
#include <string>
#include <vector>

#include <unistd.h>

#include "alertracker.h"
#include "configfile.h"
#include "datasource_channels.h"
#include "datasource_linux_wifi.h"
#include "datasourcetracker.h"
#include "dlttracker.h"
#include "entrytracker.h"
#include "eventbus.h"
#include "globalregistry.h"
#include "gpstracker.h"
#include "ipctracker_v2.h"
#include "kis_dlt_radiotap.h"
#include "kis_httpd_registry.h"
#include "kis_net_beast_httpd.h"
#include "messagebus.h"
#include "packetchain.h"
#include "radiotap_walk.h"
#include "streamtracker.h"
#include "timetracker.h"

// The capture tool's channel tables
extern "C" {
#include "../../capture_linux_wifi/linux_its.c"
}

static int failures = 0;

#define CHECK(c, what) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed for %s\n", __FILE__, __LINE__, #c, what); \
        failures++; \
    } \
} while (0)

class its_datasource : public kis_datasource_linux_wifi {
public:
    using kis_datasource_linux_wifi::kis_datasource_linux_wifi;

    bool parse(const std::string& in_definition) {
        return parse_source_definition(in_definition);
    }

    std::string key(const std::string& in_channel) const {
        return channel_key(in_channel);
    }

    // An open waiting for its report, as request 1
    void open_pending() {
        track_open_command(1, 1, nullptr, nullptr);
    }

    // The capture tool's answer to an open, listing the region's channels
    void report_v3() {
        char *data = nullptr;
        size_t size = 0;
        mpack_writer_t w;

        mpack_writer_init_growable(&w, &data, &size);
        mpack_build_map(&w);
        mpack_write_uint(&w, KIS_EXTERNAL_V3_KDS_OPENREPORT_FIELD_SEQNO);
        mpack_write_u32(&w, 1);
        mpack_write_uint(&w, KIS_EXTERNAL_V3_KDS_OPENREPORT_FIELD_CHAN_LIST);
        mpack_build_array(&w);
        for (const auto& c : reported)
            mpack_write_cstr(&w, c);
        mpack_complete_array(&w);
        mpack_complete_map(&w);

        if (mpack_writer_destroy(&w) != mpack_ok)
            return;

        handle_packet_opensource_report_v3(1, 1, std::string_view(data, size));
        MPACK_FREE(data);
    }

#ifdef HAVE_PROTOBUF_CPP
    void report_v2() {
        KismetDatasource::OpenSourceReport r;

        r.mutable_success()->set_success(true);
        r.mutable_success()->set_seqno(1);
        for (const auto& c : reported)
            r.mutable_channels()->add_channels(c);

        handle_packet_opensource_report_v2(1, r.SerializeAsString());
    }
#endif

private:
    static constexpr const char *reported[] = {
        "5860W10", "5870W10", "5880W10", "5890W10", "5900W10", "5910W10", "5920W10"
    };
};

static void test_hop_default() {
    struct hop_case {
        const char *definition;
        bool hops;
    };

    constexpr hop_case cases[] = {
        // Without its= as before
        { "wlan0", true },
        { "wlan0:channel=6", true },
        { "wlan0:channel_hop=false", false },
        { "wlan0:channel=5900W10", true },
        // its= stays unless asked to hop
        { "wlan0:its=eu", false },
        { "wlan0:ITS=eu", false },
        { "wlan0:its=eu,channel=176W10", false },
        { "wlan0:its=eu,channel_hoprate=5/sec", false },
        { "wlan0:its=eu,block_channels=5900W10", false },
        { "wlan0:its=eu,channels=\"\"", false },
        { "wlan0:its=eu,channel_hop=true", true },
        { "wlan0:its=eu,channel=176W10,channel_hop=true", true },
        { "wlan0:its=eu,channels=\"176W10,180W10\"", true },
        { "wlan0:its=eu,channels=\"176W10,180W10\",channel_hop=false", false },
    };

    const auto builder = std::make_shared<datasource_linux_wifi_builder>();

    for (const auto& c : cases) {
        auto ds = std::make_shared<its_datasource>(builder);
        CHECK(ds->parse(c.definition), c.definition);
        CHECK(ds->definition_wants_hop() == c.hops, c.definition);
    }

    // Nothing stays from an earlier definition
    auto ds = std::make_shared<its_datasource>(builder);
    CHECK(ds->parse("wlan0:its=eu"), "first definition");
    CHECK(ds->parse("wlan0:name=a"), "second definition");
    CHECK(ds->definition_wants_hop(), "second definition");
}

static std::string joined(const std::vector<std::string>& in_list) {
    std::string r;
    for (const auto& c : in_list)
        r += (r.empty() ? "" : " ") + c;
    return r;
}

// A region channel is the same one by number, frequency and either with W10
static void test_channel_lists() {
    struct list_case {
        const char *options;
        const char *hop;
    };

    constexpr list_case cases[] = {
        { "its=eu,channel_hop=true", "5860W10 5870W10 5880W10 5890W10 5900W10 5910W10 5920W10" },
        { "its=eu,channel_hop=true,block_channels=180", "5860W10 5870W10 5880W10 5890W10 5910W10 5920W10" },
        { "its=EU,channel_hop=true,block_channels=\"172w10, 5900,5920W10\"", "5870W10 5880W10 5890W10 5910W10" },
        { "its=eu,channel_hop=true,channel=176W10",
            "5860W10 5870W10 5880W10 5890W10 5900W10 5910W10 5920W10" },
        { "its=eu,channel_hop=true,add_channels=\"182,36\"",
            "5860W10 5870W10 5880W10 5890W10 5900W10 5910W10 5920W10 36" },
        { "its=eu,channels=\"176,5880W10,5880,180W10\"", "176 180W10" },
        // By text without its=, where 180 and 5900W10 differ
        { "channel_hop=true,block_channels=180", "5860W10 5870W10 5880W10 5890W10 5900W10 5910W10 5920W10" },
        { "channel_hop=true,block_channels=5900w10", "5860W10 5870W10 5880W10 5890W10 5910W10 5920W10" },
        { "channels=\"176,5880W10,5880\"", "176 5880W10 5880" },
    };

    const auto builder = std::make_shared<datasource_linux_wifi_builder>();

    for (const auto& c : cases) {
#ifdef HAVE_PROTOBUF_CPP
        constexpr bool versions[] = { true, false };
#else
        constexpr bool versions[] = { true };
#endif

        for (const bool v3 : versions) {
            auto ds = std::make_shared<its_datasource>(builder);
            CHECK(ds->parse(std::string("wlan0:uuid=5A5A5A5A-0000-0000-0000-0000000000A1,") + c.options),
                    c.options);

            ds->open_pending();
#ifdef HAVE_PROTOBUF_CPP
            if (!v3)
                ds->report_v2();
            else
#endif
                ds->report_v3();

            const auto hop = joined(ds->get_source_hop_vec_copy());
            if (hop != c.hop) {
                fprintf(stderr, "FAIL: %s %s hops '%s', expected '%s'\n", v3 ? "v3" : "v2", c.options,
                        hop.c_str(), c.hop);
                failures++;
            }
        }
    }

    // The capture tool and the server know the same regions and channels
    CHECK(NUM_OF(its_regions) == std::size(linux_wifi_its::regions), "regions");
    for (const auto& r : linux_wifi_its::regions) {
        char err[256];
        const auto tool = linux_its_find_region(r.name, strlen(r.name), err, sizeof(err));

        CHECK(tool != nullptr, r.name);
        for (unsigned int c = 0; tool != nullptr && c < 10000; c++)
            CHECK(linux_its_channel_freq(tool, c) == linux_wifi_its::channel_freq(r, c),
                    std::to_string(c).c_str());
    }

    auto ds = std::make_shared<its_datasource>(builder);
    CHECK(ds->parse("wlan0:its=eu"), "key definition");
    CHECK(ds->key("180") == ds->key("5900W10"), "180");
    for (const auto& c : { "180HT20", "181", "5905W10", "180W5", "180W100", "4900", "36", "", "W10",
            "99999999999999999999" })
        CHECK(ds->key(c) == datasource_channels::channel_text_key(c), c);
}

// A radiotap header with only a channel field, or none, and a short frame
static std::string radiotap_frame(bool with_channel, uint16_t freq, uint16_t flags) {
    std::string r;

    auto le16 = [&r](uint16_t v) {
        r.push_back(static_cast<char>(v & 0xff));
        r.push_back(static_cast<char>(v >> 8));
    };

    le16(0);
    le16(with_channel ? 12 : 8);
    le16(with_channel ? 1U << kis_radiotap::bit_channel : 0);
    le16(0);

    if (with_channel) {
        le16(freq);
        le16(flags);
    }

    return r + std::string(24, '\0');
}

static void test_radiotap_width(const std::shared_ptr<packet_chain>& packetchain) {
    constexpr uint16_t ofdm_5ghz = 0x0140;

    struct width_case {
        const char *what;
        bool with_channel;
        uint16_t freq;
        uint16_t flags;
        unsigned int width;
    };

    constexpr width_case cases[] = {
        { "10 MHz", true, 5900, ofdm_5ghz | 0x4000, 10 },
        { "5 MHz", true, 5900, ofdm_5ghz | 0x8000, 5 },
        { "20 MHz", true, 5180, ofdm_5ghz, 0 },
        { "both flags", true, 5900, ofdm_5ghz | 0xc000, 0 },
        { "S1G", true, 9020, 0x4004, 0 },
        { "no channel field", false, 0, 0, 0 },
    };

    const auto comp_link = packetchain->register_packet_component("LINKFRAME");
    const auto comp_datasrc = packetchain->register_packet_component("KISDATASRC");
    const auto comp_decap = packetchain->register_packet_component("DECAP");

    for (const auto& c : cases) {
        auto packet = packetchain->generate_packet();
        packet->set_data(radiotap_frame(c.with_channel, c.freq, c.flags));

        auto link = packetchain->new_packet_component<kis_datachunk>();
        link->dlt = DLT_IEEE802_11_RADIO;
        link->set_data(packet->data);
        packet->insert(comp_link, link);
        packet->insert(comp_datasrc, packetchain->new_packet_component<packetchain_comp_datasource>());

        // The DLT handlers run in this call
        packetchain->process_packet(packet);

        CHECK(packet->has(comp_decap), c.what);
        CHECK(packet->signal_info.chan_width_mhz == c.width, c.what);
        if (c.width != 0) {
            CHECK(packet->signal_info.freq_khz == c.freq * 1000.0, c.what);
            CHECK(packet->signal_info.carrier == carrier_80211a, c.what);
        }

        // Packets are reused
        packet->signal_info.reset();
        CHECK(packet->signal_info.chan_width_mhz == 0, c.what);
    }

    static_assert(kis_radiotap::half_quarter_width_mhz(0x4000) == 10);
    static_assert(kis_radiotap::half_quarter_width_mhz(0x8140) == 5);
    static_assert(kis_radiotap::half_quarter_width_mhz(0x3fff) == 0);
}

int main() {
    Globalreg::globalreg = new global_registry;
    Globalreg::globalreg->kismet_config = new config_file;

    // No listeners or logs in a test
    Globalreg::globalreg->kismet_config->set_opt("kismet.remote_capture.enabled", "false", 0);
    Globalreg::globalreg->kismet_config->set_opt("logging.kismetdb.datasources", "false", 0);

    // What a datasource needs to be built and read a definition, in the server's order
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
        fprintf(stderr, "could not create the server components a datasource needs\n");
        return 1;
    }

    auto dst = datasource_tracker::create_dst();
    auto gpstracker = gps_tracker::create_gpsmanager();
    Globalreg::globalreg->start_deferred();

    test_hop_default();
    test_channel_lists();

    kis_dlt_radiotap::create_dlt();
    packetchain->start_processing();
    test_radiotap_width(packetchain);

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    printf("linuxwifi its= server tests passed\n");

    // The packet threads are still running; the globals aren't torn down in order here
    fflush(nullptr);
    _exit(0);
}
