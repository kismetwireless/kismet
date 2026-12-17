/* The source and GPS definition readers themselves, on the reader corpus
 * (test/config_definition/reader_corpus.h), with the server's own objects:
 *
 *  - kis_datasource::redact_source_definition;
 *  - kis_datasource::parse_source_definition, on a fresh source and over an earlier definition
 *    (whose options don't stay; appends and overrides do, T-373): interface, name, uuid, the
 *    definition as stored (raw and redacted), every option;
 *  - datasource_tracker::open_datasource as given (type and uuid lookups, the probe's ','
 *    typo check, a uuid already in use) and with type=rdtest added, through a test source type
 *    that opens without a helper;
 *  - gps_tracker::create_gps and kis_gps::open_gps through a test GPS type: name, uuid,
 *    definition, priority, flags and every option; and the corpus as given (the type lookup).
 *
 * It prints one record per reader call plus the messages each sent, so the output of a build
 * of master and a build of the change can be compared byte for byte (--dump), and checks known
 * values either way.  Only API both have is used.
 *
 * Then the follow-ups to T-271, which fail on 254d4d737: the tracker's uuid check reads the
 * uuid the source uses (the last one, any case) and the type in any case (T-272); the GPS
 * definition the API serves is redacted (T-273); hostile source and GPS names give JSON that
 * parses strictly with every string printable, and printable messages (T-277); a metagps name
 * opens only when it is a plain GPS name, so it can't add options to the meta GPS, and finds
 * its own meta GPS on every open (T-277, T-410, which fails on 9d065925d).
 *
 * Then their twins, which fail on 653555f50: names set by the REST handlers, the interface and
 * capture interface (displayed for the API, raw for the open), the tcp and gpsd drivers' host
 * messages (printable, userinfo redacted), and the GPS UUID (master's for every definition
 * without a secret, one UUID for definitions differing only in their secrets), and one GPS
 * per UUID: create_gps refuses a definition whose UUID is in use (uuid= or derived).  Each
 * GPS created by the corpus and UUID checks is removed again, so the same definition can be
 * created more than once.
 *
 * Then the definition warnings: a source definition with unquoted comma lists (T-371) or option
 * names with spaces around them (T-403), and the same for GPS definitions from the config and
 * the API (T-404); userinfo cut short by an unquoted comma stays redacted in the stored
 * definitions and the GPS drivers' host messages (T-402).
 *
 * Then T-420: two sources opening at once with one new metagps name share its meta GPS; and,
 * failing on 174d88a21, a meta GPS that can't be created refuses the source with the reason, and
 * (built with libmosquitto) an MQTT source opened without a callback stops at every invalid option.
 *
 *   make test/datasource_definition/readers_test && test/datasource_definition/readers_test [--dump]
 */

#include "config.h"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "alertracker.h"
#include "config_definition.h"
#include "configfile.h"
#include "datasource_mqtt.h"
#include "datasourcetracker.h"
#include "dlttracker.h"
#include "entrytracker.h"
#include "eventbus.h"
#include "globalregistry.h"
#include "gpstracker.h"
#include "ipctracker_v2.h"
#include "json_adapter.h"
#include "kis_datasource.h"
#include "kis_gps.h"
#include "kis_httpd_registry.h"
#include "kis_net_beast_httpd.h"
#include "messagebus.h"
#include "packetchain.h"
#include "streamtracker.h"
#include "timetracker.h"

#include "../config_definition/reader_corpus.h"

static int failures = 0;
static bool dump = false;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

#define CHECK_IN(c, in) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed for [%s]\n", __FILE__, __LINE__, #c, esc(in).c_str()); \
        failures++; \
    } \
} while (0)

// Printable and on one line: bytes outside 0x20-0x7e as \xNN, backslash doubled
static std::string esc(const std::string& in) {
    std::string r;

    for (unsigned char c : in) {
        if (c == '\\') {
            r += "\\\\";
        } else if (c < 0x20 || c > 0x7e) {
            char b[8];
            snprintf(b, sizeof(b), "\\x%02x", c);
            r += b;
        } else {
            r += static_cast<char>(c);
        }
    }

    return r;
}

template<typename... T>
static void out(fmt::format_string<T...> in_fmt, T&&... in_args) {
    if (dump)
        printf("%s\n", fmt::format(in_fmt, std::forward<T>(in_args)...).c_str());
}

static std::string map_text(const std::map<std::string, std::string>& in) {
    std::string r{"{"};

    for (const auto& [k, v] : in)
        r.append("[").append(esc(k)).append("]=[").append(esc(v)).append("]");

    return r.append("}");
}

// Messages from the message bus, in order; collect() waits for a marker sent after them
class message_capture {
public:
    void attach(const std::shared_ptr<event_bus>& in_eventbus) {
        in_eventbus->register_listener(message_bus::event_message(),
                [this](std::shared_ptr<eventbus_event> evt) {
                    auto k = evt->get_event_content()->find(message_bus::event_message());
                    if (k == evt->get_event_content()->end())
                        return;

                    auto msg = std::static_pointer_cast<tracked_message>(k->second);

                    std::lock_guard<std::mutex> lk(m);
                    lines.push_back(msg->get_message());
                    cv.notify_all();
                });
    }

    std::vector<std::string> collect() {
        const auto marker = std::string{"@@readers-test-sync-"}.append(std::to_string(++sync_n));
        _MSG(marker, MSGFLAG_INFO);

        std::unique_lock<std::mutex> lk(m);
        const bool seen = cv.wait_for(lk, std::chrono::seconds(10),
                [&]() { return !lines.empty() && lines.back() == marker; });
        CHECK(seen);

        std::vector<std::string> r;
        if (seen)
            r.assign(lines.begin(), lines.end() - 1);
        lines.clear();

        // READERS_SHOW=1 prints every message collected, for a failed check
        if (getenv("READERS_SHOW") != nullptr)
            for (const auto& l : r)
                fprintf(stderr, "  msg [%s]\n", esc(l).c_str());
        return r;
    }

private:
    std::mutex m;
    std::condition_variable cv;
    std::vector<std::string> lines;
    unsigned int sync_n = 0;
};

static message_capture messages;

static void out_messages() {
    for (const auto& m : messages.collect())
        out("  msg {}", esc(m));
}

static bool printable_strings(const nlohmann::json& in_j) {
    if (in_j.is_string())
        return is_printable_utf8(in_j.get_ref<const std::string&>());

    if (in_j.is_object()) {
        for (const auto& [k, v] : in_j.items()) {
            if (!is_printable_utf8(k) || !printable_strings(v))
                return false;
        }
    }

    if (in_j.is_array()) {
        for (const auto& v : in_j) {
            if (!printable_strings(v))
                return false;
        }
    }

    return true;
}

// The element as the REST API serves it, parsed strictly (invalid UTF-8 throws) and with
// every key and string printable (no controls, U+2028 or other hidden code points); null when
// either fails
static std::optional<nlohmann::json> strict_json(const shared_tracker_element& in_elem) {
    std::stringstream ss;

    if (Globalreg::globalreg->entrytracker->serialize("json", ss, in_elem) < 0)
        return std::nullopt;

    try {
        auto j = nlohmann::json::parse(ss.str());

        if (!printable_strings(j))
            return std::nullopt;

        return j;
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

static bool printable_messages(const std::vector<std::string>& in_msgs) {
    return std::all_of(in_msgs.begin(), in_msgs.end(), [](const std::string& m) { return is_printable_utf8(m); });
}

// A source type that opens without a helper: it reads the definition as every source does
class rd_datasource : public kis_datasource {
public:
    rd_datasource(shared_datasource_builder in_builder) :
        kis_datasource(in_builder) { }

    virtual ~rd_datasource() { }

    virtual void open_interface(std::string in_definition, unsigned int in_transaction,
            open_callback_t in_cb) override {
        const bool ok = parse(in_definition);

        if (ok && !local_uuid)
            set_source_uuid(uuid(fmt::format("BBBBBBBB-0000-0000-0000-{:012X}", ++next_uuid)));

        if (in_cb != nullptr)
            in_cb(in_transaction, ok, ok ? "" : "definition not parsed");
    }

    bool parse(const std::string& in_definition) {
        return parse_source_definition(in_definition);
    }

    // As an open report from a capture tool sets it
    void set_capif(const std::string& in_capif) {
        set_int_source_cap_interface(in_capif);
    }

    std::map<std::string, std::string> opts() {
        kis_lock_guard<kis_mutex> lk(ext_mutex, "readers_test opts");
        return source_definition_opts;
    }

    // As the linuxwifi and openbsd constructors add dot11.sources.option
    void append(const std::string& in_key, const std::string& in_data) {
        append_source_definition(in_key, in_data);
    }

    std::map<std::string, std::string> hop_opts() {
        kis_lock_guard<kis_mutex> lk(ext_mutex, "readers_test hop_opts");
        return parsed_hop_opts;
    }

    bool uuid_from_definition() {
        kis_lock_guard<kis_mutex> lk(ext_mutex, "readers_test local_uuid");
        return local_uuid;
    }

    // A failed open gets a random provisional UUID, which can't be compared between runs
    std::string record(bool in_uuid = true) {
        return fmt::format("iface=[{}] name=[{}] uuid=[{}] local_uuid={} def=[{}] redacted=[{}] hopgroup=[{}] "
                "retry={} opts={}", esc(get_source_interface()), esc(get_source_name()),
                in_uuid ? get_source_uuid().uuid_to_string() : "provisional", local_uuid, esc(get_source_definition()),
                esc(get_source_definition_redacted()), esc(get_source_hop_group()), get_source_retry(),
                map_text(opts()));
    }

    static unsigned int next_uuid;
};

unsigned int rd_datasource::next_uuid = 0;

class rd_datasource_builder : public kis_datasource_builder {
public:
    rd_datasource_builder() :
        kis_datasource_builder() {
        register_fields();
        reserve_fields(nullptr);
        initialize();
    }

    virtual ~rd_datasource_builder() { }

    virtual shared_datasource build_datasource(shared_datasource_builder in_sh_this) override {
        return std::make_shared<rd_datasource>(in_sh_this);
    }

    virtual void initialize() override {
        set_source_type("rdtest");
        set_source_description("Definition reader test source");
        set_probe_capable(false);
        set_list_capable(false);
        set_local_capable(true);
        set_remote_capable(false);
        set_passive_capable(false);
        set_tune_capable(false);
    }
};

// A passive source type: kis_datasource::open_interface opens it without a helper, metagps included
class rd_passive_datasource : public kis_datasource {
public:
    rd_passive_datasource(shared_datasource_builder in_builder) :
        kis_datasource(in_builder) { }

    virtual ~rd_passive_datasource() { }

    std::shared_ptr<kis_gps> gps() {
        return get_device_gps();
    }

    // As open_interface, probe_interface and connect_remote publish a definition before (or
    // without) parsing it
    void publish_definition(const std::string& in_definition) {
        set_int_source_definition(in_definition);
    }
};

class rd_passive_builder : public kis_datasource_builder {
public:
    rd_passive_builder() :
        kis_datasource_builder() {
        register_fields();
        reserve_fields(nullptr);
        initialize();
    }

    virtual ~rd_passive_builder() { }

    virtual shared_datasource build_datasource(shared_datasource_builder in_sh_this) override {
        return std::make_shared<rd_passive_datasource>(in_sh_this);
    }

    virtual void initialize() override {
        set_source_type("rdpassive");
        set_source_description("Definition reader test passive source");
        set_probe_capable(false);
        set_list_capable(false);
        set_local_capable(true);
        set_remote_capable(false);
        set_passive_capable(true);
        set_tune_capable(false);
    }
};

// A GPS type that reads its definition as every GPS does and never connects
class rd_gps : public kis_gps {
public:
    rd_gps(shared_gps_builder in_builder, uint64_t in_id) :
        kis_gps(in_builder, in_id) { }

    std::string record() {
        std::map<std::string, std::string> o;
        {
            kis_lock_guard<kis_mutex> lk(gps_mutex, "readers_test gps opts");
            o = source_definition_opts;
        }

        return fmt::format("name=[{}] uuid=[{}] def=[{}] priority={} dataonly={} reconnect={} opts={}",
                esc(get_gps_name()), get_gps_uuid().uuid_to_string(), esc(get_gps_definition()),
                get_gps_priority(), get_gps_data_only(), get_gps_reconnect(), map_text(o));
    }
};

class rd_gps_builder : public kis_gps_builder {
public:
    rd_gps_builder() :
        kis_gps_builder() {
        initialize();
    }

    virtual void initialize() override {
        set_int_gps_class("rdtest");
        set_int_gps_class_description("Definition reader test GPS");
        set_int_gps_priority(7);
        set_int_default_name("rdgps");
        set_int_singleton(false);
    }

    virtual shared_gps build_gps(shared_gps_builder in_builder, uint64_t in_id) override {
        return std::make_shared<rd_gps>(in_builder, in_id);
    }
};

static std::string header_of(const std::string& in_line) {
    return in_line.substr(0, in_line.find(':'));
}

// The corpus line with its header replaced
static std::string with_header(const std::string& in_header, const std::string& in_line,
        const std::string& in_first_opt = "") {
    std::string r{in_header};
    const auto cpos = in_line.find(':');
    const std::string opts = cpos == std::string::npos ? "" : in_line.substr(cpos + 1);

    if (in_first_opt.empty() && cpos == std::string::npos)
        return r;

    r.append(":").append(in_first_opt);

    if (!in_first_opt.empty() && cpos != std::string::npos)
        r.append(",");

    return r.append(opts);
}

static void test_redact(const std::vector<std::string>& corpus) {
    for (const auto& l : corpus)
        out("redact [{}] -> [{}]", esc(l), esc(kis_datasource::redact_source_definition(l)));

    CHECK(kis_datasource::redact_source_definition("wlan0:password=hunter2,channels=\"1,6\",password=two") ==
            "wlan0:password=<redacted>,channels=\"1,6\",password=<redacted>");
    CHECK(kis_datasource::redact_source_definition("wlan0") == "wlan0");
    CHECK(kis_datasource::redact_source_definition("wlan0:") == "wlan0:");
}

using opt_map = std::map<std::string, std::string>;

// A definition parsed over an earlier one, as a remote reconnecting with other options (T-373):
// only the server's appends and overrides outlive it
static void test_reparse(const shared_datasource_builder& in_builder) {
    {
        auto ds = std::make_shared<rd_datasource>(in_builder);
        CHECK(ds->parse("rtl433-0:name=first,channel=433.920MHz,gain=auto,ppm_error=10,protocols=-55,"
                    "uuid=BBBBBBBB-0000-0000-0000-0000000A0001"));
        CHECK(ds->uuid_from_definition());
        CHECK(ds->parse("rtl433-0"));
        CHECK(ds->opts().empty());
        CHECK(ds->get_source_name() == "rtl433-0");
        CHECK(ds->get_source_definition() == "rtl433-0");
        CHECK(ds->get_source_definition_redacted() == "rtl433-0");
        CHECK(!ds->uuid_from_definition());
    }

    {
        auto ds = std::make_shared<rd_datasource>(in_builder);
        ds->append("ht_channels", "false");
        CHECK(ds->parse("wlan0:ignoreprimary=true"));
        CHECK((ds->opts() == opt_map{{"ht_channels", "false"}, {"ignoreprimary", "true"}}));
        CHECK(ds->parse("wlan0"));
        CHECK((ds->opts() == opt_map{{"ht_channels", "false"}}));
        CHECK(ds->get_source_definition() == "wlan0:ht_channels=false");
        CHECK(ds->parse("wlan0:ht_channels=true"));
        CHECK((ds->opts() == opt_map{{"ht_channels", "true"}}));
    }

    {
        auto ds = std::make_shared<rd_datasource>(in_builder);
        CHECK(ds->parse("diag0:mask=0x2,foo=1"));
        ds->set_source_definition_override("mask", "0x1");
        CHECK(ds->parse("diag0"));
        CHECK((ds->opts() == opt_map{{"mask", "0x1"}}));
        CHECK(ds->get_source_definition() == "diag0:mask=0x1");
        CHECK(ds->parse("diag0:mask=0x3,bar=2"));
        CHECK((ds->opts() == opt_map{{"bar", "2"}, {"mask", "0x1"}}));
    }

    // What reaches the capture in the open request is the raw definition
    {
        auto ds = std::make_shared<rd_datasource>(in_builder);
        CHECK(ds->parse("wlan0:name=s,password=hunter2,channel=6"));
        CHECK(ds->parse("wlan0:channel=6"));
        CHECK(!ds->opts().contains("password"));
        CHECK(ds->get_source_definition() == "wlan0:channel=6");
        CHECK(ds->get_source_definition().find("hunter2") == std::string::npos);
        CHECK(ds->get_source_definition_redacted() == "wlan0:channel=6");
    }

    // A bad uuid fails the parse after the options are replaced: none of the earlier ones stay
    {
        auto ds = std::make_shared<rd_datasource>(in_builder);
        CHECK(ds->parse("earlier:zz_held=kept,a=old"));
        CHECK(!ds->parse("wlan0:uuid=not-a-uuid,b=2"));
        CHECK((ds->opts() == opt_map{{"b", "2"}, {"uuid", "not-a-uuid"}}));
    }

    // The hop options the restore logic compares are this definition's own
    {
        auto ds = std::make_shared<rd_datasource>(in_builder);
        CHECK(ds->parse("wlan0:channel=6,name=h"));
        CHECK((ds->hop_opts() == opt_map{{"channel", "6"}}));
        CHECK(ds->parse("wlan0:name=h"));
        CHECK(datasource_channel_lock::hop_options(ds->opts()).empty());
        CHECK(ds->hop_opts().empty());
    }
}

static void test_parse(const std::vector<std::string>& corpus, const shared_datasource_builder& in_builder) {
    for (const auto& l : corpus) {
        auto ds = std::make_shared<rd_datasource>(in_builder);
        const bool ok = ds->parse(l);
        out("parse [{}] ok={} {}", esc(l), ok, ds->record());

        // Over an earlier definition: none of its options stay
        auto ds2 = std::make_shared<rd_datasource>(in_builder);
        ds2->parse("earlier:name=earlier,zz_held=kept,a=old,hopgroup=held");
        const bool ok2 = ds2->parse(l);
        out("reparse [{}] ok={} {}", esc(l), ok2, ds2->record());
        out_messages();
    }

    {
        auto ds = std::make_shared<rd_datasource>(in_builder);
        CHECK(ds->parse("wlan0:Name=first,NAME=last,a=1"));
        CHECK(ds->get_source_interface() == "wlan0");
        CHECK(ds->get_source_name() == "last");
        CHECK(ds->opts().at("a") == "1");
    }

    {
        auto ds = std::make_shared<rd_datasource>(in_builder);
        ds->parse("earlier:zz_held=kept");
        CHECK(ds->parse("wlan0"));
        CHECK(ds->get_source_name() == "wlan0");
        CHECK(!ds->opts().contains("zz_held"));
    }

    {
        auto ds = std::make_shared<rd_datasource>(in_builder);
        CHECK(!ds->parse("wlan0:uuid=not-a-uuid"));
    }

    test_reparse(in_builder);

    messages.collect();
}

static void test_open(const std::vector<std::string>& corpus, const std::shared_ptr<datasource_tracker>& dst) {
    // Every path through open_datasource answers before it returns here: the test type opens
    // at once, and no type can be probed
    auto open = [&](const std::string& in_def) {
        auto r = std::make_shared<std::string>("no answer");

        dst->open_datasource(in_def, [r](bool success, std::string reason, shared_datasource ds) {
                *r = fmt::format("success={} reason=[{}]", success, esc(reason));
                if (ds != nullptr)
                    r->append(" ").append(std::static_pointer_cast<rd_datasource>(ds)->record(success));
            });

        return *r;
    };

    for (const auto& l : corpus) {
        out("open [{}] {}", esc(l), open(l));
        out_messages();

        const auto typed = with_header(header_of(l), l, "type=rdtest");
        out("open-typed [{}] {}", esc(typed), open(typed));
        out_messages();
    }

    // Known results either way
    {
        const auto r = open("wlan0,channel=6:name=x");
        const auto m = messages.collect();
        CHECK(r.find("success=false") == 0);
        CHECK(std::any_of(m.begin(), m.end(), [](const std::string& s) {
                    return s.find("Found a ',' in the source definition 'wlan0,...'") == 0; }));
    }

    {
        const auto r = open("known0:type=rdtest,name=k0,uuid=CCCCCCCC-0000-0000-0000-000000000001");
        messages.collect();
        CHECK(r.find("success=true") == 0);
        CHECK(r.find("name=[k0]") != std::string::npos);

        const auto again = open("known1:type=rdtest,uuid=CCCCCCCC-0000-0000-0000-000000000001");
        const auto m = messages.collect();
        CHECK(again.find("success=false") == 0);
        CHECK(again.find("already uses UUID") != std::string::npos);
    }

    {
        const auto r = open("known2:type=nosuch");
        messages.collect();
        CHECK(r.find("Unable to find datasource for 'nosuch'") != std::string::npos);
    }
}

// Removed again, so the same definition can be created later (one GPS per UUID)
static void drop_gps(const std::shared_ptr<gps_tracker>& gpstracker, const std::shared_ptr<kis_gps>& in_gps) {
    if (in_gps != nullptr)
        CHECK(gpstracker->remove_gps(in_gps->get_gps_uuid()));
}

static void test_gps(const std::vector<std::string>& corpus, const std::shared_ptr<gps_tracker>& gpstracker) {
    auto create = [&](const std::string& in_def) {
        auto g = gpstracker->create_gps(in_def);

        if (g == nullptr)
            return std::string{"null"};

        std::string r;

        if (g->get_gps_prototype()->get_gps_class() != "rdtest")
            r = fmt::format("class={}", g->get_gps_prototype()->get_gps_class());
        else
            r = std::static_pointer_cast<rd_gps>(g)->record();

        drop_gps(gpstracker, g);
        return r;
    };

    for (const auto& l : corpus) {
        out("gps [{}] {}", esc(l), create(l));
        out_messages();

        const auto typed = with_header("rdtest", l);
        out("gps-typed [{}] {}", esc(typed), create(typed));
        out_messages();
    }

    {
        const auto r = create("rdtest:NAME=a,name=b,priority=3,uuid=DDDDDDDD-0000-0000-0000-000000000001");
        messages.collect();
        CHECK(r.find("name=[b") == 0);
        CHECK(r.find("priority=3") != std::string::npos);
        CHECK(r.find("DDDDDDDD-0000-0000-0000-000000000001") != std::string::npos);
    }

    {
        CHECK(create("RDTEST:name=c") == "null");
        const auto m = messages.collect();
        CHECK(!m.empty() && m[0].find("Failed to find driver for gps type 'RDTEST'") != std::string::npos);
    }
}

struct open_result {
    bool success = false;
    std::string reason;
    shared_datasource ds;
};

static open_result open_source(const std::shared_ptr<datasource_tracker>& dst, const std::string& in_def) {
    auto r = std::make_shared<open_result>();
    r->reason = "no answer";

    dst->open_datasource(in_def, [r](bool success, std::string reason, shared_datasource ds) {
            r->success = success;
            r->reason = reason;
            r->ds = ds;
        });

    return *r;
}

// T-272: the uuid check before the open reads what the source will use
static void test_uuid_check(const std::shared_ptr<datasource_tracker>& dst) {
    const std::string held{"CCCCCCCC-0000-0000-0000-0000000000F1"};

    const auto first = open_source(dst, "uuidhold:type=rdtest,name=uh,uuid=" + held);
    messages.collect();
    CHECK(first.success);

    // Refused by the check, before the open; a source opened and then refused at the merge
    // says "another datasource already uses UUID" instead
    const auto refused = [](const open_result& r) {
        return !r.success && r.reason.find("was not opened") != std::string::npos;
    };

    // The last uuid is the one the source takes
    const auto dup = open_source(dst, "uuiddup:type=rdtest,uuid=CCCCCCCC-0000-0000-0000-0000000000F2,uuid=" + held);
    messages.collect();
    CHECK(refused(dup));

    const auto upper = open_source(dst, "uuidup:type=rdtest,UUID=" + held);
    messages.collect();
    CHECK(refused(upper));

    const auto mixed = open_source(dst, "uuidmix:type=rdtest,Uuid=" + held);
    messages.collect();
    CHECK(refused(mixed));

    // A uuid repeated with the free one last opens, as the source uses the free one
    const auto free_last = open_source(dst, "uuidfree:type=rdtest,uuid=" + held + ",uuid=CCCCCCCC-0000-0000-0000-0000000000F3");
    messages.collect();
    CHECK(free_last.success);
    CHECK(free_last.ds != nullptr &&
            free_last.ds->get_source_uuid() == uuid("CCCCCCCC-0000-0000-0000-0000000000F3"));

    // The type in any case, the last one winning, as for every other option
    const auto utype = open_source(dst, "utype0:TYPE=rdtest,name=ut0");
    messages.collect();
    CHECK(utype.success);

    const auto ltype = open_source(dst, "utype1:type=nosuch,Type=rdtest,name=ut1");
    messages.collect();
    CHECK(ltype.success);
}

// T-273: the GPS definition the API serves is redacted; the GPS keeps the full one to reopen
static void test_gps_redaction(const std::shared_ptr<gps_tracker>& gpstracker) {
    const std::string def{"rdtest:name=gsec,password=hunter2,api_key=k3y,uri=tcp://user:pw@192.0.2.1:2947/x"};
    auto g = gpstracker->create_gps(def);
    messages.collect();
    CHECK(g != nullptr);

    if (g == nullptr)
        return;

    const auto j = strict_json(g);
    CHECK(j.has_value());

    if (!j.has_value())
        return;

    const auto f = j->find("kismet.gps.definition");
    CHECK(f != j->end() && f->is_string());

    if (f == j->end() || !f->is_string())
        return;

    const auto& served = f->get_ref<const std::string&>();
    CHECK(served == "rdtest:name=gsec,password=<redacted>,api_key=<redacted>,uri=tcp://<redacted>@192.0.2.1:2947/x");
    CHECK(served.find("hunter2") == std::string::npos && served.find("k3y") == std::string::npos &&
            served.find("pw") == std::string::npos);
    CHECK(g->get_gps_definition() == def);
}

// T-277: hostile names from definitions
static void test_hostile_names(const std::shared_ptr<datasource_tracker>& dst,
        const std::shared_ptr<gps_tracker>& gpstracker) {
    const std::vector<std::string> hostile{
        "inv\xff\xfe", "ls\xe2\x80\xa8sep", "ps\xe2\x80\xa9", "ctl\x01\x1b[31m", "nul" + std::string(1, '\0') + "x",
        "ovl\xc0\x80", "e0\xe0\x80\xaf", "big\xf4\x90\x80\x80", "f5\xf5\x80\x80\x80", "bidi\xe2\x80\xae", "del\x7f",
        "c1\xc2\x85", "cut\xe2\x82",
    };

    unsigned int n = 0;

    for (const auto& h : hostile) {
        const auto r = open_source(dst, fmt::format("hostile{}:type=rdtest,name={}", n, h));
        CHECK(printable_messages(messages.collect()));
        CHECK(r.success && r.ds != nullptr);

        if (r.ds != nullptr) {
            CHECK(strict_json(r.ds).has_value());
            CHECK(is_printable_utf8(r.ds->get_source_name()));
        }

        // A hostile type and a hostile interface that has to be probed: the reasons and
        // messages stay printable
        const auto t = open_source(dst, fmt::format("hostiletype{}:type={}", n, h));
        CHECK(!t.success && is_printable_utf8(t.reason));
        CHECK(printable_messages(messages.collect()));

        const auto p = open_source(dst, h + ",x");
        CHECK(!p.success);
        CHECK(printable_messages(messages.collect()));

        const auto q = open_source(dst, h);
        CHECK(!q.success && is_printable_utf8(q.reason));
        CHECK(printable_messages(messages.collect()));

        auto g = gpstracker->create_gps(fmt::format("rdtest:name={},password={}", h, h));
        CHECK(printable_messages(messages.collect()));
        CHECK(g != nullptr);

        if (g != nullptr) {
            CHECK(strict_json(g).has_value());
            CHECK(is_printable_utf8(g->get_gps_name()));
        }

        CHECK(gpstracker->create_gps(h + ":name=x") == nullptr);
        CHECK(printable_messages(messages.collect()));

        n++;
    }

    // Printable names, quotes and backslashes included, are kept as written
    const auto plain = open_source(dst, "plain0:type=rdtest,name=caf\xc3\xa9 \\q\xe2\x82\xac");
    messages.collect();
    CHECK(plain.ds != nullptr && plain.ds->get_source_name() == "caf\xc3\xa9 \\q\xe2\x82\xac");
}

// Bytes the API can't serve as they are, or that hide text
static const std::vector<std::string> hostile_text{
    "inv\xff\xfe", "ls\xe2\x80\xa8sep", "ctl\x01\x1b[31m", "nul" + std::string(1, '\0') + "x", "ovl\xc0\x80",
    "big\xf4\x90\x80\x80", "bidi\xe2\x80\xae", "del\x7f", "cut\xe2\x82",
};

// Names set outside a definition: the scan report and ADSB proxy REST handlers and remote
// peers call set_source_name with what the client sent
static void test_name_setters(const std::shared_ptr<datasource_tracker>& dst) {
    const auto r = open_source(dst, "namesetter:type=rdtest,name=ns");
    messages.collect();
    CHECK(r.success && r.ds != nullptr);

    if (r.ds == nullptr)
        return;

    for (const auto& h : hostile_text) {
        r.ds->set_source_name(h);
        CHECK(strict_json(r.ds).has_value());
        CHECK(r.ds->get_source_name() == munge_to_display(h, h.size()));
    }

    r.ds->set_source_name("caf\xc3\xa9 \\q\"");
    CHECK(r.ds->get_source_name() == "caf\xc3\xa9 \\q\"");
}

// The interface from a definition with no name=, and the one a capture tool reports: the API
// gets them displayed, the source keeps opening with the raw text
static void test_hostile_interface(const std::shared_ptr<datasource_tracker>& dst) {
    unsigned int n = 0;

    for (const auto& h : hostile_text) {
        const auto iface = fmt::format("if{}{}", n++, h);
        const auto r = open_source(dst, iface + ":type=rdtest");
        CHECK(printable_messages(messages.collect()));
        CHECK(r.success && r.ds != nullptr);

        if (r.ds == nullptr)
            continue;

        CHECK(strict_json(r.ds).has_value());
        CHECK(r.ds->get_source_interface() == munge_to_display(iface, iface.size()));
        CHECK(r.ds->get_source_name() == r.ds->get_source_interface());
        CHECK(r.ds->get_source_definition().compare(0, iface.size() + 1, iface + ":") == 0);
        CHECK(r.ds->get_source_interface_raw() == iface); // raw getters

        const auto capif = "cap" + h;
        std::static_pointer_cast<rd_datasource>(r.ds)->set_capif(capif);
        CHECK(strict_json(r.ds).has_value());
        CHECK(r.ds->get_source_cap_interface() == munge_to_display(capif, capif.size()));
        CHECK(r.ds->get_source_cap_interface_raw() == capif); // raw getters
    }

    // Printable interfaces are kept as written
    const auto plain = open_source(dst, "wlan\xc3\xa9\\x:type=rdtest");
    messages.collect();
    CHECK(plain.ds != nullptr && plain.ds->get_source_interface() == "wlan\xc3\xa9\\x");
}

// The tcp and gpsd drivers name their host and port in messages; serial opens on the io
// threads, which don't run here (the live test covers it)
static void test_gps_driver_messages(const std::shared_ptr<gps_tracker>& gpstracker) {
    unsigned int n = 0;

    for (const auto& h : hostile_text) {
        for (const auto type : {"tcp", "gpsd"}) {
            auto g = gpstracker->create_gps(fmt::format("{}:name=drv{},host=user:hunter2@{},port=29{}", type, n++, h, h));
            const auto m = messages.collect();
            CHECK(g != nullptr);
            CHECK(printable_messages(m));
            CHECK(std::any_of(m.begin(), m.end(), [](const std::string& s) {
                        return s.find("Connecting to") != std::string::npos &&
                            s.find("<redacted>@") != std::string::npos; }));
            CHECK(std::none_of(m.begin(), m.end(), [](const std::string& s) {
                        return s.find("hunter2") != std::string::npos; }));

            if (g != nullptr) {
                const auto j = strict_json(g);
                CHECK(j.has_value() && j->dump().find("hunter2") == std::string::npos);
                g->close_gps();
            }
        }
    }
}

// The GPS UUID with no uuid= is master's adler32 of the server name and the definition, with
// secrets taken out: unchanged for every definition without one, and the same for definitions
// differing only in a secret
static std::string master_gps_uuid(const std::string& in_definition) {
    const auto id = Globalreg::globalreg->servername + in_definition;
    return fmt::format("{:08X}-0000-0000-0000-0000{:08X}",
            adler32_checksum("kismet_gps", strlen("kismet_gps")) & 0xFFFFFFFF,
            adler32_checksum(id.c_str(), id.length()) & 0xFFFFFFFF);
}

static std::string gps_uuid(const std::shared_ptr<gps_tracker>& gpstracker, const std::string& in_definition) {
    auto g = gpstracker->create_gps(in_definition);
    messages.collect();
    const auto r = g == nullptr ? std::string{"null"} : g->get_gps_uuid().uuid_to_string();
    drop_gps(gpstracker, g);
    return r;
}

static void test_gps_uuid(const std::vector<std::string>& corpus, const std::shared_ptr<gps_tracker>& gpstracker) {
    // Known UUIDs from a build of 653555f50
    CHECK(gps_uuid(gpstracker, "rdtest:name=u0") == "17180436-0000-0000-0000-00002A470553");
    CHECK(gps_uuid(gpstracker, "rdtest:name=u1,host=192.0.2.1,port=2947") == "17180436-0000-0000-0000-00000BDC0C38");
    CHECK(gps_uuid(gpstracker, "rdtest:name=u2,f=\"a,b\",c,uri=tcp://192.0.2.1/p,keyword=k") ==
            "17180436-0000-0000-0000-000005FD11AF");
    CHECK(gps_uuid(gpstracker, "rdtest") == "17180436-0000-0000-0000-000008F90296");

    // Every corpus line without a secret, through the real open
    unsigned int checked = 0;

    for (const auto& l : corpus) {
        if (str_lower(l).find("uuid") != std::string::npos || config_definition_secrets_redacted(l) != l)
            continue;

        const auto typed = with_header("rdtest", l);
        auto g = gpstracker->create_gps(typed);
        messages.collect();

        if (g == nullptr)
            continue;

        CHECK(g->get_gps_uuid().uuid_to_string() == master_gps_uuid(typed));
        drop_gps(gpstracker, g);
        checked++;
    }

    CHECK(checked > 20);

    // Only the secret differs: one UUID
    const auto a = gps_uuid(gpstracker, "rdtest:name=s0,password=one,uri=tcp://u:p@192.0.2.1/");
    CHECK(a != "null");
    CHECK(a == gps_uuid(gpstracker, "rdtest:name=s0,password=\"t,w,o\",uri=tcp://v:q@192.0.2.1/"));
    CHECK(a == gps_uuid(gpstracker, "rdtest:name=s0,password=one,uri=tcp://u:a://b@192.0.2.1/"));
    CHECK(a != gps_uuid(gpstracker, "rdtest:name=s0,password=one,uri=tcp://u:p@192.0.2.2/"));
    CHECK(a != master_gps_uuid("rdtest:name=s0,password=one,uri=tcp://u:p@192.0.2.1/"));
}

// One GPS per UUID: a definition whose UUID (uuid= or derived) is in use is refused with a
// message naming both GPS as displayed, never a definition, and nothing is added
static void test_gps_duplicates(const std::shared_ptr<gps_tracker>& gpstracker) {
    using result = gps_tracker::create_result;

    auto create = [&](const std::string& in_def, result& out_result) {
        auto g = gpstracker->create_gps(in_def, out_result);
        return std::make_pair(g, messages.collect());
    };

    auto refused = [&](const std::string& in_first, const std::string& in_second, const std::string& in_shown) {
        auto r = result::failed;
        const auto [a, am] = create(in_first, r);
        CHECK_IN(a != nullptr && r == result::ok, in_first);

        if (a == nullptr)
            return;

        const auto [b, bm] = create(in_second, r);
        const auto u = a->get_gps_uuid().uuid_to_string();
        const auto expect = fmt::format("GPSTRACKER - Not adding GPS '{}': GPS '{}' already uses its UUID {}.",
                in_shown, a->get_gps_name(), u);

        CHECK_IN(b == nullptr && r == result::duplicate_uuid, in_second);
        CHECK_IN(bm.size() == 1 && bm[0].compare(0, expect.size(), expect) == 0, in_second);
        CHECK_IN(printable_messages(bm), in_second);
        CHECK_IN(std::none_of(bm.begin(), bm.end(), [](const std::string& s) {
                    return s.find("hunter2") != std::string::npos || s.find("other22") != std::string::npos ||
                        s.find("192.0.2") != std::string::npos; }), in_second);
        CHECK_IN(gpstracker->find_gps(a->get_gps_uuid()) == a, in_second);

        // Once the first is gone the second opens
        drop_gps(gpstracker, a);
        CHECK_IN(gpstracker->find_gps(a->get_gps_uuid()) == nullptr, in_second);
        const auto [c, cm] = create(in_second, r);
        CHECK_IN(c != nullptr && r == result::ok && c->get_gps_uuid() == a->get_gps_uuid(), in_second);
        drop_gps(gpstracker, c);
    };

    // The same definition twice
    refused("rdtest:name=dup0,host=192.0.2.1", "rdtest:name=dup0,host=192.0.2.1", "dup0");
    // Differing only in a password, or in user:password@
    refused("rdtest:name=dup1,password=hunter2", "rdtest:name=dup1,password=other22", "dup1");
    refused("rdtest:name=dup2,uri=tcp://user:hunter2@192.0.2.1/", "rdtest:name=dup2,uri=tcp://user:other22@192.0.2.1/",
            "dup2");
    refused("rdtest:name=dup3,host=user:hunter2@192.0.2.1", "rdtest:name=dup3,host=user:other22@192.0.2.1", "dup3");
    refused("rdtest://user:p=hunter2@192.0.2.1:2947", "rdtest://user:p=other22@192.0.2.1:2947", "rdgps");
    refused("rdtest:name=dup7,uri=tcp://user:p,hunter2@192.0.2.1", "rdtest:name=dup7,uri=tcp://user:p,other22@192.0.2.1",
            "dup7");
    // An explicit duplicate uuid=, in any case, and a uuid= equal to a derived UUID
    refused("rdtest:name=dup4,uuid=EEEEEEEE-0000-0000-0000-000000000001",
            "rdtest:name=dup4b,uuid=eeeeeeee-0000-0000-0000-000000000001", "dup4b");
    refused("rdtest:name=dup5", "rdtest:name=dup5b,uuid=" + gps_uuid(gpstracker, "rdtest:name=dup5"), "dup5b");
    // No name: the default; a hostile one shown displayed
    refused("rdtest:password=hunter2", "rdtest:password=other22", "rdgps");
    refused("rdtest:name=dup6\x01\xff,password=hunter2", "rdtest:name=dup6\x01\xff,password=other22",
            "dup6\\u0001\\xFF");

    // Distinct definitions both open, each with its own UUID
    for (const auto& [first, second] : std::vector<std::pair<std::string, std::string>>{
            {"rdtest:name=dist0,password=hunter2", "rdtest:name=dist1,password=hunter2"},
            {"rdtest:name=dist2,host=192.0.2.1", "rdtest:name=dist2,host=192.0.2.2"},
            {"rdtest:name=dist3,uri=tcp://u:p@192.0.2.1/", "rdtest:name=dist3,uri=tcp://u:p@192.0.2.1/x"},
            {"rdtest:name=dist4,uuid=EEEEEEEE-0000-0000-0000-000000000002",
                "rdtest:name=dist4,uuid=EEEEEEEE-0000-0000-0000-000000000003"}}) {
        auto r1 = result::failed;
        auto r2 = result::failed;
        const auto [a, am] = create(first, r1);
        const auto [b, bm] = create(second, r2);

        CHECK_IN(a != nullptr && r1 == result::ok, first);
        CHECK_IN(b != nullptr && r2 == result::ok, second);
        CHECK_IN(a == nullptr || b == nullptr || a->get_gps_uuid() != b->get_gps_uuid(), second);
        drop_gps(gpstracker, a);
        drop_gps(gpstracker, b);
    }

    // Other refusals aren't duplicates
    auto r = result::ok;
    CHECK(create("nosuchtype:name=x", r).first == nullptr && r == result::failed);
}

static std::shared_ptr<kis_gps> passive_gps(const open_result& in_r) {
    auto p = std::dynamic_pointer_cast<rd_passive_datasource>(in_r.ds);
    return p == nullptr ? nullptr : p->gps();
}

// T-277, T-410: a new meta GPS is built from the metagps name, so only kis_gps::valid_name names
// create one, and both sources naming one find the same meta GPS.  Any other name not already a
// GPS refuses the source, with the reason in its record, and creates no GPS: bytes that are
// escaped for display, quoted commas that would add uuid= or priority= to the definition,
// spaces, ':' and '=', a name over 64.  A GPS that exists is found whatever its name.
static void test_metagps_names(const std::shared_ptr<datasource_tracker>& dst,
        const std::shared_ptr<gps_tracker>& gpstracker) {
    const std::string longest(64, 'm');
    const std::vector<std::string> good{"mplain", "m-1.a_B", longest};

    unsigned int n = 0;

    for (const auto& m : good) {
        const auto a = open_source(dst, fmt::format("metaa{}:type=rdpassive,metagps={}", n, m));
        const auto b = open_source(dst, fmt::format("metab{}:type=rdpassive,metagps={}", n, m));
        CHECK(printable_messages(messages.collect()));
        CHECK(a.success && b.success);

        const auto ga = passive_gps(a);
        CHECK(ga != nullptr && ga == passive_gps(b));
        CHECK(ga != nullptr && ga == gpstracker->find_gps_by_name(m));
        CHECK(gpstracker->find_gps_by_name(m + "1") == nullptr);

        n++;
    }

    const uuid injected{"00000000-0000-0000-0000-00000000A410"};
    const std::vector<std::pair<std::string, std::string>> bad{
        {"mctl\x01", "mctl\x01"}, {"minv\xff", "minv\xff"}, {"mls\xe2\x80\xa8", "mls\xe2\x80\xa8"},
        {"\"minj,uuid=00000000-0000-0000-0000-00000000A410,priority=99\"", "minj"},
        {"\"minq,uuid=00000000-0000-0000-0000-00000000A410\",reconnect=false", "minq"},
        {"\"msp ace\"", "msp ace"}, {"m:colon", "m:colon"}, {"m=eq", "m=eq"},
        {longest + "m", longest + "m"}};

    n = 0;

    for (const auto& [opt, name] : bad) {
        const auto u = uuid(fmt::format("DDDDDDDD-0000-0000-0000-0000000004{:02X}", n));
        const auto r = open_source(dst, fmt::format("metabad{}:type=rdpassive,uuid={},metagps={}",
                    n, u.uuid_to_string(), opt));
        CHECK(printable_messages(messages.collect()));
        CHECK(!r.success && r.reason.find("metagps= is not a usable GPS name") != std::string::npos);
        CHECK(passive_gps(r) == nullptr);
        CHECK(gpstracker->find_gps_by_name(name) == nullptr);
        CHECK(gpstracker->find_gps(injected) == nullptr);

        // The source record says why
        const auto ds = dst->find_datasource(u);
        CHECK(ds != nullptr && !ds->get_source_running() && ds->get_source_error() &&
                ds->get_source_error_reason() == kis_datasource::metagps_refused);

        n++;
    }

    // An empty value isn't kept as an option, so the source opens without a meta GPS
    const auto empty = open_source(dst, "metaempty:type=rdpassive,metagps=");
    CHECK(printable_messages(messages.collect()));
    CHECK(empty.success && passive_gps(empty) == nullptr);

    // A GPS that exists may be named whatever its name; nothing is built from the name
    const auto truck = gpstracker->create_gps("rdtest:name=\"Truck GPS\"");
    messages.collect();
    CHECK(truck != nullptr && gpstracker->find_gps_by_name("Truck GPS") == truck);

    const auto ta = open_source(dst, "metatruck:type=rdpassive,metagps=\"Truck GPS\"");
    CHECK(printable_messages(messages.collect()));
    CHECK(ta.success && truck != nullptr && passive_gps(ta) == truck);
}

// The tracker's own mutex, held to line up attaches that run at once
struct gps_tracker_peek : public gps_tracker {
    static kis_mutex& mutex(gps_tracker& in_tracker) {
        return in_tracker.*(&gps_tracker_peek::gpsmanager_mutex);
    }
};

// T-420: two sources opening at once with the same new metagps= name both get the one meta GPS
// of that name.  The tracker's mutex is held while both opens start, so both look the name up
// at once.  On 174d88a21 a lookup and the create were two lock holds: when the second source's
// lookup fell between the first's, its create found the UUID in use and the source opened with
// no GPS.  That window is a few instructions wide and this never hit it there (80 rounds); it
// guards the single hold, and gives TSan both opens at once.
static void test_metagps_concurrent(const std::shared_ptr<datasource_tracker>& dst,
        const std::shared_ptr<gps_tracker>& gpstracker) {
    constexpr unsigned int rounds = 40;
    unsigned int split = 0;

    for (unsigned int n = 0; n < rounds; n++) {
        const auto name = fmt::format("mrace{}", n);
        open_result a, b;

        {
            kis_unique_lock<kis_mutex> hold(gps_tracker_peek::mutex(*gpstracker), "readers_test metagps race");

            std::thread ta([&]() { a = open_source(dst, fmt::format("mracea{}:type=rdpassive,metagps={}", n, name)); });
            std::thread tb([&]() { b = open_source(dst, fmt::format("mraceb{}:type=rdpassive,metagps={}", n, name)); });

            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            hold.unlock();

            ta.join();
            tb.join();
        }

        const auto ga = passive_gps(a);
        const auto gb = passive_gps(b);
        const bool ok = a.success && b.success && ga != nullptr && ga == gb &&
            ga == gpstracker->find_gps_by_name(name) && gpstracker->find_gps_by_name(name + "1") == nullptr;

        if (!ok)
            split++;
    }

    messages.collect();

    if (split != 0)
        fprintf(stderr, "metagps race: %u of %u rounds gave the two sources different GPSes or none\n", split, rounds);
    CHECK(split == 0);
}

// T-420: a meta GPS that can't be created refuses the source with the reason, instead of opening
// it with no GPS and no word why.  Another GPS holding the UUID the meta GPS would get is one
// way it fails.
static void test_metagps_create_failure(const std::shared_ptr<datasource_tracker>& dst,
        const std::shared_ptr<gps_tracker>& gpstracker) {
    const auto mu = kis_gps::definition_uuid("meta:name=mdup", "");
    CHECK(mu.has_value());
    if (!mu.has_value())
        return;

    const auto holder = gpstracker->create_gps(fmt::format("rdtest:name=mdupholder,uuid={}", mu->uuid_to_string()));
    messages.collect();
    CHECK(holder != nullptr);

    const uuid u{"DDDDDDDD-0000-0000-0000-000000000420"};
    const auto r = open_source(dst, fmt::format("mdupsrc:type=rdpassive,uuid={},metagps=mdup", u.uuid_to_string()));
    CHECK(printable_messages(messages.collect()));
    CHECK(!r.success && r.reason.find("metagps= GPS 'mdup' could not be created") != std::string::npos);
    CHECK(r.reason.find("already uses its UUID") != std::string::npos);
    CHECK(passive_gps(r) == nullptr);
    CHECK(gpstracker->find_gps_by_name("mdup") == nullptr);

    const auto ds = dst->find_datasource(u);
    CHECK(ds != nullptr && !ds->get_source_running() && ds->get_source_error() &&
            ds->get_source_error_reason() == r.reason);

    drop_gps(gpstracker, holder);
}

#ifdef HAVE_LIBMOSQUITTO
// An MQTT source opened without a callback, as a reopen can be
class mqtt_peek : public kis_datasource_mqtt {
public:
    using kis_datasource_mqtt::kis_datasource_mqtt;

    void open(const std::string& in_definition) {
        open_interface(in_definition, 0, nullptr);
    }

    // The open went on to start the broker connection
    bool connecting() {
        kis_lock_guard<kis_mutex> lk(ext_mutex, "readers_test mqtt connecting");
        return thread_started_;
    }

    std::shared_ptr<kis_gps> gps() {
        return get_device_gps();
    }
};

// T-420: every check of an MQTT definition stops the open when there is no callback, as it does
// with one; on 174d88a21 the open went on with the invalid definition and connected.
static void test_mqtt_null_callback(const std::shared_ptr<gps_tracker>& gpstracker) {
    const auto builder = std::make_shared<datasource_mqtt_builder>();

    // Port 1 on loopback refuses at once, should an open go on to connect
    const std::string base = "mqtt:host=127.0.0.1,port=1,topic=t,mapping=m";
    const std::vector<std::pair<std::string, std::string>> bad{
        {"mqtt:port=1,topic=t,mapping=m", "Missing 'host' option"},
        {"mqtt:host=127.0.0.1,port=x,topic=t,mapping=m", "Invalid 'port' option"},
        {"mqtt:host=127.0.0.1,port=1,mapping=m", "Missing 'topic' option"},
        {"mqtt:host=127.0.0.1,port=1,topic=t", "Missing 'mapping' option"},
        {base + ",frequency=x", "Invalid 'frequency' option"},
        {base + ",tls_psk=00,tls_certfile=/nonexistent/c.pem", "Can not combine 'tls_psk' and 'tls_certfile' mqtt options"},
        {base + ",tls_keyfile=/nonexistent/k.pem", "'tls_keyfile' requires 'tls_certfile' mqtt option"},
        {base + ",user=u", "'user' requires 'password' mqtt option"},
        {base + ",user=u,password=p", "MQTT logins require TLS"},
        {base + ",tls_ca_file=/nonexistent/ca.pem", "error configuring TLS"},
        {base + ",metagps=\"mq,uuid=00000000-0000-0000-0000-00000000A420\"", kis_datasource::metagps_refused},
    };

    for (const auto& [def, reason] : bad) {
        auto ds = std::make_shared<mqtt_peek>(builder);
        ds->open(def);

        CHECK_IN(!ds->get_source_running() && ds->get_source_error() && ds->get_source_error_reason() == reason, def);
        CHECK_IN(!ds->connecting(), def);
    }

    // A meta GPS that can't be created stops it too
    const auto mu = kis_gps::definition_uuid("meta:name=mqdup", "");
    const auto holder = mu.has_value() ?
        gpstracker->create_gps(fmt::format("rdtest:name=mqdupholder,uuid={}", mu->uuid_to_string())) : nullptr;
    CHECK(holder != nullptr);

    auto ds = std::make_shared<mqtt_peek>(builder);
    ds->open(base + ",metagps=mqdup");
    CHECK(!ds->get_source_running() && ds->get_source_error() &&
            ds->get_source_error_reason().find("metagps= GPS 'mqdup' could not be created") == 0);
    CHECK(!ds->connecting() && ds->gps() == nullptr);
    CHECK(gpstracker->find_gps_by_name("mqdup") == nullptr);

    drop_gps(gpstracker, holder);
    CHECK(printable_messages(messages.collect()));
}
#endif

static size_t count_starting(const std::vector<std::string>& in_msgs, const std::string& in_prefix) {
    return static_cast<size_t>(std::count_if(in_msgs.begin(), in_msgs.end(),
                [&](const std::string& m) { return m.find(in_prefix) == 0; }));
}

static bool any_holds(const std::vector<std::string>& in_msgs, const std::string& in_text) {
    return std::any_of(in_msgs.begin(), in_msgs.end(), [&](const std::string& m) { return m.find(in_text) != std::string::npos; });
}

// T-371: open_datasource warns once about a value with unquoted commas, before the type is
// read, and holds back repeats of it; a definition without one gets no warning; the warning
// and the stored definition never show a secret
static void test_stray_warnings(const std::shared_ptr<datasource_tracker>& dst) {
    messages.collect();

    // A swallowed type=: explained before the probe it causes
    open_source(dst, "stray0:protocols=3,19,type=rdtest,name=s0");
    auto m = messages.collect();
    const std::string w0 = "Source 's0': '19' after protocols= has no '=', so Kismet read '19,type' as one option name "
        "and type= was not set; quote a value that holds commas, as protocols=\"3,19\"; on a command line, put the "
        "whole definition in single quotes";
    CHECK(count_starting(m, w0) == 1);
    CHECK(!m.empty() && m[0] == w0);
    CHECK(any_holds(m, "Probing interface 'stray0'"));

    // Again, as a config source's probe retry or the API would: held back
    open_source(dst, "stray0:protocols=3,19,type=rdtest,name=s0");
    open_source(dst, "stray0:protocols=3,19,type=rdtest,name=s0");
    m = messages.collect();
    CHECK(count_starting(m, "Source 's0'") == 0);

    // A trailing list on a source that opens
    const auto r1 = open_source(dst, "stray1:type=rdtest,name=s1,channels=1,6,11");
    m = messages.collect();
    CHECK(r1.success);
    CHECK(count_starting(m, "Source 's1': '6' and '11' after channels= have no '=' and were ignored; quote a value "
                "that holds commas, as channels=\"1,6,11\"") == 1);
    CHECK(printable_messages(m));

    // Quoted, and without a list: nothing
    const auto r2 = open_source(dst, "stray2:type=rdtest,name=s2,channels=\"1,6,11\"");
    const auto r3 = open_source(dst, "stray3:type=rdtest,name=s3,channel=6");
    m = messages.collect();
    CHECK(r2.success && r3.success);
    CHECK(count_starting(m, "Source 's2'") == 0 && count_starting(m, "Source 's3'") == 0);
    CHECK(!any_holds(m, "has no '='"));

    // Secrets: neither the key after a stray nor the tail of a password shows
    const auto r4 = open_source(dst, "stray4:type=rdtest,name=s4,protocols=3,19,key=SECRETX");
    const auto r5 = open_source(dst, "stray5:type=rdtest,name=s5,password=SECRETA,SECRETB,channel=1");
    const auto r6 = open_source(dst, "stray6:type=rdtest,name=s6,password=SECRETA,SECRETB");
    m = messages.collect();
    CHECK(r4.success && r5.success && r6.success);
    CHECK(count_starting(m, "Source 's4': '19' after protocols=") == 1);
    CHECK(count_starting(m, "Source 's5': <not shown> after password=") == 1);
    CHECK(count_starting(m, "Source 's6': <not shown> after password=") == 1);
    CHECK(!any_holds(m, "SECRET"));

    for (const auto& r : {r4, r5, r6}) {
        if (r.ds == nullptr)
            continue;

        CHECK(r.ds->get_source_definition_redacted().find("SECRET") == std::string::npos);
        const auto j = strict_json(r.ds);
        CHECK(j.has_value() && j->dump().find("SECRET") == std::string::npos);
    }

    // Hostile stray text is never echoed, and the line stays printable
    open_source(dst, "stray7:type=rdtest,name=s7,channels=1,\x01\x1b[31m,inv\xff,ls\xe2\x80\xa8x,\"q\"");
    m = messages.collect();
    CHECK(printable_messages(m));
    CHECK(count_starting(m, "Source 's7': <not shown>, <not shown>, <not shown> and <not shown> after channels=") == 1);

    // T-403: spaces around an option name are named, and never hide a secret value
    const auto r8 = open_source(dst, "stray8:type=rdtest,name=s8, key=SECRETX");
    m = messages.collect();
    CHECK(r8.success);
    CHECK(count_starting(m, "Source 's8': option name 'key' has spaces around it, so key= was not set; remove the "
                "spaces") == 1);
    CHECK(!any_holds(m, "SECRET"));

    if (r8.ds != nullptr) {
        CHECK(r8.ds->get_source_definition_redacted() == "stray8: key=<redacted>,name=s8,type=rdtest");
        const auto j = strict_json(r8.ds);
        CHECK(j.has_value() && j->dump().find("SECRET") == std::string::npos);
    }

    // T-402: user:pass@host cut short by an unquoted comma
    const auto r9 = open_source(dst, "stray9:type=rdtest,name=s9,host=user:SECRETP,SECRETS@192.0.2.1");
    m = messages.collect();
    CHECK(r9.success);
    // Nothing before the last '@' of userinfo is echoed, the option name included
    CHECK(count_starting(m, "Source 's9': <not shown> after <not shown>= has no '=' and was ignored") == 1);
    CHECK(!any_holds(m, "SECRET"));

    if (r9.ds != nullptr) {
        // Written back from the options, which lost the stray that bounded the userinfo
        CHECK(r9.ds->get_source_definition_redacted() == "stray9:host=<redacted>@192.0.2.1,name=s9,type=rdtest");
        CHECK(r9.ds->get_source_definition() == "stray9:host=user:SECRETP,name=s9,type=rdtest");
        const auto j = strict_json(r9.ds);
        CHECK(j.has_value() && j->dump().find("SECRET") == std::string::npos);
    }

    // Re-opened from the definition Kismet wrote back, which has lost the stray: as the error
    // timer's retry (generate_source_definition) and the tracker's re-open (get_source_definition)
    // do.  The redaction of the first parse carries over (fix round 1).
    const auto r10 = open_source(dst, "stray10:type=rdpassive,name=s10,host=user:SECRETP,SECRETS@192.0.2.1");
    messages.collect();
    CHECK(r10.success && r10.ds != nullptr);

    if (r10.ds != nullptr) {
        const std::string expect{"stray10:host=<redacted>@192.0.2.1,name=s10,type=rdpassive"};
        CHECK(r10.ds->get_source_definition_redacted() == expect);

        for (int n = 0; n < 2; n++) {
            auto done = std::make_shared<std::promise<bool>>();
            auto ft = done->get_future();
            r10.ds->open_interface(r10.ds->get_source_definition(), 0,
                    [done](unsigned int, bool ok, std::string) { done->set_value(ok); });
            CHECK(ft.wait_for(std::chrono::seconds(10)) == std::future_status::ready && ft.get());
            messages.collect();

            CHECK(r10.ds->get_source_definition() == "stray10:host=user:SECRETP,name=s10,type=rdpassive");
            CHECK(r10.ds->get_source_definition_redacted() == expect);
            const auto j = strict_json(r10.ds);
            CHECK(j.has_value() && j->dump().find("SECRET") == std::string::npos);
        }

        // The error line names the definition
        r10.ds->handle_error("readers test error");
        m = messages.collect();
        CHECK(any_holds(m, "readers test error") && any_holds(m, "host=<redacted>@192.0.2.1"));
        CHECK(!any_holds(m, "SECRET"));

        // Published before (or without) a parse, as open_interface, probe_interface, the MQTT
        // source and connect_remote do
        const auto p = std::dynamic_pointer_cast<rd_passive_datasource>(r10.ds);
        CHECK(p != nullptr);

        if (p != nullptr) {
            p->publish_definition(r10.ds->get_source_definition());
            CHECK(r10.ds->get_source_definition_redacted() == expect);

            // A changed value isn't the one redacted before, so it shows as any value does
            p->publish_definition("stray10:host=other,name=s10,type=rdpassive");
            CHECK(r10.ds->get_source_definition_redacted() == "stray10:host=other,name=s10,type=rdpassive");
        }
    }
}

// T-404: a GPS definition from the config or the API with strays or spaced option names is
// warned about once, without secrets; the drivers' host messages and the definition the API
// serves don't show userinfo cut short by an unquoted comma (T-402)
static void test_gps_stray_warnings(const std::vector<std::string>& in_startup, const std::shared_ptr<gps_tracker>& gpstracker) {
    // From the config, before the type is looked up
    CHECK(count_starting(in_startup, "GPS 'cfg': <not shown> after <not shown>= has no '=', so Kismet read '<not shown>' "
                "as one option name and the option after it was not set; quote a value that holds commas; option name "
                "'port' has spaces around it, so port= was not set; remove the spaces") == 1);
    CHECK(any_holds(in_startup, "Failed to find driver for gps type 'nosuchgps'"));
    CHECK(!any_holds(in_startup, "SECRET"));

    messages.collect();

    // As the API would: once, then held back; a definition without strays gets nothing
    const std::string def{"rdtest:name=gw,channels=1,6,11"};
    gpstracker->warn_definition_strays(def);
    auto m = messages.collect();
    CHECK(m.size() == 1 && count_starting(m, "GPS 'gw': '6' and '11' after channels= have no '=' and were ignored; "
                "quote a value that holds commas, as channels=\"1,6,11\"") == 1);
    CHECK(!any_holds(m, "single quotes"));

    gpstracker->warn_definition_strays(def);
    gpstracker->warn_definition_strays("rdtest:name=gq,channels=\"1,6,11\"");
    m = messages.collect();
    CHECK(m.empty());

    gpstracker->warn_definition_strays("rdtest:name=gs, password=SECRETA,SECRETB");
    m = messages.collect();
    CHECK(count_starting(m, "GPS 'gs': <not shown> after <not shown>=") == 1);
    CHECK(any_holds(m, "option name 'password' has spaces around it"));
    CHECK(!any_holds(m, "SECRET"));
    CHECK(printable_messages(m));

    // Driver host messages
    for (const auto type : {"tcp", "gpsd"}) {
        auto g = gpstracker->create_gps(fmt::format("{}:name=t402{},port=2999,host=user:SECRETP,SECRETS@192.0.2.1", type, type));
        m = messages.collect();
        CHECK(g != nullptr);
        CHECK(any_holds(m, "on <redacted>@192.0.2.1:2999"));
        CHECK(!any_holds(m, "SECRET"));

        if (g != nullptr) {
            const auto j = strict_json(g);
            CHECK(j.has_value() && j->dump().find("SECRET") == std::string::npos);
            g->close_gps();
            drop_gps(gpstracker, g);
        }
    }
}

int main(int argc, char **argv) {
    dump = argc > 1 && strcmp(argv[1], "--dump") == 0;

    Globalreg::globalreg = new global_registry;
    Globalreg::globalreg->kismet_config = new config_file;

#ifdef HAVE_LIBMOSQUITTO
    mosquitto_lib_init();
#endif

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
        fprintf(stderr, "could not create the server components the readers need\n");
        return 1;
    }

    messages.attach(eventbus);
    entrytracker->register_serializer("json", std::make_shared<json_adapter::serializer>());

    auto dst = datasource_tracker::create_dst();
    auto builder = std::make_shared<rd_datasource_builder>();
    dst->register_datasource(builder);
    dst->register_datasource(std::make_shared<rd_passive_builder>());

    // A GPS from the config with a stray and a spaced name, of a type that doesn't exist, so it
    // is only warned about (T-404)
    Globalreg::globalreg->kismet_config->set_opt("kismet.gps",
            "nosuchgps:name=cfg,host=user:SECRETP,SECRETS@192.0.2.1, port=1", 0);

    auto gpstracker = gps_tracker::create_gpsmanager();
    gpstracker->register_gps_builder(std::make_shared<rd_gps_builder>());

    Globalreg::globalreg->start_deferred();
    const auto startup_messages = messages.collect();

    const auto corpus = reader_corpus();

    test_redact(corpus);
    test_parse(corpus, builder);
    test_open(corpus, dst);
    test_gps(corpus, gpstracker);

    test_uuid_check(dst);
    test_gps_redaction(gpstracker);
    test_hostile_names(dst, gpstracker);
    test_metagps_names(dst, gpstracker);
    test_metagps_concurrent(dst, gpstracker);
    test_metagps_create_failure(dst, gpstracker);
#ifdef HAVE_LIBMOSQUITTO
    test_mqtt_null_callback(gpstracker);
#endif
    test_name_setters(dst);
    test_hostile_interface(dst);
    test_gps_driver_messages(gpstracker);
    test_gps_uuid(corpus, gpstracker);
    test_gps_duplicates(gpstracker);
    test_stray_warnings(dst);
    test_gps_stray_warnings(startup_messages, gpstracker);

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    fprintf(stderr, "definition readers tests passed: %zu corpus lines\n", corpus.size());
    return 0;
}
