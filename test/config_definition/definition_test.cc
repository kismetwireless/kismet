/* Tests for config_definition: a source or GPS line splits exactly as every reader splits
 * it today (header before the first ':', the rest through string_to_opts), line() gives the
 * input back byte for byte, and the three lookups match the util.h functions the readers use.
 *
 *   make test/config_definition/definition_test && test/config_definition/definition_test
 */

#include "config.h"

#include <cstdio>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "config_definition.h"
#include "util.h"

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

#define CHECK_IN(c, in) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed for '%s' (%zu bytes)\n", __FILE__, __LINE__, #c, \
                (in).size() > 80 ? "(long)" : std::string{in}.c_str(), (in).size()); \
        failures++; \
    } \
} while (0)

using vec = std::vector<std::string>;

// The lookups as master's util.cc wrote them, before the const overloads
static std::string ref_first(const std::string& in_key, std::vector<opt_pair> *in_vec,
        const std::string& dvalue) {
    for (auto x : *in_vec) {
        if (x.opt == in_key)
            return x.val;
    }

    return dvalue;
}

static vec ref_all(const std::string& in_key, std::vector<opt_pair> *in_vec) {
    std::string lkey = str_lower(in_key);
    vec ret;

    for (auto x : *in_vec) {
        if (x.opt == lkey)
            ret.push_back(x.val);
    }

    return ret;
}

// The map kis_datasource::parse_source_definition and kis_gps::open_gps build
static std::map<std::string, std::string> ref_map(const std::vector<opt_pair>& in_vec) {
    std::map<std::string, std::string> r;

    for (auto i = in_vec.begin(); i != in_vec.end(); ++i)
        r[str_lower((*i).opt)] = (*i).val;

    return r;
}

static bool same_elements(const std::vector<opt_pair>& a, const std::vector<opt_pair>& b) {
    if (a.size() != b.size())
        return false;

    for (size_t i = 0; i < a.size(); i++) {
        if (a[i].opt != b[i].opt || a[i].val != b[i].val || a[i].quoted != b[i].quoted)
            return false;
    }

    return true;
}

// Every property against a direct split of the same input
static void check_equivalent(const std::string& in) {
    const auto d = config_definition::from_line(in);

    CHECK_IN(d.line() == in, in);
    CHECK_IN(d.get_origin() == config_definition::origin::line, in);
    CHECK_IN(d.label().empty(), in);

    const auto cpos = in.find(':');
    std::vector<opt_pair> opts;

    if (cpos == std::string::npos) {
        CHECK_IN(d.header() == in, in);
        CHECK_IN(!d.has_options(), in);
        CHECK_IN(d.options_text().empty(), in);
    } else {
        CHECK_IN(d.header() == in.substr(0, cpos), in);
        CHECK_IN(d.has_options(), in);
        CHECK_IN(d.options_text() == in.substr(cpos + 1), in);
        string_to_opts(in.substr(cpos + 1, in.size() - cpos - 1), ",", &opts);
    }

    CHECK_IN(same_elements(d.elements(), opts), in);

    // Keys each reader looks up, every key present, and other cases of them
    std::set<std::string> keys{"", "type", "uuid", "name", "TYPE", "missing", "a,b", " a"};
    for (const auto& o : opts) {
        keys.insert(o.opt);
        keys.insert(str_lower(o.opt));
        keys.insert(str_upper(o.opt));
    }

    for (const auto& k : keys) {
        CHECK_IN(d.first(k) == ref_first(k, &opts, ""), k);
        CHECK_IN(d.first(k, "dfl") == ref_first(k, &opts, "dfl"), k);
        CHECK_IN(d.first(k, "dfl") == fetch_opt(k, &opts, "dfl"), k);
        CHECK_IN(d.all(k) == ref_all(k, &opts), k);
        CHECK_IN(d.all(k) == fetch_opt_vec(k, &opts), k);

        // last_wins is the map's value for the key in any case
        const auto m = ref_map(opts);
        const auto mi = m.find(str_lower(k));
        CHECK_IN(d.last_wins(k, "dfl") == (mi == m.end() ? "dfl" : mi->second), k);
    }

    CHECK_IN(d.last_wins_map() == ref_map(opts), in);

    // Redacted text is always printable
    CHECK_IN(is_printable_utf8(config_definition_redacted(in)), in);
}

// Each row of the tokenizer behavior table in the plan, plus edges
static const vec& corpus() {
    static const vec c{
        "wlan0",
        "wlan0:",
        "wlan0:a=1,b=2",
        "wlan0:a=1,a=2",
        "wlan0:f=\"x,y\"",
        "wlan0:f=a\"b\"c",
        "wlan0:a,b=1",
        "wlan0:a=,b=1",
        "wlan0:a=1,b=",
        "wlan0:a=1,b",
        "wlan0:Name=Mixed,NAME=Upper,name=lower",
        "wlan0: a = 1 , b=2 ",
        "wlan0:TYPE=linuxwifi,type=pcapfile",
        "wlan0:uuid=A,uuid=B",
        "a:b:c=d:e",
        ":",
        "::",
        ":a=1",
        "",
        "=",
        "a=b",
        ",",
        "wlan0:,,,",
        "wlan0:=,=,=",
        "wlan0:a=\"",
        "wlan0:a=\"\"",
        "wlan0:a=\"\",b=\"\"",
        "wlan0:\"a\"=1",
        "wlan0:a=\"1,2\"\"3,4\"",
        "wlan0:a=1,,b=2",
        "eth0.100:type=wired",
        "1-1.2:type=usbwifi",
        "rtl433-0:type=rtl433,channel=433.920MHz",
        "wlan0:name=outside,channel_hop=false,channels=\"1,6,11\"",
        "wlan0:channel_hop=true,channel_hoprate=5/sec,ht_channels=false,vht_channels=false",
        "/var/tmp/x.pcap:type=pcapfile,realtime=true,name=replay",
        "gpsd:host=localhost,port=2947,reconnect=true",
        "serial:device=/dev/ttyACM0,name=gps",
        "virtual:lat=-40.0,lon=-140.0,alt=0",
        "web",
        "meta:name=meta0",
        "tcp:host=192.0.2.1,port=4352",
        "wlan0:password=s3cret,key=\"a,b\"",
        "tab\there:a=1\tx",
        "cr\r:a=\r",
        "utf8-\xc3\xa9:n=\xe2\x82\xac",
        "bad-\xc0\x80:n=\xff\xfe\xf5\x80",
        std::string("nul\0in:a=\0b,c=d", 15),
        std::string("\0", 1),
    };

    return c;
}

static void test_corpus() {
    for (const auto& in : corpus())
        check_equivalent(in);
}

// Known values for the table rows, so a change to the tokenizer itself shows here too
static void test_known_values() {
    {
        const auto d = config_definition::from_line("wlan0:a=1,b=2");
        CHECK(d.header() == "wlan0");
        CHECK(d.elements().size() == 2);
        CHECK(d.first("a") == "1" && d.first("b") == "2");
    }

    {
        const auto d = config_definition::from_line("wlan0:a=1,a=2");
        CHECK(d.first("a") == "1");
        CHECK(d.all("a") == (vec{"1", "2"}));
        CHECK(d.last_wins_map().at("a") == "2");
    }

    {
        const auto d = config_definition::from_line("wlan0:f=\"x,y\",g=a\"b\"c");
        CHECK(d.elements().size() == 2);
        CHECK(d.first("f") == "x,y" && d.elements()[0].quoted == 1);
        CHECK(d.first("g") == "abc" && d.elements()[1].quoted == 1);
    }

    {
        const auto d = config_definition::from_line("wlan0:a,b=1");
        CHECK(d.elements().size() == 1);
        CHECK(d.first("a,b") == "1");
    }

    {
        const auto d = config_definition::from_line("wlan0:a=,b=1");
        CHECK(d.elements().size() == 2);
        CHECK(d.first("a", "dfl").empty());
    }

    for (const auto& in : {"wlan0:a=1,b=", "wlan0:a=1,b"}) {
        const auto d = config_definition::from_line(in);
        CHECK(d.elements().size() == 1);
        CHECK(d.first("b", "dfl") == "dfl");
    }

    {
        // Names keep their case: an exact-case lookup misses TYPE, the lowercased map and
        // last_wins see it
        const auto d = config_definition::from_line("wlan0:TYPE=x, b = 2 ");
        CHECK(d.first("type").empty());
        CHECK(d.first("TYPE") == "x");
        CHECK(d.all("TYPE").empty());
        CHECK(d.last_wins_map().at("type") == "x");
        CHECK(d.last_wins("type") == "x" && d.last_wins("Type") == "x");
        CHECK(d.first(" b ") == " 2 ");
    }

    {
        const auto d = config_definition::from_line("wlan0");
        CHECK(d.header() == "wlan0" && !d.has_options() && d.elements().empty());
    }

    {
        const auto d = config_definition::from_line("wlan0:");
        CHECK(d.header() == "wlan0" && d.has_options() && d.options_text().empty() && d.elements().empty());
    }

    {
        const auto d = config_definition::from_line("a:b:c=d:e");
        CHECK(d.header() == "a" && d.options_text() == "b:c=d:e");
        CHECK(d.first("b:c") == "d:e");
    }

    {
        const auto d = config_definition::from_line("");
        CHECK(d.header().empty() && d.line().empty() && !d.has_options());
    }
}

// prefix followed by n copies of c; appended, since gcc 12 warns falsely (-Wrestrict) on
// a literal + std::string temporary
static std::string repeated(const std::string& prefix, size_t n, char c) {
    std::string r{prefix};
    r.append(n, c);
    return r;
}

// Long lines and many elements; nothing is capped here, the config parser caps lines
static void test_sizes() {
    std::string many = "wlan0:";
    for (size_t i = 0; i < 20000; i++)
        many.append("k").append(std::to_string(i % 100)).append("=").append(std::to_string(i)).append(",");

    {
        const auto d = config_definition::from_line(many);
        CHECK(d.line() == many);
        CHECK(d.elements().size() == 20000);
        CHECK(d.all("k7").size() == 200);
        CHECK(d.first("k7") == "7");
        CHECK(d.last_wins_map().at("k7") == "19907");
    }

    check_equivalent(many);

    const std::string longval = repeated("wlan0:name=", 1 << 20, 'x');
    {
        const auto d = config_definition::from_line(longval);
        CHECK(d.line() == longval);
        CHECK(d.first("name").size() == (1u << 20));
    }

    const std::string longhdr = std::string(8192, 'h') + ":a=1";
    check_equivalent(longhdr);
    check_equivalent(std::string(8192, ':'));
    check_equivalent(std::string(8192, '"'));
    check_equivalent(repeated("x:", 8192, ','));
    check_equivalent(repeated("x:", 8192, '='));
}

static void test_source_fields() {
    const auto d = config_definition::from_line("wlan0:name=a", "/etc/kismet/kismet_site.conf", 12);
    CHECK(d.file() == "/etc/kismet/kismet_site.conf");
    CHECK(d.file_line() == 12);
    CHECK(d.line() == "wlan0:name=a");

    const auto r = config_definition::from_line("wlan0");
    CHECK(r.file().empty() && r.file_line() == 0);

    // Copies are independent values
    auto c = d;
    CHECK(c.line() == d.line() && c.first("name") == "a" && c.file_line() == 12);
    auto m = std::move(c);
    CHECK(m.line() == "wlan0:name=a" && m.first("name") == "a");
}

// The const overloads agree with the pointer ones, which still take a null vector
static void test_util_overloads() {
    std::vector<opt_pair> opts;
    string_to_opts("a=1,A=2,a=3", ",", &opts);
    const auto& copts = opts;

    const vec keys{"a", "A", "b"};
    for (const auto& k : keys) {
        CHECK(fetch_opt(k, copts, "d") == fetch_opt(k, &opts, "d"));
        CHECK(fetch_opt(k, copts) == ref_first(k, &opts, ""));
        CHECK(fetch_opt_vec(k, copts) == fetch_opt_vec(k, &opts));
    }

    CHECK(fetch_opt_vec(keys[1], copts) == (vec{"1", "3"}));
    CHECK(fetch_opt(keys[1], copts) == "2");

    std::vector<opt_pair> *none = nullptr;
    CHECK(fetch_opt(keys[0], none, "d") == "d");
    CHECK(fetch_opt_vec(keys[0], none).empty());
}

// The secret names kis_datasource redacted before they moved here, and pw/pass names
// (the MQTT source's tls_keyfile_pw)
static void test_secret_options() {
    for (const auto& s : {"password", "PASSWORD", "ws_password", "passwd", "secret", "client_secret", "token",
            "api_token", "psk", "apikey", "api_key", "API_KEY", "key", "Key", "wpa_key", "x_key", "tls_keyfile_pw",
            "TLS_KEYFILE_PW", "pw", "pass", "Pass", "ws_pass", "x_pw"})
        CHECK_IN(config_definition_secret_option(s), std::string{s});

    for (const auto& s : {"", "name", "uuid", "keys", "keyword", "monkey", "_key", "type", "channels", "uri", "_pw", "_pass",
            "passive", "bypass", "pwr", "tls_keyfile", "tls_certfile", "tls_ca_file"})
        CHECK_IN(!config_definition_secret_option(s), std::string{s});
}

static void test_redaction() {
    const auto r = config_definition_redacted;

    // As kis_datasource::redact_source_definition wrote them before (T-273 moved it here)
    CHECK(r("wlan0") == "wlan0");
    CHECK(r("wlan0:") == "wlan0:");
    CHECK(r("wlan0:password=hunter2,channels=\"1,6\",password=two") ==
            "wlan0:password=<redacted>,channels=\"1,6\",password=<redacted>");
    CHECK(r("wlan0:Name=a,KEY=b,name=c") == "wlan0:Name=a,KEY=<redacted>,name=c");
    CHECK(r("gpsd:host=localhost,port=2947") == "gpsd:host=localhost,port=2947");

    // URI userinfo
    CHECK(r("x:uri=tcp://user:pw@192.0.2.1:2947/p") == "x:uri=tcp://<redacted>@192.0.2.1:2947/p");
    CHECK(r("x:uri=ws://tok@192.0.2.1") == "x:uri=ws://<redacted>@192.0.2.1");
    CHECK(r("x:uri=tcp://192.0.2.1:2947/p") == "x:uri=tcp://192.0.2.1:2947/p");
    CHECK(r("x:uri=http://u:p/w@192.0.2.1/") == "x:uri=http://<redacted>@192.0.2.1/");
    CHECK(r("x:uri=http://u:p@w@192.0.2.1/") == "x:uri=http://<redacted>@192.0.2.1/");
    CHECK(r("x:a=\"tcp://u:p@h1,ws://v:q@h2/\"") == "x:a=\"tcp://<redacted>@h1,ws://<redacted>@h2/\"");
    CHECK(r("x:a=\"tcp://h1,ws://v:q@h2\"") == "x:a=\"tcp://h1,ws://<redacted>@h2\"");
    CHECK(r("x:a=://@") == "x:a=://<redacted>@");
    CHECK(r("x:a=://") == "x:a=://");
    CHECK(r("x:a=:///") == "x:a=:///");
    CHECK(r("x:a=u:p@h") == "x:a=u:p@h");

    // Printable output for any input; valid printable text, quotes and backslashes are kept
    CHECK(r("w\xc3\xa9:n=\xe2\x82\xac\\\"") == "w\xc3\xa9:n=\xe2\x82\xac\\");
    CHECK(r("bad\xff:n=ls\xe2\x80\xa8") == "bad\\xFF:n=ls\\u2028");
    CHECK(r("ctl\x01") == "ctl\\u0001");
    CHECK(r(std::string("n\0:a=b", 6)) == "n\\u0000:a=b");

    CHECK(config_definition_display("") == "");
    CHECK(config_definition_display("caf\xc3\xa9 \"q\" \\") == "caf\xc3\xa9 \"q\" \\");
    CHECK(config_definition_display("a\xe2\x80\xa8" "b\xc0\x80") == "a\\u2028b\\xC0\\x80");
    CHECK(config_definition_display("\xf4\x90\x80\x80") == "\\xF4\\x90\\x80\\x80");

    // A long value is neither cut nor slow
    const auto longuri = repeated("x:uri=tcp://", 1 << 16, 'u') + "@h";
    CHECK(r(longuri) == "x:uri=tcp://<redacted>@h");
    const auto manyseps = repeated("x:a=", 1 << 16, '@') + "://";
    CHECK(r(manyseps) == manyseps);
}

int main() {
    test_corpus();
    test_known_values();
    test_sizes();
    test_source_fields();
    test_util_overloads();
    test_secret_options();
    test_redaction();

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    printf("config_definition: all tests passed\n");
    return 0;
}
