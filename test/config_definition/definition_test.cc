/* Tests for config_definition: a source or GPS line splits exactly as every reader splits
 * it today (header before the first ':', the rest through string_to_opts), line() gives the
 * input back byte for byte, and the three lookups match the util.h functions the readers use.
 *
 *   make test/config_definition/definition_test && test/config_definition/definition_test
 */

#include "config.h"

#include <algorithm>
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
    CHECK_IN(is_printable_utf8(config_definition_display_value(in)), in);

    // Only a secret changes the text identifiers are computed from (the GPS UUID), counting a
    // stray after a secret option (the corpus has no more strays than strays() keeps)
    CHECK_IN(d.stray_count() == d.strays().size(), in);

    const bool secret = in.find('@') != std::string::npos ||
        std::any_of(opts.begin(), opts.end(), [](const opt_pair& o) {
                return !o.val.empty() && config_definition_secret_option(o.opt);
            }) ||
        std::any_of(d.strays().begin(), d.strays().end(), [](const config_definition_stray& s) {
                return s.after_secret && s.token.len > 0;
            });

    if (!secret)
        CHECK_IN(config_definition_secrets_redacted(in) == in, in);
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

    // A name a stray was read into ("19,key" from protocols=3,19,key=v): any part of it
    for (const auto& s : {"19,key", "19,KEY", ",pass", "a,b,pw", "19,wpa_key", "key,19", "a,,pass", "x,tls_keyfile_pw",
            "19,password", "1,2,3,psk"})
        CHECK_IN(config_definition_secret_option(s), std::string{s});

    for (const auto& s : {"19,keyword", "monkey,x", "19,name", ",", ",,", "19,", "_key,a", "passive,19"})
        CHECK_IN(!config_definition_secret_option(s), std::string{s});
}

// Unquoted lists next to secret options (T-371): neither the key after a stray nor the rest of
// an unquoted secret value shows
static void test_stray_redaction() {
    const auto r = config_definition_redacted;
    const auto s = config_definition_secrets_redacted;

    CHECK(r("x:protocols=3,19,key=SECRETX") == "x:protocols=3,19,key=<redacted>");
    CHECK(r("x:protocols=3,19,pass=SECRETX,name=n") == "x:protocols=3,19,pass=<redacted>,name=n");
    CHECK(r("mqtt:password=ab,cd,name=x") == "mqtt:password=<redacted>,<redacted>,name=x");
    CHECK(r("mqtt:password=ab,cd") == "mqtt:password=<redacted>");
    CHECK(r("mqtt:password=ab,cd,ef,name=x") == "mqtt:password=<redacted>,<redacted>,name=x");
    CHECK(r("mqtt:password=\"a,b\",cd,name=x") == "mqtt:password=<redacted>,<redacted>,name=x");
    CHECK(r("mqtt:password=,cd,name=x") == "mqtt:password=<redacted>,<redacted>,name=x");
    CHECK(r("mqtt:tls_keyfile_pw=ab,cd,topic=t") == "mqtt:tls_keyfile_pw=<redacted>,<redacted>,topic=t");

    CHECK(s("x:protocols=3,19,key=SECRETX") == "x:protocols=3,19,key=<redacted>");
    CHECK(s("mqtt:password=ab,cd") == "mqtt:password=<redacted>,<redacted>");
    CHECK(s("mqtt:password=ab,cd,ef,name=x") == "mqtt:password=<redacted>,<redacted>,name=x");
    CHECK(s("mqtt:password=,cd") == "mqtt:password=,<redacted>");
    CHECK(s("gpsd:PassWord=\"a,b\",x,=v") == "gpsd:PassWord=<redacted>,<redacted>,=v");

    // A key after a stray after a secret: both redacted, the strays as one run
    CHECK(s("x:password=a,19,key=b,c,name=n") == "x:password=<redacted>,<redacted>,key=<redacted>,<redacted>,name=n");

    // What a stray after a secret holds decides nothing else, unless it is a secret name itself:
    // then the option it was read into is secret, as anywhere else ("19,key")
    CHECK(s("x:password=a,foo,name=v") == "x:password=<redacted>,<redacted>,name=v");
    CHECK(s("x:password=a,foo,name=v") == s("x:password=a,b@c:d,name=v"));
    CHECK(r("x:password=a,foo,name=v") == r("x:password=a,zz9,name=v"));
    CHECK(s("x:password=a,key,name=v") == "x:password=<redacted>,<redacted>,name=<redacted>");
    CHECK(r("x:password=a,key,name=v") == "x:password=<redacted>,<redacted>,name=<redacted>");

    // Strays after other options, and keys with no stray, stay as they were
    CHECK(s("x:channels=1,6,11") == "x:channels=1,6,11");
    CHECK(s("x:a=1,19,b=2") == "x:a=1,19,b=2");
    CHECK(r("x:channels=1,6,11,name=w") == "x:channels=1,6,11,name=w");
}

// Masking a stray never shrinks the userinfo span across options: the '@' or :// it holds still
// ends or starts the span (round-1 audit Medium)
static void test_stray_uri_span() {
    const auto r = config_definition_redacted;
    const auto s = config_definition_secrets_redacted;

    CHECK(s("src:uri=http://user:p1,password=s,x@host") == "src:uri=http://<redacted>");
    CHECK(r("src:uri=http://user:p1,password=s,x@host") == "src:uri=http://<redacted>");
    CHECK(s("src:uri=http://user:p1,p2,password=s,z@h") == "src:uri=http://<redacted>");
    CHECK(r("src:uri=http://user:p1,p2,password=s,z@h") == "src:uri=http://<redacted>");
    CHECK(s("src:uri=http://user:p1,p2,password=s,z@h,name=n") == "src:uri=http://<redacted>,name=n");
    CHECK(r("src:uri=http://user:p1,p2,password=s,z@h,name=n") == "src:uri=http://<redacted>,name=n");
    CHECK(s("src:uri=http://user:p1,p2,password=s,z@h,b=c") == "src:uri=http://<redacted>,b=c");
    CHECK(r("src:uri=http://user:p1,p2,password=s,z@h,b=c") == "src:uri=http://<redacted>,b=c");
    CHECK(s("src:password=a,http://user:pw,name=foo@bar") == "src:password=<redacted>,<redacted>@bar");
    CHECK(r("src:password=a,http://user:pw,name=foo@bar") == "src:password=<redacted>");

    // The value of a name a stray was read into ("19,key") counts as a stray does
    CHECK(s("src:a=http://u:p,19,key=x@h") == "src:a=http://<redacted>");
    CHECK(r("src:a=http://u:p,19,key=x@h") == "src:a=http://<redacted>");

    for (const auto& l : {"src:uri=http://user:p1,password=s,x@host", "src:uri=http://user:p1,p2,password=s,z@h,b=c",
            "src:password=a,http://user:pw,name=foo@bar", "src:a=http://u:p,19,key=x@h"}) {
        for (const auto& out : {s(l), r(l)}) {
            CHECK_IN(out.find("user") == std::string::npos && out.find("u:p") == std::string::npos, std::string{l});
            CHECK_IN(out.find("p1") == std::string::npos && out.find("p2") == std::string::npos, std::string{l});
        }
    }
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
    // From the first :// to the last '@': a later URI in the value goes with it
    CHECK(r("x:a=\"tcp://u:p@h1,ws://v:q@h2/\"") == "x:a=tcp://<redacted>@h2/");
    CHECK(r("x:a=\"tcp://h1,ws://v:q@h2\"") == "x:a=tcp://<redacted>@h2");
    CHECK(r("x:a=\"tcp://h1,h2\"") == "x:a=\"tcp://h1,h2\"");
    CHECK(r("x:a=://@") == "x:a=://<redacted>@");
    CHECK(r("x:a=://") == "x:a=://");
    CHECK(r("x:a=:///") == "x:a=:///");
    CHECK(r("x:a=u@h://x") == "x:a=u@h://x");

    // user:pass@ without a scheme (host=user:pw@192.0.2.1 for a GPS); a bare user@ stays
    CHECK(r("x:host=u:p@h") == "x:host=<redacted>@h");
    CHECK(r("x:host=u:p@w@h,port=1") == "x:host=<redacted>@h,port=1");
    CHECK(r("x:name=me@h,metagps=a@b") == "x:name=me@h,metagps=a@b");
    CHECK(r("x:a=@:") == "x:a=@:");

    // A password holding :// (audit Low)
    CHECK(r("x:uri=tcp://user:a://b@host") == "x:uri=tcp://<redacted>@host");
    CHECK(r("x:uri=tcp://user:a://b://c@host/p") == "x:uri=tcp://<redacted>@host/p");
    CHECK(r("x:uri=\"tcp://user:a,b://c@host\"") == "x:uri=tcp://<redacted>@host");

    // Userinfo in an option name: a URI written as the whole definition splits at its first
    // ':', so the userinfo lands in the first option name, which runs to the first '=' (audit
    // Low).  Alone it has no value and isn't an option at all.
    CHECK(r("tcp://user:pw@192.0.2.1:2947") == "tcp:");
    CHECK(r("tcp://user:pw@192.0.2.1:2947,name=x") == "tcp:<redacted>@192.0.2.1:2947,name=x");
    CHECK(r("x:ws://u:p@h=1,b=2") == "x:ws://<redacted>@h=1,b=2");
    CHECK(r("x:u:a://b@h=1") == "x:u:a://<redacted>@h=1");
    CHECK(r("x:a@b=1") == "x:<redacted>@b=1");

    // A password holding '=' or ',' splits its URI across options; the userinfo still runs from
    // the first :// to the last '@' (round-1 audit Lows 1 and 2)
    CHECK(r("tcp://user:p=w@192.0.2.1:2947") == "tcp:");
    CHECK(r("tcp://user:p=w@192.0.2.1:2947,name=x") == "tcp:<redacted>@192.0.2.1:2947,name=x");
    CHECK(r("x:uri=tcp://user:p,w@host") == "x:uri=tcp://<redacted>@host");
    CHECK(r("x:uri=tcp://user:p,w=v@host,name=n") == "x:uri=tcp://<redacted>@host,name=n");
    CHECK(r("x:uri=tcp://user:p=w@host") == "x:uri=tcp://<redacted>@host");

    // That search skips secret values: an '@' in a password leaves none of it behind
    CHECK(r("x:uri=tcp://h:2947/,password=hun@ter2") == "x:uri=tcp://h:2947/,password=<redacted>");
    CHECK(r("x:password=a://b,uri=tcp://h/") == "x:password=<redacted>,uri=tcp://h/");

    // Fail closed: an '@' anywhere after a :// is taken as the end of userinfo
    CHECK(r("x:uri=http://h/p,email=a@b") == "x:uri=http://<redacted>@b");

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

// The text the GPS UUID is computed from: only secrets change, everything else byte for byte
static void test_secrets_redacted() {
    const auto s = config_definition_secrets_redacted;

    // No secret: unchanged, including what config_definition_redacted() reformats or escapes
    for (const auto& l : {"", "gpsd", "gpsd:", "gpsd:host=localhost,port=2947", "serial:device=/dev/ttyACM0,name=g",
            "tcp:host=192.0.2.1,port=4352,reconnect=false", "virtual:name=v,lat=-40.0,lon=-140.0,alt=0",
            "x:f=\"a,b\",c", "x:a,b=1", "x:a=1,b", "x:=v,b=", "x:name=me@h", "x:uri=tcp://192.0.2.1/p",
            "x:password=,pw=\"\"", "x:passive=1,keyword=k,monkey=m", "bad\xff:n=ls\xe2\x80\xa8,c=\x01", "x:a=1,"})
        CHECK_IN(s(l) == l, std::string{l});

    // Secret values, in place, with the rest kept as written (quotes, case, empty options)
    CHECK(s("gpsd:host=h,password=hunter2,port=1") == "gpsd:host=h,password=<redacted>,port=1");
    CHECK(s("gpsd:PassWord=\"a,b\",x,=v") == "gpsd:PassWord=<redacted>,<redacted>,=v");
    CHECK(s("gpsd:password=\"a,b") == "gpsd:password=<redacted>");
    CHECK(s("x:tls_keyfile_pw=k,api_key=v,key=w,keys=z") == "x:tls_keyfile_pw=<redacted>,api_key=<redacted>,key=<redacted>,keys=z");
    CHECK(s("x:uri=tcp://user:pw@192.0.2.1:2947/p,n=1") == "x:uri=tcp://<redacted>@192.0.2.1:2947/p,n=1");
    CHECK(s("x:uri=tcp://user:a://b@host") == "x:uri=tcp://<redacted>@host");
    CHECK(s("x:uri=\"tcp://u:a,b@h\"") == "x:uri=\"tcp://<redacted>@h\"");
    CHECK(s("tcp://user:pw@192.0.2.1:2947") == "tcp:<redacted>@192.0.2.1:2947");
    CHECK(s("tcp://user:pw@192.0.2.1:2947,name=x") == "tcp:<redacted>@192.0.2.1:2947,name=x");
    CHECK(s("x:a@b=1,c@d") == "x:<redacted>@b=1,<redacted>@d");
    CHECK(s("gpsd:host=user:pw@192.0.2.1,port=2947") == "gpsd:host=<redacted>@192.0.2.1,port=2947");

    // A password holding '=' or ',' in a URI (round-1 audit Lows 1 and 2)
    CHECK(s("tcp://user:p=w@192.0.2.1:2947") == "tcp://<redacted>@192.0.2.1:2947");
    CHECK(s("tcp://user:p=w@192.0.2.1:2947,name=x") == "tcp://<redacted>@192.0.2.1:2947,name=x");
    CHECK(s("x:uri=tcp://user:p,w@host") == "x:uri=tcp://<redacted>@host");
    CHECK(s("x:uri=tcp://user:p,w=v@host,name=n") == "x:uri=tcp://<redacted>@host,name=n");
    CHECK(s("tcp://a:1=2@h") == s("tcp://b:3=4@h"));
    CHECK(s("x:uri=tcp://a:1,2@h") == s("x:uri=tcp://b:3,4@h"));

    // Secret values never decide where that userinfo starts or ends
    CHECK(s("x:uri=tcp://h/,password=hun@ter2") == "x:uri=tcp://h/,password=<redacted>");
    CHECK(s("x:uri=tcp://h/,password=hun@ter2") == s("x:uri=tcp://h/,password=Q"));
    CHECK(s("x:uri=tcp://h/,password=a://b,host=c@d") == s("x:uri=tcp://h/,password=Q,host=c@d"));
    CHECK(s("x:password=a://b,host=c@d") == "x:password=<redacted>,host=c@d");

    // Definitions differing only in their secrets give the same text
    CHECK(s("gpsd:host=h,password=one") == s("gpsd:host=h,password=two"));
    CHECK(s("gpsd:host=h,password=one") == s("gpsd:host=h,password=\"t,w,o\""));
    CHECK(s("x:uri=tcp://a:1@h") == s("x:uri=tcp://b:2@h"));
    CHECK(s("gpsd:host=h,password=one") != s("gpsd:host=i,password=one"));

    const auto longval = repeated("x:password=", 1 << 16, 'p');
    CHECK(s(longval) == "x:password=<redacted>");
}

// Hosts and devices in messages
static void test_display_value() {
    const auto d = config_definition_display_value;

    CHECK(d("192.0.2.1") == "192.0.2.1");
    CHECK(d("/dev/ttyACM0") == "/dev/ttyACM0");
    CHECK(d("") == "");
    CHECK(d("user:hunter2@192.0.2.1") == "<redacted>@192.0.2.1");
    CHECK(d("tcp://user:a://b@192.0.2.1") == "tcp://<redacted>@192.0.2.1");
    CHECK(d("a@b@c") == "<redacted>@c");
    CHECK(d("h\xff\x01\xe2\x80\xa8") == "h\\xFF\\u0001\\u2028");
    CHECK(d("u:p\xff@h\x01") == "<redacted>@h\\u0001");
}

int main() {
    test_corpus();
    test_known_values();
    test_sizes();
    test_source_fields();
    test_util_overloads();
    test_secret_options();
    test_redaction();
    test_secrets_redacted();
    test_stray_redaction();
    test_stray_uri_span();
    test_display_value();

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    printf("config_definition: all tests passed\n");
    return 0;
}
