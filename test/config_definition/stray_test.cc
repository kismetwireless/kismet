/* Tests for the strays of a source definition: ','-separated elements with no '=' that
 * string_to_opts drops at the end of the options or reads into the next option's name
 * (config_definition::strays), the warning naming them (config_definition_stray_message), and
 * every option name a helper or the server reads against both.
 *
 *   make test/config_definition/stray_test && test/config_definition/stray_test
 */

#include "config.h"

#include <cstdio>
#include <initializer_list>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include "config_definition.h"
#include "config_names.h"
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
        fprintf(stderr, "%s:%d: CHECK(%s) failed for '%s'\n", __FILE__, __LINE__, #c, \
                std::string{in}.size() > 120 ? "(long)" : std::string{in}.c_str()); \
        failures++; \
    } \
} while (0)

// One expected stray: token, the option it follows ("" with none), trailing or the name it
// became part of, run
struct want {
    std::string token;
    bool has_after;
    std::string after;
    bool trailing;
    std::string swallowed;
    size_t run;
};

static void check_strays(const std::string& in, const std::vector<want>& w, size_t in_total) {
    const auto d = config_definition::from_line(in);
    const auto& s = d.strays();

    CHECK_IN(d.stray_count() == in_total, in);
    CHECK_IN(s.size() == w.size(), in);

    for (size_t i = 0; i < s.size() && i < w.size(); i++) {
        CHECK_IN(s[i].token.text == w[i].token, in);
        CHECK_IN(s[i].token.len == w[i].token.size(), in);
        CHECK_IN(d.options_text().substr(s[i].token.at, s[i].token.len) == w[i].token, in);
        CHECK_IN(s[i].has_after == w[i].has_after, in);
        CHECK_IN(s[i].after.text == w[i].after, in);
        CHECK_IN(s[i].trailing == w[i].trailing, in);
        CHECK_IN(s[i].swallowed.text == w[i].swallowed, in);
        CHECK_IN(s[i].run == w[i].run, in);
    }

    // What the source reads is unchanged: string_to_opts on the options text
    std::vector<opt_pair> opts;
    string_to_opts(d.options_text(), ",", &opts);
    CHECK_IN(opts.size() == d.elements().size(), in);
}

static void test_shapes() {
    // The failure shapes of an unquoted list
    check_strays("rtl433-0:protocols=3,19", {{"19", true, "protocols", true, "", 0}}, 1);
    check_strays("rtl433-0:protocols=3,19,gain=40", {{"19", true, "protocols", false, "gain", 0}}, 1);
    check_strays("rtl433-0:protocols=3,19,type=rtl433", {{"19", true, "protocols", false, "type", 0}}, 1);
    check_strays("wlan0:channels=1,6,11", {{"6", true, "channels", true, "", 0}, {"11", true, "channels", true, "", 0}}, 2);
    check_strays("wlan0:a=1,,b=2", {{"", true, "a", false, "b", 0}}, 1);
    check_strays("wlan0:,a=1", {{"", false, "", false, "a", 0}}, 1);
    check_strays("wlan0:19", {{"19", false, "", true, "", 0}}, 1);
    check_strays("x:a=1,2,3,4,b=5", {{"2", true, "a", false, "b", 0}, {"3", true, "a", false, "b", 0},
            {"4", true, "a", false, "b", 0}}, 3);
    check_strays("x:a=1,2,b=3,4", {{"2", true, "a", false, "b", 0}, {"4", true, "b", true, "", 1}}, 2);
    check_strays("x:a=1,,19", {{"19", true, "a", true, "", 0}}, 1);
    check_strays("x:a=1,,19,b=2", {{"", true, "a", false, "b", 0}, {"19", true, "a", false, "b", 0}}, 2);
    check_strays("x:a=1,19,=2", {{"19", true, "a", false, "", 0}}, 1);
    check_strays("x:a=1,\"q\",b=2", {{"\"q\"", true, "a", false, "b", 0}}, 1);
    check_strays("x:a=\"1,2\",3,b=4", {{"3", true, "a", false, "b", 0}}, 1);

    // The option after a glued name is the name meant
    check_strays("x:a=1,2,b=3,4,c=5", {{"2", true, "a", false, "b", 0}, {"4", true, "b", false, "c", 1}}, 2);

    // Kept up to the cap, counted beyond it
    check_strays("x:a=1,2,3,4,5,6,7", {{"2", true, "a", true, "", 0}, {"3", true, "a", true, "", 0},
            {"4", true, "a", true, "", 0}, {"5", true, "a", true, "", 0}}, 6);

    // None: the forms that lose nothing to a stray
    for (const auto& l : {"wlan0", "wlan0:", "wlan0:a=1,", "wlan0:a=", "wlan0:a=,b=2", "wlan0:a=\"1,2",
            "wlan0:channels=\"1,6,11\"", "x:a=1,,", "x:a=1,b=2", "x:=v", "x:a==1", "x:a=1\",2\",b=3",
            "x:uri=tcp://h:1/p,name=n"}) {
        const auto d = config_definition::from_line(l);
        CHECK_IN(d.strays().empty() && d.stray_count() == 0, std::string{l});
        CHECK_IN(config_definition_stray_message(d, "h").empty(), std::string{l});
    }

    // Groups quote values with commas, so their lines have none
    std::vector<config_definition_entry> e(3);
    e[0].key = "kismet.source.f3";
    e[0].key_as_written = "kismet.source.f3";
    e[0].value = "f3";
    e[0].bare = true;
    e[0].seq = 1;
    e[1].key = "kismet.source.f3.channels";
    e[1].value = "1,6,11";
    e[1].seq = 2;
    e[2].key = "kismet.source.f3.type";
    e[2].value = "linuxwifi";
    e[2].seq = 3;

    const auto set = assemble_config_definitions("kismet.source", e, 8192);
    CHECK(set.errors.empty() && set.definitions.size() == 1);

    for (const auto& d : set.definitions) {
        CHECK_IN(d.stray_count() == 0, d.line());
        CHECK_IN(d.last_wins("channels") == "1,6,11", d.line());
    }

    // A long token is kept to one byte over the echo limit, with its whole length
    const std::string longtok(100, 'z');
    const auto dl = config_definition::from_line("x:a=1," + longtok);
    CHECK(dl.strays().size() == 1);
    if (!dl.strays().empty()) {
        CHECK(dl.strays()[0].token.text.size() == max_config_stray_text_len + 1);
        CHECK(dl.strays()[0].token.len == longtok.size());
    }

    // Linear in the input: a large definition of nothing but strays
    std::string many{"x:a=1"};
    for (int i = 0; i < 100000; i++)
        many += ",9";
    const auto dm = config_definition::from_line(many);
    CHECK(dm.stray_count() == 100000 && dm.strays().size() == max_config_strays);
    CHECK(config_definition_stray_message(dm, config_definition_local_quote_hint).size() <= max_config_stray_message_len);
}

static void test_message() {
    const auto m = [](const std::string& in) {
        return config_definition_stray_message(config_definition::from_line(in), "H");
    };

    CHECK(m("rtl433-0:protocols=3,19") ==
            "'19' after protocols= has no '=' and was ignored; quote a value that holds commas, as protocols=\"3,19\"; H");
    CHECK(m("rtl433-0:protocols=3,19,gain=40") ==
            "'19' after protocols= has no '=', so Kismet read '19,gain' as one option name and gain= was not set; "
            "quote a value that holds commas, as protocols=\"3,19\"; H");
    CHECK(m("x:protocols=3,19,type=rtl433") ==
            "'19' after protocols= has no '=', so Kismet read '19,type' as one option name and type= was not set; "
            "quote a value that holds commas, as protocols=\"3,19\"; H");
    CHECK(m("wlan0:channels=1,6,11") ==
            "'6' and '11' after channels= have no '=' and were ignored; quote a value that holds commas, "
            "as channels=\"1,6,11\"; H");
    CHECK(m("wlan0:a=1,,b=2") ==
            "an empty option after a= made Kismet read ',b' as one option name and b= was not set; remove the extra ','; H");
    CHECK(m("wlan0:,a=1") ==
            "an empty option at the start made Kismet read ',a' as one option name and a= was not set; remove the extra ','; H");
    CHECK(m("wlan0:19") == "'19' at the start has no '=' and was ignored; quote a value that holds commas; H");
    CHECK(m("x:a=1,2,b=3,4") ==
            "'2' after a= has no '=', so Kismet read '2,b' as one option name and b= was not set; '4' after b= has no '=' "
            "and was ignored; quote a value that holds commas, as a=\"1,2\"; H");
    CHECK(m("x:a=1,,19,b=2") ==
            "'' and '19' after a= have no '=', so Kismet read ',19,b' as one option name and b= was not set; quote a value "
            "that holds commas, as a=\"1,,19\"; H");
    CHECK(m("x:a=1,2,3,4,5,6,7") ==
            "'2', '3', '4' and '5' after a= have no '=' and were ignored (and 2 more with no '='); quote a value that holds "
            "commas, as a=\"1,2,3,4,5\"; H");
    CHECK(m("x:a=1,19,=2") ==
            "'19' after a= has no '=', so Kismet read '19,' as one option name; quote a value that holds commas, as a=\"1,19\"; H");

    // The hints
    const auto local = config_definition_stray_message(config_definition::from_line("w:channels=1,6"),
            config_definition_local_quote_hint);
    CHECK(local.find("; on a command line, put the whole definition in single quotes") != std::string::npos);
    const auto remote = config_definition_stray_message(config_definition::from_line("w:channels=1,6"),
            config_definition_remote_quote_hint);
    CHECK(remote.find("; in the remote capture's --source, put the whole definition in single quotes") != std::string::npos);
    CHECK(m("w:channels=1,6").find("; H") != std::string::npos);
    CHECK(config_definition_stray_message(config_definition::from_line("w:channels=1,6"), "").find("; ") ==
            config_definition_stray_message(config_definition::from_line("w:channels=1,6"), "").rfind("; "));

    // Echoed only as 1-32 of [A-Za-z0-9._+-]
    const std::string t32(32, 'a');
    const std::string t33(33, 'a');
    CHECK(m("x:a=1," + t32).find("'" + t32 + "'") != std::string::npos);
    CHECK(m("x:a=1," + t33).find(t33.substr(0, 20)) == std::string::npos);
    CHECK(m("x:a=1," + t33).find("<not shown> after a=") != std::string::npos);
    CHECK(m("x:a=1,A.b_c+d-9").find("'A.b_c+d-9'") != std::string::npos);
    CHECK(m("x:a=1,\"q\",b=2") ==
            "<not shown> after a= has no '=', so Kismet read '<not shown>' as one option name and b= was not set; quote "
            "a value that holds commas, as a=\"...\"; H");

    for (const auto& bad : {"a b", "a/b", "a:b", "a;b", "a'b", "a\\b", "a\x01" "b", "a\x7f" "b", "caf\xc3\xa9",
            "a\xff", "a\xe2\x80\xa8" "b", "<x>", "a&b", "a%b"}) {
        const std::string in = std::string{"x:chan=1,"} + bad + ",type=t";
        const auto msg = m(in);

        CHECK_IN(msg.find(bad) == std::string::npos, in);
        CHECK_IN(msg.find("<not shown> after chan=") == 0, in);
        CHECK_IN(msg.find("and type= was not set") != std::string::npos, in);
        CHECK_IN(is_printable_utf8(msg), in);
    }

    // An option name or value outside the set isn't echoed either
    CHECK(m("x:ch an=1,2").find("after <not shown>=") != std::string::npos);
    CHECK(m("x:ch an=1,2").find("ch an") == std::string::npos);
    CHECK(m("x:ch=1/2,3").find("as ch=\"...\"") != std::string::npos);
    CHECK(m("x:ch=1/2,3").find("1/2") == std::string::npos);
    CHECK(m("x:a=1,2,s w=3").find("'2' after a= has no '=', so Kismet read '<not shown>' as one option name and the "
            "option after it was not set") == 0);

    // Never anything after a secret option, its value, or the name that follows
    for (const auto& in : {"mqtt:password=SECRETA,SECRETB,name=x", "mqtt:password=SECRETA,SECRETB",
            "x:pass=SECRETA,SECRETB,SECRETC,name=x", "x:tls_keyfile_pw=SECRETA,SECRETB", "x:Key=SECRETA,,SECRETB,b=1",
            "x:a=1,19,key=SECRETA,SECRETB", "x:password=\"SECRETA,x\",SECRETB,name=n",
            "x:apikey=SECRETA,SECRETB,SECRETC,SECRETD,SECRETE,SECRETF"}) {
        const auto msg = m(in);

        CHECK_IN(!msg.empty(), std::string{in});
        CHECK_IN(msg.find("SECRET") == std::string::npos, std::string{in});
    }

    CHECK(m("mqtt:password=SECRETA,SECRETB,name=x") ==
            "<not shown> after password= has no '=', so Kismet read '<not shown>' as one option name and the option after "
            "it was not set; quote the value of password=; H");
    CHECK(m("mqtt:password=SECRETA,SECRETB") ==
            "<not shown> after password= has no '=' and was ignored; quote the value of password=; H");

    // The name of the option after a stray may be a secret option; its value never shows
    CHECK(m("x:protocols=3,19,key=SECRETX") ==
            "'19' after protocols= has no '=', so Kismet read '19,key' as one option name and key= was not set; quote a "
            "value that holds commas, as protocols=\"3,19\"; H");

    // A secret option read with a stray's name ("19,key") hides what follows it
    CHECK(m("x:a=1,19,key=SECRETX,SECRETY,name=n").find("SECRET") == std::string::npos);

    // Nothing before the last '@' of userinfo in the options
    for (const auto& in : {"x:host=user:pw,SECRETA,h@192.0.2.1", "x:uri=tcp://u:SECRETA,SECRETB@h,name=n",
            "x:uri=tcp://u:p,SECRETA,w@h", "x:host=SECRETA:b,c@h", "x:a=1,b=ws://SECRETA,SECRETB,x@h"}) {
        const auto msg = m(in);

        CHECK_IN(!msg.empty(), std::string{in});
        CHECK_IN(msg.find("SECRET") == std::string::npos, std::string{in});
    }

    // Never more than the redaction shows: a stray in a userinfo span split across options, or
    // in userinfo before the '@' of a tail with no '='
    for (const auto& in : {"src:uri=http://user:p1,p2,password=s,z@h", "src:uri=http://user:p1,p2,password=s,z@h,b=c",
            "src:password=a,http://user:pw,name=foo@bar", "src:a=http://u:p,19,key=x@h,b=c"}) {
        const auto msg = m(in);

        CHECK_IN(!msg.empty(), std::string{in});
        CHECK_IN(msg.find("p2") == std::string::npos && msg.find("user") == std::string::npos, std::string{in});
        CHECK_IN(msg.find("'19'") == std::string::npos, std::string{in});
    }

    CHECK(m("src:a=1,pa,ss@host") ==
            "<not shown> and <not shown> after a= have no '=' and were ignored; quote a value that holds commas, as a=\"...\"; H");
    CHECK(m("src:a=1,pa,ss@host").find("pa") == std::string::npos);

    // Bounded, with the hint kept, and printable for any input
    std::string worst{"x:"};
    for (int r = 0; r < 4; r++)
        worst += std::string(32, 'n') + "=" + std::string(32, 'v') + "," + std::string(32, 't') + ",";
    worst += std::string(32, 's') + "=1";
    const auto wm = config_definition_stray_message(config_definition::from_line(worst), config_definition_remote_quote_hint);
    CHECK(wm.size() <= max_config_stray_message_len);
    CHECK(wm.size() > config_definition_remote_quote_hint.size());
    CHECK(wm.find(config_definition_remote_quote_hint) == wm.size() - config_definition_remote_quote_hint.size());

    std::string four{"x:" + std::string(32, 'n') + "=" + std::string(32, 'v')};
    for (int r = 0; r < 4; r++)
        four += "," + std::string(32, static_cast<char>('a' + r));
    four += "," + std::string(32, 's') + "=1";
    const auto fm = m(four);
    CHECK(fm.size() <= max_config_stray_message_len);
    CHECK(fm.find("'" + std::string(32, 'd') + "'") != std::string::npos);

    const std::string longhint(1000, 'h');
    CHECK(config_definition_stray_message(config_definition::from_line(worst), longhint).size() <= max_config_stray_message_len);
}

static void test_message_name() {
    const auto n = [](const std::string& in) { return config_definition_message_name(config_definition::from_line(in)); };

    CHECK(n("wlan0:name=w0,channels=1,6") == "w0");
    CHECK(n("wlan0:channels=1,6") == "wlan0");
    CHECK(n("wlan0:a=1,6,name=w0") == "wlan0");
    CHECK(n("user@h") == "<redacted>@h");
    CHECK(n("w:name=a:b@h") == "<redacted>@h");
    CHECK(n("w:name=" + std::string(100, 'n')) == std::string(2 * max_config_stray_text_len, 'n'));
    CHECK(n("w:name=a\x01\xff") == "a\\u0001\\xFF");

    // Redacted before the cut, so a long userinfo can't lose its '@' to it (round-1 audit Low)
    CHECK(n("src:name=user:" + std::string(80, 'a') + "@host,a=1,2") == "<redacted>@host");
    CHECK(n("src:name=" + std::string(100, 'p') + "@h") == "<redacted>@h");
    CHECK(n("w:name=" + std::string(60, 'n') + "://u:p@h") == std::string(60, 'n') + "://<");
}

// Every option name a capture tool or the server reads from a source definition.  Capture
// tools: the names in
//   git grep -ohE '(cf_find_flag|cf_count_flag|flag_true|flag_dup|cellat_flag_true|wired_find)\([^,]*, *"[A-Za-z0-9_]+"' -- 'capture_*'
// plus the cell_diag option table (diag_optset.c); the server: get_definition_opt*,
// has_definition_opt and last_wins on a literal, and datasource_channel_lock::hop_definition_keys.
static constexpr std::string_view option_names[] = {
    "add_channels", "address", "atport", "auxadv", "backend", "band", "band24ghz", "band5ghz", "band6ghz", "bandlock",
    "baud", "baudrate", "biast", "biastgpio", "block_channels", "boardfile", "buffer_mb", "census", "channel",
    "channel1", "channel2", "channel3", "channel_hop", "channel_hoprate", "channels", "clock_anchor_sec", "country",
    "debug", "default_ht20", "defer", "device", "diagport", "disable_leds", "enabled", "expand_ht20", "f3", "fcsfail",
    "filter", "filter_address", "filter_interface", "filter_locals", "filter_mgmt", "firmware", "firmwaredir",
    "framing", "frequency", "gain", "gps", "gpsport", "gsmtap", "helper", "hop_mode", "hopgroup", "hopsync", "host",
    "ht_channels", "identity", "ifup", "ignoreprimary", "info_amp_gain", "info_amp_type", "info_antenna_beamwidth",
    "info_antenna_gain", "info_antenna_orientation", "info_antenna_type", "interval", "mapping", "mask", "metagps",
    "mode", "name", "nas", "nativedecode", "nomask", "open", "pass_invalid", "password", "phy", "plcpfail", "port",
    "ppm", "ppm_error", "pps", "probe", "probe_interval", "profiles", "promisc", "protocols", "qsh", "rawlog",
    "rawpackets", "realtime", "region", "replay", "replaygps", "retry", "sample", "scan", "script", "sierracnd",
    "snaplen", "spc", "spectrum_interval", "split_same_sources", "statistics", "stats_interval", "strategy", "timestamp", "tls",
    "tls_ca_dir", "tls_ca_file", "tls_certfile", "tls_keyfile", "tls_keyfile_pw", "tls_psk", "topic",
    "truncate_data", "type", "usb", "user", "uuid", "verbose", "vht_channels", "vif", "widths",
};

static void test_option_names() {
    for (const auto nv : option_names) {
        const std::string n{nv};

        // Set alone, and as a quoted list
        auto d = config_definition::from_line("x:" + n + "=v");
        CHECK_IN(d.stray_count() == 0 && d.last_wins(n) == "v", n);

        d = config_definition::from_line("x:" + n + "=\"a,b\"");
        CHECK_IN(d.stray_count() == 0 && d.last_wins(n) == "a,b", n);

        // A stray before it takes its name
        d = config_definition::from_line("x:a=1,tok," + n + "=v");
        CHECK_IN(d.stray_count() == 1 && d.last_wins(n) == "", n);
        if (d.strays().size() == 1) {
            CHECK_IN(d.strays()[0].token.text == "tok" && d.strays()[0].swallowed.text == n, n);
            CHECK_IN(!d.strays()[0].trailing && d.strays()[0].after.text == "a", n);
        }

        // An unquoted list after it loses its tail
        d = config_definition::from_line("x:" + n + "=a,b");
        CHECK_IN(d.stray_count() == 1 && d.last_wins(n) == "a", n);
        if (d.strays().size() == 1) {
            CHECK_IN(d.strays()[0].token.text == "b" && d.strays()[0].trailing, n);
            CHECK_IN(d.strays()[0].after.text == n && d.strays()[0].after_value.text == "a", n);
            CHECK_IN(d.strays()[0].after_secret == config_definition_secret_option(n), n);
        }

        // Glued to a stray, a secret name is still secret
        CHECK_IN(config_definition_secret_option("19," + n) == config_definition_secret_option(n), n);
        CHECK_IN(config_definition_secret_option("19,," + str_upper(n)) == config_definition_secret_option(n), n);

        // The warning names it only where it isn't secret
        const auto msg = config_definition_stray_message(config_definition::from_line("x:" + n + "=SECRETV,SECRETS"), "h");
        if (config_definition_secret_option(n)) {
            CHECK_IN(msg.find("SECRET") == std::string::npos, n);
        } else {
            CHECK_IN(msg.find("'SECRETS' after " + n + "=") == 0, n);
            CHECK_IN(msg.find("as " + n + "=\"SECRETV,SECRETS\"") != std::string::npos, n);
        }
    }

    // The secret names in the list
    for (const auto n : {"password", "tls_keyfile_pw", "tls_psk"})
        CHECK_IN(config_definition_secret_option(n), std::string{n});
}

// T-402: userinfo that runs on past an option's value through unquoted commas is redacted
// whole, in the text, the definition as written and the warning
static void test_userinfo_across_strays() {
    struct redaction {
        const char *in;
        const char *secrets;
        const char *redacted;
    };

    for (const auto& r : std::initializer_list<redaction>{
            {"x:host=user:pw,ss,x@h", "x:host=<redacted>@h", "x:host=<redacted>@h"},
            {"x:host=user:pw,ss,x@h,b=2", "x:host=<redacted>@h,b=2", "x:host=<redacted>@h,b=2"},
            {"x:host=user:pw,ss@h", "x:host=<redacted>@h", "x:host=<redacted>@h"},
            {"x:a=1,host=u:pw,s1,s2,s3@192.0.2.1,name=n", "x:a=1,host=<redacted>@192.0.2.1,name=n",
                "x:a=1,host=<redacted>@192.0.2.1,name=n"},
            {"x:host=user:pw,ss@h=1", "x:host=<redacted>@h=1", "x:host=<redacted>@h=1"},
            // The value's own userinfo stays redacted when a later URI bounds the longer span
            {"x:host=u:p@h,ss,x://y@z", "x:host=<redacted>@h,ss,x://<redacted>@z", "x:host=<redacted>@h"}}) {
        CHECK_IN(config_definition_secrets_redacted(r.in) == r.secrets, std::string{r.in});
        CHECK_IN(config_definition_redacted(r.in) == r.redacted, std::string{r.in});
    }

    for (const auto& in : {"x:host=user:SECRETP,SECRETS,x@h", "x:host=user:SECRETP,SECRETS@h,b=2",
            "x:host=\"user:SECRETP\",SECRETS@h"}) {
        CHECK_IN(config_definition_redacted(in).find("SECRET") == std::string::npos, std::string{in});
        CHECK_IN(config_definition_secrets_redacted(in).find("SECRET") == std::string::npos, std::string{in});
        CHECK_IN(config_definition_stray_message(config_definition::from_line(in), "h").find("SECRET") ==
                std::string::npos, std::string{in});
        CHECK_IN(config_definition_display_option(in, "host", "") == "<redacted>@h", std::string{in});
    }

    // No '@' after the value: nothing more than before
    CHECK(config_definition_redacted("x:host=a:b,c,d") == "x:host=a:b");
    CHECK(config_definition_secrets_redacted("x:host=a:b,c,d=1") == "x:host=a:b,c,d=1");

    // Option values for messages, as the redaction leaves them
    CHECK(config_definition_display_option("gpsd:host=h,port=1", "host", "f") == "h");
    CHECK(config_definition_display_option("gpsd:HOST=user:pw@h", "host", "f") == "<redacted>@h");
    CHECK(config_definition_display_option("gpsd:port=1", "host", "f\x01") == "f\\u0001");
    CHECK(config_definition_display_option("gpsd", "host", "user:pw@f") == "<redacted>@f");
    // A value the redaction merged into userinfo shows as nothing of it
    CHECK(config_definition_display_option("gpsd:host=a,uri=tcp://u:p,host=x@h", "host", "") == "<redacted>");

    // The values a definition written back from its options takes: only those the redaction
    // changes, by lowercased name
    const auto rv = [](const std::string& in) { return config_definition_redacted_values(config_definition::from_line(in)); };
    using vmap = std::map<std::string, std::string>;

    CHECK(rv("x:Host=user:SECRETP,SECRETS@192.0.2.1") == (vmap{{"host", "<redacted>@192.0.2.1"}}));
    // The name the stray was read into is merged away too
    CHECK(rv("x:Host=user:SECRETP,SECRETS@192.0.2.1,name=n") ==
            (vmap{{"host", "<redacted>@192.0.2.1"}, {"secrets@192.0.2.1,name", "<redacted>"}}));
    CHECK(rv("x:host=h,name=n,channels=1,6") == vmap{});
    CHECK(rv("x") == vmap{});
    CHECK(rv("x:password=p,name=n") == (vmap{{"password", "<redacted>"}}));
    CHECK(rv("x:host=a,uri=tcp://u:p,host=x@h") == (vmap{{"host", "<redacted>"}, {"uri", "tcp://<redacted>@h"}}));
}

// T-403: spaces around a secret option's name don't hide its value; the option is still read
// as written, and the warning names the spaces
static void test_spaced_names() {
    for (const auto n : {" key", "key ", "\tkey", "19, key", "19,key ", " password", "x, tls_keyfile_pw\t", " pw ",
            "19 ,key"})
        CHECK_IN(config_definition_secret_option(n), std::string{n});

    for (const auto n : {" keyword", "pass ive", " ", "", "19, "})
        CHECK_IN(!config_definition_secret_option(n), std::string{n});

    for (const auto& in : {"src:19, key=SECRETV", "src:a=1, key=SECRETV", "src: password=SECRETV,SECRETS,b=1",
            "src:key =SECRETV", "src:a=1,\tapikey\t=\"SECRETV,SECRETS\"", "src:a=1, key=SECRETV,SECRETS"}) {
        CHECK_IN(config_definition_redacted(in).find("SECRET") == std::string::npos, std::string{in});
        CHECK_IN(config_definition_secrets_redacted(in).find("SECRET") == std::string::npos, std::string{in});
        CHECK_IN(config_definition_stray_message(config_definition::from_line(in), "h").find("SECRET") ==
                std::string::npos, std::string{in});
    }

    CHECK(config_definition_redacted("src:a=1, key=SECRETV") == "src:a=1, key=<redacted>");

    // The option keeps its name as written
    const auto d = config_definition::from_line("src:a=1, key=v,name =n");
    CHECK(d.last_wins("key").empty() && d.last_wins(" key") == "v" && d.last_wins("name ") == "n");

    const auto m = [](const std::string& in) {
        return config_definition_stray_message(config_definition::from_line(in), "H");
    };

    CHECK(m("src:a=1, key=v") == "option name 'key' has spaces around it, so key= was not set; remove the spaces");
    CHECK(m("src:a=1, key=v,name =n") ==
            "option names 'key' and 'name' have spaces around them, so they were not set; remove the spaces");
    CHECK(m("src: a=1, b=2, c=3,d =4, e=5") ==
            "option names 'a', 'b', 'c' and 'd' have spaces around them (and 1 more), so they were not set; remove the spaces");
    CHECK(m("src:a=1,a b =2") ==
            "option name <not shown> has spaces around it, so it was not set; remove the spaces");
    CHECK(m("src:a=1,\t=2").empty());
    CHECK(m("src:a=1,b=2").empty());

    // With strays: the stray part, then the spaces, then the hint
    CHECK(m("src:19, key=SECRETV") ==
            "'19' at the start has no '=', so Kismet read '<not shown>' as one option name and the option after it was "
            "not set; quote a value that holds commas; option name 'key' has spaces around it, so key= was not set; "
            "remove the spaces; H");

    // A name in userinfo isn't echoed
    CHECK(m("src:a=b, u:p@h=1").find("u:p") == std::string::npos);

    // Bounded with the hint kept, whatever the strays and names
    std::string worst{"x:"};
    for (int r = 0; r < 8; r++)
        worst += " " + std::string(32, 'n') + " =" + std::string(32, 'v') + "," + std::string(32, 't') + ",";
    worst += std::string(32, 's') + "=1";
    const auto wm = config_definition_stray_message(config_definition::from_line(worst), config_definition_remote_quote_hint);
    CHECK(wm.size() <= max_config_stray_message_len);
    CHECK(wm.find(config_definition_remote_quote_hint) == wm.size() - config_definition_remote_quote_hint.size());
    CHECK(wm.find("have spaces around them (and 4 more)") != std::string::npos);
}

int main() {
    test_shapes();
    test_message();
    test_message_name();
    test_option_names();
    test_userinfo_across_strays();
    test_spaced_names();

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    printf("config_definition strays: all tests passed\n");
    return 0;
}
