/* Tests for the web server's request decoding: percent decoding, query and form variables,
 * cookies, the limits on how many of each a request may carry, collapsing slashes in the
 * path (against the regex it replaced), Content-Type matching, request sites, the remote
 * capture helper's websocket Origin and Basic Authorization values.
 *
 *   make test/httpd_decode/decode_test && test/httpd_decode/decode_test
 */

#include "config.h"

#include <cstdint>
#include <cstdio>
#include <random>
#include <regex>
#include <string>

#include "kis_net_httpd_decode.h"

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

using namespace kis_httpd_decode;

// n distinct names, v0=0&v1=1...
static std::string numbered_vars(size_t n, const std::string& prefix = "v") {
    std::string r;
    for (size_t i = 0; i < n; i++) {
        if (i != 0)
            r += "&";
        r += prefix + std::to_string(i) + "=" + std::to_string(i);
    }
    return r;
}

static std::string numbered_cookies(size_t n) {
    std::string r;
    for (size_t i = 0; i < n; i++) {
        if (i != 0)
            r += "; ";
        const auto num = std::to_string(i);
        r += "c";
        r += num;
        r += "=";
        r += num;
    }
    return r;
}

static void test_uri() {
    CHECK(uri("", false) == "");
    CHECK(uri("abc", false) == "abc");
    CHECK(uri("%41%4a%4A", false) == "AJJ");
    CHECK(uri("a+b", false) == "a+b");
    CHECK(uri("a+b", true) == "a b");
    CHECK(uri("%2B", true) == "+");
    CHECK(uri("%00", false) == std::string(1, '\0'));
    CHECK(uri("%ff", false) == std::string(1, '\xff'));
    // Not a whole escape: left as it is
    CHECK(uri("%", false) == "%");
    CHECK(uri("%4", false) == "%4");
    CHECK(uri("%zz", false) == "%zz");
    CHECK(uri("%4g1", false) == "%4g1");
    CHECK(uri("ab%41", false) == "abA");
}

static void test_variables() {
    var_map_t m;
    CHECK(variables("a=1&b=two+words&c=%26%3D", m, true));
    CHECK(m.size() == 3);
    CHECK(m["a"] == "1");
    CHECK(m["b"] == "two words");
    CHECK(m["c"] == "&=");

    // An encoded & or = stays part of its name or value
    m.clear();
    CHECK(variables("x%3Dy=1%262", m, false));
    CHECK(m.size() == 1);
    CHECK(m["x=y"] == "1&2");

    // A name alone, an empty value, an empty pair, and the last of a repeated name
    m.clear();
    CHECK(variables("flag&e=&&r=1&r=2", m, true));
    CHECK(m.size() == 4);
    CHECK(m.count("flag") == 1 && m["flag"] == "");
    CHECK(m.count("e") == 1 && m["e"] == "");
    CHECK(m.count("") == 1);
    CHECK(m["r"] == "2");

    // An empty string is one empty name, as before
    m.clear();
    CHECK(variables("", m, false));
    CHECK(m.size() == 1 && m.count("") == 1);

    // Only the first = splits
    m.clear();
    CHECK(variables("k=a=b", m, false));
    CHECK(m["k"] == "a=b");
}

static void test_variable_limit() {
    var_map_t m;
    CHECK(variables(numbered_vars(max_variables), m, false));
    CHECK(m.size() == max_variables);

    m.clear();
    CHECK(!variables(numbered_vars(max_variables + 1), m, false));
    CHECK(m.size() == max_variables);

    // Thousands, as an 8 KB query can carry, stop at the limit
    m.clear();
    CHECK(!variables(numbered_vars(3000), m, false));
    CHECK(m.size() == max_variables);

    // Repeating names already held doesn't count against it
    m.clear();
    auto s = numbered_vars(max_variables);
    CHECK(variables(s + "&" + s + "&v0=again", m, true));
    CHECK(m.size() == max_variables);
    CHECK(m["v0"] == "again");

    // Query and form variables share the map, and the limit
    m.clear();
    CHECK(variables(numbered_vars(200, "q"), m, false));
    CHECK(!variables(numbered_vars(100, "p"), m, true));
    CHECK(m.size() == max_variables);

    // A given limit
    m.clear();
    CHECK(variables("a=1&b=2", m, false, 2));
    CHECK(!variables("c=3", m, false, 2));
    CHECK(m.size() == 2 && m.count("c") == 0);
    CHECK(variables("a=9", m, false, 2));
    CHECK(m["a"] == "9");

    m.clear();
    CHECK(!variables("a=1", m, false, 0));
    CHECK(m.empty());
}

static void test_cookies() {
    var_map_t m;
    CHECK(cookies("a=1; b=two+words;c=%3B", m));
    CHECK(m.size() == 3);
    CHECK(m["a"] == "1");
    CHECK(m["b"] == "two words");
    CHECK(m["c"] == ";");

    // Leading spaces, an empty value, and a trailing piece with no =
    m.clear();
    CHECK(cookies("   x=; y=2; junk", m));
    CHECK(m.size() == 2);
    CHECK(m.count("x") == 1 && m["x"] == "");
    CHECK(m["y"] == "2");

    m.clear();
    CHECK(cookies("", m));
    CHECK(m.empty());

    m.clear();
    CHECK(cookies("k=a=b", m));
    CHECK(m["k"] == "a=b");

    m.clear();
    CHECK(cookies("d=1; d=2", m));
    CHECK(m.size() == 1 && m["d"] == "2");
}

static void test_cookie_limit() {
    var_map_t m;
    CHECK(cookies(numbered_cookies(max_cookies), m));
    CHECK(m.size() == max_cookies);

    m.clear();
    CHECK(!cookies(numbered_cookies(max_cookies + 1), m));
    CHECK(m.size() == max_cookies);

    m.clear();
    CHECK(!cookies(numbered_cookies(2000), m));
    CHECK(m.size() == max_cookies);

    m.clear();
    CHECK(cookies(numbered_cookies(max_cookies) + "; c0=again", m));
    CHECK(m.size() == max_cookies && m["c0"] == "again");

    m.clear();
    CHECK(!cookies("a=1; b=2", m, 1));
    CHECK(m.size() == 1 && m["a"] == "1");
}

// The regex the request path was cleaned with before; collapse_slashes must match it
static std::string regex_collapse(const std::string& s) {
    static const std::regex re("/+/");
    return std::regex_replace(s, re, "/");
}

static void test_collapse_slashes() {
    const char *corpus[] = {"", "/", "//", "///", "a", "a/", "a//", "/a", "//a", "/a/b", "//a//b//",
        "/devices/views/all/devices.json", "/devices//views///all/devices.json",
        "/system/status.json?x=//y", "a/b//c///d////e", "////////////////", "/%2F/%2f//",
        "/\\//", "/./..//./", "\x01//\xff//", "/a/ /b//"};

    for (const auto c : corpus)
        CHECK(collapse_slashes(c) == regex_collapse(c));

    CHECK(collapse_slashes("//devices///all//") == "/devices/all/");
    CHECK(collapse_slashes(std::string(8000, '/')) == "/");
    CHECK(collapse_slashes(std::string("a\0//b", 5)) == std::string("a\0/b", 4));

    // Random paths from a small alphabet, mostly slashes
    std::mt19937 rng(7);
    const char alphabet[] = {'/', '/', '/', 'a', 'b', '.', '%', '?', '\0'};
    for (unsigned i = 0; i < 20000; i++) {
        std::string s(rng() % 64, ' ');
        for (auto& ch : s)
            ch = alphabet[rng() % sizeof(alphabet)];
        CHECK(collapse_slashes(s) == regex_collapse(s));
    }
}

static void test_media_type() {
    constexpr auto form = "application/x-www-form-urlencoded";
    constexpr auto json = "application/json";

    CHECK(is_media_type("application/x-www-form-urlencoded", form));
    CHECK(is_media_type("application/x-www-form-urlencoded; charset=UTF-8", form));
    CHECK(is_media_type("application/x-www-form-urlencoded;charset=UTF-8", form));
    CHECK(is_media_type("Application/X-WWW-Form-URLEncoded; charset=utf-8", form));
    CHECK(is_media_type("application/x-www-form-urlencoded ; charset=UTF-8; x=y", form));
    CHECK(is_media_type("  application/x-www-form-urlencoded\t", form));
    CHECK(is_media_type("application/x-www-form-urlencoded;", form));
    CHECK(is_media_type("application/json", json));
    CHECK(is_media_type("application/json;charset=UTF-8", json));
    CHECK(is_media_type("\tAPPLICATION/JSON ;charset=UTF-8", json));

    CHECK(!is_media_type("", form));
    CHECK(!is_media_type(";", json));
    CHECK(!is_media_type("; application/json", json));
    CHECK(!is_media_type("application/jsonx", json));
    CHECK(!is_media_type("application/json-seq", json));
    CHECK(!is_media_type("application/jso", json));
    CHECK(!is_media_type("text/application/json", json));
    CHECK(!is_media_type("application/ json", json));
    CHECK(!is_media_type("multipart/form-data; boundary=x", form));
    CHECK(!is_media_type("application/json", form));
    CHECK(!is_media_type("application/x-www-form-urlencoded", json));
    CHECK(!is_media_type(std::string_view("application/json\0", 17), json));
    CHECK(!is_media_type("application/json\r\n", json));
}

static void test_classify_site() {
    constexpr auto same = request_site::same_origin;
    constexpr auto foreign = request_site::foreign;
    constexpr auto unknown = request_site::unknown;
    constexpr auto none = std::nullopt;
    constexpr auto host = "127.0.0.1:2501";

    // Not a browser
    CHECK(classify_site(none, none, "http", host) == unknown);
    CHECK(classify_site(none, none, "http", "") == unknown);

    // Sec-Fetch-Site wins, whatever Origin and Host say
    CHECK(classify_site("same-origin", none, "http", host) == same);
    CHECK(classify_site("none", none, "http", host) == same);
    CHECK(classify_site("Same-Origin", none, "http", host) == same);
    CHECK(classify_site("same-origin", "https://proxy.example", "http", "10.0.0.1:2501") == same);
    CHECK(classify_site("cross-site", none, "http", host) == foreign);
    CHECK(classify_site("cross-site", "http://127.0.0.1:2501", "http", host) == foreign);
    CHECK(classify_site("same-site", "http://127.0.0.1:80", "http", host) == foreign);
    CHECK(classify_site("", "http://127.0.0.1:2501", "http", host) == foreign);
    CHECK(classify_site("same-origin ", none, "http", host) == foreign);
    CHECK(classify_site("bogus", none, "http", host) == foreign);

    // Origin against scheme://Host
    CHECK(classify_site(none, "http://127.0.0.1:2501", "http", host) == same);
    CHECK(classify_site(none, "HTTP://127.0.0.1:2501", "HTTP", host) == same);
    CHECK(classify_site(none, "http://Kismet.Example:2501", "http", "kismet.example:2501") == same);
    CHECK(classify_site(none, "http://kismet.example", "http", "kismet.example") == same);
    CHECK(classify_site(none, "http://kismet.example", "http", "kismet.example:80") == same);
    CHECK(classify_site(none, "http://kismet.example:80", "http", "kismet.example") == same);
    CHECK(classify_site(none, "https://kismet.example", "https", "kismet.example") == same);
    CHECK(classify_site(none, "https://kismet.example", "https", "kismet.example:443") == same);
    CHECK(classify_site(none, "http://[::1]:2501", "http", "[::1]:2501") == same);
    CHECK(classify_site(none, "http://[FE80::1]", "http", "[fe80::1]:80") == same);

    CHECK(classify_site(none, "http://evil.example", "http", host) == foreign);
    CHECK(classify_site(none, "http://127.0.0.1:2502", "http", host) == foreign);
    CHECK(classify_site(none, "http://127.0.0.1", "http", host) == foreign);
    CHECK(classify_site(none, "https://127.0.0.1:2501", "http", host) == foreign);
    CHECK(classify_site(none, "http://127.0.0.1:2501", "https", host) == foreign);
    CHECK(classify_site(none, "https://kismet.example", "http", "kismet.example") == foreign);
    CHECK(classify_site(none, "http://kismet.example", "https", "kismet.example") == foreign);
    CHECK(classify_site(none, "http://[::1]:2501", "http", "[::2]:2501") == foreign);

    // Opaque and malformed origins, and Hosts that don't parse
    CHECK(classify_site(none, "null", "http", host) == foreign);
    CHECK(classify_site(none, "", "http", host) == foreign);
    CHECK(classify_site(none, "127.0.0.1:2501", "http", host) == foreign);
    CHECK(classify_site(none, "http://", "http", host) == foreign);
    CHECK(classify_site(none, "://127.0.0.1:2501", "http", host) == foreign);
    CHECK(classify_site(none, "http://127.0.0.1:2501/", "http", host) == foreign);
    CHECK(classify_site(none, "http://127.0.0.1:2501/x", "http", host) == foreign);
    CHECK(classify_site(none, "http://user@127.0.0.1:2501", "http", host) == foreign);
    CHECK(classify_site(none, "http://127.0.0.1:", "http", "127.0.0.1:") == foreign);
    CHECK(classify_site(none, "http://127.0.0.1:0", "http", "127.0.0.1:0") == foreign);
    CHECK(classify_site(none, "http://127.0.0.1:65536", "http", "127.0.0.1:65536") == foreign);
    CHECK(classify_site(none, "http://127.0.0.1:002501", "http", "127.0.0.1:002501") == foreign);
    CHECK(classify_site(none, "http://127.0.0.1:2501", "http", "") == foreign);
    CHECK(classify_site(none, "http://127.0.0.1:2501", "http", "127.0.0.1:2501 ") == foreign);
    CHECK(classify_site(none, "http://a b", "http", "a b") == foreign);
    CHECK(classify_site(none, "http://[]", "http", "[]") == foreign);
    CHECK(classify_site(none, "http://[::1", "http", "[::1") == foreign);
    CHECK(classify_site(none, "http://[::1]x", "http", "[::1]x") == foreign);
    CHECK(classify_site(none, "http://[g::1]", "http", "[g::1]") == foreign);
    CHECK(classify_site(none, "http://a:1:2", "http", "a:1:2") == foreign);
    CHECK(classify_site(none, std::string_view("http://a\0", 9), "http", "a") == foreign);
    CHECK(classify_site(none, "http://a\r\nX: y", "http", "a") == foreign);
    CHECK(classify_site(none, "1http://a", "http", "a") == foreign);
    CHECK(classify_site(none, "ht/tp://a", "http", "a") == foreign);
}

static void test_same_origin() {
    CHECK(same_origin("http://ui.example:8080", "http://ui.example:8080"));
    CHECK(same_origin("http://ui.example:8080", "http://ui.example:8080/"));
    CHECK(same_origin("http://ui.example:8080/", "HTTP://UI.example:8080"));
    CHECK(same_origin("https://ui.example", "https://ui.example:443"));
    CHECK(same_origin("http://[::1]:80", "http://[::1]"));

    CHECK(!same_origin("http://ui.example:8080", "http://ui.example:8081"));
    CHECK(!same_origin("http://ui.example", "https://ui.example"));
    CHECK(!same_origin("http://ui.example", "http://ui.example.evil"));
    CHECK(!same_origin("http://ui.example//", "http://ui.example"));
    CHECK(!same_origin("http://ui.example/x", "http://ui.example/x"));
    CHECK(!same_origin("null", "null"));
    CHECK(!same_origin("", ""));
    CHECK(!same_origin("ui.example", "ui.example"));
}

static void test_helper_websocket_origin() {
    // libwebsockets 4.3 over TLS: Host with no port, Origin http://
    CHECK(helper_websocket_origin("http://127.0.0.1", "127.0.0.1"));
    // https:// (5.x on TLS) is already the same origin, so it isn't an exception
    CHECK(!helper_websocket_origin("https://127.0.0.1", "127.0.0.1"));
    CHECK(classify_site(std::nullopt, "https://127.0.0.1", "https", "127.0.0.1") == request_site::same_origin);
    CHECK(helper_websocket_origin("http://sensor.example", "sensor.example"));
    CHECK(helper_websocket_origin("http://[::1]", "[::1]"));
    CHECK(helper_websocket_origin("http://[2001:db8::1]", "[2001:db8::1]"));

    // The TLS mismatch it exists for: classify_site calls it foreign on an https server
    CHECK(classify_site(std::nullopt, "http://127.0.0.1", "https", "127.0.0.1") == request_site::foreign);
    CHECK(classify_site(std::nullopt, "http://127.0.0.1", "http", "127.0.0.1") == request_site::same_origin);

    // Any port in the Host, even the default one, is a browser or another client
    CHECK(!helper_websocket_origin("http://h", "h:2630"));
    CHECK(!helper_websocket_origin("http://h:2630", "h:2630"));
    CHECK(!helper_websocket_origin("http://h", "h:80"));
    CHECK(!helper_websocket_origin("https://h", "h:443"));
    CHECK(!helper_websocket_origin("http://[::1]", "[::1]:2501"));

    // Exactly the Host text: no other host, case, port, path, slash or user info
    CHECK(!helper_websocket_origin("http://other", "h"));
    CHECK(!helper_websocket_origin("http://H", "h"));
    CHECK(!helper_websocket_origin("HTTP://h", "h"));
    CHECK(!helper_websocket_origin("http://h:80", "h"));
    CHECK(!helper_websocket_origin("http://h/", "h"));
    CHECK(!helper_websocket_origin("http://h/x", "h"));
    CHECK(!helper_websocket_origin("http://user@h", "h"));
    CHECK(!helper_websocket_origin("http://h.evil", "h"));
    CHECK(!helper_websocket_origin("ws://h", "h"));
    CHECK(!helper_websocket_origin("ftp://h", "h"));
    CHECK(!helper_websocket_origin("h", "h"));
    CHECK(!helper_websocket_origin("null", "null"));
    CHECK(!helper_websocket_origin("http://", ""));
    CHECK(!helper_websocket_origin("", ""));

    // Hosts that don't parse, unbracketed IPv6 (lws 4.3 with a bare IPv6 address) among them
    CHECK(!helper_websocket_origin("http://::1", "::1"));
    CHECK(!helper_websocket_origin("http://2001:db8::1", "2001:db8::1"));
    CHECK(!helper_websocket_origin("http://a b", "a b"));
    CHECK(!helper_websocket_origin("http://h:", "h:"));
    CHECK(!helper_websocket_origin("http://[]", "[]"));
    CHECK(!helper_websocket_origin(std::string_view("http://h\0", 9), std::string_view("h\0", 2)));
    CHECK(!helper_websocket_origin("http://h\r\nX: y", "h\r\nX: y"));
}

static bool basic_is(std::string_view authorization, std::string_view user, std::string_view password) {
    const auto b = basic_auth(authorization);
    return b.has_value() && b->user == user && b->password == password;
}

static void test_basic_auth() {
    CHECK(basic_is("Basic dTpw", "u", "p"));
    CHECK(basic_is("Basic b3JpZ2ludGVzdDpvcmlnaW50ZXN0", "origintest", "origintest"));
    CHECK(basic_is("Basic OnA=", "", "p"));
    CHECK(basic_is("Basic dTo=", "u", ""));
    CHECK(basic_is("Basic Og==", "", ""));
    // Split at the first colon
    CHECK(basic_is("Basic dTpwOnE=", "u", "p:q"));
    CHECK(basic_is("Basic dQB4OnAAcQ==", std::string_view("u\0x", 3), std::string_view("p\0q", 3)));
    CHECK(basic_is("Basic //46AQ==", "\xff\xfe", "\x01"));
    // Decoding stops at the first character outside the alphabet, as it did inline
    CHECK(basic_is("Basic dTpw garbage", "u", "p"));
    CHECK(basic_is("Basic dTpw\r\n", "u", "p"));

    // No colon, nothing decoded, or not Basic: nullopt, so the URI password is checked
    CHECK(!basic_auth("Basic Zm9v").has_value());
    CHECK(!basic_auth("Basic ").has_value());
    CHECK(!basic_auth("Basic").has_value());
    CHECK(!basic_auth("BasicdTpw").has_value());
    CHECK(!basic_auth("Basic !!!!").has_value());
    CHECK(!basic_auth("Basic  dTpw").has_value());
    CHECK(!basic_auth("basic dTpw").has_value());
    CHECK(!basic_auth("BASIC dTpw").has_value());
    CHECK(!basic_auth(" Basic dTpw").has_value());
    CHECK(!basic_auth("Basic\tdTpw").has_value());
    CHECK(!basic_auth("Bearer dTpw").has_value());
    CHECK(!basic_auth("Bearer x").has_value());
    CHECK(!basic_auth("Foo bar").has_value());
    CHECK(!basic_auth("").has_value());
    CHECK(!basic_auth(" ").has_value());
    CHECK(!basic_auth(std::string_view("Basic\0dTpw", 10)).has_value());

    // The 8 KB header limit bounds it in the server; a long value still decodes whole
    const std::string user(3000, 'a');
    const std::string pass(2999, 'b');
    std::string raw = user + ":" + pass;
    static constexpr char alpha[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string enc;
    for (size_t i = 0; i + 2 < raw.size(); i += 3) {
        const uint32_t v = (static_cast<uint8_t>(raw[i]) << 16) | (static_cast<uint8_t>(raw[i + 1]) << 8) |
            static_cast<uint8_t>(raw[i + 2]);
        enc += alpha[(v >> 18) & 0x3f];
        enc += alpha[(v >> 12) & 0x3f];
        enc += alpha[(v >> 6) & 0x3f];
        enc += alpha[v & 0x3f];
    }
    CHECK(raw.size() % 3 == 0);
    CHECK(basic_is("Basic " + enc, user, pass));
}

int main() {
    test_basic_auth();
    test_classify_site();
    test_same_origin();
    test_helper_websocket_origin();
    test_uri();
    test_variables();
    test_variable_limit();
    test_cookies();
    test_cookie_limit();
    test_collapse_slashes();
    test_media_type();

    if (failures != 0) {
        fprintf(stderr, "decode_test: %d failures\n", failures);
        return 1;
    }

    printf("decode_test: all passed\n");
    return 0;
}
