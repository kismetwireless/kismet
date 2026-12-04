#include "config.h"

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

int main() {
    test_collapse_slashes();
    test_media_type();

    if (failures != 0) {
        fprintf(stderr, "decode_test: %d failures\n", failures);
        return 1;
    }

    printf("decode_test: all passed\n");
    return 0;
}
