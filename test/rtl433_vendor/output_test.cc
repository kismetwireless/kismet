/* The helper's rtl_433 JSON writer (rtl433_output.c) against upstream's "-F json" writer
 * (output_file.c): byte for byte on ordinary records, alone and through
 * data_acquired_handler with the live "time" field and meta fields; and strict JSON where
 * upstream's isn't (verbatim "{...}" strings, control bytes, invalid UTF-8, nan and inf),
 * with records too large or too deep dropped whole.  Every value is synthetic.
 *
 *   tools/unit.sh <tree> test/rtl433_vendor/output_test.cc --src test/rtl433_vendor/upstream_ref.c \
 *       capture_sdr_rtl433_v2/rtl433_engine.c capture_sdr_rtl433_v2/rtl433_output.c \
 *       --cflags "-Icapture_sdr_rtl433_v2/rtl_433/include -Icapture_sdr_rtl433_v2" \
 *       --libs "<out>/asan/librtl433v.a -lrtlsdr -lusb-1.0" --flavor asan --out <out>
 *
 * with the archive from vendored_archive.sh (here) for the same flavor.
 */

#include <climits>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

#include "nlohmann/json.hpp"

extern "C" {
#include "data.h"
}

#include "rtl433_output.h"
#include "upstream_ref.h"

static int failures = 0;

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

static std::string ours(const data_t *d) {
    std::vector<char> buf(KIS_RTL433_JSON_MAX);
    int r = kis_rtl433_json_write(d, buf.data(), buf.size());

    if (r < 0)
        return std::string("<dropped>");

    CHECK(static_cast<size_t>(r) == strlen(buf.data()));
    return std::string(buf.data(), static_cast<size_t>(r));
}

static std::string upstream(data_t *d) {
    char *s = ref_upstream_json(d);
    std::string r = s != nullptr ? s : "<none>";
    free(s);
    return r;
}

static bool strict(const std::string &s, nlohmann::json *out = nullptr) {
    try {
        auto j = nlohmann::json::parse(s);
        if (!j.is_object())
            return false;
        if (out != nullptr)
            *out = j;
        return true;
    } catch (const std::exception &) {
        return false;
    }
}

/* Ordinary records: ours plus the newline equals upstream, and parses */
static void same(data_t *d, const char *what) {
    std::string o = ours(d);
    std::string u = upstream(d);

    if (o + "\n" != u) {
        fprintf(stderr, "FAIL %s: differs from upstream\n  ours: %s\n  up:   %s", what, o.c_str(), u.c_str());
        failures++;
    }

    if (!strict(o)) {
        fprintf(stderr, "FAIL %s: not strict JSON: %s\n", what, o.c_str());
        failures++;
    }

    data_free(d);
}

static void test_ordinary() {
    same(data_make(
            "model", "", DATA_STRING, "Synthetic-TH",
            "id", "", DATA_INT, 123,
            "channel", "", DATA_INT, 2,
            "battery_ok", "", DATA_INT, 1,
            "temperature_C", "", DATA_FORMAT, "%.1f C", DATA_DOUBLE, 21.75,
            "humidity", "", DATA_INT, 44,
            NULL), "sensor");

    same(data_make(
            "a", "", DATA_INT, INT_MIN,
            "b", "", DATA_INT, INT_MAX,
            "c", "", DATA_INT, 0,
            "d", "", DATA_DOUBLE, -0.0,
            "e", "", DATA_DOUBLE, -1234.56789,
            "f", "", DATA_DOUBLE, 1e300,
            "g", "", DATA_DOUBLE, 0.0005,
            "h", "", DATA_DOUBLE, std::numeric_limits<double>::max(),
            "i", "", DATA_DOUBLE, std::numeric_limits<double>::denorm_min(),
            NULL), "numbers");

    same(data_make(
            "s1", "", DATA_STRING, "",
            "s2", "", DATA_STRING, "tab\there\r\nnew \"quoted\" back\\slash",
            "s3", "", DATA_STRING, "caf\xc3\xa9 \xe2\x82\xac \xf0\x9f\x93\xa1",
            "s4", "", DATA_STRING, "{52}0123abcd",
            "s5", "", DATA_STRING, "trailing}",
            "s6", "", DATA_STRING, "/ slash and ~ tilde",
            NULL), "strings");

    int ints[] = { 1, -2, 3 };
    double dbls[] = { 0.1, -2.5, 1e6 };
    const char *strs[] = { "x", "y\"z", "" };

    same(data_make(
            "ai", "", DATA_ARRAY, data_array(3, DATA_INT, ints),
            "ad", "", DATA_ARRAY, data_array(3, DATA_DOUBLE, dbls),
            "as", "", DATA_ARRAY, data_array(3, DATA_STRING, strs),
            "ae", "", DATA_ARRAY, data_array(0, DATA_INT, nullptr),
            NULL), "arrays");

    data_t *rows[2] = {
        data_make("row", "", DATA_INT, 0, "code", "", DATA_STRING, "{36}abc", NULL),
        data_make("row", "", DATA_INT, 1, "len", "", DATA_DOUBLE, 2.5, NULL),
    };
    data_array_t *inner[2] = { data_array(3, DATA_INT, ints), data_array(0, DATA_DOUBLE, nullptr) };

    same(data_make(
            "model", "", DATA_STRING, "Flex",
            "rows", "", DATA_ARRAY, data_array(2, DATA_DATA, rows),
            "nested", "", DATA_ARRAY, data_array(2, DATA_ARRAY, inner),
            "obj", "", DATA_DATA, data_make("k", "", DATA_INT, 7, "o", "", DATA_DATA,
                    data_make("deep", "", DATA_STRING, "v", NULL), NULL),
            NULL), "nesting");

    same(data_make("only", "", DATA_INT, 1, NULL), "one field");
}

/* data_acquired_handler adds "time" and the meta fields, then hands the same record to
 * both outputs */
static void test_live() {
    for (int t = 0; t < 2; t++) {
        char *o = nullptr, *u = nullptr;
        data_t *d = data_make(
                "model", "", DATA_STRING, "Synthetic-TH",
                "id", "", DATA_INT, 77,
                "temperature_C", "", DATA_DOUBLE, -3.25,
                NULL);

        CHECK(ref_live_pair(d, t, &o, &u) == 0);
        CHECK(o != nullptr && u != nullptr);

        if (o != nullptr && u != nullptr) {
            nlohmann::json j;
            CHECK(strcmp(o, u) == 0);
            CHECK(strict(o, &j));
            CHECK(j.contains("mod") && j.contains("freq") && j.contains("rssi"));
            if (t)
                CHECK(j.contains("time") && j["time"].is_string() && strncmp(o, "{\"time\" : \"", 11) == 0);
            else
                CHECK(!j.contains("time"));
        }

        free(o);
        free(u);
    }
}

/* Where upstream's bytes aren't JSON, ours parse and keep the value */
static void hostile_string(const char *in, const std::string &want) {
    data_t *d = data_make("s", "", DATA_STRING, in, NULL);
    std::string o = ours(d);
    nlohmann::json j;

    if (!strict(o, &j) || !j["s"].is_string() || j["s"].get<std::string>() != want) {
        fprintf(stderr, "FAIL hostile string: %s\n", o.c_str());
        failures++;
    }

    data_free(d);
}

static void test_hostile() {
    /* Upstream really does emit these verbatim */
    {
        data_t *d = data_make("s", "", DATA_STRING, "{x}", NULL);
        CHECK(upstream(d) == "{\"s\" : {x}}\n");
        CHECK(!strict(upstream(d)));
        data_free(d);
    }

    hostile_string("{x}", "{x}");
    hostile_string("{0}", "{0}");
    hostile_string("{\"injected\" : 1}", "{\"injected\" : 1}");
    hostile_string("}", "}");
    hostile_string("{", "{");
    hostile_string("\x01\x1b[31m\x7f", "\x01\x1b[31m\x7f");
    hostile_string("a\xff" "b", "a\xef\xbf\xbd" "b");
    hostile_string("\xc0\xaf", "\xef\xbf\xbd\xef\xbf\xbd");
    hostile_string("\xed\xa0\x80", "\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd");
    hostile_string("\xe2\x82", "\xef\xbf\xbd\xef\xbf\xbd");
    hostile_string("\xf4\x90\x80\x80", "\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd");
    hostile_string("\xf0\x9f\x93", "\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd");
    hostile_string("ok \xf4\x8f\xbf\xbf", "ok \xf4\x8f\xbf\xbf");

    {
        data_t *d = data_make("s", "", DATA_STRING, "\x01\x7f", NULL);
        CHECK(ours(d) == "{\"s\" : \"\\u0001\\u007f\"}");
        data_free(d);
    }

    /* Hostile keys too */
    {
        data_t *d = data_make("k\"\x02\xff", "", DATA_INT, 1, NULL);
        nlohmann::json j;
        CHECK(strict(ours(d), &j) && j.contains("k\"\x02\xef\xbf\xbd"));
        data_free(d);
    }

    {
        double nd[] = { NAN, 1.0, -INFINITY };
        data_t *d = data_make(
                "n", "", DATA_DOUBLE, std::numeric_limits<double>::quiet_NaN(),
                "p", "", DATA_DOUBLE, std::numeric_limits<double>::infinity(),
                "a", "", DATA_ARRAY, data_array(3, DATA_DOUBLE, nd),
                NULL);
        CHECK(ours(d) == "{\"n\" : null, \"p\" : null, \"a\" : [null, 1.000, null]}");
        data_free(d);
    }

    /* A string value or array element that is NULL */
    {
        data_t d;
        memset(&d, 0, sizeof(d));
        d.key = const_cast<char *>("s");
        d.type = DATA_STRING;
        d.value.v_ptr = nullptr;
        CHECK(ours(&d) == "{\"s\" : null}");

        void *ptrs[2] = { nullptr, nullptr };
        data_array_t a;
        memset(&a, 0, sizeof(a));
        a.num_values = 2;
        a.type = DATA_STRING;
        a.values = ptrs;
        d.type = DATA_ARRAY;
        d.value.v_ptr = &a;
        CHECK(ours(&d) == "{\"s\" : [null, null]}");

        a.type = DATA_DATA;
        CHECK(ours(&d) == "{\"s\" : [null, null]}");

        /* An array element that is a NULL array, and a broken array */
        a.type = DATA_ARRAY;
        CHECK(ours(&d) == "<dropped>");
        a.values = nullptr;
        a.type = DATA_INT;
        CHECK(ours(&d) == "<dropped>");
        a.num_values = 0;
        CHECK(ours(&d) == "{\"s\" : []}");
        a.type = DATA_FORMAT;
        CHECK(ours(&d) == "{\"s\" : []}");
        a.num_values = 1;
        a.values = ptrs;
        CHECK(ours(&d) == "<dropped>");

        /* Types that never survive data_make */
        d.type = DATA_FORMAT;
        CHECK(ours(&d) == "<dropped>");
        d.type = DATA_COND;
        CHECK(ours(&d) == "<dropped>");
        d.type = static_cast<data_type_t>(99);
        CHECK(ours(&d) == "<dropped>");
    }

    /* Empty record */
    CHECK(ours(nullptr) == "{}");
}

static data_t *nest(int depth) {
    data_t *d = data_make("leaf", "", DATA_INT, 1, NULL);
    for (int i = 0; i < depth; i++)
        d = data_make("n", "", DATA_DATA, d, NULL);
    return d;
}

static data_t *nest_array(int depth) {
    int one = 1;
    data_array_t *a = data_array(1, DATA_INT, &one);
    for (int i = 1; i < depth; i++) {
        data_array_t *p[1] = { a };
        a = data_array(1, DATA_ARRAY, p);
    }
    return data_make("a", "", DATA_ARRAY, a, NULL);
}

static void test_limits() {
    /* Depth: the record is 0, each nested object or array one more */
    data_t *d = nest(KIS_RTL433_JSON_DEPTH);
    CHECK(strict(ours(d)));
    data_free(d);
    d = nest(KIS_RTL433_JSON_DEPTH + 1);
    CHECK(ours(d) == "<dropped>");
    data_free(d);
    d = nest_array(KIS_RTL433_JSON_DEPTH);
    CHECK(strict(ours(d)));
    data_free(d);
    d = nest_array(KIS_RTL433_JSON_DEPTH + 1);
    CHECK(ours(d) == "<dropped>");
    data_free(d);

    /* Size: exactly fitting, one byte short, and through the data_output */
    d = data_make("s", "", DATA_STRING, "abcdef", NULL);
    std::string full = ours(d);
    std::vector<char> buf(full.size() + 1);
    CHECK(kis_rtl433_json_write(d, buf.data(), buf.size()) == static_cast<int>(full.size()));
    CHECK(full == buf.data());
    buf.assign(buf.size(), 'x');
    CHECK(kis_rtl433_json_write(d, buf.data(), full.size()) == -1);
    CHECK(buf[0] == '\0');
    CHECK(kis_rtl433_json_write(d, buf.data(), 0) == -1);
    CHECK(kis_rtl433_json_write(d, nullptr, 10) == -1);
    data_free(d);

    struct got_t {
        int calls = 0;
        size_t len = 0;
    } got;

    auto cb = [](void *ctx, const char *json, size_t len) {
        auto g = static_cast<got_t *>(ctx);
        g->calls++;
        g->len = len;
        if (strlen(json) != len)
            abort();
    };

    struct data_output *out = kis_rtl433_output_new(cb, &got);
    CHECK(out != nullptr);

    /* A string that just fits ({"s" : ""} is 10 bytes, plus the NUL), then one byte over:
     * dropped whole, counted */
    std::string big(KIS_RTL433_JSON_MAX - 11, 'q');
    d = data_make("s", "", DATA_STRING, big.c_str(), NULL);
    data_output_print(out, d);
    CHECK(got.calls == 1 && got.len == KIS_RTL433_JSON_MAX - 1);
    data_free(d);

    big.push_back('q');
    d = data_make("s", "", DATA_STRING, big.c_str(), NULL);
    data_output_print(out, d);
    CHECK(got.calls == 1);
    CHECK(kis_rtl433_output_dropped(out) == 1);
    data_free(d);

    /* Escapes grow the output: 2100 control bytes are 12600 escaped */
    std::string ctl(2100, '\x01');
    d = data_make("s", "", DATA_STRING, ctl.c_str(), NULL);
    data_output_print(out, d);
    CHECK(got.calls == 1 && kis_rtl433_output_dropped(out) == 2);
    data_free(d);

    data_output_free(out);
    CHECK(kis_rtl433_output_dropped(nullptr) == 0);
}

int main() {
    test_ordinary();
    test_live();
    test_hostile();
    test_limits();

    if (failures) {
        fprintf(stderr, "output_test: %d failure(s)\n", failures);
        return 1;
    }

    printf("output_test: ok\n");
    return 0;
}
