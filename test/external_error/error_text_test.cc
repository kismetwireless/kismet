/* Tests for the text of a capture tool's v3 ERROR as the server takes it
 * (kis_external_frame_text.h): the frame cf_send_error writes, missing and mistyped fields,
 * frames that can't be read, and the cleaning and length cap of what reaches logs.
 *
 *   make test/external_error/error_text_test && test/external_error/error_text_test
 */

#include "config.h"

#include <cstdio>
#include <string>
#include <string_view>

#include "kis_external_frame_text.h"
#include "kis_external_packet.h"
#include "kis_external_text.h"
#include "util.h"

#include "../external_listreport/mp_build.h"

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); \
        failures++; \
    } \
} while (0)

constexpr uint64_t field = KIS_EXTERNAL_V3_ERROR_FIELD_STRING;
constexpr size_t cap = kis_external_text::capture_text_max_len;
// A control byte escapes to 6 ("\u00XX"), an invalid one to 4 ("\xHH"); plus the "..." of a cut
constexpr size_t cleaned_max = 6 * cap + 3;

static std::string error_frame(std::string_view text) {
    return mp::map(1) + mp::uint(field) + mp::str(text);
}

static bool clean(const std::string& s) {
    for (const auto c : s) {
        const auto u = static_cast<unsigned char>(c);
        if (u < 0x20 || u == 0x7f)
            return false;
    }

    return is_printable_utf8(s) && s.size() <= cleaned_max;
}

// What cf_send_error writes: a map with the text, or an empty map for a NULL message
static void test_cf_send_error_frames() {
    CHECK(kis_external_error_text_v3(error_frame("decoder exited")) == std::string("decoder exited"));
    CHECK(kis_external_error_text_v3(mp::map(0)) == std::string());
    CHECK(kis_external_error_text_v3(error_frame("")) == std::string());
}

static void test_fields() {
    // Other keys are ignored, and an absent text is no text
    CHECK(kis_external_error_text_v3(mp::map(2) + mp::uint(7) + mp::uint(1) + mp::uint(field) + mp::str("x")) ==
            std::string("x"));
    CHECK(kis_external_error_text_v3(mp::map(1) + mp::uint(2) + mp::str("other")) == std::string());

    // The wrong type is a frame that can't be read
    CHECK(!kis_external_error_text_v3(mp::map(1) + mp::uint(field) + mp::uint(5)));
    CHECK(!kis_external_error_text_v3(mp::map(1) + mp::uint(field) + mp::bin("x")));
    CHECK(!kis_external_error_text_v3(mp::map(1) + mp::uint(field) + mp::arr(1) + mp::str("x")));
    CHECK(!kis_external_error_text_v3(mp::map(1) + mp::uint(field) + mp::map(1) + mp::uint(1) + mp::str("x")));
    CHECK(!kis_external_error_text_v3(mp::map(1) + mp::uint(field) + mp::nil()));
    CHECK(!kis_external_error_text_v3(mp::map(1) + mp::uint(field) + mp::boolean(true)));
}

static void test_unreadable() {
    CHECK(!kis_external_error_text_v3(""));
    CHECK(!kis_external_error_text_v3(mp::str("x")));
    CHECK(!kis_external_error_text_v3(mp::uint(5)));
    CHECK(!kis_external_error_text_v3(mp::arr(1) + mp::str("x")));
    CHECK(!kis_external_error_text_v3(error_frame("truncated").substr(0, 6)));
    CHECK(!kis_external_error_text_v3(mp::map(1)));
    CHECK(!kis_external_error_text_v3(std::string("\xc1", 1)));
}

static void test_view() {
    const auto content = error_frame("in place");
    const auto v = kis_external_frame_text(content, field);
    CHECK(v && *v == "in place");
    CHECK(v && v->data() >= content.data() && v->data() + v->size() <= content.data() + content.size());

    const auto empty = kis_external_frame_text(mp::map(0), field);
    CHECK(empty && empty->empty());
}

static void test_cleaning() {
    const auto esc = kis_external_error_text_v3(error_frame("a\x1b[2Jb\r\nc\x7f"));
    CHECK(esc && clean(*esc) && *esc == "a\\u001b[2Jb\\u000d\\u000ac\\u007f");

    const auto nul = kis_external_error_text_v3(error_frame(std::string_view("a\0b", 3)));
    CHECK(nul && clean(*nul) && *nul == "a\\u0000b");

    // U+202E RIGHT-TO-LEFT OVERRIDE
    const auto bidi = kis_external_error_text_v3(error_frame("a\xe2\x80\xae" "b"));
    CHECK(bidi && clean(*bidi) && *bidi == "a\\u202eb");

    // Overlong, surrogate, above U+10FFFF, bare continuation
    const auto bad = kis_external_error_text_v3(error_frame("\xc0\x80\xed\xa0\x80\xf4\x90\x80\x80\x80"));
    CHECK(bad && clean(*bad) && bad->find("\\xC0") != std::string::npos);

    const auto utf8 = kis_external_error_text_v3(error_frame("caf\xc3\xa9"));
    CHECK(utf8 && *utf8 == "caf\xc3\xa9");
}

// Cut to 1024 bytes before escaping, so the cleaned text grows to 6 bytes a byte at most
static void test_cap() {
    const std::string big(16 * 1024 - 64, 'A');
    const auto a = kis_external_error_text_v3(error_frame(big));
    CHECK(a && a->size() == cap + 3 && a->compare(0, cap, big, 0, cap) == 0 &&
            a->compare(cap, 3, "...") == 0);

    const std::string invalid(16 * 1024 - 64, '\xff');
    const auto i = kis_external_error_text_v3(error_frame(invalid));
    CHECK(i && i->size() == 4 * cap + 3 && clean(*i));

    const std::string worst(16 * 1024 - 64, '\x01');
    const auto w = kis_external_error_text_v3(error_frame(worst));
    CHECK(w && w->size() == cleaned_max && clean(*w));

    const std::string ctrl(cap, '\x01');
    const auto c = kis_external_error_text_v3(error_frame(ctrl));
    CHECK(c && c->size() == 6 * cap && clean(*c));

    const std::string exact(cap, 'B');
    CHECK(kis_external_error_text_v3(error_frame(exact)) == exact);
}

int main() {
    test_cf_send_error_frames();
    test_fields();
    test_unreadable();
    test_view();
    test_cleaning();
    test_cap();

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    printf("external error text tests passed\n");
    return 0;
}
