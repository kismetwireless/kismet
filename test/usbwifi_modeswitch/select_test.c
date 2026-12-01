/* Tests for kismet_cap_usbwifi_modeswitch's --device parser and matcher.
 *
 *   tools/unit.sh <tree> test/usbwifi_modeswitch/select_test.c \
 *       capture_userspace_usb_wifi/modeswitch_select.c [--flavor asan|ubsan]
 *   tools/unit.sh <tree> test/usbwifi_modeswitch/select_test.c \
 *       capture_userspace_usb_wifi/modeswitch_select.c --flavor fuzz [--time 60]
 *
 * Paths parse to the form libusb paths are printed in, ids to their values; anything else
 * is refused and leaves the selector matching nothing in particular (MS_SELECT_ALL is
 * never returned with success).  The fuzz target checks that a parsed path reparses to
 * itself and stays inside its buffer. */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "capture_userspace_usb_wifi/modeswitch_select.h"

static void check_parsed(const struct ms_selector *sel) {
    if (sel->kind == MS_SELECT_PATH) {
        struct ms_selector again;

        if (memchr(sel->path, '\0', sizeof(sel->path)) == NULL)
            abort();
        if (ms_parse_selector(sel->path, &again) != 0 || again.kind != MS_SELECT_PATH ||
                strcmp(again.path, sel->path) != 0)
            abort();
        if (!ms_selector_match(sel, 0, 0, sel->path))
            abort();
    } else if (sel->kind == MS_SELECT_ID) {
        if (!ms_selector_match(sel, sel->vid, sel->pid, NULL) ||
                ms_selector_match(sel, (uint16_t) (sel->vid ^ 1), sel->pid, NULL))
            abort();
    } else {
        abort();
    }
}

#ifdef KIS_UNIT_FUZZ

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char buf[MS_SELECTOR_MAX_LEN * 2];
    struct ms_selector sel;

    if (size >= sizeof(buf))
        size = sizeof(buf) - 1;
    memcpy(buf, data, size);
    buf[size] = '\0';

    if (ms_parse_selector(buf, &sel) == 0)
        check_parsed(&sel);
    else if (sel.kind != MS_SELECT_ALL)
        abort();

    return 0;
}

#else

static int failures;

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        failures++; \
    } \
} while (0)

static void good_path(const char *arg, const char *want) {
    struct ms_selector sel;
    int r = ms_parse_selector(arg, &sel);

    CHECK(r == 0);
    CHECK(sel.kind == MS_SELECT_PATH);
    if (r != 0 || strcmp(sel.path, want) != 0) {
        fprintf(stderr, "FAIL path '%s' gave '%s', want '%s'\n", arg, sel.path, want);
        failures++;
        return;
    }
    check_parsed(&sel);
}

static void good_id(const char *arg, uint16_t vid, uint16_t pid) {
    struct ms_selector sel;

    CHECK(ms_parse_selector(arg, &sel) == 0);
    CHECK(sel.kind == MS_SELECT_ID);
    CHECK(sel.vid == vid);
    CHECK(sel.pid == pid);
    if (sel.kind == MS_SELECT_ID)
        check_parsed(&sel);
}

static void bad(const char *arg) {
    struct ms_selector sel;

    memset(&sel, 0x5a, sizeof(sel));
    if (ms_parse_selector(arg, &sel) != -EINVAL) {
        fprintf(stderr, "FAIL accepted '%s'\n", arg ? arg : "(null)");
        failures++;
    }
    CHECK(sel.kind == MS_SELECT_ALL);
}

int main(void) {
    struct ms_selector sel;
    char longarg[MS_SELECTOR_MAX_LEN + 2];

    good_path("1-2", "1-2");
    good_path("1-2.3", "1-2.3");
    good_path("001-02.003", "1-2.3");
    good_path("255-255.255.255.255.255.255.255", "255-255.255.255.255.255.255.255");
    good_path("3-1.1.1.1.1.1.1", "3-1.1.1.1.1.1.1");

    bad(NULL);
    bad("");
    bad("1");
    bad("1-");
    bad("-1");
    bad("0-1");
    bad("1-0");
    bad("256-1");
    bad("1-256");
    bad("0001-1");
    bad("1-0002");
    bad("1-2.");
    bad("1-2..3");
    bad("1-2.3.4.5.6.7.8.9");
    bad("1-1.1.1.1.1.1.1.1");
    bad("1-2 ");
    bad(" 1-2");
    bad("1-2.3x");
    bad("+1-2");
    bad("1--2");
    bad("1-2-3");
    bad("1-\xff");
    bad("/dev/sda");
    bad("../1-2");

    good_id("0bda:1a2b", 0x0bda, 0x1a2b);
    good_id("0BDA:1A2B", 0x0bda, 0x1a2b);
    good_id("bda:1a2b", 0x0bda, 0x1a2b);
    good_id("0:0", 0, 0);
    good_id("ffff:ffff", 0xffff, 0xffff);

    bad(":");
    bad("0bda:");
    bad(":1a2b");
    bad("0bda1a2b");
    bad("0bda:1a2b:");
    bad("0bda::1a2b");
    bad("10bda:1a2b");
    bad("0bda:1a2b0");
    bad("0x0bda:0x1a2b");
    bad("0bda:1a2g");
    bad("0bda:1a2b ");
    bad("-1:1");
    bad("1-2:3");

    /* Too long to consider, whatever it holds */
    memset(longarg, '1', sizeof(longarg) - 1);
    longarg[sizeof(longarg) - 1] = '\0';
    bad(longarg);

    /* Matching */
    CHECK(ms_parse_selector("001-02.03", &sel) == 0);
    CHECK(ms_selector_match(&sel, 0x0bda, 0x1a2b, "1-2.3"));
    CHECK(!ms_selector_match(&sel, 0x0bda, 0x1a2b, "1-2.30"));
    CHECK(!ms_selector_match(&sel, 0x0bda, 0x1a2b, "1-2"));
    CHECK(!ms_selector_match(&sel, 0x0bda, 0x1a2b, "11-2.3"));
    CHECK(!ms_selector_match(&sel, 0x0bda, 0x1a2b, NULL));

    CHECK(ms_parse_selector("0bda:1a2b", &sel) == 0);
    CHECK(ms_selector_match(&sel, 0x0bda, 0x1a2b, "9-9"));
    CHECK(!ms_selector_match(&sel, 0x0bda, 0x1a2c, "9-9"));
    CHECK(!ms_selector_match(&sel, 0x0bdb, 0x1a2b, "9-9"));

    memset(&sel, 0, sizeof(sel));
    sel.kind = MS_SELECT_ALL;
    CHECK(ms_selector_match(&sel, 1, 2, NULL));

    if (failures) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }

    printf("select_test: all passed\n");
    return 0;
}

#endif
