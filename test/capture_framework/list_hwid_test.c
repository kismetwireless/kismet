/* Hardware ids in LISTREPORT entries and the OPENREPORT, as the framework writes them.
 *
 *   tools/unit.sh <tree> test/capture_framework/list_hwid_test.c --set framework --libs -llzma \
 *       --flavor asan
 *
 * A listed interface or opened source with a valid id carries it in field 7 / 12; without one,
 * or with one cf_hwid_ok refuses, the field is absent and everything else is unchanged.  A
 * hundred listed interfaces with the longest ids fit the frame the server takes, and every
 * entry is freed with cf_params_list_interface_free (LeakSanitizer checks it under asan).
 */

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "capture_framework.h"
#include "kis_external_packet.h"
#include "mpack/mpack.h"

static int failures = 0;

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

static unsigned char wire[1024 * 64];

/* Reads one frame of the given command from the out ring; its length, or 0 */
static size_t read_frame(kis_capture_handler_t *caph, unsigned int cmd) {
    kismet_external_frame_v3_t hdr;
    size_t len;

    if (kis_simple_ringbuf_read(caph->out_ringbuf, &hdr, sizeof(hdr)) != sizeof(hdr))
        return 0;

    len = ntohl(hdr.length);

    if (ntohs(hdr.pkt_type) != cmd || len > sizeof(wire) ||
            kis_simple_ringbuf_read(caph->out_ringbuf, wire, len) != len)
        return 0;

    return len;
}

/* Whether a string node equals s */
static int node_is(mpack_node_t n, const char *s) {
    return mpack_node_type(n) == mpack_type_str && mpack_node_strlen(n) == strlen(s) &&
        memcmp(mpack_node_str(n), s, strlen(s)) == 0;
}

static cf_params_list_interface_t *list_entry(const char *name, const char *hw_id) {
    cf_params_list_interface_t *li = calloc(1, sizeof(*li));

    if (li == NULL)
        abort();

    li->interface = strdup(name);
    li->hardware = strdup("test hardware");
    li->hw_id = hw_id == NULL ? NULL : strdup(hw_id);
    return li;
}

static void free_list(cf_params_list_interface_t **list, size_t n) {
    size_t i;

    for (i = 0; i < n; i++)
        cf_params_list_interface_free(list[i]);
    free(list);
}

static void test_hwid_ok(void) {
    char max[CF_HWID_MAX_LEN + 2];

    CHECK(cf_hwid_ok("usb:1-2.3"));
    CHECK(cf_hwid_ok("pci:0000:03:00.0"));
    CHECK(cf_hwid_ok("sys:0123456789abcdef"));
    CHECK(!cf_hwid_ok(NULL));
    CHECK(!cf_hwid_ok(""));
    CHECK(!cf_hwid_ok("usb:1-2 3"));
    CHECK(!cf_hwid_ok("usb:1-2/3"));
    CHECK(!cf_hwid_ok("usb:1-2\n"));
    CHECK(!cf_hwid_ok("usb:\xc3\xa9"));

    memset(max, 'a', sizeof(max));
    max[CF_HWID_MAX_LEN] = 0;
    CHECK(cf_hwid_ok(max));
    max[CF_HWID_MAX_LEN] = 'a';
    max[CF_HWID_MAX_LEN + 1] = 0;
    CHECK(!cf_hwid_ok(max));

    /* Freeing nothing is a no-op */
    cf_params_list_interface_free(NULL);
}

static void test_list(kis_capture_handler_t *caph) {
    const char *ids[] = { "usb:1-2.3", NULL, "bad id", "pci:0000:03:00.0" };
    const size_t n = sizeof(ids) / sizeof(ids[0]);
    cf_params_list_interface_t **list = calloc(n, sizeof(*list));
    mpack_tree_t tree;
    mpack_node_t root, iflist;
    size_t i, len;

    if (list == NULL)
        abort();

    for (i = 0; i < n; i++)
        list[i] = list_entry(i == 0 ? "wlan0" : i == 1 ? "wlan1" : i == 2 ? "wlan2" : "wlan3", ids[i]);

    CHECK(cf_send_listresp(caph, 5, 1, "", list, n) > 0);
    free_list(list, n);

    len = read_frame(caph, KIS_EXTERNAL_V3_KDS_LISTREPORT);
    CHECK(len > 0);

    mpack_tree_init_data(&tree, (const char *) wire, len);
    mpack_tree_parse(&tree);
    root = mpack_tree_root(&tree);
    iflist = mpack_node_map_uint(root, KIS_EXTERNAL_V3_KDS_LISTREPORT_FIELD_IFLIST);
    CHECK(mpack_node_array_length(iflist) == n);

    for (i = 0; i < n && i < mpack_node_array_length(iflist); i++) {
        mpack_node_t e = mpack_node_array_at(iflist, i);
        mpack_node_t id = mpack_node_map_uint_optional(e, KIS_EXTERNAL_V3_KDS_SUB_INTERFACE_FIELD_HWID);

        /* name, hardware, and the id only where it's valid */
        CHECK(node_is(mpack_node_map_uint(e, KIS_EXTERNAL_V3_KDS_SUB_INTERFACE_FIELD_HW), "test hardware"));

        if (i == 0 || i == 3) {
            CHECK(node_is(id, ids[i]));
            CHECK(mpack_node_map_count(e) == 3);
        } else {
            CHECK(mpack_node_is_missing(id));
            CHECK(mpack_node_map_count(e) == 2);
        }
    }

    CHECK(mpack_tree_destroy(&tree) == mpack_ok);
}

/* The longest ids on a hundred entries: the estimate covers them, and the frame fits */
static void test_list_many(kis_capture_handler_t *caph) {
    const size_t n = 100;
    cf_params_list_interface_t **list = calloc(n, sizeof(*list));
    char name[32], id[CF_HWID_MAX_LEN + 1];
    mpack_tree_t tree;
    mpack_node_t iflist;
    size_t i, len;

    if (list == NULL)
        abort();

    for (i = 0; i < n; i++) {
        snprintf(name, sizeof(name), "wlan%zu-%s", i, "abcdefghijklmnopqrstuvw");
        memset(id, '1', CF_HWID_MAX_LEN);
        id[CF_HWID_MAX_LEN] = 0;
        memcpy(id, "sys:", 4);
        snprintf(id + 4, 4, "%03zu", i);
        id[7] = '1';
        list[i] = list_entry(name, id);
    }

    CHECK(cf_send_listresp(caph, 6, 1, "", list, n) > 0);
    free_list(list, n);

    len = read_frame(caph, KIS_EXTERNAL_V3_KDS_LISTREPORT);
    CHECK(len > 0);
    CHECK(len + sizeof(kismet_external_frame_v3_t) <= MAX_EXTERNAL_FRAME_LEN);

    mpack_tree_init_data(&tree, (const char *) wire, len);
    mpack_tree_parse(&tree);
    iflist = mpack_node_map_uint(mpack_tree_root(&tree), KIS_EXTERNAL_V3_KDS_LISTREPORT_FIELD_IFLIST);
    CHECK(mpack_node_array_length(iflist) == n);
    CHECK(mpack_node_strlen(mpack_node_map_uint(mpack_node_array_at(iflist, n - 1),
                    KIS_EXTERNAL_V3_KDS_SUB_INTERFACE_FIELD_HWID)) == CF_HWID_MAX_LEN);
    CHECK(mpack_tree_destroy(&tree) == mpack_ok);
}

static void test_open(kis_capture_handler_t *caph, const char *hw_id, int expect) {
    cf_params_interface_t *iface = cf_params_interface_new();
    mpack_tree_t tree;
    mpack_node_t root, id;
    size_t len;

    iface->capif = strdup("wlan0mon");
    iface->hardware = strdup("test hardware");
    iface->hw_id = hw_id == NULL ? NULL : strdup(hw_id);

    CHECK(cf_send_openresp(caph, 9, 1, "", 127, "00000000-0000-0000-0000-000000000001", iface, NULL) > 0);
    cf_params_interface_free(iface);

    len = read_frame(caph, KIS_EXTERNAL_V3_KDS_OPENREPORT);
    CHECK(len > 0);

    mpack_tree_init_data(&tree, (const char *) wire, len);
    mpack_tree_parse(&tree);
    root = mpack_tree_root(&tree);
    id = mpack_node_map_uint_optional(root, KIS_EXTERNAL_V3_KDS_OPENREPORT_FIELD_HWID);

    CHECK(node_is(mpack_node_map_uint(root, KIS_EXTERNAL_V3_KDS_OPENREPORT_FIELD_CAPIF), "wlan0mon"));
    if (expect)
        CHECK(node_is(id, hw_id));
    else
        CHECK(mpack_node_is_missing(id));

    CHECK(mpack_tree_destroy(&tree) == mpack_ok);
}

int main(void) {
    kis_capture_handler_t *caph = cf_handler_init("list-hwid");

    if (caph == NULL)
        return 1;

    caph->use_ipc = 1;

    test_hwid_ok();
    test_list(caph);
    test_list_many(caph);
    test_open(caph, "usb:1-2.3", 1);
    test_open(caph, NULL, 0);
    test_open(caph, "usb:1-2\x1b[2J", 0);

    cf_handler_free(caph);
    free(caph);

    if (failures) {
        fprintf(stderr, "list_hwid_test: %d failure(s)\n", failures);
        return 1;
    }

    printf("list_hwid_test: ok\n");
    return 0;
}
