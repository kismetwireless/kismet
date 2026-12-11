/* The channel-control advert in the OPENREPORT, as the framework writes it.
 *
 *   tools/unit.sh <tree> test/capture_framework/open_chanctl_test.c --set framework --libs -llzma \
 *       --flavor asan
 *
 * A helper with a chancontrol callback sends field 13 as true in every OPENREPORT, a helper
 * without one leaves it out, and nothing else in the report changes.  A minimal report and one
 * with 32 channels of 32 characters fit their size estimates and parse.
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

static int test_chancontrol(kis_capture_handler_t *caph, uint32_t seqno, void *privchan, char *msg) {
    (void) caph;
    (void) seqno;
    (void) privchan;
    (void) msg;
    return 1;
}

/* Sends an OPENREPORT and returns the map size; *chanctl is -1 when field 13 is absent, else
 * its value, or -2 when it isn't a bool */
static size_t open_report(kis_capture_handler_t *caph, unsigned int success, size_t nchans,
        int *chanctl) {
    cf_params_interface_t *iface = NULL;
    mpack_tree_t tree;
    mpack_node_t root, n;
    size_t len, count = 0, i;

    *chanctl = -3;

    if (nchans > 0) {
        iface = cf_params_interface_new();
        if (iface == NULL)
            abort();

        iface->capif = strdup("rtl433-0");
        iface->chanset = strdup("433.92MHz");
        iface->channels = calloc(nchans, sizeof(char *));
        if (iface->capif == NULL || iface->chanset == NULL || iface->channels == NULL)
            abort();

        iface->channels_len = nchans;
        for (i = 0; i < nchans; i++) {
            char name[33];

            /* 32 characters: 4 digits, '.', 24 digits and a 3-letter unit */
            snprintf(name, sizeof(name), "%04zu.000000000000000000000000MHz", 100 + i);
            CHECK(strlen(name) == 32);
            if ((iface->channels[i] = strdup(name)) == NULL)
                abort();
        }
    }

    CHECK(cf_send_openresp(caph, 9, success, NULL, 0, NULL, iface, NULL) > 0);
    if (iface != NULL)
        cf_params_interface_free(iface);

    len = read_frame(caph, KIS_EXTERNAL_V3_KDS_OPENREPORT);
    CHECK(len > 0);
    CHECK(len + sizeof(kismet_external_frame_v3_t) <= MAX_EXTERNAL_FRAME_LEN);
    if (len == 0)
        return 0;

    mpack_tree_init_data(&tree, (const char *) wire, len);
    mpack_tree_parse(&tree);
    root = mpack_tree_root(&tree);
    count = mpack_node_map_count(root);

    n = mpack_node_map_uint_optional(root, KIS_EXTERNAL_V3_KDS_OPENREPORT_FIELD_CHANCTL);
    if (mpack_node_is_missing(n))
        *chanctl = -1;
    else if (mpack_node_type(n) != mpack_type_bool)
        *chanctl = -2;
    else
        *chanctl = mpack_node_bool(n) ? 1 : 0;

    if (nchans > 0)
        CHECK(mpack_node_array_length(mpack_node_map_uint(root,
                        KIS_EXTERNAL_V3_KDS_OPENREPORT_FIELD_CHAN_LIST)) == nchans);

    CHECK(mpack_tree_destroy(&tree) == mpack_ok);
    return count;
}

int main(void) {
    kis_capture_handler_t *caph = cf_handler_init("open-chanctl");
    size_t without_min, without_max, with_min, with_max, with_fail;
    int chanctl;

    if (caph == NULL)
        return 1;

    caph->use_ipc = 1;

    /* No callback: no field */
    without_min = open_report(caph, 1, 0, &chanctl);
    CHECK(chanctl == -1);
    without_max = open_report(caph, 1, 32, &chanctl);
    CHECK(chanctl == -1);

    cf_handler_set_chancontrol_cb(caph, test_chancontrol);

    /* With one: true, one more map entry, on success and on a failed open */
    with_min = open_report(caph, 1, 0, &chanctl);
    CHECK(chanctl == 1);
    with_max = open_report(caph, 1, 32, &chanctl);
    CHECK(chanctl == 1);
    with_fail = open_report(caph, 0, 0, &chanctl);
    CHECK(chanctl == 1);

    CHECK(with_min == without_min + 1);
    CHECK(with_max == without_max + 1);
    CHECK(with_fail == with_min);

    cf_handler_free(caph);
    free(caph);

    if (failures) {
        fprintf(stderr, "open_chanctl_test: %d failure(s)\n", failures);
        return 1;
    }

    printf("open_chanctl_test: ok\n");
    return 0;
}
