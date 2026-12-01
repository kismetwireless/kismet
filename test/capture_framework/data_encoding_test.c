/* Check the DATA map sizes and contents through both capture entry points.
 *   make test/capture_framework/data_encoding_test && test/capture_framework/data_encoding_test
 */

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "capture_framework.h"
#include "mpack/mpack.h"

static int check_frame(kis_capture_handler_t *caph, int multi, int gps_mode,
        int signal_mode, int flags, unsigned len) {
    static unsigned char payload[8192];
    static unsigned char wire[sizeof(payload) + 512];
    unsigned char head[] = { 1, 2 }, tail[] = { 3 };
    struct cf_params_gps gps = { .lat = 0.125, .lon = -140, .fix = 3, .gps_type = "test" };
    struct cf_params_signal signal = { 0 };
    struct timeval ts = { 1700000000, 123456 };
    kismet_external_frame_v3_t hdr;
    mpack_tree_t tree;
    mpack_node_t root, packet, content;
    const char *data;
    size_t wire_len, n;
    int r, valid;

    memset(payload, 0x5a, len);
    caph->gps_fixed_lat = gps_mode == 2 ? 0.125 : 0;
    caph->gps_fixed_lon = -140;
    atomic_store(&caph->switch_busy_start_ns, flags ? 1 : 0);
    if (signal_mode == 2) {
        signal.channel = "6";
        signal.signal_rssi = 35;
        signal.freq_khz = 2437000;
    }

    if (multi) {
        r = cf_send_data_multi(caph, NULL, 0, signal_mode ? &signal : NULL,
                gps_mode == 1 ? &gps : NULL, ts, 1, sizeof(head), head,
                len + 11, len, payload, sizeof(tail), tail);
    } else {
        r = cf_send_data(caph, NULL, 0, signal_mode ? &signal : NULL,
                gps_mode == 1 ? &gps : NULL, ts, 1, len + 11, len, payload);
    }
    if (r <= 0 || kis_simple_ringbuf_read(caph->out_ringbuf, &hdr, sizeof(hdr)) != sizeof(hdr))
        return 0;
    wire_len = ntohl(hdr.length);
    if (ntohs(hdr.pkt_type) != KIS_EXTERNAL_V3_KDS_PACKET || wire_len > sizeof(wire) ||
            kis_simple_ringbuf_read(caph->out_ringbuf, wire, wire_len) != wire_len)
        return 0;

    mpack_tree_init_data(&tree, (const char *) wire, wire_len);
    mpack_tree_parse(&tree);
    root = mpack_tree_root(&tree);
    packet = mpack_node_map_uint(root, KIS_EXTERNAL_V3_KDS_DATAREPORT_FIELD_PACKETBLOCK);
    content = mpack_node_map_uint(packet, KIS_EXTERNAL_V3_KDS_SUB_PACKET_FIELD_CONTENT);
    n = len + (multi ? sizeof(head) + sizeof(tail) : 0);
    valid = mpack_tree_size(&tree) == wire_len &&
        mpack_node_map_count(root) == 1 + (size_t) (gps_mode != 0) + (size_t) (signal_mode != 0) &&
        mpack_node_map_count(packet) == 5 + (size_t) flags &&
        mpack_node_u32(mpack_node_map_uint(packet, KIS_EXTERNAL_V3_KDS_SUB_PACKET_FIELD_LENGTH)) == n + 11 &&
        mpack_node_bin_size(content) == n;
    if (flags)
        valid = valid && mpack_node_u32(mpack_node_map_uint(packet,
                    KIS_EXTERNAL_V3_KDS_SUB_PACKET_FIELD_FLAGS)) == KIS_EXTERNAL_V3_PACKET_FLAG_CHANSWITCH;
    if (gps_mode)
        valid = valid && mpack_node_map_count(mpack_node_map_uint(root,
                    KIS_EXTERNAL_V3_KDS_DATAREPORT_FIELD_GPSBLOCK)) > 0;
    if (signal_mode)
        valid = valid && mpack_node_map_count(mpack_node_map_uint(root,
                    KIS_EXTERNAL_V3_KDS_DATAREPORT_FIELD_SIGNALBLOCK)) == (size_t) (signal_mode == 2 ? 3 : 0);

    data = mpack_node_bin_data(content);
    if (valid && multi)
        valid = memcmp(data, head, sizeof(head)) == 0 &&
            memcmp(data + sizeof(head) + len, tail, sizeof(tail)) == 0;
    if (valid && len != 0)
        valid = memcmp(data + (multi ? sizeof(head) : 0), payload, len) == 0;
    return mpack_tree_destroy(&tree) == mpack_ok && valid;
}

int main(void) {
    const unsigned lengths[] = { 0, 1, 64, 255, 256, 1500, 8192 };
    kis_capture_handler_t *caph = cf_handler_init("data-encoding");
    if (caph == NULL)
        return 1;
    caph->use_ipc = 1;
    for (int multi = 0; multi < 2; multi++)
        for (int gps = 0; gps < 3; gps++)
            for (int signal = 0; signal < 3; signal++)
                for (int flags = 0; flags < 2; flags++)
                    for (size_t l = 0; l < sizeof(lengths) / sizeof(lengths[0]); l++)
                        if (!check_frame(caph, multi, gps, signal, flags, lengths[l])) {
                            fprintf(stderr, "failed multi=%d gps=%d signal=%d flags=%d len=%u\n",
                                    multi, gps, signal, flags, lengths[l]);
                            return 1;
                        }
    cf_handler_free(caph);
    free(caph);
    puts("capture data encoding passed");
    return 0;
}
