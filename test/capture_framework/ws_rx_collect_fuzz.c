/* libFuzzer harness: websocket message reassembly (cf_ws_rx_collect) against a
 * reference model.
 *
 *   tools/unit.sh <tree> test/capture_framework/ws_rx_collect_fuzz.c --set framework \
 *       --libs "-llzma -lwebsockets" --flavor fuzz [--time 60] [--corpus DIR]
 *
 * Input: [0..1] cap - 1 (little endian, so 1..65536), then piece records of
 * [len lo][len hi][flags]: flags bit 0 final, bit 1 reset first, bit 2 free first,
 * bit 3 len += 65536 (pieces larger than any cap), bit 4 pass NULL for an empty piece.
 * Each piece is copied into its own allocation of exactly len bytes, so a read past
 * it is an ASan report.  The model is plain concatenation plus the drop rule: a
 * message over cap returns -1 once, and its pieces up to the final one return 0.
 * Invariants: same return code, same message bytes, a one-piece message returned
 * in place, rx.len <= rx.cap, and the model's length and drop state.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "capture_framework.h"

#define PIECE_MAX (65536 * 2)

static uint8_t pattern[PIECE_MAX];
static uint8_t model[CAP_FRAMEWORK_WS_RX_MAX];

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    cf_ws_rx_t rx;
    size_t cap, mlen = 0, pos = 2, seq = 0;
    int mdiscard = 0;

    if (pattern[1] == 0) {
        size_t i;
        for (i = 0; i < sizeof(pattern); i++)
            pattern[i] = (uint8_t) (i * 131 + (i >> 8) + 1);
    }

    if (size < 2)
        return 0;

    cap = (size_t) (data[0] | (data[1] << 8)) + 1;
    if (cap > sizeof(model))
        cap = sizeof(model);
    cf_ws_rx_init(&rx, cap);

    while (pos + 3 <= size) {
        size_t len = (size_t) (data[pos] | (data[pos + 1] << 8));
        uint8_t flags = data[pos + 2];
        int final = flags & 1;
        int expect, rc;
        const uint8_t *msg;
        size_t msg_len;
        uint8_t *piece = NULL;
        size_t off;

        pos += 3;
        seq++;

        if (flags & 2) {
            cf_ws_rx_reset(&rx);
            mlen = 0;
            mdiscard = 0;
        }
        if (flags & 4) {
            cf_ws_rx_free(&rx);
            mlen = 0;
            mdiscard = 0;
        }
        if (flags & 8)
            len += 65536;

        off = (seq * 977) % (sizeof(pattern) - len + 1);
        if (len > 0 || !(flags & 16)) {
            piece = (uint8_t *) malloc(len > 0 ? len : 1);
            if (piece == NULL)
                abort();
            memcpy(piece, pattern + off, len);
        }

        /* The model */
        if (mdiscard) {
            if (final)
                mdiscard = 0;
            expect = 0;
        } else if (len > cap - mlen) {
            mlen = 0;
            mdiscard = !final;
            expect = -1;
        } else {
            memcpy(model + mlen, pattern + off, len);
            mlen += len;
            expect = final ? 1 : 0;
        }

        rc = cf_ws_rx_collect(&rx, piece, len, final, &msg, &msg_len);

        if (rc != expect) {
            fprintf(stderr, "piece %zu len %zu final %d: rc %d, model %d\n", seq, len, final, rc, expect);
            abort();
        }

        if (rc == 1) {
            if (msg_len != mlen || (mlen > 0 && memcmp(msg, model, mlen) != 0)) {
                fprintf(stderr, "piece %zu: message of %zu bytes differs from the model's %zu\n",
                        seq, msg_len, mlen);
                abort();
            }
            /* A message that came in one piece is the piece itself */
            if (mlen == len && msg != piece) {
                fprintf(stderr, "piece %zu: one-piece message was copied\n", seq);
                abort();
            }
            mlen = 0;
        } else if (msg != NULL || msg_len != 0) {
            fprintf(stderr, "piece %zu: rc %d with a message\n", seq, rc);
            abort();
        }

        if (rx.len > rx.cap || rx.len != mlen || rx.discard != mdiscard || rx.cap != cap) {
            fprintf(stderr, "piece %zu: state len %zu cap %zu discard %d, model %zu %zu %d\n",
                    seq, rx.len, rx.cap, rx.discard, mlen, cap, mdiscard);
            abort();
        }

        free(piece);
    }

    cf_ws_rx_free(&rx);
    return 0;
}

#ifndef KIS_UNIT_FUZZ
/* Without libFuzzer: run each file named on the command line once */
int main(int argc, char **argv) {
    int i;

    for (i = 1; i < argc; i++) {
        FILE *f = fopen(argv[i], "rb");
        uint8_t *buf;
        long n;

        if (f == NULL || fseek(f, 0, SEEK_END) != 0 || (n = ftell(f)) < 0 || fseek(f, 0, SEEK_SET) != 0) {
            if (f != NULL)
                fclose(f);
            continue;
        }
        buf = (uint8_t *) malloc(n > 0 ? (size_t) n : 1);
        if (buf != NULL && fread(buf, 1, (size_t) n, f) == (size_t) n)
            LLVMFuzzerTestOneInput(buf, (size_t) n);
        free(buf);
        fclose(f);
    }

    return 0;
}
#endif
