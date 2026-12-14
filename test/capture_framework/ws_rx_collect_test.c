/* Websocket message reassembly: cf_ws_rx_collect.
 *
 *   tools/unit.sh <tree> test/capture_framework/ws_rx_collect_test.c --set framework \
 *       --libs "-llzma -lwebsockets" --flavor asan
 *
 * The server sends messages over 4 KB as continuation frames and libwebsockets
 * hands large frames over in chunks, so one Kismet frame reaches the helper in
 * pieces.  A message in one piece is used in place; split ones are copied into a
 * buffer allocated once at the cap set by cf_ws_rx_init.  A message over the cap
 * (or a failed allocation) is refused once and its tail dropped up to its final
 * piece, so the tail is never taken as a new message.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "capture_framework.h"

/* The allocation-failure case asks for SIZE_MAX / 2 bytes */
#if defined(__has_feature)
#if __has_feature(address_sanitizer)
#define WSRX_ASAN 1
#endif
#endif
#if defined(__SANITIZE_ADDRESS__)
#define WSRX_ASAN 1
#endif
#ifdef WSRX_ASAN
const char *__asan_default_options(void);
const char *__asan_default_options(void) {
    return "allocator_may_return_null=1";
}
#endif
#if defined(__has_feature)
#if __has_feature(memory_sanitizer)
const char *__msan_default_options(void);
const char *__msan_default_options(void) {
    return "allocator_may_return_null=1";
}
#endif
#endif
#if defined(__has_feature)
#if __has_feature(thread_sanitizer)
#define WSRX_TSAN 1
#endif
#endif
#if defined(__SANITIZE_THREAD__)
#define WSRX_TSAN 1
#endif
#ifdef WSRX_TSAN
const char *__tsan_default_options(void);
const char *__tsan_default_options(void) {
    return "allocator_may_return_null=1";
}
#endif

static int failures = 0;

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

static uint8_t pattern[CAP_FRAMEWORK_WS_RX_MAX + 16];

static void fill(void) {
    size_t i;

    for (i = 0; i < sizeof(pattern); i++)
        pattern[i] = (uint8_t) (i * 7 + 3);
}

/* Feed pattern[0..total) in pieces of size step; the result of the final piece */
static int feed(cf_ws_rx_t *rx, size_t total, size_t step, const uint8_t **msg, size_t *msg_len) {
    size_t pos = 0;
    int rc;

    do {
        size_t n = total - pos < step ? total - pos : step;
        int final = pos + n == total;

        rc = cf_ws_rx_collect(rx, pattern + pos, n, final, msg, msg_len);
        pos += n;
        if (!final && rc != 0)
            return rc == 1 ? 2 : rc;
    } while (pos < total);

    return rc;
}

static void test_whole(void) {
    cf_ws_rx_t rx;
    const uint8_t *msg;
    size_t len;

    cf_ws_rx_init(&rx, CAP_FRAMEWORK_WS_RX_MAX);
    CHECK(cf_ws_rx_collect(&rx, pattern, 100, 1, &msg, &len) == 1);
    CHECK(msg == pattern);
    CHECK(len == 100);
    CHECK(rx.buf == NULL);

    /* An empty non-final piece first still leaves a one-piece message in place */
    CHECK(cf_ws_rx_collect(&rx, pattern, 0, 0, &msg, &len) == 0);
    CHECK(cf_ws_rx_collect(&rx, pattern, 64, 1, &msg, &len) == 1);
    CHECK(msg == pattern && len == 64);
    CHECK(rx.buf == NULL);

    /* An empty message is handed on, for the frame parser to refuse */
    CHECK(cf_ws_rx_collect(&rx, NULL, 0, 1, &msg, &len) == 1);
    CHECK(len == 0);
    cf_ws_rx_free(&rx);
}

static void test_split(void) {
    static const size_t steps[] = { 1, 2, 7, 1000, 4096, 6000 };
    cf_ws_rx_t rx;
    const uint8_t *msg;
    size_t len, i;

    cf_ws_rx_init(&rx, CAP_FRAMEWORK_WS_RX_MAX);
    for (i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
        CHECK(feed(&rx, 12000, steps[i], &msg, &len) == 1);
        CHECK(len == 12000);
        CHECK(msg != NULL && memcmp(msg, pattern, 12000) == 0);
        CHECK(rx.len == 0);
    }

    /* Two and three pieces of uneven size */
    CHECK(cf_ws_rx_collect(&rx, pattern, 30, 0, &msg, &len) == 0);
    CHECK(cf_ws_rx_collect(&rx, pattern + 30, 70, 1, &msg, &len) == 1);
    CHECK(len == 100 && memcmp(msg, pattern, 100) == 0 && msg == rx.buf);

    CHECK(cf_ws_rx_collect(&rx, pattern, 5, 0, &msg, &len) == 0);
    CHECK(cf_ws_rx_collect(&rx, pattern + 5, 0, 0, &msg, &len) == 0);
    CHECK(cf_ws_rx_collect(&rx, pattern + 5, 300, 0, &msg, &len) == 0);
    CHECK(cf_ws_rx_collect(&rx, pattern + 305, 1, 1, &msg, &len) == 1);
    CHECK(len == 306 && memcmp(msg, pattern, 306) == 0);

    /* An empty final piece ends what is buffered */
    CHECK(cf_ws_rx_collect(&rx, pattern, 4096, 0, &msg, &len) == 0);
    CHECK(cf_ws_rx_collect(&rx, NULL, 0, 1, &msg, &len) == 1);
    CHECK(len == 4096 && memcmp(msg, pattern, 4096) == 0);

    /* Exactly the cap */
    CHECK(feed(&rx, CAP_FRAMEWORK_WS_RX_MAX, 4096, &msg, &len) == 1);
    CHECK(len == CAP_FRAMEWORK_WS_RX_MAX && memcmp(msg, pattern, len) == 0);
    cf_ws_rx_free(&rx);
}

static void test_over(void) {
    cf_ws_rx_t rx;
    const uint8_t *msg;
    size_t len;
    int rc;

    cf_ws_rx_init(&rx, CAP_FRAMEWORK_WS_RX_MAX);

    /* Over the cap mid-message: refused once, the tail dropped, a final piece of
     * the dropped message returns 0 and not a message */
    CHECK(feed(&rx, CAP_FRAMEWORK_WS_RX_MAX, 4096, &msg, &len) == 1);
    CHECK(cf_ws_rx_collect(&rx, pattern, 60000, 0, &msg, &len) == 0);
    CHECK(cf_ws_rx_collect(&rx, pattern, 6000, 0, &msg, &len) == -1);
    CHECK(msg == NULL && len == 0);
    CHECK(rx.discard == 1 && rx.len == 0);
    CHECK(cf_ws_rx_collect(&rx, pattern, 4096, 0, &msg, &len) == 0);
    CHECK(cf_ws_rx_collect(&rx, pattern, 20, 1, &msg, &len) == 0);
    CHECK(msg == NULL && len == 0);
    CHECK(rx.discard == 0);

    /* The next message is whole again */
    CHECK(cf_ws_rx_collect(&rx, pattern, 10, 0, &msg, &len) == 0);
    CHECK(cf_ws_rx_collect(&rx, pattern + 10, 10, 1, &msg, &len) == 1);
    CHECK(len == 20 && memcmp(msg, pattern, 20) == 0);

    /* Over the cap on the final piece: nothing left to drop */
    CHECK(cf_ws_rx_collect(&rx, pattern, 40000, 0, &msg, &len) == 0);
    CHECK(cf_ws_rx_collect(&rx, pattern, 40000, 1, &msg, &len) == -1);
    CHECK(rx.discard == 0 && rx.len == 0);
    CHECK(cf_ws_rx_collect(&rx, pattern, 8, 1, &msg, &len) == 1 && msg == pattern);

    /* A one-piece message over the cap */
    CHECK(cf_ws_rx_collect(&rx, pattern, CAP_FRAMEWORK_WS_RX_MAX + 1, 1, &msg, &len) == -1);
    CHECK(rx.discard == 0);
    CHECK(cf_ws_rx_collect(&rx, pattern, CAP_FRAMEWORK_WS_RX_MAX + 1, 0, &msg, &len) == -1);
    CHECK(rx.discard == 1);
    CHECK(cf_ws_rx_collect(&rx, NULL, 0, 1, &msg, &len) == 0);

    /* Cap + 1 in 4096 byte pieces, as the fake server's oversize mode sends it:
     * refused on the 1 byte final piece */
    rc = feed(&rx, CAP_FRAMEWORK_WS_RX_MAX + 1, 4096, &msg, &len);
    CHECK(rc == -1);
    CHECK(rx.discard == 0 && rx.len == 0);
    CHECK(cf_ws_rx_collect(&rx, pattern, 8, 1, &msg, &len) == 1 && msg == pattern);
    cf_ws_rx_free(&rx);
}

/* The cap is the collector's own: a buffer allocated at 16 never takes 64 or 40 bytes */
static void test_small_cap(void) {
    cf_ws_rx_t rx;
    const uint8_t *msg;
    size_t len;

    cf_ws_rx_init(&rx, 16);
    CHECK(cf_ws_rx_collect(&rx, pattern, 10, 0, &msg, &len) == 0);
    CHECK(rx.buf != NULL);
    CHECK(cf_ws_rx_collect(&rx, pattern, 64, 0, &msg, &len) == -1);
    CHECK(cf_ws_rx_collect(&rx, pattern, 1, 1, &msg, &len) == 0);
    CHECK(cf_ws_rx_collect(&rx, pattern, 10, 0, &msg, &len) == 0);
    CHECK(cf_ws_rx_collect(&rx, pattern, 40, 1, &msg, &len) == -1);
    CHECK(cf_ws_rx_collect(&rx, pattern, 64, 1, &msg, &len) == -1);
    CHECK(cf_ws_rx_collect(&rx, pattern, 6, 0, &msg, &len) == 0);
    CHECK(cf_ws_rx_collect(&rx, pattern + 6, 10, 1, &msg, &len) == 1);
    CHECK(len == 16 && memcmp(msg, pattern, 16) == 0);
    cf_ws_rx_free(&rx);
}

static void test_reset_free(void) {
    cf_ws_rx_t rx;
    const uint8_t *msg;
    size_t len;

    cf_ws_rx_init(&rx, CAP_FRAMEWORK_WS_RX_MAX);

    /* A reset mid-message leaves no stale bytes in the next one */
    CHECK(cf_ws_rx_collect(&rx, pattern + 100, 50, 0, &msg, &len) == 0);
    cf_ws_rx_reset(&rx);
    CHECK(rx.len == 0 && rx.buf != NULL);
    CHECK(cf_ws_rx_collect(&rx, pattern, 20, 0, &msg, &len) == 0);
    CHECK(cf_ws_rx_collect(&rx, pattern + 20, 20, 1, &msg, &len) == 1);
    CHECK(len == 40 && memcmp(msg, pattern, 40) == 0);

    /* A reset also ends a drop */
    CHECK(cf_ws_rx_collect(&rx, pattern, CAP_FRAMEWORK_WS_RX_MAX + 1, 0, &msg, &len) == -1);
    CHECK(rx.discard == 1);
    cf_ws_rx_reset(&rx);
    CHECK(cf_ws_rx_collect(&rx, pattern, 8, 0, &msg, &len) == 0);
    CHECK(cf_ws_rx_collect(&rx, pattern + 8, 8, 1, &msg, &len) == 1 && len == 16);

    /* Freed mid-message, then used again at the same cap */
    CHECK(cf_ws_rx_collect(&rx, pattern, 30, 0, &msg, &len) == 0);
    cf_ws_rx_free(&rx);
    CHECK(rx.buf == NULL && rx.len == 0 && rx.cap == CAP_FRAMEWORK_WS_RX_MAX);
    cf_ws_rx_free(&rx);
    CHECK(cf_ws_rx_collect(&rx, pattern, 3000, 0, &msg, &len) == 0);
    CHECK(cf_ws_rx_collect(&rx, pattern + 3000, 3000, 1, &msg, &len) == 1);
    CHECK(len == 6000 && memcmp(msg, pattern, 6000) == 0);
    cf_ws_rx_free(&rx);
}

/* malloc(SIZE_MAX / 2) fails: refused, and the message dropped like an oversized one */
static void test_alloc_fail(void) {
    cf_ws_rx_t rx;
    const uint8_t *msg;
    size_t len;

    cf_ws_rx_init(&rx, SIZE_MAX / 2);
    CHECK(cf_ws_rx_collect(&rx, pattern, 100, 1, &msg, &len) == 1 && msg == pattern);
    CHECK(cf_ws_rx_collect(&rx, pattern, 100, 0, &msg, &len) == -1);
    CHECK(rx.buf == NULL && rx.discard == 1 && rx.len == 0);
    CHECK(cf_ws_rx_collect(&rx, pattern, 100, 1, &msg, &len) == 0);
    CHECK(rx.discard == 0);
    CHECK(cf_ws_rx_collect(&rx, pattern, 100, 0, &msg, &len) == -1);
    CHECK(cf_ws_rx_collect(&rx, pattern, 100, 0, &msg, &len) == 0);
    CHECK(cf_ws_rx_collect(&rx, pattern, 100, 1, &msg, &len) == 0);
    cf_ws_rx_free(&rx);
}

int main(void) {
    fill();
    test_whole();
    test_split();
    test_over();
    test_small_cap();
    test_reset_free();
    /* A 32-bit malloc of SIZE_MAX / 2 can succeed */
    if (sizeof(size_t) >= 8)
        test_alloc_fail();

    if (failures) {
        fprintf(stderr, "ws_rx_collect_test: %d failures\n", failures);
        return 1;
    }

    printf("ws_rx_collect_test: ok\n");
    return 0;
}
