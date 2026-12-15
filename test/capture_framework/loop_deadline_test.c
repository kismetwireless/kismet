/* The deadlines a capture service loop checks on each pass, TCP and websocket alike: the
 * server's PING stopping for over 15 s, and a graceful close the capture thread didn't
 * finish within its grace; and how long the loop may wait before checking again.
 *
 *   tools/unit.sh <tree> test/capture_framework/loop_deadline_test.c --set framework \
 *       --libs "-llzma -ldl" --flavor asan
 *
 * Times are CLOCK_MONOTONIC ms.  A ping clock of 0 means none yet and a close deadline of 0
 * none pending; the ping timeout wins when both are due; nothing wraps near UINT64_MAX.
 * ws_close_wake_test and remote_failed_open_test check the loops act on them.
 */

#include <stdint.h>
#include <stdio.h>

#include "capture_framework.h"

static int failures = 0;

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

#define T0      1000000ULL
#define MAX_MS  500U

int main(void) {
    /* Nothing pending: never due, wait the most */
    CHECK(cf_loop_deadline_due(T0, 0, 0) == CF_LOOP_DUE_NONE);
    CHECK(cf_loop_deadline_wait_ms(T0, 0, 0, MAX_MS) == 500);
    CHECK(cf_loop_deadline_due(UINT64_MAX, 0, 0) == CF_LOOP_DUE_NONE);

    /* No ping clock: no ping check, however late */
    CHECK(cf_loop_deadline_due(T0 + 1000000, 0, 0) == CF_LOOP_DUE_NONE);

    /* The ping timeout is due only past 15000 ms */
    CHECK(cf_loop_deadline_due(T0, T0, 0) == CF_LOOP_DUE_NONE);
    CHECK(cf_loop_deadline_wait_ms(T0, T0, 0, MAX_MS) == 500);
    CHECK(cf_loop_deadline_due(T0 + 14999, T0, 0) == CF_LOOP_DUE_NONE);
    CHECK(cf_loop_deadline_wait_ms(T0 + 14999, T0, 0, MAX_MS) == 2);
    CHECK(cf_loop_deadline_due(T0 + 15000, T0, 0) == CF_LOOP_DUE_NONE);
    CHECK(cf_loop_deadline_wait_ms(T0 + 15000, T0, 0, MAX_MS) == 1);
    CHECK(cf_loop_deadline_due(T0 + 15001, T0, 0) == CF_LOOP_DUE_PING);
    CHECK(cf_loop_deadline_wait_ms(T0 + 15001, T0, 0, MAX_MS) == 1);
    CHECK(cf_loop_deadline_due(T0 + 600000, T0, 0) == CF_LOOP_DUE_PING);
    /* The wait shrinks to the ping timeout as it nears */
    CHECK(cf_loop_deadline_wait_ms(T0 + 14700, T0, 0, MAX_MS) == 301);
    CHECK(cf_loop_deadline_wait_ms(T0 + 14501, T0, 0, MAX_MS) == 500);

    /* A ping stamped after now (clock taken out of order) is never due */
    CHECK(cf_loop_deadline_due(T0, T0 + 20000, 0) == CF_LOOP_DUE_NONE);
    CHECK(cf_loop_deadline_wait_ms(T0, T0 + 20000, 0, MAX_MS) == 500);

    /* The close deadline is due at its time */
    CHECK(cf_loop_deadline_due(T0 + 2999, T0, T0 + 3000) == CF_LOOP_DUE_NONE);
    CHECK(cf_loop_deadline_wait_ms(T0 + 2999, T0, T0 + 3000, MAX_MS) == 1);
    CHECK(cf_loop_deadline_due(T0 + 3000, T0, T0 + 3000) == CF_LOOP_DUE_CLOSE);
    CHECK(cf_loop_deadline_wait_ms(T0 + 3000, T0, T0 + 3000, MAX_MS) == 1);
    CHECK(cf_loop_deadline_due(T0 + 3001, T0, T0 + 3000) == CF_LOOP_DUE_CLOSE);
    CHECK(cf_loop_deadline_wait_ms(T0 + 3001, T0, T0 + 3000, MAX_MS) == 1);
    CHECK(cf_loop_deadline_wait_ms(T0 + 2800, T0, T0 + 3000, MAX_MS) == 200);
    CHECK(cf_loop_deadline_due(T0 + 3000, 0, T0 + 3000) == CF_LOOP_DUE_CLOSE);

    /* Both due: the ping timeout wins */
    CHECK(cf_loop_deadline_due(T0 + 16000, T0, T0 + 3000) == CF_LOOP_DUE_PING);
    CHECK(cf_loop_deadline_due(T0 + 15001, T0, T0 + 15001) == CF_LOOP_DUE_PING);

    /* The wait is to the nearer deadline, either way round */
    CHECK(cf_loop_deadline_wait_ms(T0 + 14800, T0, T0 + 14900, MAX_MS) == 100);
    CHECK(cf_loop_deadline_wait_ms(T0 + 14800, T0, T0 + 14990, MAX_MS) == 190);
    CHECK(cf_loop_deadline_wait_ms(T0 + 14900, T0, T0 + 15100, MAX_MS) == 101);

    /* Far deadlines wait at most max_ms; a max of 0 still waits 1 ms */
    CHECK(cf_loop_deadline_wait_ms(T0, T0, T0 + 3600000, MAX_MS) == 500);
    CHECK(cf_loop_deadline_wait_ms(T0, T0, T0 + 3600000, 0) == 1);
    CHECK(cf_loop_deadline_wait_ms(T0, 0, 0, 1) == 1);
    CHECK(cf_loop_deadline_wait_ms(T0, 0, UINT64_MAX, 4000000000U) == 4000000000U);

    /* Near UINT64_MAX nothing wraps */
    CHECK(cf_loop_deadline_due(UINT64_MAX, UINT64_MAX - 15000, 0) == CF_LOOP_DUE_NONE);
    CHECK(cf_loop_deadline_due(UINT64_MAX, UINT64_MAX - 15001, 0) == CF_LOOP_DUE_PING);
    CHECK(cf_loop_deadline_wait_ms(UINT64_MAX - 1, UINT64_MAX - 15001, 0, MAX_MS) == 1);
    CHECK(cf_loop_deadline_wait_ms(UINT64_MAX - 15001, UINT64_MAX - 15001, 0, MAX_MS) == 500);
    CHECK(cf_loop_deadline_due(UINT64_MAX - 1, UINT64_MAX - 10, 0) == CF_LOOP_DUE_NONE);
    CHECK(cf_loop_deadline_wait_ms(UINT64_MAX - 1, UINT64_MAX - 10, 0, MAX_MS) == 500);
    CHECK(cf_loop_deadline_wait_ms(0, UINT64_MAX, 0, MAX_MS) == 500);
    CHECK(cf_loop_deadline_due(UINT64_MAX, 1, UINT64_MAX) == CF_LOOP_DUE_PING);
    CHECK(cf_loop_deadline_due(UINT64_MAX, 0, UINT64_MAX) == CF_LOOP_DUE_CLOSE);
    CHECK(cf_loop_deadline_wait_ms(UINT64_MAX - 100, 0, UINT64_MAX, MAX_MS) == 100);
    CHECK(cf_loop_deadline_wait_ms(UINT64_MAX, 0, UINT64_MAX, MAX_MS) == 1);
    CHECK(cf_loop_deadline_wait_ms(1, 0, UINT64_MAX, MAX_MS) == 500);

    if (failures) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }

    fprintf(stderr, "loop_deadline_test: all passed\n");
    return 0;
}
