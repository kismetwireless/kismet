/* The wait a remote helper's retry monitor takes before starting the next capture process.
 *
 *   tools/unit.sh <tree> test/capture_framework/remote_backoff_test.c --set framework \
 *       --libs "-llzma -lcap" --flavor asan
 *
 * As the server re-opening a local source with kismet.sources.retry_max_delay=60: 5 s after a
 * capture process that ended within a minute of starting (a failed connect or open, or a
 * source that came up and fell over), doubling for each such in a row up to 60 s, and 5 s
 * again after one that ran for a minute or more.  The count saturates instead of wrapping.
 * retry_monitor_test's grow case checks the monitor waits these.
 */

#include <limits.h>
#include <stdint.h>
#include <stdio.h>

#include "capture_framework.h"

static int failures = 0;

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

int main(void) {
    unsigned int n = 0, i;
    unsigned int want[] = { 5000, 10000, 20000, 40000, 60000, 60000, 60000 };

    /* A helper whose open fails at once, retried again and again */
    for (i = 0; i < sizeof(want) / sizeof(want[0]); i++) {
        n = cf_remote_retry_count(n, 300);
        CHECK(n == i + 1);
        CHECK(cf_remote_retry_delay_ms(n) == want[i]);
    }

    /* Up just under a minute is still a failure in a row */
    n = cf_remote_retry_count(n, 59999);
    CHECK(cf_remote_retry_delay_ms(n) == 60000);

    /* A minute or more starts over at 5 s, and the next quick failure doubles from there */
    n = cf_remote_retry_count(n, 60000);
    CHECK(n == 1 && cf_remote_retry_delay_ms(n) == 5000);
    n = cf_remote_retry_count(n, 0);
    CHECK(n == 2 && cf_remote_retry_delay_ms(n) == 10000);
    n = cf_remote_retry_count(n, UINT64_MAX);
    CHECK(n == 1 && cf_remote_retry_delay_ms(n) == 5000);

    /* No count yet waits the minimum; the count and the delay never wrap */
    CHECK(cf_remote_retry_delay_ms(0) == 5000);
    CHECK(cf_remote_retry_delay_ms(UINT_MAX) == 60000);
    CHECK(cf_remote_retry_count(UINT_MAX, 0) == UINT_MAX);
    CHECK(cf_remote_retry_count(UINT_MAX - 1, 0) == UINT_MAX);

    for (i = 1; i < 64; i++) {
        CHECK(cf_remote_retry_delay_ms(i) >= 5000 && cf_remote_retry_delay_ms(i) <= 60000);
        CHECK(cf_remote_retry_delay_ms(i + 1) >= cf_remote_retry_delay_ms(i));
    }

    if (failures) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }

    fprintf(stderr, "remote_backoff_test: all passed\n");
    return 0;
}
