/* The drain of a child program's stdin queue (cf_ipc_service) writes straight from the
 * ring, also across its wrap point, and delivers the stream intact through partial
 * writes and EAGAIN on a small non-blocking pipe.
 *
 *   tools/unit.sh <tree> test/capture_framework/ipc_drain_test.c \
 *       --src simple_ringbuf_c.c mpack/mpack.c version.c firmware_file.c --libs -llzma
 *
 * Includes capture_framework.c to reach the static service function and to see each
 * write() it makes, so it links the rest of the framework set without it.
 */

#define _GNU_SOURCE 1
#include <sys/types.h>

ssize_t test_write(int fd, const void *buf, size_t len);
#define write test_write
#include "capture_framework.c"
#undef write

/* unistd.h was read under the macro and declared test_write instead */
extern ssize_t write(int fd, const void *buf, size_t len);

static int failures = 0;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

#define RING_SZ     16384
#define START_POS   10000
#define STREAM_LEN  (1024 * 1024)
#define PIPE_SZ     4096

static int watch_fd = -1;
static kis_simple_ringbuf_t *watch_rb;
static size_t n_writes, n_copied, n_to_end, n_partial, n_eagain;

ssize_t test_write(int fd, const void *buf, size_t len) {
    ssize_t r = write(fd, buf, len);

    if (fd != watch_fd)
        return r;

    n_writes++;

    if ((const uint8_t *) buf < watch_rb->buffer ||
            (const uint8_t *) buf + len > watch_rb->buffer + watch_rb->buffer_sz)
        n_copied++;
    else if ((const uint8_t *) buf + len == watch_rb->buffer + watch_rb->buffer_sz)
        n_to_end++;

    if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
        n_eagain++;
    else if (r >= 0 && (size_t) r < len)
        n_partial++;

    return r;
}

static uint8_t stream_byte(size_t i) {
    return (uint8_t) ((i * 131) ^ (i >> 9));
}

int main(void) {
    kis_capture_handler_t *caph;
    cf_ipc_t *ipc;
    pthread_mutexattr_t mutexattr;
    int p[2];
    uint8_t chunk[RING_SZ], rbuf[PIPE_SZ * 4];
    size_t queued = 0, received = 0, prefill = 0, i, idle = 0;
    int mismatch = 0;

    caph = cf_handler_init("ipcdrain");
    CHECK(caph != NULL);
    if (caph == NULL)
        return 1;

    CHECK(pipe(p) == 0);
    fcntl(p[1], F_SETFL, fcntl(p[1], F_GETFL, 0) | O_NONBLOCK);
    fcntl(p[0], F_SETFL, fcntl(p[0], F_GETFL, 0) | O_NONBLOCK);
#ifdef F_SETPIPE_SZ
    fcntl(p[1], F_SETPIPE_SZ, PIPE_SZ);
#endif

    /* No child: the test is the reader, so pid stays 0 and the record never reaches
     * cf_handler_free, which would signal it */
    ipc = (cf_ipc_t *) calloc(1, sizeof(cf_ipc_t));
    CHECK(ipc != NULL);
    if (ipc == NULL)
        return 1;
    ipc->running = 1;
    ipc->in_fd = p[1];
    ipc->out_fd = -1;
    ipc->err_fd = -1;
    pthread_mutexattr_init(&mutexattr);
    pthread_mutexattr_settype(&mutexattr, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&ipc->out_ringbuf_lock, &mutexattr);
    ipc->out_ringbuf = kis_simple_ringbuf_create(RING_SZ);
    CHECK(ipc->out_ringbuf != NULL);
    if (ipc->out_ringbuf == NULL)
        return 1;

    /* Start the queue near the end of the ring so the first drain already wraps */
    memset(chunk, 0, sizeof(chunk));
    kis_simple_ringbuf_write(ipc->out_ringbuf, chunk, START_POS);
    kis_simple_ringbuf_read(ipc->out_ringbuf, NULL, START_POS);

    /* Fill the pipe so the first drain meets EAGAIN; without F_SETPIPE_SZ (macOS) the
     * pipe is too large to ever fill from the reads below.  The reader discards these */
    for (;;) {
        ssize_t w = write(p[1], chunk, sizeof(chunk));
        if (w <= 0)
            break;
        prefill += (size_t) w;
    }
    CHECK(prefill > 0);

    watch_fd = p[1];
    watch_rb = ipc->out_ringbuf;
    cf_ipc_add_process(caph, ipc);

    while (received < STREAM_LEN && idle < 100000) {
        fd_set rset, wset;
        int max_fd = -1;
        size_t room, n;
        ssize_t r;

        pthread_mutex_lock(&ipc->out_ringbuf_lock);
        room = kis_simple_ringbuf_available(ipc->out_ringbuf);
        n = STREAM_LEN - queued < room ? STREAM_LEN - queued : room;
        for (i = 0; i < n; i++)
            chunk[i] = stream_byte(queued + i);
        if (n > 0)
            CHECK(kis_simple_ringbuf_write(ipc->out_ringbuf, chunk, n) == n);
        queued += n;
        pthread_mutex_unlock(&ipc->out_ringbuf_lock);

        FD_ZERO(&rset);
        FD_ZERO(&wset);
        pthread_mutex_lock(&caph->handler_lock);
        cf_ipc_set_fds(caph, 0, &rset, &wset, &max_fd);
        /* Writable or not: a full pipe has to come back as EAGAIN and keep the queue */
        if (cf_fd_selectable(p[1]))
            FD_SET(p[1], &wset);
        cf_ipc_service(caph, &rset, &wset);
        pthread_mutex_unlock(&caph->handler_lock);

        CHECK(ipc->running);
        if (!ipc->running)
            break;

        /* Read a little at a time so the pipe stays full and writes come back short */
        r = read(p[0], rbuf, (n_writes % 3 == 0) ? sizeof(rbuf) : PIPE_SZ / 3);
        if (r > 0) {
            size_t skip = prefill < (size_t) r ? prefill : (size_t) r;

            prefill -= skip;
            for (i = skip; i < (size_t) r; i++)
                if (rbuf[i] != stream_byte(received + i - skip))
                    mismatch = 1;
            received += (size_t) r - skip;
            idle = 0;
        } else {
            idle++;
        }
    }

    fprintf(stderr, "ipc drain: queued %zu received %zu, writes %zu copied %zu to-end %zu "
            "partial %zu eagain %zu\n", queued, received, n_writes, n_copied, n_to_end,
            n_partial, n_eagain);

    CHECK(received == STREAM_LEN);
    CHECK(!mismatch);
    CHECK(kis_simple_ringbuf_used(ipc->out_ringbuf) == 0);
    /* Every write came from the ring itself, and the wrap point was crossed */
    CHECK(n_copied == 0);
    CHECK(n_to_end > 0);
    /* The short write and full pipe paths both ran */
    CHECK(n_partial > 0);
    CHECK(n_eagain > 0);

    pthread_mutex_lock(&caph->handler_lock);
    pthread_mutex_lock(&caph->out_ringbuf_lock);
    caph->ipc_list = NULL;
    pthread_mutex_unlock(&caph->out_ringbuf_lock);
    pthread_mutex_unlock(&caph->handler_lock);

    kis_simple_ringbuf_free(ipc->out_ringbuf);
    pthread_mutex_destroy(&ipc->out_ringbuf_lock);
    free(ipc);
    close(p[0]);
    close(p[1]);
    cf_handler_free(caph);
    free(caph);

    if (failures) {
        fprintf(stderr, "FAILED: %d\n", failures);
        return 1;
    }
    fprintf(stderr, "PASS\n");
    return 0;
}
