/*
    This file is part of Kismet

    Kismet is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

    Kismet is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with Kismet; if not, write to the Free Software
    Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
*/

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "rtl_433.h"
#include "sdr.h"

#include "rtl433_acquire.h"

/* rtl433_sdr.c */
int kis_rtl433_sdr_cancel(sdr_dev_t *dev);

/* Every wait is sliced so a stop and deadlines are seen promptly */
#define ACQ_SLICE_MS 100

struct rtl433_acq {
    pthread_mutex_t mutex;
    pthread_cond_t cond;

    pthread_t thread;
    int started;
    int done;
    int loop_rc;

    /* Set once to stop; always under the mutex */
    int stop;

    struct sdr_dev *dev;

    int full;
    rtl433_slot_t slot;
    uint64_t idle_since_ms;
    unsigned long buffers;
};

uint64_t rtl433_now_ms(void) {
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t) ts.tv_sec * 1000 + (uint64_t) ts.tv_nsec / 1000000;
}

/* The condvar's clock: monotonic where pthreads allows it (not macOS) */
#ifdef __APPLE__
#define ACQ_COND_CLOCK CLOCK_REALTIME
#else
#define ACQ_COND_CLOCK CLOCK_MONOTONIC
#endif

static void acq_timedwait(rtl433_acq_t *acq, unsigned int ms) {
    struct timespec ts;

    clock_gettime(ACQ_COND_CLOCK, &ts);
    ts.tv_sec += ms / 1000;
    ts.tv_nsec += (long) (ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec++;
        ts.tv_nsec -= 1000000000L;
    }

    pthread_cond_timedwait(&acq->cond, &acq->mutex, &ts);
}

rtl433_acq_t *rtl433_acq_new(void) {
    rtl433_acq_t *acq = (rtl433_acq_t *) calloc(1, sizeof(*acq));
    pthread_condattr_t attr;

    if (acq == NULL)
        return NULL;

    pthread_mutex_init(&acq->mutex, NULL);
    pthread_condattr_init(&attr);
#ifndef __APPLE__
    pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
#endif
    pthread_cond_init(&acq->cond, &attr);
    pthread_condattr_destroy(&attr);

    return acq;
}

void rtl433_acq_free(rtl433_acq_t *acq) {
    if (acq == NULL)
        return;

    pthread_cond_destroy(&acq->cond);
    pthread_mutex_destroy(&acq->mutex);
    free(acq);
}

/* sdr.c's read callback, on the acquire thread */
static void acq_cb(sdr_event_t *ev, void *ctx) {
    rtl433_acq_t *acq = (rtl433_acq_t *) ctx;
    int stop;

    if (!(ev->ev & SDR_EV_DATA) || ev->buf == NULL || ev->len <= 0)
        return;

    pthread_mutex_lock(&acq->mutex);

    if (!acq->stop) {
        acq->slot.buf = (const uint8_t *) ev->buf;
        acq->slot.len = (size_t) ev->len;
        acq->slot.sample_rate = ev->sample_rate;
        acq->slot.center_freq = ev->center_frequency;
        acq->full = 1;
        acq->buffers++;
        pthread_cond_broadcast(&acq->cond);

        while (acq->full && !acq->stop)
            acq_timedwait(acq, ACQ_SLICE_MS);

        acq->full = 0;
    }

    stop = acq->stop;
    pthread_mutex_unlock(&acq->mutex);

    /* A stop that came before read_async was running found nothing to cancel */
    if (stop)
        kis_rtl433_sdr_cancel(acq->dev);
}

static void *acq_thread(void *arg) {
    rtl433_acq_t *acq = (rtl433_acq_t *) arg;
    int r = 0;

    pthread_mutex_lock(&acq->mutex);
    if (!acq->stop) {
        pthread_mutex_unlock(&acq->mutex);
        r = sdr_start_sync(acq->dev, acq_cb, acq, DEFAULT_ASYNC_BUF_NUMBER, DEFAULT_BUF_LENGTH);
        pthread_mutex_lock(&acq->mutex);
    }

    acq->loop_rc = r;
    acq->done = 1;
    pthread_cond_broadcast(&acq->cond);
    pthread_mutex_unlock(&acq->mutex);

    return NULL;
}

int rtl433_acq_start(rtl433_acq_t *acq, struct sdr_dev *dev) {
    sigset_t all, old;
    int r;

    if (acq == NULL || dev == NULL || acq->started)
        return -1;

    acq->dev = dev;
    acq->stop = 0;
    acq->done = 0;
    acq->loop_rc = 0;
    acq->full = 0;
    acq->buffers = 0;
    acq->idle_since_ms = rtl433_now_ms();

    /* The new thread inherits the mask: signals stay with the framework's threads */
    sigfillset(&all);
    pthread_sigmask(SIG_SETMASK, &all, &old);
    r = pthread_create(&acq->thread, NULL, acq_thread, acq);
    pthread_sigmask(SIG_SETMASK, &old, NULL);

    if (r != 0)
        return -1;

    acq->started = 1;
    return 0;
}

static void acq_wait_cleanup(void *arg) {
    rtl433_acq_t *acq = (rtl433_acq_t *) arg;

    /* Cancelled in the wait: stop the reader, release the mutex the wait reacquired */
    acq->stop = 1;
    pthread_mutex_unlock(&acq->mutex);
}

int rtl433_acq_wait(rtl433_acq_t *acq, unsigned int ms, int cancellable, rtl433_slot_t *slot,
        int *loop_rc) {
    int oldstate = PTHREAD_CANCEL_DISABLE, oldtype, r;

    pthread_mutex_lock(&acq->mutex);

    if (!acq->full && !acq->done && !acq->stop) {
        if (cancellable) {
            pthread_cleanup_push(acq_wait_cleanup, acq);
            pthread_setcanceltype(PTHREAD_CANCEL_DEFERRED, &oldtype);
            pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, &oldstate);
            acq_timedwait(acq, ms);
            pthread_setcancelstate(oldstate, NULL);
            pthread_setcanceltype(oldtype, NULL);
            pthread_cleanup_pop(0);
        } else {
            acq_timedwait(acq, ms);
        }
    }

    if (acq->full && !acq->stop) {
        *slot = acq->slot;
        r = 1;
    } else if (acq->done || acq->stop) {
        if (loop_rc != NULL)
            *loop_rc = acq->loop_rc;
        r = -1;
    } else {
        r = 0;
    }

    pthread_mutex_unlock(&acq->mutex);
    return r;
}

void rtl433_acq_release(rtl433_acq_t *acq) {
    pthread_mutex_lock(&acq->mutex);
    acq->full = 0;
    acq->idle_since_ms = rtl433_now_ms();
    pthread_cond_broadcast(&acq->cond);
    pthread_mutex_unlock(&acq->mutex);
}

int rtl433_acq_stalled(rtl433_acq_t *acq, uint64_t now_ms, unsigned int limit_ms) {
    int r;

    pthread_mutex_lock(&acq->mutex);
    r = !acq->full && !acq->done && now_ms > acq->idle_since_ms &&
        now_ms - acq->idle_since_ms > limit_ms;
    pthread_mutex_unlock(&acq->mutex);

    return r;
}

int rtl433_acq_stop(rtl433_acq_t *acq, uint64_t deadline_ms) {
    int done;

    if (acq == NULL || !acq->started)
        return 0;

    pthread_mutex_lock(&acq->mutex);
    acq->stop = 1;
    pthread_cond_broadcast(&acq->cond);
    done = acq->done;
    pthread_mutex_unlock(&acq->mutex);

    while (!done) {
        /* Again each slice: a cancel before read_async ran was lost */
        kis_rtl433_sdr_cancel(acq->dev);

        pthread_mutex_lock(&acq->mutex);
        if (!acq->done) {
            uint64_t now = rtl433_now_ms();
            if (now >= deadline_ms) {
                pthread_mutex_unlock(&acq->mutex);
                break;
            }
            acq_timedwait(acq, (unsigned int) (deadline_ms - now < ACQ_SLICE_MS ?
                        deadline_ms - now : ACQ_SLICE_MS));
        }
        done = acq->done;
        pthread_mutex_unlock(&acq->mutex);
    }

    if (!done) {
        pthread_detach(acq->thread);
        acq->started = 0;
        return -1;
    }

    pthread_join(acq->thread, NULL);
    acq->started = 0;
    return 0;
}

int rtl433_acq_running(const rtl433_acq_t *acq) {
    return acq != NULL && acq->started;
}

unsigned long rtl433_acq_buffers(rtl433_acq_t *acq) {
    unsigned long n;

    pthread_mutex_lock(&acq->mutex);
    n = acq->buffers;
    pthread_mutex_unlock(&acq->mutex);

    return n;
}
