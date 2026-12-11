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

#ifndef __RTL433_ACQUIRE_H__
#define __RTL433_ACQUIRE_H__

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The rtl-sdr read loop on its own thread, handing each buffer to one consumer.
 *
 * The acquire thread runs rtl_433's sdr_start_sync; each buffer is published in a single
 * slot and the read callback waits until the consumer releases it, so the buffer stays
 * valid while it is decoded and USB backpressure works as in rtl_433.  The acquire thread
 * never calls the capture framework and has every signal blocked.
 *
 * Stopping: rtlsdr_cancel_async does nothing until the read loop runs, so stop sets a stop
 * flag (checked before the loop starts and in every callback, which then cancels itself)
 * and cancels again every 100 ms until the thread ends or the deadline passes.  A thread
 * that outlives the deadline is detached.  It is still in librtlsdr's read loop on the
 * device and its callbacks use the acquire state (they publish nothing once stopped, and
 * cancel the device), so the caller must leak the acquire state and the device, with the
 * engine that owns it; the decoders themselves are never touched. */

struct sdr_dev;

typedef struct rtl433_acq rtl433_acq_t;

typedef struct {
    const uint8_t *buf;
    size_t len;
    uint32_t sample_rate;
    uint32_t center_freq;
} rtl433_slot_t;

/* Monotonic milliseconds */
uint64_t rtl433_now_ms(void);

rtl433_acq_t *rtl433_acq_new(void);

/* Only when the thread was never started or was joined */
void rtl433_acq_free(rtl433_acq_t *acq);

/* Start reading dev (struct sdr_dev).  Returns -1 if the thread can't be created. */
int rtl433_acq_start(rtl433_acq_t *acq, struct sdr_dev *dev);

/* Wait up to ms for a buffer.  1: slot filled (release it when done), 0: timeout,
 * -1: the read loop ended by itself (rc in *loop_rc) or was stopped.  With cancellable,
 * deferred cancellation is enabled for the wait only; a cancel there sets the stop flag. */
int rtl433_acq_wait(rtl433_acq_t *acq, unsigned int ms, int cancellable, rtl433_slot_t *slot,
        int *loop_rc);

void rtl433_acq_release(rtl433_acq_t *acq);

/* No buffer for limit_ms: since the start, or since the consumer released the last one
 * (time the consumer holds a buffer, e.g. blocked sending, doesn't count) */
int rtl433_acq_stalled(rtl433_acq_t *acq, uint64_t now_ms, unsigned int limit_ms);

/* Stop and join by deadline_ms (rtl433_now_ms clock).  0: joined (or never started),
 * -1: the thread is still running and was detached; leak everything it can reach. */
int rtl433_acq_stop(rtl433_acq_t *acq, uint64_t deadline_ms);

/* Started and not yet stopped; for the thread that starts and stops it */
int rtl433_acq_running(const rtl433_acq_t *acq);

/* Buffers delivered since start */
unsigned long rtl433_acq_buffers(rtl433_acq_t *acq);

#ifdef __cplusplus
}
#endif

#endif
