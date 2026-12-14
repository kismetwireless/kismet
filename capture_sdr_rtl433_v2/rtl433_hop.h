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

#ifndef __RTL433_HOP_H__
#define __RTL433_HOP_H__

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

#include "rtl433_acquire.h"
#include "rtl433_engine.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Retuning the rtl-sdr for channel hopping and channel sets.
 *
 * The framework's channel callback runs under its handler lock (service or hop thread) and
 * must not block, so it only posts the frequency to a mailbox.  The capture thread, which
 * owns the engine and the acquire thread, takes it between buffers and retunes: stop and
 * join the read loop, end the input at the old frequency, tune and reset the device,
 * restart the read loop, and drop the first samples while the tuner settles.  The device is
 * only ever tuned with no read loop running, so every buffer is labelled with the frequency
 * it was captured on.
 *
 * Locks: the mailbox mutex (the request and the bad set) is a leaf (taken under the
 * framework's handler_lock, never held across anything else).  Everything else here is
 * capture thread only. */

/* 10 ms at 1024 ksps, CU8; even, so IQ pairs stay aligned */
#define RTL433_SETTLE_BYTES 20480u

/* At most one retune per interval; only the newest request waits */
#define RTL433_HOP_MIN_MS 2000u

/* Frequencies the tuner refused, skipped (and refused as channels) until they expire; when
 * full, later failures aren't remembered and are simply tried again */
#define RTL433_HOP_BAD_MAX 32
#define RTL433_HOP_BAD_EXPIRE_MS 600000u

/* Refused frequencies reported from hopping, each once per RTL433_HOP_BAD_EXPIRE_MS; when
 * full, others are skipped without a report until one expires */
#define RTL433_HOP_NOTED_MAX 32

typedef struct {
    pthread_mutex_t mutex;
    uint32_t hz;
    uint64_t seq;
    /* The newest request came from a channel set, not the hop thread */
    int from_set;

    /* RTL433_HOP_BAD_EXPIRE_MS from init */
    unsigned int bad_expire_ms;
    uint32_t bad_hz[RTL433_HOP_BAD_MAX];
    uint64_t bad_until_ms[RTL433_HOP_BAD_MAX];
    unsigned int bad_count;
} rtl433_hop_box_t;

void rtl433_hop_box_init(rtl433_hop_box_t *box);
void rtl433_hop_box_destroy(rtl433_hop_box_t *box);

/* Replaces any request not yet taken */
void rtl433_hop_post(rtl433_hop_box_t *box, uint32_t hz, int from_set);

/* Drops a request not yet taken and the bad set, for a new open; the next take starts from
 * seen = 0 */
void rtl433_hop_clear(rtl433_hop_box_t *box);

/* 1 and the newest frequency if one was posted since *seen (updated), else 0; from_set may
 * be NULL */
int rtl433_hop_take(rtl433_hop_box_t *box, uint64_t *seen, uint32_t *hz, int *from_set);

/* The bad set, on the rtl433_now_ms clock; expired entries are dropped as they're seen */
void rtl433_hop_bad_add(rtl433_hop_box_t *box, uint32_t hz, uint64_t now_ms);
int rtl433_hop_bad_has(rtl433_hop_box_t *box, uint32_t hz, uint64_t now_ms);

typedef enum {
    RTL433_RETUNE_NONE = 0,         /* nothing pending, or not due yet */
    RTL433_RETUNE_SAME = 1,         /* already there; nothing touched */
    RTL433_RETUNE_SKIPPED = 2,      /* in the bad set; nothing touched */
    RTL433_RETUNE_OK = 3,
    RTL433_RETUNE_BAD_FREQ = 4,     /* the tuner refused it; back on the old frequency,
                                       reading; added to the bad set */
    RTL433_RETUNE_STOP_TIMEOUT = 5, /* the read thread didn't stop and was detached: leak */
    RTL433_RETUNE_DEVICE = 6,       /* tuning back failed too; stopped, the device is gone */
    RTL433_RETUNE_START = 7,        /* the read thread couldn't be restarted; stopped */
    RTL433_RETUNE_CLOSING = 8,      /* closing or shutting down; not restarted (the read
                                       loop may still run if closing was seen first) */
    RTL433_RETUNE_RESET = 9,        /* tuned, but the buffer reset failed; back on the old
                                       frequency, reading; not added to the bad set */
    RTL433_RETUNE_REFUSED = 10,     /* the tuner can't lock it (rtl433_tuner_refuses);
                                       nothing touched; hop_step adds it to the bad set */
} rtl433_retune_t;

/* Non-zero when the helper is closing or shutting down */
typedef int (*rtl433_hop_stop_fn)(void *ctx);

/* Retune to want, stopping the read loop by deadline_ms (rtl433_now_ms clock) if it runs,
 * and starting it again unless should_stop says otherwise.  should_stop is checked before
 * the stop, after it (so a close during the stop doesn't wait on a tune too) and before
 * the restart. */
rtl433_retune_t rtl433_retune(rtl433_acq_t *acq, kis_rtl433_engine_t *eng, uint32_t want,
        uint64_t deadline_ms, rtl433_hop_stop_fn should_stop, void *ctx);

typedef struct {
    /* RTL433_HOP_MIN_MS from init */
    unsigned int min_ms;

    uint64_t seen;
    uint64_t last_ms;
    int retuned;

    /* The last request taken came from a channel set */
    int from_set;

    size_t settle_left;

    unsigned long hops;
    uint64_t blind_ms;
    uint64_t max_ms;
    uint64_t took_ms;

    /* Refused frequencies already reported, until their time is up; RTL433_HOP_BAD_EXPIRE_MS
     * from init */
    unsigned int noted_expire_ms;
    uint32_t noted_hz[RTL433_HOP_NOTED_MAX];
    uint64_t noted_until_ms[RTL433_HOP_NOTED_MAX];
    unsigned int noted_count;
} rtl433_hop_state_t;

void rtl433_hop_state_init(rtl433_hop_state_t *st);

/* The capture loop's check, between buffers: a pending request, once min_ms has passed
 * since the last retune, goes to rtl433_retune unless it is the current frequency, in
 * the box's bad set, or one the tuner refuses (added to the bad set if there is room; no
 * time, retune or settle counted; REFUSED the first time in its noted period, else
 * SKIPPED).  want and from_set get the request; took_ms and the totals cover the
 * retune. */
rtl433_retune_t rtl433_hop_step(rtl433_hop_state_t *st, rtl433_hop_box_t *box,
        rtl433_acq_t *acq, kis_rtl433_engine_t *eng, unsigned int stop_ms,
        rtl433_hop_stop_fn should_stop, void *ctx, uint32_t *want);

/* Drop what is left of the settle time from the front of a buffer */
void rtl433_hop_settle(rtl433_hop_state_t *st, const uint8_t **buf, size_t *len);

#ifdef __cplusplus
}
#endif

#endif
