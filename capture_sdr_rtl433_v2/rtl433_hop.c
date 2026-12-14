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

#include <string.h>

#include "rtl433_hop.h"
#include "rtl433_opts.h"

void rtl433_hop_box_init(rtl433_hop_box_t *box) {
    memset(box, 0, sizeof(*box));
    pthread_mutex_init(&box->mutex, NULL);
    box->bad_expire_ms = RTL433_HOP_BAD_EXPIRE_MS;
}

void rtl433_hop_box_destroy(rtl433_hop_box_t *box) {
    pthread_mutex_destroy(&box->mutex);
}

void rtl433_hop_post(rtl433_hop_box_t *box, uint32_t hz, int from_set) {
    pthread_mutex_lock(&box->mutex);
    box->hz = hz;
    box->from_set = from_set;
    box->seq++;
    pthread_mutex_unlock(&box->mutex);
}

void rtl433_hop_clear(rtl433_hop_box_t *box) {
    pthread_mutex_lock(&box->mutex);
    box->hz = 0;
    box->from_set = 0;
    box->seq = 0;
    box->bad_count = 0;
    pthread_mutex_unlock(&box->mutex);
}

int rtl433_hop_take(rtl433_hop_box_t *box, uint64_t *seen, uint32_t *hz, int *from_set) {
    int r = 0;

    pthread_mutex_lock(&box->mutex);
    if (box->seq != *seen) {
        *seen = box->seq;
        *hz = box->hz;
        if (from_set != NULL)
            *from_set = box->from_set;
        r = 1;
    }
    pthread_mutex_unlock(&box->mutex);

    return r;
}

/* Under the box mutex */
static void bad_expire(rtl433_hop_box_t *box, uint64_t now_ms) {
    unsigned int i = 0;

    while (i < box->bad_count) {
        if (now_ms >= box->bad_until_ms[i]) {
            box->bad_count--;
            box->bad_hz[i] = box->bad_hz[box->bad_count];
            box->bad_until_ms[i] = box->bad_until_ms[box->bad_count];
        } else {
            i++;
        }
    }
}

static int bad_find(const rtl433_hop_box_t *box, uint32_t hz) {
    unsigned int i;

    for (i = 0; i < box->bad_count; i++) {
        if (box->bad_hz[i] == hz)
            return (int) i;
    }

    return -1;
}

void rtl433_hop_bad_add(rtl433_hop_box_t *box, uint32_t hz, uint64_t now_ms) {
    int i;

    pthread_mutex_lock(&box->mutex);

    bad_expire(box, now_ms);

    if ((i = bad_find(box, hz)) >= 0) {
        box->bad_until_ms[i] = now_ms + box->bad_expire_ms;
    } else if (box->bad_count < RTL433_HOP_BAD_MAX) {
        box->bad_hz[box->bad_count] = hz;
        box->bad_until_ms[box->bad_count] = now_ms + box->bad_expire_ms;
        box->bad_count++;
    }

    pthread_mutex_unlock(&box->mutex);
}

int rtl433_hop_bad_has(rtl433_hop_box_t *box, uint32_t hz, uint64_t now_ms) {
    int r;

    pthread_mutex_lock(&box->mutex);
    bad_expire(box, now_ms);
    r = bad_find(box, hz) >= 0;
    pthread_mutex_unlock(&box->mutex);

    return r;
}

rtl433_retune_t rtl433_retune(rtl433_acq_t *acq, kis_rtl433_engine_t *eng, uint32_t want,
        uint64_t deadline_ms, rtl433_hop_stop_fn should_stop, void *ctx) {
    struct sdr_dev *dev = kis_rtl433_engine_sdr(eng);
    uint32_t cur = kis_rtl433_engine_frequency(eng);
    rtl433_retune_t r = RTL433_RETUNE_OK;
    int t;

    if (dev == NULL)
        return RTL433_RETUNE_DEVICE;

    if (want == cur)
        return RTL433_RETUNE_SAME;

    if (rtl433_tuner_refuses(kis_rtl433_engine_tuner(eng), want))
        return RTL433_RETUNE_REFUSED;

    if ((*should_stop)(ctx))
        return RTL433_RETUNE_CLOSING;

    /* Returns at once if the read loop was never started */
    if (rtl433_acq_stop(acq, deadline_ms) < 0)
        return RTL433_RETUNE_STOP_TIMEOUT;

    /* A close that came during the stop goes straight to the teardown, which has only the
     * rest of the close grace */
    if ((*should_stop)(ctx))
        return RTL433_RETUNE_CLOSING;

    kis_rtl433_engine_retune_begin(eng);

    if ((t = kis_rtl433_engine_tune_sdr(eng, want)) < 0) {
        /* sdr.c labels buffers with the last frequency asked for, even a failed one */
        if (kis_rtl433_engine_tune_sdr(eng, cur) < 0)
            return RTL433_RETUNE_DEVICE;

        r = t == KIS_RTL433_TUNE_FREQ_FAILED ? RTL433_RETUNE_BAD_FREQ : RTL433_RETUNE_RESET;
    } else {
        kis_rtl433_engine_retune_end(eng, want);
    }

    if ((*should_stop)(ctx))
        return RTL433_RETUNE_CLOSING;

    if (rtl433_acq_start(acq, dev) < 0)
        return RTL433_RETUNE_START;

    return r;
}

void rtl433_hop_state_init(rtl433_hop_state_t *st) {
    memset(st, 0, sizeof(*st));
    st->min_ms = RTL433_HOP_MIN_MS;
    st->noted_expire_ms = RTL433_HOP_BAD_EXPIRE_MS;
}

/* 1 when a refused frequency is to be reported now: not reported in its period yet, and
 * there is room to remember it */
static int refused_note(rtl433_hop_state_t *st, uint32_t hz, uint64_t now_ms) {
    unsigned int i = 0;

    while (i < st->noted_count) {
        if (now_ms >= st->noted_until_ms[i]) {
            st->noted_count--;
            st->noted_hz[i] = st->noted_hz[st->noted_count];
            st->noted_until_ms[i] = st->noted_until_ms[st->noted_count];
        } else if (st->noted_hz[i] == hz) {
            return 0;
        } else {
            i++;
        }
    }

    if (st->noted_count >= RTL433_HOP_NOTED_MAX)
        return 0;

    st->noted_hz[st->noted_count] = hz;
    st->noted_until_ms[st->noted_count] = now_ms + st->noted_expire_ms;
    st->noted_count++;

    return 1;
}

rtl433_retune_t rtl433_hop_step(rtl433_hop_state_t *st, rtl433_hop_box_t *box,
        rtl433_acq_t *acq, kis_rtl433_engine_t *eng, unsigned int stop_ms,
        rtl433_hop_stop_fn should_stop, void *ctx, uint32_t *want) {
    uint64_t start = rtl433_now_ms(), end;
    rtl433_retune_t r;
    uint32_t hz;

    if (st->retuned && start - st->last_ms < st->min_ms)
        return RTL433_RETUNE_NONE;

    if (!rtl433_hop_take(box, &st->seen, &hz, &st->from_set))
        return RTL433_RETUNE_NONE;

    *want = hz;

    if (hz == kis_rtl433_engine_frequency(eng))
        return RTL433_RETUNE_SAME;

    if (rtl433_hop_bad_has(box, hz, start))
        return RTL433_RETUNE_SKIPPED;

    /* Before the stop, so a frequency the tuner can't lock costs no blind time.  Checked
     * here rather than through the bad set, which may have no room for it. */
    if (rtl433_tuner_refuses(kis_rtl433_engine_tuner(eng), hz)) {
        rtl433_hop_bad_add(box, hz, start);
        return refused_note(st, hz, start) ? RTL433_RETUNE_REFUSED : RTL433_RETUNE_SKIPPED;
    }

    r = rtl433_retune(acq, eng, hz, start + stop_ms, should_stop, ctx);

    end = rtl433_now_ms();
    st->took_ms = end - start;
    st->last_ms = end;
    st->retuned = 1;

    if (r == RTL433_RETUNE_OK || r == RTL433_RETUNE_BAD_FREQ || r == RTL433_RETUNE_RESET) {
        st->blind_ms += st->took_ms;
        if (st->took_ms > st->max_ms)
            st->max_ms = st->took_ms;
        st->settle_left = RTL433_SETTLE_BYTES;
    }

    if (r == RTL433_RETUNE_OK)
        st->hops++;

    /* Only the tuner refusing the frequency; a failed reset says nothing about it */
    if (r == RTL433_RETUNE_BAD_FREQ)
        rtl433_hop_bad_add(box, hz, end);

    return r;
}

void rtl433_hop_settle(rtl433_hop_state_t *st, const uint8_t **buf, size_t *len) {
    size_t skip;

    if (st->settle_left == 0)
        return;

    if (*len >= st->settle_left) {
        skip = st->settle_left;
        st->settle_left = 0;
    } else {
        /* Whole buffer dropped.  An odd one counts up to whole IQ pairs, so what is left
         * stays even; left is even and above len, so this can't wrap. */
        skip = *len;
        st->settle_left -= (*len + 1) & ~(size_t) 1;
    }

    *buf += skip;
    *len -= skip;
}
