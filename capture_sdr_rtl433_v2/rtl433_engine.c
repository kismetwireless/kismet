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

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "data.h"
#include "list.h"
#include "logger.h"
#include "pulse_detect.h"
#include "r_api.h"
#include "r_device.h"
#include "r_private.h"
#include "rtl_433.h"

#include "rtl433_engine.h"

typedef struct {
    int level;
    char text[KIS_RTL433_LOG_LEN];
} kis_rtl433_log_t;

struct kis_rtl433_engine {
    struct r_cfg *cfg;

    /* Owned by cfg's output list */
    struct data_output *output;

    uint32_t sample_rate;
    uint32_t frequency;

    /* One live-sized block; the demodulator gets a private copy of the input */
    uint8_t *block;

    pthread_mutex_t log_mutex;
    kis_rtl433_log_t log[KIS_RTL433_LOG_MAX];
    size_t log_head;
    size_t log_count;
    unsigned long log_dropped;
};

static kis_rtl433_exit_hook_t kis_rtl433_exit_hook = NULL;

/* rtl_433's log hook is a process global, so only one engine may exist */
static int kis_rtl433_engine_live = 0;

void kis_rtl433_set_exit_hook(kis_rtl433_exit_hook_t hook) {
    kis_rtl433_exit_hook = hook;
}

void kis_rtl433_exit(int code) {
    char msg[96];
    int r;

    if (kis_rtl433_exit_hook != NULL)
        (*kis_rtl433_exit_hook)(code);

    r = snprintf(msg, sizeof(msg), "FATAL: rtl_433 decoder internal error (exit %d)\n", code);
    if (r > 0 && (size_t) r < sizeof(msg)) {
        ssize_t w = write(STDERR_FILENO, msg, (size_t) r);
        (void) w;
    }

    _exit(1);
}

/* Copy "src: msg" as printable ASCII; USB strings and decoder text end up here */
static void log_text(char *dst, size_t dst_sz, const char *src, const char *msg) {
    size_t n = 0;
    const char *parts[3] = { src != NULL ? src : "rtl_433", ": ", msg != NULL ? msg : "" };
    unsigned int p;

    for (p = 0; p < 3; p++) {
        const unsigned char *s = (const unsigned char *) parts[p];

        for (; *s != '\0' && n + 1 < dst_sz; s++)
            dst[n++] = (*s >= 0x20 && *s < 0x7F) ? (char) *s : '?';
    }

    dst[n] = '\0';
}

static void log_handler(log_level_t level, char const *src, char const *msg, void *userdata) {
    kis_rtl433_engine_t *eng = (kis_rtl433_engine_t *) userdata;
    kis_rtl433_log_t *slot;

    /* Info, debug and trace are chatter (tuning, buffer resets) */
    if (eng == NULL || level > LOG_NOTICE)
        return;

    pthread_mutex_lock(&eng->log_mutex);

    if (eng->log_count >= KIS_RTL433_LOG_MAX) {
        eng->log_dropped++;
        pthread_mutex_unlock(&eng->log_mutex);
        return;
    }

    slot = &eng->log[(eng->log_head + eng->log_count) % KIS_RTL433_LOG_MAX];
    slot->level = (int) level;
    log_text(slot->text, sizeof(slot->text), src, msg);
    eng->log_count++;

    pthread_mutex_unlock(&eng->log_mutex);
}

void kis_rtl433_engine_opts_init(kis_rtl433_engine_opts_t *opts) {
    memset(opts, 0, sizeof(*opts));
    opts->sample_rate = KIS_RTL433_SAMPLE_RATE;
    opts->frequency = DEFAULT_FREQUENCY;
    opts->report_time = KIS_RTL433_TIME_DATE;
    opts->disabled_level = 0;
}

kis_rtl433_engine_t *kis_rtl433_engine_new(const kis_rtl433_engine_opts_t *opts,
        kis_rtl433_record_cb cb, void *ctx, char *err, size_t err_sz) {
    kis_rtl433_engine_t *eng;
    struct r_cfg *cfg;
    struct dm_state *demod;

    if (opts == NULL || opts->sample_rate == 0 || opts->frequency == 0) {
        snprintf(err, err_sz, "rtl_433: missing sample rate or frequency");
        return NULL;
    }

    if (__atomic_exchange_n(&kis_rtl433_engine_live, 1, __ATOMIC_SEQ_CST) != 0) {
        snprintf(err, err_sz, "rtl_433: decoder already open in this process");
        return NULL;
    }

    eng = (kis_rtl433_engine_t *) calloc(1, sizeof(*eng));
    if (eng == NULL) {
        __atomic_store_n(&kis_rtl433_engine_live, 0, __ATOMIC_SEQ_CST);
        snprintf(err, err_sz, "rtl_433: out of memory");
        return NULL;
    }

    eng->block = (uint8_t *) malloc(DEFAULT_BUF_LENGTH);
    cfg = (struct r_cfg *) calloc(1, sizeof(*cfg));

    if (eng->block == NULL || cfg == NULL) {
        free(eng->block);
        free(cfg);
        free(eng);
        __atomic_store_n(&kis_rtl433_engine_live, 0, __ATOMIC_SEQ_CST);
        snprintf(err, err_sz, "rtl_433: out of memory");
        return NULL;
    }

    pthread_mutex_init(&eng->log_mutex, NULL);
    eng->sample_rate = opts->sample_rate;
    eng->frequency = opts->frequency;

    /* rtl_433's main(), for one fixed frequency, as -F json -M level */
    r_init_cfg(cfg);
    eng->cfg = cfg;
    demod = cfg->demod;

    cfg->samp_rate = opts->sample_rate;
    cfg->frequency[0] = opts->frequency;
    cfg->frequencies = 1;
    cfg->frequency_index = 0;
    cfg->center_frequency = opts->frequency;
    cfg->report_meta = 1;
    cfg->report_time = opts->report_time == KIS_RTL433_TIME_OFF ? REPORT_TIME_OFF : REPORT_TIME_DATE;

    /* CU8 until an SDR reports otherwise */
    demod->sample_size = 2;

    eng->output = kis_rtl433_output_new(cb, ctx);
    if (eng->output == NULL) {
        snprintf(err, err_sz, "rtl_433: out of memory");
        kis_rtl433_engine_free(eng);
        return NULL;
    }

    list_push(&cfg->output_handler, eng->output);

    r_logger_set_log_handler(log_handler, eng);

    register_all_protocols(cfg, opts->disabled_level);

    for (void **iter = demod->r_devs.elems; iter != NULL && *iter != NULL; ++iter) {
        r_device *r_dev = (r_device *) *iter;

        if (r_dev->modulation >= FSK_DEMOD_MIN_VAL) {
            demod->enable_FM_demod = 1;
            break;
        }
    }

    pulse_detect_set_levels(demod->pulse_detect, demod->use_mag_est, demod->level_limit,
            demod->min_level, demod->min_snr, demod->detect_verbosity);

    return eng;
}

void kis_rtl433_engine_free(kis_rtl433_engine_t *eng) {
    if (eng == NULL)
        return;

    /* Closes the SDR, frees the output list (our output too) and clears the log hook */
    if (eng->cfg != NULL) {
        r_free_cfg(eng->cfg);
        free(eng->cfg);
        eng->cfg = NULL;
    }

    free(eng->block);
    pthread_mutex_destroy(&eng->log_mutex);
    free(eng);

    __atomic_store_n(&kis_rtl433_engine_live, 0, __ATOMIC_SEQ_CST);
}

void kis_rtl433_engine_feed(kis_rtl433_engine_t *eng, const uint8_t *iq, size_t len,
        uint32_t sample_rate, uint32_t center_freq) {
    if (eng == NULL || iq == NULL)
        return;

    while (len > 0) {
        size_t n = len > DEFAULT_BUF_LENGTH ? DEFAULT_BUF_LENGTH : len;

        memcpy(eng->block, iq, n);

        /* What upstream's sdr_handler sets from each buffer */
        eng->cfg->samp_rate = sample_rate != 0 ? sample_rate : eng->sample_rate;
        eng->cfg->center_frequency = center_freq != 0 ? center_freq : eng->frequency;

        kis_rtl433_process(eng->cfg, eng->block, (uint32_t) n);

        iq += n;
        len -= n;
    }
}

void kis_rtl433_engine_flush(kis_rtl433_engine_t *eng) {
    if (eng == NULL)
        return;

    /* 128 is zero in unsigned samples; rate and frequency stay as the last block's */
    memset(eng->block, 128, DEFAULT_BUF_LENGTH);
    kis_rtl433_process(eng->cfg, eng->block, DEFAULT_BUF_LENGTH);
    kis_rtl433_reset(eng->cfg);
}

int kis_rtl433_engine_take_log(kis_rtl433_engine_t *eng, int *level, char *buf, size_t buf_sz) {
    kis_rtl433_log_t *slot;

    if (eng == NULL || buf == NULL || buf_sz == 0)
        return 0;

    pthread_mutex_lock(&eng->log_mutex);

    if (eng->log_count == 0) {
        pthread_mutex_unlock(&eng->log_mutex);
        return 0;
    }

    slot = &eng->log[eng->log_head];
    if (level != NULL)
        *level = slot->level;
    snprintf(buf, buf_sz, "%s", slot->text);

    eng->log_head = (eng->log_head + 1) % KIS_RTL433_LOG_MAX;
    eng->log_count--;

    pthread_mutex_unlock(&eng->log_mutex);

    return 1;
}

unsigned long kis_rtl433_engine_logs_dropped(kis_rtl433_engine_t *eng) {
    unsigned long d;

    if (eng == NULL)
        return 0;

    pthread_mutex_lock(&eng->log_mutex);
    d = eng->log_dropped;
    pthread_mutex_unlock(&eng->log_mutex);

    return d;
}

unsigned long kis_rtl433_engine_records_dropped(kis_rtl433_engine_t *eng) {
    if (eng == NULL)
        return 0;

    return kis_rtl433_output_dropped(eng->output);
}

struct r_cfg *kis_rtl433_engine_cfg(kis_rtl433_engine_t *eng) {
    return eng != NULL ? eng->cfg : NULL;
}
