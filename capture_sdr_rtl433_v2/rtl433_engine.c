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
#include "rtl_433_devices.h"
#include "sdr.h"

#include "rtl433_engine.h"

/* r_init_cfg's decoder table is built from the same list */
#define DECL(name) + 1
static const unsigned int kis_rtl433_num_decoders = 0 DEVICES;
#undef DECL

/* rtl433_sdr.c */
int kis_rtl433_sdr_usb_strings(sdr_dev_t *dev, char *manuf, char *product, char *serial);
int kis_rtl433_sdr_tuner(sdr_dev_t *dev);
int kis_rtl433_sdr_has_device(sdr_dev_t *dev);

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

    kis_rtl433_pick_freq_fn pick_freq;
    void *pick_ctx;
    int open_rc;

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

/* The engine an exit() can read the last queued error from */
static pthread_mutex_t kis_rtl433_exit_lock = PTHREAD_MUTEX_INITIALIZER;
static kis_rtl433_engine_t *kis_rtl433_exit_eng = NULL;

void kis_rtl433_set_exit_hook(kis_rtl433_exit_hook_t hook) {
    kis_rtl433_exit_hook = hook;
}

/* Newest queued fatal or error line.  exit() can come from any thread, even one in the
 * middle of the engine, so only try the locks: no text beats a deadlock. */
static void exit_last_error(char *buf, size_t buf_sz) {
    kis_rtl433_engine_t *eng;
    size_t i;

    buf[0] = '\0';

    if (pthread_mutex_trylock(&kis_rtl433_exit_lock) != 0)
        return;

    eng = kis_rtl433_exit_eng;

    if (eng != NULL && pthread_mutex_trylock(&eng->log_mutex) == 0) {
        for (i = eng->log_count; i > 0; i--) {
            const kis_rtl433_log_t *slot = &eng->log[(eng->log_head + i - 1) % KIS_RTL433_LOG_MAX];

            if (slot->level == LOG_FATAL || slot->level == LOG_ERROR) {
                snprintf(buf, buf_sz, "%s", slot->text);
                break;
            }
        }

        pthread_mutex_unlock(&eng->log_mutex);
    }

    pthread_mutex_unlock(&kis_rtl433_exit_lock);
}

void kis_rtl433_exit(int code) {
    char last[KIS_RTL433_LOG_LEN];
    char msg[96];
    int r;

    if (kis_rtl433_exit_hook != NULL) {
        exit_last_error(last, sizeof(last));
        (*kis_rtl433_exit_hook)(code, last);
    }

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
        /* Only lines that would have reached Kismet count as suppressed */
        if (level == LOG_FATAL || level == LOG_ERROR || level == LOG_WARNING)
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
    eng->pick_freq = opts->pick_freq;
    eng->pick_ctx = opts->pick_ctx;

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

    if (opts->proto_count > KIS_RTL433_PROTOCOLS_MAX) {
        snprintf(err, err_sz, "rtl_433: too many protocols");
        kis_rtl433_engine_free(eng);
        return NULL;
    }

    for (unsigned int i = 0; i < opts->proto_count; i++) {
        unsigned int n = opts->proto_num[i];

        if (n < 1 || n > cfg->num_r_devices) {
            snprintf(err, err_sz, "rtl_433: no decoder %u (1 to %u)", n, (unsigned int) cfg->num_r_devices);
            kis_rtl433_engine_free(eng);
            return NULL;
        }

        /* Only default-on and default-off decoders, the set the tests fuzz; rtl_433 -R
         * also takes disabled (2) ones */
        if (!opts->proto_negate && cfg->devices[n - 1].disabled > 1) {
            snprintf(err, err_sz, "rtl_433: decoder %u can't be enabled", n);
            kis_rtl433_engine_free(eng);
            return NULL;
        }
    }

    if (opts->proto_count == 0 || opts->proto_negate)
        register_all_protocols(cfg, opts->disabled_level);

    for (unsigned int i = 0; i < opts->proto_count; i++) {
        r_device *r_dev = &cfg->devices[opts->proto_num[i] - 1];

        if (opts->proto_negate)
            unregister_protocol(cfg, r_dev);
        else
            register_protocol(cfg, r_dev, NULL);
    }

    for (void **iter = demod->r_devs.elems; iter != NULL && *iter != NULL; ++iter) {
        r_device *r_dev = (r_device *) *iter;

        if (r_dev->modulation >= FSK_DEMOD_MIN_VAL) {
            demod->enable_FM_demod = 1;
            break;
        }
    }

    pulse_detect_set_levels(demod->pulse_detect, demod->use_mag_est, demod->level_limit,
            demod->min_level, demod->min_snr, demod->detect_verbosity);

    pthread_mutex_lock(&kis_rtl433_exit_lock);
    kis_rtl433_exit_eng = eng;
    pthread_mutex_unlock(&kis_rtl433_exit_lock);

    return eng;
}

void kis_rtl433_engine_free(kis_rtl433_engine_t *eng) {
    if (eng == NULL)
        return;

    pthread_mutex_lock(&kis_rtl433_exit_lock);
    if (kis_rtl433_exit_eng == eng)
        kis_rtl433_exit_eng = NULL;
    pthread_mutex_unlock(&kis_rtl433_exit_lock);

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

unsigned int kis_rtl433_decoder_count(void) {
    return kis_rtl433_num_decoders;
}

int kis_rtl433_engine_open_sdr(kis_rtl433_engine_t *eng, unsigned int index,
        const kis_rtl433_usb_id_t *expect, const char *gain, int ppm, char *err, size_t err_sz) {
    struct r_cfg *cfg;
    kis_rtl433_usb_id_t *got;
    char query[16];
    char reason[KIS_RTL433_LOG_LEN];
    uint32_t hz;
    int rc;

    if (eng == NULL || eng->cfg == NULL || eng->cfg->dev != NULL || expect == NULL) {
        snprintf(err, err_sz, "rtl_433: no engine, or a device is already open");
        return -1;
    }

    cfg = eng->cfg;
    eng->open_rc = 0;

    /* sdr_open takes only this decimal index from us, never a definition string */
    snprintf(query, sizeof(query), "%u", index);

    if ((rc = sdr_open(&cfg->dev, query, 1)) < 0) {
        cfg->dev = NULL;
        eng->open_rc = rc;
        snprintf(err, err_sz, "rtl_433: could not open rtl-sdr device %u (librtlsdr error %d): "
                "no permission (udev rules), in use by another program, or removed?", index, rc);
        return -1;
    }

    /* librtlsdr returns 0 without a device when it fails to detach the kernel driver */
    if (!kis_rtl433_sdr_has_device(cfg->dev)) {
        if (cfg->dev != NULL)
            sdr_close(cfg->dev);
        cfg->dev = NULL;
        eng->open_rc = KIS_RTL433_OPEN_NO_HANDLE;
        snprintf(err, err_sz, "rtl_433: could not open rtl-sdr device %u: librtlsdr opened no "
                "device", index);
        return -1;
    }

    got = (kis_rtl433_usb_id_t *) calloc(1, sizeof(*got));
    if (got == NULL) {
        snprintf(err, err_sz, "rtl_433: out of memory");
        return -1;
    }

    if (kis_rtl433_sdr_usb_strings(cfg->dev, got->manuf, got->product, got->serial) != 0 ||
            strncmp(got->manuf, expect->manuf, KIS_RTL433_USB_STR) != 0 ||
            strncmp(got->product, expect->product, KIS_RTL433_USB_STR) != 0 ||
            strncmp(got->serial, expect->serial, KIS_RTL433_USB_STR) != 0) {
        free(got);
        snprintf(err, err_sz, "rtl_433: rtl-sdr device %u changed while it was being opened", index);
        return -1;
    }

    free(got);

    if (sdr_get_sample_size(cfg->dev) != 2) {
        snprintf(err, err_sz, "rtl_433: rtl-sdr device %u doesn't deliver CU8 samples", index);
        return -1;
    }

    cfg->demod->sample_size = 2;

    /* rtl_433's start_sdr order */
    if (sdr_set_sample_rate(cfg->dev, eng->sample_rate, 1) < 0) {
        snprintf(err, err_sz, "rtl_433: could not set the sample rate on rtl-sdr device %u", index);
        return -1;
    }

    if (sdr_set_tuner_gain(cfg->dev, (gain != NULL && gain[0] != '\0') ? gain : NULL, 1) < 0) {
        snprintf(err, err_sz, "rtl_433: could not set the gain on rtl-sdr device %u", index);
        return -1;
    }

    if (ppm != 0 && sdr_set_freq_correction(cfg->dev, ppm, 1) < 0) {
        snprintf(err, err_sz, "rtl_433: could not set the ppm correction on rtl-sdr device %u", index);
        return -1;
    }

    if (sdr_reset(cfg->dev, 0) < 0) {
        snprintf(err, err_sz, "rtl_433: could not reset rtl-sdr device %u", index);
        return -1;
    }

    sdr_activate(cfg->dev);

    hz = eng->frequency;

    if (eng->pick_freq != NULL) {
        reason[0] = '\0';

        if ((*eng->pick_freq)(eng->pick_ctx, kis_rtl433_sdr_tuner(cfg->dev), &hz, reason,
                    sizeof(reason)) < 0 || hz == 0) {
            snprintf(err, err_sz, "rtl_433: %s", reason[0] != '\0' ? reason : "no frequency to tune");
            return -1;
        }
    }

    if (sdr_set_center_freq(cfg->dev, hz, 1) < 0) {
        snprintf(err, err_sz, "rtl_433: could not tune rtl-sdr device %u", index);
        return -1;
    }

    kis_rtl433_engine_retune_end(eng, hz);

    /* The pick's context belongs to the caller's open and ends with it */
    eng->pick_freq = NULL;
    eng->pick_ctx = NULL;

    return 0;
}

int kis_rtl433_engine_open_rc(kis_rtl433_engine_t *eng) {
    return eng != NULL ? eng->open_rc : 0;
}

struct sdr_dev *kis_rtl433_engine_sdr(kis_rtl433_engine_t *eng) {
    return (eng != NULL && eng->cfg != NULL) ? eng->cfg->dev : NULL;
}

int kis_rtl433_engine_tuner(kis_rtl433_engine_t *eng) {
    return kis_rtl433_sdr_tuner(kis_rtl433_engine_sdr(eng));
}

uint32_t kis_rtl433_engine_frequency(kis_rtl433_engine_t *eng) {
    return eng != NULL ? eng->frequency : 0;
}

void kis_rtl433_engine_retune_begin(kis_rtl433_engine_t *eng) {
    kis_rtl433_engine_flush(eng);
}

int kis_rtl433_engine_tune_sdr(kis_rtl433_engine_t *eng, uint32_t hz) {
    struct sdr_dev *dev = kis_rtl433_engine_sdr(eng);

    if (dev == NULL)
        return KIS_RTL433_TUNE_FREQ_FAILED;

    /* Quiet: the helper reports the outcome */
    if (sdr_set_center_freq(dev, hz, 0) < 0)
        return KIS_RTL433_TUNE_FREQ_FAILED;

    if (sdr_reset(dev, 0) < 0)
        return KIS_RTL433_TUNE_RESET_FAILED;

    return 0;
}

void kis_rtl433_engine_retune_end(kis_rtl433_engine_t *eng, uint32_t hz) {
    if (eng == NULL || eng->cfg == NULL)
        return;

    eng->frequency = hz;
    eng->cfg->frequency[0] = hz;
    eng->cfg->frequency_index = 0;
    eng->cfg->center_frequency = hz;
}
