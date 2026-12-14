/* Controls for fake_rtlsdr.c, the test stand-in for librtlsdr */

#ifndef __FAKE_RTLSDR_H__
#define __FAKE_RTLSDR_H__

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    FAKE_STREAM = 0,    /* deliver buffers until cancelled */
    FAKE_ERROR = 1,     /* after `after` buffers, read_async fails as on unplug */
    FAKE_STALL = 2,     /* after `after` buffers, nothing more until cancelled */
    FAKE_HANG = 3,      /* as STALL, and a cancel takes hang_ms to be seen */
    FAKE_CLAIM = 4,     /* rtlsdr_open fails with claim_rc, as librtlsdr does */
    FAKE_NOHANDLE = 5,  /* rtlsdr_open returns 0 without a device (failed kernel detach) */
} fake_mode_t;

/* The IQ a read loop plays while tuned to freq, or NULL for silence */
typedef const uint8_t *(*fake_iq_fn)(uint32_t freq, size_t *len);

typedef struct {
    uint32_t count;
    unsigned int start_delay_ms;
    fake_mode_t mode;
    unsigned int after;
    unsigned int hang_ms;
    int swap;
    int pace;
    const uint8_t *iq;
    size_t iq_len;
    /* Per-frequency IQ (wins over iq); with iq_once each read loop plays it once from the
     * start, then silence */
    fake_iq_fn iq_for;
    int iq_once;
    /* rtlsdr_get_tuner_type */
    int tuner;
    /* rtlsdr_set_center_freq fails for this frequency, or for every one */
    uint32_t fail_freq;
    int fail_tunes;
    /* The next n rtlsdr_reset_buffer calls fail (the open resets once too) */
    unsigned int fail_resets;
    /* What rtlsdr_open returns in FAKE_CLAIM mode */
    int claim_rc;
} fake_rtlsdr_ctl_t;

extern fake_rtlsdr_ctl_t fake_ctl;

extern atomic_int fake_opens;
extern atomic_int fake_closes;
extern atomic_int fake_lost_cancels;
extern atomic_int fake_reads;
/* Tunes and buffer resets, and those made while a read loop ran (must stay 0) */
extern atomic_int fake_tunes;
extern atomic_int fake_resets;
extern atomic_int fake_tunes_while_running;

#endif
