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
    FAKE_CLAIM = 4,     /* rtlsdr_open fails as librtlsdr does when the claim fails */
} fake_mode_t;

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
} fake_rtlsdr_ctl_t;

extern fake_rtlsdr_ctl_t fake_ctl;

extern atomic_int fake_opens;
extern atomic_int fake_closes;
extern atomic_int fake_lost_cancels;
extern atomic_int fake_reads;

#endif
