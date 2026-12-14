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

#ifndef __RTL433_ENGINE_H__
#define __RTL433_ENGINE_H__

#include <stddef.h>
#include <stdint.h>

#include "rtl433_output.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The vendored rtl_433 decoders run in-process (rtl_433/VENDOR).
 *
 * One engine is one rtl_433 configuration: decoders, demodulator state and our
 * JSON output.  It takes CU8 IQ samples and hands each decoded record to the
 * record callback, on the thread that fed it.  An engine is used from one thread
 * at a time; rtl_433's log hook is process wide, so only one engine may exist at
 * a time (a second new fails), and every thread that can log (the SDR's) must be
 * joined before it is freed.  sdr.c is built without THREADS and takes no locks: the
 * device is tuned only while no read loop runs (before it starts, or after it was joined
 * for a retune).  It knows nothing about the capture framework, so tests drive it from
 * files. */

/* rtl_433 -s 1024k, as the server's channel_span expects */
#define KIS_RTL433_SAMPLE_RATE 1024000u

#define KIS_RTL433_LOG_MAX 16
#define KIS_RTL433_LOG_LEN 320

/* The "time" field: live rtl_433 -F json prints the local date and time; tests
 * turn it off to compare output */
#define KIS_RTL433_TIME_DATE 0
#define KIS_RTL433_TIME_OFF 1

#define KIS_RTL433_PROTOCOLS_MAX 64

/* Chooses the frequency an open tunes once the device's tuner (enum rtlsdr_tuner) is
 * known: 0 with *hz (preset to the configured frequency), or -1 with the reason in err */
typedef int (*kis_rtl433_pick_freq_fn)(void *ctx, int tuner, uint32_t *hz, char *err, size_t err_sz);

typedef struct kis_rtl433_engine_opts {
    uint32_t sample_rate;
    uint32_t frequency;
    int report_time;
    /* register_all_protocols level: 0 is rtl_433's default set, 1 adds the
     * decoders that are off by default */
    unsigned int disabled_level;
    /* Decoder numbers (rtl_433 -R): none for the set above; with proto_negate, the
     * set above without these; otherwise only these, each of which must be one
     * rtl_433 can enable (disabled <= 1) */
    unsigned int proto_count;
    int proto_negate;
    uint16_t proto_num[KIS_RTL433_PROTOCOLS_MAX];
    /* NULL tunes frequency; otherwise called by kis_rtl433_engine_open_sdr on its thread,
     * and forgotten once an open succeeds */
    kis_rtl433_pick_freq_fn pick_freq;
    void *pick_ctx;
} kis_rtl433_engine_opts_t;

typedef struct kis_rtl433_engine kis_rtl433_engine_t;

void kis_rtl433_engine_opts_init(kis_rtl433_engine_opts_t *opts);

/* NULL on failure, with the reason in err */
kis_rtl433_engine_t *kis_rtl433_engine_new(const kis_rtl433_engine_opts_t *opts,
        kis_rtl433_record_cb cb, void *ctx, char *err, size_t err_sz);

void kis_rtl433_engine_free(kis_rtl433_engine_t *eng);

/* Decode CU8 samples.  sample_rate and center_freq are what the radio reported for
 * this buffer (0 keeps the configured values).  Input is cut into blocks of
 * rtl_433's live size. */
void kis_rtl433_engine_feed(kis_rtl433_engine_t *eng, const uint8_t *iq, size_t len,
        uint32_t sample_rate, uint32_t center_freq);

/* End of input: a block of silence so a trailing signal completes, then the
 * demodulator is reset */
void kis_rtl433_engine_flush(kis_rtl433_engine_t *eng);

/* rtl_433 log lines (from any thread) are queued; take the oldest.  Returns 1 and
 * fills level and buf, or 0 when the queue is empty.  Text is printable ASCII. */
int kis_rtl433_engine_take_log(kis_rtl433_engine_t *eng, int *level, char *buf, size_t buf_sz);

/* Fatal, error and warning lines dropped because the queue was full */
unsigned long kis_rtl433_engine_logs_dropped(kis_rtl433_engine_t *eng);
unsigned long kis_rtl433_engine_records_dropped(kis_rtl433_engine_t *eng);

struct r_cfg;
struct sdr_dev;

/* The rtl_433 configuration (struct r_cfg), for the SDR code and tests */
struct r_cfg *kis_rtl433_engine_cfg(kis_rtl433_engine_t *eng);

/* Number of decoders rtl_433 knows, for checking decoder numbers */
unsigned int kis_rtl433_decoder_count(void);

/* USB strings of an rtl-sdr device, as rtlsdr_get_device_usb_strings gives them */
#define KIS_RTL433_USB_STR 256

typedef struct {
    char manuf[KIS_RTL433_USB_STR];
    char product[KIS_RTL433_USB_STR];
    char serial[KIS_RTL433_USB_STR];
} kis_rtl433_usb_id_t;

/* Open rtl-sdr device index and set it up as rtl_433's start_sdr does: sample rate,
 * gain (NULL or "" for automatic), ppm correction, buffer reset, frequency (the
 * pick_freq option's choice, if set).  The opened device's USB strings must match
 * expect, which the caller resolved index from, so a device swapped in between is
 * refused.  The device belongs to the engine and is closed by kis_rtl433_engine_free,
 * which must not run while a read loop is still using it.  Returns -1 with the reason
 * in err. */
int kis_rtl433_engine_open_sdr(kis_rtl433_engine_t *eng, unsigned int index,
        const kis_rtl433_usb_id_t *expect, const char *gain, int ppm, char *err, size_t err_sz);

/* When the last open_sdr failed to open the device itself: librtlsdr's rtlsdr_open code
 * (a libusb error, or -1), or KIS_RTL433_OPEN_NO_HANDLE when it returned 0 without a
 * device.  0 otherwise. */
#define KIS_RTL433_OPEN_NO_HANDLE 1
int kis_rtl433_engine_open_rc(kis_rtl433_engine_t *eng);

/* The open device (struct sdr_dev), or NULL */
struct sdr_dev *kis_rtl433_engine_sdr(kis_rtl433_engine_t *eng);

/* The open device's librtlsdr tuner type (enum rtlsdr_tuner), 0 (unknown) without one */
int kis_rtl433_engine_tuner(kis_rtl433_engine_t *eng);

/* The frequency the engine decodes for: the open's, or the last retune_end's */
uint32_t kis_rtl433_engine_frequency(kis_rtl433_engine_t *eng);

/* Retuning, only while no read loop runs on the device:
 *   retune_begin: end the input at the old frequency (as flush), so a package in flight
 *     completes or fails with the old label and no demodulator state carries over;
 *   tune_sdr: tune the device and reset its buffer; KIS_RTL433_TUNE_FREQ_FAILED when the
 *     tune itself failed (or there is no device), KIS_RTL433_TUNE_RESET_FAILED when only the
 *     reset did.  After either the device (and the label sdr.c gives its buffers) is at an
 *     unknown frequency until a tune succeeds;
 *   retune_end: the engine follows the new frequency, including rtl_433's choice of FSK
 *     pulse detector (above 800 MHz). */
#define KIS_RTL433_TUNE_FREQ_FAILED -1
#define KIS_RTL433_TUNE_RESET_FAILED -2

void kis_rtl433_engine_retune_begin(kis_rtl433_engine_t *eng);
int kis_rtl433_engine_tune_sdr(kis_rtl433_engine_t *eng, uint32_t hz);
void kis_rtl433_engine_retune_end(kis_rtl433_engine_t *eng, uint32_t hz);

/* The vendored code is built with -Dexit=kis_rtl433_exit.  It runs the hook, if
 * set, then writes the code to stderr and calls _exit(1).  Set the hook before
 * any thread starts.  last_error is the live engine's newest queued fatal or error
 * line, or "" (none, or its locks were busy).  It is context only: rtl_433's fatal
 * paths print to stderr and exit without logging. */
typedef void (*kis_rtl433_exit_hook_t)(int code, const char *last_error);
void kis_rtl433_set_exit_hook(kis_rtl433_exit_hook_t hook);
void kis_rtl433_exit(int code) __attribute__((noreturn));

/* Upstream's demodulator loop, from rtl433_core.c */
void kis_rtl433_process(struct r_cfg *cfg, unsigned char *iq, uint32_t len);
void kis_rtl433_reset(struct r_cfg *cfg);

#ifdef __cplusplus
}
#endif

#endif
