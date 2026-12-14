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

/* rtl_433 decoding in-process: the vendored rtl_433 decoders (rtl_433/VENDOR) run in
 * this helper, which reads the rtl-sdr itself.  No rtl_433 binary is needed.
 *
 * Threads: the service thread opens the device and builds the engine; the capture
 * thread starts the acquire thread (rtl433_acquire.c), decodes each buffer it hands
 * over and sends the records; the acquire thread only runs librtlsdr's read loop.
 * Channel sets and hops (service and hop threads) only post the frequency; the capture
 * thread retunes between buffers (rtl433_hop.c). */

#include "../config.h"

#include <grp.h>
#include <pthread.h>
#include <pwd.h>
#include <stdio.h>
#include <errno.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>

#ifdef HAVE_CAPABILITY
#include <sys/capability.h>
#endif

#include <libusb.h>
#include <rtl-sdr.h>

#include "../capture_framework.h"
#include "../capture_hwid_rtlsdr.h"

#include "rtl433_acquire.h"
#include "rtl433_engine.h"
#include "rtl433_hop.h"
#include "rtl433_opts.h"

/* Must cover the teardown from the close request: up to one decode and wait (well
 * under 600 ms) to see it, RTL433_STOP_MS for the acquire thread, then the free */
#define RTL433_CLOSE_GRACE_MS 3000
#define RTL433_STOP_MS 2200

/* No samples for this long, at the start or between buffers, is a dead radio */
#define RTL433_STALL_MS 3000

#define RTL433_WAIT_MS 100

/* rtl_433 warnings and errors forwarded to Kismet per minute */
#define RTL433_MSG_PER_MIN 10

/* A retune slower than this is reported, at most once a minute.  Above the usual stop
 * (cancel and join of the read loop) plus tune; the lab run on real dongles settles it. */
#define RTL433_SLOW_RETUNE_MS 2500

/* Frequencies warned about as outside the tuner's usual range, once each */
#define RTL433_RANGE_WARN_MAX 64

_Static_assert(KIS_RTL433_PROTOCOLS_MAX >= RTL433_PROTOCOLS_MAX,
        "the engine must take every protocol the option parser allows");

_Static_assert(RTL433_TUNER_UNKNOWN == RTLSDR_TUNER_UNKNOWN && RTL433_TUNER_E4000 == RTLSDR_TUNER_E4000 &&
        RTL433_TUNER_FC0012 == RTLSDR_TUNER_FC0012 && RTL433_TUNER_FC0013 == RTLSDR_TUNER_FC0013 &&
        RTL433_TUNER_FC2580 == RTLSDR_TUNER_FC2580 && RTL433_TUNER_R820T == RTLSDR_TUNER_R820T &&
        RTL433_TUNER_R828D == RTLSDR_TUNER_R828D, "tuner ids must match librtlsdr's");

_Static_assert(RTL433_USB_ERROR_ACCESS == LIBUSB_ERROR_ACCESS &&
        RTL433_USB_ERROR_NO_DEVICE == LIBUSB_ERROR_NO_DEVICE &&
        RTL433_USB_ERROR_NOT_FOUND == LIBUSB_ERROR_NOT_FOUND &&
        RTL433_USB_ERROR_BUSY == LIBUSB_ERROR_BUSY &&
        RTL433_OPEN_NO_HANDLE == KIS_RTL433_OPEN_NO_HANDLE, "open error codes must match libusb's");

typedef struct {
    kis_capture_handler_t *caph;

    /* Hands the engine from the open (service thread) to the capture thread */
    pthread_mutex_t lock;
    kis_rtl433_engine_t *eng;
    rtl433_acq_t *acq;

    /* Written by the open, copied by the capture thread at the handoff: the name, and the
     * channels= entries the tuner refuses, reported once by the capture thread */
    char open_name[32];
    uint32_t open_refused[RTL433_CHANNELS_MAX + 1];
    unsigned int open_refused_count;

    /* Frequencies the channel callback posts for the capture thread, and the ones the
     * tuner refused */
    rtl433_hop_box_t hopbox;

    /* Capture thread's copy */
    char name[32];

    /* Service thread only */
    int caps_failed;
    int root_without_caps;
    int dropped;
    uid_t nobody_uid;
    gid_t nobody_gid;

    /* Capture thread only */
    int send_failed;
    unsigned long records_lost;
    unsigned long oversize_reported;
    unsigned long logs_reported;
    uint64_t msg_window;
    unsigned int msg_count;
    unsigned long msg_suppressed;
    char last_error[KIS_RTL433_LOG_LEN];
    rtl433_hop_state_t hop;
    uint64_t slow_reported_ms;
    uint64_t reset_reported_ms;
    int tuner;
    uint32_t range_warned[RTL433_RANGE_WARN_MAX];
    unsigned int range_warned_count;
} local_rtl433_t;

/* The device an interface names, its index and USB strings */
typedef struct {
    int index;
    kis_rtl433_usb_id_t usb;
} rtl433_dev_t;

/* The open's choice of initial frequency, made by the engine once the tuner is known */
typedef struct {
    const rtl433_chanplan_t *plan;
    int explicit_initial;
    int tuner;
    unsigned int picked;
} rtl433_pick_t;

static int pick_initial(void *ctx, int tuner, uint32_t *hz, char *err, size_t err_sz) {
    rtl433_pick_t *pick = (rtl433_pick_t *) ctx;

    pick->tuner = tuner;

    if (rtl433_chanplan_pick(pick->plan, pick->explicit_initial, tuner, &pick->picked, err,
                err_sz) < 0)
        return -1;

    *hz = pick->plan->hz[pick->picked];
    return 0;
}

static int serial_by_index(void *ctx, int i, char *serial) {
    char manuf[RTL433_SERIAL_MAX];
    char product[RTL433_SERIAL_MAX];

    (void) ctx;

    return rtlsdr_get_device_usb_strings((uint32_t) i, manuf, product, serial);
}

static int resolve_device(char *definition, rtl433_dev_t *dev, char *msg) {
    rtl433_iface_t iface;
    char *placeholder = NULL;
    int placeholder_len;
    int count;

    memset(dev, 0, sizeof(*dev));

    if ((placeholder_len = cf_parse_interface(&placeholder, definition)) <= 0) {
        snprintf(msg, STATUS_MAX, "Unable to find interface in definition");
        return -1;
    }

    if (rtl433_parse_interface(placeholder, (size_t) placeholder_len, &iface, msg, STATUS_MAX) < 0)
        return -1;

    count = (int) rtlsdr_get_device_count();

    dev->index = rtl433_match_device(&iface, count, serial_by_index, NULL);
    if (dev->index < 0) {
        snprintf(msg, STATUS_MAX, "Unable to find rtl433 device");
        return -1;
    }

    if (rtlsdr_get_device_usb_strings((uint32_t) dev->index, dev->usb.manuf, dev->usb.product,
                dev->usb.serial) != 0) {
        snprintf(msg, STATUS_MAX, "Unable to find rtl433 device");
        return -1;
    }

    dev->usb.manuf[KIS_RTL433_USB_STR - 1] = '\0';
    dev->usb.product[KIS_RTL433_USB_STR - 1] = '\0';
    dev->usb.serial[KIS_RTL433_USB_STR - 1] = '\0';

    return 0;
}

/* The interface fields probe and open both report; -1 out of memory */
static int fill_interface(char *definition, const rtl433_dev_t *dev, char **uuid,
        cf_params_interface_t *ret_interface, int with_hwid) {
    char *placeholder = NULL;
    int placeholder_len;
    char buf[STATUS_MAX];

    snprintf(buf, STATUS_MAX, "rtl433-%d", dev->index);
    if ((ret_interface->capif = strdup(buf)) == NULL ||
            (ret_interface->hardware = strdup("rtlsdr")) == NULL)
        return -1;

    if (with_hwid)
        ret_interface->hw_id = cf_hwid_rtlsdr_dup((unsigned int) dev->index);

    if ((placeholder_len = cf_find_flag(&placeholder, "uuid", definition)) > 0) {
        *uuid = strndup(placeholder, placeholder_len);
    } else {
        uint32_t hash;

        /* Unchanged from the external rtl_433 helper, so sources keep their UUIDs */
        snprintf(buf, STATUS_MAX, "%s%s%s", dev->usb.manuf, dev->usb.product, dev->usb.serial);
        hash = adler32_csum((unsigned char *) buf, strlen(buf));

        snprintf(buf, STATUS_MAX, "%08X-0000-0000-0000-0000%08X",
                adler32_csum((unsigned char *) "kismet_cap_sdr_rtl433",
                    strlen("kismet_cap_sdr_rtl433")) & 0xFFFFFFFF,
                hash & 0xFFFFFFFF);
        *uuid = strdup(buf);
    }

    return *uuid != NULL ? 0 : -1;
}

/* Decoded records, on the capture thread while it feeds the engine */
static void record_cb(void *ctx, const char *json, size_t len) {
    local_rtl433_t *local = (local_rtl433_t *) ctx;
    kis_capture_handler_t *caph = local->caph;
    struct timeval tv;
    int r;

    (void) len;

    if (local->send_failed)
        return;

    gettimeofday(&tv, NULL);

    while (1) {
        r = cf_send_json(caph, NULL, 0, NULL, NULL, tv, "RTL433", json);

        if (r > 0)
            return;

        if (r < 0) {
            local->send_failed = 1;
            return;
        }

        /* Ring full: wait for the server, unless we're closing */
        if (caph->shutdown || caph->spindown || cf_handler_close_requested(caph)) {
            local->records_lost++;
            return;
        }

        cf_handler_wait_ringbuffer(caph);
    }
}

/* Once a minute, and with final at the end: open a new message window, and report what
 * was suppressed or dropped (rate limit, a full log queue, records too large to send) */
static void report_drops(local_rtl433_t *local, kis_rtl433_engine_t *eng, int final) {
    unsigned long logs = kis_rtl433_engine_logs_dropped(eng);
    unsigned long records = kis_rtl433_engine_records_dropped(eng);
    uint64_t now = rtl433_now_ms();
    char msg[STATUS_MAX];

    if (!final && now - local->msg_window < 60000)
        return;

    if (local->msg_suppressed > 0 || logs != local->logs_reported) {
        snprintf(msg, STATUS_MAX, "%s rtl_433: %lu messages suppressed", local->name,
                local->msg_suppressed + (logs - local->logs_reported));
        cf_send_message(local->caph, msg, MSGFLAG_INFO);
    }

    if (records != local->oversize_reported) {
        snprintf(msg, STATUS_MAX, "%s dropped %lu rtl_433 records too large to send",
                local->name, records - local->oversize_reported);
        cf_send_message(local->caph, msg, MSGFLAG_INFO);
    }

    local->msg_window = now;
    local->msg_count = 0;
    local->msg_suppressed = 0;
    local->logs_reported = logs;
    local->oversize_reported = records;
}

static void send_rtl433_message(local_rtl433_t *local, rtl433_log_kind_t kind, const char *text) {
    char msg[STATUS_MAX];

    if (local->msg_count >= RTL433_MSG_PER_MIN) {
        local->msg_suppressed++;
        return;
    }

    local->msg_count++;

    snprintf(msg, STATUS_MAX, "%s rtl_433: %s", local->name, text);
    cf_send_message(local->caph, msg,
            kind == RTL433_LOG_KIND_ERROR ? MSGFLAG_ERROR : MSGFLAG_INFO);
}

/* rtl_433 log lines (already printable ASCII): warnings and errors to Kismet, the rest
 * (notices, and the device and its serial) to stderr with --verbose */
static void drain_logs(local_rtl433_t *local, kis_rtl433_engine_t *eng) {
    char text[KIS_RTL433_LOG_LEN];
    rtl433_log_kind_t kind;
    int level;

    while (kis_rtl433_engine_take_log(eng, &level, text, sizeof(text))) {
        kind = rtl433_log_kind(level);

        if (kind == RTL433_LOG_KIND_ERROR)
            snprintf(local->last_error, sizeof(local->last_error), "%s", text);

        if (kind != RTL433_LOG_KIND_QUIET) {
            send_rtl433_message(local, kind, text);
        } else if (local->caph->verbose) {
            flockfile(stderr);
            fprintf(stderr, "%s rtl_433: ", local->name);
            cf_fputs_printable(stderr, text, sizeof(text));
            fputc('\n', stderr);
            funlockfile(stderr);
        }
    }
}

/* The cause rtl_433 logged, for an open that failed before any capture thread: no devices
 * (logged at LOG_CRITICAL), else the device that failed to open, else the last error */
static void open_failed_msg(kis_rtl433_engine_t *eng, char *msg, const char *what) {
    char text[KIS_RTL433_LOG_LEN];
    char nodev[KIS_RTL433_LOG_LEN] = "";
    char failed[KIS_RTL433_LOG_LEN] = "";
    char last[KIS_RTL433_LOG_LEN] = "";
    const char *cause;
    int level;

    while (kis_rtl433_engine_take_log(eng, &level, text, sizeof(text))) {
        if (strstr(text, "No supported devices found") != NULL)
            snprintf(nodev, sizeof(nodev), "%s", text);
        else if (rtl433_log_kind(level) != RTL433_LOG_KIND_ERROR)
            continue;
        else if (strstr(text, "Failed to open rtlsdr device") != NULL)
            snprintf(failed, sizeof(failed), "%s", text);
        else
            snprintf(last, sizeof(last), "%s", text);
    }

    cause = nodev[0] != '\0' ? nodev : failed[0] != '\0' ? failed : last;

    if (cause[0] != '\0')
        snprintf(msg, STATUS_MAX, "%s (%s)", what, cause);
    else
        snprintf(msg, STATUS_MAX, "%s", what);
}

#ifdef HAVE_CAPABILITY
/* Real root needs both to become nobody; with only one it would fail after opening.  A
 * setuid helper only returns to its real ids and needs neither. */
static int rtl433_can_change_ids(void) {
    static const cap_value_t need[] = { CAP_SETUID, CAP_SETGID };
    cap_flag_value_t eff, perm;
    cap_t caps = cap_get_proc();
    size_t i;
    int ok = caps != NULL;

    for (i = 0; ok && i < sizeof(need) / sizeof(need[0]); i++) {
        if (cap_get_flag(caps, need[i], CAP_EFFECTIVE, &eff) != 0 ||
                cap_get_flag(caps, need[i], CAP_PERMITTED, &perm) != 0 ||
                eff != CAP_SET || perm != CAP_SET)
            ok = 0;
    }

    if (caps != NULL)
        cap_free(caps);

    return ok;
}
#endif

/* After the device is open nothing needs privileges: the read loop and the decoders use
 * the open device, and a close ends this process (the server, or the remote listener,
 * starts a new helper for the next open).  A setuid helper drops to the user's ids; one
 * run as root becomes nobody, losing its last capabilities with the uid change. */
static int drop_after_open(local_rtl433_t *local, char *msg, const char *name) {
    if (cf_drop_to_real_ids() < 0)
        goto fail;

    if (getuid() == 0 || geteuid() == 0) {
        if (setgroups(0, NULL) < 0 || setgid(local->nobody_gid) < 0 ||
                setuid(local->nobody_uid) < 0)
            goto fail;

        /* Root that can come back means the drop didn't hold; don't run on as root */
        if (setuid(0) == 0 || seteuid(0) == 0 || setgid(0) == 0 || getuid() == 0 ||
                geteuid() == 0) {
            fprintf(stderr, "FATAL: %s could still regain root after dropping it\n", name);
            _exit(1);
        }
    }

    local->dropped = 1;

    return 0;

fail:
    local->caps_failed = 1;
    snprintf(msg, STATUS_MAX, "%s could not drop root privileges after opening the device", name);
    return -1;
}

/* Channel strings from the server (hop lists, channel sets): the strict grammar, and not
 * one the tuner refused recently.  NULL refuses one: the framework keeps the current
 * channel, reports it and drops it from a hop list. */
void *chantranslate_callback(kis_capture_handler_t *caph, const char *chanstr) {
    local_rtl433_t *local = (local_rtl433_t *) caph->userdata;
    uint32_t *ret;
    uint32_t hz;

    if (chanstr == NULL ||
            rtl433_parse_channel(chanstr, strnlen(chanstr, RTL433_CHANNEL_LEN + 1), &hz, NULL, 0) < 0 ||
            rtl433_hop_bad_has(&local->hopbox, hz, rtl433_now_ms()))
        return NULL;

    if ((ret = (uint32_t *) malloc(sizeof(*ret))) == NULL)
        return NULL;

    *ret = hz;
    return ret;
}

/* Under handler_lock on the service or hop thread: never touch the device or wait here,
 * only post the frequency for the capture thread.  The hop thread's seqno is 0. */
int chancontrol_callback(kis_capture_handler_t *caph, uint32_t seqno, void *privchan, char *msg) {
    local_rtl433_t *local = (local_rtl433_t *) caph->userdata;

    (void) msg;

    if (privchan == NULL)
        return 0;

    rtl433_hop_post(&local->hopbox, *(uint32_t *) privchan, seqno != 0);
    return 1;
}

void chanfree_callback(void *privchan) {
    free(privchan);
}

static int hop_should_stop(void *ctx) {
    kis_capture_handler_t *caph = (kis_capture_handler_t *) ctx;

    return caph->shutdown || caph->spindown || cf_handler_close_requested(caph);
}

/* Once per frequency, on the capture thread, when the radio is tuned there */
static void warn_range(local_rtl433_t *local, uint32_t hz) {
    char text[256];
    char msg[STATUS_MAX];
    unsigned int i;

    for (i = 0; i < local->range_warned_count; i++) {
        if (local->range_warned[i] == hz)
            return;
    }

    if (local->range_warned_count >= RTL433_RANGE_WARN_MAX ||
            !rtl433_tuner_warning(local->tuner, hz, text, sizeof(text)))
        return;

    local->range_warned[local->range_warned_count++] = hz;

    snprintf(msg, STATUS_MAX, "%s %s", local->name, text);
    cf_send_message(local->caph, msg, MSGFLAG_INFO);
}

/* A pending retune, between buffers.  0 to carry on, -1 to end the capture loop (any error
 * is sent), -2 when the read thread was detached and everything it uses must leak. */
static int hop_service(local_rtl433_t *local, kis_rtl433_engine_t *eng, rtl433_acq_t *acq) {
    kis_capture_handler_t *caph = local->caph;
    rtl433_hop_state_t *hop = &local->hop;
    char errstr[STATUS_MAX];
    char text[256];
    uint32_t want = 0;
    uint32_t cur = kis_rtl433_engine_frequency(eng);
    rtl433_retune_t r;

    r = rtl433_hop_step(hop, &local->hopbox, acq, eng, RTL433_STOP_MS, hop_should_stop, caph, &want);

    switch (r) {
        case RTL433_RETUNE_NONE:
        case RTL433_RETUNE_SAME:
            return 0;

        case RTL433_RETUNE_SKIPPED:
            /* A hop list's entries were reported when the tune failed; a channel set made
             * since (passed the channel callback just before the failure) is reported */
            if (hop->from_set) {
                snprintf(errstr, STATUS_MAX, "%s did not tune to %.6fMHz, which the tuner "
                        "refused in the last %u minutes, and stays on %.6fMHz; the source's "
                        "current channel may show %.6fMHz until the next change", local->name,
                        (double) want / 1000000.0, RTL433_HOP_BAD_EXPIRE_MS / 60000u,
                        (double) cur / 1000000.0, (double) want / 1000000.0);
                cf_send_message(caph, errstr, MSGFLAG_INFO);
            }
            return 0;

        case RTL433_RETUNE_OK:
            warn_range(local, want);

            if (caph->verbose) {
                flockfile(stderr);
                fprintf(stderr, "%s retuned to %.6fMHz in %llu ms (%lu retunes, %llu ms blind, "
                        "slowest %llu ms)\n", local->name, (double) want / 1000000.0,
                        (unsigned long long) hop->took_ms, hop->hops,
                        (unsigned long long) hop->blind_ms, (unsigned long long) hop->max_ms);
                funlockfile(stderr);
            }

            if (hop->took_ms > RTL433_SLOW_RETUNE_MS &&
                    (local->slow_reported_ms == 0 || rtl433_now_ms() - local->slow_reported_ms >= 60000)) {
                local->slow_reported_ms = rtl433_now_ms();
                snprintf(errstr, STATUS_MAX, "%s retuning took %llu ms; nothing is received "
                        "while it retunes", local->name, (unsigned long long) hop->took_ms);
                cf_send_message(caph, errstr, MSGFLAG_INFO);
            }
            return 0;

        case RTL433_RETUNE_REFUSED:
            /* Nothing was touched; once per frequency per noted period (rtl433_hop_step) */
            if (!rtl433_tuner_refusal(local->tuner, want, text, sizeof(text)))
                snprintf(text, sizeof(text), "%.6fMHz can't be tuned", (double) want / 1000000.0);
            snprintf(errstr, STATUS_MAX, "%s %s; it stays on %.6fMHz, the source's current "
                    "channel may show %.6fMHz until the next change, and %.6fMHz is skipped for "
                    "%u minutes", local->name, text, (double) cur / 1000000.0,
                    (double) want / 1000000.0, (double) want / 1000000.0,
                    RTL433_HOP_BAD_EXPIRE_MS / 60000u);
            cf_send_message(caph, errstr, MSGFLAG_INFO);
            return 0;

        case RTL433_RETUNE_BAD_FREQ:
            /* Once per frequency until it expires from the bad set: requests for it are
             * refused or skipped until then */
            snprintf(errstr, STATUS_MAX, "%s could not tune to %.6fMHz and stays on %.6fMHz; "
                    "the source's current channel may show %.6fMHz until the next change, and "
                    "%.6fMHz is skipped for %u minutes", local->name, (double) want / 1000000.0,
                    (double) cur / 1000000.0, (double) want / 1000000.0,
                    (double) want / 1000000.0, RTL433_HOP_BAD_EXPIRE_MS / 60000u);
            cf_send_message(caph, errstr, MSGFLAG_INFO);
            return 0;

        case RTL433_RETUNE_RESET:
            /* Not remembered as bad, so a hop list may hit it every pass: once a minute */
            if (local->reset_reported_ms != 0 && rtl433_now_ms() - local->reset_reported_ms < 60000)
                return 0;
            local->reset_reported_ms = rtl433_now_ms();
            snprintf(errstr, STATUS_MAX, "%s could not reset the rtl-sdr after tuning to "
                    "%.6fMHz and stays on %.6fMHz; the source's current channel may show "
                    "%.6fMHz until the next change", local->name, (double) want / 1000000.0,
                    (double) cur / 1000000.0, (double) want / 1000000.0);
            cf_send_message(caph, errstr, MSGFLAG_INFO);
            return 0;

        case RTL433_RETUNE_STOP_TIMEOUT:
            snprintf(errstr, STATUS_MAX, "%s rtl-sdr read thread did not stop to retune; restart "
                    "the rtl433 source", local->name);
            cf_send_error(caph, 0, errstr);
            return -2;

        case RTL433_RETUNE_DEVICE:
            snprintf(errstr, STATUS_MAX, "%s could not tune to %.6fMHz or back to %.6fMHz, "
                    "device removed?", local->name, (double) want / 1000000.0,
                    (double) cur / 1000000.0);
            cf_send_error(caph, 0, errstr);
            return -1;

        case RTL433_RETUNE_START:
            snprintf(errstr, STATUS_MAX, "%s could not restart the rtl-sdr read thread after "
                    "retuning", local->name);
            cf_send_error(caph, 0, errstr);
            return -1;

        case RTL433_RETUNE_CLOSING:
            return -1;
    }

    return 0;
}

int list_callback(kis_capture_handler_t *caph, uint32_t seqno, char *msg,
                  cf_params_list_interface_t ***interfaces) {
    return cf_hwid_rtlsdr_list("rtl433", interfaces);
}

int probe_callback(kis_capture_handler_t *caph, uint32_t seqno, char *definition,
        char *msg, char **uuid,
        cf_params_interface_t **ret_interface,
        cf_params_spectrum_t **ret_spectrum) {
    rtl433_dev_t dev;

    *ret_spectrum = NULL;
    *ret_interface = cf_params_interface_new();

    /* Probing never opens or claims the device */
    if (resolve_device(definition, &dev, msg) < 0)
        return 0;

    if (fill_interface(definition, &dev, uuid, *ret_interface, 0) < 0) {
        snprintf(msg, STATUS_MAX, "Out of memory");
        return 0;
    }

    return 1;
}

int open_callback(kis_capture_handler_t *caph, uint32_t seqno, char *definition,
        char *msg, uint32_t *dlt, char **uuid,
        cf_params_interface_t **ret_interface,
        cf_params_spectrum_t **ret_spectrum) {
    local_rtl433_t *local = (local_rtl433_t *) caph->userdata;
    kis_rtl433_engine_opts_t opts;
    kis_rtl433_engine_t *eng = NULL;
    rtl433_acq_t *acq = NULL;
    rtl433_protocols_t protos;
    rtl433_dev_t dev;
    char gain[16] = "";
    char name[32];
    char err[STATUS_MAX];
    char buf[STATUS_MAX];
    rtl433_chanplan_t *plan = NULL;
    rtl433_pick_t pick;
    char *val = NULL;
    char *chan = NULL;
    char *chans = NULL;
    int val_len, chan_len, chans_len;
    unsigned int i;
    uint32_t freq;
    int ppm = 0;
    uint64_t now_ms;

    *ret_spectrum = NULL;
    *ret_interface = cf_params_interface_new();

    if (local->caps_failed) {
        snprintf(msg, STATUS_MAX, "rtl433 helper could not drop its privileges");
        return -1;
    }

    /* Without both CAP_SETUID and CAP_SETGID root can't become nobody, and the decoders
     * don't run as root */
    if (local->root_without_caps) {
        snprintf(msg, STATUS_MAX, "rtl433 helper is running as root without both "
                "capabilities it needs to drop root (CAP_SETUID and CAP_SETGID); run it as a "
                "user with access to the rtl-sdr instead");
        return -1;
    }

    /* The device and root are gone after the first open; a close ends this process */
    if (local->dropped) {
        snprintf(msg, STATUS_MAX, "rtl433 helper already opened a device and dropped its "
                "privileges; restart the source");
        return -1;
    }

    if (resolve_device(definition, &dev, msg) < 0)
        return -1;

    snprintf(name, sizeof(name), "rtl433-%d", dev.index);

    if (fill_interface(definition, &dev, uuid, *ret_interface, 1) < 0) {
        snprintf(msg, STATUS_MAX, "Out of memory");
        return -1;
    }

    {
        int nchan = rtl433_count_option(definition, "channel");
        int nfreq = rtl433_count_option(definition, "frequency");
        int nchans = rtl433_count_option(definition, "channels");

        if (nchan < 0 || nfreq < 0 || nchans < 0) {
            snprintf(msg, STATUS_MAX, "Unterminated quote in the rtl433 source definition");
            return -1;
        }

        if (nchan > 1 || nfreq > 1 || nchans > 1) {
            snprintf(msg, STATUS_MAX, "rtl433 sources take each of channel=, frequency= and "
                    "channels= at most once");
            return -1;
        }
    }

    if ((chan_len = cf_find_flag(&chan, "channel", definition)) <= 0 &&
            (chan_len = cf_find_flag(&chan, "frequency", definition)) <= 0) {
        chan = NULL;
        chan_len = 0;
    }

    if ((chans_len = cf_find_flag(&chans, "channels", definition)) <= 0) {
        chans = NULL;
        chans_len = 0;
    }

    plan = (rtl433_chanplan_t *) calloc(1, sizeof(*plan));
    if (plan == NULL) {
        snprintf(msg, STATUS_MAX, "Out of memory");
        return -1;
    }

    if (rtl433_chanplan(chan, (size_t) chan_len, chans, (size_t) chans_len, plan, msg,
                STATUS_MAX) < 0) {
        free(plan);
        return -1;
    }

    freq = plan->hz[plan->initial];

    if ((val_len = cf_find_flag(&val, "gain", definition)) > 0) {
        if (rtl433_parse_gain(val, (size_t) val_len, gain, sizeof(gain), msg, STATUS_MAX) < 0)
            goto fail;
    }

    if ((val_len = cf_find_flag(&val, "ppm_error", definition)) > 0 ||
            (val_len = cf_find_flag(&val, "ppm", definition)) > 0) {
        if (rtl433_parse_ppm(val, (size_t) val_len, &ppm, msg, STATUS_MAX) < 0)
            goto fail;
    }

    kis_rtl433_engine_opts_init(&opts);
    opts.frequency = freq;

    memset(&pick, 0, sizeof(pick));
    pick.plan = plan;
    pick.explicit_initial = chan != NULL;
    pick.picked = plan->initial;
    opts.pick_freq = pick_initial;
    opts.pick_ctx = &pick;

    if ((val_len = cf_find_flag(&val, "protocols", definition)) > 0) {
        if (rtl433_parse_protocols(val, (size_t) val_len, kis_rtl433_decoder_count(), &protos,
                    msg, STATUS_MAX) < 0)
            goto fail;

        opts.proto_count = protos.count;
        opts.proto_negate = protos.negate;
        memcpy(opts.proto_num, protos.num, protos.count * sizeof(protos.num[0]));
    }

    /* The channels= entries as written, so the server's list merges them without
     * duplicates, and (after the open) the initial frequency as the current channel */
    (*ret_interface)->channels = (char **) calloc(plan->count, sizeof(char *));
    if ((*ret_interface)->channels == NULL) {
        snprintf(msg, STATUS_MAX, "Out of memory");
        goto fail;
    }
    (*ret_interface)->channels_len = plan->count;
    for (i = 0; i < plan->count; i++) {
        if (((*ret_interface)->channels[i] = strdup(plan->name[i])) == NULL) {
            snprintf(msg, STATUS_MAX, "Out of memory");
            goto fail;
        }
    }

    eng = kis_rtl433_engine_new(&opts, record_cb, local, err, sizeof(err));
    if (eng == NULL) {
        snprintf(msg, STATUS_MAX, "%s %s", name, err);
        goto fail;
    }

    if (kis_rtl433_engine_open_sdr(eng, (unsigned int) dev.index, &dev.usb, gain, ppm,
                err, sizeof(err)) < 0) {
        const char *cause = rtl433_open_error_cause(kis_rtl433_engine_open_rc(eng));

        /* A named cause says it all; rtl_433's log lines only repeat that the open failed */
        if (cause != NULL) {
            snprintf(msg, STATUS_MAX, "%s rtl_433: could not open rtl-sdr device %d: %s", name,
                    dev.index, cause);
        } else {
            snprintf(buf, STATUS_MAX, "%s %s", name, err);
            open_failed_msg(eng, msg, buf);
        }
        goto fail;
    }

    if (pick.picked >= plan->count) {
        snprintf(msg, STATUS_MAX, "%s rtl_433: no frequency was chosen", name);
        goto fail;
    }

    if (((*ret_interface)->chanset = strdup(plan->name[pick.picked])) == NULL) {
        snprintf(msg, STATUS_MAX, "Out of memory");
        goto fail;
    }

    acq = rtl433_acq_new();
    if (acq == NULL) {
        snprintf(msg, STATUS_MAX, "%s out of memory", name);
        goto fail;
    }

    if (drop_after_open(local, msg, name) < 0)
        goto fail;

    /* A request left from an earlier open in this process must not retune this one.  Then
     * the entries the tuner refuses are bad from the start: the channel callback refuses
     * them, so the server's hop list and channel sets drop them until they expire. */
    rtl433_hop_clear(&local->hopbox);

    now_ms = rtl433_now_ms();
    for (i = 0; i < plan->count; i++) {
        if (rtl433_tuner_refuses(pick.tuner, plan->hz[i]))
            rtl433_hop_bad_add(&local->hopbox, plan->hz[i], now_ms);
    }

    /* The capture thread takes these.  If it can't be launched the helper is already
     * going down or spins down, and the device goes with the process; it is never
     * reopened here (dropped refuses that). */
    pthread_mutex_lock(&local->lock);
    local->eng = eng;
    local->acq = acq;
    snprintf(local->open_name, sizeof(local->open_name), "%s", name);
    local->open_refused_count = 0;
    for (i = 0; i < plan->count && i < RTL433_CHANNELS_MAX + 1; i++) {
        if (rtl433_tuner_refuses(pick.tuner, plan->hz[i]))
            local->open_refused[local->open_refused_count++] = plan->hz[i];
    }
    pthread_mutex_unlock(&local->lock);

    free(plan);
    plan = NULL;

    return 1;

fail:
    rtl433_acq_free(acq);
    kis_rtl433_engine_free(eng);
    free(plan);
    return -1;
}

void capture_thread(kis_capture_handler_t *caph) {
    local_rtl433_t *local = (local_rtl433_t *) caph->userdata;
    kis_rtl433_engine_t *eng;
    rtl433_acq_t *acq;
    rtl433_slot_t slot;
    char errstr[STATUS_MAX];
    char text[256];
    uint32_t refused[RTL433_CHANNELS_MAX + 1];
    unsigned int refused_count, i;
    int loop_rc = 0;
    int hop_rc = 0;
    int r;

    /* The framework cancels capture threads asynchronously; the decoders allocate
     * constantly, so cancellation is only allowed at the acquire wait */
    pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, NULL);
    pthread_setcanceltype(PTHREAD_CANCEL_DEFERRED, NULL);

    pthread_mutex_lock(&local->lock);
    eng = local->eng;
    acq = local->acq;
    local->eng = NULL;
    local->acq = NULL;
    snprintf(local->name, sizeof(local->name), "%s", local->open_name);
    refused_count = local->open_refused_count;
    memcpy(refused, local->open_refused, refused_count * sizeof(refused[0]));
    local->open_refused_count = 0;
    pthread_mutex_unlock(&local->lock);

    if (eng == NULL || acq == NULL) {
        kis_rtl433_engine_free(eng);
        rtl433_acq_free(acq);
        return;
    }

    local->send_failed = 0;
    local->records_lost = 0;
    local->oversize_reported = 0;
    local->logs_reported = 0;
    local->msg_window = rtl433_now_ms();
    local->msg_count = 0;
    local->msg_suppressed = 0;
    local->last_error[0] = '\0';
    rtl433_hop_state_init(&local->hop);
    local->slow_reported_ms = 0;
    local->reset_reported_ms = 0;
    local->tuner = kis_rtl433_engine_tuner(eng);
    local->range_warned_count = 0;

    drain_logs(local, eng);

    for (i = 0; i < refused_count; i++) {
        if (rtl433_tuner_refusal(local->tuner, refused[i], text, sizeof(text))) {
            snprintf(errstr, STATUS_MAX, "%s %s; it is skipped for %u minutes", local->name,
                    text, RTL433_HOP_BAD_EXPIRE_MS / 60000u);
            cf_send_message(caph, errstr, MSGFLAG_INFO);
        }
    }

    /* The open's frequency; a channel set before the first read warns on its retune */
    warn_range(local, kis_rtl433_engine_frequency(eng));

    /* A channel set right after the open tunes before the first read; the retune starts it */
    if ((hop_rc = hop_service(local, eng, acq)) < 0)
        goto teardown;

    if (!rtl433_acq_running(acq) && rtl433_acq_start(acq, kis_rtl433_engine_sdr(eng)) < 0) {
        snprintf(errstr, STATUS_MAX, "%s could not start the rtl-sdr read thread", local->name);
        cf_send_error(caph, 0, errstr);
        kis_rtl433_engine_free(eng);
        rtl433_acq_free(acq);
        return;
    }

    while (1) {
        r = rtl433_acq_wait(acq, RTL433_WAIT_MS, 1, &slot, &loop_rc);

        if (r > 0) {
            const uint8_t *buf = slot.buf;
            size_t len = slot.len;

            rtl433_hop_settle(&local->hop, &buf, &len);
            if (len > 0)
                kis_rtl433_engine_feed(eng, buf, len, slot.sample_rate, slot.center_freq);
            rtl433_acq_release(acq);
        }

        drain_logs(local, eng);
        report_drops(local, eng, 0);

        if (local->send_failed) {
            snprintf(errstr, STATUS_MAX, "%s unable to send JSON frame to Kismet", local->name);
            flockfile(stderr);
            cf_fputs_printable(stderr, errstr, STATUS_MAX);
            fputc('\n', stderr);
            funlockfile(stderr);
            cf_send_error(caph, 0, errstr);
            break;
        }

        if (r < 0) {
            if (local->last_error[0] != '\0')
                snprintf(errstr, STATUS_MAX, "%s rtl-sdr read loop ended (%d): %s", local->name,
                        loop_rc, local->last_error);
            else
                snprintf(errstr, STATUS_MAX, "%s rtl-sdr read loop ended (%d), device removed?",
                        local->name, loop_rc);
            cf_send_error(caph, 0, errstr);
            break;
        }

        if (caph->shutdown || caph->spindown || cf_handler_close_requested(caph))
            break;

        if (rtl433_acq_stalled(acq, rtl433_now_ms(), RTL433_STALL_MS)) {
            snprintf(errstr, STATUS_MAX, "%s rtl-sdr stopped delivering samples", local->name);
            cf_send_error(caph, 0, errstr);
            break;
        }

        /* Every pass, buffers or not, so a retune never waits on a quiet device */
        if ((hop_rc = hop_service(local, eng, acq)) < 0)
            break;
    }

teardown:
    /* The detached read thread still uses acq and the device, which the engine owns */
    if (hop_rc == -2)
        return;

    if (rtl433_acq_stop(acq, rtl433_now_ms() + RTL433_STOP_MS) < 0) {
        /* The detached read thread still uses acq and the device, which the engine owns:
         * leak both */
        snprintf(errstr, STATUS_MAX, "%s rtl-sdr read thread did not stop; restart the "
                "rtl433 source", local->name);
        cf_send_error(caph, 0, errstr);
        return;
    }

    drain_logs(local, eng);
    report_drops(local, eng, 1);

    if (local->records_lost > 0) {
        snprintf(errstr, STATUS_MAX, "%s dropped %lu records while closing", local->name,
                local->records_lost);
        cf_send_message(caph, errstr, MSGFLAG_INFO);
    }

    kis_rtl433_engine_free(eng);
    rtl433_acq_free(acq);
}

static kis_capture_handler_t *rtl433_exit_caph = NULL;
static pthread_t rtl433_service_thread;

/* rtl_433 called exit() (an allocation failure, mostly); rtl433_engine.c then writes to
 * stderr and _exits.  From another thread, queue an error (retrying a full ring) and give
 * the service thread the rest of one second to send it; on the service thread itself
 * nothing would send it. */
static void rtl433_exit_hook(int code, const char *last_error) {
    char msg[STATUS_MAX];
    uint64_t deadline = rtl433_now_ms() + 1000;
    int r;
    int i;

    if (rtl433_exit_caph == NULL || pthread_equal(pthread_self(), rtl433_service_thread))
        return;

    /* rtl_433's fatal paths print to stderr without logging, so the last queued error
     * is context, not necessarily the cause */
    if (last_error != NULL && last_error[0] != '\0')
        snprintf(msg, STATUS_MAX, "rtl433 decoder internal error (exit %d), the helper is "
                "stopping; last rtl_433 error: %s", code, last_error);
    else
        snprintf(msg, STATUS_MAX, "rtl433 decoder internal error (exit %d), the helper is "
                "stopping", code);

    /* 0 is usually a full ring; each wait is at most 100 ms, and the count bounds a 0
     * that a wait can't fix */
    for (i = 0; (r = cf_send_error(rtl433_exit_caph, 0, msg)) == 0 && i < 10 &&
            rtl433_now_ms() < deadline; i++)
        cf_handler_wait_ringbuffer(rtl433_exit_caph);

    if (r <= 0)
        return;

    /* Returns at once when the ring is empty */
    for (i = 0; i < 10 && rtl433_now_ms() < deadline; i++)
        cf_handler_wait_ringbuffer(rtl433_exit_caph);
}

int main(int argc, char *argv[]) {
    local_rtl433_t local433;

    memset(&local433, 0, sizeof(local433));
    pthread_mutex_init(&local433.lock, NULL);
    rtl433_hop_box_init(&local433.hopbox);

    kis_capture_handler_t *caph = cf_handler_init("rtl433");

    if (caph == NULL) {
        fprintf(stderr, "FATAL: Could not allocate basic handler data, your system "
                "is very low on RAM or something is wrong.\n");
        return -1;
    }

    local433.caph = caph;

    /* Set the local data ptr */
    cf_handler_set_userdata(caph, &local433);

    /* Set the callback for opening  */
    cf_handler_set_open_cb(caph, open_callback);

    /* Set the callback for probing an interface */
    cf_handler_set_probe_cb(caph, probe_callback);

    /* Set the list callback */
    cf_handler_set_listdevices_cb(caph, list_callback);

    /* Channel sets and hops are posted to the capture thread, which retunes */
    cf_handler_set_chantranslate_cb(caph, chantranslate_callback);
    cf_handler_set_chancontrol_cb(caph, chancontrol_callback);
    cf_handler_set_chanfree_cb(caph, chanfree_callback);

    /* Set the capture thread */
    cf_handler_set_capture_cb(caph, capture_thread);

    int r = cf_handler_parse_opts(caph, argc, argv);
    if (r == 0) {
        return 0;
    } else if (r < 0) {
        cf_print_help(caph, argv[0]);
        return -1;
    }

    /* Support remote capture by launching the remote loop */
    cf_handler_remote_capture(caph);

    /* Jail our ns */
    cf_jail_filesystem(caph);

    /* Until the device is open, root keeps only what it needs to become nobody then
     * (drop_after_open); an open refuses to run if this fails */
    {
        struct passwd *pw = getpwnam("nobody");

        local433.nobody_uid = pw != NULL ? pw->pw_uid : (uid_t) 65534;
        local433.nobody_gid = pw != NULL ? pw->pw_gid : (gid_t) 65534;

        if (local433.nobody_uid == 0 || local433.nobody_gid == 0)
            local433.caps_failed = 1;
    }

#ifdef HAVE_CAPABILITY
    {
        static const int keep[] = { CAP_SETUID, CAP_SETGID };

        r = cf_drop_caps_keep(caph, keep, sizeof(keep) / sizeof(keep[0]));

        if (r < 0)
            local433.caps_failed = 1;
        else if (getuid() == 0 && !rtl433_can_change_ids())
            local433.root_without_caps = 1;
    }
#endif

    /* Otherwise the threads started from here keep their capabilities across the uid change */
    if (cf_clear_keepcaps() < 0)
        local433.caps_failed = 1;

    /* An rtl_433 fatal error tells Kismet before the helper exits */
    rtl433_exit_caph = caph;
    rtl433_service_thread = pthread_self();
    kis_rtl433_set_exit_hook(rtl433_exit_hook);

    /* The server asks before closing, so the read thread stops before the device goes */
    cf_handler_set_close_grace(caph, RTL433_CLOSE_GRACE_MS);

    cf_handler_loop(caph);

    cf_handler_shutdown(caph);

    return 0;
}
