/* A stand-in librtlsdr for testing the rtl433 helper's SDR path without hardware: the calls
 * rtl_433's sdr.c makes, devices with fixed USB strings, and a read loop that plays a test's
 * IQ buffer.  Linked in place of -lrtlsdr.  Like librtlsdr, rtlsdr_cancel_async only works
 * once the read loop is running (otherwise it returns -2 and is lost), and one more buffer
 * is delivered after a cancel.  The fake_* controls are set before a read loop starts.
 *
 * Linked into a test build of the helper itself, the controls come from the environment
 * when the process starts: FAKE_RTLSDR_IQ (a CU8 file, played in a loop), FAKE_RTLSDR_COUNT,
 * FAKE_RTLSDR_MODE (stream, error, stall, hang, claim, nohandle), FAKE_RTLSDR_CLAIM_RC (what
 * claim mode's rtlsdr_open returns, default -5), FAKE_RTLSDR_CLAIM_WHILE (a path: claim mode
 * fails opens only while it exists), FAKE_RTLSDR_AFTER, FAKE_RTLSDR_HANG_MS,
 * FAKE_RTLSDR_PACE=1 (deliver at the sample rate instead of as fast as possible),
 * FAKE_RTLSDR_TUNER (enum rtlsdr_tuner, default R820T), FAKE_RTLSDR_FAIL_FREQ (a frequency
 * every tune to fails) and FAKE_RTLSDR_IQ_FOR="HZ:FILE,HZ:FILE" (up to four per-frequency CU8
 * files, each played once per read loop, then silence).  Like the real R820T, tunes outside
 * the tuner's range succeed. */

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <rtl-sdr.h>

#include "fake_rtlsdr.h"

struct rtlsdr_dev {
    uint32_t index;
    uint32_t freq;
    uint32_t rate;
    int ppm;
};

enum { ST_INACTIVE = 0, ST_RUNNING = 1, ST_CANCELING = 2 };

fake_rtlsdr_ctl_t fake_ctl = {
    .count = 1,
    .start_delay_ms = 0,
    .mode = FAKE_STREAM,
    .after = 0,
    .hang_ms = 0,
    .swap = 0,
    .pace = 0,
    .iq = NULL,
    .iq_len = 0,
    .iq_for = NULL,
    .iq_once = 0,
    .tuner = RTLSDR_TUNER_R820T,
    .fail_freq = 0,
    .fail_tunes = 0,
    .fail_resets = 0,
    .claim_rc = -5,
};

static atomic_int fake_status = ST_INACTIVE;

/* FAKE_RTLSDR_CLAIM_WHILE, for a helper build: a scenario releases the device by removing it */
static const char *claim_while = NULL;

atomic_int fake_opens = 0;
atomic_int fake_closes = 0;
atomic_int fake_lost_cancels = 0;
atomic_int fake_reads = 0;
atomic_int fake_tunes = 0;
atomic_int fake_resets = 0;
atomic_int fake_tunes_while_running = 0;

static void sleep_ms(unsigned int ms) {
    struct timespec ts = { (time_t) (ms / 1000), (long) (ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}

static unsigned int env_uint(const char *name, unsigned int dfl) {
    const char *v = getenv(name);

    return v != NULL && *v != '\0' ? (unsigned int) strtoul(v, NULL, 10) : dfl;
}

static int env_int(const char *name, int dfl) {
    const char *v = getenv(name);

    return v != NULL && *v != '\0' ? (int) strtol(v, NULL, 10) : dfl;
}

static const uint8_t *read_file(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    uint8_t *buf;
    long n;

    if (f == NULL || fseek(f, 0, SEEK_END) != 0 || (n = ftell(f)) <= 0 ||
            fseek(f, 0, SEEK_SET) != 0 || (buf = (uint8_t *) malloc((size_t) n)) == NULL ||
            fread(buf, 1, (size_t) n, f) != (size_t) n) {
        fprintf(stderr, "fake_rtlsdr: can't read %s\n", path);
        abort();
    }

    fclose(f);
    *len = (size_t) n;
    return buf;
}

#define ENV_STREAMS 4

static struct {
    uint32_t freq;
    const uint8_t *iq;
    size_t len;
} env_streams[ENV_STREAMS];

static const uint8_t *env_iq_for(uint32_t freq, size_t *len) {
    unsigned int i;

    for (i = 0; i < ENV_STREAMS; i++) {
        if (env_streams[i].iq != NULL && env_streams[i].freq == freq) {
            *len = env_streams[i].len;
            return env_streams[i].iq;
        }
    }

    *len = 0;
    return NULL;
}

/* "HZ:FILE,HZ:FILE" */
static void env_streams_init(const char *spec) {
    char *copy = strdup(spec), *save = NULL, *item;
    unsigned int n = 0;

    if (copy == NULL)
        abort();

    for (item = strtok_r(copy, ",", &save); item != NULL && n < ENV_STREAMS;
            item = strtok_r(NULL, ",", &save)) {
        char *colon = strchr(item, ':');

        if (colon == NULL)
            continue;

        *colon = '\0';
        env_streams[n].freq = (uint32_t) strtoul(item, NULL, 10);
        env_streams[n].iq = read_file(colon + 1, &env_streams[n].len);
        n++;
    }

    free(copy);

    if (n > 0) {
        fake_ctl.iq_for = env_iq_for;
        fake_ctl.iq_once = 1;
    }
}

__attribute__((constructor)) static void fake_env_init(void) {
    const char *iq = getenv("FAKE_RTLSDR_IQ");
    const char *mode = getenv("FAKE_RTLSDR_MODE");

    fake_ctl.count = env_uint("FAKE_RTLSDR_COUNT", fake_ctl.count);
    fake_ctl.after = env_uint("FAKE_RTLSDR_AFTER", fake_ctl.after);
    fake_ctl.hang_ms = env_uint("FAKE_RTLSDR_HANG_MS", fake_ctl.hang_ms);
    fake_ctl.pace = (int) env_uint("FAKE_RTLSDR_PACE", 0);
    fake_ctl.tuner = (int) env_uint("FAKE_RTLSDR_TUNER", (unsigned int) fake_ctl.tuner);
    fake_ctl.fail_freq = env_uint("FAKE_RTLSDR_FAIL_FREQ", 0);
    fake_ctl.claim_rc = env_int("FAKE_RTLSDR_CLAIM_RC", fake_ctl.claim_rc);

    claim_while = getenv("FAKE_RTLSDR_CLAIM_WHILE");
    if (claim_while != NULL && *claim_while == '\0')
        claim_while = NULL;

    if (mode != NULL) {
        if (strcmp(mode, "error") == 0)
            fake_ctl.mode = FAKE_ERROR;
        else if (strcmp(mode, "stall") == 0)
            fake_ctl.mode = FAKE_STALL;
        else if (strcmp(mode, "hang") == 0)
            fake_ctl.mode = FAKE_HANG;
        else if (strcmp(mode, "claim") == 0)
            fake_ctl.mode = FAKE_CLAIM;
        else if (strcmp(mode, "nohandle") == 0)
            fake_ctl.mode = FAKE_NOHANDLE;
    }

    if (iq != NULL && *iq != '\0')
        fake_ctl.iq = read_file(iq, &fake_ctl.iq_len);

    if ((iq = getenv("FAKE_RTLSDR_IQ_FOR")) != NULL && *iq != '\0')
        env_streams_init(iq);
}

uint32_t rtlsdr_get_device_count(void) {
    return fake_ctl.count;
}

const char *rtlsdr_get_device_name(uint32_t index) {
    return index < fake_ctl.count ? "Fake RTL2832U" : "";
}

int rtlsdr_get_device_usb_strings(uint32_t index, char *manufact, char *product, char *serial) {
    if (index >= fake_ctl.count)
        return -1;

    if (manufact != NULL)
        snprintf(manufact, 256, "Fakeco");
    if (product != NULL)
        snprintf(product, 256, "Fake SDR");
    if (serial != NULL)
        snprintf(serial, 256, "%08u", index + 1);

    return 0;
}

int rtlsdr_get_index_by_serial(const char *serial) {
    char s[256];
    uint32_t i;

    for (i = 0; i < fake_ctl.count; i++) {
        rtlsdr_get_device_usb_strings(i, NULL, NULL, s);
        if (strcmp(s, serial) == 0)
            return (int) i;
    }

    return -3;
}

int rtlsdr_open(rtlsdr_dev_t **dev, uint32_t index) {
    if (index >= fake_ctl.count)
        return -1;

    /* A device another process holds (-6), one deauthorized (-5, no configuration), or
     * no permission (-3, from libusb_open in librtlsdr); with FAKE_RTLSDR_CLAIM_WHILE, only
     * while that file exists */
    if (fake_ctl.mode == FAKE_CLAIM && (claim_while == NULL || access(claim_while, F_OK) == 0)) {
        fprintf(stderr, "usb_claim_interface error %d\n", fake_ctl.claim_rc);
        return fake_ctl.claim_rc;
    }

    /* librtlsdr built with DETACH_KERNEL_DRIVER, when the detach fails: 0, no device */
    if (fake_ctl.mode == FAKE_NOHANDLE) {
        fprintf(stderr, "Detaching kernel driver failed!");
        return 0;
    }

    *dev = (rtlsdr_dev_t *) calloc(1, sizeof(**dev));
    if (*dev == NULL)
        return -1;

    (*dev)->index = index;
    atomic_store(&fake_status, ST_INACTIVE);
    atomic_fetch_add(&fake_opens, 1);
    return 0;
}

int rtlsdr_close(rtlsdr_dev_t *dev) {
    if (dev == NULL)
        return -1;

    free(dev);
    atomic_fetch_add(&fake_closes, 1);
    return 0;
}

int rtlsdr_get_usb_strings(rtlsdr_dev_t *dev, char *manufact, char *product, char *serial) {
    int r = rtlsdr_get_device_usb_strings(dev->index, manufact, product, serial);

    /* Another device took this index between resolve and open */
    if (r == 0 && fake_ctl.swap)
        snprintf(serial, 256, "SWAPPED");

    return r;
}

int rtlsdr_set_center_freq(rtlsdr_dev_t *dev, uint32_t freq) {
    atomic_fetch_add(&fake_tunes, 1);

    if (atomic_load(&fake_status) != ST_INACTIVE)
        atomic_fetch_add(&fake_tunes_while_running, 1);

    /* As librtlsdr: a failed tune leaves no frequency */
    if (fake_ctl.fail_tunes || (fake_ctl.fail_freq != 0 && freq == fake_ctl.fail_freq)) {
        dev->freq = 0;
        return -1;
    }

    dev->freq = freq;
    return 0;
}

uint32_t rtlsdr_get_center_freq(rtlsdr_dev_t *dev) {
    return dev->freq;
}

int rtlsdr_set_freq_correction(rtlsdr_dev_t *dev, int ppm) {
    dev->ppm = ppm;
    return 0;
}

enum rtlsdr_tuner rtlsdr_get_tuner_type(rtlsdr_dev_t *dev) {
    (void) dev;
    return (enum rtlsdr_tuner) fake_ctl.tuner;
}

int rtlsdr_get_tuner_gains(rtlsdr_dev_t *dev, int *gains) {
    static const int g[] = { 0, 9, 14, 27, 37, 77, 87, 125, 144, 157, 166, 197, 207, 229, 254,
        280, 297, 328, 338, 364, 372, 386, 402, 421, 434, 439, 445, 480, 496 };
    (void) dev;

    if (gains != NULL)
        memcpy(gains, g, sizeof(g));

    return (int) (sizeof(g) / sizeof(g[0]));
}

int rtlsdr_set_tuner_gain(rtlsdr_dev_t *dev, int gain) {
    (void) dev;
    (void) gain;
    return 0;
}

int rtlsdr_set_tuner_gain_mode(rtlsdr_dev_t *dev, int manual) {
    (void) dev;
    (void) manual;
    return 0;
}

int rtlsdr_set_sample_rate(rtlsdr_dev_t *dev, uint32_t rate) {
    dev->rate = rate;
    return 0;
}

uint32_t rtlsdr_get_sample_rate(rtlsdr_dev_t *dev) {
    return dev->rate;
}

int rtlsdr_set_agc_mode(rtlsdr_dev_t *dev, int on) {
    (void) dev;
    (void) on;
    return 0;
}

int rtlsdr_set_direct_sampling(rtlsdr_dev_t *dev, int on) {
    (void) dev;
    (void) on;
    return 0;
}

int rtlsdr_set_offset_tuning(rtlsdr_dev_t *dev, int on) {
    (void) dev;
    (void) on;
    return 0;
}

int rtlsdr_set_bias_tee(rtlsdr_dev_t *dev, int on) {
    (void) dev;
    (void) on;
    return 0;
}

int rtlsdr_reset_buffer(rtlsdr_dev_t *dev) {
    (void) dev;

    atomic_fetch_add(&fake_resets, 1);

    if (atomic_load(&fake_status) != ST_INACTIVE)
        atomic_fetch_add(&fake_tunes_while_running, 1);

    if (fake_ctl.fail_resets > 0) {
        fake_ctl.fail_resets--;
        return -1;
    }

    return 0;
}

int rtlsdr_cancel_async(rtlsdr_dev_t *dev) {
    int expect = ST_RUNNING;

    (void) dev;

    if (atomic_compare_exchange_strong(&fake_status, &expect, ST_CANCELING))
        return 0;

    if (expect == ST_INACTIVE)
        atomic_fetch_add(&fake_lost_cancels, 1);

    return -2;
}

int rtlsdr_read_async(rtlsdr_dev_t *dev, rtlsdr_read_async_cb_t cb, void *ctx,
        uint32_t buf_num, uint32_t buf_len) {
    unsigned char *buf;
    const uint8_t *iq = fake_ctl.iq;
    size_t iq_len = fake_ctl.iq_len;
    size_t pos = 0;
    unsigned int n = 0;
    int hung = 0;

    (void) buf_num;

    if (buf_len == 0)
        buf_len = 16 * 32 * 512;

    /* The device can't be retuned while this runs, so the stream is fixed for the loop */
    if (fake_ctl.iq_for != NULL)
        iq = fake_ctl.iq_for(dev->freq, &iq_len);

    buf = (unsigned char *) malloc(buf_len);
    if (buf == NULL)
        return -1;

    /* Transfers being submitted: a cancel now is lost, as in librtlsdr */
    if (fake_ctl.start_delay_ms > 0)
        sleep_ms(fake_ctl.start_delay_ms);

    atomic_store(&fake_status, ST_RUNNING);

    while (1) {
        int st = atomic_load(&fake_status);

        if (st == ST_CANCELING && fake_ctl.mode == FAKE_HANG && n >= fake_ctl.after && !hung) {
            /* Ignores the cancel for a while */
            hung = 1;
            sleep_ms(fake_ctl.hang_ms);
        }

        if (n >= fake_ctl.after && st != ST_CANCELING) {
            if (fake_ctl.mode == FAKE_ERROR) {
                free(buf);
                atomic_store(&fake_status, ST_INACTIVE);
                return -4;
            }

            if (fake_ctl.mode == FAKE_STALL || fake_ctl.mode == FAKE_HANG) {
                sleep_ms(10);
                continue;
            }
        }

        if (iq != NULL && fake_ctl.iq_once) {
            /* Once through, the tail padded with silence, then silence */
            size_t k = pos < iq_len ? iq_len - pos : 0;

            if (k > buf_len)
                k = buf_len;
            memcpy(buf, iq + pos, k);
            memset(buf + k, 127, buf_len - k);
            pos += k;
        } else if (iq != NULL && iq_len >= buf_len) {
            if (pos + buf_len > iq_len)
                pos = 0;
            memcpy(buf, iq + pos, buf_len);
            pos += buf_len;
        } else {
            memset(buf, 127, buf_len);
        }

        /* Two bytes a sample */
        if (fake_ctl.pace && dev->rate > 0)
            sleep_ms((unsigned int) ((uint64_t) buf_len * 500 / dev->rate));

        cb(buf, buf_len, ctx);
        atomic_fetch_add(&fake_reads, 1);
        n++;

        /* The one buffer librtlsdr still delivers after a cancel */
        if (st == ST_CANCELING)
            break;
    }

    free(buf);
    atomic_store(&fake_status, ST_INACTIVE);
    return 0;
}
