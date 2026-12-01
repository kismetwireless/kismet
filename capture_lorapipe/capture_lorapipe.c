#define _GNU_SOURCE

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <sys/ioctl.h>

#include "../capture_framework.h"
#include "../config.h"
#include "../device_open.h"

#define BUFFER_SIZE     4096

#define CMD_TIMEOUT     5

#ifndef D_BAUDRATE
#define D_BAUDRATE B115200
#endif

#ifndef B9600
#define B9600 9600
#endif
#ifndef B19200
#define B19200 19200
#endif
#ifndef B38400
#define B38400 38400
#endif
#ifndef B57600
#define B57600 57600
#endif
#ifndef B115200
#define B115200 115200
#endif
#ifndef B230400
#define B230400 230400
#endif
#ifndef B460800
#define B460800 460800
#endif
#ifndef B500000
#define B500000 500000
#endif
#ifndef B576000
#define B576000 576000
#endif
#ifndef B921600
#define B921600 921600
#endif
#ifndef B1000000
#define B1000000 1000000
#endif
#ifndef B1152000
#define B1152000 1152000
#endif
#ifndef B1500000
#define B1500000 1500000
#endif
#ifndef B2000000
#define B2000000 2000000
#endif
#ifndef B2500000
#define B2500000 2500000
#endif
#ifndef B3000000
#define B3000000 3000000
#endif
#ifndef B3500000
#define B3500000 3500000
#endif
#ifndef B4000000
#define B4000000 4000000
#endif

/* Regions from https://meshtastic.org/docs/overview/radio-settings/ */
typedef enum {
    LORA_REGION_US,
    LORA_REGION_EU_433,
    LORA_REGION_EU_868,
    LORA_REGION_EU_866,
    LORA_REGION_EU_N_868,
    LORA_REGION_CN,
    LORA_REGION_JP,
    LORA_REGION_ANZ,
    LORA_REGION_ANZ_433,
    LORA_REGION_RU,
    LORA_REGION_KR,
    LORA_REGION_TW,
    LORA_REGION_IN,
    LORA_REGION_NZ_865,
    LORA_REGION_TH,
    LORA_REGION_UA_433,
    LORA_REGION_MY_433,
    LORA_REGION_MY_919,
    LORA_REGION_SG_923,
    LORA_REGION_PH_433,
    LORA_REGION_PH_868,
    LORA_REGION_PH_915,
    LORA_REGION_KZ_433,
    LORA_REGION_KZ_863,
    LORA_REGION_NP_865,
    LORA_REGION_BR_902,
    LORA_REGION_ITU1_2M,
    LORA_REGION_ITU2_2M,
    LORA_REGION_ITU3_2M,
    LORA_REGION_ITU2_125CM,
    LORA_REGION_ITU1_70CM,
    LORA_REGION_ITU2_70CM,
    LORA_REGION_ITU3_70CM,
    LORA_REGION_LORA_24,
    LORA_REGION_MAX
} lora_region_t;

static const char *lora_region_names[LORA_REGION_MAX] = {
    [LORA_REGION_US] = "US",
    [LORA_REGION_EU_433] = "EU_433",
    [LORA_REGION_EU_868] = "EU_868",
    [LORA_REGION_EU_866] = "EU_866",
    [LORA_REGION_EU_N_868] = "EU_N_868",
    [LORA_REGION_CN] = "CN",
    [LORA_REGION_JP] = "JP",
    [LORA_REGION_ANZ] = "ANZ",
    [LORA_REGION_ANZ_433] = "ANZ_433",
    [LORA_REGION_RU] = "RU",
    [LORA_REGION_KR] = "KR",
    [LORA_REGION_TW] = "TW",
    [LORA_REGION_IN] = "IN",
    [LORA_REGION_NZ_865] = "NZ_865",
    [LORA_REGION_TH] = "TH",
    [LORA_REGION_UA_433] = "UA_433",
    [LORA_REGION_MY_433] = "MY_433",
    [LORA_REGION_MY_919] = "MY_919",
    [LORA_REGION_SG_923] = "SG_923",
    [LORA_REGION_PH_433] = "PH_433",
    [LORA_REGION_PH_868] = "PH_868",
    [LORA_REGION_PH_915] = "PH_915",
    [LORA_REGION_KZ_433] = "KZ_433",
    [LORA_REGION_KZ_863] = "KZ_863",
    [LORA_REGION_NP_865] = "NP_865",
    [LORA_REGION_BR_902] = "BR_902",
    [LORA_REGION_ITU1_2M] = "ITU1_2M",
    [LORA_REGION_ITU2_2M] = "ITU2_2M",
    [LORA_REGION_ITU3_2M] = "ITU3_2M",
    [LORA_REGION_ITU2_125CM] = "ITU2_125CM",
    [LORA_REGION_ITU1_70CM] = "ITU1_70CM",
    [LORA_REGION_ITU2_70CM] = "ITU2_70CM",
    [LORA_REGION_ITU3_70CM] = "ITU3_70CM",
    [LORA_REGION_LORA_24] = "LORA_24",
};

/* lock order: serial_mutex, then channel_mutex */
typedef struct {
    pthread_mutex_t serial_mutex;
    pthread_mutex_t channel_mutex;

    /* commands waiting on serial_mutex; capture thread yields to them */
    atomic_int cmd_waiting;

    struct termios oldtio, newtio;

    int fd;

    char *name;
    char *interface;

    char *channel;

    speed_t baudrate;

    lora_region_t region;

    /* pending serial bytes not yet returned as a line */
    char rbuf[BUFFER_SIZE];
    size_t rbuf_len;
    /* discarding the remainder of an overlong line */
    bool rbuf_discard;

    kis_capture_handler_t *caph;
} local_lorapipe_t;

const char *lorapipe_ok = "  -> OK";
const char *lorapipe_unk = "  -> Unknown command";
const char *lorapipe_err = "  -> Error";

int get_baud(int baud) {
    switch (baud) {
        case 9600: return B9600;
        case 19200: return B19200;
        case 38400: return B38400;
        case 57600: return B57600;
        case 115200: return B115200;
        case 230400: return B230400;
        case 460800: return B460800;
        case 500000: return B500000;
        case 576000: return B576000;
        case 921600: return B921600;
        case 1000000: return B1000000;
        case 1152000: return B1152000;
        case 1500000: return B1500000;
        case 2000000: return B2000000;
        case 2500000: return B2500000;
        case 3000000: return B3000000;
        case 3500000: return B3500000;
        case 4000000: return B4000000;
        default: return -1;
    }
}

/* A decimal baud= value up to the highest rate get_baud() knows; signs,
 * trailing junk and values that would wrap are -1; spaces around it are
 * skipped */
static int parse_baud(const char *str) {
    char *end;
    long v;

    if (str == NULL)
        return -1;

    str += strspn(str, " \t\r\n");

    if (str[0] < '0' || str[0] > '9')
        return -1;

    errno = 0;
    v = strtol(str, &end, 10);
    end += strspn(end, " \t\r\n");

    if (errno != 0 || *end != '\0' || v <= 0 || v > 4000000)
        return -1;

    return (int) v;
}

static uint64_t monotonic_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* buffered readline; reads in bulk and splits on newline, stripping trailing \r.
 * overlong and empty lines are dropped.  buffer overread in the local storage.
 * returns line length, 0 if no line within timeout_ms (0 = no timeout), or -1 on
 * error/spindown.  buf is null terminated. */
static ssize_t serial_readline(local_lorapipe_t *local, char *buf, int bufsize,
        unsigned int timeout_ms) {
    if (local == NULL || buf == NULL || bufsize <= 0)
        return -1;

    uint64_t deadline = timeout_ms ? monotonic_ms() + timeout_ms : 0;

    while (1) {
        char *nl = memchr(local->rbuf, '\n', local->rbuf_len);

        if (nl != NULL) {
            size_t consumed = (nl - local->rbuf) + 1;
            size_t len = nl - local->rbuf;

            if (len > 0 && local->rbuf[len - 1] == '\r')
                len--;

            bool drop = local->rbuf_discard || len == 0 || len >= (size_t) bufsize;

            if (!drop) {
                memcpy(buf, local->rbuf, len);
                buf[len] = '\0';
            }

            local->rbuf_len -= consumed;
            memmove(local->rbuf, local->rbuf + consumed, local->rbuf_len);
            local->rbuf_discard = false;

            if (drop)
                continue;

            return (ssize_t) len;
        }

        /* buffer full with no newline; drop it and skip to the next newline */
        if (local->rbuf_len >= sizeof(local->rbuf)) {
            local->rbuf_len = 0;
            local->rbuf_discard = true;
        }

        if (atomic_load(&local->caph->spindown))
            return -1;

        if (deadline) {
            uint64_t now = monotonic_ms();

            if (now >= deadline)
                return 0;

            uint64_t wait_ms = deadline - now;
            struct pollfd pfd = { .fd = local->fd, .events = POLLIN };
            int pr = poll(&pfd, 1, wait_ms > INT_MAX ? INT_MAX : (int) wait_ms);

            if (pr < 0) {
                if (errno == EINTR)
                    continue;
                return -1;
            }

            if (pr == 0)
                return 0;

            if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))
                return -1;
        }

        ssize_t r = read(local->fd, local->rbuf + local->rbuf_len,
                sizeof(local->rbuf) - local->rbuf_len);

        if (r < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                continue;
            return -1;
        }

        local->rbuf_len += r;
    }
}

/* Valid channels
   [FREQUENCY]-[BW]-[SPREAD]-[CODING]-[SYNCWORD]
      906.875-250-11-5-2b
      910.525-62.5-7-5-12
   [PROTOCOL]-[FREQUENCY]-[BW]-[SPREAD]-[CODING], sync word from the protocol
      meshcore-919.500-500-10-5
      meshtastic-906.875-250-11-5
   [PROTOCOL]-[REGION]-[TYPE]
      meshtastic-US-shortturbo
      meshtastic-EU_868-longfast
      meshtastic-EU433-longturbo
      meshcore-US-narrow
      meshcore-EU_868-narrow

   local channel type is a simple string, sent to lorapipe as
      set radio 906.875,250,11,5,2b
*/

#define MESHTASTIC_SYNCWORD 0x2b
#define MESHCORE_SYNCWORD 0x12

typedef struct {
    double frequency;
    double bandwidth;
    unsigned int spread;
    unsigned int coding;
    uint8_t syncword;
} lora_radio_def_t;

typedef enum {
    LORA_PRESET_LONG_FAST,
    LORA_PRESET_LONG_SLOW,
    LORA_PRESET_MEDIUM_FAST,
    LORA_PRESET_MEDIUM_SLOW,
    LORA_PRESET_SHORT_FAST,
    LORA_PRESET_SHORT_SLOW,
    LORA_PRESET_LONG_MODERATE,
    LORA_PRESET_LONG_TURBO,
    /* LORA_PRESET_MEDIUM_TURBO, */
    LORA_PRESET_SHORT_TURBO,
    LORA_PRESET_MAX
} lora_preset_type_t;

static const char *lora_preset_type_names[LORA_PRESET_MAX] = {
    [LORA_PRESET_LONG_FAST] = "LONG_FAST",
    [LORA_PRESET_LONG_SLOW] = "LONG_SLOW",
    [LORA_PRESET_MEDIUM_FAST] = "MEDIUM_FAST",
    [LORA_PRESET_MEDIUM_SLOW] = "MEDIUM_SLOW",
    [LORA_PRESET_SHORT_FAST] = "SHORT_FAST",
    [LORA_PRESET_SHORT_SLOW] = "SHORT_SLOW",
    [LORA_PRESET_LONG_MODERATE] = "LONG_MODERATE",
    [LORA_PRESET_LONG_TURBO] = "LONG_TURBO",
    /* [LORA_PRESET_MEDIUM_TURBO] = "MEDIUM_TURBO", */
    [LORA_PRESET_SHORT_TURBO] = "SHORT_TURBO",
};

typedef struct {
    char protocol[32];
    lora_region_t region;
    char name[32];
} lora_preset_def_t;

/* Preset bandwidths (kHz), spread factor, coding rate, and the display names hashed to pick
   the default slot, from the meshtastic firmware modemPresetToParams() and
   getModemPresetDisplayName() */
static const struct {
    float bandwidth;
    float wide_bandwidth;
    unsigned int spread;
    unsigned int coding;
    const char *display_name;
} lora_preset_params[LORA_PRESET_MAX] = {
    [LORA_PRESET_LONG_FAST] = { 250.0f, 812.5f, 11, 5, "LongFast" },
    [LORA_PRESET_LONG_SLOW] = { 125.0f, 406.25f, 12, 8, "LongSlow" },
    [LORA_PRESET_MEDIUM_FAST] = { 250.0f, 812.5f, 9, 5, "MediumFast" },
    [LORA_PRESET_MEDIUM_SLOW] = { 250.0f, 812.5f, 10, 5, "MediumSlow" },
    [LORA_PRESET_SHORT_FAST] = { 250.0f, 812.5f, 7, 5, "ShortFast" },
    [LORA_PRESET_SHORT_SLOW] = { 250.0f, 812.5f, 8, 5, "ShortSlow" },
    [LORA_PRESET_LONG_MODERATE] = { 125.0f, 406.25f, 11, 8, "LongMod" },
    [LORA_PRESET_LONG_TURBO] = { 500.0f, 1625.0f, 11, 8, "LongTurbo" },
    /* [LORA_PRESET_MEDIUM_TURBO] = { 500.0f, 1625.0f, 9, 5, "MediumTurbo" }, */
    [LORA_PRESET_SHORT_TURBO] = { 500.0f, 1625.0f, 7, 5, "ShortTurbo" },
};

/* EU_868 lacks the turbo presets; LITE regions only allow LITE_* presets, and NARROW
   and HAM regions only allow NARROW_* and TINY_*, none of which we support */
typedef enum {
    LORA_PROFILE_STD,
    LORA_PROFILE_EU868,
    LORA_PROFILE_LITE,
    LORA_PROFILE_NARROW,
    LORA_PROFILE_HAM,
} lora_region_profile_t;

/* Region band edges (MHz) from the meshtastic firmware regions[] table */
static const struct {
    double freq_start;
    double freq_end;
    bool wide_lora;
    lora_region_profile_t profile;
} lora_region_params[LORA_REGION_MAX] = {
    [LORA_REGION_US] = { 902.0, 928.0, false, LORA_PROFILE_STD },
    [LORA_REGION_EU_433] = { 433.0, 434.0, false, LORA_PROFILE_STD },
    [LORA_REGION_EU_868] = { 869.4, 869.65, false, LORA_PROFILE_EU868 },
    [LORA_REGION_EU_866] = { 865.6, 867.6, false, LORA_PROFILE_LITE },
    [LORA_REGION_EU_N_868] = { 869.4, 869.65, false, LORA_PROFILE_NARROW },
    [LORA_REGION_CN] = { 470.0, 510.0, false, LORA_PROFILE_STD },
    [LORA_REGION_JP] = { 920.5, 923.5, false, LORA_PROFILE_STD },
    [LORA_REGION_ANZ] = { 915.0, 928.0, false, LORA_PROFILE_STD },
    [LORA_REGION_ANZ_433] = { 433.05, 434.79, false, LORA_PROFILE_STD },
    [LORA_REGION_RU] = { 868.7, 869.2, false, LORA_PROFILE_STD },
    [LORA_REGION_KR] = { 920.0, 923.0, false, LORA_PROFILE_STD },
    [LORA_REGION_TW] = { 920.0, 925.0, false, LORA_PROFILE_STD },
    [LORA_REGION_IN] = { 865.0, 867.0, false, LORA_PROFILE_STD },
    [LORA_REGION_NZ_865] = { 864.0, 868.0, false, LORA_PROFILE_STD },
    [LORA_REGION_TH] = { 920.0, 925.0, false, LORA_PROFILE_STD },
    [LORA_REGION_UA_433] = { 433.0, 434.7, false, LORA_PROFILE_STD },
    [LORA_REGION_MY_433] = { 433.0, 435.0, false, LORA_PROFILE_STD },
    [LORA_REGION_MY_919] = { 919.0, 924.0, false, LORA_PROFILE_STD },
    [LORA_REGION_SG_923] = { 917.0, 925.0, false, LORA_PROFILE_STD },
    [LORA_REGION_PH_433] = { 433.0, 434.7, false, LORA_PROFILE_STD },
    [LORA_REGION_PH_868] = { 868.0, 869.4, false, LORA_PROFILE_STD },
    [LORA_REGION_PH_915] = { 915.0, 918.0, false, LORA_PROFILE_STD },
    [LORA_REGION_KZ_433] = { 433.075, 434.775, false, LORA_PROFILE_STD },
    [LORA_REGION_KZ_863] = { 863.0, 868.0, false, LORA_PROFILE_STD },
    [LORA_REGION_NP_865] = { 865.0, 868.0, false, LORA_PROFILE_STD },
    [LORA_REGION_BR_902] = { 902.0, 907.5, false, LORA_PROFILE_STD },
    [LORA_REGION_ITU1_2M] = { 144.0, 146.0, false, LORA_PROFILE_HAM },
    [LORA_REGION_ITU2_2M] = { 144.0, 148.0, false, LORA_PROFILE_HAM },
    [LORA_REGION_ITU3_2M] = { 144.0, 148.0, false, LORA_PROFILE_HAM },
    [LORA_REGION_ITU2_125CM] = { 220.0, 225.0, false, LORA_PROFILE_HAM },
    [LORA_REGION_ITU1_70CM] = { 430.0, 440.0, false, LORA_PROFILE_HAM },
    [LORA_REGION_ITU2_70CM] = { 420.0, 450.0, false, LORA_PROFILE_HAM },
    [LORA_REGION_ITU3_70CM] = { 430.0, 450.0, false, LORA_PROFILE_HAM },
    [LORA_REGION_LORA_24] = { 2400.0, 2483.5, true, LORA_PROFILE_STD },
};

static int parse_uint_field(const char **pos, unsigned long *ret, int base, char term) {
    char *end;
    int first_ok = base == 16 ? isxdigit((unsigned char) **pos) : isdigit((unsigned char) **pos);

    if (!first_ok)
        return -1;

    errno = 0;
    *ret = strtoul(*pos, &end, base);

    if (errno != 0 || end == *pos || *end != term)
        return -1;

    *pos = end + 1;
    return 0;
}

/* returns -1 if the protocol has no known sync word */
static int mesh_syncword_from_name(const char *str, size_t len, uint8_t *syncword) {
    if (len == strlen("meshtastic") && strncasecmp(str, "meshtastic", len) == 0) {
        *syncword = MESHTASTIC_SYNCWORD;
        return 0;
    }

    if (len == strlen("meshcore") && strncasecmp(str, "meshcore", len) == 0) {
        *syncword = MESHCORE_SYNCWORD;
        return 0;
    }

    return -1;
}

static int parse_radio_def(const char *str, lora_radio_def_t *def) {
    const char *pos = str;
    const char *dash;
    bool proto_sync = false;
    char *end;
    unsigned long v;

    /* a protocol prefix supplies the sync word in place of a trailing one */
    if (isalpha((unsigned char) *pos)) {
        if ((dash = strchr(pos, '-')) == NULL ||
                mesh_syncword_from_name(pos, (size_t) (dash - pos), &def->syncword) < 0)
            return -1;

        proto_sync = true;
        pos = dash + 1;
    }

    if (!isdigit((unsigned char) *pos))
        return -1;

    errno = 0;
    def->frequency = strtod(pos, &end);
    if (errno != 0 || end == pos || *end != '-')
        return -1;
    pos = end + 1;

    /* Fractional bandwidths such as 62.5 are allowed */
    if (!isdigit((unsigned char) *pos))
        return -1;

    errno = 0;
    def->bandwidth = strtod(pos, &end);
    if (errno != 0 || end == pos || *end != '-' || !isfinite(def->bandwidth) ||
            def->bandwidth <= 0)
        return -1;
    pos = end + 1;

    if (parse_uint_field(&pos, &v, 10, '-') < 0 || v > UINT_MAX)
        return -1;
    def->spread = (unsigned int) v;

    if (parse_uint_field(&pos, &v, 10, proto_sync ? '\0' : '-') < 0 || v > UINT_MAX)
        return -1;
    def->coding = (unsigned int) v;

    if (proto_sync)
        return 0;

    if (parse_uint_field(&pos, &v, 16, '\0') < 0 || v > 0xFF)
        return -1;
    def->syncword = (uint8_t) v;

    return 0;
}

/* Case-insensitive and ignores underscores, so eu433 matches EU_433 and longfast
   matches LONG_FAST */
static int preset_name_match(const char *str, size_t len, const char *name) {
    const char *end = str + len;

    while (str < end || *name != '\0') {
        if (str < end && *str == '_') {
            str++;
            continue;
        }

        if (*name == '_') {
            name++;
            continue;
        }

        if (str == end || toupper((unsigned char) *str) != toupper((unsigned char) *name))
            return 0;

        str++;
        name++;
    }

    return 1;
}

/* returns LORA_REGION_MAX if unknown */
static lora_region_t lora_region_from_name(const char *str, size_t len) {
    for (int i = 0; i < LORA_REGION_MAX; i++) {
        if (preset_name_match(str, len, lora_region_names[i]))
            return (lora_region_t) i;
    }

    return LORA_REGION_MAX;
}

/* error for a missing or unknown region=, listing the valid regions */
static void format_region_error(char *msg, const char *name, const char *val, size_t val_len) {
    size_t pos;
    int r;

    if (val == NULL)
        r = snprintf(msg, STATUS_MAX, "%s expected region= in definition; one of:", name);
    else
        r = snprintf(msg, STATUS_MAX, "%s unsupported region= value '%.*s'; one of:", name,
                (int) (val_len > 32 ? 32 : val_len), val);

    if (r < 0 || r >= STATUS_MAX)
        return;

    pos = (size_t) r;

    for (int i = 0; i < LORA_REGION_MAX; i++) {
        r = snprintf(msg + pos, STATUS_MAX - pos, "%s %s", i ? "," : "", lora_region_names[i]);

        if (r < 0 || (size_t) r >= STATUS_MAX - pos)
            return;

        pos += r;
    }
}

static int parse_preset_def(const char *str, lora_preset_def_t *def) {
    const char *h1, *h2;
    size_t len;

    if ((h1 = strchr(str, '-')) == NULL || (h2 = strchr(h1 + 1, '-')) == NULL)
        return -1;

    len = (size_t) (h1 - str);
    if (len == 0 || len >= sizeof(def->protocol))
        return -1;
    memcpy(def->protocol, str, len);
    def->protocol[len] = '\0';

    len = (size_t) (h2 - h1 - 1);
    def->region = lora_region_from_name(h1 + 1, len);

    if (def->region == LORA_REGION_MAX)
        return -1;

    len = strlen(h2 + 1);
    if (len == 0 || len >= sizeof(def->name))
        return -1;
    memcpy(def->name, h2 + 1, len + 1);

    return 0;
}

/* returns LORA_PRESET_MAX if unknown */
static lora_preset_type_t meshtastic_preset_from_name(const char *name) {
    for (int i = 0; i < LORA_PRESET_MAX; i++) {
        if (preset_name_match(name, strlen(name), lora_preset_type_names[i]))
            return (lora_preset_type_t) i;
    }

    return LORA_PRESET_MAX;
}

/* MeshCore has no slot hashing; presets are fixed radio settings, from the preset list
   the MeshCore apps load (docs/radio_presets.md, api.meshcore.nz/api/v1/config), grouped
   under the closest region */
typedef struct {
    lora_region_t region;
    const char *name;
    double frequency;
    double bandwidth;
    unsigned int spread;
    unsigned int coding;
} meshcore_preset_t;

static const meshcore_preset_t meshcore_presets[] = {
    { LORA_REGION_US, "NARROW", 910.525, 62.5, 7, 5 },          /* USA, Canada */
    { LORA_REGION_US, "SOCAL", 927.875, 62.5, 7, 5 },
    { LORA_REGION_US, "COSTA_RICA", 910.525, 125, 11, 5 },
    { LORA_REGION_EU_868, "NARROW", 869.618, 62.5, 8, 8 },      /* EU/UK, Switzerland */
    { LORA_REGION_EU_868, "DEFAULT", 869.618, 62.5, 8, 5 },     /* firmware build default */
    { LORA_REGION_EU_868, "SF7", 869.618, 62.5, 7, 5 },         /* NL, HU, SK */
    { LORA_REGION_EU_868, "PORTUGAL", 869.618, 62.5, 7, 6 },
    { LORA_REGION_EU_868, "CZECH", 869.432, 62.5, 7, 5 },
    { LORA_REGION_EU_868, "LEGACY", 869.525, 250, 11, 5 },
    { LORA_REGION_EU_433, "LONG", 433.650, 250, 11, 5 },
    { LORA_REGION_EU_433, "NARROW", 433.650, 62.5, 8, 8 },
    { LORA_REGION_EU_433, "PORTUGAL", 433.375, 62.5, 9, 6 },
    { LORA_REGION_ANZ, "DEFAULT", 915.800, 250, 10, 5 },        /* Australia */
    { LORA_REGION_ANZ, "NARROW", 916.575, 62.5, 7, 7 },
    { LORA_REGION_ANZ, "MID", 915.075, 125, 9, 5 },
    { LORA_REGION_ANZ, "SA_WA", 923.125, 62.5, 8, 8 },
    { LORA_REGION_ANZ, "QLD", 923.125, 62.5, 8, 5 },
    { LORA_REGION_ANZ, "NZ_NARROW", 917.375, 62.5, 7, 5 },
    { LORA_REGION_ANZ, "NZ_GISBORNE", 917.375, 250, 11, 5 },
    { LORA_REGION_BR_902, "DEFAULT", 923.125, 62.5, 8, 8 },
};

#define MESHCORE_PRESETS_LEN (sizeof(meshcore_presets) / sizeof(meshcore_presets[0]))

static const meshcore_preset_t *meshcore_preset_find(lora_region_t region, const char *name) {
    for (size_t i = 0; i < MESHCORE_PRESETS_LEN; i++) {
        if (meshcore_presets[i].region == region &&
                preset_name_match(name, strlen(name), meshcore_presets[i].name))
            return &meshcore_presets[i];
    }

    return NULL;
}

/* The explicit LoRa header carries the coding rate, so presets differing only in coding
   rate receive the same frames and need only one hop slot */
static int meshcore_preset_redundant(size_t idx) {
    const meshcore_preset_t *p = &meshcore_presets[idx];

    for (size_t i = 0; i < idx; i++) {
        const meshcore_preset_t *q = &meshcore_presets[i];

        if (q->region == p->region && q->frequency == p->frequency &&
                q->bandwidth == p->bandwidth && q->spread == p->spread)
            return 1;
    }

    return 0;
}

/* Default slot as picked by the meshtastic firmware: the djb2 hash of the preset display
   name, modulo the number of bandwidth-sized slots in the region */
static int meshtastic_default_freq(lora_region_t region, lora_preset_type_t type, double *freq) {
    double bw;
    uint32_t num_slots;
    uint32_t hash = 5381;

    if (lora_region_params[region].profile == LORA_PROFILE_EU868) {
        if (type == LORA_PRESET_LONG_TURBO || /* type == LORA_PRESET_MEDIUM_TURBO || */
                type == LORA_PRESET_SHORT_TURBO)
            return -1;
    } else if (lora_region_params[region].profile != LORA_PROFILE_STD) {
        return -1;
    }

    if (lora_region_params[region].wide_lora)
        bw = lora_preset_params[type].wide_bandwidth / 1000;
    else
        bw = lora_preset_params[type].bandwidth / 1000;

    num_slots = (uint32_t) round((lora_region_params[region].freq_end -
                lora_region_params[region].freq_start) / bw);

    if (num_slots == 0)
        return -1;

    for (const char *c = lora_preset_params[type].display_name; *c != '\0'; c++)
        hash = ((hash << 5) + hash) + (unsigned char) *c;

    *freq = lora_region_params[region].freq_start + (bw / 2) + ((hash % num_slots) * bw);

    return 0;
}

/* Up to 5 decimals for 2.4GHz slot spacing, trimmed back to at least 3 */
static void format_freq(char *buf, size_t len, double freq) {
    size_t end;
    char *dot;

    snprintf(buf, len, "%.5f", freq);

    if ((dot = strchr(buf, '.')) == NULL)
        return;

    end = strlen(buf);
    while (end > (size_t) (dot - buf) + 4 && buf[end - 1] == '0')
        buf[--end] = '\0';
}

/* Channel list order; long turbo and long fast first, then the rest */
static const lora_preset_type_t lora_channel_order[] = {
    LORA_PRESET_LONG_TURBO,
    LORA_PRESET_LONG_FAST,
    LORA_PRESET_LONG_SLOW,
    LORA_PRESET_MEDIUM_FAST,
    LORA_PRESET_MEDIUM_SLOW,
    LORA_PRESET_SHORT_FAST,
    LORA_PRESET_SHORT_SLOW,
    LORA_PRESET_LONG_MODERATE,
    /* LORA_PRESET_MEDIUM_TURBO, */
    LORA_PRESET_SHORT_TURBO,
};

#define LORA_CHANNEL_ORDER_LEN (sizeof(lora_channel_order) / sizeof(lora_channel_order[0]))

/* fills intf with the default slot for each preset valid in region; returns the number
   of channels, or -1 on allocation failure */
static int build_region_channels(lora_region_t region, cf_params_interface_t *intf) {
    char chstr[64];
    double freq;
    int r;

    if (intf == NULL || region >= LORA_REGION_MAX)
        return -1;

    intf->channels = (char **) calloc(LORA_CHANNEL_ORDER_LEN + MESHCORE_PRESETS_LEN, sizeof(char *));
    if (intf->channels == NULL)
        return -1;

    intf->channels_len = 0;

    for (size_t i = 0; i < LORA_CHANNEL_ORDER_LEN; i++) {
        lora_preset_type_t type = lora_channel_order[i];

        if (meshtastic_default_freq(region, type, &freq) < 0)
            continue;

        r = snprintf(chstr, sizeof(chstr), "meshtastic-%s-%s", lora_region_names[region],
                lora_preset_type_names[type]);
        if (r < 0 || (size_t) r >= sizeof(chstr))
            continue;

        if ((intf->channels[intf->channels_len] = strdup(chstr)) == NULL)
            return -1;

        intf->channels_len++;
    }

    for (size_t i = 0; i < MESHCORE_PRESETS_LEN; i++) {
        if (meshcore_presets[i].region != region || meshcore_preset_redundant(i))
            continue;

        r = snprintf(chstr, sizeof(chstr), "meshcore-%s-%s", lora_region_names[region],
                meshcore_presets[i].name);
        if (r < 0 || (size_t) r >= sizeof(chstr))
            continue;

        if ((intf->channels[intf->channels_len] = strdup(chstr)) == NULL)
            return -1;

        intf->channels_len++;
    }

    if (intf->channels_len > 0) {
        if ((intf->chanset = strdup(intf->channels[0])) == NULL)
            return -1;
    }

    return (int) intf->channels_len;
}

/* send a command; this will ignore packets that may come in between when the
   command is queued and a response comes from the radio.  is this bad?  kinda.
   is this a real concern given meshtastic radio rates?  we're going to assume
   not.  caller must hold serial_mutex.  returns 1 on success, 0 if the radio
   rejected the command, and -1 on an I/O failure */
static int send_command_locked(local_lorapipe_t *local, const char *command, size_t len,
        char *msg) {
    char respbuf[2048];
    uint64_t deadline = monotonic_ms() + CMD_TIMEOUT * 1000;
    size_t sent = 0;

    ssize_t res;

    /* drop anything pending in the kernel and our line buffer */
    tcflush(local->fd, TCIOFLUSH);
    local->rbuf_len = 0;
    local->rbuf_discard = false;

    while (sent < len) {
        res = write(local->fd, command + sent, len - sent);

        if (res < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                continue;

            snprintf(msg, STATUS_MAX, "%s failed to write command: %s", local->name, strerror(errno));
            return -1;
        }

        sent += res;
    }

    while (1) {
        uint64_t now = monotonic_ms();

        if (now >= deadline) {
            snprintf(msg, STATUS_MAX, "%s failed to get a command response in %u seconds",
                    local->name, CMD_TIMEOUT);
            return -1;
        }

        errno = 0;
        res = serial_readline(local, respbuf, sizeof(respbuf), (unsigned int) (deadline - now));

        if (res < 0) {
            if (atomic_load(&local->caph->spindown))
                snprintf(msg, STATUS_MAX, "%s shutting down while waiting for command response",
                        local->name);
            else
                snprintf(msg, STATUS_MAX, "%s failed to read command response: %s", local->name,
                        errno ? strerror(errno) : "unknown error");
            return -1;
        }

        if (res == 0)
            continue;

        if (strncmp(respbuf, lorapipe_ok, strlen(lorapipe_ok)) == 0) {
            return 1;
        }

        if (strncmp(respbuf, lorapipe_err, strlen(lorapipe_err)) == 0 ||
                strncmp(respbuf, lorapipe_unk, strlen(lorapipe_unk)) == 0) {
            size_t cmd_len = len;

            while (cmd_len > 0 && (command[cmd_len - 1] == '\r' || command[cmd_len - 1] == '\n'))
                cmd_len--;

            snprintf(msg, STATUS_MAX, "%s rejected command \"%.*s\": %s", local->name,
                    (int) cmd_len, command, respbuf);
            return 0;
        }
    }
}

/* take serial_mutex, flagging the capture thread to yield to us */
static void lock_serial_cmd(local_lorapipe_t *local) {
    atomic_fetch_add(&local->cmd_waiting, 1);
    pthread_mutex_lock(&local->serial_mutex);
    atomic_fetch_sub(&local->cmd_waiting, 1);
}

/* returns 1 on success, 0 if the radio rejected the channel, and -1 on failure */
int set_channel(kis_capture_handler_t *caph, const char *channel, char *msg) {
    local_lorapipe_t *local = (local_lorapipe_t *) caph->userdata;
    bool same;
    int ret;

    char cmdbuf[256];
    int r;

    if (channel == NULL) {
        snprintf(msg, STATUS_MAX, "%s no channel provided", local->name);
        return -1;
    }

    r = snprintf(cmdbuf, sizeof(cmdbuf), "set radio %s\r\n", channel);
    if (r < 0 || (size_t) r >= sizeof(cmdbuf)) {
        snprintf(msg, STATUS_MAX, "%s channel definition too long", local->name);
        return -1;
    }

    /* hold serial_mutex until the channel is updated so no line read on the new
       channel is tagged with the old one */
    lock_serial_cmd(local);

    /* a command flushes the serial buffers and drops any frame in flight, so don't
       retune to the channel we're already on */
    pthread_mutex_lock(&local->channel_mutex);
    same = local->channel != NULL && strcmp(local->channel, channel) == 0;
    pthread_mutex_unlock(&local->channel_mutex);

    if (same) {
        pthread_mutex_unlock(&local->serial_mutex);
        return 1;
    }

    ret = send_command_locked(local, cmdbuf, (size_t) r, msg);

    if (ret > 0) {
        char *newchan = strdup(channel);

        pthread_mutex_lock(&local->channel_mutex);
        free(local->channel);
        local->channel = newchan;
        pthread_mutex_unlock(&local->channel_mutex);

        if (newchan == NULL) {
            snprintf(msg, STATUS_MAX, "%s out of memory", local->name);
            ret = -1;
        }
    }

    pthread_mutex_unlock(&local->serial_mutex);

    /*
    if (ret > 0) {
        char dbgstr[STATUS_MAX];

        snprintf(dbgstr, STATUS_MAX, "%s configured channel %s", local->name, channel);
        cf_send_message(caph, dbgstr, MSGFLAG_INFO);
    }
    */

    return ret;
}

/* copy a channel name without surrounding whitespace, as from "a, b" lists */
static int trim_channel(const char *in, size_t in_len, char *out, size_t out_len) {
    while (in_len > 0 && isspace((unsigned char) *in)) {
        in++;
        in_len--;
    }

    while (in_len > 0 && isspace((unsigned char) in[in_len - 1]))
        in_len--;

    if (in_len == 0 || in_len >= out_len)
        return -1;

    memcpy(out, in, in_len);
    out[in_len] = '\0';

    return 0;
}

/* the name a channel is reported as; presets use the names from the channel list so
   they match it regardless of the case used, radio settings are kept as given */
static int canonical_channel(const char *chanstr, char *out, size_t len) {
    lora_radio_def_t radio;
    lora_preset_def_t preset;
    char chanbuf[128];
    int r = -1;

    if (trim_channel(chanstr, strlen(chanstr), chanbuf, sizeof(chanbuf)) < 0)
        return -1;

    if (parse_radio_def(chanbuf, &radio) == 0) {
        r = snprintf(out, len, "%s", chanbuf);
    } else if (parse_preset_def(chanbuf, &preset) == 0) {
        if (strcasecmp(preset.protocol, "meshtastic") == 0) {
            lora_preset_type_t type = meshtastic_preset_from_name(preset.name);

            if (type != LORA_PRESET_MAX)
                r = snprintf(out, len, "meshtastic-%s-%s", lora_region_names[preset.region],
                        lora_preset_type_names[type]);
        } else if (strcasecmp(preset.protocol, "meshcore") == 0) {
            const meshcore_preset_t *mc = meshcore_preset_find(preset.region, preset.name);

            if (mc != NULL)
                r = snprintf(out, len, "meshcore-%s-%s", lora_region_names[preset.region],
                        mc->name);
        }
    }

    if (r < 0 || (size_t) r >= len)
        return -1;

    return 0;
}

void *chantranslate_callback(kis_capture_handler_t *caph, const char *in_chanstr) {
    local_lorapipe_t *local = (local_lorapipe_t *) caph->userdata;

    lora_radio_def_t radio;
    lora_preset_def_t preset;
    char errstr[STATUS_MAX];
    char freqstr[32];
    char chanstr[128];
    char *ret_chan = NULL;

    if (trim_channel(in_chanstr, strlen(in_chanstr), chanstr, sizeof(chanstr)) < 0) {
        snprintf(errstr, STATUS_MAX, "%s - invalid channel '%.64s'", local->name, in_chanstr);
        cf_send_message(caph, errstr, MSGFLAG_ERROR);
        return NULL;
    }

    if (parse_radio_def(chanstr, &radio) == 0) {
        if ((ret_chan = (char *) malloc(64)) == NULL)
            return NULL;
        format_freq(freqstr, sizeof(freqstr), radio.frequency);
        snprintf(ret_chan, 64, "%s,%g,%u,%u,%02x", freqstr, radio.bandwidth,
                radio.spread, radio.coding, radio.syncword);
        return ret_chan;
    }

    if (parse_preset_def(chanstr, &preset) == 0) {
        double preset_freq = 0;
        double preset_bw;
        unsigned int preset_spread, preset_coding;
        uint8_t preset_sync;

        if (strcasecmp(preset.protocol, "meshtastic") == 0) {
            lora_preset_type_t type = meshtastic_preset_from_name(preset.name);

            if (type == LORA_PRESET_MAX) {
                snprintf(errstr, STATUS_MAX, "%s - unknown meshtastic preset '%s' in channel '%s'",
                        local->name, preset.name, chanstr);
                cf_send_message(caph, errstr, MSGFLAG_ERROR);
                return NULL;
            }

            if (meshtastic_default_freq(preset.region, type, &preset_freq) < 0) {
                snprintf(errstr, STATUS_MAX, "%s - unable to use channel '%s'; the %s preset is not "
                        "available in region %s", local->name, chanstr,
                        lora_preset_type_names[type], lora_region_names[preset.region]);
                cf_send_message(caph, errstr, MSGFLAG_ERROR);
                return NULL;
            }

            if (lora_region_params[preset.region].wide_lora)
                preset_bw = lora_preset_params[type].wide_bandwidth;
            else
                preset_bw = lora_preset_params[type].bandwidth;

            preset_spread = lora_preset_params[type].spread;
            preset_coding = lora_preset_params[type].coding;
            preset_sync = MESHTASTIC_SYNCWORD;
        } else if (strcasecmp(preset.protocol, "meshcore") == 0) {
            const meshcore_preset_t *mc = meshcore_preset_find(preset.region, preset.name);

            if (mc == NULL) {
                snprintf(errstr, STATUS_MAX, "%s - unknown meshcore preset '%s' for region %s "
                        "in channel '%s'", local->name, preset.name,
                        lora_region_names[preset.region], chanstr);
                cf_send_message(caph, errstr, MSGFLAG_ERROR);
                return NULL;
            }

            preset_freq = mc->frequency;
            preset_bw = mc->bandwidth;
            preset_spread = mc->spread;
            preset_coding = mc->coding;
            preset_sync = MESHCORE_SYNCWORD;
        } else {
            snprintf(errstr, STATUS_MAX, "%s - unknown protocol '%s' in preset; a custom "
                    "sync word can be set using FREQ-BW-SF-CR-SYNC channel formats",
                    local->name, preset.protocol);
            cf_send_message(caph, errstr, MSGFLAG_ERROR);
            return NULL;
        }

        if ((ret_chan = (char *) malloc(64)) == NULL)
            return NULL;
        format_freq(freqstr, sizeof(freqstr), preset_freq);
        snprintf(ret_chan, 64, "%s,%g,%u,%u,%02x", freqstr, preset_bw,
                preset_spread, preset_coding, preset_sync);
        return ret_chan;
    }

    snprintf(errstr, STATUS_MAX, "unable to parse requested channel '%s'; expected "
            "FREQ-BW-SF-CR-SYNC (ie 906.875-250-11-5-2b), PROTOCOL-FREQ-BW-SF-CR "
            "(ie meshcore-919.500-500-10-5), or PROTOCOL-REGION-TYPE "
            "(ie meshtastic-US-shortturbo or meshcore-US-narrow)", chanstr);
    cf_send_message(caph, errstr, MSGFLAG_INFO);
    return NULL;
}

int chancontrol_callback(kis_capture_handler_t *caph, uint32_t seqno, void *privchan,
        char *msg) {
    local_lorapipe_t *local = (local_lorapipe_t *) caph->userdata;
    const char *channel = (const char *) privchan;
    int ret;

    // printf("debug - chancontrol %s\n", channel);

    /* while hopping (seqno 0), channels that could not be translated or that the radio
       rejects are skipped and dropped from the hop list; anything else is fatal */
    if (channel == NULL) {
        snprintf(msg, STATUS_MAX, "%s invalid channel; skipping", local->name);

        if (seqno == 0)
            return 0;

        ret = -1;
    } else {
        ret = set_channel(caph, channel, msg);

        if (ret == 0 && seqno == 0) {
            char errstr[STATUS_MAX];

            snprintf(errstr, STATUS_MAX, "%s; skipping channel", msg);
            cf_send_message(caph, errstr, MSGFLAG_ERROR);
            return 0;
        }
    }

    if (ret <= 0) {
        cf_send_error(caph, 0, msg);
        cf_handler_spindown(caph);
        return -1;
    }

    return 1;
}

int probe_callback(kis_capture_handler_t *caph, uint32_t seqno,
    char *definition, char *msg, char **uuid,
    cf_params_interface_t **ret_interface,
    cf_params_spectrum_t **ret_spectrum) {

    char *placeholder = NULL;
    int placeholder_len;
    char *interface;
    char errstr[STATUS_MAX];
    char *device = NULL;

    *ret_spectrum = NULL;
    *ret_interface = cf_params_interface_new();

    if ((placeholder_len = cf_parse_interface(&placeholder, definition)) <= 0) {
        snprintf(msg, STATUS_MAX, "Unable to find interface in definition");
        return 0;
    }

    interface = strndup(placeholder, placeholder_len);
    if (interface == NULL) {
        snprintf(msg, STATUS_MAX, "Out of memory");
        return -1;
    }

    if (strstr(interface, "lorapipe") != interface) {
        snprintf(msg, STATUS_MAX, "Expected a 'lorapipe' interface, not matching");
        free(interface);
        return 0;
    }

    free(interface);

    if ((placeholder_len = cf_find_flag(&placeholder, "device", definition)) > 0) {
        device = strndup(placeholder, placeholder_len);
        if (device == NULL) {
            snprintf(msg, STATUS_MAX, "Out of memory");
            return -1;
        }
    } else {
        snprintf(msg, STATUS_MAX, "Expected device= path to serial device in definition");
        return 0;
    }

    if ((placeholder_len = cf_find_flag(&placeholder, "uuid", definition)) > 0) {
        *uuid = strndup(placeholder, placeholder_len);
    } else {
        snprintf(errstr, STATUS_MAX, "%08X-0000-0000-0000-%012X",
            adler32_csum((unsigned char *) "kismet_cap_lorapipe",
                strlen("kismet_cap_lorapipe")) & 0xFFFFFFFF,
            adler32_csum((unsigned char *) device, strlen(device)));
        *uuid = strdup(errstr);
    }

    free(device);

    if (*uuid == NULL) {
        snprintf(msg, STATUS_MAX, "Out of memory");
        return -1;
    }

    /* channels depend on region= and are provided at open */

    return 1;
}

int open_callback(kis_capture_handler_t *caph, uint32_t seqno, char *definition,
    char *msg, uint32_t *dlt, char **uuid,
    cf_params_interface_t **ret_interface,
    cf_params_spectrum_t **ret_spectrum) {

    char *placeholder;
    int placeholder_len;
    char *device = NULL;
    char errstr[STATUS_MAX];
    char *localbaudratestr = NULL;

    char *localchanstr = NULL;
    char *localchan = NULL;

    local_lorapipe_t *local= (local_lorapipe_t *) caph->userdata;

    *ret_spectrum = NULL;
    *ret_interface = cf_params_interface_new();

    if ((placeholder_len = cf_parse_interface(&placeholder, definition)) <= 0) {
        snprintf(msg, STATUS_MAX, "Unable to find interface in definition");
        return -1;
    }

    if ((local->interface = strndup(placeholder, placeholder_len)) == NULL) {
        snprintf(msg, STATUS_MAX, "Out of memory");
        return -1;
    }

    if ((placeholder_len = cf_find_flag(&placeholder, "name", definition)) > 0) {
        local->name = strndup(placeholder, placeholder_len);
    } else {
        local->name = strdup(local->interface);
    }

    if (local->name == NULL) {
        snprintf(msg, STATUS_MAX, "Out of memory");
        return -1;
    }

    if ((placeholder_len = cf_find_flag(&placeholder, "device", definition)) > 0) {
        device = strndup(placeholder, placeholder_len);
        if (device == NULL) {
            snprintf(msg, STATUS_MAX, "%s out of memory", local->name);
            return -1;
        }
    } else {
        snprintf(msg, STATUS_MAX,
            "%s expected device= path to serial device in definition", local->name);
        return -1;
    }

    if ((placeholder_len = cf_find_flag(&placeholder, "baud", definition)) > 0) {
        localbaudratestr = strndup(placeholder, placeholder_len);
        if (localbaudratestr == NULL) {
            snprintf(msg, STATUS_MAX, "%s out of memory", local->name);
            free(device);
            return -1;
        }
        int req_baud = parse_baud(localbaudratestr);
        if (req_baud < 0) {
            snprintf(msg, STATUS_MAX, "%s invalid baud= value in source definition",
                    local->name);
            free(localbaudratestr);
            free(device);
            return -1;
        }
        free(localbaudratestr);
        int b = get_baud(req_baud);
        if (b < 0) {
            snprintf(msg, STATUS_MAX, "%s unsupported baud=%d", local->name, req_baud);
            free(device);
            return -1;
        }
        local->baudrate = b;
    } else {
        local->baudrate = D_BAUDRATE;
    }

    if ((placeholder_len = cf_find_flag(&placeholder, "region", definition)) <= 0) {
        format_region_error(msg, local->name, NULL, 0);
        free(device);
        return -1;
    }

    local->region = lora_region_from_name(placeholder, (size_t) placeholder_len);

    if (local->region == LORA_REGION_MAX) {
        format_region_error(msg, local->name, placeholder, (size_t) placeholder_len);
        free(device);
        return -1;
    }

    int nchans = build_region_channels(local->region, *ret_interface);

    if (nchans < 0) {
        snprintf(msg, STATUS_MAX, "%s out of memory", local->name);
        free(device);
        return -1;
    }

    if (nchans == 0) {
        snprintf(msg, STATUS_MAX, "%s region %s has no supported meshtastic or meshcore presets",
                local->name, lora_region_names[local->region]);
        free(device);
        return -1;
    }

    if ((placeholder_len = cf_find_flag(&placeholder, "uuid", definition)) > 0) {
        *uuid = strndup(placeholder, placeholder_len);
    } else {
        snprintf(errstr, STATUS_MAX, "%08X-0000-0000-0000-%012X",
            adler32_csum((unsigned char *) "kismet_cap_lorapipe",
                strlen("kismet_cap_lorapipe")) & 0xFFFFFFFF,
            adler32_csum((unsigned char *) device, strlen(device)));
        *uuid = strdup(errstr);
    }

    if (*uuid == NULL) {
        snprintf(msg, STATUS_MAX, "%s out of memory", local->name);
        free(device);
        return -1;
    }

    /* start on channel=, or the first usable channels= entry, or the region default */
    if ((placeholder_len = cf_find_flag(&placeholder, "channel", definition)) > 0) {
        char canon[128];

        localchanstr = strndup(placeholder, placeholder_len);

        if (localchanstr == NULL) {
            snprintf(msg, STATUS_MAX, "%s out of memory", local->name);
            free(device);
            return -1;
        }

        localchan = (char *) chantranslate_callback(caph, localchanstr);

        if (localchan == NULL || canonical_channel(localchanstr, canon, sizeof(canon)) < 0) {
            snprintf(msg, STATUS_MAX, "%s could not parse channel= option provided in source " "definition", local->name);
            free(localchanstr);
            free(localchan);
            free(device);
            return -1;
        }

        free(localchanstr);

        free((*ret_interface)->chanset);
        if (((*ret_interface)->chanset = strdup(canon)) == NULL) {
            snprintf(msg, STATUS_MAX, "%s out of memory", local->name);
            free(localchan);
            free(device);
            return -1;
        }
    } else if ((placeholder_len = cf_find_flag(&placeholder, "channels", definition)) > 0) {
        const char *pos = placeholder;
        const char *end = placeholder + placeholder_len;

        while (pos < end && localchan == NULL) {
            const char *comma = memchr(pos, ',', (size_t) (end - pos));
            const char *tok_end = comma != NULL ? comma : end;
            char tok[128];
            char canon[128];

            if (trim_channel(pos, (size_t) (tok_end - pos), tok, sizeof(tok)) == 0 &&
                    canonical_channel(tok, canon, sizeof(canon)) == 0 &&
                    (localchan = (char *) chantranslate_callback(caph, tok)) != NULL) {
                free((*ret_interface)->chanset);
                if (((*ret_interface)->chanset = strdup(canon)) == NULL) {
                    snprintf(msg, STATUS_MAX, "%s out of memory", local->name);
                    free(localchan);
                    free(device);
                    return -1;
                }
            }

            pos = tok_end + 1;
        }
    }

    if (localchan == NULL) {
        /* Default to the first channel of the region */
        localchan = (char *) chantranslate_callback(caph, (*ret_interface)->chanset);

        if (localchan == NULL) {
            snprintf(msg, STATUS_MAX, "%s could not use default channel %s", local->name,
                    (*ret_interface)->chanset);
            free(device);
            return -1;
        }
    }

    pthread_mutex_lock(&local->serial_mutex);

    local->fd = cf_open_device(device, O_RDWR, CF_DEVICE_TTY, errstr, STATUS_MAX);

    if (local->fd < 0) {
        snprintf(msg, STATUS_MAX, "%s failed to open serial device - %s",
            local->name, errstr);
        pthread_mutex_unlock(&(local->serial_mutex));
        free(device);
        free(localchan);
        return -1;
    }

    free(device);

    /* Root was needed only for the open */
    if (cf_drop_to_real_ids() < 0) {
        snprintf(msg, STATUS_MAX, "%s could not drop root privileges", local->name);
        close(local->fd);
        local->fd = -1;
        pthread_mutex_unlock(&(local->serial_mutex));
        free(localchan);
        return -1;
    }

    tcgetattr(local->fd, &local->oldtio);
    local->newtio = local->oldtio;

    cfmakeraw(&local->newtio);

    cfsetispeed(&local->newtio, local->baudrate);
    cfsetospeed(&local->newtio, local->baudrate);

    local->newtio.c_cflag |= (CLOCAL | CREAD | CS8);
    local->newtio.c_cflag &= ~(PARENB | PARODD | CSTOPB | CRTSCTS);
    local->newtio.c_iflag |= IGNPAR;

    /* Short read timeout, no minimum - needed so readline can check
     * caph->spindown between bytes rather than blocking forever if
     * the dongle stops talking. */
    local->newtio.c_cc[VMIN] = 0;
    local->newtio.c_cc[VTIME] = 5;

    if (tcsetattr(local->fd, TCSANOW, &local->newtio) < 0) {
        snprintf(msg, STATUS_MAX, "%s tcsetattr failed - %s",
            local->name, strerror(errno));
        close(local->fd);
        local->fd = -1;
        pthread_mutex_unlock(&(local->serial_mutex));
        free(localchan);
        return -1;
    }

    tcflush(local->fd, TCIFLUSH);
    local->rbuf_len = 0;

    pthread_mutex_unlock(&(local->serial_mutex));

    snprintf(errstr, STATUS_MAX, "%s setting initial channel to %s",
            local->name, (*ret_interface)->chanset);
    cf_send_message(caph, errstr, MSGFLAG_INFO);

    /* the initial channel must be accepted, even though a hopped one may be skipped */
    if (set_channel(caph, localchan, msg) <= 0) {
        free(localchan);
        localchan = NULL;
        return -1;
    }

    free(localchan);
    localchan = NULL;

    return 1;
}

void capture_thread(kis_capture_handler_t *caph) {
    local_lorapipe_t *local = (local_lorapipe_t *) caph->userdata;

    char line[BUFFER_SIZE];
    char combo[BUFFER_SIZE + 128];
    char errstr[STATUS_MAX];

    while (1) {
        if (atomic_load(&caph->spindown)) {
            tcsetattr(local->fd, TCSANOW, &local->oldtio);
            break;
        }

        /* let pending commands have the serial port */
        if (atomic_load(&local->cmd_waiting) > 0) {
            usleep(1000);
            continue;
        }

        size_t combo_len = 0;

        pthread_mutex_lock(&local->serial_mutex);

        ssize_t line_len = serial_readline(local, line, sizeof(line), 500);

        /* tag with the channel while still holding serial_mutex so a channel change
           can't land between the read and the tag */
        if (line_len >= 4) {
            // printf("debug - got line %u %.*s\n", line_len, line_len, line);

            pthread_mutex_lock(&local->channel_mutex);

            if (local->channel != NULL) {
                // printf("debug - combining local channel %s\n", local->channel);

                size_t chan_len = strlen(local->channel);

                if (chan_len + 1 + (size_t) line_len <= sizeof(combo)) {
                    snprintf(combo, sizeof(combo), "%s,%.*s", local->channel, (unsigned int) line_len, line);
                    combo_len = strlen(combo);
                }
            }

            pthread_mutex_unlock(&local->channel_mutex);
        }

        pthread_mutex_unlock(&local->serial_mutex);

        if (line_len < 0) {
            if (atomic_load(&caph->spindown)) {
                break;
            }

            snprintf(errstr, STATUS_MAX, "%s error reading from serial device", local->name);
            cf_send_error(caph, 0, errstr);
            cf_handler_spindown(caph);
            break;
        }

        if (combo_len == 0) {
            continue;
        }

        struct timeval tv;
        gettimeofday(&tv, NULL);

        // printf("debug - sending %u %.*s\n", combo_len, (int) combo_len, combo);

        while (1) {
            int r = cf_send_data(caph, NULL, 0, NULL, NULL, tv, 0,
                    (uint32_t) combo_len, (uint32_t) combo_len, (uint8_t *) combo);

            if (r < 0) {
                cf_send_error(caph, 0, "unable to send DATA frame");
                cf_handler_spindown(caph);
                break;
            } else if (r == 0) {
                cf_handler_wait_ringbuffer(caph);
                continue;
            } else {
                break;
            }
        }
    }
}

int main(int argc, char *argv[]) {
    local_lorapipe_t local = {
        .name = NULL,
        .interface = NULL,
        .channel = NULL,
        .baudrate = D_BAUDRATE,
        .region = LORA_REGION_MAX,
    };

    pthread_mutex_init(&local.serial_mutex, NULL);
    pthread_mutex_init(&local.channel_mutex, NULL);

    kis_capture_handler_t *caph = cf_handler_init("lorapipe");

    if (caph == NULL) {
        fprintf(stderr, "FATAL: Unable to initialize capture framework\n");
        return -1;
    }

    local.caph = caph;

    cf_handler_set_userdata(caph, &local);

    cf_handler_set_open_cb(caph, open_callback);
    cf_handler_set_probe_cb(caph, probe_callback);
    cf_handler_set_capture_cb(caph, capture_thread);
    cf_handler_set_chantranslate_cb(caph, chantranslate_callback);
    cf_handler_set_chancontrol_cb(caph, chancontrol_callback);

    int r = cf_handler_parse_opts(caph, argc, argv);
    if (r == 0) {
        return 0;
    } else if (r < 0) {
        cf_print_help(caph, argv[0]);
        return -1;
    }

    cf_handler_remote_capture(caph);

    /* Jail our ns */
    cf_jail_filesystem(caph);

    /* Strip our privs */
    cf_drop_most_caps(caph);

    /* So the capture threads lose their capabilities too when the open drops root */
    if (cf_clear_keepcaps() < 0) {
        fprintf(stderr, "FATAL: could not clear keep-caps: %s\n", strerror(errno));
        return -1;
    }

    cf_handler_loop(caph);

    cf_handler_shutdown(caph);

    return 0;
}
