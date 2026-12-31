/* cell_usbport.c - a modem's serial interface over libusb, as a plain fd.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * See cell_usbport.h. Parsing is always built; the bridge only with
 * HAVE_CELL_USBSERIAL.
 */
#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "cell_usbport.h"

int cell_usbport_mode_parse(const char *v) {
    if (v == NULL)
        return -1;
    if (strcasecmp(v, "auto") == 0)
        return CELL_USB_AUTO;
    if (strcasecmp(v, "force") == 0 || strcasecmp(v, "yes") == 0 ||
        strcasecmp(v, "true") == 0)
        return CELL_USB_FORCE;
    if (strcasecmp(v, "off") == 0 || strcasecmp(v, "no") == 0 ||
        strcasecmp(v, "false") == 0)
        return CELL_USB_OFF;
    return -1;
}

/* One decimal field, digits only, in [lo, hi]; *pp is left past it */
static int parse_field(const char **pp, long lo, long hi, long *out) {
    const char *p = *pp;
    long v = 0;
    int n = 0;

    while (isdigit((unsigned char)*p) && n < 4) {
        v = v * 10 + (*p - '0');
        p++;
        n++;
    }

    if (n == 0 || isdigit((unsigned char)*p) || v < lo || v > hi)
        return -1;

    *out = v;
    *pp = p;
    return 0;
}

int cell_usbport_parse(const char *spec, int *bus, int *addr, int *ifnum) {
    const char *p;
    long b, a, i;

    if (!cell_usbport_is_spec(spec))
        return -1;

    p = spec + strlen(CELL_USBPORT_PREFIX);

    /* macOS numbers a bus from 0 */
    if (parse_field(&p, 0, 255, &b) != 0 || *p++ != '-')
        return -1;
    if (parse_field(&p, 1, 127, &a) != 0 || *p++ != ':')
        return -1;
    if (parse_field(&p, 0, 31, &i) != 0 || *p != '\0')
        return -1;

    if (bus) *bus = (int)b;
    if (addr) *addr = (int)a;
    if (ifnum) *ifnum = (int)i;
    return 0;
}

#ifdef HAVE_CELL_USBSERIAL

#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "../usbserial/usbserial.h"

/* Modem data waiting for the helper to read it. A reader this far behind loses
 * the newest data, counted and reported. */
#define USBPORT_RING      (1024 * 1024)
#define USBPORT_IO        16384
#define USBPORT_SOCKBUF   (256 * 1024)
/* How long a close waits for the last write (a DIAG log-mask stop) to reach
 * the modem, and how long an open waits for this process's previous holder of
 * the interface to let go */
#define USBPORT_FLUSH_MS  1000
#define USBPORT_REOPEN_MS 3000

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

typedef struct usbport_bridge {
    struct usbport_bridge *next;

    char spec[CELL_USBPORT_SPEC_MAX];
    int bus, addr, ifnum;
    int closing;
    /* QMI: the modem's data is whole frames, and a reader behind loses whole
     * frames, never part of one, so the stream stays split on frame lengths */
    int whole;

    int bfd;
    int wake[2];

    usbserial_dev_t *dev;
    usbserial_port_t *port;

    pthread_mutex_t lock;
    uint8_t *ring;
    size_t head;
    size_t len;
    unsigned long long dropped;
    unsigned long long reported;
    int failed;
    char reason[128];
} usbport_bridge_t;

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cond = PTHREAD_COND_INITIALIZER;
static usbport_bridge_t *g_bridges;
static cell_usb_mode_t g_mode = CELL_USB_AUTO;

static cell_usbport_info_t g_cache[CELL_USBPORT_MAX];
static int g_ncache;
static int g_cached;

void cell_usbport_set_mode(cell_usb_mode_t mode) {
    pthread_mutex_lock(&g_lock);
    g_mode = mode;
    pthread_mutex_unlock(&g_lock);
}

cell_usb_mode_t cell_usbport_mode(void) {
    cell_usb_mode_t m;
    pthread_mutex_lock(&g_lock);
    m = g_mode;
    pthread_mutex_unlock(&g_lock);
    return m;
}

/* g_lock held; aux is the scan's cell_usbport_want_t */
static int probe_cb(uint8_t bus, uint8_t addr, void *aux) {
    cell_usbport_want_t want = *(cell_usbport_want_t *)aux;
    char dev[CELL_USBPORT_SPEC_MAX];

    if (want == NULL || g_mode == CELL_USB_OFF)
        return 0;

    snprintf(dev, sizeof(dev), "usb:%u-%u", bus, addr);
    return want(dev);
}

static void enum_cb(const usbserial_portinfo_t *pi, void *aux) {
    cell_usbport_info_t *c;
    (void)aux;

    if (g_ncache >= CELL_USBPORT_MAX || pi->ifnum > 31)
        return;

    c = &g_cache[g_ncache++];
    memset(c, 0, sizeof(*c));
    snprintf(c->spec, sizeof(c->spec), "usb:%u-%u:%u", pi->bus, pi->addr, pi->ifnum);
    snprintf(c->dev, sizeof(c->dev), "usb:%u-%u", pi->bus, pi->addr);
    snprintf(c->model, sizeof(c->model), "%s", pi->model ? pi->model : "");
    snprintf(c->role, sizeof(c->role), "%s", pi->role ? pi->role : "");
    c->ifnum = pi->ifnum;
    c->cls = pi->cls;
    c->sub = pi->sub;
    c->prot = pi->prot;
    c->driver = pi->driver;
    c->busy = pi->busy;
    c->late = pi->late;
    c->maybe_diag = pi->maybe_diag;
}

/* g_lock held */
static void enumerate_locked(cell_usbport_want_t want) {
    g_ncache = 0;
    if (usbserial_enum(probe_cb, enum_cb, &want) < 0)
        g_ncache = 0;
    g_cached = 1;
}

/* g_lock held; an interface the helper may claim in this mode */
static int admitted_locked(const cell_usbport_info_t *c) {
    if (g_mode == CELL_USB_OFF)
        return 0;
    if (g_mode == CELL_USB_FORCE)
        return 1;
    return c->driver == 0;
}

int cell_usbport_scan(cell_usbport_info_t *out, int max, cell_usbport_want_t want) {
    int n = 0;

    pthread_mutex_lock(&g_lock);
    if (g_mode == CELL_USB_OFF) {
        pthread_mutex_unlock(&g_lock);
        return 0;
    }
    enumerate_locked(want);
    for (int i = 0; i < g_ncache && n < max; i++) {
        if (admitted_locked(&g_cache[i]))
            out[n++] = g_cache[i];
    }
    pthread_mutex_unlock(&g_lock);

    return n;
}

int cell_usbport_info(const char *spec, cell_usbport_info_t *out) {
    int found = 0;

    pthread_mutex_lock(&g_lock);
    for (int pass = 0; pass < 2 && !found; pass++) {
        if (pass == 1 || !g_cached)
            enumerate_locked(NULL);
        for (int i = 0; i < g_ncache; i++) {
            if (strcmp(g_cache[i].spec, spec) == 0) {
                if (out)
                    *out = g_cache[i];
                found = 1;
                break;
            }
        }
    }
    pthread_mutex_unlock(&g_lock);

    return found;
}

/* g_lock held; the modem cell_usbport_siblings() is asked about */
static const char *g_sibling_dev;

static int want_sibling(const char *dev) {
    return strcmp(dev, g_sibling_dev) == 0;
}

int cell_usbport_siblings(const char *dev, cell_usbport_info_t *out, int max) {
    int n = 0;
    int settled;

    pthread_mutex_lock(&g_lock);
    settled = g_cached;
    for (int i = 0; i < g_ncache; i++) {
        if (g_cache[i].role[0] == '\0' && g_cache[i].driver != 1 &&
            strcmp(g_cache[i].dev, dev) == 0)
            settled = 0;
    }
    if (!settled) {
        g_sibling_dev = dev;
        enumerate_locked(want_sibling);
    }
    for (int i = 0; i < g_ncache && n < max; i++) {
        if (strcmp(g_cache[i].dev, dev) == 0)
            out[n++] = g_cache[i];
    }
    pthread_mutex_unlock(&g_lock);

    return n;
}

/* Whether a role is of the kind wanted; `role` is never "" on an open port */
static int role_fits(const char *role, cell_usbport_kind_t kind) {
    if (kind == CELL_USBPORT_DIAG)
        return strcmp(role, "diag") == 0;
    if (kind == CELL_USBPORT_AT)
        return strcmp(role, "at") == 0 || strcmp(role, "modem") == 0;
    return 1;
}

int cell_usbport_may_be_at(const cell_usbport_info_t *p) {
    return role_fits(p->role, CELL_USBPORT_AT) ||
           (p->role[0] == '\0' && (p->busy || p->late));
}

int cell_usbport_pick_diag(const cell_usbport_info_t *sib, int n) {
    for (int i = 0; i < n; i++) {
        if (strcmp(sib[i].role, "diag") == 0)
            return i;
    }

    for (int i = 0; i < n; i++) {
        if (sib[i].maybe_diag && (sib[i].busy || sib[i].late))
            return i;
    }

    return -1;
}

const char *cell_usbport_strerror(int err, cell_usbport_kind_t kind) {
    switch (err) {
        case EBUSY:
            return cell_usbport_mode() == CELL_USB_FORCE ?
                "a host driver has this interface" :
                "a host driver has this interface (usb=force takes it from the driver)";
        case ENOTSUP:
            return "a host driver has this interface, and it must be unbound first: "
                "what the port is can only be found without it";
        case EPROTOTYPE:
            return kind == CELL_USBPORT_DIAG ? "this interface is not a DIAG port" :
                "this interface is not an AT port";
        default:
            return strerror(err);
    }
}

static uint64_t mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static void bridge_wake(usbport_bridge_t *b) {
    char c = 0;
    if (write(b->wake[1], &c, 1) < 0) {
        /* full: a wakeup is already pending */
    }
}

/* usbserial's event thread */
static void bridge_rx(usbserial_port_t *port, const uint8_t *data, size_t len,
                      void *aux) {
    usbport_bridge_t *b = (usbport_bridge_t *)aux;
    size_t space, tail, first;
    (void)port;

    pthread_mutex_lock(&b->lock);
    space = USBPORT_RING - b->len;
    if (len > space) {
        if (b->whole) {
            b->dropped += len;
            pthread_mutex_unlock(&b->lock);
            bridge_wake(b);
            return;
        }
        b->dropped += len - space;
        len = space;
    }
    tail = (b->head + b->len) % USBPORT_RING;
    first = USBPORT_RING - tail;
    if (first > len)
        first = len;
    memcpy(b->ring + tail, data, first);
    memcpy(b->ring, data + first, len - first);
    b->len += len;
    pthread_mutex_unlock(&b->lock);

    bridge_wake(b);
}

/* usbserial's event thread, once */
static void bridge_err(usbserial_dev_t *dev, const char *reason, void *aux) {
    usbport_bridge_t *b = (usbport_bridge_t *)aux;
    (void)dev;

    pthread_mutex_lock(&b->lock);
    b->failed = 1;
    snprintf(b->reason, sizeof(b->reason), "%s", reason ? reason : "stopped");
    pthread_mutex_unlock(&b->lock);

    bridge_wake(b);
}

/* Modem data to the helper's socket; 1 if some is still waiting */
static int bridge_flush(usbport_bridge_t *b) {
    int pending;

    pthread_mutex_lock(&b->lock);
    while (b->len > 0) {
        size_t chunk = USBPORT_RING - b->head;
        ssize_t w;

        if (chunk > b->len)
            chunk = b->len;
        w = send(b->bfd, b->ring + b->head, chunk, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (w <= 0)
            break;
        b->head = (b->head + (size_t)w) % USBPORT_RING;
        b->len -= (size_t)w;
    }
    pending = b->len > 0;

    if (b->dropped != b->reported) {
        fprintf(stderr, "cell usb port %s: reader is behind, dropped %llu bytes "
                "so far\n", b->spec, b->dropped);
        b->reported = b->dropped;
    }
    pthread_mutex_unlock(&b->lock);

    return pending;
}

static void bridge_free(usbport_bridge_t *b) {
    if (b->bfd >= 0)
        close(b->bfd);
    if (b->wake[0] >= 0)
        close(b->wake[0]);
    if (b->wake[1] >= 0)
        close(b->wake[1]);
    free(b->ring);
    pthread_mutex_destroy(&b->lock);
    free(b);
}

/* g_lock held */
static void registry_remove_locked(usbport_bridge_t *b) {
    usbport_bridge_t **pp;

    for (pp = &g_bridges; *pp != NULL; pp = &(*pp)->next) {
        if (*pp == b) {
            *pp = b->next;
            break;
        }
    }
    pthread_cond_broadcast(&g_cond);
}

static void *bridge_thread(void *arg) {
    usbport_bridge_t *b = (usbport_bridge_t *)arg;
    uint8_t buf[USBPORT_IO];
    int user_closed = 0;
    sigset_t ss;

    sigemptyset(&ss);
    sigaddset(&ss, SIGPIPE);
    pthread_sigmask(SIG_BLOCK, &ss, NULL);

    while (1) {
        struct pollfd pfd[2];
        int failed;

        pthread_mutex_lock(&b->lock);
        failed = b->failed;
        pthread_mutex_unlock(&b->lock);
        if (failed)
            break;

        pfd[0].fd = b->bfd;
        pfd[0].events = 0;
        pfd[0].revents = 0;
        /* Read from the helper only when the modem side can take a whole read,
         * so nothing read is ever dropped */
        if (usbserial_tx_space(b->port) >= sizeof(buf))
            pfd[0].events |= POLLIN;
        if (bridge_flush(b))
            pfd[0].events |= POLLOUT;
        pfd[1].fd = b->wake[0];
        pfd[1].events = POLLIN;
        pfd[1].revents = 0;

        if (poll(pfd, 2, 1000) < 0) {
            if (errno == EINTR)
                continue;
            break;
        }

        if (pfd[1].revents & POLLIN) {
            while (read(b->wake[0], buf, sizeof(buf)) > 0)
                ;
        }

        if (pfd[0].revents & POLLIN) {
            ssize_t r = recv(b->bfd, buf, sizeof(buf), MSG_DONTWAIT);
            if (r == 0) {
                user_closed = 1;
                break;
            }
            if (r > 0 && usbserial_write(b->port, buf, (size_t)r) < 0)
                continue;   /* failed; the top of the loop sees it */
        } else if (pfd[0].revents & (POLLHUP | POLLERR | POLLNVAL)) {
            user_closed = 1;
            break;
        }
    }

    pthread_mutex_lock(&g_lock);
    b->closing = 1;
    pthread_mutex_unlock(&g_lock);

    if (user_closed) {
        /* The helper's last write may still be queued: let it reach the modem */
        uint64_t t0 = mono_ms();
        while (mono_ms() - t0 < USBPORT_FLUSH_MS) {
            int failed;
            pthread_mutex_lock(&b->lock);
            failed = b->failed;
            pthread_mutex_unlock(&b->lock);
            if (failed || usbserial_tx_space(b->port) == USBSERIAL_TXQ_SIZE)
                break;
            usleep(10 * 1000);
        }
        usbserial_close(b->dev);
    } else {
        usbserial_close(b->dev);

        pthread_mutex_lock(&b->lock);
        fprintf(stderr, "cell usb port %s: %s\n", b->spec,
                b->reason[0] ? b->reason : "stopped");
        pthread_mutex_unlock(&b->lock);

        /* The helper sees EOF, and its writes still land (and are discarded)
         * until it closes, so nothing it does raises SIGPIPE */
        shutdown(b->bfd, SHUT_WR);
        while (1) {
            struct pollfd pfd = { b->bfd, POLLIN, 0 };
            ssize_t r;
            if (poll(&pfd, 1, 1000) < 0 && errno != EINTR)
                break;
            if (!(pfd.revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)))
                continue;
            r = recv(b->bfd, buf, sizeof(buf), MSG_DONTWAIT);
            if (r == 0 || (r < 0 && errno != EAGAIN && errno != EINTR))
                break;
        }
    }

    pthread_mutex_lock(&g_lock);
    registry_remove_locked(b);
    pthread_mutex_unlock(&g_lock);

    bridge_free(b);
    return NULL;
}

/* g_lock held. Whether this process's holder of the interface has closed its
 * fd: its bridge sees the hangup at once, its thread may not have yet. */
static int holder_gone_locked(const usbport_bridge_t *b) {
    /* POLLIN, though only the hangup is wanted: macOS reports a closed peer's
     * POLLHUP only alongside a requested event, and with none requested an
     * immediate reopen in the same process failed with EWOULDBLOCK */
    struct pollfd pfd = { b->bfd, POLLIN, 0 };

    if (b->closing)
        return 1;
    if (poll(&pfd, 1, 0) > 0 && (pfd.revents & (POLLHUP | POLLERR)))
        return 1;
    return 0;
}

static usbport_bridge_t *find_locked(int bus, int addr, int ifnum) {
    for (usbport_bridge_t *b = g_bridges; b != NULL; b = b->next) {
        if (b->bus == bus && b->addr == addr && b->ifnum == ifnum)
            return b;
    }
    return NULL;
}

static void set_cloexec(int fd) {
    int fl = fcntl(fd, F_GETFD);
    if (fl >= 0)
        fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
}

int cell_usbport_open(const char *spec, cell_usbport_kind_t kind) {
    int bus, addr, ifnum;
    int sv[2] = { -1, -1 };
    usbport_bridge_t *b, *held;
    cell_usb_mode_t mode;
    char err[256];
    pthread_attr_t attr;
    pthread_t th;
    int sz = USBPORT_SOCKBUF;
    int e;

    err[0] = '\0';

    if (cell_usbport_parse(spec, &bus, &addr, &ifnum) != 0) {
        errno = EINVAL;
        return -1;
    }

    pthread_mutex_lock(&g_lock);
    mode = g_mode;
    if (mode == CELL_USB_OFF) {
        pthread_mutex_unlock(&g_lock);
        errno = EPERM;
        return -1;
    }

    /* One holder per interface per process, as one flock per port */
    held = find_locked(bus, addr, ifnum);
    if (held != NULL && holder_gone_locked(held)) {
        struct timespec until;
        struct timeval now;
        gettimeofday(&now, NULL);
        until.tv_sec = now.tv_sec + USBPORT_REOPEN_MS / 1000;
        until.tv_nsec = (long)now.tv_usec * 1000 + (USBPORT_REOPEN_MS % 1000) * 1000000L;
        if (until.tv_nsec >= 1000000000L) {
            until.tv_sec++;
            until.tv_nsec -= 1000000000L;
        }
        while ((held = find_locked(bus, addr, ifnum)) != NULL) {
            if (pthread_cond_timedwait(&g_cond, &g_lock, &until) == ETIMEDOUT)
                break;
        }
    }
    if (find_locked(bus, addr, ifnum) != NULL) {
        pthread_mutex_unlock(&g_lock);
        errno = EWOULDBLOCK;
        return -1;
    }

    if ((b = (usbport_bridge_t *)calloc(1, sizeof(*b))) == NULL) {
        pthread_mutex_unlock(&g_lock);
        errno = ENOMEM;
        return -1;
    }
    snprintf(b->spec, sizeof(b->spec), "%s", spec);
    b->bus = bus;
    b->addr = addr;
    b->ifnum = ifnum;
    b->bfd = b->wake[0] = b->wake[1] = -1;
    pthread_mutex_init(&b->lock, NULL);

    /* Listed before the claim, so a second open in this process waits for this
     * one rather than racing it to the interface */
    b->next = g_bridges;
    g_bridges = b;
    pthread_mutex_unlock(&g_lock);

    b->dev = usbserial_open_ports(0, 0, bus, addr, 1u << ifnum,
                                  mode == CELL_USB_FORCE ? USBSERIAL_DETACH : 0,
                                  err, sizeof(err));
    if (b->dev == NULL) {
        e = errno;
        if (e == EAGAIN)
            e = EWOULDBLOCK;
        goto fail;
    }
    if (usbserial_num_ports(b->dev) != 1 ||
        (b->port = usbserial_get_port(b->dev, 0)) == NULL) {
        e = ENODEV;
        goto fail;
    }
    b->whole = strcmp(usbserial_port_role(b->port), "qmi") == 0;

    /* The scan may have listed it before its role was known, and opening it has
     * found that out; the bridge writes nothing until it's started */
    if (!role_fits(usbserial_port_role(b->port), kind)) {
        snprintf(err, sizeof(err), "this is the modem's %s port, not %s",
                 usbserial_port_role(b->port),
                 kind == CELL_USBPORT_DIAG ? "its DIAG port" : "an AT port");
        e = EPROTOTYPE;
        goto fail;
    }

    if ((b->ring = (uint8_t *)malloc(USBPORT_RING)) == NULL) {
        e = ENOMEM;
        goto fail;
    }

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        sv[0] = sv[1] = -1;
        e = errno;
        goto fail;
    }
    b->bfd = sv[1];
    if (pipe(b->wake) != 0) {
        b->wake[0] = b->wake[1] = -1;
        e = errno;
        goto fail;
    }
    set_cloexec(sv[0]);
    set_cloexec(sv[1]);
    set_cloexec(b->wake[0]);
    set_cloexec(b->wake[1]);
    fcntl(b->wake[0], F_SETFL, fcntl(b->wake[0], F_GETFL, 0) | O_NONBLOCK);
    fcntl(b->wake[1], F_SETFL, fcntl(b->wake[1], F_GETFL, 0) | O_NONBLOCK);
    setsockopt(sv[0], SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
    setsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz));
#ifdef SO_NOSIGPIPE
    {
        int one = 1;
        setsockopt(sv[0], SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
        setsockopt(sv[1], SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
    }
#endif

    if (usbserial_start(b->dev, bridge_rx, bridge_err, b, err, sizeof(err)) != 0) {
        e = EIO;
        goto fail;
    }

    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    e = pthread_create(&th, &attr, bridge_thread, b);
    pthread_attr_destroy(&attr);
    if (e != 0)
        goto fail;

    return sv[0];

fail:
    if (b->dev != NULL)
        usbserial_close(b->dev);
    if (sv[0] >= 0)
        close(sv[0]);
    /* A claim another process holds is the scan's ordinary "busy" */
    if (err[0] && e != EWOULDBLOCK)
        fprintf(stderr, "cell usb port %s: %s\n", spec, err);
    pthread_mutex_lock(&g_lock);
    registry_remove_locked(b);
    pthread_mutex_unlock(&g_lock);
    bridge_free(b);
    errno = e;
    return -1;
}

#if defined(CELL_SELFTEST) && defined(CELL_USBPORT_SELFTEST)
/* A stand-in for ../usbserial: two modems on bus 1, whose roles are found as
 * the real one finds them, and what it was asked to probe. */
static struct {
    uint8_t addr, ifnum;
    const char *role;       /* what a probe finds, or the descriptors give */
    int probed;             /* the role is known */
    int driver, busy;
    int sub;
    int late;               /* this many enumerations have no time for it */
} fake[] = {
    { 5, 2, "diag", 0, 0, 0, 0xff, 0 },
    { 5, 3, "at", 0, 0, 0, 0x00, 0 },
    { 5, 4, "at", 0, 1, 0, 0x00, 0 },
    { 6, 0, "diag", 1, 0, 0, 0xff, 0 },
    { 6, 2, "at", 0, 0, 0, 0xff, 0 },
};
#define NFAKE ((int)(sizeof(fake) / sizeof(fake[0])))

static int fake_enums, fake_probed[8];
static int fail;

int usbserial_enum(usbserial_probe_cb_t probe, usbserial_enum_cb_t cb, void *aux) {
    fake_enums++;
    for (int i = 0; i < NFAKE; i++) {
        usbserial_portinfo_t pi;
        int late = fake[i].late > 0 && fake[i].late--;
        if (!fake[i].probed && !fake[i].busy && !late && fake[i].driver != 1 &&
            probe != NULL && probe(1, fake[i].addr, aux)) {
            fake[i].probed = 1;
            fake_probed[fake[i].addr]++;
        }
        memset(&pi, 0, sizeof(pi));
        pi.bus = 1;
        pi.addr = fake[i].addr;
        pi.model = "Test modem";
        pi.ifnum = fake[i].ifnum;
        pi.role = fake[i].probed ? fake[i].role : NULL;
        pi.cls = 0xff;
        pi.sub = pi.prot = fake[i].sub;
        pi.driver = fake[i].driver;
        pi.busy = fake[i].busy && !fake[i].probed;
        pi.late = late;
        pi.maybe_diag = !fake[i].probed && fake[i].sub == 0xff;
        cb(&pi, aux);
    }
    return NFAKE;
}

/* An interface to open: its role, NULL for one that another program has */
static const char *fake_role;
static int fake_started, fake_written, fake_closed;

usbserial_dev_t *usbserial_open_ports(uint16_t vid, uint16_t pid, int bus, int addr,
        uint32_t ifmask, int flags, char *err, size_t errlen) {
    (void)vid; (void)pid; (void)bus; (void)addr; (void)ifmask; (void)flags;
    (void)err; (void)errlen;
    errno = EAGAIN;
    return fake_role ? (usbserial_dev_t *)&fake_role : NULL;
}
int usbserial_start(usbserial_dev_t *dev, usbserial_rx_cb_t rx_cb,
        usbserial_err_cb_t err_cb, void *aux, char *err, size_t errlen) {
    (void)dev; (void)rx_cb; (void)err_cb; (void)aux; (void)err; (void)errlen;
    fake_started++;
    return 0;
}
void usbserial_close(usbserial_dev_t *dev) {
    (void)dev;
    __atomic_add_fetch(&fake_closed, 1, __ATOMIC_SEQ_CST);
}
size_t usbserial_num_ports(usbserial_dev_t *dev) { (void)dev; return 1; }
usbserial_port_t *usbserial_get_port(usbserial_dev_t *dev, size_t n) {
    (void)n;
    return (usbserial_port_t *)dev;
}
const char *usbserial_port_role(usbserial_port_t *port) { (void)port; return fake_role; }
ssize_t usbserial_write(usbserial_port_t *port, const uint8_t *data, size_t len) {
    (void)port; (void)data;
    __atomic_add_fetch(&fake_written, (int)len, __ATOMIC_SEQ_CST);
    return (ssize_t)len;
}
size_t usbserial_tx_space(usbserial_port_t *port) { (void)port; return USBSERIAL_TXQ_SIZE; }

static void check(int cond, const char *what) {
    if (cond) {
        printf("ok: %s\n", what);
    } else {
        fprintf(stderr, "FAIL: %s\n", what);
        fail = 1;
    }
}

/* Open an interface whose role turns out to be `role`, write to it if that works, and
 * close it: 0 when it opened and took the write, else errno */
static int try_open(const char *role, cell_usbport_kind_t kind) {
    int fd, e;

    fake_role = role;
    fake_started = fake_written = fake_closed = 0;
    if ((fd = cell_usbport_open("usb:1-5:2", kind)) < 0)
        return errno;
    e = write(fd, "AT\r", 3) == 3 ? 0 : -1;
    close(fd);
    for (int i = 0; i < 300 && !__atomic_load_n(&fake_closed, __ATOMIC_SEQ_CST); i++)
        usleep(10 * 1000);
    return e == 0 && __atomic_load_n(&fake_written, __ATOMIC_SEQ_CST) == 3 ? 0 : -1;
}

static void check_open(void) {
    static const struct {
        const char *role;
        int diag, at;       /* whether it opens as that */
    } t[] = { { "diag", 1, 0 }, { "at", 0, 1 }, { "modem", 0, 1 }, { "nmea", 0, 0 } };
    char what[80];

    for (int i = 0; i < 4; i++) {
        for (int k = CELL_USBPORT_DIAG; k <= CELL_USBPORT_AT; k++) {
            int ok = k == CELL_USBPORT_DIAG ? t[i].diag : t[i].at;
            int e = try_open(t[i].role, (cell_usbport_kind_t)k);
            snprintf(what, sizeof(what), "a %s port %s as %s", t[i].role,
                     ok ? "opens" : "is refused, let go and not written",
                     k == CELL_USBPORT_DIAG ? "DIAG" : "AT");
            check(ok ? e == 0 : e == EPROTOTYPE && fake_started == 0 &&
                  fake_written == 0 && fake_closed == 1, what);
        }
        check(try_open(t[i].role, CELL_USBPORT_ANY) == 0, "and opens when any will do");
    }
    check(try_open(NULL, CELL_USBPORT_AT) == EWOULDBLOCK, "one that's held is held");

    cell_usbport_set_mode(CELL_USB_AUTO);
    check(strstr(cell_usbport_strerror(EBUSY, CELL_USBPORT_AT), "usb=force") != NULL,
          "a host driver that usb=force would take: the message says so");
    check(strstr(cell_usbport_strerror(ENOTSUP, CELL_USBPORT_AT), "usb=force") == NULL &&
          strstr(cell_usbport_strerror(ENOTSUP, CELL_USBPORT_AT), "driver") != NULL,
          "but not where it wouldn't help");
    cell_usbport_set_mode(CELL_USB_FORCE);
    check(strstr(cell_usbport_strerror(EBUSY, CELL_USBPORT_AT), "usb=force") == NULL,
          "nor when it's already set");
    cell_usbport_set_mode(CELL_USB_AUTO);
    check(strstr(cell_usbport_strerror(EPROTOTYPE, CELL_USBPORT_DIAG), "not a DIAG") != NULL &&
          strstr(cell_usbport_strerror(EPROTOTYPE, CELL_USBPORT_AT), "not an AT") != NULL,
          "a port of another kind is named as that");
    check(strcmp(cell_usbport_strerror(EACCES, CELL_USBPORT_AT), strerror(EACCES)) == 0,
          "any other error keeps its own text");
}

static int want_all(const char *dev) { (void)dev; return 1; }
static int want_5(const char *dev) { return strcmp(dev, "usb:1-5") == 0; }

static const cell_usbport_info_t *find(const cell_usbport_info_t *p, int n, const char *spec) {
    for (int i = 0; i < n; i++)
        if (strcmp(p[i].spec, spec) == 0)
            return &p[i];
    return NULL;
}

int main(void) {
    cell_usbport_info_t p[CELL_USBPORT_MAX], one;
    const cell_usbport_info_t *e;
    int n, before;

    n = cell_usbport_scan(p, CELL_USBPORT_MAX, NULL);
    e = find(p, n, "usb:1-5:3");
    check(fake_probed[5] == 0 && fake_probed[6] == 0 && e != NULL && e->role[0] == '\0' &&
          !e->busy, "a scan with no modem to probe probes none");
    e = find(p, n, "usb:1-6:0");
    check(e != NULL && strcmp(e->role, "diag") == 0, "and still lists a known role");

    check(cell_usbport_info("usb:1-5:2", &one) && one.sub == 0xff &&
          !cell_usbport_info("usb:1-5:9", &one) && fake_probed[5] == 0,
          "an interface's descriptors are read without a probe");

    cell_usbport_set_mode(CELL_USB_OFF);
    cell_usbport_siblings("usb:1-5", p, CELL_USBPORT_MAX);
    check(fake_probed[5] == 0 && cell_usbport_scan(p, CELL_USBPORT_MAX, want_all) == 0,
          "usb=off probes nothing");
    cell_usbport_set_mode(CELL_USB_AUTO);

    /* A sibling helper is probing the DIAG interface as this one scans */
    fake[0].busy = 1;
    n = cell_usbport_scan(p, CELL_USBPORT_MAX, want_5);
    e = find(p, n, "usb:1-5:3");
    check(e != NULL && strcmp(e->role, "at") == 0 && fake_probed[6] == 0,
          "only the modem the scan wants is probed");
    e = find(p, n, "usb:1-5:2");
    check(e != NULL && e->role[0] == '\0' && e->busy,
          "a busy interface is listed as busy, with no role");
    check(find(p, n, "usb:1-5:4") == NULL, "one with a host driver isn't listed");

    n = cell_usbport_siblings("usb:1-5", p, CELL_USBPORT_MAX);
    check(n == 3 && cell_usbport_pick_diag(p, n) == 0,
          "while the DIAG interface is held it is still the one to open");
    fake[0].busy = 0;
    n = cell_usbport_siblings("usb:1-5", p, CELL_USBPORT_MAX);
    check(n == 3 && strcmp(p[0].role, "diag") == 0 && cell_usbport_pick_diag(p, n) == 0,
          "once it's free, looking for siblings finds its role");
    check(fake_probed[6] == 0, "and no other modem is probed for that");

    before = fake_enums;
    cell_usbport_siblings("usb:1-5", p, CELL_USBPORT_MAX);
    check(fake_enums == before, "a settled modem isn't enumerated again, though one of its "
          "interfaces has a host driver");

    n = cell_usbport_siblings("usb:1-6", p, CELL_USBPORT_MAX);
    check(n == 2 && fake_probed[6] == 1 && strcmp(p[1].role, "at") == 0,
          "siblings a scan left alone are probed when asked about");

    /* An interface the scan had no time for */
    fake[4].probed = 0;
    fake[4].late = 1;
    n = cell_usbport_scan(p, CELL_USBPORT_MAX, want_all);
    e = find(p, n, "usb:1-6:2");
    check(e != NULL && e->role[0] == '\0' && !e->busy && e->late && e->maybe_diag &&
          cell_usbport_may_be_at(e), "an interface not reached is listed as late, and tried");
    n = cell_usbport_siblings("usb:1-6", p, CELL_USBPORT_MAX);
    check(n == 2 && strcmp(p[1].role, "at") == 0 && !p[1].late,
          "and the next enumeration reaches it");

    memset(&one, 0, sizeof(one));
    check(!cell_usbport_may_be_at(&one), "one nobody asked for isn't tried for AT");
    one.busy = 1;
    check(cell_usbport_may_be_at(&one), "one that another program has is");
    snprintf(one.role, sizeof(one.role), "diag");
    check(!cell_usbport_may_be_at(&one), "but never a DIAG port");
    snprintf(one.role, sizeof(one.role), "nmea");
    check(!cell_usbport_may_be_at(&one), "or an NMEA one");
    one.busy = 0;
    snprintf(one.role, sizeof(one.role), "modem");
    check(cell_usbport_may_be_at(&one), "a modem port is, as AT ones are");

    /* AT, DIAG, AT, all ff/ff/ff */
    memset(p, 0, sizeof(p));
    for (int i = 0; i < 3; i++) {
        p[i].cls = p[i].sub = p[i].prot = 0xff;
        snprintf(p[i].role, sizeof(p[i].role), "%s", i == 1 ? "diag" : "at");
    }
    check(cell_usbport_pick_diag(p, 3) == 1, "DIAG is picked by role, not as the first ff/ff/ff");
    p[0].role[0] = '\0';
    p[0].busy = p[0].maybe_diag = 1;
    check(cell_usbport_pick_diag(p, 3) == 1, "ahead of a busy one");
    p[1].role[0] = '\0';
    p[0].maybe_diag = 0;
    p[1].maybe_diag = 1;
    check(cell_usbport_pick_diag(p, 3) == -1, "a busy ff/ff/ff that can only be AT, or one "
          "just not probed, isn't it");
    p[1].busy = 1;
    check(cell_usbport_pick_diag(p, 3) == 1, "a busy one that may be DIAG is");
    p[1].busy = 0;
    p[1].late = 1;
    check(cell_usbport_pick_diag(p, 3) == 1, "and so is one not reached");

    check_open();

    return fail;
}
#endif

#endif
