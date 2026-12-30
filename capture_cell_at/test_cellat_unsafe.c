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

    Selftest for the commands a modem must never be sent (cellat_unsafe.h). The
    modem is a thread on the master side of a pseudo-terminal that records every
    line it gets, with a synthetic IMEI. The real open_callback runs against it
    with debug=true, the one setting that reads the IMSI, then all three clock
    anchors: the modem's identity has to be known before the first of them.
*/

#ifdef CELL_SELFTEST

#define main cellat_helper_main
#include "capture_cell_at.c"
#undef main

#define UNSAFE_IMEI "001010000000001"

static int g_fails = 0;

static void check(int cond, const char *what) {
    printf("  %s  %s\n", cond ? "OK  " : "FAIL", what);
    if (!cond)
        g_fails++;
}

typedef struct {
    int fd;
    const char *model;      /* AT+CGMM's answer, NULL = ERROR */
    const char *firmware;
    volatile int stop;
    char seen[8192];        /* every line received, newline separated */
} fake_t;

static void *fake_modem(void *arg) {
    fake_t *f = (fake_t *)arg;
    char line[256];
    char r[384];
    size_t n = 0;

    while (!f->stop) {
        struct pollfd p = { .fd = f->fd, .events = POLLIN };
        char c;

        if (poll(&p, 1, 20) <= 0)
            continue;
        if (read(f->fd, &c, 1) != 1) {
            usleep(5000);   /* no slave open: EIO */
            continue;
        }
        if (c != '\r' && c != '\n') {
            if (n < sizeof(line) - 1)
                line[n++] = c;
            continue;
        }
        line[n] = '\0';
        if (n == 0)
            continue;
        n = 0;

        size_t off = strlen(f->seen);
        snprintf(f->seen + off, sizeof(f->seen) - off, "%s\n", line);

        const char *v = NULL;
        if (strcmp(line, "AT") == 0)
            v = "";
        else if (strcmp(line, "AT+CGMI") == 0)
            v = "TESTMAKE";
        else if (strcmp(line, "AT+CGMM") == 0)
            v = f->model;
        else if (strcmp(line, "AT+CGMR") == 0)
            v = f->firmware;
        else if (strcmp(line, "AT+CGSN") == 0)
            v = UNSAFE_IMEI;
        else if (strcmp(line, "AT+CEREG=?") == 0)
            v = "+CEREG: (0-2)";
        else if (strcmp(line, "AT+CEREG?") == 0)
            v = "+CEREG: 0,0";
        else if (strcmp(line, "AT+CCLK?") == 0)
            v = "+CCLK: \"26/01/01,00:00:00+00\"";
        else if (strcmp(line, "AT+CIMI") == 0)
            v = "001010000000001";

        if (v == NULL)
            snprintf(r, sizeof(r), "\r\nERROR\r\n");
        else if (v[0] == '\0')
            snprintf(r, sizeof(r), "\r\nOK\r\n");
        else
            snprintf(r, sizeof(r), "\r\n%s\r\n\r\nOK\r\n", v);
        if (write(f->fd, r, strlen(r)) < 0)
            break;
    }
    return NULL;
}

/* Open the source on a fake, run every clock anchor, close. Returns the open's
 * result; f->seen holds what the modem was sent. */
static int run(kis_capture_handler_t *caph, local_cell_t *local, fake_t *f) {
    char def[512], msg[STATUS_MAX] = "";
    uint32_t dlt = 0;
    char *uuid = NULL;
    cf_params_interface_t *iface = NULL;
    cf_params_spectrum_t *spec = NULL;
    pthread_t th;

    f->fd = posix_openpt(O_RDWR | O_NOCTTY);
    if (f->fd < 0 || grantpt(f->fd) != 0 || unlockpt(f->fd) != 0 ||
        pthread_create(&th, NULL, fake_modem, f) != 0) {
        printf("FAIL: no pseudo-terminal\n");
        exit(1);
    }
    snprintf(def, sizeof(def), "cellat:type=cellat,atport=%s,debug=true", ptsname(f->fd));

    int r = open_callback(caph, 1, def, msg, &dlt, &uuid, &iface, &spec);
    if (r != 1)
        printf("  open: %s\n", msg);
    if (r == 1) {
        char resp[256];
        clock_anchor_emit(local, "start");
        clock_anchor_emit(local, "periodic");
        clock_anchor_emit(local, "end");
        /* The veto is for the named commands, not for the modem or a prefix */
        (void)at_command_t(local, "AT+CCLKX?", resp, sizeof(resp), 1000);
        (void)at_command_t(local, "AT+CSQ", resp, sizeof(resp), 1000);
        serial_close(&local->serial_fd);
    }
    f->stop = 1;
    pthread_join(th, NULL);
    close(f->fd);
    free(uuid);
    if (iface != NULL)
        cf_params_interface_free(iface);
    return r;
}

static int count(const fake_t *f, const char *line) {
    char want[64];
    int n = 0;
    snprintf(want, sizeof(want), "\n%s\n", line);
    for (const char *p = f->seen; (p = strstr(p, want)) != NULL; p++)
        n++;
    return n;
}

int main(void) {
    static local_cell_t local = {
        .serial_fd = -1,
        .gnss_fd = -1,
        .cached_pci = -1,
        .optset_lock = PTHREAD_MUTEX_INITIALIZER,
    };
    static kis_capture_handler_t *caph;
    caph = cf_handler_init("cellat");
    if (caph == NULL) {
        printf("FAIL: no handler\n");
        return 1;
    }
    /* No server: messages go to stderr */
    caph->list_devices = 1;
    cf_handler_set_userdata(caph, &local);

    printf("[unsafe] any other modem is sent both\n");
    static fake_t other = { .model = "TESTMODEL", .firmware = "TESTFW01" };
    check(run(caph, &local, &other) == 1, "opens");
    check(count(&other, "AT+CIMI") == 1, "AT+CIMI sent (debug=true)");
    check(count(&other, "AT+CCLK?") == 3, "AT+CCLK? sent for all three anchors");

    printf("\n[unsafe] a UML290 is sent neither\n");
    static fake_t uml = { .model = "UML290VW", .firmware = "TESTFW01" };
    check(run(caph, &local, &uml) == 1, "opens");
    check(count(&uml, "AT+CIMI") == 0, "no AT+CIMI");
    check(count(&uml, "AT+CCLK?") == 0, "no AT+CCLK?");
    check(count(&uml, "AT+CCLKX?") == 1, "a longer verb is not caught by the prefix");
    check(count(&uml, "AT+CSQ") == 1, "other commands still go out");

    printf("\n[unsafe] the firmware names it when AT+CGMM gave nothing\n");
    static fake_t fw = { .model = NULL, .firmware = "L0290VWTEST" };
    check(run(caph, &local, &fw) == 1, "opens");
    check(count(&fw, "AT+CIMI") == 0 && count(&fw, "AT+CCLK?") == 0, "neither is sent");

    printf("\n%s: %d failure(s)\n", g_fails ? "FAIL" : "PASS", g_fails);
    return g_fails ? 1 : 0;
}

#endif /* CELL_SELFTEST */
