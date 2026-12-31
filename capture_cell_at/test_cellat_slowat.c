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

    Selftest for a modem that answers its first AT 350 ms after the open. The
    modem is a thread on the master side of a pseudo-terminal, with a synthetic
    IMEI. A port named with atport= has to wait for it. A scan has to give up
    early, because it tries many silent ports.
*/

#ifdef CELL_SELFTEST

#define main cellat_helper_main
#include "capture_cell_at.c"
#undef main

#define SLOWAT_DELAY_MS 350
#define SLOWAT_IMEI "001010000000001"

static int g_fails = 0;

static void check(int cond, const char *what) {
    printf("  %s  %s\n", cond ? "OK  " : "FAIL", what);
    if (!cond)
        g_fails++;
}

typedef struct {
    int fd;
    int silent;             /* never answers: a DIAG or NMEA port */
    volatile int stop;
} fake_t;

static void *fake_modem(void *arg) {
    fake_t *f = (fake_t *)arg;
    char line[256];
    size_t n = 0;
    int first = 1;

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
        if (n == 0 || f->silent) {
            n = 0;
            continue;
        }
        n = 0;
        if (first)
            usleep(SLOWAT_DELAY_MS * 1000);
        first = 0;

        const char *r = "\r\nOK\r\n";
        if (strcmp(line, "AT+CGMR") == 0)
            r = "\r\nTESTFW01\r\n\r\nOK\r\n";
        else if (strcmp(line, "AT+CGSN") == 0)
            r = "\r\n" SLOWAT_IMEI "\r\n\r\nOK\r\n";
        if (write(f->fd, r, strlen(r)) < 0)
            break;
    }
    return NULL;
}

/* One identify against a fresh fake. named: as atport= does it, else as a scan. */
static int run(int named, int silent, char *imei, size_t imei_sz, long *ms) {
    fake_t f = { .silent = silent };
    pthread_t th;
    char fw[256] = "";
    int ok;

    imei[0] = '\0';
    f.fd = posix_openpt(O_RDWR | O_NOCTTY);
    if (f.fd < 0 || grantpt(f.fd) != 0 || unlockpt(f.fd) != 0 ||
        pthread_create(&th, NULL, fake_modem, &f) != 0) {
        printf("FAIL: no pseudo-terminal\n");
        exit(1);
    }
    const char *path = ptsname(f.fd);

    int64_t t0 = (int64_t)now_ms();
    ok = named ? identify_named_port(path, fw, sizeof(fw), imei, imei_sz, NULL)
               : identify_modem(path, fw, sizeof(fw), imei, imei_sz, NULL);
    *ms = (long)((int64_t)now_ms() - t0);

    f.stop = 1;
    pthread_join(th, NULL);
    close(f.fd);
    return ok;
}

int main(void) {
    char imei[64];
    long ms;

    check(run(0, 0, imei, sizeof(imei), &ms) == 0,
          "a scan does not wait for a first OK that takes 350 ms");
    check(run(1, 0, imei, sizeof(imei), &ms) == 1 && strcmp(imei, SLOWAT_IMEI) == 0,
          "a named port waits for a first OK that takes 350 ms");
    check(run(0, 0, imei, sizeof(imei), &ms) == 0,
          "a scan still does not wait for it after a named port was tried");
    check(run(1, 1, imei, sizeof(imei), &ms) == 0 && ms >= FIRST_AT_NAMED_MS - 50,
          "a named port that never answers is refused after the longer wait");
    printf("  a silent named port took %ld ms\n", ms);
    check(run(0, 1, imei, sizeof(imei), &ms) == 0 && ms < FIRST_AT_NAMED_MS - 50,
          "a scan leaves a silent port sooner");
    printf("  a silent scanned port took %ld ms\n", ms);

    if (g_fails) {
        printf("FAILED: %d check(s)\n", g_fails);
        return 1;
    }
    printf("all passed\n");
    return 0;
}

#endif /* CELL_SELFTEST */
