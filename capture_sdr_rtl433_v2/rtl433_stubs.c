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

/* The vendored network outputs, HTTP and rtl_tcp servers, mongoose and the sigrok
 * writer aren't built (rtl_433/VENDOR).  r_api.c and the unused parts of rtl_433.c
 * still reference them; these take their place, with upstream's prototypes from
 * upstream's headers, and abort if anything ever reaches them. */

#include <stdio.h>
#include <stdlib.h>

#include "http_server.h"
#include "mongoose.h"
#include "output_influx.h"
#include "output_mqtt.h"
#include "output_rtltcp.h"
#include "output_udp.h"
#include "write_sigrok.h"

static void stub_reached(const char *name) __attribute__((noreturn));

static void stub_reached(const char *name) {
    fprintf(stderr, "FATAL: rtl_433 %s is not built into Kismet\n", name);
    abort();
}

struct data_output *data_output_http_create(struct mg_mgr *mgr, const char *host, const char *port,
        struct r_cfg *cfg) {
    (void) mgr; (void) host; (void) port; (void) cfg;
    stub_reached("http output");
}

struct data_output *data_output_influx_create(struct mg_mgr *mgr, char *opts) {
    (void) mgr; (void) opts;
    stub_reached("influx output");
}

struct data_output *data_output_mqtt_create(struct mg_mgr *mgr, char *param, char const *dev_hint) {
    (void) mgr; (void) param; (void) dev_hint;
    stub_reached("mqtt output");
}

struct data_output *data_output_syslog_create(int log_level, const char *host, const char *port) {
    (void) log_level; (void) host; (void) port;
    stub_reached("syslog output");
}

struct raw_output *raw_output_rtltcp_create(char const *host, char const *port, char const *opts,
        struct r_cfg *cfg) {
    (void) host; (void) port; (void) opts; (void) cfg;
    stub_reached("rtl_tcp output");
}

void write_sigrok(char const *filename, unsigned samplerate, unsigned probes, unsigned analogs,
        char const *labels[]) {
    (void) filename; (void) samplerate; (void) probes; (void) analogs; (void) labels;
    stub_reached("sigrok writer");
}

void open_pulseview(char const *filename) {
    (void) filename;
    stub_reached("pulseview launcher");
}

void mg_mgr_init(struct mg_mgr *mgr, void *user_data) {
    (void) mgr; (void) user_data;
    stub_reached("mongoose");
}

/* r_free_cfg always calls this, with NULL since mg_mgr_init never runs */
void mg_mgr_free(struct mg_mgr *mgr) {
    if (mgr != NULL)
        stub_reached("mongoose");
}

int mg_mgr_poll(struct mg_mgr *mgr, int milli) {
    (void) mgr; (void) milli;
    stub_reached("mongoose");
}

struct mg_connection *mg_connect_opt(struct mg_mgr *mgr, const char *address,
        MG_CB(mg_event_handler_t handler, void *user_data), struct mg_connect_opts opts) {
    (void) mgr; (void) address; (void) handler; (void) opts;
    stub_reached("mongoose");
}

struct mg_connection *mg_add_sock_opt(struct mg_mgr *mgr, sock_t sock,
        MG_CB(mg_event_handler_t handler, void *user_data), struct mg_add_sock_opts opts) {
    (void) mgr; (void) sock; (void) handler; (void) opts;
    stub_reached("mongoose");
}

void mg_send(struct mg_connection *nc, const void *buf, int len) {
    (void) nc; (void) buf; (void) len;
    stub_reached("mongoose");
}

void mbuf_remove(struct mbuf *mb, size_t data_size) {
    (void) mb; (void) data_size;
    stub_reached("mongoose");
}

void mg_broadcast(struct mg_mgr *mgr, mg_event_handler_t cb, void *data, size_t len) {
    (void) mgr; (void) cb; (void) data; (void) len;
    stub_reached("mongoose");
}

double mg_set_timer(struct mg_connection *c, double timestamp) {
    (void) c; (void) timestamp;
    stub_reached("mongoose");
}

double mg_time(void) {
    stub_reached("mongoose");
}
