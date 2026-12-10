/* Upstream's own JSON writer (output_file.c) as the reference for output_test.cc, kept in C
 * since the rtl_433 headers aren't C++ clean.
 */

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "data.h"
#include "list.h"
#include "output_file.h"
#include "r_api.h"
#include "r_device.h"
#include "r_private.h"
#include "rtl_433.h"

#include "rtl433_output.h"
#include "upstream_ref.h"

char *ref_upstream_json(struct data *data) {
    char *buf = NULL;
    size_t len = 0;
    FILE *f = open_memstream(&buf, &len);
    struct data_output *out;

    if (f == NULL)
        return NULL;

    out = data_output_json_create(0, f);
    if (out != NULL) {
        data_output_print(out, data);
        data_output_free(out);
    }

    fclose(f);
    return buf;
}

typedef struct {
    char *ours;
} ref_sink_t;

static void ref_cb(void *ctx, const char *json, size_t len) {
    ref_sink_t *s = (ref_sink_t *) ctx;
    char *n = (char *) malloc(len + 2);

    if (n == NULL)
        return;

    memcpy(n, json, len);
    n[len] = '\n';
    n[len + 1] = '\0';
    free(s->ours);
    s->ours = n;
}

static char const *const ref_fields[] = { "time", "model", "id", "temperature_C", "mod", "freq",
    "rssi", "snr", "noise", NULL };

int ref_live_pair(struct data *data, int report_time_date, char **ours, char **upstream) {
    r_cfg_t *cfg = (r_cfg_t *) calloc(1, sizeof(*cfg));
    r_device dev;
    ref_sink_t sink = { NULL };
    char *ubuf = NULL;
    size_t ulen = 0;
    FILE *f;
    struct data_output *kout, *uout;

    *ours = NULL;
    *upstream = NULL;

    if (cfg == NULL) {
        data_free(data);
        return -1;
    }

    f = open_memstream(&ubuf, &ulen);
    if (f == NULL) {
        free(cfg);
        data_free(data);
        return -1;
    }

    r_init_cfg(cfg);
    cfg->report_meta = 1;
    cfg->report_time = report_time_date ? REPORT_TIME_DATE : REPORT_TIME_OFF;
    /* A fixed time so the date is exercised the same in both */
    cfg->demod->now.tv_sec = 1700000000;
    cfg->demod->now.tv_usec = 500000;

    kout = kis_rtl433_output_new(ref_cb, &sink);
    uout = data_output_json_create(0, f);
    list_push(&cfg->output_handler, kout);
    list_push(&cfg->output_handler, uout);

    memset(&dev, 0, sizeof(dev));
    dev.name = "synthetic";
    dev.fields = ref_fields;
    dev.output_ctx = cfg;

    /* Frees data */
    data_acquired_handler(&dev, data);

    r_free_cfg(cfg);
    free(cfg);
    fclose(f);

    *ours = sink.ours;
    *upstream = ubuf;
    return 0;
}
