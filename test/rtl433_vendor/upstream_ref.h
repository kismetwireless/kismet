#ifndef __RTL433_UPSTREAM_REF_H__
#define __RTL433_UPSTREAM_REF_H__

#ifdef __cplusplus
extern "C" {
#endif

struct data;

/* Upstream's "-F json" bytes for data, newline included; malloc'd, NULL on failure */
char *ref_upstream_json(struct data *data);

/* data through data_acquired_handler, as live decoders reach the outputs (meta fields, and
 * "time" when report_time_date), to our output and upstream's at once.  Frees data; both
 * results are malloc'd with a trailing newline. */
int ref_live_pair(struct data *data, int report_time_date, char **ours, char **upstream);

#ifdef __cplusplus
}
#endif

#endif
