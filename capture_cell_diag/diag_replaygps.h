/* diag_replaygps.h - the positions recorded beside a replayed DIAG capture.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * replaygps=<file> names a rayhunter <id>-gps.ndjson: one JSON object a line,
 *
 *   {"system_time":<s>,"latest_packet_timestamp":<s>,"lat":<deg>,"lon":<deg>}
 *
 * latest_packet_timestamp is the time of the newest DIAG packet when the fix
 * was written, in Unix seconds on the modem's own clock. A replayed row's time
 * is on that clock too, so the two join even when the modem never got network
 * time and the clock reads 1980.
 *
 * Pure libc, libm.
 */
#ifndef DIAG_REPLAYGPS_H
#define DIAG_REPLAYGPS_H

#include <stddef.h>
#include <stdio.h>

/* A position further than this from a row's time does not place it: the same
 * bound as for the modem's own fixes. */
#define DIAG_REPLAYGPS_MAX_GAP_S 30.0

typedef struct diag_replaygps diag_replaygps_t;

/* Every fix in f. A line with no usable fix (cut short, no packet time yet, out
 * of range, 0/0) is counted in *skipped; blank lines are not. NULL when the file
 * cannot be read or memory runs out. */
diag_replaygps_t *diag_replaygps_read(FILE *f, size_t *skipped);
void diag_replaygps_free(diag_replaygps_t *t);
size_t diag_replaygps_count(const diag_replaygps_t *t);

/* The position at `when` (Unix seconds): between the fixes on each side when
 * both are near enough, else the near one. *fix_time is the nearer fix's time.
 * 0, with nothing written, when no fix is near enough or t is NULL. */
int diag_replaygps_at(const diag_replaygps_t *t, double when,
                      double *lat, double *lon, double *fix_time);

#endif
