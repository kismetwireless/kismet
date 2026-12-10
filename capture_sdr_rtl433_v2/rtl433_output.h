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

#ifndef __RTL433_OUTPUT_H__
#define __RTL433_OUTPUT_H__

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* rtl_433 data output that writes each decoded record as one line of strict JSON.
 *
 * For ordinary records the bytes match upstream's "-F json" writer (key order,
 * " : " and ", " separators, %d ints, %.3f doubles).  It differs only where
 * upstream emits invalid or injectable JSON:
 *   - strings are always quoted; upstream copies a "{...}" string verbatim
 *   - control bytes other than \r \n \t, and 0x7f, become \u00XX
 *   - invalid UTF-8 becomes �, one per bad byte
 *   - nan and inf become null
 *   - a record that doesn't fit KIS_RTL433_JSON_MAX is dropped, never cut
 */

/* Leaves room in a 16 KiB capture frame for the header, type and GPS */
#define KIS_RTL433_JSON_MAX 12288

/* More levels of nested objects and arrays below the record than this drop it */
#define KIS_RTL433_JSON_DEPTH 16

struct data;
struct data_output;

/* Called with each record, NUL terminated, len excluding the NUL */
typedef void (*kis_rtl433_record_cb)(void *ctx, const char *json, size_t len);

/* Serialize one record into buf.  Returns the length written (excluding the NUL),
 * or -1 if it doesn't fit, nests too deep, or holds an invalid value type. */
int kis_rtl433_json_write(const struct data *data, char *buf, size_t buf_sz);

/* A data_output for an r_cfg output list; freed by data_output_free */
struct data_output *kis_rtl433_output_new(kis_rtl433_record_cb cb, void *ctx);

/* Records dropped as too large or invalid since the output was created */
unsigned long kis_rtl433_output_dropped(const struct data_output *output);

#ifdef __cplusplus
}
#endif

#endif
