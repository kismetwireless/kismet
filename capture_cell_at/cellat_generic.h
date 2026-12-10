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

    cellat_generic -- the generic 3GPP poll's per-source probe state, kept in
    local_cell_t and driven by cellat_std3gpp.inc's stdat_generic_* helpers.
*/

#ifndef __CELLAT_GENERIC_H__
#define __CELLAT_GENERIC_H__

/* The generic poll's reads, STDAT_GENERIC_READ[] in cellat_std3gpp.inc */
#define STDAT_GENERIC_N 7

typedef struct {
    int      probed;    /* every test form settled, or the round cap reached */
    int      rounds;
    unsigned skip;      /* bit i: STDAT_GENERIC_READ[i] refused, not polled */
    unsigned settled;   /* bit i: test form answered for good, not re-probed */

    /* Registration <n> and the COPS? <format>, which the poll sets so the
     * reads carry a cell identity and a numeric PLMN */
    unsigned      set_done;                  /* bit i: checked, or set, for good */
    unsigned      set_changed;               /* bit i: set by us; prior[i] restores it */
    unsigned      set_pending;               /* bit i: a set went unanswered; prior[i] kept */
    unsigned char prior[STDAT_GENERIC_N];    /* the modem's own value */
    unsigned char set_tries[STDAT_GENERIC_N];

    /* The fallback for a modem whose vendor serving command stops giving a
     * serving cell */
    int      vendor_misses;  /* answered polls in a row with no serving cell */
    int      fallback;       /* the generic reads run beside the vendor command */
    int      vendor_wait;    /* polls left before the vendor command is retried */
} stdat_generic_t;

#endif
