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

    cellat_unsafe -- standard commands that take one modem down, so this
    source never sends them to it. Judged on the modem's own AT+CGMM / +CGMR
    answers, which are the same on every host and through every bridge; the
    USB ids are not always readable.
*/

#ifndef __CELLAT_UNSAFE_H__
#define __CELLAT_UNSAFE_H__

#include <ctype.h>
#include <string.h>
#include <strings.h>

#include "../capture_cell_diag/diag_modemident.h"

static const struct {
    const char *model;      /* AT+CGMM prefix */
    const char *firmware;   /* AT+CGMR prefix, for a port that gave no model */
    const char *cmd;        /* the command up to its verb's end, any form */
} CELLAT_UNSAFE[] = {
    /* Pantech UML290 (Qualcomm MDM9600). With its clock unset, AT+CCLK? resets
     * the modem: it leaves USB and is back about 6 s later. AT+CIMI leaves the
     * AT port answering nothing until the modem is reset. */
    { "UML290", "L0290VW", "AT+CCLK" },
    { "UML290", "L0290VW", "AT+CIMI" },
};

/* 1 when `cmd` must not be sent to the modem `id` names. An identity not read
 * yet matches nothing. */
static inline int cellat_unsafe(const modemident_t *id, const char *cmd) {
    for (size_t i = 0; i < sizeof(CELLAT_UNSAFE) / sizeof(CELLAT_UNSAFE[0]); i++) {
        size_t n = strlen(CELLAT_UNSAFE[i].cmd);
        if (strncasecmp(cmd, CELLAT_UNSAFE[i].cmd, n) != 0 ||
            isalnum((unsigned char)cmd[n]))
            continue;
        if (strncasecmp(id->model, CELLAT_UNSAFE[i].model,
                        strlen(CELLAT_UNSAFE[i].model)) == 0 ||
            strncasecmp(id->firmware, CELLAT_UNSAFE[i].firmware,
                        strlen(CELLAT_UNSAFE[i].firmware)) == 0)
            return 1;
    }
    return 0;
}

#endif
