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

/* Upstream's demodulator loop (sdr_callback) is static in rtl_433.c.  Compiling that
 * file here, with its main() renamed and unused, reuses the loop unmodified instead
 * of keeping a copy that would drift.  Built with the vendored flags; nothing else
 * in rtl_433.c (option parsing, signal handlers, the event loop) is ever called. */

#define main static __attribute__((unused)) rtl433_upstream_main
#include "rtl_433/src/rtl_433.c"
#undef main

void kis_rtl433_process(r_cfg_t *cfg, unsigned char *iq, uint32_t len);
void kis_rtl433_reset(r_cfg_t *cfg);

void kis_rtl433_process(r_cfg_t *cfg, unsigned char *iq, uint32_t len) {
    sdr_callback(iq, len, cfg);
}

void kis_rtl433_reset(r_cfg_t *cfg) {
    reset_sdr_callback(cfg);
}
