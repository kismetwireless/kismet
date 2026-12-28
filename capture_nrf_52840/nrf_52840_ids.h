#ifndef __NRF52840_IDS_H__
#define __NRF52840_IDS_H__

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* The capture interface name and default source UUID, from adler32 checksums of the
 * helper name and the serial device path.  Zero padded: space padding made a default
 * UUID that never parsed, and an interface name with spaces in it. */
static inline void nrf52840_format_capif(char *buf, size_t buf_sz, uint32_t device_csum) {
    snprintf(buf, buf_sz, "nrf52840-%012X", (unsigned int) device_csum);
}

static inline void nrf52840_format_uuid(char *buf, size_t buf_sz, uint32_t name_csum,
        uint32_t device_csum) {
    snprintf(buf, buf_sz, "%08X-0000-0000-0000-%012X", (unsigned int) name_csum,
            (unsigned int) device_csum);
}

#endif
