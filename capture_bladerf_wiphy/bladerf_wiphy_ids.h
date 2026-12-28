#ifndef __BLADERF_WIPHY_IDS_H__
#define __BLADERF_WIPHY_IDS_H__

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* The default source UUID, from adler32 checksums of the helper name and the interface.
 * The node is the full 32-bit interface checksum, zero padded to 12 digits: a 4-digit
 * field given a 32-bit value made a 34-character UUID that never parsed. */
static inline void bladerf_wiphy_format_uuid(char *buf, size_t buf_sz, uint32_t name_csum,
        uint32_t interface_csum) {
    snprintf(buf, buf_sz, "%08X-0000-0000-0000-0000%08X", (unsigned int) name_csum,
            (unsigned int) interface_csum);
}

#endif
