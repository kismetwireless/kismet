/* A fake USB bus for the modeswitch tests: libusb calls are wrapped (ld --wrap) and answered
 * from a table of devices, with the SCSI command blocks sent to each recorded.  Plain C
 * types only, so it can be used beside the kcompat headers. */

#ifndef __FAKE_USB_H__
#define __FAKE_USB_H__

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* libusb error codes, without libusb.h */
#define FAKE_ERR_ACCESS (-3)
#define FAKE_ERR_BUSY (-6)

#define FAKE_MAX_PORTS 7
#define FAKE_MAX_INTF 3
#define FAKE_MAX_EP 4

struct fake_intf {
    uint8_t cls;
    uint8_t subclass;
    uint8_t protocol;
    int n_ep;
    uint8_t ep_addr[FAKE_MAX_EP];
    uint8_t ep_attr[FAKE_MAX_EP];
};

struct fake_dev {
    uint16_t vid;
    uint16_t pid;
    uint8_t bus;
    uint8_t address;
    uint8_t ports[FAKE_MAX_PORTS];
    int n_ports;
    int n_intf;
    struct fake_intf intf[FAKE_MAX_INTF];

    bool present;
    /* Leaves the bus once it gets a valid eject command block */
    bool leaves_on_eject;
    /* libusb error codes for libusb_open and libusb_claim_interface, or 0 */
    int open_err;
    int claim_err;

    /* What was done to it */
    int opens;
    int claims;
    int claimed_intf;
    int auto_detach;
    int cbws;
    uint8_t cbw[31];
    int cbw_len;
    uint8_t cbw_ep;
    int releases;
    int closes;
};

/* The devices on the bus; the table is used in place until replaced */
void fake_usb_set(struct fake_dev *devs, size_t n);
/* Calls made to the libusb context, to check the tool cleaned up */
int fake_usb_inits(void);
int fake_usb_exits(void);
/* Config descriptors handed out and not yet freed */
int fake_usb_live_configs(void);

#endif
