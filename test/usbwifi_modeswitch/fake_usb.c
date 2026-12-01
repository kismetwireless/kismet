/* libusb answered from a table of fake devices; see fake_usb.h.  Built with
 *   -Wl,--wrap=<each libusb_ function defined here as __wrap_...>
 * so kcompat's calls land here.  Calls a modeswitch must never make abort. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>

#include <libusb.h>

#include "fake_usb.h"

static struct fake_dev *fake_devs;
static size_t fake_n;
static int inits, exits, live_configs;
static int fake_ctx_token;

void fake_usb_set(struct fake_dev *devs, size_t n) {
    fake_devs = devs;
    fake_n = n;
}

int fake_usb_inits(void) {
    return inits;
}

int fake_usb_exits(void) {
    return exits;
}

int fake_usb_live_configs(void) {
    return __atomic_load_n(&live_configs, __ATOMIC_ACQUIRE);
}

static struct fake_dev *fake_of(libusb_device *dev) {
    struct fake_dev *f = (struct fake_dev *) dev;

    if (f < fake_devs || f >= fake_devs + fake_n) {
        fprintf(stderr, "fake_usb: unknown device %p\n", (void *) dev);
        abort();
    }
    return f;
}

static struct fake_dev *fake_of_handle(libusb_device_handle *h) {
    return fake_of((libusb_device *) h);
}

int __wrap_libusb_init(libusb_context **ctx) {
    inits++;
    *ctx = (libusb_context *) &fake_ctx_token;
    return 0;
}

void __wrap_libusb_exit(libusb_context *ctx) {
    (void) ctx;
    exits++;
}

int __wrap_libusb_handle_events_timeout_completed(libusb_context *ctx, struct timeval *tv, int *completed) {
    struct timespec ts = { 0, 10 * 1000 * 1000 };

    (void) ctx;
    (void) tv;
    (void) completed;
    nanosleep(&ts, NULL);
    return 0;
}

void __wrap_libusb_interrupt_event_handler(libusb_context *ctx) {
    (void) ctx;
}

ssize_t __wrap_libusb_get_device_list(libusb_context *ctx, libusb_device ***list) {
    libusb_device **l;
    size_t n = 0;

    (void) ctx;

    if ((l = calloc(fake_n + 1, sizeof(*l))) == NULL)
        return LIBUSB_ERROR_NO_MEM;

    for (size_t i = 0; i < fake_n; i++)
        if (fake_devs[i].present)
            l[n++] = (libusb_device *) &fake_devs[i];

    *list = l;
    return (ssize_t) n;
}

void __wrap_libusb_free_device_list(libusb_device **list, int unref) {
    (void) unref;
    free(list);
}

libusb_device *__wrap_libusb_ref_device(libusb_device *dev) {
    fake_of(dev);
    return dev;
}

void __wrap_libusb_unref_device(libusb_device *dev) {
    fake_of(dev);
}

int __wrap_libusb_get_device_descriptor(libusb_device *dev, struct libusb_device_descriptor *d) {
    struct fake_dev *f = fake_of(dev);

    memset(d, 0, sizeof(*d));
    d->bLength = LIBUSB_DT_DEVICE_SIZE;
    d->bDescriptorType = LIBUSB_DT_DEVICE;
    d->idVendor = f->vid;
    d->idProduct = f->pid;
    d->bNumConfigurations = 1;
    return 0;
}

int __wrap_libusb_get_active_config_descriptor(libusb_device *dev, struct libusb_config_descriptor **cfgp) {
    struct fake_dev *f = fake_of(dev);
    struct libusb_config_descriptor *cfg;
    struct libusb_interface *ifs;

    if ((cfg = calloc(1, sizeof(*cfg))) == NULL || (ifs = calloc((size_t) f->n_intf + 1, sizeof(*ifs))) == NULL) {
        free(cfg);
        return LIBUSB_ERROR_NO_MEM;
    }

    cfg->bNumInterfaces = (uint8_t) f->n_intf;
    cfg->interface = ifs;

    for (int i = 0; i < f->n_intf; i++) {
        struct libusb_interface_descriptor *alt = calloc(1, sizeof(*alt));
        struct libusb_endpoint_descriptor *eps = calloc((size_t) f->intf[i].n_ep + 1, sizeof(*eps));

        if (alt == NULL || eps == NULL)
            abort();

        alt->bInterfaceNumber = (uint8_t) i;
        alt->bInterfaceClass = f->intf[i].cls;
        alt->bInterfaceSubClass = f->intf[i].subclass;
        alt->bInterfaceProtocol = f->intf[i].protocol;
        alt->bNumEndpoints = (uint8_t) f->intf[i].n_ep;
        for (int e = 0; e < f->intf[i].n_ep; e++) {
            eps[e].bEndpointAddress = f->intf[i].ep_addr[e];
            eps[e].bmAttributes = f->intf[i].ep_attr[e];
        }
        alt->endpoint = eps;
        ifs[i].altsetting = alt;
        ifs[i].num_altsetting = 1;
    }

    __atomic_add_fetch(&live_configs, 1, __ATOMIC_ACQ_REL);
    *cfgp = cfg;
    return 0;
}

void __wrap_libusb_free_config_descriptor(struct libusb_config_descriptor *cfg) {
    if (cfg == NULL)
        return;

    for (int i = 0; i < cfg->bNumInterfaces; i++) {
        free((void *) cfg->interface[i].altsetting->endpoint);
        free((void *) cfg->interface[i].altsetting);
    }
    free((void *) cfg->interface);
    free(cfg);
    __atomic_sub_fetch(&live_configs, 1, __ATOMIC_ACQ_REL);
}

uint8_t __wrap_libusb_get_bus_number(libusb_device *dev) {
    return fake_of(dev)->bus;
}

uint8_t __wrap_libusb_get_device_address(libusb_device *dev) {
    return fake_of(dev)->address;
}

int __wrap_libusb_get_port_numbers(libusb_device *dev, uint8_t *ports, int len) {
    struct fake_dev *f = fake_of(dev);

    if (f->n_ports > len)
        return LIBUSB_ERROR_OVERFLOW;
    memcpy(ports, f->ports, (size_t) f->n_ports);
    return f->n_ports;
}

int __wrap_libusb_get_device_speed(libusb_device *dev) {
    fake_of(dev);
    return LIBUSB_SPEED_HIGH;
}

int __wrap_libusb_open(libusb_device *dev, libusb_device_handle **h) {
    struct fake_dev *f = fake_of(dev);

    f->opens++;
    if (f->open_err)
        return f->open_err;
    *h = (libusb_device_handle *) dev;
    return 0;
}

void __wrap_libusb_close(libusb_device_handle *h) {
    fake_of_handle(h)->closes++;
}

int __wrap_libusb_set_auto_detach_kernel_driver(libusb_device_handle *h, int enable) {
    fake_of_handle(h)->auto_detach = enable;
    return 0;
}

int __wrap_libusb_claim_interface(libusb_device_handle *h, int n) {
    struct fake_dev *f = fake_of_handle(h);

    f->claims++;
    f->claimed_intf = n;
    return f->claim_err;
}

int __wrap_libusb_release_interface(libusb_device_handle *h, int n) {
    (void) n;
    fake_of_handle(h)->releases++;
    return 0;
}

int __wrap_libusb_bulk_transfer(libusb_device_handle *h, unsigned char ep, unsigned char *data, int len,
        int *actual, unsigned int timeout) {
    struct fake_dev *f = fake_of_handle(h);

    (void) timeout;

    if (ep & LIBUSB_ENDPOINT_IN) {
        /* The status after an eject: a device that left never sends it */
        if (!f->present)
            return LIBUSB_ERROR_NO_DEVICE;
        memset(data, 0, (size_t) len);
        *actual = len < 13 ? len : 13;
        return 0;
    }

    f->cbws++;
    f->cbw_ep = ep;
    f->cbw_len = len;
    memcpy(f->cbw, data, len < (int) sizeof(f->cbw) ? (size_t) len : sizeof(f->cbw));
    *actual = len;

    if (f->leaves_on_eject && len == 31 && memcmp(data, "USBC", 4) == 0 && data[15] == 0x1b &&
            (data[19] & 0x03) == 0x02)
        f->present = false;

    return 0;
}

/* Nothing a modeswitch should do */
#define FAKE_FORBIDDEN(name) \
    void name(void) { fprintf(stderr, "fake_usb: forbidden call %s\n", #name); abort(); }

FAKE_FORBIDDEN(__wrap_libusb_reset_device)
FAKE_FORBIDDEN(__wrap_libusb_control_transfer)
FAKE_FORBIDDEN(__wrap_libusb_detach_kernel_driver)
FAKE_FORBIDDEN(__wrap_libusb_attach_kernel_driver)
FAKE_FORBIDDEN(__wrap_libusb_kernel_driver_active)
FAKE_FORBIDDEN(__wrap_libusb_get_string_descriptor_ascii)
FAKE_FORBIDDEN(__wrap_libusb_submit_transfer)
FAKE_FORBIDDEN(__wrap_libusb_alloc_transfer)
