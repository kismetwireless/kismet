/* The rtl-sdr glue (capture_hwid_rtlsdr.c) end to end: librtlsdr indices to USB ids through
 * cf_hwid_rtlsdr_ids, _dup and _list, with librtlsdr and libusb replaced by stubs here and the
 * USB descriptor strings read from a fixture sysfs tree, so no dongle and no /sys are needed.
 * Every string here is synthetic.
 *
 *   F="--src capture_hwid_rtlsdr.c capture_hwid.c --cflags -I/usr/include/libusb-1.0"
 *   tools/unit.sh <tree> test/capture_hwid/rtlglue_test.c $F --flavor normal|asan|ubsan|msan
 */

#define _GNU_SOURCE

#include <errno.h>
#include <ftw.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <libusb.h>
#include <rtl-sdr.h>

#include "config.h"
#include "capture_framework.h"
#include "capture_hwid_rtlsdr.h"

static int failures = 0;

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

/* libusb and librtlsdr stubs */

struct libusb_device {
    uint8_t bus;
    uint8_t ports[8];
    int np;
    uint8_t cls;
    int desc_fail;
};

typedef struct {
    const char *m, *p, *s;
    int fail;
} rtl_strings_t;

static struct libusb_device usb_devs[16];
static int n_usb_devs = 0;
static rtl_strings_t rtl_devs[80];
static unsigned int n_rtl_devs = 0;
static int init_fail = 0;
static int ctx_live = 0, list_live = 0;

int libusb_init(libusb_context **ctx) {
    if (init_fail)
        return LIBUSB_ERROR_OTHER;
    *ctx = (libusb_context *) (uintptr_t) 0x1000;
    ctx_live++;
    return 0;
}

void libusb_exit(libusb_context *ctx) {
    (void) ctx;
    ctx_live--;
}

ssize_t libusb_get_device_list(libusb_context *ctx, libusb_device ***list) {
    (void) ctx;
    if ((*list = calloc((size_t) n_usb_devs + 1, sizeof(libusb_device *))) == NULL)
        return LIBUSB_ERROR_NO_MEM;
    for (int i = 0; i < n_usb_devs; i++)
        (*list)[i] = &usb_devs[i];
    list_live++;
    return n_usb_devs;
}

void libusb_free_device_list(libusb_device **list, int unref) {
    (void) unref;
    free(list);
    list_live--;
}

int libusb_get_device_descriptor(libusb_device *dev, struct libusb_device_descriptor *desc) {
    memset(desc, 0, sizeof(*desc));
    if (dev->desc_fail)
        return LIBUSB_ERROR_OTHER;
    desc->bDeviceClass = dev->cls;
    return 0;
}

uint8_t libusb_get_bus_number(libusb_device *dev) {
    return dev->bus;
}

int libusb_get_port_numbers(libusb_device *dev, uint8_t *ports, int len) {
    if (dev->np < 0)
        return dev->np;
    if (dev->np > len)
        return LIBUSB_ERROR_OVERFLOW;
    memcpy(ports, dev->ports, (size_t) dev->np);
    return dev->np;
}

uint32_t rtlsdr_get_device_count(void) {
    return n_rtl_devs;
}

int rtlsdr_get_device_usb_strings(uint32_t index, char *m, char *p, char *s) {
    if (index >= n_rtl_devs || rtl_devs[index].fail)
        return -1;
    /* librtlsdr clears each 256-byte buffer, then fills it */
    memset(m, 0, 256);
    memset(p, 0, 256);
    memset(s, 0, 256);
    snprintf(m, 256, "%s", rtl_devs[index].m);
    snprintf(p, 256, "%s", rtl_devs[index].p);
    snprintf(s, 256, "%s", rtl_devs[index].s);
    return 0;
}

/* The framework's, without linking the framework */
void cf_params_list_interface_free(cf_params_list_interface_t *li) {
    if (li == NULL)
        return;
    free(li->interface);
    free(li->flags);
    free(li->hardware);
    free(li->hw_id);
    free(li);
}

static void usb(uint8_t bus, const char *ports, uint8_t cls) {
    struct libusb_device *d = &usb_devs[n_usb_devs++];

    memset(d, 0, sizeof(*d));
    d->bus = bus;
    d->cls = cls;
    for (const char *c = ports; *c != 0; c++)
        d->ports[d->np++] = (uint8_t) (*c - '0');
}

static void rtl(const char *m, const char *p, const char *s) {
    rtl_devs[n_rtl_devs].m = m;
    rtl_devs[n_rtl_devs].p = p;
    rtl_devs[n_rtl_devs].s = s;
    rtl_devs[n_rtl_devs].fail = 0;
    n_rtl_devs++;
}

static void reset(void) {
    n_usb_devs = 0;
    n_rtl_devs = 0;
    init_fail = 0;
}

static void free_list(cf_params_list_interface_t **l, int n) {
    for (int i = 0; i < n; i++) {
        CHECK(l[i] != NULL);
        cf_params_list_interface_free(l[i]);
    }
    free(l);
}

static int eq(const char *a, const char *b) {
    if (a == NULL || b == NULL)
        return a == b;
    return strcmp(a, b) == 0;
}

/* Fixture sysfs: <root>/bus/usb/devices/<name>/{manufacturer,product,serial} */

static char root[PATH_MAX];

static void fixture_dev(const char *name, const char *m, const char *p, const char *s) {
    const char *attrs[] = { "manufacturer", "product", "serial" };
    const char *vals[] = { m, p, s };
    char path[PATH_MAX * 2];

    snprintf(path, sizeof(path), "%s/bus/usb/devices/%s", root, name);
    if (mkdir(path, 0755) != 0) {
        fprintf(stderr, "mkdir %s: %s\n", path, strerror(errno));
        exit(2);
    }

    for (int i = 0; i < 3; i++) {
        FILE *f;

        if (vals[i] == NULL)
            continue;

        snprintf(path, sizeof(path), "%s/bus/usb/devices/%s/%s", root, name, attrs[i]);
        if ((f = fopen(path, "w")) == NULL) {
            fprintf(stderr, "open %s: %s\n", path, strerror(errno));
            exit(2);
        }
        if (fprintf(f, "%s\n", vals[i]) < 0 || fclose(f) != 0) {
            fprintf(stderr, "write %s: %s\n", path, strerror(errno));
            exit(2);
        }
    }
}

static void build_fixture(void) {
    const char *tmp = getenv("TMPDIR");
    char path[PATH_MAX * 2];

    snprintf(root, sizeof(root), "%s/rtlglue_sysfs_XXXXXX", tmp != NULL && tmp[0] ? tmp : "/tmp");
    if (mkdtemp(root) == NULL) {
        perror("mkdtemp");
        exit(2);
    }

    snprintf(path, sizeof(path), "%s/bus", root);
    mkdir(path, 0755);
    snprintf(path, sizeof(path), "%s/bus/usb", root);
    mkdir(path, 0755);
    snprintf(path, sizeof(path), "%s/bus/usb/devices", root);
    mkdir(path, 0755);

    fixture_dev("1-1", "Realtek", "RTL2838UHIDIR", "00000001");
    fixture_dev("1-2", "Other", "Mouse", NULL);
    fixture_dev("1-3", "Realtek", "RTL2838UHIDIR", "00000001");
    fixture_dev("1-4", "Realtek", "RTL2838UHIDIR", "00000002");
    fixture_dev("2-1.2.3.4.5.6.7", "Realtek", "RTL2838UHIDIR", "00000003");
}

static int remove_entry(const char *path, const struct stat *st, int flag, struct FTW *ftw) {
    (void) st;
    (void) ftw;
    return flag == FTW_DP ? rmdir(path) : unlink(path);
}

static int remove_tree(const char *path) {
    return nftw(path, remove_entry, 16, FTW_DEPTH | FTW_PHYS);
}

#ifdef __linux__

static void test_glue(void) {
    char ids[4][CF_HWID_BUFSZ];
    cf_params_list_interface_t **l;
    char *d;
    int n;

    /* Twins in order, a root hub skipped, a unique one */
    reset();
    usb(1, "", LIBUSB_CLASS_HUB);
    usb(1, "1", 0);
    usb(1, "2", 0);
    usb(1, "3", 0);
    usb(1, "4", 0);
    rtl("Realtek", "RTL2838UHIDIR", "00000001");
    rtl("Realtek", "RTL2838UHIDIR", "00000001");
    rtl("Realtek", "RTL2838UHIDIR", "00000002");
    cf_hwid_rtlsdr_ids(ids, 3);
    CHECK(eq(ids[0], "usb:1-1"));
    CHECK(eq(ids[1], "usb:1-3"));
    CHECK(eq(ids[2], "usb:1-4"));
    d = cf_hwid_rtlsdr_dup(1);
    CHECK(eq(d, "usb:1-3"));
    free(d);
    CHECK(cf_hwid_rtlsdr_dup(3) == NULL);
    n = cf_hwid_rtlsdr_list("rtl433", &l);
    CHECK(n == 3);
    if (n == 3) {
        CHECK(eq(l[0]->interface, "rtl433-0") && eq(l[0]->hardware, "rtlsdr") && eq(l[0]->hw_id, "usb:1-1"));
        CHECK(eq(l[2]->interface, "rtl433-2") && eq(l[2]->hw_id, "usb:1-4"));
    }
    free_list(l, n);

    /* Count mismatch: one rtl index, two USB devices with its strings */
    reset();
    usb(1, "1", 0);
    usb(1, "3", 0);
    rtl("Realtek", "RTL2838UHIDIR", "00000001");
    cf_hwid_rtlsdr_ids(ids, 1);
    CHECK(ids[0][0] == 0);

    /* A twin librtlsdr couldn't read: neither twin gets an id, the unique one does */
    reset();
    usb(1, "1", 0);
    usb(1, "3", 0);
    usb(1, "4", 0);
    rtl("Realtek", "RTL2838UHIDIR", "00000001");
    rtl("Realtek", "RTL2838UHIDIR", "00000001");
    rtl("Realtek", "RTL2838UHIDIR", "00000002");
    rtl_devs[1].fail = 1;
    cf_hwid_rtlsdr_ids(ids, 3);
    CHECK(ids[0][0] == 0 && ids[1][0] == 0 && eq(ids[2], "usb:1-4"));

    /* Port numbers or a descriptor failing: that device is never matched */
    reset();
    usb(1, "1", 0);
    usb_devs[0].np = LIBUSB_ERROR_OVERFLOW;
    usb(1, "4", 0);
    usb_devs[1].desc_fail = 1;
    rtl("Realtek", "RTL2838UHIDIR", "00000001");
    rtl("Realtek", "RTL2838UHIDIR", "00000002");
    cf_hwid_rtlsdr_ids(ids, 2);
    CHECK(ids[0][0] == 0 && ids[1][0] == 0);

    /* Seven-deep port chain */
    reset();
    usb(2, "1234567", 0);
    rtl("Realtek", "RTL2838UHIDIR", "00000003");
    cf_hwid_rtlsdr_ids(ids, 1);
    CHECK(eq(ids[0], "usb:2-1.2.3.4.5.6.7"));

    /* A device not in sysfs is unread */
    reset();
    usb(3, "9", 0);
    rtl("Realtek", "RTL2838UHIDIR", "00000001");
    cf_hwid_rtlsdr_ids(ids, 1);
    CHECK(ids[0][0] == 0);

    /* libusb_init failing: listed, no ids */
    reset();
    usb(1, "1", 0);
    rtl("Realtek", "RTL2838UHIDIR", "00000001");
    init_fail = 1;
    n = cf_hwid_rtlsdr_list("rtladsb", &l);
    CHECK(n == 1);
    if (n == 1)
        CHECK(l[0]->hw_id == NULL && eq(l[0]->interface, "rtladsb-0"));
    free_list(l, n);

    /* Rtl indices but no USB devices (a racing unplug) */
    reset();
    rtl("Realtek", "RTL2838UHIDIR", "00000001");
    cf_hwid_rtlsdr_ids(ids, 1);
    CHECK(ids[0][0] == 0);

    /* More than the cap: listed without ids, dup gives none */
    reset();
    usb(1, "1", 0);
    for (int i = 0; i < 65; i++)
        rtl("Realtek", "RTL2838UHIDIR", "00000001");
    n = cf_hwid_rtlsdr_list("rtlaisadsb", &l);
    CHECK(n == 65);
    for (int i = 0; i < n; i++)
        CHECK(l[i]->hw_id == NULL);
    if (n == 65)
        CHECK(eq(l[64]->interface, "rtlaisadsb-64"));
    free_list(l, n);
    CHECK(cf_hwid_rtlsdr_dup(0) == NULL);
}

#else

/* Without sysfs: interfaces are listed, never with an id */
static void test_glue(void) {
    char ids[1][CF_HWID_BUFSZ];
    cf_params_list_interface_t **l;
    int n;

    reset();
    usb(1, "1", 0);
    rtl("Realtek", "RTL2838UHIDIR", "00000001");
    cf_hwid_rtlsdr_ids(ids, 1);
    CHECK(ids[0][0] == 0);
    CHECK(cf_hwid_rtlsdr_dup(0) == NULL);
    n = cf_hwid_rtlsdr_list("rtl433", &l);
    CHECK(n == 1);
    if (n == 1)
        CHECK(l[0]->hw_id == NULL && eq(l[0]->interface, "rtl433-0"));
    free_list(l, n);
}

#endif

int main(void) {
    cf_params_list_interface_t **l;
    int n;

    build_fixture();
    cf_hwid_rtlsdr_set_sysfs_root(root);

    test_glue();

    /* No devices */
    reset();
    l = (cf_params_list_interface_t **) (uintptr_t) 1;
    n = cf_hwid_rtlsdr_list("rtlais", &l);
    CHECK(n == 0 && l == NULL);

    /* Every libusb context and device list was released */
    CHECK(ctx_live == 0 && list_live == 0);

    cf_hwid_rtlsdr_set_sysfs_root(NULL);

    if (failures) {
        fprintf(stderr, "rtlglue_test: %d failure(s); fixture left at %s\n", failures, root);
        return 1;
    }

    if (remove_tree(root) != 0) {
        fprintf(stderr, "rtlglue_test: could not remove the fixture at %s\n", root);
        return 1;
    }

    printf("rtlglue_test: ok\n");
    return 0;
}
