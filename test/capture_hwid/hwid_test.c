/* Hardware ids built by capture helpers (capture_hwid.c): the id grammar, the sysfs decision,
 * and cf_hwid_netdev on a fixture sysfs tree.  linuxwifi (from sysfs) and usbwifi (from the
 * libusb path) must produce byte-equal ids for one USB adapter, or the server can't group
 * them.  The rtl-sdr tools map librtlsdr indices to USB devices by descriptor strings read
 * from sysfs and their order (cf_hwid_match_ordinal).  Every path, name and string here is
 * synthetic.
 *
 *   tools/unit.sh <tree> test/capture_hwid/hwid_test.c --src capture_hwid.c --flavor asan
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

#include "config.h"
#include "capture_hwid.h"

static int failures = 0;

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

static char out[CF_HWID_BUFSZ];

static int usb(unsigned int bus, const uint8_t *ports, int n) {
    return cf_hwid_usb(out, sizeof(out), bus, ports, n);
}

static void test_usb(void) {
    const uint8_t p23[] = { 2, 3 };
    const uint8_t p0[] = { 0 };
    const uint8_t p255[] = { 255, 255, 255, 255, 255, 255, 255, 255 };
    char small[8];

    CHECK(usb(1, p23, 2) == 0 && strcmp(out, "usb:1-2.3") == 0);
    CHECK(usb(255, p255, 7) == 0 && strcmp(out, "usb:255-255.255.255.255.255.255.255") == 0);
    CHECK(usb(0, p23, 2) < 0 && out[0] == 0);
    CHECK(usb(256, p23, 2) < 0);
    CHECK(usb(1, p23, 0) < 0);
    CHECK(usb(1, p255, 8) < 0);
    CHECK(usb(1, p0, 1) < 0);
    CHECK(usb(1, NULL, 1) < 0);
    CHECK(cf_hwid_usb(small, sizeof(small), 1, p23, 2) < 0 && small[0] == 0);
    CHECK(cf_hwid_usb(NULL, 0, 1, p23, 2) < 0);

    CHECK(cf_hwid_usb_name(out, sizeof(out), "1-2.3") == 0 && strcmp(out, "usb:1-2.3") == 0);
    CHECK(cf_hwid_usb_name(out, sizeof(out), "3-1") == 0 && strcmp(out, "usb:3-1") == 0);
    CHECK(cf_hwid_usb_name(out, sizeof(out), "1-1.1.1.1.1.1.1") == 0);
    CHECK(cf_hwid_usb_name(out, sizeof(out), "1-1.1.1.1.1.1.1.1") < 0);
    CHECK(cf_hwid_usb_name(out, sizeof(out), "1") < 0);
    CHECK(cf_hwid_usb_name(out, sizeof(out), "1-") < 0);
    CHECK(cf_hwid_usb_name(out, sizeof(out), "01-2") < 0);
    CHECK(cf_hwid_usb_name(out, sizeof(out), "1-02") < 0);
    CHECK(cf_hwid_usb_name(out, sizeof(out), "1-256") < 0);
    CHECK(cf_hwid_usb_name(out, sizeof(out), "1-2.") < 0);
    CHECK(cf_hwid_usb_name(out, sizeof(out), "1-2:1.0") < 0);
    CHECK(cf_hwid_usb_name(out, sizeof(out), "usb1") < 0);
    CHECK(cf_hwid_usb_name(out, sizeof(out), "") < 0);
    CHECK(cf_hwid_usb_name(out, sizeof(out), NULL) < 0);
}

static void test_pci(void) {
    CHECK(cf_hwid_pci_name(out, sizeof(out), "0000:03:00.0") == 0 && strcmp(out, "pci:0000:03:00.0") == 0);
    CHECK(cf_hwid_pci_name(out, sizeof(out), "10000:e1:00.7") == 0);
    CHECK(cf_hwid_pci_name(out, sizeof(out), "ffffffff:ff:1f.7") == 0);
    CHECK(cf_hwid_pci_name(out, sizeof(out), "000:03:00.0") < 0);
    CHECK(cf_hwid_pci_name(out, sizeof(out), "000000000:03:00.0") < 0);
    CHECK(cf_hwid_pci_name(out, sizeof(out), "0000:03:00.8") < 0);
    CHECK(cf_hwid_pci_name(out, sizeof(out), "0000:0A:00.0") < 0);
    CHECK(cf_hwid_pci_name(out, sizeof(out), "0000:03:00.0x") < 0);
    CHECK(cf_hwid_pci_name(out, sizeof(out), "0000:3:00.0") < 0);
    CHECK(cf_hwid_pci_name(out, sizeof(out), "pci0000:00") < 0);
}

static void test_classify(void) {
    const char *usbdev = "/devices/pci0000:00/0000:00:14.0/usb1/1-2/1-2.3";
    char a[CF_HWID_BUFSZ], b[CF_HWID_BUFSZ];

    /* A USB interface gives its device's id; a mismatched parent gives none */
    CHECK(cf_hwid_classify("1-2.3:1.0", "usb", "1-2.3", "usb", "/devices/x/1-2.3/1-2.3:1.0",
                out, sizeof(out)) == 0 && strcmp(out, "usb:1-2.3") == 0);
    CHECK(cf_hwid_classify("1-2.3:1.0", "usb", "1-2", "usb", "/devices/x", out, sizeof(out)) < 0);
    CHECK(cf_hwid_classify("1-2.3:1.0", "usb", "1-2.3", "pci", "/devices/x", out, sizeof(out)) < 0);
    CHECK(cf_hwid_classify("1-2.3:1.0", "usb", NULL, NULL, "/devices/x", out, sizeof(out)) < 0);
    CHECK(cf_hwid_classify("1-2.3", "usb", "1-2", "usb", usbdev, out, sizeof(out)) == 0 &&
            strcmp(out, "usb:1-2.3") == 0);
    CHECK(cf_hwid_classify("usb1", "usb", "0000:00:14.0", "pci", "/devices/pci0000:00/0000:00:14.0/usb1",
                out, sizeof(out)) < 0);
    CHECK(cf_hwid_classify("0000:03:00.0", "pci", "0000:00:1c.0", "pci", "/devices/pci0000:00/0000:00:1c.0/0000:03:00.0",
                out, sizeof(out)) == 0 && strcmp(out, "pci:0000:03:00.0") == 0);
    CHECK(cf_hwid_classify("0000:03:00.0", "usb", NULL, NULL, "/devices/x", out, sizeof(out)) < 0);

    /* Anything else real: a stable hash of the path; virtual: none */
    CHECK(cf_hwid_classify("mmc1:0001:1", "sdio", "mmc1:0001", "mmc", "/devices/platform/soc/mmc1:0001:1",
                a, sizeof(a)) == 0);
    CHECK(cf_hwid_classify("mmc1:0001:1", "sdio", NULL, NULL, "/devices/platform/soc/mmc1:0001:1",
                b, sizeof(b)) == 0);
    CHECK(strncmp(a, "sys:", 4) == 0 && strlen(a) == 20 && strcmp(a, b) == 0);
    CHECK(cf_hwid_classify("mmc1:0001:1", "sdio", NULL, NULL, "/devices/platform/soc/mmc2:0001:1",
                b, sizeof(b)) == 0 && strcmp(a, b) != 0);
    CHECK(cf_hwid_classify("hwsim0", "mac80211_hwsim", NULL, NULL, "/devices/virtual/mac80211_hwsim/hwsim0",
                out, sizeof(out)) < 0);
    CHECK(cf_hwid_classify("x", "", NULL, NULL, "/devices/x", out, sizeof(out)) < 0);
    CHECK(cf_hwid_classify("x", "platform", NULL, NULL, "/sys/devices/x", out, sizeof(out)) < 0);
    CHECK(cf_hwid_classify("x", "platform", NULL, NULL, "/devices/", out, sizeof(out)) < 0);

    /* FNV-1a 64 of "/devices/a": a known value pins the hash */
    CHECK(cf_hwid_sys(out, sizeof(out), "/devices/a") == 0 && strcmp(out, "sys:83144d3388180b49") == 0);
}

static cf_hwid_usb_strings_t strs(const char *m, const char *p, const char *s) {
    cf_hwid_usb_strings_t r;

    memset(&r, 0, sizeof(r));
    r.valid = 1;
    snprintf(r.manuf, sizeof(r.manuf), "%s", m);
    snprintf(r.product, sizeof(r.product), "%s", p);
    snprintf(r.serial, sizeof(r.serial), "%s", s);
    return r;
}

/* librtlsdr index -> USB device, by strings and order */
static void test_match(void) {
    const cf_hwid_usb_strings_t a = strs("Realtek", "RTL2838UHIDIR", "00000001");
    const cf_hwid_usb_strings_t b = strs("Realtek", "RTL2838UHIDIR", "00000002");
    const cf_hwid_usb_strings_t other = strs("Logitech", "Mouse", "");
    const cf_hwid_usb_strings_t empty = strs("", "", "");
    cf_hwid_usb_strings_t bad = a;

    bad.valid = 0;

    /* Unique strings, and twins taken in order */
    {
        const cf_hwid_usb_strings_t rtl[] = { a, b, a };
        const cf_hwid_usb_strings_t usb[] = { other, a, b, a };

        CHECK(cf_hwid_match_ordinal(rtl, 3, usb, 4, 0) == 1);
        CHECK(cf_hwid_match_ordinal(rtl, 3, usb, 4, 1) == 2);
        CHECK(cf_hwid_match_ordinal(rtl, 3, usb, 4, 2) == 3);
        CHECK(cf_hwid_match_ordinal(rtl, 3, usb, 4, 3) < 0);
    }

    /* Triplets */
    {
        const cf_hwid_usb_strings_t rtl[] = { a, a, a };
        const cf_hwid_usb_strings_t usb[] = { a, other, a, a };

        CHECK(cf_hwid_match_ordinal(rtl, 3, usb, 4, 0) == 0);
        CHECK(cf_hwid_match_ordinal(rtl, 3, usb, 4, 1) == 2);
        CHECK(cf_hwid_match_ordinal(rtl, 3, usb, 4, 2) == 3);
    }

    /* Counts that disagree (a device plugged in between the lists): none for those strings */
    {
        const cf_hwid_usb_strings_t rtl[] = { a, b };
        const cf_hwid_usb_strings_t usb[] = { a, a, b };

        CHECK(cf_hwid_match_ordinal(rtl, 2, usb, 3, 0) < 0);
        CHECK(cf_hwid_match_ordinal(rtl, 2, usb, 3, 1) == 2);
        CHECK(cf_hwid_match_ordinal(usb, 3, rtl, 2, 0) < 0);
    }

    /* An index librtlsdr couldn't read gets none, and leaves its twin ambiguous */
    {
        const cf_hwid_usb_strings_t rtl[] = { bad, a };
        const cf_hwid_usb_strings_t usb[] = { a, a };

        CHECK(cf_hwid_match_ordinal(rtl, 2, usb, 2, 0) < 0);
        CHECK(cf_hwid_match_ordinal(rtl, 2, usb, 2, 1) < 0);
    }

    /* An unread USB device isn't counted; empty strings still compare */
    {
        const cf_hwid_usb_strings_t rtl[] = { a, empty };
        const cf_hwid_usb_strings_t usb[] = { bad, a, empty };

        CHECK(cf_hwid_match_ordinal(rtl, 2, usb, 3, 0) == 1);
        CHECK(cf_hwid_match_ordinal(rtl, 2, usb, 3, 1) == 2);
    }

    /* Strings librtlsdr turned to '?' never equal the kernel's UTF-8 */
    {
        const cf_hwid_usb_strings_t rtl[] = { strs("R?altek", "RTL2838", "1") };
        const cf_hwid_usb_strings_t usb[] = { strs("R\xc3\xa9" "altek", "RTL2838", "1") };

        CHECK(cf_hwid_match_ordinal(rtl, 1, usb, 1, 0) < 0);
    }

    CHECK(cf_hwid_match_ordinal(NULL, 1, &a, 1, 0) < 0);
    CHECK(cf_hwid_match_ordinal(&a, 1, NULL, 1, 0) < 0);
    CHECK(cf_hwid_match_ordinal(&a, 1, NULL, 0, 0) < 0);
}

/* Fixture sysfs */

static char root[PATH_MAX];
static char outside[PATH_MAX];

#ifdef __linux__

static void mk(const char *rel) {
    char p[PATH_MAX * 2];
    snprintf(p, sizeof(p), "%s/%s", root, rel);

    for (char *s = p + strlen(root) + 1; *s != 0; s++) {
        if (*s == '/') {
            *s = 0;
            mkdir(p, 0755);
            *s = '/';
        }
    }

    if (mkdir(p, 0755) != 0 && errno != EEXIST) {
        fprintf(stderr, "mkdir %s: %s\n", p, strerror(errno));
        exit(2);
    }
}

static void ln(const char *target_abs, const char *rel) {
    char p[PATH_MAX * 2];
    snprintf(p, sizeof(p), "%s/%s", root, rel);

    if (symlink(target_abs, p) != 0) {
        fprintf(stderr, "symlink %s: %s\n", p, strerror(errno));
        exit(2);
    }
}

/* rel is a device directory; subsystem links to <root>/bus/<subsys> */
static void dev(const char *rel, const char *subsys) {
    char sub[PATH_MAX], target[PATH_MAX * 2];

    mk(rel);
    snprintf(sub, sizeof(sub), "bus/%s", subsys);
    mk(sub);
    snprintf(target, sizeof(target), "%s/%s", root, sub);
    snprintf(sub, sizeof(sub), "%s/subsystem", rel);
    ln(target, sub);
}

static void netdev(const char *ifname, const char *devrel) {
    char rel[PATH_MAX], target[PATH_MAX * 2];

    snprintf(rel, sizeof(rel), "class/net/%s", ifname);
    mk(rel);

    if (devrel == NULL)
        return;

    if (devrel[0] == '/')
        snprintf(target, sizeof(target), "%s", devrel);
    else
        snprintf(target, sizeof(target), "%s/%s", root, devrel);
    snprintf(rel, sizeof(rel), "class/net/%s/device", ifname);
    ln(target, rel);
}

#define XHCI "devices/pci0000:00/0000:00:14.0"
#define USB1 XHCI "/usb1"
#define DONGLE USB1 "/1-2/1-2.3"
#define TWIN USB1 "/1-4"
#define PCIW "devices/pci0000:00/0000:00:1c.0/0000:03:00.0"
#define DBDC "devices/pci0000:00/0000:00:1d.0/0000:04:00.0"
#define SDIO "devices/platform/soc/fe300000.mmc/mmc_host/mmc1/mmc1:0001/mmc1:0001:1"

static void build_tree(void) {
    const char *tmp = getenv("TMPDIR");

    snprintf(root, sizeof(root), "%s/hwid_sysfs_XXXXXX", tmp != NULL && tmp[0] ? tmp : "/tmp");
    snprintf(outside, sizeof(outside), "%s/hwid_outside_XXXXXX", tmp != NULL && tmp[0] ? tmp : "/tmp");
    if (mkdtemp(root) == NULL || mkdtemp(outside) == NULL) {
        perror("mkdtemp");
        exit(2);
    }

    mk("devices");
    dev(XHCI, "pci");
    dev(USB1, "usb");
    dev(USB1 "/1-2", "usb");

    /* One USB adapter, one interface, one wiphy: wlan0 on the interface, wlan8 on the device */
    dev(DONGLE, "usb");
    dev(DONGLE "/1-2.3:1.0", "usb");
    mk(DONGLE "/1-2.3:1.0/ieee80211/phy0");
    netdev("wlan0", DONGLE "/1-2.3:1.0");
    netdev("wlan8", DONGLE);

    /* A USB device with a wiphy on each of two interfaces */
    dev(TWIN, "usb");
    dev(TWIN "/1-4:1.0", "usb");
    dev(TWIN "/1-4:1.1", "usb");
    mk(TWIN "/1-4:1.0/ieee80211/phy6");
    mk(TWIN "/1-4:1.1/ieee80211/phy7");
    netdev("wlan6", TWIN "/1-4:1.0");

    /* Two wiphys registered on the USB device itself, the netdev on the device */
    dev(USB1 "/1-5", "usb");
    dev(USB1 "/1-5/1-5:1.0", "usb");
    mk(USB1 "/1-5/ieee80211/phy10");
    mk(USB1 "/1-5/ieee80211/phy11");
    netdev("wlan9", USB1 "/1-5");

    /* PCI, one radio; PCI dual-band-dual-concurrent, two */
    dev("devices/pci0000:00/0000:00:1c.0", "pci");
    dev(PCIW, "pci");
    mk(PCIW "/ieee80211/phy1");
    netdev("wlan1", PCIW);
    dev("devices/pci0000:00/0000:00:1d.0", "pci");
    dev(DBDC, "pci");
    mk(DBDC "/ieee80211/phy2");
    mk(DBDC "/ieee80211/phy3");
    netdev("wlan2", DBDC);
    netdev("wlan3", DBDC);

    /* SDIO */
    dev(SDIO, "sdio");
    mk(SDIO "/ieee80211/phy4");
    netdev("wlan4", SDIO);

    /* Virtual, missing link, root hub, and a link out of the tree */
    dev("devices/virtual/mac80211_hwsim/hwsim0", "mac80211_hwsim");
    netdev("wlan5", "devices/virtual/mac80211_hwsim/hwsim0");
    netdev("lo", NULL);
    netdev("wlan7", USB1);
    netdev("evil", outside);
    netdev("dot", "devices/..");
}

static int remove_entry(const char *path, const struct stat *st, int flag, struct FTW *ftw) {
    (void) st;
    (void) ftw;
    return flag == FTW_DP ? rmdir(path) : unlink(path);
}

/* Depth first and without following links, so only the fixture's own entries go */
static int remove_tree(const char *path) {
    return nftw(path, remove_entry, 16, FTW_DEPTH | FTW_PHYS);
}

static int nd(const char *ifname) {
    return cf_hwid_netdev(root, ifname, out, sizeof(out));
}

static void test_netdev(void) {
    char libusb_path[32];
    uint8_t ports[] = { 2, 3 };
    int off;

    build_tree();

    CHECK(nd("wlan0") == 0 && strcmp(out, "usb:1-2.3") == 0);
    CHECK(nd("wlan8") == 0 && strcmp(out, "usb:1-2.3") == 0);
    CHECK(nd("wlan1") == 0 && strcmp(out, "pci:0000:03:00.0") == 0);
    CHECK(nd("wlan4") == 0 && strncmp(out, "sys:", 4) == 0);
    {
        char want[CF_HWID_BUFSZ];
        CHECK(cf_hwid_sys(want, sizeof(want), "/" SDIO) == 0 && nd("wlan4") == 0 && strcmp(out, want) == 0);
    }

    /* Several radios on one device, virtual, unresolvable or escaping: none */
    CHECK(nd("wlan2") < 0 && out[0] == 0);
    CHECK(nd("wlan3") < 0);
    CHECK(nd("wlan6") < 0);
    CHECK(nd("wlan9") < 0);
    CHECK(nd("wlan5") < 0);
    CHECK(nd("lo") < 0);
    CHECK(nd("wlan7") < 0);
    CHECK(nd("evil") < 0);
    CHECK(nd("dot") < 0);
    CHECK(nd("missing") < 0);

    /* Names that would leave class/net */
    CHECK(nd("..") < 0);
    CHECK(nd(".") < 0);
    CHECK(nd("a/b") < 0);
    CHECK(nd("") < 0);
    CHECK(nd("0123456789abcdef") < 0);
    CHECK(cf_hwid_netdev(root, NULL, out, sizeof(out)) < 0);
    CHECK(cf_hwid_netdev("/nonexistent-hwid-root", "wlan0", out, sizeof(out)) < 0);

    /* The same adapter through usbwifi: its libusb path is built as kc_usb_fill_entry builds
     * it, then parsed into numbers; both helpers' ids must be byte-equal */
    off = snprintf(libusb_path, sizeof(libusb_path), "%d", 1);
    for (int p = 0; p < 2; p++)
        off += snprintf(libusb_path + off, sizeof(libusb_path) - (size_t) off, "%s%d", p ? "." : "-", ports[p]);

    {
        char from_sysfs[CF_HWID_BUFSZ], from_libusb[CF_HWID_BUFSZ], from_numbers[CF_HWID_BUFSZ];

        CHECK(cf_hwid_netdev(root, "wlan0", from_sysfs, sizeof(from_sysfs)) == 0);
        CHECK(cf_hwid_usb_name(from_libusb, sizeof(from_libusb), libusb_path) == 0);
        CHECK(cf_hwid_usb(from_numbers, sizeof(from_numbers), 1, ports, 2) == 0);
        CHECK(strcmp(from_sysfs, from_libusb) == 0);
        CHECK(strcmp(from_sysfs, from_numbers) == 0);
    }
}

static void wr(const char *rel, const char *data, size_t len) {
    char p[PATH_MAX * 2];
    FILE *f;

    snprintf(p, sizeof(p), "%s/%s", root, rel);
    if ((f = fopen(p, "w")) == NULL || fwrite(data, 1, len, f) != len) {
        fprintf(stderr, "write %s: %s\n", p, strerror(errno));
        exit(2);
    }
    fclose(f);
}

static void busdev(const char *name, const char *devrel) {
    char rel[PATH_MAX], target[PATH_MAX * 2];

    snprintf(target, sizeof(target), "%s/%s", root, devrel);
    snprintf(rel, sizeof(rel), "bus/usb/devices/%s", name);
    ln(target, rel);
}

/* The descriptor strings the rtl-sdr tools compare, from the tree test_netdev built */
static void test_usb_strings(void) {
    cf_hwid_usb_strings_t s;
    char longer[300];

    mk("bus/usb/devices");

    /* A dongle with all three strings */
    busdev("1-2.3", DONGLE);
    wr(DONGLE "/manufacturer", "Realtek\n", 8);
    wr(DONGLE "/product", "RTL2838UHIDIR\n", 14);
    wr(DONGLE "/serial", "00000001\n", 9);
    CHECK(cf_hwid_usb_sysfs_strings(root, "1-2.3", &s) == 0 && s.valid);
    CHECK(strcmp(s.manuf, "Realtek") == 0 && strcmp(s.product, "RTL2838UHIDIR") == 0 &&
            strcmp(s.serial, "00000001") == 0);

    /* Missing attributes read as empty, as librtlsdr reports them */
    busdev("1-4", TWIN);
    wr(TWIN "/manufacturer", "Generic", 7);
    CHECK(cf_hwid_usb_sysfs_strings(root, "1-4", &s) == 0 && s.valid);
    CHECK(strcmp(s.manuf, "Generic") == 0 && s.product[0] == 0 && s.serial[0] == 0);

    /* A long string is cut to the buffer, NUL-terminated */
    busdev("1-5", USB1 "/1-5");
    memset(longer, 'x', sizeof(longer));
    wr(USB1 "/1-5/product", longer, sizeof(longer));
    CHECK(cf_hwid_usb_sysfs_strings(root, "1-5", &s) == 0 && strlen(s.product) == sizeof(s.product) - 1);

    /* A NUL inside, an attribute that is a link, a bad name or a missing device: unread */
    mk(USB1 "/1-6");
    busdev("1-6", USB1 "/1-6");
    wr(USB1 "/1-6/serial", "ab\0cd\n", 6);
    CHECK(cf_hwid_usb_sysfs_strings(root, "1-6", &s) < 0 && !s.valid && s.manuf[0] == 0);

    mk(USB1 "/1-7");
    busdev("1-7", USB1 "/1-7");
    {
        char target[PATH_MAX * 2];
        snprintf(target, sizeof(target), "%s/%s/manufacturer", root, DONGLE);
        ln(target, USB1 "/1-7/manufacturer");
    }
    CHECK(cf_hwid_usb_sysfs_strings(root, "1-7", &s) < 0 && !s.valid);

    CHECK(cf_hwid_usb_sysfs_strings(root, "../1-2.3", &s) < 0);
    CHECK(cf_hwid_usb_sysfs_strings(root, "usb1", &s) < 0);
    CHECK(cf_hwid_usb_sysfs_strings(root, "1-2.3/..", &s) < 0);
    CHECK(cf_hwid_usb_sysfs_strings(root, NULL, &s) < 0);
    CHECK(cf_hwid_usb_sysfs_strings(NULL, "1-2.3", &s) < 0);
    CHECK(cf_hwid_usb_sysfs_strings(root, "3-9", &s) < 0 && !s.valid);
}

#else

/* Without sysfs the netdev lookup is a stub that never gives an id */
static void test_netdev(void) {
    CHECK(cf_hwid_netdev("/sys", "wlan0", out, sizeof(out)) < 0 && out[0] == 0);
}

static void test_usb_strings(void) {
    cf_hwid_usb_strings_t s;
    CHECK(cf_hwid_usb_sysfs_strings("/sys", "1-2.3", &s) < 0 && !s.valid);
}

static int remove_tree(const char *path) {
    (void) path;
    return 0;
}

#endif

int main(void) {
    test_usb();
    test_pci();
    test_classify();
    test_match();
    test_netdev();
    test_usb_strings();

    if (failures) {
        if (root[0])
            fprintf(stderr, "hwid_test: %d failure(s); fixtures left at %s and %s\n", failures, root,
                    outside);
        else
            fprintf(stderr, "hwid_test: %d failure(s)\n", failures);
        return 1;
    }

    if (root[0] && (remove_tree(root) != 0 || remove_tree(outside) != 0)) {
        fprintf(stderr, "hwid_test: could not remove the fixtures at %s and %s\n", root, outside);
        return 1;
    }

    printf("hwid_test: ok\n");
    return 0;
}
