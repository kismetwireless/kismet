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

#include "config.h"

#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#ifdef __linux__
#include <dirent.h>
#include <net/if.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "capture_framework.h"
#include "capture_hwid.h"

_Static_assert(CF_HWID_BUFSZ == CF_HWID_MAX_LEN + 1, "hw id buffer size");

#define CF_HWID_USB_MAX_PORTS 7

static int cf_hwid_none(char *out, size_t sz) {
    if (out != NULL && sz > 0)
        out[0] = 0;
    return -1;
}

int cf_hwid_usb(char *out, size_t sz, unsigned int bus, const uint8_t *ports, int nports) {
    size_t off;
    int r;

    if (out == NULL || sz == 0)
        return -1;

    if (bus < 1 || bus > 255 || ports == NULL || nports < 1 || nports > CF_HWID_USB_MAX_PORTS)
        return cf_hwid_none(out, sz);

    r = snprintf(out, sz, "usb:%u", bus);
    if (r < 0 || (size_t) r >= sz)
        return cf_hwid_none(out, sz);
    off = (size_t) r;

    for (int i = 0; i < nports; i++) {
        if (ports[i] == 0)
            return cf_hwid_none(out, sz);

        r = snprintf(out + off, sz - off, "%c%u", i == 0 ? '-' : '.', (unsigned int) ports[i]);
        if (r < 0 || (size_t) r >= sz - off)
            return cf_hwid_none(out, sz);
        off += (size_t) r;
    }

    return 0;
}

/* A decimal 1..255 with no leading zero; advances *s past it */
static bool cf_hwid_take_u8(const char **s, unsigned int *v) {
    unsigned int n = 0;
    int digits = 0;

    if (**s < '1' || **s > '9')
        return false;

    while (**s >= '0' && **s <= '9') {
        if (++digits > 3)
            return false;
        n = n * 10 + (unsigned int) (**s - '0');
        (*s)++;
    }

    if (n > 255)
        return false;

    *v = n;
    return true;
}

/* Parses <bus>-<port>[.<port>]... up to end or a ':'; returns the end, or NULL */
static const char *cf_hwid_parse_usb(const char *s, unsigned int *bus, uint8_t *ports, int *nports) {
    unsigned int v;

    *nports = 0;

    if (!cf_hwid_take_u8(&s, bus) || *s != '-')
        return NULL;
    s++;

    while (1) {
        if (*nports >= CF_HWID_USB_MAX_PORTS || !cf_hwid_take_u8(&s, &v))
            return NULL;
        ports[(*nports)++] = (uint8_t) v;

        if (*s != '.')
            return s;
        s++;
    }
}

int cf_hwid_usb_name(char *out, size_t sz, const char *name) {
    uint8_t ports[CF_HWID_USB_MAX_PORTS];
    unsigned int bus;
    int nports;
    const char *end;

    if (name == NULL || (end = cf_hwid_parse_usb(name, &bus, ports, &nports)) == NULL || *end != 0)
        return cf_hwid_none(out, sz);

    return cf_hwid_usb(out, sz, bus, ports, nports);
}

/* A USB interface name, <device>:<config>.<interface>; its device name length in *devlen */
static bool cf_hwid_usb_iface_name(const char *name, size_t *devlen) {
    uint8_t ports[CF_HWID_USB_MAX_PORTS];
    unsigned int bus;
    int nports;
    const char *s;
    int digits;

    if ((s = cf_hwid_parse_usb(name, &bus, ports, &nports)) == NULL || *s != ':')
        return false;
    *devlen = (size_t) (s - name);
    s++;

    for (digits = 0; *s >= '0' && *s <= '9'; s++)
        if (++digits > 3)
            return false;
    if (digits == 0 || *s != '.')
        return false;
    s++;

    for (digits = 0; *s >= '0' && *s <= '9'; s++)
        if (++digits > 3)
            return false;

    return digits > 0 && *s == 0;
}

static bool cf_hwid_lower_hex(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

static bool cf_hwid_take_hex(const char **s, int min, int max) {
    int n = 0;

    while (cf_hwid_lower_hex(**s)) {
        if (++n > max)
            return false;
        (*s)++;
    }

    return n >= min;
}

int cf_hwid_pci_name(char *out, size_t sz, const char *name) {
    const char *s = name;
    int r;

    if (out == NULL || sz == 0)
        return -1;

    if (s == NULL ||
            !cf_hwid_take_hex(&s, 4, 8) || *s++ != ':' ||
            !cf_hwid_take_hex(&s, 2, 2) || *s++ != ':' ||
            !cf_hwid_take_hex(&s, 2, 2) || *s++ != '.' ||
            *s < '0' || *s > '7' || s[1] != 0)
        return cf_hwid_none(out, sz);

    r = snprintf(out, sz, "pci:%s", name);
    if (r < 0 || (size_t) r >= sz)
        return cf_hwid_none(out, sz);

    return 0;
}

int cf_hwid_sys(char *out, size_t sz, const char *devpath) {
    uint64_t h = 0xcbf29ce484222325ULL;
    int r;

    if (out == NULL || sz == 0)
        return -1;

    if (devpath == NULL || strncmp(devpath, "/devices/", 9) != 0 || devpath[9] == 0)
        return cf_hwid_none(out, sz);

    for (const char *p = devpath; *p != 0; p++) {
        h ^= (uint8_t) *p;
        h *= 0x100000001b3ULL;
    }

    r = snprintf(out, sz, "sys:%016" PRIx64, h);
    if (r < 0 || (size_t) r >= sz)
        return cf_hwid_none(out, sz);

    return 0;
}

int cf_hwid_classify(const char *name, const char *subsystem, const char *parent_name,
        const char *parent_subsystem, const char *devpath, char *out, size_t sz) {
    size_t devlen;

    if (out == NULL || sz == 0)
        return -1;

    if (name == NULL || subsystem == NULL || devpath == NULL || name[0] == 0 || subsystem[0] == 0)
        return cf_hwid_none(out, sz);

    if (strncmp(devpath, "/devices/virtual/", 17) == 0)
        return cf_hwid_none(out, sz);

    if (strcmp(subsystem, "usb") == 0) {
        if (cf_hwid_usb_iface_name(name, &devlen)) {
            /* The interface's parent must be the USB device it names */
            if (parent_name == NULL || parent_subsystem == NULL ||
                    strcmp(parent_subsystem, "usb") != 0 ||
                    strlen(parent_name) != devlen || strncmp(parent_name, name, devlen) != 0)
                return cf_hwid_none(out, sz);

            return cf_hwid_usb_name(out, sz, parent_name);
        }

        /* A USB device, or a root hub (usbN), which is never one radio */
        return cf_hwid_usb_name(out, sz, name);
    }

    if (strcmp(subsystem, "pci") == 0)
        return cf_hwid_pci_name(out, sz, name);

    return cf_hwid_sys(out, sz, devpath);
}

#ifdef __linux__

/* The last path component of the link's target, or false */
static bool cf_hwid_link_base(const char *path, char *out, size_t sz) {
    char target[PATH_MAX];
    const char *base;
    ssize_t r;

    if ((r = readlink(path, target, sizeof(target) - 1)) <= 0)
        return false;
    target[r] = 0;

    base = strrchr(target, '/');
    base = base == NULL ? target : base + 1;

    if (base[0] == 0 || strlen(base) >= sz)
        return false;

    memcpy(out, base, strlen(base) + 1);
    return true;
}

/* Entries in dir/ieee80211 other than . and .., stopping at 2 */
static int cf_hwid_count_wiphys(const char *dir) {
    char path[PATH_MAX];
    struct dirent *de;
    DIR *d;
    int n = 0;
    int r;

    r = snprintf(path, sizeof(path), "%s/ieee80211", dir);
    if (r < 0 || (size_t) r >= sizeof(path))
        return 2;

    if ((d = opendir(path)) == NULL)
        return 0;

    while (n < 2 && (de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        n++;
    }

    closedir(d);
    return n;
}

/* Wiphys on a USB device: in each of its interface directories, <name>:<c>.<i> */
static int cf_hwid_count_usb_wiphys(const char *dir, const char *name) {
    char path[PATH_MAX];
    struct dirent *de;
    size_t nlen = strlen(name);
    size_t devlen;
    unsigned int seen = 0;
    DIR *d;
    int n = 0;
    int r;

    if ((d = opendir(dir)) == NULL)
        return 2;

    while (n < 2 && (de = readdir(d)) != NULL) {
        /* A device has a handful of entries; refuse to walk anything unbounded */
        if (++seen > 1024) {
            n = 2;
            break;
        }

        if (strncmp(de->d_name, name, nlen) != 0 || de->d_name[nlen] != ':' ||
                !cf_hwid_usb_iface_name(de->d_name, &devlen) || devlen != nlen)
            continue;

        r = snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
        if (r < 0 || (size_t) r >= sizeof(path)) {
            n = 2;
            break;
        }

        n += cf_hwid_count_wiphys(path);
    }

    closedir(d);
    return n;
}

int cf_hwid_netdev(const char *sysfs_root, const char *ifname, char *out, size_t sz) {
    char root[PATH_MAX], path[PATH_MAX], dev[PATH_MAX], parent[PATH_MAX];
    char name[NAME_MAX + 1], subsys[NAME_MAX + 1];
    char parent_name[NAME_MAX + 1], parent_subsys[NAME_MAX + 1];
    char id[CF_HWID_BUFSZ];
    const char *devpath, *slash;
    size_t rootlen, iflen;
    bool from_parent;
    int r;

    if (out == NULL || sz == 0)
        return -1;
    out[0] = 0;

    if (sysfs_root == NULL || ifname == NULL)
        return -1;

    iflen = strlen(ifname);
    if (iflen == 0 || iflen >= IFNAMSIZ || strchr(ifname, '/') != NULL ||
            strcmp(ifname, ".") == 0 || strcmp(ifname, "..") == 0)
        return -1;

    if (realpath(sysfs_root, root) == NULL)
        return -1;
    rootlen = strlen(root);

    r = snprintf(path, sizeof(path), "%s/class/net/%s/device", root, ifname);
    if (r < 0 || (size_t) r >= sizeof(path))
        return -1;

    if (realpath(path, dev) == NULL)
        return -1;

    /* The device must be a real directory under <root>/devices/ */
    if (strncmp(dev, root, rootlen) != 0 || strncmp(dev + rootlen, "/devices/", 9) != 0)
        return -1;
    devpath = dev + rootlen;

    slash = strrchr(dev, '/');
    if (slash == NULL || slash[1] == 0 || strlen(slash + 1) >= sizeof(name))
        return -1;
    memcpy(name, slash + 1, strlen(slash + 1) + 1);

    r = snprintf(path, sizeof(path), "%s/subsystem", dev);
    if (r < 0 || (size_t) r >= sizeof(path) || !cf_hwid_link_base(path, subsys, sizeof(subsys)))
        return -1;

    /* The parent, only while it is still a device under <root>/devices/ */
    parent_name[0] = 0;
    parent_subsys[0] = 0;
    memcpy(parent, dev, (size_t) (slash - dev));
    parent[slash - dev] = 0;

    if (strlen(parent) > rootlen + 9 && (slash = strrchr(parent, '/')) != NULL &&
            strlen(slash + 1) < sizeof(parent_name)) {
        memcpy(parent_name, slash + 1, strlen(slash + 1) + 1);

        r = snprintf(path, sizeof(path), "%s/subsystem", parent);
        if (r < 0 || (size_t) r >= sizeof(path) ||
                !cf_hwid_link_base(path, parent_subsys, sizeof(parent_subsys)))
            parent_subsys[0] = 0;
    }

    if (cf_hwid_classify(name, subsys, parent_name[0] ? parent_name : NULL,
                parent_subsys[0] ? parent_subsys : NULL, devpath, id, sizeof(id)) < 0)
        return -1;

    /* One bus device can carry independent radios; with more than one wiphy, no id */
    from_parent = strcmp(subsys, "usb") == 0 && strncmp(id, "usb:", 4) == 0 &&
        strcmp(id + 4, name) != 0;

    if (strcmp(subsys, "usb") == 0) {
        /* Wiphys on the USB device itself and on each of its interfaces */
        const char *iddir = from_parent ? parent : dev;
        const char *idname = from_parent ? parent_name : name;

        r = cf_hwid_count_wiphys(iddir) + cf_hwid_count_usb_wiphys(iddir, idname);
    } else {
        r = cf_hwid_count_wiphys(dev);
    }

    if (r > 1)
        return -1;

    if (strlen(id) >= sz)
        return -1;

    memcpy(out, id, strlen(id) + 1);
    return 0;
}

#else

int cf_hwid_netdev(const char *sysfs_root, const char *ifname, char *out, size_t sz) {
    (void) sysfs_root;
    (void) ifname;
    return cf_hwid_none(out, sz);
}

#endif
