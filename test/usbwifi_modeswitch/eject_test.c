/* kismet_cap_usbwifi_modeswitch end to end on a fake USB bus: which devices it lists and
 * ejects, the command block it sends, --device selection, and its errors.  The tool and the
 * vendored userspace-wifi core are built as shipped; only libusb is faked (fake_usb.c).
 *
 *   V=capture_userspace_usb_wifi/userspace-wifi
 *   tools/unit.sh <tree> test/usbwifi_modeswitch/eject_test.c test/usbwifi_modeswitch/fake_usb.c \
 *       capture_userspace_usb_wifi/modeswitch_select.c firmware_file.c \
 *       $V/kcompat/src/core.c $V/kcompat/src/sched.c $V/kcompat/src/skb.c $V/kcompat/src/usb.c \
 *       $V/mac80211/main.c $V/mac80211/rx.c $V/mac80211/tx.c $V/mac80211/cfg80211.c \
 *       $V/mac80211/wiphy_work.c $V/kcompat/upstream/radiotap.c $V/common/uwifi.c $V/common/pcap.c \
 *       --cflags "-std=gnu11 -I$V/kcompat/include -I$V/kcompat/upstream -I$V/kcompat/upstream/uapi \
 *           -I$V -I$V/mac80211 -I$V/drivers -I/usr/include/libusb-1.0" \
 *       --libs "-lusb-1.0 -llzma -Wl,--wrap=<each __wrap_ function in fake_usb.c>" \
 *       [--flavor asan|ubsan]
 *
 * Takes about 12 s: one case waits out the tool's 10 s switch timeout. */

#define main modeswitch_main
#include "../../capture_userspace_usb_wifi/usbwifi_modeswitch.c"
#undef main

#include "fake_usb.h"

#define BUF_LEN 8192

/* Upstream kcompat leaks the task it makes for its USB event thread, once per uwifi_init();
 * the tool runs once, this test once per case */
const char *__lsan_default_suppressions(void);
const char *__lsan_default_suppressions(void) {
    return "leak:kc_current\n";
}

static int failures;

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        failures++; \
    } \
} while (0)

static char out_buf[BUF_LEN], err_buf[BUF_LEN];

static void read_back(FILE *f, char *buf) {
    size_t n;

    rewind(f);
    n = fread(buf, 1, BUF_LEN - 1, f);
    buf[n] = '\0';
}

/* Runs the tool with its output in files that outlive a sanitizer abort */
static int run_tool(const char *a1, const char *a2, const char *a3) {
    char *argv[] = { (char *) MS_NAME, (char *) a1, (char *) a2, (char *) a3, NULL };
    int argc = 1 + (a1 != NULL) + (a1 != NULL && a2 != NULL) + (a1 != NULL && a2 != NULL && a3 != NULL);
    FILE *fo = fopen("tool-stdout.txt", "w+"), *fe = fopen("tool-stderr.txt", "w+");
    int so, se, rc;

    if (fo == NULL || fe == NULL)
        abort();

    fflush(stdout);
    fflush(stderr);
    so = dup(1);
    se = dup(2);
    dup2(fileno(fo), 1);
    dup2(fileno(fe), 2);

    optind = 0;
    rc = modeswitch_main(argc, argv);

    fflush(stdout);
    fflush(stderr);
    dup2(so, 1);
    dup2(se, 2);
    close(so);
    close(se);

    read_back(fo, out_buf);
    read_back(fe, err_buf);
    fclose(fo);
    fclose(fe);
    return rc;
}

static void mass_storage(struct fake_intf *i, uint8_t ep_in, uint8_t ep_out) {
    memset(i, 0, sizeof(*i));
    i->cls = 0x08;
    i->subclass = 0x06;
    i->protocol = 0x50;
    i->n_ep = 2;
    i->ep_addr[0] = ep_in;
    i->ep_attr[0] = 0x02;
    i->ep_addr[1] = ep_out;
    i->ep_attr[1] = 0x02;
}

static struct fake_dev dev_at(uint16_t vid, uint16_t pid, uint8_t bus, uint8_t address, const char *ports) {
    struct fake_dev d;

    memset(&d, 0, sizeof(d));
    d.vid = vid;
    d.pid = pid;
    d.bus = bus;
    d.address = address;
    for (const char *p = ports; *p && d.n_ports < FAKE_MAX_PORTS; p++)
        if (*p >= '1' && *p <= '9')
            d.ports[d.n_ports++] = (uint8_t) (*p - '0');
    d.present = true;
    return d;
}

/* A Realtek adapter showing its install CD */
static struct fake_dev installer(uint8_t bus, uint8_t address, const char *ports) {
    struct fake_dev d = dev_at(0x0bda, 0x1a2b, bus, address, ports);

    d.n_intf = 1;
    mass_storage(&d.intf[0], 0x81, 0x02);
    d.leaves_on_eject = true;
    return d;
}

/* An ordinary USB stick: same storage interface, another id */
static struct fake_dev stick(uint8_t bus, uint8_t address, const char *ports) {
    struct fake_dev d = dev_at(0x0781, 0x5581, bus, address, ports);

    d.n_intf = 1;
    mass_storage(&d.intf[0], 0x81, 0x02);
    d.leaves_on_eject = true;
    return d;
}

/* The installer's id on something that isn't SCSI bulk-only storage */
static struct fake_dev same_id_hid(uint8_t bus, uint8_t address, const char *ports) {
    struct fake_dev d = dev_at(0x0bda, 0x1a2b, bus, address, ports);

    d.n_intf = 1;
    d.intf[0].cls = 0x03;
    d.intf[0].n_ep = 1;
    d.intf[0].ep_addr[0] = 0x81;
    d.intf[0].ep_attr[0] = 0x03;
    return d;
}

/* A switched adapter: vendor interface only */
static struct fake_dev wifi(uint8_t bus, uint8_t address, const char *ports) {
    struct fake_dev d = dev_at(0x0bda, 0xc811, bus, address, ports);

    d.n_intf = 1;
    d.intf[0].cls = 0xff;
    d.intf[0].n_ep = 2;
    d.intf[0].ep_addr[0] = 0x84;
    d.intf[0].ep_attr[0] = 0x02;
    d.intf[0].ep_addr[1] = 0x05;
    d.intf[0].ep_attr[1] = 0x02;
    return d;
}

static void check_untouched(const struct fake_dev *d) {
    CHECK(d->opens == 0);
    CHECK(d->claims == 0);
    CHECK(d->cbws == 0);
}

/* START STOP UNIT, LoEj set and Start clear, in a bulk-only command block wrapper */
static void check_eject_cbw(const struct fake_dev *d, uint8_t ep_out, int intf) {
    static const uint8_t want[31] = {
        'U', 'S', 'B', 'C', 0x01, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x06,
        0x1b, 0x00, 0x00, 0x00, 0x02, 0x00,
    };

    CHECK(d->opens == 1);
    CHECK(d->auto_detach == 1);
    CHECK(d->claims == 1);
    CHECK(d->claimed_intf == intf);
    CHECK(d->cbws == 1);
    CHECK(d->cbw_ep == ep_out);
    CHECK(d->cbw_len == 31);
    CHECK(memcmp(d->cbw, want, sizeof(want)) == 0);
    CHECK(d->releases == 1);
    CHECK(d->closes == 1);
}

static void check_clean(int inits_before) {
    CHECK(fake_usb_inits() == inits_before + 1);
    CHECK(fake_usb_exits() == fake_usb_inits());
    CHECK(fake_usb_live_configs() == 0);
}

static void test_list_only(void) {
    struct fake_dev devs[4];
    int inits = fake_usb_inits();

    devs[0] = wifi(1, 2, "1");
    devs[1] = stick(1, 4, "4");
    devs[2] = installer(1, 5, "23");
    devs[3] = same_id_hid(1, 6, "6");
    fake_usb_set(devs, 4);

    CHECK(run_tool("--list", NULL, NULL) == 0);
    CHECK(strcmp(out_buf, "Realtek install CD 0bda:1a2b at USB 1-2.3 (480Mbps)\n") == 0);
    CHECK(err_buf[0] == '\0');
    for (int i = 0; i < 4; i++)
        check_untouched(&devs[i]);
    check_clean(inits);
}

static void test_eject_only_installers(void) {
    struct fake_dev devs[4];
    int inits = fake_usb_inits();

    devs[0] = wifi(1, 2, "1");
    devs[1] = stick(1, 4, "4");
    devs[2] = installer(1, 5, "23");
    devs[3] = same_id_hid(1, 6, "6");
    fake_usb_set(devs, 4);

    CHECK(run_tool(NULL, NULL, NULL) == 0);
    CHECK(strstr(out_buf, "Ejected the Realtek install CD 0bda:1a2b at USB 1-2.3\n") != NULL);
    CHECK(strstr(out_buf, "The adapter at USB 1-2.3 switched to Wi-Fi") != NULL);
    CHECK(err_buf[0] == '\0');
    check_eject_cbw(&devs[2], 0x02, 0);
    CHECK(!devs[2].present);
    check_untouched(&devs[0]);
    check_untouched(&devs[1]);
    check_untouched(&devs[3]);
    check_clean(inits);
}

static void test_select(void) {
    struct fake_dev devs[3];
    int inits;

    devs[0] = installer(1, 5, "23");
    devs[1] = installer(2, 3, "1");
    devs[2] = stick(1, 4, "4");
    fake_usb_set(devs, 3);

    inits = fake_usb_inits();
    CHECK(run_tool("-d", "2-1", NULL) == 0);
    check_untouched(&devs[0]);
    check_eject_cbw(&devs[1], 0x02, 0);
    check_untouched(&devs[2]);
    CHECK(strstr(out_buf, "USB 1-2.3") == NULL);
    check_clean(inits);

    devs[0] = installer(1, 5, "23");
    devs[1] = installer(2, 3, "1");
    devs[2] = stick(1, 4, "4");
    inits = fake_usb_inits();
    CHECK(run_tool("--device", "001-02.03", NULL) == 0);
    check_eject_cbw(&devs[0], 0x02, 0);
    check_untouched(&devs[1]);
    check_untouched(&devs[2]);
    check_clean(inits);

    devs[0] = installer(1, 5, "23");
    devs[1] = installer(2, 3, "1");
    devs[2] = stick(1, 4, "4");
    inits = fake_usb_inits();
    CHECK(run_tool("-d", "0BDA:1A2B", NULL) == 0);
    check_eject_cbw(&devs[0], 0x02, 0);
    check_eject_cbw(&devs[1], 0x02, 0);
    check_untouched(&devs[2]);
    check_clean(inits);

    /* A stick's own id or path selects nothing */
    devs[0] = installer(1, 5, "23");
    devs[1] = installer(2, 3, "1");
    devs[2] = stick(1, 4, "4");
    inits = fake_usb_inits();
    CHECK(run_tool("-d", "0781:5581", NULL) == 1);
    CHECK(strstr(err_buf, "no adapter install CD matches --device") != NULL);
    CHECK(run_tool("-d", "1-4", NULL) == 1);
    for (int i = 0; i < 3; i++)
        check_untouched(&devs[i]);
    CHECK(fake_usb_exits() == fake_usb_inits());
    CHECK(fake_usb_inits() == inits + 2);

    /* Bad selectors stop before USB is touched */
    inits = fake_usb_inits();
    CHECK(run_tool("-d", "1-2.3.", NULL) == 2);
    CHECK(run_tool("-d", "/dev/sda", NULL) == 2);
    CHECK(run_tool("-d", "1-2", "extra") == 2);
    CHECK(run_tool("-d", "1-2", "-d") == 2);
    CHECK(fake_usb_inits() == inits);
}

/* Storage on a second interface: that interface and its endpoint get the command */
static void test_composite(void) {
    struct fake_dev devs[1];
    int inits = fake_usb_inits();

    devs[0] = dev_at(0x0bda, 0x1a2b, 3, 7, "21");
    devs[0].n_intf = 2;
    devs[0].intf[0].cls = 0xff;
    devs[0].intf[0].n_ep = 1;
    devs[0].intf[0].ep_addr[0] = 0x01;
    devs[0].intf[0].ep_attr[0] = 0x02;
    mass_storage(&devs[0].intf[1], 0x83, 0x04);
    devs[0].leaves_on_eject = true;
    fake_usb_set(devs, 1);

    CHECK(run_tool(NULL, NULL, NULL) == 0);
    check_eject_cbw(&devs[0], 0x04, 1);
    check_clean(inits);
}

static void test_errors(void) {
    struct fake_dev devs[2];
    int inits;

    /* No bulk out endpoint: refused before opening */
    devs[0] = installer(1, 5, "23");
    devs[0].intf[0].n_ep = 1;
    fake_usb_set(devs, 1);
    inits = fake_usb_inits();
    CHECK(run_tool(NULL, NULL, NULL) == 1);
    CHECK(strstr(err_buf, "could not eject the Realtek install CD at USB 1-2.3") != NULL);
    check_untouched(&devs[0]);
    check_clean(inits);

    /* Permission denied stops at the first */
    devs[0] = installer(1, 5, "23");
    devs[0].open_err = FAKE_ERR_ACCESS;
    devs[1] = installer(2, 3, "1");
    fake_usb_set(devs, 2);
    inits = fake_usb_inits();
    CHECK(run_tool(NULL, NULL, NULL) == 1);
    CHECK(strstr(err_buf, "permission denied") != NULL);
    CHECK(strstr(out_buf, "Ejected") == NULL);
    CHECK(devs[0].opens == 1 && devs[0].cbws == 0);
    check_untouched(&devs[1]);
    check_clean(inits);

    /* The host's storage driver won't let go */
    devs[0] = installer(1, 5, "23");
    devs[0].claim_err = FAKE_ERR_BUSY;
    fake_usb_set(devs, 1);
    inits = fake_usb_inits();
    CHECK(run_tool(NULL, NULL, NULL) == 1);
    CHECK(strstr(err_buf, "storage driver holds it") != NULL);
    CHECK(devs[0].cbws == 0 && devs[0].releases == 0 && devs[0].closes == 1);
    check_clean(inits);

    /* Nothing to do */
    devs[0] = wifi(1, 2, "1");
    devs[1] = stick(1, 4, "4");
    fake_usb_set(devs, 2);
    inits = fake_usb_inits();
    CHECK(run_tool(NULL, NULL, NULL) == 0);
    CHECK(strcmp(out_buf, "No adapter install CDs found\n") == 0);
    check_untouched(&devs[0]);
    check_untouched(&devs[1]);
    check_clean(inits);

    /* Ejected but never leaves: reported after the wait */
    devs[0] = installer(1, 5, "23");
    devs[0].leaves_on_eject = false;
    fake_usb_set(devs, 1);
    inits = fake_usb_inits();
    CHECK(run_tool(NULL, NULL, NULL) == 1);
    check_eject_cbw(&devs[0], 0x02, 0);
    CHECK(strstr(err_buf, "the install CD at USB 1-2.3 is still there") != NULL);
    check_clean(inits);
}

int main(void) {
    test_list_only();
    test_eject_only_installers();
    test_select();
    test_composite();
    test_errors();

    if (failures) {
        fprintf(stderr, "%d failures; last tool output:\n%s\n%s\n", failures, out_buf, err_buf);
        return 1;
    }

    printf("eject_test: all passed\n");
    return 0;
}
