/* Tests that kismet_cap_usbwifi drops frames the radio flags as failing its FCS or PLCP
 * check unless the source asks for them (fcsfail=, plcpfail=).  mt76x2u sends bad-FCS CCK
 * frames whose contents are older frames left in its receive buffer.
 *
 *   U=<tree>/capture_userspace_usb_wifi; V=$U/userspace-wifi
 *   KC="-std=gnu11 -pthread -I$U -I$V -I$V/mac80211 -I$V/drivers -I$V/kcompat/include
 *       -I$V/kcompat/upstream -I$V/kcompat/upstream/uapi -I/usr/include/libusb-1.0"
 *   tools/unit.sh <tree> test/usbwifi_rx/rx_filter_test.c --src \
 *       capture_userspace_usb_wifi/common/uwifi_kismet.c test/usbwifi_rx/uwifi_stubs.c \
 *       wifi_ht_channels.c --cflags "$KC" [--flavor asan|ubsan] */

#include <kcompat/host.h>

#include "common/uwifi.h"
#include "common/uwifi_kismet.h"

static kc_mac80211_rx_cb_t monitor_cb;
static void *monitor_ctx;
static int failures;

int uwifi_start_monitor(struct uwifi_dev *dev, kc_mac80211_rx_cb_t cb, void *ctx) {
    (void) dev;
    monitor_cb = cb;
    monitor_ctx = ctx;
    return 0;
}

static unsigned int delivered;
static size_t delivered_len;

static void kis_rx(void *ctx, const uint8_t *data, size_t len) {
    (void) ctx;
    (void) data;
    delivered++;
    delivered_len = len;
}

/* Hands one frame with these status flags to the monitor callback; true if it was delivered */
static bool feed(u32 flag) {
    static const u8 frame[64] = { 0x80 };
    struct ieee80211_rx_status status;
    unsigned int before = delivered;

    memset(&status, 0, sizeof(status));
    status.flag = flag;
    monitor_cb(monitor_ctx, NULL, &status, frame, sizeof(frame));

    return delivered != before;
}

static void expect(bool cond, const char *what) {
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", what);
        failures++;
    }
}

int main(void) {
    if (uwifi_kis_start(NULL, kis_rx, NULL) != 0 || monitor_cb == NULL) {
        fprintf(stderr, "FAIL: monitor not started\n");
        return 1;
    }

    expect(feed(0), "good frame delivered");
    expect(delivered_len == 64, "good frame length kept");
    expect(feed(RX_FLAG_DECRYPTED | RX_FLAG_AMPDU_DETAILS), "frame with unrelated flags delivered");
    expect(!feed(RX_FLAG_FAILED_FCS_CRC), "bad-FCS frame dropped by default");
    expect(!feed(RX_FLAG_FAILED_PLCP_CRC), "bad-PLCP frame dropped by default");
    expect(!feed(RX_FLAG_FAILED_FCS_CRC | RX_FLAG_FAILED_PLCP_CRC), "frame failing both dropped by default");

#ifdef UWIFI_KIS_PASS_FCSFAIL
    expect(uwifi_kis_rx_failed_drops() == 3, "three drops counted");

    uwifi_kis_set_rx_pass(UWIFI_KIS_PASS_FCSFAIL);
    expect(feed(RX_FLAG_FAILED_FCS_CRC), "bad-FCS frame delivered with fcsfail");
    expect(!feed(RX_FLAG_FAILED_PLCP_CRC), "bad-PLCP frame dropped with only fcsfail");
    expect(!feed(RX_FLAG_FAILED_FCS_CRC | RX_FLAG_FAILED_PLCP_CRC), "frame failing both dropped with only fcsfail");

    uwifi_kis_set_rx_pass(UWIFI_KIS_PASS_PLCPFAIL);
    expect(!feed(RX_FLAG_FAILED_FCS_CRC), "bad-FCS frame dropped with only plcpfail");
    expect(feed(RX_FLAG_FAILED_PLCP_CRC), "bad-PLCP frame delivered with plcpfail");

    uwifi_kis_set_rx_pass(UWIFI_KIS_PASS_FCSFAIL | UWIFI_KIS_PASS_PLCPFAIL);
    expect(feed(RX_FLAG_FAILED_FCS_CRC | RX_FLAG_FAILED_PLCP_CRC), "frame failing both delivered with both");
    expect(uwifi_kis_rx_failed_drops() == 6, "six drops counted");

    uwifi_kis_set_rx_pass(0);
    expect(uwifi_kis_start(NULL, kis_rx, NULL) == 0, "restart");
    expect(uwifi_kis_rx_failed_drops() == 0, "restart clears the drop count");
    expect(!feed(RX_FLAG_FAILED_FCS_CRC), "bad-FCS frame dropped after pass cleared");
    expect(uwifi_kis_rx_failed_drops() == 1, "drop counted after restart");
#endif

    if (failures) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }

    printf("rx_filter_test: all passed\n");
    return 0;
}
