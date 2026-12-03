/* The userspace-wifi calls uwifi_kismet.c makes besides starting the monitor, which the
 * receive filter test never reaches */

#include <kcompat/host.h>

#include "common/uwifi.h"
#include "kc_mac80211.h"

#define UNREACHED() do { fprintf(stderr, "stub %s called\n", __func__); abort(); } while (0)

int uwifi_init(const char *const *fw_paths, size_t n_paths, int log_level) {
    (void) fw_paths; (void) n_paths; (void) log_level; UNREACHED();
}
void uwifi_exit(void) { UNREACHED(); }
void uwifi_set_log_cb(void (*cb)(void *ctx, int level, const char *msg), void *ctx) {
    (void) cb; (void) ctx; UNREACHED();
}
unsigned long uwifi_error_count(void) { UNREACHED(); }
int uwifi_list(struct uwifi_dev_info **list, size_t *n) { (void) list; (void) n; UNREACHED(); }
int uwifi_list_unconfigured(struct uwifi_dev_info **list, size_t *n) { (void) list; (void) n; UNREACHED(); }
int uwifi_find_ifname(const char *ifname, struct uwifi_dev_info *info) { (void) ifname; (void) info; UNREACHED(); }
struct uwifi_dev *uwifi_open_ifname(const char *ifname, unsigned int timeout_ms) {
    (void) ifname; (void) timeout_ms; UNREACHED();
}
void uwifi_close(struct uwifi_dev *dev) { (void) dev; UNREACHED(); }
struct ieee80211_hw *uwifi_hw(struct uwifi_dev *dev) { (void) dev; UNREACHED(); }
const u8 *uwifi_mac(struct uwifi_dev *dev) { (void) dev; UNREACHED(); }
bool uwifi_alive(struct uwifi_dev *dev) { (void) dev; UNREACHED(); }
const struct ieee80211_channel *uwifi_find_chan(struct uwifi_dev *dev, enum nl80211_band band, int channel) {
    (void) dev; (void) band; (void) channel; UNREACHED();
}
bool uwifi_band_width_ok(struct uwifi_dev *dev, enum nl80211_band band, enum nl80211_chan_width width) {
    (void) dev; (void) band; (void) width; UNREACHED();
}
const struct uwifi_dev_info *uwifi_info(struct uwifi_dev *dev) { (void) dev; UNREACHED(); }
const char *uwifi_product(struct uwifi_dev *dev) { (void) dev; UNREACHED(); }
int uwifi_set_chan(struct uwifi_dev *dev, const struct uwifi_chan *chan) { (void) dev; (void) chan; UNREACHED(); }
void kc_firmware_set_paths(const char *const *paths, size_t n) { (void) paths; (void) n; UNREACHED(); }
int kc_mac80211_set_regdomain(struct ieee80211_hw *hw, const char *alpha2) { (void) hw; (void) alpha2; UNREACHED(); }
u32 ieee80211_channel_to_freq_khz(int chan, enum nl80211_band band) { (void) chan; (void) band; UNREACHED(); }
int ieee80211_freq_khz_to_channel(u32 freq) { (void) freq; UNREACHED(); }
